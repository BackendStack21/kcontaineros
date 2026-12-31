//! Physical frame allocator: binary buddy allocator (orders 0..=11, 4 KiB..8 MiB),
//! per-frame reference counts for Copy-on-Write, contiguous DMA allocation, and
//! strict privacy-by-design zero-on-alloc & volatile zero-on-free scrubbing.

use crate::drivers::traits::DmaBuf;
use crate::sync::{
    align_down, align_up, pa_to_va, zero_volatile, IrqSpinLock, PhysAddr, PAGE_SHIFT, PAGE_SIZE,
};

/// Support up to 512 MiB of managed RAM (131,072 x 4 KiB frames).
const MAX_PAGES: usize = 131_072;
/// Orders 0..=11 (4 KiB up to 8 MiB contiguous blocks for virtio rings & ramfb).
pub const MAX_ORDER: usize = 11;

const NONE: u32 = u32::MAX;
const TAG_ALLOCATED: u8 = 0xFF;

/// Intrusive doubly-linked free-list node stored in the first 8 bytes of each free block.
/// Zeroed immediately on `list_pop` / `list_remove` so clean frames stay 100% zeroed.
#[repr(C)]
struct FreeLinks {
    prev: u32,
    next: u32,
}

struct BuddyState {
    initialized: bool,
    ram_base: PhysAddr,
    total_pages: usize,
    managed_pages: usize,
    free_pages: usize,
    /// Zero-initialized in `.bss`; populated to `[NONE; MAX_ORDER + 1]` in `init()`.
    heads: [u32; MAX_ORDER + 1],
}

impl BuddyState {
    const fn new() -> Self {
        Self {
            initialized: false,
            ram_base: 0,
            total_pages: 0,
            managed_pages: 0,
            free_pages: 0,
            heads: [0; MAX_ORDER + 1],
        }
    }
}

static BUDDY: IrqSpinLock<BuddyState> = IrqSpinLock::new(BuddyState::new());

// Static metadata in .bss (NOLOAD, zeroed by boot.rs). Accessed only while holding `BUDDY`.
// Intrusive free links live inside the free pages themselves (saves 1.0 MiB permanent RAM).
static mut REFCOUNT: [u32; MAX_PAGES] = [0; MAX_PAGES];
static mut ORDER_TAG: [u8; MAX_PAGES] = [0; MAX_PAGES];
/// Per-page clean bitmap (1 = already volatile-zeroed; 0 = needs zeroing before handing out).
static mut CLEAN_BITMAP: [u64; MAX_PAGES / 64] = [0; MAX_PAGES / 64];

#[inline]
fn links_ptr(ram_base: PhysAddr, idx: u32) -> *mut FreeLinks {
    let pa = ram_base + ((idx as u64) << PAGE_SHIFT);
    pa_to_va(pa) as *mut FreeLinks
}

#[inline]
unsafe fn set_clean(idx: usize) {
    CLEAN_BITMAP[idx >> 6] |= 1u64 << (idx & 63);
}

#[inline]
unsafe fn test_and_clear_clean(idx: usize) -> bool {
    let word = &mut CLEAN_BITMAP[idx >> 6];
    let mask = 1u64 << (idx & 63);
    let was_clean = (*word & mask) != 0;
    *word &= !mask;
    was_clean
}

#[inline]
fn list_push(state: &mut BuddyState, order: usize, idx: u32) {
    let head = state.heads[order];
    let ram_base = state.ram_base;
    unsafe {
        let lp = links_ptr(ram_base, idx);
        (*lp).prev = NONE;
        (*lp).next = head;
        if head != NONE {
            (*links_ptr(ram_base, head)).prev = idx;
        }
        ORDER_TAG[idx as usize] = order as u8;
    }
    state.heads[order] = idx;
}

#[inline]
fn list_pop(state: &mut BuddyState, order: usize) -> Option<u32> {
    let head = state.heads[order];
    if head == NONE {
        return None;
    }
    let ram_base = state.ram_base;
    unsafe {
        let lp = links_ptr(ram_base, head);
        let next = (*lp).next;
        // Scrub the 8 intrusive link bytes so clean pages remain 100% zeroed.
        (lp as *mut u64).write_volatile(0);
        state.heads[order] = next;
        if next != NONE {
            (*links_ptr(ram_base, next)).prev = NONE;
        }
        ORDER_TAG[head as usize] = TAG_ALLOCATED;
    }
    Some(head)
}

#[inline]
fn list_remove(state: &mut BuddyState, order: usize, idx: u32) {
    let ram_base = state.ram_base;
    unsafe {
        let lp = links_ptr(ram_base, idx);
        let prev = (*lp).prev;
        let next = (*lp).next;
        // Scrub the 8 intrusive link bytes before coalescing so clean buddies stay 100% zeroed.
        (lp as *mut u64).write_volatile(0);
        if prev != NONE {
            (*links_ptr(ram_base, prev)).next = next;
        } else {
            state.heads[order] = next;
        }
        if next != NONE {
            (*links_ptr(ram_base, next)).prev = prev;
        }
        ORDER_TAG[idx as usize] = TAG_ALLOCATED;
    }
}

fn free_block_locked(state: &mut BuddyState, mut idx: usize, mut order: usize) {
    let count = 1usize << order;
    if idx + count > state.total_pages {
        return;
    }
    state.free_pages += count;

    while order < MAX_ORDER {
        let buddy = idx ^ (1usize << order);
        if buddy + (1usize << order) > state.total_pages {
            break;
        }
        let buddy_tag = unsafe { ORDER_TAG[buddy] };
        if buddy_tag != order as u8 {
            break;
        }
        list_remove(state, order, buddy as u32);
        idx = idx.min(buddy);
        order += 1;
    }
    list_push(state, order, idx as u32);
}

fn pop_and_split_locked(state: &mut BuddyState, order: usize) -> Option<usize> {
    if !state.initialized || order > MAX_ORDER {
        return None;
    }
    let mut k = order;
    while k <= MAX_ORDER && state.heads[k] == NONE {
        k += 1;
    }
    if k > MAX_ORDER {
        return None;
    }
    let idx = list_pop(state, k)? as usize;
    while k > order {
        k -= 1;
        let right = idx + (1usize << k);
        list_push(state, k, right as u32);
    }
    let count = 1usize << order;
    state.free_pages -= count;
    Some(idx)
}

/// Initialize the physical frame allocator over `[ram_base, ram_base + ram_size)`,
/// excluding all `[start, end)` ranges in `reserved` (DTB, kernel image, initrd).
pub fn init(ram_base: u64, ram_size: u64, reserved: &[(u64, u64)]) {
    let mut state = BUDDY.lock();
    let aligned_base = align_up(ram_base, PAGE_SIZE as u64);
    let end = align_down(ram_base.saturating_add(ram_size), PAGE_SIZE as u64);
    let total = (((end.saturating_sub(aligned_base)) >> PAGE_SHIFT) as usize).min(MAX_PAGES);

    state.ram_base = aligned_base;
    state.total_pages = total;
    state.managed_pages = total;
    state.free_pages = 0;
    state.heads = [NONE; MAX_ORDER + 1];

    unsafe {
        for i in 0..total {
            REFCOUNT[i] = 1; // Reserved until released below.
            ORDER_TAG[i] = TAG_ALLOCATED;
        }
    }

    // Push maximal aligned power-of-two blocks for each contiguous non-reserved run.
    // CLEAN_BITMAP starts zeroed in .bss, so each page is zeroed on first allocation
    // (outside BUDDY.lock()) and thereafter kept clean by scrub-on-free.
    let is_page_reserved = |idx: usize| -> bool {
        let pa = aligned_base + ((idx as u64) << PAGE_SHIFT);
        let pa_end = pa + PAGE_SIZE as u64;
        reserved.iter().any(|&(rs, re)| {
            rs < re
                && pa < align_up(re, PAGE_SIZE as u64)
                && pa_end > align_down(rs, PAGE_SIZE as u64)
        })
    };

    let mut idx = 0usize;
    while idx < total {
        if is_page_reserved(idx) {
            idx += 1;
            continue;
        }
        let run_start = idx;
        while idx < total && !is_page_reserved(idx) {
            idx += 1;
        }
        let run_end = idx;
        let mut cur = run_start;
        while cur < run_end {
            let mut order = 0usize;
            while order < MAX_ORDER {
                let next_count = 1usize << (order + 1);
                if (cur & (next_count - 1)) == 0 && cur + next_count <= run_end {
                    order += 1;
                } else {
                    break;
                }
            }
            let count = 1usize << order;
            unsafe {
                for i in 0..count {
                    REFCOUNT[cur + i] = 0;
                }
            }
            free_block_locked(&mut state, cur, order);
            cur += count;
        }
    }

    state.initialized = true;
}

/// Allocate a single zeroed 4 KiB physical frame (refcount = 1).
pub fn alloc_frame() -> Option<PhysAddr> {
    let (pa, was_clean) = {
        let mut state = BUDDY.lock();
        let idx = pop_and_split_locked(&mut state, 0)?;
        let clean = unsafe {
            REFCOUNT[idx] = 1;
            test_and_clear_clean(idx)
        };
        (state.ram_base + ((idx as u64) << PAGE_SHIFT), clean)
    };
    if !was_clean {
        zero_volatile(pa_to_va(pa) as *mut u8, PAGE_SIZE);
    }
    Some(pa)
}

/// Allocate `2^order` contiguous zeroed 4 KiB physical frames, zeroing ONLY dirty pages.
pub fn alloc_order(order: usize) -> Option<PhysAddr> {
    if order == 0 {
        return alloc_frame();
    }
    if order > MAX_ORDER {
        return None;
    }
    let count = 1usize << order;
    // 32 * 64 = 2048 bits covers `1 << MAX_ORDER` (8 MiB).
    let mut dirty_bits = [0u64; 32];
    let (pa, any_dirty) = {
        let mut state = BUDDY.lock();
        let idx = pop_and_split_locked(&mut state, order)?;
        let mut dirty = false;
        unsafe {
            for i in 0..count {
                REFCOUNT[idx + i] = 1;
                if !test_and_clear_clean(idx + i) {
                    dirty_bits[i >> 6] |= 1u64 << (i & 63);
                    dirty = true;
                }
            }
        }
        (state.ram_base + ((idx as u64) << PAGE_SHIFT), dirty)
    };
    if any_dirty {
        // Zero contiguous dirty runs outside BUDDY.lock() so IRQs are never masked.
        let mut i = 0usize;
        while i < count {
            if (dirty_bits[i >> 6] & (1u64 << (i & 63))) == 0 {
                i += 1;
                continue;
            }
            let start = i;
            while i < count && (dirty_bits[i >> 6] & (1u64 << (i & 63))) != 0 {
                i += 1;
            }
            let run_pa = pa + ((start as u64) << PAGE_SHIFT);
            zero_volatile(pa_to_va(run_pa) as *mut u8, (i - start) * PAGE_SIZE);
        }
    }
    Some(pa)
}

/// Free `2^order` contiguous frames previously allocated with `alloc_order` (volatile-scrubbed).
pub fn free_order(pa: PhysAddr, order: usize) {
    if order > MAX_ORDER {
        return;
    }
    let count = 1usize << order;
    let idx = {
        let state = BUDDY.lock();
        if !state.initialized || pa < state.ram_base || (pa & (PAGE_SIZE as u64 - 1)) != 0 {
            return;
        }
        let idx = ((pa - state.ram_base) >> PAGE_SHIFT) as usize;
        // Enforce buddy-order alignment and range bounds before mutating metadata.
        if (idx & (count - 1)) != 0 || idx + count > state.total_pages {
            return;
        }
        unsafe {
            for i in 0..count {
                if REFCOUNT[idx + i] == 0 {
                    return;
                }
            }
            for i in 0..count {
                REFCOUNT[idx + i] = 0;
            }
        }
        idx
    };
    // Scrub OUTSIDE BUDDY.lock() while block is detached (REFCOUNT == 0, ORDER_TAG == TAG_ALLOCATED).
    zero_volatile(pa_to_va(pa) as *mut u8, count * PAGE_SIZE);
    let mut state = BUDDY.lock();
    unsafe {
        for i in 0..count {
            set_clean(idx + i);
        }
    }
    free_block_locked(&mut state, idx, order);
}

/// Decrement reference count of a 4 KiB frame; when it reaches 0, volatile-zero
/// the page outside `BUDDY.lock()` and return it to the buddy allocator.
pub fn free_frame(pa: PhysAddr) {
    let idx = {
        let state = BUDDY.lock();
        if !state.initialized || pa < state.ram_base || (pa & (PAGE_SIZE as u64 - 1)) != 0 {
            return;
        }
        let idx = ((pa - state.ram_base) >> PAGE_SHIFT) as usize;
        if idx >= state.total_pages {
            return;
        }
        unsafe {
            if REFCOUNT[idx] == 0 {
                return;
            }
            REFCOUNT[idx] -= 1;
            if REFCOUNT[idx] > 0 {
                return;
            }
        }
        idx
    };
    // Scrub OUTSIDE BUDDY.lock() while frame is detached from buddy lists.
    zero_volatile(pa_to_va(pa) as *mut u8, PAGE_SIZE);
    let mut state = BUDDY.lock();
    unsafe {
        set_clean(idx);
    }
    free_block_locked(&mut state, idx, 0);
}

/// Batch-free multiple 4 KiB physical frames with only 2 `BUDDY.lock()` cycles per 64 frames.
/// Every detached frame is volatile-scrubbed outside `BUDDY.lock()`.
/// Returns the number of frames whose reference count actually reached 0 and were freed.
pub fn free_frames_batch_count(pas: &[PhysAddr]) -> usize {
    if pas.is_empty() {
        return 0;
    }
    let mut total_freed = 0usize;
    for chunk in pas.chunks(64) {
        let mut detached = [(0u64, 0usize); 64];
        let mut count = 0usize;
        {
            let state = BUDDY.lock();
            if !state.initialized {
                return total_freed;
            }
            for &pa in chunk {
                if pa < state.ram_base || (pa & (PAGE_SIZE as u64 - 1)) != 0 {
                    continue;
                }
                let idx = ((pa - state.ram_base) >> PAGE_SHIFT) as usize;
                if idx >= state.total_pages {
                    continue;
                }
                unsafe {
                    if REFCOUNT[idx] == 0 {
                        continue;
                    }
                    REFCOUNT[idx] -= 1;
                    if REFCOUNT[idx] == 0 {
                        detached[count] = (pa, idx);
                        count += 1;
                    }
                }
            }
        }
        if count == 0 {
            continue;
        }
        total_freed += count;
        for &(pa, _) in &detached[..count] {
            zero_volatile(pa_to_va(pa) as *mut u8, PAGE_SIZE);
        }
        let mut state = BUDDY.lock();
        for &(_, idx) in &detached[..count] {
            unsafe {
                set_clean(idx);
            }
            free_block_locked(&mut state, idx, 0);
        }
    }
    total_freed
}

/// Batch-free multiple 4 KiB physical frames with only 2 `BUDDY.lock()` cycles per 64 frames.
/// Every detached frame is volatile-scrubbed outside `BUDDY.lock()`.
pub fn free_frames_batch(pas: &[PhysAddr]) {
    let _ = free_frames_batch_count(pas);
}

/// Increment reference count of a physical frame (for COW `fork` / shared `mmap`).
pub fn ref_inc(pa: PhysAddr) {
    let state = BUDDY.lock();
    if !state.initialized || pa < state.ram_base {
        return;
    }
    let idx = ((pa - state.ram_base) >> PAGE_SHIFT) as usize;
    if idx < state.total_pages {
        unsafe {
            REFCOUNT[idx] = REFCOUNT[idx]
                .checked_add(1)
                .expect("frame refcount overflow");
        }
    }
}

/// Batch-increment reference counts of physical frames in a single `BUDDY.lock()` cycle.
pub fn ref_inc_batch(pas: &[PhysAddr]) {
    if pas.is_empty() {
        return;
    }
    let state = BUDDY.lock();
    if !state.initialized {
        return;
    }
    for &pa in pas {
        if pa < state.ram_base {
            continue;
        }
        let idx = ((pa - state.ram_base) >> PAGE_SHIFT) as usize;
        if idx < state.total_pages {
            unsafe {
                REFCOUNT[idx] = REFCOUNT[idx]
                    .checked_add(1)
                    .expect("frame refcount overflow");
            }
        }
    }
}

/// Current reference count of a physical frame.
pub fn ref_count(pa: PhysAddr) -> u32 {
    let state = BUDDY.lock();
    if !state.initialized || pa < state.ram_base {
        return 0;
    }
    let idx = ((pa - state.ram_base) >> PAGE_SHIFT) as usize;
    if idx < state.total_pages {
        unsafe { REFCOUNT[idx] }
    } else {
        0
    }
}

#[inline]
fn pages_to_order(count: usize) -> usize {
    if count <= 1 {
        return 0;
    }
    let mut order = 0usize;
    let mut n = 1usize;
    while n < count && order < MAX_ORDER {
        n <<= 1;
        order += 1;
    }
    order
}

/// Allocate `count` physically contiguous zeroed pages for DMA (virtio rings, `ramfb`).
pub fn alloc_dma_pages(count: usize) -> Option<DmaBuf> {
    if count == 0 {
        return None;
    }
    let order = pages_to_order(count);
    if (1usize << order) < count {
        return None;
    }
    let phys = alloc_order(order)?;
    Some(DmaBuf {
        phys,
        virt: pa_to_va(phys),
        len: count * PAGE_SIZE,
    })
}

/// Volatile-scrub and release a DMA buffer allocated with `alloc_dma_pages`.
pub fn free_dma_pages(buf: DmaBuf) {
    if buf.phys == 0 || buf.len == 0 {
        return;
    }
    let count = (buf.len + PAGE_SIZE - 1) / PAGE_SIZE;
    let order = pages_to_order(count);
    free_order(buf.phys, order);
}

/// Volatile-scrub and return initrd physical pages back to the buddy allocator after unpacking.
pub fn free_initrd_pages(start: u64, end: u64) {
    if start == 0 || end <= start {
        return;
    }
    let mut pa = align_down(start, PAGE_SIZE as u64);
    let pa_end = align_up(end, PAGE_SIZE as u64);
    let mut batch = [0u64; 64];
    let mut n = 0usize;
    while pa < pa_end {
        batch[n] = pa;
        n += 1;
        pa += PAGE_SIZE as u64;
        if n == batch.len() {
            free_frames_batch(&batch[..n]);
            n = 0;
        }
    }
    if n > 0 {
        free_frames_batch(&batch[..n]);
    }
}

/// Returns `(total_bytes, free_bytes)` of managed physical RAM.
pub fn stats() -> (usize, usize) {
    let state = BUDDY.lock();
    (
        state.managed_pages * PAGE_SIZE,
        state.free_pages * PAGE_SIZE,
    )
}
