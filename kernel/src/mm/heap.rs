//! Zero-dependency kernel `GlobalAlloc`: power-of-two slab allocator (`16..=2048` B)
//! backed by `mm::frame`, delegating larger allocations directly to buddy orders.
//! Privacy invariant: volatile-zeroes every freed object before recycling.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

use crate::mm::frame;
use crate::sync::{pa_to_va, va_to_pa, zero_volatile, IrqSpinLock, PAGE_SIZE};

const MIN_SHIFT: u32 = 4; // 16 bytes
const MAX_SHIFT: u32 = 11; // 2048 bytes
const NUM_CLASSES: usize = (MAX_SHIFT - MIN_SHIFT + 1) as usize; // 8 classes

struct SlabHeap {
    free: [usize; NUM_CLASSES],
    free_count: [usize; NUM_CLASSES],
    reclaim_at: [usize; NUM_CLASSES],
}

#[inline]
const fn objs_per_page(class: usize) -> usize {
    PAGE_SIZE >> (class as u32 + MIN_SHIFT)
}

impl SlabHeap {
    const fn new() -> Self {
        Self {
            free: [0; NUM_CLASSES],
            free_count: [0; NUM_CLASSES],
            reclaim_at: [0; NUM_CLASSES],
        }
    }

    #[inline]
    fn pop_slab(&mut self, class: usize) -> Option<*mut u8> {
        let ptr = self.free[class];
        if ptr == 0 {
            return None;
        }
        let next = unsafe { (ptr as *const usize).read() };
        self.free[class] = next;
        self.free_count[class] = self.free_count[class].saturating_sub(1);
        let base_thresh = objs_per_page(class) * 4;
        if self.reclaim_at[class] > base_thresh && self.free_count[class] * 2 < self.reclaim_at[class]
        {
            self.reclaim_at[class] = (self.free_count[class] + base_thresh).max(base_thresh);
        }
        Some(ptr as *mut u8)
    }

    #[inline]
    fn push_chain(&mut self, class: usize, head: usize, tail: usize, added: usize) {
        unsafe {
            (tail as *mut usize).write(self.free[class]);
        }
        self.free[class] = head;
        self.free_count[class] += added;
    }

    #[inline]
    fn push_slab(&mut self, class: usize, ptr: *mut u8) -> ([u64; 8], usize) {
        let addr = ptr as usize;
        unsafe {
            (addr as *mut usize).write(self.free[class]);
        }
        self.free[class] = addr;
        self.free_count[class] += 1;

        let opp = objs_per_page(class);
        let base_thresh = opp * 4;
        let thresh = self.reclaim_at[class].max(base_thresh);
        if self.free_count[class] < thresh {
            return ([0u64; 8], 0);
        }
        self.reclaim_full_pages(class, opp)
    }

    /// Scan free list for completely empty 4 KiB slab pages, unlink all their objects
    /// atomically under `HEAP.lock()`, and return their physical addresses for freeing
    /// outside `HEAP.lock()`.
    #[cold]
    #[inline(never)]
    fn reclaim_full_pages(&mut self, class: usize, opp: usize) -> ([u64; 8], usize) {
        let mut page_counts: [(usize, u16); 64] = [(0, 0); 64];
        let mut tracked = 0usize;
        let mut cur = self.free[class];
        let max_scan = opp.saturating_mul(24).min(512);
        let mut scanned = 0usize;
        while cur != 0 && scanned < max_scan {
            let page_va = cur & !(PAGE_SIZE - 1);
            let mut found = false;
            for entry in &mut page_counts[..tracked] {
                if entry.0 == page_va {
                    entry.1 = entry.1.saturating_add(1);
                    found = true;
                    break;
                }
            }
            if !found && tracked < page_counts.len() {
                page_counts[tracked] = (page_va, 1);
                tracked += 1;
            }
            cur = unsafe { (cur as *const usize).read() };
            scanned += 1;
        }

        // Collect completely free pages (keeping at least 1 warm page cached when possible).
        let mut reclaim_vas = [0usize; 8];
        let mut reclaim_pas = [0u64; 8];
        let mut full_seen = 0usize;
        let mut reclaim_cnt = 0usize;
        for &(page_va, cnt) in &page_counts[..tracked] {
            if cnt as usize == opp {
                full_seen += 1;
                if full_seen > 1 && reclaim_cnt < reclaim_vas.len() {
                    reclaim_vas[reclaim_cnt] = page_va;
                    reclaim_pas[reclaim_cnt] = va_to_pa(page_va as u64);
                    reclaim_cnt += 1;
                }
            }
        }

        if reclaim_cnt == 0 {
            self.reclaim_at[class] = self.free_count[class] + opp * 4;
            return (reclaim_pas, 0);
        }

        // Unlink every object belonging to any reclaimed page in one pass.
        let mut prev: usize = 0;
        let mut node = self.free[class];
        while node != 0 {
            let next = unsafe { (node as *const usize).read() };
            let page_va = node & !(PAGE_SIZE - 1);
            let mut drop_it = false;
            for &rv in &reclaim_vas[..reclaim_cnt] {
                if page_va == rv {
                    drop_it = true;
                    break;
                }
            }
            if drop_it {
                if prev == 0 {
                    self.free[class] = next;
                } else {
                    unsafe { (prev as *mut usize).write(next) };
                }
                self.free_count[class] = self.free_count[class].saturating_sub(1);
            } else {
                prev = node;
            }
            node = next;
        }

        self.reclaim_at[class] = (self.free_count[class] + opp * 2).max(opp * 4);
        (reclaim_pas, reclaim_cnt)
    }
}

static HEAP: IrqSpinLock<SlabHeap> = IrqSpinLock::new(SlabHeap::new());

#[inline]
fn class_for(layout: &Layout) -> Option<usize> {
    let n = layout.size().max(layout.align()).max(1 << MIN_SHIFT);
    if n > (1 << MAX_SHIFT) {
        return None;
    }
    Some((n.next_power_of_two().trailing_zeros() - MIN_SHIFT) as usize)
}

#[inline]
fn large_order(layout: &Layout) -> Option<usize> {
    let size = layout.size().max(layout.align());
    let pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    let mut order = 0usize;
    let mut n = 1usize;
    while n < pages && order < frame::MAX_ORDER {
        n <<= 1;
        order += 1;
    }
    if n < pages {
        return None;
    }
    Some(order)
}

pub struct KernelHeap;

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        if let Some(c) = class_for(&layout) {
            if let Some(ptr) = HEAP.lock().pop_slab(c) {
                // Clear intrusive next pointer outside HEAP.lock().
                (ptr as *mut usize).write(0);
                return ptr;
            }
            // Refill outside HEAP.lock() (never nest HEAP -> BUDDY).
            let Some(pa) = frame::alloc_frame() else {
                return null_mut();
            };
            let size = 1usize << (c as u32 + MIN_SHIFT);
            let base = pa_to_va(pa) as usize;
            let count = PAGE_SIZE / size; // >= 2 since max slab size is 2048 B
            // Reserve slot 0 for caller (already zeroed); link slots 1..count outside lock.
            let sub_head = base + size;
            let sub_tail = base + (count - 1) * size;
            for i in 1..(count - 1) {
                let obj = base + i * size;
                (obj as *mut usize).write(obj + size);
            }
            HEAP.lock().push_chain(c, sub_head, sub_tail, count - 1);
            base as *mut u8
        } else {
            let Some(order) = large_order(&layout) else {
                return null_mut();
            };
            match frame::alloc_order(order) {
                Some(pa) => pa_to_va(pa) as *mut u8,
                None => null_mut(),
            }
        }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // Every path in `alloc()` already guarantees zeroed memory (scrub-on-dealloc +
        // link-word clear on slab pop; zeroed frames from `mm::frame` on refill/large).
        self.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        if let Some(c) = class_for(&layout) {
            let size = 1usize << (c as u32 + MIN_SHIFT);
            // Volatile-scrub OUTSIDE HEAP.lock().
            zero_volatile(ptr, size);
            let (reclaim_pas, reclaim_cnt) = HEAP.lock().push_slab(c, ptr);
            if reclaim_cnt > 0 {
                // Return completely free 4 KiB slab pages to mm::frame OUTSIDE HEAP.lock().
                frame::free_frames_batch(&reclaim_pas[..reclaim_cnt]);
            }
        } else if let Some(order) = large_order(&layout) {
            frame::free_order(va_to_pa(ptr as u64), order);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size == 0 {
            self.dealloc(ptr, layout);
            return layout.align() as *mut u8;
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return null_mut();
        };
        let old_class = class_for(&layout);
        let new_class = class_for(&new_layout);
        if old_class.is_some() && old_class == new_class {
            if new_size < layout.size() {
                zero_volatile(ptr.add(new_size), layout.size() - new_size);
            }
            return ptr;
        }
        if old_class.is_none() && new_class.is_none() {
            let old_order = large_order(&layout);
            let new_order = large_order(&new_layout);
            if old_order.is_some() && old_order == new_order {
                if new_size < layout.size() {
                    zero_volatile(ptr.add(new_size), layout.size() - new_size);
                }
                return ptr;
            }
        }
        let new_ptr = self.alloc(new_layout);
        if !new_ptr.is_null() {
            core::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
            self.dealloc(ptr, layout);
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL_ALLOC: KernelHeap = KernelHeap;

/// No-op hook (slab pulls frames lazily from `mm::frame` once `mm::frame::init` has run).
pub fn init() {}
