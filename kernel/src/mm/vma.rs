//! Per-process virtual address space (`AddressSpace`), VMAs, strict PaX-style W^X,
//! Copy-on-Write fault handling, guard-paged stack growth, `brk`, `mmap`, `munmap`, `mprotect`.

use alloc::vec::Vec;

use crate::arch::mmu::{
    self, UserPageTable, PTE_SW_COW, USER_DEV_RW, USER_RO, USER_RW, USER_RX,
};
use crate::errno::{KResult, EACCES, EINVAL, ENOEXEC, ENOMEM};
use crate::mm::frame;
use crate::proc::signal::SIGRETURN_TRAMPOLINE_VA;
use crate::sec::SecurityContext;
use crate::sync::{
    align_down, checked_align_up, pa_to_va, MMAP_MIN_ADDR, PAGE_SIZE, USER_END,
};
use crate::vfs::types::{MmapBacking, MmapTarget};

// Linux mmap/mprotect protection flags
pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const PROT_VALID_MASK: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

// Linux mmap flags
pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;

/// Strict upper bound for user `mmap`/`munmap`/`mprotect` so userspace can never
/// clobber or leak the W^X `rt_sigreturn` trampoline at `SIGRETURN_TRAMPOLINE_VA`.
pub const USER_MMAP_END: u64 = SIGRETURN_TRAMPOLINE_VA;

/// Default top-down mmap region ceiling (ASLR-randomized downward on creation).
const MMAP_TOP_DEFAULT: u64 = 0x0000_007E_0000_0000;
/// Default user stack ceiling (ASLR-randomized downward on exec).
pub const USER_STACK_TOP_BASE: u64 = 0x0000_007F_FFE0_0000;
/// Initial mapped user stack size (128 KiB).
pub const USER_STACK_INIT: u64 = 128 * 1024;
/// Default soft RLIMIT_STACK (1 MiB) — leaves a clear unmapped guard page below stack_min.
pub const DEFAULT_STACK_LIMIT: u64 = 1024 * 1024;
/// Hard RLIMIT_STACK (8 MiB).
pub const MAX_STACK_LIMIT: u64 = 8 * 1024 * 1024;
/// Maximum cumulative virtual address space allowed for lazy `PROT_NONE` reservations (256 MiB).
const MAX_LAZY_RESERVE: u64 = 256 * 1024 * 1024;

/// Read-only device/borrowed page PTE attributes (Normal Non-Cacheable, never WBWA-aliased).
const USER_DEV_RO: u64 = mmu::PTE_AF
    | mmu::PTE_SH_INNER
    | mmu::PTE_ATTR_NORMAL_NC
    | mmu::PTE_NG
    | mmu::PTE_AP_EL0
    | mmu::PTE_AP_RO
    | mmu::PTE_PXN
    | mmu::PTE_UXN
    | mmu::PTE_SW_DEVICE;

/// Batch-free physical frames whose bit 0 tags `PTE_SW_TMPFS` (`memfd`-charged) pages,
/// crediting `TMPFS_BYTES` strictly for tagged frames whose refcount drops to 0.
fn free_tagged_frames(pas: &mut [u64], any_tmpfs: bool) {
    if pas.is_empty() {
        return;
    }
    if !any_tmpfs {
        frame::free_frames_batch(pas);
        return;
    }
    let mut split = 0usize;
    for i in 0..pas.len() {
        if (pas[i] & 1) == 0 {
            pas.swap(i, split);
            split += 1;
        }
    }
    for pa in &mut pas[split..] {
        *pa &= !1u64;
    }
    if split > 0 {
        frame::free_frames_batch(&pas[..split]);
    }
    if split < pas.len() {
        let freed = frame::free_frames_batch_count(&pas[split..]);
        if freed > 0 {
            crate::fs::tmpfs::credit_freed_pages(freed);
        }
    }
}

#[derive(Clone, Debug)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    pub flags: u32,
    /// PaX W^X invariant: once a mapping has ever been writable, `mprotect` may never add `PROT_EXEC`.
    pub ever_writable: bool,
    /// Whether `mprotect` is permitted to add `PROT_WRITE` (`false` for read-only `MAP_SHARED` files/devices).
    pub may_write: bool,
    /// Whether `mprotect` is permitted to add `PROT_EXEC` (enforces Landlock `EXECUTE` & `MS_NOEXEC`).
    pub may_exec: bool,
    /// Unconditionally non-executable (anonymous, stack, heap, `/dev/fb0`, `memfd_create`, `MS_NOEXEC`).
    pub noexec: bool,
    /// True for borrowed device/framebuffer physical memory not owned by the frame allocator.
    pub is_device: bool,
    /// True for the bottom user stack VMA (eligible for downward guard-checked auto-growth).
    pub is_stack: bool,
    /// Caller's `sec.landlock.layer_count()` recorded when this VMA was mapped.
    /// Prevents later `mprotect(PROT_EXEC)` from bypassing newly stacked Landlock layers.
    pub landlock_layers: usize,
}

impl Vma {
    #[inline]
    pub fn contains(&self, va: u64) -> bool {
        va >= self.start && va < self.end
    }

    #[inline]
    fn can_merge_with(&self, next: &Vma) -> bool {
        self.end == next.start
            && self.prot == next.prot
            && self.flags == next.flags
            && self.ever_writable == next.ever_writable
            && self.may_write == next.may_write
            && self.may_exec == next.may_exec
            && self.noexec == next.noexec
            && self.is_device == next.is_device
            && self.is_stack == next.is_stack
            && self.landlock_layers == next.landlock_layers
    }
}

pub struct AddressSpace {
    pub pt: UserPageTable,
    pub vmas: Vec<Vma>,
    pub brk_start: u64,
    pub brk_cur: u64,
    pub mmap_top: u64,
    pub mmap_cursor: u64,
    pub stack_top: u64,
    pub stack_bottom: u64,
    pub stack_limit: u64,
}

#[inline]
fn prot_to_pte(prot: u32, is_device: bool, is_shared: bool) -> u64 {
    let shared_bit = if is_shared && !is_device {
        mmu::PTE_SW_SHARED
    } else {
        0
    };
    if (prot & PROT_VALID_MASK) == PROT_NONE {
        let base = if is_device {
            USER_DEV_RO
        } else {
            USER_RO | shared_bit
        };
        return base & !mmu::PTE_AP_EL0;
    }
    if is_device {
        return if (prot & PROT_WRITE) != 0 {
            USER_DEV_RW
        } else {
            USER_DEV_RO
        };
    }
    let base = match (prot & PROT_WRITE != 0, prot & PROT_EXEC != 0) {
        (true, false) => USER_RW,
        (false, true) => USER_RX,
        (false, false) => USER_RO,
        (true, true) => USER_RW, // Never reachable: W^X rejects W|X before calling this.
    };
    base | shared_bit
}

impl AddressSpace {
    pub fn new() -> KResult<Self> {
        let pt = UserPageTable::new()?;
        // Randomize mmap base downward by up to 256 MiB (page-aligned).
        let rand_pages = (crate::sec::rng::next_u64() & 0xFFFF) * PAGE_SIZE as u64;
        let mmap_top = MMAP_TOP_DEFAULT - rand_pages;
        Ok(Self {
            pt,
            vmas: Vec::new(),
            brk_start: 0x0000_0040_0000_0000,
            brk_cur: 0x0000_0040_0000_0000,
            mmap_top,
            mmap_cursor: mmap_top,
            stack_top: USER_STACK_TOP_BASE,
            stack_bottom: USER_STACK_TOP_BASE,
            stack_limit: DEFAULT_STACK_LIMIT,
        })
    }

    pub fn activate(&self) {
        self.pt.activate();
    }

    pub fn vm_rss_bytes(&self) -> usize {
        self.pt.mapped_pages * PAGE_SIZE
    }

    #[inline]
    pub fn vm_size_bytes(&self) -> u64 {
        let mut total = 0u64;
        for v in &self.vmas {
            total = total.saturating_add(v.end.saturating_sub(v.start));
        }
        total
    }

    fn overlap_bytes(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let mut bytes = 0u64;
        let idx = self.vmas.partition_point(|v| v.end <= start);
        for v in &self.vmas[idx..] {
            if v.start >= end {
                break;
            }
            let s = v.start.max(start);
            let e = v.end.min(end);
            bytes = bytes.saturating_add(e.saturating_sub(s));
        }
        bytes
    }

    /// Insert `vma` in sorted order, coalescing in place with compatible adjacent VMAs.
    pub fn insert_vma(&mut self, vma: Vma) {
        let idx = self.vmas.partition_point(|v| v.start < vma.start);
        if idx > 0 && self.vmas[idx - 1].can_merge_with(&vma) {
            self.vmas[idx - 1].end = vma.end;
            if idx < self.vmas.len() && self.vmas[idx - 1].can_merge_with(&self.vmas[idx]) {
                let right_end = self.vmas[idx].end;
                self.vmas[idx - 1].end = right_end;
                self.vmas.remove(idx);
            }
            return;
        }
        if idx < self.vmas.len() && vma.can_merge_with(&self.vmas[idx]) {
            self.vmas[idx].start = vma.start;
            return;
        }
        self.vmas.insert(idx, vma);
    }

    fn coalesce_from(&mut self, start_idx: usize, end_va: u64) {
        let mut i = start_idx.saturating_sub(1);
        while i + 1 < self.vmas.len() {
            if self.vmas[i].start > end_va {
                break;
            }
            if self.vmas[i].can_merge_with(&self.vmas[i + 1]) {
                let right_end = self.vmas[i + 1].end;
                self.vmas[i].end = right_end;
                self.vmas.remove(i + 1);
            } else {
                i += 1;
            }
        }
    }

    #[inline]
    fn find_vma(&self, va: u64) -> Option<&Vma> {
        let idx = self.vmas.partition_point(|v| v.end <= va);
        self.vmas.get(idx).filter(|v| v.start <= va)
    }

    /// Map an ELF `PT_LOAD` segment (supports non-page-aligned `vaddr` as in static PIE binaries).
    /// Enforces strict W^X: rejects `PROT_WRITE | PROT_EXEC` with `-ENOEXEC`.
    /// Preserves merged boundary-page VMA permissions when two segments share a 4 KiB page.
    pub fn map_elf_segment(
        &mut self,
        vaddr: u64,
        memsz: u64,
        file_bytes: &[u8],
        prot: u32,
    ) -> KResult<()> {
        if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
            return Err(ENOEXEC);
        }
        if memsz == 0 {
            return Ok(());
        }
        let page_start = align_down(vaddr, PAGE_SIZE as u64);
        let page_end =
            checked_align_up(vaddr.checked_add(memsz).ok_or(ENOEXEC)?, PAGE_SIZE as u64)
                .ok_or(ENOEXEC)?;
        if page_start < MMAP_MIN_ADDR || page_end > USER_MMAP_END {
            return Err(ENOEXEC);
        }

        let attrs = prot_to_pte(prot, false, false);
        let mut page = page_start;
        let mut any_mapped_new = false;
        let mut run_start = page_start;
        let mut run_prot: Option<u32> = None;

        while page < page_end {
            let (pa, page_prot) = if let Some(existing) = self.pt.read_pte(page) {
                // Two adjacent ELF segments can share a boundary page if they have compatible W^X perms.
                let ex_pa = existing & mmu::PTE_ADDR_MASK;
                let ex_w = (existing & mmu::PTE_AP_RO) == 0;
                let ex_x = (existing & mmu::PTE_UXN) == 0;
                let new_w = (prot & PROT_WRITE) != 0;
                let new_x = (prot & PROT_EXEC) != 0;
                if (ex_w || new_w) && (ex_x || new_x) {
                    return Err(ENOEXEC);
                }
                let merged_prot = if ex_w || new_w {
                    PROT_READ | PROT_WRITE
                } else if ex_x || new_x {
                    PROT_READ | PROT_EXEC
                } else {
                    PROT_READ
                };
                self.pt
                    .update_pte_attrs(page, prot_to_pte(merged_prot, false, false));
                (ex_pa, merged_prot)
            } else {
                let pa = frame::alloc_frame().ok_or(ENOMEM)?;
                if let Err(e) = self.pt.map_page_no_flush(page, pa, attrs) {
                    frame::free_frame(pa);
                    return Err(e);
                }
                any_mapped_new = true;
                (pa, prot)
            };

            // Copy overlapping portion of `file_bytes` into this page.
            let seg_end_file = vaddr + file_bytes.len() as u64;
            let copy_start = page.max(vaddr);
            let copy_end = (page + PAGE_SIZE as u64).min(seg_end_file);
            if copy_start < copy_end {
                let dst_off = (copy_start - page) as usize;
                let src_off = (copy_start - vaddr) as usize;
                let len = (copy_end - copy_start) as usize;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        file_bytes.as_ptr().add(src_off),
                        (pa_to_va(pa) as *mut u8).add(dst_off),
                        len,
                    );
                }
            }

            // Emit VMA sub-runs whenever effective merged page protection changes.
            match run_prot {
                None => {
                    run_start = page;
                    run_prot = Some(page_prot);
                }
                Some(rp) if rp != page_prot => {
                    self.remove_vma_range(run_start, page);
                    self.insert_vma(Vma {
                        start: run_start,
                        end: page,
                        prot: rp,
                        flags: MAP_PRIVATE,
                        ever_writable: (rp & PROT_WRITE) != 0,
                        may_write: true,
                        may_exec: (rp & PROT_EXEC) != 0,
                        noexec: (rp & PROT_EXEC) == 0,
                        is_device: false,
                        is_stack: false,
                        landlock_layers: 0,
                    });
                    run_start = page;
                    run_prot = Some(page_prot);
                }
                _ => {}
            }
            page += PAGE_SIZE as u64;
        }
        if any_mapped_new {
            mmu::dsb_ishst();
        }
        if let Some(rp) = run_prot {
            self.remove_vma_range(run_start, page_end);
            self.insert_vma(Vma {
                start: run_start,
                end: page_end,
                prot: rp,
                flags: MAP_PRIVATE,
                ever_writable: (rp & PROT_WRITE) != 0,
                may_write: true,
                may_exec: (rp & PROT_EXEC) != 0,
                noexec: (rp & PROT_EXEC) == 0,
                is_device: false,
                is_stack: false,
                landlock_layers: 0,
            });
        }
        Ok(())
    }

    /// Map the initial user stack `[stack_top - init_size, stack_top)` as `USER_RW` (non-executable)
    /// with an unmapped guard zone below `stack_top - limit`.
    pub fn map_stack(&mut self, stack_top: u64, init_size: u64, limit: u64) -> KResult<()> {
        let top = align_down(stack_top, PAGE_SIZE as u64);
        let init_sz = checked_align_up(init_size, PAGE_SIZE as u64).ok_or(EINVAL)?;
        let bottom = top.checked_sub(init_sz).ok_or(EINVAL)?;
        if bottom < MMAP_MIN_ADDR + PAGE_SIZE as u64 || top > USER_MMAP_END {
            return Err(EINVAL);
        }
        let mut page = bottom;
        while page < top {
            let pa = frame::alloc_frame().ok_or(ENOMEM)?;
            if let Err(e) = self.pt.map_page_no_flush(page, pa, USER_RW) {
                frame::free_frame(pa);
                return Err(e);
            }
            page += PAGE_SIZE as u64;
        }
        mmu::dsb_ishst();
        self.stack_top = top;
        self.stack_bottom = bottom;
        self.stack_limit = limit.min(MAX_STACK_LIMIT).max(init_sz);
        self.insert_vma(Vma {
            start: bottom,
            end: top,
            prot: PROT_READ | PROT_WRITE,
            flags: MAP_PRIVATE | MAP_ANONYMOUS,
            ever_writable: true,
            may_write: true,
            may_exec: false,
            noexec: true,
            is_device: false,
            is_stack: true,
            landlock_layers: 0,
        });
        Ok(())
    }

    /// Configure initial `brk` start (with slight ASLR offset above the ELF end).
    pub fn init_brk(&mut self, base: u64) -> KResult<()> {
        let jitter = (crate::sec::rng::next_u64() & 0x3FF) * PAGE_SIZE as u64;
        let raw = base.checked_add(jitter).ok_or(ENOEXEC)?;
        let start = checked_align_up(raw, PAGE_SIZE as u64).ok_or(ENOEXEC)?;
        if start >= self.mmap_top {
            return Err(ENOEXEC);
        }
        self.brk_start = start;
        self.brk_cur = start;
        Ok(())
    }

    /// Linux `brk(new_brk)` semantics: returns current brk if `new_brk == 0` or invalid.
    pub fn set_brk(&mut self, new_brk: u64, rlim_as: u64) -> u64 {
        if new_brk == 0 || new_brk < self.brk_start {
            return self.brk_cur;
        }
        let Some(new_aligned) = checked_align_up(new_brk, PAGE_SIZE as u64) else {
            return self.brk_cur;
        };
        let Some(old_aligned) = checked_align_up(self.brk_cur, PAGE_SIZE as u64) else {
            return self.brk_cur;
        };
        // Rely on stack_floor and overlaps() rather than monotonic mmap_cursor.
        let stack_floor = self
            .stack_top
            .saturating_sub(self.stack_limit)
            .saturating_sub(PAGE_SIZE as u64);
        let ceiling = stack_floor.min(USER_MMAP_END);
        if new_aligned >= ceiling {
            return self.brk_cur;
        }

        if new_aligned > old_aligned {
            let delta = new_aligned - old_aligned;
            if self.vm_size_bytes().saturating_add(delta) > rlim_as {
                return self.brk_cur;
            }
            if delta > frame::stats().1 as u64 {
                return self.brk_cur;
            }
            // Ensure no existing VMA overlaps [old_aligned, new_aligned).
            if self.overlaps(old_aligned, new_aligned) {
                return self.brk_cur;
            }
            let mut page = old_aligned;
            while page < new_aligned {
                let Some(pa) = frame::alloc_frame() else {
                    self.rollback_mapped(old_aligned, page, false);
                    return self.brk_cur;
                };
                if self.pt.map_page_no_flush(page, pa, USER_RW).is_err() {
                    frame::free_frame(pa);
                    self.rollback_mapped(old_aligned, page, false);
                    return self.brk_cur;
                }
                page += PAGE_SIZE as u64;
            }
            mmu::dsb_ishst();
            // Extend existing heap VMA ONLY if its attributes still match default heap RW+noexec.
            let idx = self.vmas.partition_point(|v| v.end < old_aligned);
            if let Some(v) = self.vmas.get_mut(idx) {
                if v.end == old_aligned
                    && v.prot == (PROT_READ | PROT_WRITE)
                    && v.flags == (MAP_PRIVATE | MAP_ANONYMOUS)
                    && v.ever_writable
                    && v.may_write
                    && !v.may_exec
                    && v.noexec
                    && !v.is_device
                    && !v.is_stack
                    && v.landlock_layers == 0
                {
                    v.end = new_aligned;
                    self.brk_cur = new_brk;
                    return self.brk_cur;
                }
            }
            self.insert_vma(Vma {
                start: old_aligned,
                end: new_aligned,
                prot: PROT_READ | PROT_WRITE,
                flags: MAP_PRIVATE | MAP_ANONYMOUS,
                ever_writable: true,
                may_write: true,
                may_exec: false,
                noexec: true,
                is_device: false,
                is_stack: false,
                landlock_layers: 0,
            });
        } else if new_aligned < old_aligned {
            let _ = self.munmap(new_aligned, (old_aligned - new_aligned) as usize);
        }

        self.brk_cur = new_brk;
        self.brk_cur
    }

    fn rollback_mapped(&mut self, start: u64, end: u64, is_device: bool) {
        let mut batch = [0u64; 64];
        let mut count = 0usize;
        let mut any_tmpfs = false;
        let mut any_unmapped = false;
        let mut p = start;
        while let Some(mapped_va) = self.pt.next_mapped_va(p, end) {
            if let Some((fpa, dev, is_tmpfs)) = self.pt.unmap_page_no_flush(mapped_va) {
                any_unmapped = true;
                if !is_device && !dev {
                    if is_tmpfs {
                        any_tmpfs = true;
                        batch[count] = fpa | 1;
                    } else {
                        batch[count] = fpa;
                    }
                    count += 1;
                    if count == batch.len() {
                        self.pt.flush_tlb_range(start, 65);
                        free_tagged_frames(&mut batch[..count], any_tmpfs);
                        count = 0;
                        any_tmpfs = false;
                    }
                }
            }
            p = mapped_va + PAGE_SIZE as u64;
        }
        if any_unmapped {
            let num_pages = ((end - start) / PAGE_SIZE as u64) as usize;
            self.pt.flush_tlb_range(start, num_pages);
        }
        if count > 0 {
            free_tagged_frames(&mut batch[..count], any_tmpfs);
        }
    }

    #[inline]
    fn overlaps(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return false;
        }
        let idx = self.vmas.partition_point(|v| v.end <= start);
        self.vmas.get(idx).map_or(false, |v| v.start < end)
    }

    fn scan_free_down(&self, start_top: u64, floor: u64, len: u64) -> Option<u64> {
        let mut top = align_down(start_top, PAGE_SIZE as u64);
        let mut idx = self.vmas.partition_point(|v| v.start < top);
        loop {
            if top < floor.saturating_add(len) {
                return None;
            }
            let cand = top - len;
            while idx > 0 && self.vmas[idx - 1].start >= top {
                idx -= 1;
            }
            if idx > 0 && self.vmas[idx - 1].end > cand {
                top = align_down(
                    self.vmas[idx - 1].start.saturating_sub(PAGE_SIZE as u64),
                    PAGE_SIZE as u64,
                );
                idx -= 1;
            } else {
                return Some(cand);
            }
        }
    }

    fn find_free_region(&mut self, len: u64) -> KResult<u64> {
        let floor = checked_align_up(
            self.brk_cur.max(MMAP_MIN_ADDR + 0x10_0000),
            PAGE_SIZE as u64,
        )
        .ok_or(ENOMEM)?;
        // First scan downward from `mmap_cursor`; if exhausted, wrap once from `mmap_top`.
        let found = self
            .scan_free_down(self.mmap_cursor, floor, len)
            .or_else(|| self.scan_free_down(self.mmap_top, floor, len));
        let cand = found.ok_or(ENOMEM)?;
        self.mmap_cursor = cand.saturating_sub(PAGE_SIZE as u64);
        Ok(cand)
    }

    /// Map anonymous or file/device-backed memory with strict PaX W^X, LSM hook,
    /// `RLIMIT_AS`, and `USER_MMAP_END` enforcement.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap(
        &mut self,
        hint: u64,
        len: usize,
        prot: u32,
        flags: u32,
        backing: Option<MmapTarget>,
        may_write: bool,
        may_exec: bool,
        rlim_as: u64,
        sec: &SecurityContext,
    ) -> KResult<u64> {
        if len == 0 || (prot & !PROT_VALID_MASK) != 0 {
            return Err(EINVAL);
        }
        let is_anon = (flags & MAP_ANONYMOUS) != 0 || backing.is_none();
        let noexec = is_anon || backing.as_ref().map_or(true, |b| b.noexec);
        let eff_may_exec = may_exec && !noexec;
        let ever_writable = (prot & PROT_WRITE) != 0 || is_anon;

        // Stacked LSM W^X + noexec enforcement.
        crate::sec::lsm::hook_mmap_prot(sec, prot, ever_writable, !eff_may_exec)?;

        if (prot & PROT_WRITE) != 0 && !may_write {
            return Err(EACCES);
        }

        let aligned_len = checked_align_up(len as u64, PAGE_SIZE as u64).ok_or(EINVAL)?;
        let num_pages = (aligned_len / PAGE_SIZE as u64) as usize;

        // Validate backing bounds before mutating address space (e.g. MAP_FIXED munmap).
        if let Some(ref target) = backing {
            match &target.backing {
                MmapBacking::Device {
                    phys_base,
                    len: dev_len,
                } => {
                    if *dev_len < len || phys_base.checked_add(aligned_len).is_none() {
                        return Err(EINVAL);
                    }
                }
                MmapBacking::Pages(pages) => {
                    if pages.len() < num_pages {
                        return Err(EINVAL);
                    }
                }
            }
        }

        // Validate MAP_FIXED bounds and pre-check RLIMIT_AS + physical RAM BEFORE munmap/alloc.
        let fixed_overlap = if (flags & MAP_FIXED) != 0 {
            if (hint & (PAGE_SIZE as u64 - 1)) != 0 {
                return Err(EINVAL);
            }
            let end = hint.checked_add(aligned_len).ok_or(EINVAL)?;
            if hint < MMAP_MIN_ADDR || end > USER_MMAP_END {
                return Err(EINVAL);
            }
            self.overlap_bytes(hint, end)
        } else {
            0
        };

        let new_vm_bytes = self
            .vm_size_bytes()
            .saturating_sub(fixed_overlap)
            .checked_add(aligned_len)
            .ok_or(ENOMEM)?;
        if new_vm_bytes > rlim_as {
            return Err(ENOMEM);
        }

        let is_shared = (flags & MAP_SHARED) != 0;
        // Lazy PROT_NONE reservation applies strictly to MAP_PRIVATE | MAP_ANONYMOUS:
        // MAP_SHARED | MAP_ANONYMOUS allocates real shared frames so `fork()` shares them.
        let is_lazy_none = backing.is_none() && prot == PROT_NONE && !is_shared;

        // Pre-check available physical RAM (or cumulative lazy PROT_NONE cap).
        if is_lazy_none {
            let cur_none: u64 = self
                .vmas
                .iter()
                .filter(|v| v.prot == PROT_NONE && !v.is_device)
                .map(|v| v.end.saturating_sub(v.start))
                .fold(0u64, u64::saturating_add);
            if aligned_len > MAX_LAZY_RESERVE
                || cur_none
                    .saturating_sub(fixed_overlap)
                    .saturating_add(aligned_len)
                    > MAX_LAZY_RESERVE
            {
                return Err(ENOMEM);
            }
        } else if backing.is_none() {
            let free_bytes = frame::stats().1 as u64;
            if aligned_len > free_bytes.saturating_add(fixed_overlap) {
                return Err(ENOMEM);
            }
        }

        let addr = if (flags & MAP_FIXED) != 0 {
            self.munmap(hint, aligned_len as usize)?;
            hint
        } else if hint >= MMAP_MIN_ADDR
            && (hint & (PAGE_SIZE as u64 - 1)) == 0
            && hint
                .checked_add(aligned_len)
                .map_or(false, |e| e <= USER_MMAP_END)
            && !self.overlaps(hint, hint + aligned_len)
        {
            hint
        } else {
            self.find_free_region(aligned_len)?
        };

        let is_device = matches!(
            &backing,
            Some(MmapTarget {
                backing: MmapBacking::Device { .. },
                ..
            })
        );
        let pte_attrs = prot_to_pte(prot, is_device, is_shared);
        let mut any_existed = false;
        let mut mapped_any = false;

        match backing {
            Some(MmapTarget {
                backing: MmapBacking::Device { phys_base, .. },
                ..
            }) => {
                for i in 0..num_pages {
                    let off = (i as u64) * PAGE_SIZE as u64;
                    let pa = phys_base + off;
                    match self.pt.map_page_no_flush(addr + off, pa, pte_attrs) {
                        Ok(ex) => {
                            any_existed |= ex;
                            mapped_any = true;
                        }
                        Err(e) => {
                            self.rollback_mapped(addr, addr + off, true);
                            return Err(e);
                        }
                    }
                }
            }
            Some(MmapTarget {
                backing: MmapBacking::Pages(pages),
                ..
            }) => {
                // `FileOps::mmap_phys` already incremented refcounts atomically under its lock.
                // Take ownership from the RAII guard; any unmapped remainder is freed on error.
                let raw_pages = pages.take();
                // For private mappings of shared page lists (e.g. memfd MAP_PRIVATE),
                // map RO + COW so writes trigger COW instead of mutating the backing file.
                let page_attrs = if !is_shared {
                    if (prot & PROT_WRITE) != 0 {
                        USER_RO | PTE_SW_COW | mmu::PTE_SW_TMPFS
                    } else {
                        pte_attrs | PTE_SW_COW | mmu::PTE_SW_TMPFS
                    }
                } else {
                    pte_attrs | mmu::PTE_SW_TMPFS
                };
                for i in 0..num_pages {
                    let off = (i as u64) * PAGE_SIZE as u64;
                    let pa = raw_pages[i];
                    match self.pt.map_page_no_flush(addr + off, pa, page_attrs) {
                        Ok(ex) => {
                            any_existed |= ex;
                            mapped_any = true;
                        }
                        Err(e) => {
                            let freed = frame::free_frames_batch_count(&raw_pages[i..]);
                            if freed > 0 {
                                crate::fs::tmpfs::credit_freed_pages(freed);
                            }
                            self.rollback_mapped(addr, addr + off, false);
                            return Err(e);
                        }
                    }
                }
                if raw_pages.len() > num_pages {
                    let freed = frame::free_frames_batch_count(&raw_pages[num_pages..]);
                    if freed > 0 {
                        crate::fs::tmpfs::credit_freed_pages(freed);
                    }
                }
            }
            None => {
                // Skip eager physical RAM allocation strictly for MAP_PRIVATE PROT_NONE reservations;
                // frames are allocated on `mprotect` to a non-PROT_NONE protection.
                if !is_lazy_none {
                    for i in 0..num_pages {
                        let off = (i as u64) * PAGE_SIZE as u64;
                        let Some(pa) = frame::alloc_frame() else {
                            self.rollback_mapped(addr, addr + off, false);
                            return Err(ENOMEM);
                        };
                        match self.pt.map_page_no_flush(addr + off, pa, pte_attrs) {
                            Ok(ex) => {
                                any_existed |= ex;
                                mapped_any = true;
                            }
                            Err(e) => {
                                frame::free_frame(pa);
                                self.rollback_mapped(addr, addr + off, false);
                                return Err(e);
                            }
                        }
                    }
                }
            }
        }

        if any_existed {
            self.pt.flush_tlb_range(addr, num_pages);
        } else if mapped_any {
            mmu::dsb_ishst();
        }

        self.insert_vma(Vma {
            start: addr,
            end: addr + aligned_len,
            prot,
            flags,
            ever_writable,
            may_write,
            may_exec: eff_may_exec,
            noexec,
            is_device,
            is_stack: false,
            landlock_layers: sec.landlock.layer_count(),
        });

        Ok(addr)
    }

    /// Unmap and remove all device/framebuffer (`is_device`) VMAs from this address space,
    /// issuing an ASID-wide TLB flush so no stale `USER_DEV_RW`/`USER_DEV_RO` PTEs survive.
    /// Device physical pages are borrowed MMIO/framebuffer memory and are never freed via `frame`.
    pub fn revoke_device_mappings(&mut self) {
        let mut any_unmapped = false;
        let mut has_device_vma = false;
        for v in &self.vmas {
            if !v.is_device {
                continue;
            }
            has_device_vma = true;
            let mut page = v.start;
            while let Some(mapped_va) = self.pt.next_mapped_va(page, v.end) {
                if self.pt.unmap_page_no_flush(mapped_va).is_some() {
                    any_unmapped = true;
                }
                page = mapped_va + PAGE_SIZE as u64;
            }
        }
        if has_device_vma {
            self.vmas.retain(|v| !v.is_device);
        }
        if any_unmapped {
            self.pt.flush_tlb_range(MMAP_MIN_ADDR, 65);
        }
    }

    /// Update `self.vmas` in place (zero new `Vec` allocations), preserving `stack_bottom` invariants.
    fn remove_vma_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let first = self.vmas.partition_point(|v| v.end <= start);
        if first >= self.vmas.len() || self.vmas[first].start >= end {
            return;
        }

        // Fast path: single VMA split in the middle (`v.start < start && v.end > end`).
        if self.vmas[first].start < start && self.vmas[first].end > end {
            let mut right = self.vmas[first].clone();
            right.start = end;
            // Only the bottom-most piece retains `is_stack`.
            right.is_stack = false;
            self.vmas[first].end = start;
            self.vmas.insert(first + 1, right);
            return;
        }

        let mut last = first;
        while last < self.vmas.len() && self.vmas[last].start < end {
            last += 1;
        }

        let mut del_start = first;
        let mut del_end = last;

        if self.vmas[first].start < start {
            self.vmas[first].end = start;
            del_start = first + 1;
        }
        if del_end > del_start && self.vmas[del_end - 1].end > end {
            let last_v = &mut self.vmas[del_end - 1];
            let old_start = last_v.start;
            last_v.start = end;
            if last_v.is_stack && old_start == self.stack_bottom {
                self.stack_bottom = end;
            }
            del_end -= 1;
        }
        if del_start < del_end {
            self.vmas.drain(del_start..del_end);
        }
    }

    /// Unmap `[addr, align_up(addr + len))`, iterating ONLY mapped pages intersecting existing VMAs
    /// via O(1) absent-L1/L2 subtree skipping.
    pub fn munmap(&mut self, addr: u64, len: usize) -> KResult<()> {
        if (addr & (PAGE_SIZE as u64 - 1)) != 0 || len == 0 {
            return Err(EINVAL);
        }
        let end =
            checked_align_up(addr.checked_add(len as u64).ok_or(EINVAL)?, PAGE_SIZE as u64)
                .ok_or(EINVAL)?;
        if addr < MMAP_MIN_ADDR || end > USER_MMAP_END {
            return Err(EINVAL);
        }

        let start_idx = self.vmas.partition_point(|v| v.end <= addr);
        let mut total_overlap_pages = 0usize;
        let mut end_idx = start_idx;
        while end_idx < self.vmas.len() && self.vmas[end_idx].start < end {
            let s = self.vmas[end_idx].start.max(addr);
            let e = self.vmas[end_idx].end.min(end);
            total_overlap_pages =
                total_overlap_pages.saturating_add(((e - s) / PAGE_SIZE as u64) as usize);
            end_idx += 1;
        }

        if total_overlap_pages == 0 {
            return Ok(());
        }

        let est_mapped = total_overlap_pages.min(self.pt.mapped_pages);
        if est_mapped == 0 {
            self.remove_vma_range(addr, end);
            return Ok(());
        }

        if est_mapped <= 64 {
            let mut batch = [0u64; 64];
            let mut free_count = 0usize;
            let mut any_tmpfs = false;
            let mut any_unmapped = false;
            let mut first_va = u64::MAX;
            let mut last_va = 0u64;

            for v in &self.vmas[start_idx..end_idx] {
                let mut page = v.start.max(addr);
                let seg_end = v.end.min(end);
                while let Some(mapped_va) = self.pt.next_mapped_va(page, seg_end) {
                    if let Some((pa, is_dev, is_tmpfs)) = self.pt.unmap_page_no_flush(mapped_va) {
                        any_unmapped = true;
                        if mapped_va < first_va {
                            first_va = mapped_va;
                        }
                        if mapped_va >= last_va {
                            last_va = mapped_va + PAGE_SIZE as u64;
                        }
                        if !is_dev {
                            if is_tmpfs {
                                any_tmpfs = true;
                                batch[free_count] = pa | 1;
                            } else {
                                batch[free_count] = pa;
                            }
                            free_count += 1;
                            if free_count == batch.len() {
                                let span_pages =
                                    ((last_va - first_va) / PAGE_SIZE as u64) as usize;
                                self.pt.flush_tlb_range(first_va, span_pages);
                                free_tagged_frames(&mut batch[..free_count], any_tmpfs);
                                free_count = 0;
                                any_tmpfs = false;
                                any_unmapped = false;
                                first_va = u64::MAX;
                                last_va = 0;
                            }
                        }
                    }
                    page = mapped_va + PAGE_SIZE as u64;
                }
            }
            if any_unmapped {
                let span_pages = ((last_va - first_va) / PAGE_SIZE as u64) as usize;
                self.pt.flush_tlb_range(first_va, span_pages);
                if free_count > 0 {
                    free_tagged_frames(&mut batch[..free_count], any_tmpfs);
                }
            }
        } else {
            // Large unmap (>64 mapped pages): collect all PAs, issue ONE `tlbi_asid`, then batch-free.
            // Falls back to fixed 64-page stack batches (still skipping absent L1/L2 subtrees) on OOM.
            let mut all_pas: Vec<u64> = Vec::new();
            if all_pas.try_reserve_exact(est_mapped).is_ok() {
                let mut any_unmapped = false;
                let mut any_tmpfs = false;
                for v in &self.vmas[start_idx..end_idx] {
                    let mut page = v.start.max(addr);
                    let seg_end = v.end.min(end);
                    while let Some(mapped_va) = self.pt.next_mapped_va(page, seg_end) {
                        if let Some((pa, is_dev, is_tmpfs)) =
                            self.pt.unmap_page_no_flush(mapped_va)
                        {
                            any_unmapped = true;
                            if !is_dev {
                                if is_tmpfs {
                                    any_tmpfs = true;
                                    all_pas.push(pa | 1);
                                } else {
                                    all_pas.push(pa);
                                }
                            }
                        }
                        page = mapped_va + PAGE_SIZE as u64;
                    }
                }
                if any_unmapped {
                    // Single ASID-wide TLB invalidation before freeing any frames.
                    self.pt.flush_tlb_range(addr, 65);
                    if !all_pas.is_empty() {
                        free_tagged_frames(&mut all_pas, any_tmpfs);
                    }
                }
            } else {
                let mut batch = [0u64; 64];
                for v in &self.vmas[start_idx..end_idx] {
                    let mut page = v.start.max(addr);
                    let seg_end = v.end.min(end);
                    while let Some(first_mapped) = self.pt.next_mapped_va(page, seg_end) {
                        let mut free_count = 0usize;
                        let mut any_tmpfs = false;
                        let mut any_unmapped = false;
                        let mut first_va = first_mapped;
                        let mut last_va = first_mapped;
                        let mut cur = first_mapped;
                        while free_count < batch.len() {
                            let Some(mapped_va) = self.pt.next_mapped_va(cur, seg_end) else {
                                cur = seg_end;
                                break;
                            };
                            if let Some((pa, is_dev, is_tmpfs)) =
                                self.pt.unmap_page_no_flush(mapped_va)
                            {
                                any_unmapped = true;
                                if mapped_va < first_va {
                                    first_va = mapped_va;
                                }
                                last_va = mapped_va + PAGE_SIZE as u64;
                                if !is_dev {
                                    if is_tmpfs {
                                        any_tmpfs = true;
                                        batch[free_count] = pa | 1;
                                    } else {
                                        batch[free_count] = pa;
                                    }
                                    free_count += 1;
                                }
                            }
                            cur = mapped_va + PAGE_SIZE as u64;
                        }
                        if any_unmapped {
                            let span_pages =
                                ((last_va - first_va) / PAGE_SIZE as u64).min(65) as usize;
                            self.pt.flush_tlb_range(first_va, span_pages);
                            if free_count > 0 {
                                free_tagged_frames(&mut batch[..free_count], any_tmpfs);
                            }
                        }
                        page = cur;
                    }
                }
            }
        }

        self.remove_vma_range(addr, end);
        Ok(())
    }

    /// Update protections on `[addr, align_up(addr + len))` with strict PaX W^X,
    /// LSM hook, contiguous VMA coverage, Landlock layer validation, and lazy `PROT_NONE` materialization.
    pub fn mprotect(
        &mut self,
        addr: u64,
        len: usize,
        new_prot: u32,
        sec: &SecurityContext,
    ) -> KResult<()> {
        if (addr & (PAGE_SIZE as u64 - 1)) != 0 || (new_prot & !PROT_VALID_MASK) != 0 {
            return Err(EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        // Early W^X rejection through stacked LSM hook.
        crate::sec::lsm::hook_mmap_prot(sec, new_prot, false, false)?;

        let end =
            checked_align_up(addr.checked_add(len as u64).ok_or(EINVAL)?, PAGE_SIZE as u64)
                .ok_or(EINVAL)?;
        if addr < MMAP_MIN_ADDR || end > USER_MMAP_END {
            return Err(ENOMEM);
        }

        // First pass: verify contiguous VMA coverage, LSM W^X/noexec/may_exec, may_write,
        // Landlock layer monotonicity, and count any lazy PROT_NONE pages using O(1) subtree skips.
        let start_idx = self.vmas.partition_point(|v| v.end <= addr);
        let mut cur_cov = addr;
        let mut end_idx = start_idx;
        let mut need_alloc_pages = 0usize;
        let cur_landlock_layers = sec.landlock.layer_count();
        let free_pages = if new_prot != PROT_NONE {
            frame::stats().1 / PAGE_SIZE
        } else {
            0
        };

        for v in &self.vmas[start_idx..] {
            if v.start >= end {
                break;
            }
            if v.start > cur_cov {
                return Err(ENOMEM); // Unmapped gap inside [addr, end).
            }
            crate::sec::lsm::hook_mmap_prot(
                sec,
                new_prot,
                v.ever_writable,
                v.noexec || !v.may_exec,
            )?;
            if (new_prot & PROT_EXEC) != 0
                && (v.prot & PROT_EXEC) == 0
                && (v.flags & MAP_ANONYMOUS) == 0
                && cur_landlock_layers != v.landlock_layers
            {
                return Err(EACCES);
            }
            if (new_prot & PROT_WRITE) != 0 && !v.may_write {
                return Err(EACCES);
            }
            let seg_s = v.start.max(addr);
            let seg_e = v.end.min(end);
            if new_prot != PROT_NONE
                && v.prot == PROT_NONE
                && !v.is_device
                && (v.flags & MAP_SHARED) == 0
            {
                if need_alloc_pages > free_pages {
                    return Err(ENOMEM);
                }
                let rem = free_pages - need_alloc_pages;
                let seg_unmapped = self.pt.count_unmapped_capped(seg_s, seg_e, rem);
                need_alloc_pages = need_alloc_pages.saturating_add(seg_unmapped);
                if need_alloc_pages > free_pages {
                    return Err(ENOMEM);
                }
            }
            cur_cov = seg_e;
            end_idx += 1;
            if cur_cov >= end {
                break;
            }
        }
        if cur_cov < end {
            return Err(ENOMEM);
        }

        // Materialize lazy PROT_NONE anonymous pages BEFORE mutating existing PTEs/VMAs
        // so OOM leaves the address space completely unchanged.
        let mut mapped_new = false;
        if need_alloc_pages > 0 {
            if (need_alloc_pages as u64).saturating_mul(PAGE_SIZE as u64) > frame::stats().1 as u64
            {
                return Err(ENOMEM);
            }
            let mut newly_mapped: Vec<u64> = Vec::new();
            newly_mapped
                .try_reserve_exact(need_alloc_pages)
                .map_err(|_| ENOMEM)?;
            for v in &self.vmas[start_idx..end_idx] {
                if v.prot != PROT_NONE || v.is_device || (v.flags & MAP_SHARED) != 0 {
                    continue;
                }
                let pte_attr = prot_to_pte(new_prot, false, false);
                let mut p = v.start.max(addr);
                let seg_e = v.end.min(end);
                while p < seg_e {
                    if self.pt.read_pte(p).is_none() {
                        let Some(pa) = frame::alloc_frame() else {
                            for &rp in &newly_mapped {
                                if let Some((fpa, _, _)) = self.pt.unmap_page_no_flush(rp) {
                                    frame::free_frame(fpa);
                                }
                            }
                            return Err(ENOMEM);
                        };
                        if let Err(e) = self.pt.map_page_no_flush(p, pa, pte_attr) {
                            frame::free_frame(pa);
                            for &rp in &newly_mapped {
                                if let Some((fpa, _, _)) = self.pt.unmap_page_no_flush(rp) {
                                    frame::free_frame(fpa);
                                }
                            }
                            return Err(e);
                        }
                        newly_mapped.push(p);
                        mapped_new = true;
                    }
                    p += PAGE_SIZE as u64;
                }
            }
        }

        // Update PTE permissions across overlapping VMAs (skipping absent L1/L2 subtrees).
        let want_write = (new_prot & PROT_WRITE) != 0;
        let mut any_modified = false;
        for v in &self.vmas[start_idx..end_idx] {
            let is_shared = (v.flags & MAP_SHARED) != 0;
            let is_private = !is_shared && !v.is_device;
            let pte_attr = prot_to_pte(new_prot, v.is_device, is_shared);
            let mut p = v.start.max(addr);
            let seg_e = v.end.min(end);
            while let Some(mapped_va) = self.pt.next_mapped_va(p, seg_e) {
                if self
                    .pt
                    .mprotect_page_no_flush(mapped_va, pte_attr, want_write, is_private)
                {
                    any_modified = true;
                }
                p = mapped_va + PAGE_SIZE as u64;
            }
        }

        // Update `self.vmas` in place (zero new Vec allocation) and clear `is_stack` on non-bottom splits.
        let mut i = start_idx;
        while i < self.vmas.len() && self.vmas[i].start < end {
            let v_start = self.vmas[i].start;
            let v_end = self.vmas[i].end;
            if v_start < addr && v_end > end {
                // Single VMA split into 3: [v_start, addr), [addr, end), [end, v_end).
                let mut mid = self.vmas[i].clone();
                mid.start = addr;
                mid.end = end;
                mid.prot = new_prot;
                mid.ever_writable |= want_write;
                mid.is_stack = false;
                let mut right = self.vmas[i].clone();
                right.start = end;
                right.is_stack = false;
                self.vmas[i].end = addr;
                self.vmas.insert(i + 1, mid);
                self.vmas.insert(i + 2, right);
                break;
            } else if v_start < addr {
                // Trim right side of this VMA: [v_start, addr) keeps old attrs, [addr, v_end) gets new.
                let mut mid = self.vmas[i].clone();
                mid.start = addr;
                mid.prot = new_prot;
                mid.ever_writable |= want_write;
                mid.is_stack = false;
                self.vmas[i].end = addr;
                self.vmas.insert(i + 1, mid);
                i += 2;
            } else if v_end > end {
                // Trim left side of this VMA: [v_start, end) gets new attrs, [end, v_end) keeps old.
                let mut right = self.vmas[i].clone();
                right.start = end;
                right.is_stack = false;
                self.vmas[i].end = end;
                self.vmas[i].prot = new_prot;
                self.vmas[i].ever_writable |= want_write;
                self.vmas.insert(i + 1, right);
                break;
            } else {
                // Entire VMA is inside [addr, end).
                self.vmas[i].prot = new_prot;
                self.vmas[i].ever_writable |= want_write;
                i += 1;
            }
        }

        // Coalesce any adjacent compatible VMAs created by this mprotect.
        self.coalesce_from(start_idx, end);

        if any_modified {
            let num_pages = ((end - addr) / PAGE_SIZE as u64) as usize;
            self.pt.flush_tlb_range(addr, num_pages);
        } else if mapped_new {
            mmu::dsb_ishst();
        }
        Ok(())
    }

    /// Ensure `page_va` is mapped and writable (resolves COW or grows stack if valid).
    /// Returns `Ok(Some(page_pa))` on success, `Ok(None)` if not writable/growable.
    pub fn ensure_writable_page(&mut self, page_va: u64) -> KResult<Option<crate::sync::PhysAddr>> {
        let page = align_down(page_va, PAGE_SIZE as u64);
        if let Some(vma) = self.find_vma(page) {
            if (vma.prot & PROT_WRITE) == 0 {
                return Ok(None);
            }
            if let Some(pte) = self.pt.read_pte(page) {
                if (pte & PTE_SW_COW) != 0 {
                    let pa = self.pt.resolve_cow(page)?;
                    return Ok(Some(pa));
                }
                if (pte & mmu::PTE_AP_EL0) != 0 && (pte & mmu::PTE_AP_RO) == 0 {
                    return Ok(Some(pte & mmu::PTE_ADDR_MASK));
                }
                return Ok(None);
            }
        }
        // Check stack auto-growth above the unmapped guard page.
        Ok(self.try_grow_stack(page))
    }

    fn try_grow_stack(&mut self, fault_page: u64) -> Option<crate::sync::PhysAddr> {
        let stack_floor = self.stack_top.saturating_sub(self.stack_limit);
        // Anything below `stack_floor` hits the unmapped guard page -> SIGSEGV.
        if fault_page < stack_floor || fault_page >= self.stack_bottom {
            return None;
        }
        // Locate the exact adjacent writable stack VMA starting at `self.stack_bottom`.
        // Never mutate a disjoint or `mprotect`-modified VMA, and never create orphaned PTEs.
        let stack_idx = self.vmas.partition_point(|v| v.start < self.stack_bottom);
        let valid_stack = self.vmas.get(stack_idx).is_some_and(|v| {
            v.start == self.stack_bottom
                && v.is_stack
                && v.prot == (PROT_READ | PROT_WRITE)
        });
        if !valid_stack {
            return None;
        }
        // Never overwrite an existing VMA (e.g. MAP_FIXED) inside the growth region.
        if self.overlaps(fault_page, self.stack_bottom) {
            return None;
        }
        let grow_bytes = self.stack_bottom - fault_page;
        if grow_bytes > frame::stats().1 as u64 {
            return None;
        }
        // Grow one page at a time downward to `fault_page`, rolling back on OOM.
        let mut fault_pa = 0u64;
        let mut p = self.stack_bottom;
        while p > fault_page {
            let next_p = p - PAGE_SIZE as u64;
            let Some(pa) = frame::alloc_frame() else {
                self.rollback_mapped(p, self.stack_bottom, false);
                return None;
            };
            if self.pt.map_page_no_flush(next_p, pa, USER_RW).is_err() {
                frame::free_frame(pa);
                self.rollback_mapped(p, self.stack_bottom, false);
                return None;
            }
            if next_p == fault_page {
                fault_pa = pa;
            }
            p = next_p;
        }
        mmu::dsb_ishst();
        self.stack_bottom = fault_page;
        self.vmas[stack_idx].start = fault_page;
        Some(fault_pa)
    }

    /// Handle an EL0 Data or Instruction Abort. Returns `true` if resolved, `false` -> deliver SIGSEGV.
    pub fn handle_fault(&mut self, far: u64, is_write: bool, is_exec: bool) -> bool {
        if far < MMAP_MIN_ADDR || far >= USER_END {
            return false;
        }
        if is_exec {
            // Executable pages are always eagerly mapped; any instruction abort is fatal (W^X/unmapped).
            return false;
        }
        let page = align_down(far, PAGE_SIZE as u64);
        if is_write {
            if let Some(vma) = self.find_vma(page) {
                if (vma.prot & PROT_WRITE) != 0 {
                    if let Some(pte) = self.pt.read_pte(page) {
                        if (pte & PTE_SW_COW) != 0 {
                            return self.pt.resolve_cow(page).is_ok();
                        }
                    }
                }
                return false;
            }
        }
        // Stack growth on read or write inside [stack_top - stack_limit, stack_bottom).
        self.try_grow_stack(page).is_some()
    }

    /// Clone address space for `fork()` using Copy-on-Write page tables.
    pub fn clone_for_fork(&mut self) -> KResult<Self> {
        let pt = self.pt.clone_cow()?;
        Ok(Self {
            pt,
            vmas: self.vmas.clone(),
            brk_start: self.brk_start,
            brk_cur: self.brk_cur,
            mmap_top: self.mmap_top,
            mmap_cursor: self.mmap_cursor,
            stack_top: self.stack_top,
            stack_bottom: self.stack_bottom,
            stack_limit: self.stack_limit,
        })
    }
}
