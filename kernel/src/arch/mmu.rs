//! ARM64 39-bit 3-level MMU (TTBR0 user / TTBR1 kernel), ASIDs, W^X (`SCTLR_EL1.WXN=1`),
//! PAN enforcement, MMIO mapping, guarded kernel stacks, and manual-walk user memory access.

use alloc::string::String;
use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use crate::console::{set_uart_va, EARLY_UART_PA};
use crate::errno::{KResult, EFAULT, EINVAL, ENOMEM};
use crate::mm::frame;
use crate::sync::{
    align_down, checked_align_up, pa_to_va, va_to_pa, IrqSpinLock, PhysAddr, VirtAddr,
    MMAP_MIN_ADDR, MMIO_OFFSET, PAGE_SHIFT, PAGE_SIZE, USER_END,
};

// Descriptor bits (4 KiB granule, 39-bit VA: L1=1G, L2=2M, L3=4K)
pub const PTE_VALID: u64 = 1 << 0;
pub const PTE_TABLE: u64 = 1 << 1; // Table at L1/L2, Page at L3
pub const PTE_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

pub const PTE_ATTR_NORMAL: u64 = 0 << 2; // MAIR idx 0 (Normal WBWA)
pub const PTE_ATTR_DEVICE: u64 = 1 << 2; // MAIR idx 1 (Device nGnRnE)
pub const PTE_ATTR_NORMAL_NC: u64 = 2 << 2; // MAIR idx 2 (Normal Non-Cacheable)

pub const PTE_AP_EL0: u64 = 1 << 6;
pub const PTE_AP_RO: u64 = 1 << 7;
pub const PTE_SH_INNER: u64 = 3 << 8;
pub const PTE_AF: u64 = 1 << 10;
pub const PTE_NG: u64 = 1 << 11; // Non-global (tagged with ASID)
pub const PTE_PXN: u64 = 1 << 53;
pub const PTE_UXN: u64 = 1 << 54;
/// Software-defined bit in L3 PTE marking a Copy-on-Write shared read-only page.
pub const PTE_SW_COW: u64 = 1 << 55;
/// Software-defined bit marking device/borrowed pages not owned by the frame allocator.
pub const PTE_SW_DEVICE: u64 = 1 << 56;
/// Software-defined bit marking `MAP_SHARED` RAM-backed pages (preserved across `fork`, never COW'd).
pub const PTE_SW_SHARED: u64 = 1 << 57;
/// Software-defined bit marking `tmpfs`/`memfd` pages charged to `TMPFS_BYTES` (credited when last ref drops).
pub const PTE_SW_TMPFS: u64 = 1 << 58;

// Canonical attribute sets (strict W^X & EL0/EL1 separation).
pub const KERNEL_RW: u64 = PTE_AF | PTE_SH_INNER | PTE_ATTR_NORMAL | PTE_PXN | PTE_UXN;
pub const KERNEL_RO: u64 = KERNEL_RW | PTE_AP_RO;
pub const KERNEL_RX: u64 = PTE_AF | PTE_SH_INNER | PTE_ATTR_NORMAL | PTE_AP_RO | PTE_UXN;
pub const KERNEL_DEV: u64 = PTE_AF | PTE_ATTR_DEVICE | PTE_PXN | PTE_UXN;
pub const KERNEL_NC: u64 = PTE_AF | PTE_SH_INNER | PTE_ATTR_NORMAL_NC | PTE_PXN | PTE_UXN;

pub const USER_RO: u64 =
    PTE_AF | PTE_SH_INNER | PTE_ATTR_NORMAL | PTE_NG | PTE_AP_EL0 | PTE_AP_RO | PTE_PXN | PTE_UXN;
pub const USER_RW: u64 =
    PTE_AF | PTE_SH_INNER | PTE_ATTR_NORMAL | PTE_NG | PTE_AP_EL0 | PTE_PXN | PTE_UXN;
pub const USER_RX: u64 =
    PTE_AF | PTE_SH_INNER | PTE_ATTR_NORMAL | PTE_NG | PTE_AP_EL0 | PTE_AP_RO | PTE_PXN;
pub const USER_DEV_RW: u64 =
    PTE_AF | PTE_SH_INNER | PTE_ATTR_NORMAL_NC | PTE_NG | PTE_AP_EL0 | PTE_PXN | PTE_UXN | PTE_SW_DEVICE;

const BLOCK_2M: u64 = 2 * 1024 * 1024;
const MMIO_MAX_PHYS: u64 = 0x20_0000_0000; // 128 GiB window inside MMIO_OFFSET

/// Kernel guarded stack VA region: 0xFFFF_FFE0_0000_0000 .. (32 KiB per slot: 4K guard + 16K stack).
pub const KSTACK_VA_BASE: VirtAddr = 0xFFFF_FFE0_0000_0000;
pub const KSTACK_STRIDE: u64 = 32 * 1024;
pub const KSTACK_PAGES: usize = 4; // 16 KiB usable kernel stack
pub const KSTACK_SIZE: usize = KSTACK_PAGES * PAGE_SIZE;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CacheAttr {
    Device,
    NormalNc,
}

struct KernelPt {
    l1_pa: PhysAddr,
}

static KERNEL_PT: IrqSpinLock<KernelPt> = IrqSpinLock::new(KernelPt { l1_pa: 0 });
static ASID_GEN: AtomicU64 = AtomicU64::new(1);
static NEXT_ASID: AtomicU16 = AtomicU16::new(1);
static MAX_ASID: AtomicU16 = AtomicU16::new(255);
static ASID_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
static NEXT_KSTACK_SLOT: AtomicU64 = AtomicU64::new(0);
static FREE_KSTACK_SLOTS: IrqSpinLock<Vec<u64>> = IrqSpinLock::new(Vec::new());

extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __kernel_pa_start: u8;
    static __kernel_pa_end: u8;
}

#[inline]
pub fn dsb_ishst() {
    unsafe { asm!("dsb ishst", options(nomem, nostack)) };
}

#[inline]
fn table_ptr(pa: PhysAddr) -> *mut u64 {
    pa_to_va(pa) as *mut u64
}

fn descend_alloc(table_pa: PhysAddr, idx: usize) -> KResult<PhysAddr> {
    let entry = unsafe { table_ptr(table_pa).add(idx & 511) };
    let val = unsafe { entry.read() };
    if val & PTE_VALID == 0 {
        let new_pa = frame::alloc_frame().ok_or(ENOMEM)?;
        unsafe {
            entry.write(new_pa | PTE_TABLE | PTE_VALID);
            asm!("dsb ishst", options(nostack));
        }
        Ok(new_pa)
    } else if val & PTE_TABLE != 0 {
        Ok(val & PTE_ADDR_MASK)
    } else {
        // Split a 2 MiB / 1 GiB block? Kernel never overlaps block & page maps; return EINVAL.
        Err(EINVAL)
    }
}

/// Map a 4 KiB page at L3. Returns `Ok(existed)` indicating whether a valid PTE was overwritten.
fn pt_map_page_raw(
    l1_pa: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    attrs: u64,
    replace: bool,
) -> KResult<bool> {
    let l1_idx = ((va >> 30) & 511) as usize;
    let l2_idx = ((va >> 21) & 511) as usize;
    let l3_idx = ((va >> 12) & 511) as usize;

    let l2_pa = descend_alloc(l1_pa, l1_idx)?;
    let l3_pa = descend_alloc(l2_pa, l2_idx)?;
    let entry = unsafe { table_ptr(l3_pa).add(l3_idx) };
    let cur = unsafe { entry.read() };
    let existed = (cur & PTE_VALID) != 0;
    if !replace && existed {
        return Err(EINVAL);
    }
    unsafe {
        entry.write((pa & PTE_ADDR_MASK) | attrs | PTE_TABLE | PTE_VALID);
    }
    Ok(existed)
}

fn pt_map_range_kernel(l1_pa: PhysAddr, va_start: VirtAddr, pa_start: PhysAddr, len: u64, attrs: u64) -> KResult<()> {
    let mut off = 0u64;
    while off < len {
        let va = va_start + off;
        let pa = pa_start + off;
        if (va % BLOCK_2M == 0) && (pa % BLOCK_2M == 0) && (len - off >= BLOCK_2M) {
            let l1_idx = ((va >> 30) & 511) as usize;
            let l2_idx = ((va >> 21) & 511) as usize;
            let l2_pa = descend_alloc(l1_pa, l1_idx)?;
            let entry = unsafe { table_ptr(l2_pa).add(l2_idx) };
            unsafe {
                entry.write((pa & PTE_ADDR_MASK) | attrs | PTE_VALID);
            }
            off += BLOCK_2M;
        } else {
            let _ = pt_map_page_raw(l1_pa, va, pa, attrs, true)?;
            off += PAGE_SIZE as u64;
        }
    }
    Ok(())
}

/// Build the strict fine-grained W^X TTBR1 kernel page table, activate it,
/// enable `SCTLR_EL1.WXN = 1`, and enable hardware PAN if supported by the CPU.
pub fn init_kernel_pt(ram_base: u64, ram_size: u64) {
    let l1_pa = frame::alloc_frame().expect("OOM allocating kernel L1 PT");

    let text_pa_start = va_to_pa(&raw const __text_start as u64);
    let text_pa_end = va_to_pa(&raw const __text_end as u64);
    let rodata_pa_start = va_to_pa(&raw const __rodata_start as u64);
    let rodata_pa_end = va_to_pa(&raw const __rodata_end as u64);
    let ram_end = ram_base.saturating_add(ram_size);

    // Map RAM in fine-grained W^X regions:
    // 1. [ram_base, text_pa_start): KERNEL_RW (DTB, boot trampoline data)
    if text_pa_start > ram_base {
        pt_map_range_kernel(l1_pa, pa_to_va(ram_base), ram_base, text_pa_start - ram_base, KERNEL_RW)
            .expect("map pre-text RAM");
    }
    // 2. [text_pa_start, text_pa_end): KERNEL_RX (RO + executable in EL1 only, UXN)
    pt_map_range_kernel(
        l1_pa,
        pa_to_va(text_pa_start),
        text_pa_start,
        text_pa_end - text_pa_start,
        KERNEL_RX,
    )
    .expect("map kernel .text");
    // 3. [rodata_pa_start, rodata_pa_end): KERNEL_RO (RO + PXN + UXN)
    if rodata_pa_end > rodata_pa_start {
        pt_map_range_kernel(
            l1_pa,
            pa_to_va(rodata_pa_start),
            rodata_pa_start,
            rodata_pa_end - rodata_pa_start,
            KERNEL_RO,
        )
        .expect("map kernel .rodata");
    }
    // 4. [rodata_pa_end, ram_end): KERNEL_RW (.data, .bss, free RAM, initrd, DMA)
    if ram_end > rodata_pa_end {
        pt_map_range_kernel(
            l1_pa,
            pa_to_va(rodata_pa_end),
            rodata_pa_end,
            ram_end - rodata_pa_end,
            KERNEL_RW,
        )
        .expect("map post-rodata RAM");
    }

    // Keep early PL011 UART mapped so logging stays live across TTBR1 switch.
    pt_map_range_kernel(
        l1_pa,
        MMIO_OFFSET + EARLY_UART_PA as u64,
        EARLY_UART_PA as u64,
        PAGE_SIZE as u64,
        KERNEL_DEV,
    )
    .expect("map early UART");

    KERNEL_PT.lock().l1_pa = l1_pa;

    // Probe hardware ASID width via ID_AA64MMFR0_EL1.ASIDBits[7:4] (0b0010 = 16-bit, else 8-bit).
    let mmfr0: u64;
    unsafe { asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack)) };
    let max_asid: u16 = if ((mmfr0 >> 4) & 0xf) == 0b0010 {
        u16::MAX
    } else {
        255
    };
    MAX_ASID.store(max_asid, Ordering::Release);

    // Detect hardware PAN support via ID_AA64MMFR1_EL1[23:20].
    let mmfr1: u64;
    unsafe { asm!("mrs {}, id_aa64mmfr1_el1", out(reg) mmfr1, options(nomem, nostack)) };
    let has_pan = ((mmfr1 >> 20) & 0xf) != 0;

    // Strict hardened SCTLR_EL1:
    // M(0) | C(2) | SA(3) | SA0(4) | EOS(11) | I(12) | WXN(19) | TSCXT(20) | EIS(22) | nTLSMD(28) | LSMAOE(29)
    // DZE(14)=0, UCT(15)=0, nTWI(16)=0, nTWE(18)=0, UCI(26)=0.
    // SPAN(23)=0 when PAN is supported (auto-set PAN=1 on exception to EL1), else RES1(1).
    let mut sctlr: u64 = (1 << 0)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 11)
        | (1 << 12)
        | (1 << 19) // WXN: hardware Write-XOR-Execute!
        | (1 << 20)
        | (1 << 22)
        | (1 << 28)
        | (1 << 29);
    if !has_pan {
        sctlr |= 1 << 23;
    }

    unsafe {
        asm!(
            "dsb ishst",
            "msr ttbr1_el1, {l1}",
            "isb",
            "tlbi vmalle1",
            "dsb sy",
            "isb",
            "msr sctlr_el1, {sctlr}",
            "isb",
            l1 = in(reg) l1_pa,
            sctlr = in(reg) sctlr,
            options(nostack)
        );
        if has_pan {
            // Enable PSTATE.PAN immediately via system register S3_0_C4_C2_3 (PAN, bit 22).
            let pan_val: u64 = 1 << 22;
            asm!("msr s3_0_c4_c2_3, {}", "isb", in(reg) pan_val, options(nomem, nostack));
        }
    }

    set_uart_va((MMIO_OFFSET + EARLY_UART_PA as u64) as usize);
}

/// Map a physical MMIO / non-cacheable device range into the TTBR1 MMIO window (EL1-only, PXN|UXN).
pub fn map_mmio(phys: PhysAddr, len: usize, attr: CacheAttr) -> KResult<VirtAddr> {
    if len == 0 || phys >= MMIO_MAX_PHYS {
        return Err(EINVAL);
    }
    let pa_base = align_down(phys, PAGE_SIZE as u64);
    let end = checked_align_up(phys.checked_add(len as u64).ok_or(EINVAL)?, PAGE_SIZE as u64)
        .ok_or(EINVAL)?;
    if end > MMIO_MAX_PHYS {
        return Err(EINVAL);
    }
    let pte_attr = match attr {
        CacheAttr::Device => KERNEL_DEV,
        CacheAttr::NormalNc => KERNEL_NC,
    };

    let mut any_replaced = false;
    {
        let guard = KERNEL_PT.lock();
        let l1_pa = guard.l1_pa;
        if l1_pa == 0 {
            return Err(EINVAL);
        }
        let mut pa = pa_base;
        while pa < end {
            if pt_map_page_raw(l1_pa, MMIO_OFFSET + pa, pa, pte_attr, true)? {
                any_replaced = true;
            }
            pa += PAGE_SIZE as u64;
        }
    }

    if any_replaced {
        let num_pages = ((end - pa_base) >> PAGE_SHIFT) as usize;
        if num_pages > 64 {
            unsafe {
                asm!("dsb ishst", "tlbi vmalle1", "dsb sy", "isb", options(nostack));
            }
        } else {
            unsafe {
                asm!("dsb ishst", options(nomem, nostack));
                let mut pa = pa_base;
                while pa < end {
                    let va = MMIO_OFFSET + pa;
                    let arg = (va >> 12) & 0x0000_0FFF_FFFF_FFFF;
                    asm!("tlbi vaae1, {}", in(reg) arg, options(nomem, nostack));
                    pa += PAGE_SIZE as u64;
                }
                asm!("dsb ish", "isb", options(nomem, nostack));
            }
        }
    } else {
        unsafe {
            asm!("dsb ishst", "isb", options(nomem, nostack));
        }
    }
    Ok(MMIO_OFFSET + phys)
}

/// Allocate a 16 KiB kernel stack with an unmapped 4 KiB guard page directly below it.
/// Returns `(stack_bottom_va, stack_top_va)` where `[stack_bottom_va - 4096, stack_bottom_va)` is unmapped.
pub fn alloc_kstack() -> KResult<(VirtAddr, VirtAddr)> {
    let slot = if let Some(s) = FREE_KSTACK_SLOTS.lock().pop() {
        s
    } else {
        NEXT_KSTACK_SLOT.fetch_add(1, Ordering::Relaxed)
    };
    let guard_va = KSTACK_VA_BASE + slot * KSTACK_STRIDE;
    let bottom_va = guard_va + PAGE_SIZE as u64;
    let top_va = bottom_va + KSTACK_SIZE as u64;

    let mut frames = [0u64; KSTACK_PAGES];
    for i in 0..KSTACK_PAGES {
        match frame::alloc_frame() {
            Some(pa) => frames[i] = pa,
            None => {
                for j in 0..i {
                    frame::free_frame(frames[j]);
                }
                FREE_KSTACK_SLOTS.lock().push(slot);
                return Err(ENOMEM);
            }
        }
    }

    let map_res: KResult<()> = {
        let kpt = KERNEL_PT.lock();
        let mut err = Ok(());
        for i in 0..KSTACK_PAGES {
            let va = bottom_va + (i * PAGE_SIZE) as u64;
            if let Err(e) = pt_map_page_raw(kpt.l1_pa, va, frames[i], KERNEL_RW, true) {
                // Roll back already-mapped pages 0..i so KERNEL_PT never retains dangling PTEs.
                for j in 0..i {
                    let rb_va = bottom_va + (j * PAGE_SIZE) as u64;
                    let _ = unmap_page_raw(kpt.l1_pa, rb_va);
                }
                if i > 0 {
                    unsafe {
                        asm!("dsb ishst", options(nomem, nostack));
                        for j in 0..i {
                            let rb_va = bottom_va + (j * PAGE_SIZE) as u64;
                            let arg = (rb_va >> 12) & 0x0000_0FFF_FFFF_FFFF;
                            asm!("tlbi vaae1, {}", in(reg) arg, options(nomem, nostack));
                        }
                        asm!("dsb ish", "isb", options(nomem, nostack));
                    }
                }
                err = Err(e);
                break;
            }
        }
        err
    };

    if let Err(e) = map_res {
        for j in 0..KSTACK_PAGES {
            frame::free_frame(frames[j]);
        }
        FREE_KSTACK_SLOTS.lock().push(slot);
        return Err(e);
    }

    unsafe {
        asm!("dsb ishst", "isb", options(nostack));
    }
    Ok((bottom_va, top_va))
}

/// Unmap and zero-scrub a guarded kernel stack when a task is reaped.
pub fn free_kstack(bottom_va: VirtAddr) {
    if bottom_va < KSTACK_VA_BASE + PAGE_SIZE as u64 {
        return;
    }
    let guard_va = bottom_va - PAGE_SIZE as u64;
    let slot = (guard_va - KSTACK_VA_BASE) / KSTACK_STRIDE;
    let mut to_free = [0u64; KSTACK_PAGES];
    {
        let kpt = KERNEL_PT.lock();
        if kpt.l1_pa != 0 {
            for i in 0..KSTACK_PAGES {
                let va = bottom_va + (i * PAGE_SIZE) as u64;
                if let Some(pa) = unmap_page_raw(kpt.l1_pa, va) {
                    to_free[i] = pa;
                }
            }
        }
    }
    // Targeted invalidation of only the 4 stack pages (avoids global `tlbi vmalle1`).
    unsafe {
        asm!("dsb ishst", options(nomem, nostack));
        for i in 0..KSTACK_PAGES {
            let va = bottom_va + (i * PAGE_SIZE) as u64;
            let arg = (va >> 12) & 0x0000_0FFF_FFFF_FFFF;
            asm!("tlbi vaae1, {}", in(reg) arg, options(nomem, nostack));
        }
        asm!("dsb ish", "isb", options(nomem, nostack));
    }
    for pa in to_free {
        if pa != 0 {
            frame::free_frame(pa);
        }
    }
    FREE_KSTACK_SLOTS.lock().push(slot);
}

fn unmap_page_raw(l1_pa: PhysAddr, va: VirtAddr) -> Option<PhysAddr> {
    let l1_idx = ((va >> 30) & 511) as usize;
    let l2_idx = ((va >> 21) & 511) as usize;
    let l3_idx = ((va >> 12) & 511) as usize;

    let e1 = unsafe { table_ptr(l1_pa).add(l1_idx).read() };
    if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
        return None;
    }
    let l2_pa = e1 & PTE_ADDR_MASK;
    let e2 = unsafe { table_ptr(l2_pa).add(l2_idx).read() };
    if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
        return None;
    }
    let l3_pa = e2 & PTE_ADDR_MASK;
    let entry = unsafe { table_ptr(l3_pa).add(l3_idx) };
    let e3 = unsafe { entry.read() };
    if e3 & PTE_VALID == 0 {
        return None;
    }
    unsafe { entry.write(0) };
    Some(e3 & PTE_ADDR_MASK)
}

/// Allocate a `(generation, asid)` pair (`asid` in `1..=MAX_ASID`, 255 on 8-bit or 65535 on 16-bit).
/// On wraparound, advances `ASID_GEN` and flushes the TLB so live tasks lazily receive fresh ASIDs
/// on their next `switch_ttbr0` and never alias.
pub fn alloc_asid_gen() -> (u64, u16) {
    let _g = ASID_LOCK.lock();
    let max_asid = MAX_ASID.load(Ordering::Acquire);
    let gen = ASID_GEN.load(Ordering::Relaxed);
    let cur = NEXT_ASID.load(Ordering::Relaxed);
    if cur == 0 || cur > max_asid {
        let new_gen = ASID_GEN.fetch_add(1, Ordering::Release) + 1;
        NEXT_ASID.store(2, Ordering::Relaxed);
        unsafe { asm!("tlbi vmalle1", "dsb sy", "isb", options(nostack)) };
        (new_gen, 1)
    } else {
        let next = if cur == max_asid { 0 } else { cur + 1 };
        NEXT_ASID.store(next, Ordering::Relaxed);
        (gen, cur)
    }
}

/// Allocate a 16-bit ASID (`1..=65535`).
pub fn alloc_asid() -> u16 {
    alloc_asid_gen().1
}

/// Generation of the ASID currently loaded into hardware `TTBR0_EL1`.
static CURRENT_TTBR0_GEN: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn switch_ttbr0(l1_pa: PhysAddr, asid: u16) {
    let val = ((asid as u64) << 48) | (l1_pa & PTE_ADDR_MASK);
    unsafe {
        asm!("msr ttbr0_el1, {}", "isb", in(reg) val, options(nomem, nostack));
    }
}

/// Switch `TTBR0_EL1` and record the active ASID generation so EL0 return detects rollovers.
#[inline]
pub fn switch_ttbr0_with_gen(l1_pa: PhysAddr, asid: u16, gen: u64) {
    CURRENT_TTBR0_GEN.store(gen, Ordering::Release);
    switch_ttbr0(l1_pa, asid);
}

/// Fast-path check: if `ASID_GEN` rolled over while the current task was in EL1
/// (e.g. `fork` or failed `execve`), re-activate the current task's `AddressSpace`
/// so hardware `TTBR0_EL1` immediately gets a fresh ASID in the new generation.
#[inline]
pub fn sync_current_asid_if_rolled_over() {
    let cur_gen = ASID_GEN.load(Ordering::Acquire);
    let live_gen = CURRENT_TTBR0_GEN.load(Ordering::Acquire);
    if live_gen != 0 && live_gen != cur_gen {
        sync_current_asid_slow();
    }
}

#[cold]
#[inline(never)]
fn sync_current_asid_slow() {
    let cur = crate::proc::sched::current_task();
    let mm_arc = cur.lock().mm.clone();
    mm_arc.lock().activate();
}

#[inline]
pub fn tlbi_va(asid: u16, va: VirtAddr) {
    let arg = ((asid as u64) << 48) | ((va >> 12) & 0x0000_0FFF_FFFF_FFFF);
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vae1, {}",
            "dsb ish",
            "isb",
            in(reg) arg,
            options(nomem, nostack)
        );
    }
}

#[inline]
pub fn tlbi_asid(asid: u16) {
    let arg = (asid as u64) << 48;
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi aside1, {}",
            "dsb ish",
            "isb",
            in(reg) arg,
            options(nomem, nostack)
        );
    }
}

#[inline]
pub fn ic_iallu() {
    unsafe {
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nomem, nostack));
    }
}

/// Per-process 3-level TTBR0 user page table with generation-tracked ASID and COW support.
pub struct UserPageTable {
    pub l1_pa: PhysAddr,
    pub asid: AtomicU16,
    pub asid_gen: AtomicU64,
    pub mapped_pages: usize,
}

impl UserPageTable {
    pub fn new() -> KResult<Self> {
        let l1_pa = frame::alloc_frame().ok_or(ENOMEM)?;
        let (gen, asid) = alloc_asid_gen();
        Ok(Self {
            l1_pa,
            asid: AtomicU16::new(asid),
            asid_gen: AtomicU64::new(gen),
            mapped_pages: 0,
        })
    }

    /// Return `(asid, gen)` in the current generation, lazily allocating a fresh ASID
    /// if `ASID_GEN` rolled over since this table last ran.
    #[inline]
    pub fn current_asid_and_gen(&self) -> (u16, u64) {
        let cur_gen = ASID_GEN.load(Ordering::Acquire);
        if self.asid_gen.load(Ordering::Acquire) == cur_gen {
            return (self.asid.load(Ordering::Relaxed), cur_gen);
        }
        let (new_gen, new_asid) = alloc_asid_gen();
        self.asid.store(new_asid, Ordering::Relaxed);
        self.asid_gen.store(new_gen, Ordering::Release);
        (new_asid, new_gen)
    }

    /// Return this table's ASID if it belongs to the current generation, else lazily
    /// allocate a fresh ASID in the current generation.
    #[inline]
    pub fn current_asid(&self) -> u16 {
        self.current_asid_and_gen().0
    }

    /// Return `Some(asid)` if this table holds a current-generation ASID OR is currently
    /// live in hardware `TTBR0_EL1` (so TLB invalidation is never skipped for a live PT).
    #[inline]
    fn active_asid(&self) -> Option<u16> {
        if self.asid_gen.load(Ordering::Acquire) == ASID_GEN.load(Ordering::Acquire) {
            Some(self.asid.load(Ordering::Relaxed))
        } else {
            let ttbr0: u64;
            unsafe { asm!("mrs {}, ttbr0_el1", out(reg) ttbr0, options(nomem, nostack)) };
            if (ttbr0 & PTE_ADDR_MASK) == self.l1_pa {
                Some((ttbr0 >> 48) as u16)
            } else {
                None
            }
        }
    }

    pub fn activate(&self) {
        let (asid, gen) = self.current_asid_and_gen();
        switch_ttbr0_with_gen(self.l1_pa, asid, gen);
    }

    /// Batch-invalidate TLB entries for `[start_va, start_va + num_pages * PAGE_SIZE)`.
    /// Uses `tlbi aside1` when `num_pages > 32` and a single `dsb ish; isb`.
    pub fn flush_tlb_range(&self, start_va: VirtAddr, num_pages: usize) {
        if num_pages == 0 {
            return;
        }
        let Some(asid) = self.active_asid() else {
            dsb_ishst();
            return;
        };
        if num_pages > 32 {
            tlbi_asid(asid);
        } else {
            let asid_hi = (asid as u64) << 48;
            unsafe {
                asm!("dsb ishst", options(nomem, nostack));
                for i in 0..num_pages {
                    let va = start_va + (i as u64) * PAGE_SIZE as u64;
                    let arg = asid_hi | ((va >> 12) & 0x0000_0FFF_FFFF_FFFF);
                    asm!("tlbi vae1, {}", in(reg) arg, options(nomem, nostack));
                }
                asm!("dsb ish", "isb", options(nomem, nostack));
            }
        }
    }

    /// Map a single 4 KiB user page without issuing a TLB flush (caller batches `dsb_ishst` / `flush_tlb_range`).
    /// Returns `Ok(existed)` indicating whether a valid PTE was replaced.
    pub fn map_page_no_flush(&mut self, va: VirtAddr, pa: PhysAddr, attrs: u64) -> KResult<bool> {
        if va < MMAP_MIN_ADDR || va >= USER_END {
            return Err(EINVAL);
        }
        let existed = pt_map_page_raw(self.l1_pa, va, pa, attrs, true)?;
        if !existed {
            self.mapped_pages += 1;
        }
        Ok(existed)
    }

    /// Map a single 4 KiB user page (skips `tlbi` on invalid->valid transitions).
    pub fn map_page(&mut self, va: VirtAddr, pa: PhysAddr, attrs: u64) -> KResult<()> {
        let existed = self.map_page_no_flush(va, pa, attrs)?;
        if existed {
            if let Some(asid) = self.active_asid() {
                tlbi_va(asid, va);
            } else {
                dsb_ishst();
            }
        } else {
            dsb_ishst();
        }
        Ok(())
    }

    /// Find the smallest page-aligned VA in `[va, end)` that has a valid L3 PTE,
    /// skipping entire absent 1 GiB L1 subtrees and absent 2 MiB L2 subtrees in O(1).
    pub fn next_mapped_va(&self, mut va: VirtAddr, end: VirtAddr) -> Option<VirtAddr> {
        const L1_SPAN: u64 = 1u64 << 30;
        const L2_SPAN: u64 = 1u64 << 21;
        let limit = end.min(USER_END);
        if va >= limit {
            return None;
        }
        let l1 = table_ptr(self.l1_pa);
        while va < limit {
            let l1_idx = ((va >> 30) & 511) as usize;
            let e1 = unsafe { l1.add(l1_idx).read() };
            if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                va = (va & !(L1_SPAN - 1)).saturating_add(L1_SPAN);
                continue;
            }
            let l2 = table_ptr(e1 & PTE_ADDR_MASK);
            let l2_idx = ((va >> 21) & 511) as usize;
            let e2 = unsafe { l2.add(l2_idx).read() };
            if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                va = (va & !(L2_SPAN - 1)).saturating_add(L2_SPAN);
                continue;
            }
            let l3 = table_ptr(e2 & PTE_ADDR_MASK);
            let l3_idx = ((va >> 12) & 511) as usize;
            let l2_end = ((va & !(L2_SPAN - 1)).saturating_add(L2_SPAN)).min(limit);
            let max_i3 = l3_idx + (((l2_end - va) >> PAGE_SHIFT) as usize);
            let mut i3 = l3_idx;
            while i3 < max_i3 {
                let e3 = unsafe { l3.add(i3).read() };
                if (e3 & PTE_VALID) != 0 {
                    return Some(va + (((i3 - l3_idx) as u64) << PAGE_SHIFT));
                }
                i3 += 1;
            }
            va = l2_end;
        }
        None
    }

    /// Count unmapped 4 KiB pages in `[va, end)`, skipping absent L1 (1 GiB) and L2 (2 MiB)
    /// subtrees in O(1) and stopping as soon as the count exceeds `cap`.
    pub fn count_unmapped_capped(&self, mut va: VirtAddr, end: VirtAddr, cap: usize) -> usize {
        const L1_SPAN: u64 = 1u64 << 30;
        const L2_SPAN: u64 = 1u64 << 21;
        let limit = end.min(USER_END);
        let mut unmapped = 0usize;
        let l1 = table_ptr(self.l1_pa);
        while va < limit && unmapped <= cap {
            let l1_idx = ((va >> 30) & 511) as usize;
            let e1 = unsafe { l1.add(l1_idx).read() };
            if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                let next_va = ((va & !(L1_SPAN - 1)).saturating_add(L1_SPAN)).min(limit);
                unmapped = unmapped.saturating_add(((next_va - va) >> PAGE_SHIFT) as usize);
                va = next_va;
                continue;
            }
            let l2 = table_ptr(e1 & PTE_ADDR_MASK);
            let l2_idx = ((va >> 21) & 511) as usize;
            let e2 = unsafe { l2.add(l2_idx).read() };
            if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                let next_va = ((va & !(L2_SPAN - 1)).saturating_add(L2_SPAN)).min(limit);
                unmapped = unmapped.saturating_add(((next_va - va) >> PAGE_SHIFT) as usize);
                va = next_va;
                continue;
            }
            let l3 = table_ptr(e2 & PTE_ADDR_MASK);
            let l3_idx = ((va >> 12) & 511) as usize;
            let l2_end = ((va & !(L2_SPAN - 1)).saturating_add(L2_SPAN)).min(limit);
            let max_i3 = l3_idx + (((l2_end - va) >> PAGE_SHIFT) as usize);
            let mut i3 = l3_idx;
            while i3 < max_i3 && unmapped <= cap {
                let e3 = unsafe { l3.add(i3).read() };
                if (e3 & PTE_VALID) == 0 {
                    unmapped += 1;
                }
                i3 += 1;
            }
            va = l2_end;
        }
        unmapped
    }

    /// Unmap a single user page without flushing TLB (caller must flush before freeing the frame).
    /// Returns `Some((pa, is_device, is_tmpfs))`.
    pub fn unmap_page_no_flush(&mut self, va: VirtAddr) -> Option<(PhysAddr, bool, bool)> {
        if va >= USER_END {
            return None;
        }
        let l1_idx = ((va >> 30) & 511) as usize;
        let l2_idx = ((va >> 21) & 511) as usize;
        let l3_idx = ((va >> 12) & 511) as usize;

        let e1 = unsafe { table_ptr(self.l1_pa).add(l1_idx).read() };
        if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return None;
        }
        let l2_pa = e1 & PTE_ADDR_MASK;
        let e2 = unsafe { table_ptr(l2_pa).add(l2_idx).read() };
        if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return None;
        }
        let l3_pa = e2 & PTE_ADDR_MASK;
        let entry = unsafe { table_ptr(l3_pa).add(l3_idx) };
        let e3 = unsafe { entry.read() };
        if e3 & PTE_VALID == 0 {
            return None;
        }
        unsafe { entry.write(0) };
        self.mapped_pages = self.mapped_pages.saturating_sub(1);
        Some((
            e3 & PTE_ADDR_MASK,
            (e3 & PTE_SW_DEVICE) != 0,
            (e3 & PTE_SW_TMPFS) != 0,
        ))
    }

    /// Unmap a single user page, returning `(pa, is_device)`.
    pub fn unmap_page(&mut self, va: VirtAddr) -> Option<(PhysAddr, bool)> {
        let (pa, is_dev, _) = self.unmap_page_no_flush(va)?;
        if let Some(asid) = self.active_asid() {
            tlbi_va(asid, va);
        } else {
            dsb_ishst();
        }
        Some((pa, is_dev))
    }

    /// Read raw L3 PTE for `va`.
    pub fn read_pte(&self, va: VirtAddr) -> Option<u64> {
        if va >= USER_END {
            return None;
        }
        let l1_idx = ((va >> 30) & 511) as usize;
        let l2_idx = ((va >> 21) & 511) as usize;
        let l3_idx = ((va >> 12) & 511) as usize;

        let e1 = unsafe { table_ptr(self.l1_pa).add(l1_idx).read() };
        if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return None;
        }
        let l2_pa = e1 & PTE_ADDR_MASK;
        let e2 = unsafe { table_ptr(l2_pa).add(l2_idx).read() };
        if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return None;
        }
        let l3_pa = e2 & PTE_ADDR_MASK;
        let e3 = unsafe { table_ptr(l3_pa).add(l3_idx).read() };
        if e3 & PTE_VALID == 0 {
            return None;
        }
        Some(e3)
    }

    /// Update protection attributes on an existing mapped user page.
    pub fn update_pte_attrs(&mut self, va: VirtAddr, new_attrs: u64) -> bool {
        if va >= USER_END {
            return false;
        }
        let l1_idx = ((va >> 30) & 511) as usize;
        let l2_idx = ((va >> 21) & 511) as usize;
        let l3_idx = ((va >> 12) & 511) as usize;

        let e1 = unsafe { table_ptr(self.l1_pa).add(l1_idx).read() };
        if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return false;
        }
        let l2_pa = e1 & PTE_ADDR_MASK;
        let e2 = unsafe { table_ptr(l2_pa).add(l2_idx).read() };
        if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return false;
        }
        let l3_pa = e2 & PTE_ADDR_MASK;
        let entry = unsafe { table_ptr(l3_pa).add(l3_idx) };
        let e3 = unsafe { entry.read() };
        if e3 & PTE_VALID == 0 {
            return false;
        }
        let pa = e3 & PTE_ADDR_MASK;
        let preserve = e3 & (PTE_SW_COW | PTE_SW_DEVICE | PTE_SW_SHARED | PTE_SW_TMPFS);
        let mut final_pte = pa | new_attrs | preserve | PTE_TABLE | PTE_VALID;
        if (e3 & PTE_SW_DEVICE) != 0 {
            final_pte = (final_pte & !(7u64 << 2)) | PTE_ATTR_NORMAL_NC;
        }
        unsafe { entry.write(final_pte) };
        if let Some(asid) = self.active_asid() {
            tlbi_va(asid, va);
        } else {
            dsb_ishst();
        }
        true
    }

    /// Single-walk PTE attribute update for `mprotect` (no TLB flush; caller batches `flush_tlb_range`).
    /// For private pages adding `PROT_WRITE`, if `PTE_SW_COW` is set or `frame::ref_count(pa) > 1`,
    /// forces `USER_RO | PTE_SW_COW` so a shared frame is never upgraded to `USER_RW` in-place.
    pub fn mprotect_page_no_flush(
        &mut self,
        va: VirtAddr,
        new_attrs: u64,
        want_write: bool,
        is_private: bool,
    ) -> bool {
        if va >= USER_END {
            return false;
        }
        let l1_idx = ((va >> 30) & 511) as usize;
        let l2_idx = ((va >> 21) & 511) as usize;
        let l3_idx = ((va >> 12) & 511) as usize;

        let e1 = unsafe { table_ptr(self.l1_pa).add(l1_idx).read() };
        if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return false;
        }
        let l2_pa = e1 & PTE_ADDR_MASK;
        let e2 = unsafe { table_ptr(l2_pa).add(l2_idx).read() };
        if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return false;
        }
        let l3_pa = e2 & PTE_ADDR_MASK;
        let entry = unsafe { table_ptr(l3_pa).add(l3_idx) };
        let e3 = unsafe { entry.read() };
        if e3 & PTE_VALID == 0 {
            return false;
        }
        let pa = e3 & PTE_ADDR_MASK;
        let is_dev = (e3 & PTE_SW_DEVICE) != 0;
        let preserve = e3 & (PTE_SW_COW | PTE_SW_DEVICE | PTE_SW_SHARED | PTE_SW_TMPFS);
        let mut final_pte = if want_write
            && is_private
            && ((e3 & PTE_SW_COW) != 0 || frame::ref_count(pa) > 1)
        {
            pa | USER_RO
                | PTE_SW_COW
                | (e3 & (PTE_SW_DEVICE | PTE_SW_TMPFS))
                | PTE_TABLE
                | PTE_VALID
        } else {
            pa | new_attrs | preserve | PTE_TABLE | PTE_VALID
        };
        if is_dev {
            final_pte = (final_pte & !(7u64 << 2)) | PTE_ATTR_NORMAL_NC;
        }
        unsafe { entry.write(final_pte) };
        true
    }

    /// Resolve a Copy-on-Write page at `va` (page-aligned) so it becomes exclusively writable.
    /// Single page-table walk; frees `old_pa` strictly after updating the PTE and flushing the TLB.
    pub fn resolve_cow(&mut self, page_va: VirtAddr) -> KResult<PhysAddr> {
        if page_va >= USER_END {
            return Err(EFAULT);
        }
        let l1_idx = ((page_va >> 30) & 511) as usize;
        let l2_idx = ((page_va >> 21) & 511) as usize;
        let l3_idx = ((page_va >> 12) & 511) as usize;

        let e1 = unsafe { table_ptr(self.l1_pa).add(l1_idx).read() };
        if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return Err(EFAULT);
        }
        let e2 = unsafe { table_ptr(e1 & PTE_ADDR_MASK).add(l2_idx).read() };
        if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
            return Err(EFAULT);
        }
        let entry = unsafe { table_ptr(e2 & PTE_ADDR_MASK).add(l3_idx) };
        let pte = unsafe { entry.read() };
        if (pte & PTE_VALID) == 0 || (pte & PTE_SW_COW) == 0 {
            return Err(EFAULT);
        }
        let old_pa = pte & PTE_ADDR_MASK;
        let was_tmpfs = (pte & PTE_SW_TMPFS) != 0;
        let (new_pa, free_old, clear_tmpfs) = if frame::ref_count(old_pa) <= 1 {
            // Sole owner left: upgrade in place to writable (retains PTE_SW_TMPFS if set).
            (old_pa, false, false)
        } else {
            let fresh = frame::alloc_frame().ok_or(ENOMEM)?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pa_to_va(old_pa) as *const u8,
                    pa_to_va(fresh) as *mut u8,
                    PAGE_SIZE,
                );
            }
            // Fresh anonymous frame is not charged to TMPFS_BYTES.
            (fresh, true, true)
        };
        let mut clear_mask = PTE_ADDR_MASK | PTE_AP_RO | PTE_SW_COW | PTE_TABLE | PTE_VALID;
        if clear_tmpfs {
            clear_mask |= PTE_SW_TMPFS;
        }
        let new_attrs = (pte & !clear_mask) | PTE_AP_EL0 | PTE_PXN | PTE_UXN;
        unsafe {
            entry.write((new_pa & PTE_ADDR_MASK) | new_attrs | PTE_TABLE | PTE_VALID);
        }
        if let Some(asid) = self.active_asid() {
            tlbi_va(asid, page_va);
        } else {
            dsb_ishst();
        }
        if free_old {
            if was_tmpfs {
                let freed = frame::free_frames_batch_count(&[old_pa]);
                if freed > 0 {
                    crate::fs::tmpfs::credit_freed_pages(freed);
                }
            } else {
                frame::free_frame(old_pa);
            }
        }
        Ok(new_pa)
    }

    /// Clone all user mappings for `fork()` using Copy-on-Write for all shared private pages.
    /// Lazily allocates child L2/L3 tables only on valid L3 entries and ALWAYS flushes the parent's
    /// TLB whenever `parent_modified` is true (including on OOM error exit paths).
    pub fn clone_cow(&mut self) -> KResult<Self> {
        let mut parent_modified = false;
        let res = (|| -> KResult<Self> {
            let mut child = Self::new()?;
            let parent_l1 = table_ptr(self.l1_pa);
            let child_l1 = table_ptr(child.l1_pa);

            for i1 in 0..512usize {
                let e1 = unsafe { parent_l1.add(i1).read() };
                if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                    continue;
                }
                let parent_l2 = table_ptr(e1 & PTE_ADDR_MASK);
                let mut child_l2: *mut u64 = core::ptr::null_mut();

                for i2 in 0..512usize {
                    let e2 = unsafe { parent_l2.add(i2).read() };
                    if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                        continue;
                    }
                    let parent_l3 = table_ptr(e2 & PTE_ADDR_MASK);
                    let mut child_l3: *mut u64 = core::ptr::null_mut();

                    for i3 in 0..512usize {
                        let p_entry = unsafe { parent_l3.add(i3) };
                        let mut e3 = unsafe { p_entry.read() };
                        if e3 & PTE_VALID == 0 {
                            continue;
                        }
                        if child_l2.is_null() {
                            let child_l2_pa = frame::alloc_frame().ok_or(ENOMEM)?;
                            unsafe { child_l1.add(i1).write(child_l2_pa | PTE_TABLE | PTE_VALID) };
                            child_l2 = table_ptr(child_l2_pa);
                        }
                        if child_l3.is_null() {
                            let child_l3_pa = frame::alloc_frame().ok_or(ENOMEM)?;
                            unsafe { child_l2.add(i2).write(child_l3_pa | PTE_TABLE | PTE_VALID) };
                            child_l3 = table_ptr(child_l3_pa);
                        }
                        let pa = e3 & PTE_ADDR_MASK;
                        let is_dev = (e3 & PTE_SW_DEVICE) != 0;
                        let is_shared = (e3 & PTE_SW_SHARED) != 0;
                        if !is_dev {
                            if !is_shared {
                                // Mark ALL shared private non-device pages (including USER_RX/USER_RO)
                                // RO + PTE_SW_COW so neither parent nor child can ever mprotect them RW in-place.
                                let cow_e3 = e3 | PTE_AP_RO | PTE_SW_COW;
                                if cow_e3 != e3 {
                                    e3 = cow_e3;
                                    unsafe { p_entry.write(e3) };
                                    parent_modified = true;
                                }
                            }
                            frame::ref_inc(pa);
                        }
                        unsafe { child_l3.add(i3).write(e3) };
                        child.mapped_pages += 1;
                    }
                }
            }
            Ok(child)
        })();

        if parent_modified {
            if let Some(asid) = self.active_asid() {
                tlbi_asid(asid);
            } else {
                dsb_ishst();
            }
        } else if res.is_ok() {
            dsb_ishst();
        }
        res
    }

    /// Translate user VA -> physical address if accessible from EL0 with requested write perm.
    pub fn translate_user(&self, va: VirtAddr, write: bool) -> Option<PhysAddr> {
        if va < MMAP_MIN_ADDR || va >= USER_END {
            return None;
        }
        let pte = self.read_pte(va)?;
        if (pte & PTE_AP_EL0) == 0 {
            return None;
        }
        if write && (pte & PTE_AP_RO) != 0 {
            return None;
        }
        Some((pte & PTE_ADDR_MASK) + (va & (PAGE_SIZE as u64 - 1)))
    }
}

impl Drop for UserPageTable {
    fn drop(&mut self) {
        if self.l1_pa == 0 {
            return;
        }
        if let Some(asid) = self.active_asid() {
            tlbi_asid(asid);
        }
        let mut tmpfs_batch = [0u64; 64];
        let mut tmpfs_n = 0usize;
        let l1 = table_ptr(self.l1_pa);
        for i1 in 0..512usize {
            let e1 = unsafe { l1.add(i1).read() };
            if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                continue;
            }
            let l2_pa = e1 & PTE_ADDR_MASK;
            let l2 = table_ptr(l2_pa);
            for i2 in 0..512usize {
                let e2 = unsafe { l2.add(i2).read() };
                if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                    continue;
                }
                let l3_pa = e2 & PTE_ADDR_MASK;
                let l3 = table_ptr(l3_pa);
                for i3 in 0..512usize {
                    let e3 = unsafe { l3.add(i3).read() };
                    if e3 & PTE_VALID != 0 && (e3 & PTE_SW_DEVICE) == 0 {
                        let pa = e3 & PTE_ADDR_MASK;
                        if (e3 & PTE_SW_TMPFS) != 0 {
                            tmpfs_batch[tmpfs_n] = pa;
                            tmpfs_n += 1;
                            if tmpfs_n == tmpfs_batch.len() {
                                let freed = frame::free_frames_batch_count(&tmpfs_batch[..tmpfs_n]);
                                if freed > 0 {
                                    crate::fs::tmpfs::credit_freed_pages(freed);
                                }
                                tmpfs_n = 0;
                            }
                        } else {
                            frame::free_frame(pa);
                        }
                    }
                }
                frame::free_frame(l3_pa);
            }
            frame::free_frame(l2_pa);
        }
        if tmpfs_n > 0 {
            let freed = frame::free_frames_batch_count(&tmpfs_batch[..tmpfs_n]);
            if freed > 0 {
                crate::fs::tmpfs::credit_freed_pages(freed);
            }
        }
        frame::free_frame(self.l1_pa);
        self.l1_pa = 0;
    }
}

/// Safely read `dst.len()` bytes from user virtual address `user_va` via manual TTBR0 walk
/// and kernel direct map (`PHYS_OFFSET`). Never dereferences raw EL0 pointers in EL1.
pub fn copy_from_user(
    aspace: &crate::mm::vma::AddressSpace,
    user_va: u64,
    dst: &mut [u8],
) -> KResult<()> {
    if dst.is_empty() {
        return Ok(());
    }
    let end = user_va.checked_add(dst.len() as u64).ok_or(EFAULT)?;
    if user_va < MMAP_MIN_ADDR || end > USER_END {
        return Err(EFAULT);
    }

    let first_page = align_down(user_va, PAGE_SIZE as u64);
    let last_page = align_down(end - 1, PAGE_SIZE as u64);

    // Single-page fast path (1 page-table walk).
    if first_page == last_page {
        let pa = aspace.pt.translate_user(user_va, false).ok_or(EFAULT)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                pa_to_va(pa) as *const u8,
                dst.as_mut_ptr(),
                dst.len(),
            );
        }
        return Ok(());
    }

    let num_pages = ((last_page - first_page) >> PAGE_SHIFT) as usize + 1;
    if num_pages <= 17 {
        let mut pas = [0u64; 17];
        for i in 0..num_pages {
            let page_va = first_page + (i as u64) * PAGE_SIZE as u64;
            pas[i] = aspace.pt.translate_user(page_va, false).ok_or(EFAULT)?;
        }
        let mut copied = 0usize;
        let mut page_idx = 0usize;
        while copied < dst.len() {
            let page_off = if page_idx == 0 {
                (user_va as usize) & (PAGE_SIZE - 1)
            } else {
                0
            };
            let chunk = (PAGE_SIZE - page_off).min(dst.len() - copied);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (pa_to_va(pas[page_idx]) as *const u8).add(page_off),
                    dst.as_mut_ptr().add(copied),
                    chunk,
                );
            }
            copied += chunk;
            page_idx += 1;
        }
        return Ok(());
    }

    // Large (>64 KiB) fallback: pre-validate all pages before copying.
    let mut page = first_page;
    while page <= last_page {
        if aspace.pt.translate_user(page, false).is_none() {
            return Err(EFAULT);
        }
        page += PAGE_SIZE as u64;
    }
    let mut copied = 0usize;
    while copied < dst.len() {
        let cur_va = user_va + copied as u64;
        let page_off = (cur_va as usize) & (PAGE_SIZE - 1);
        let chunk = (PAGE_SIZE - page_off).min(dst.len() - copied);
        let pa = aspace.pt.translate_user(cur_va, false).ok_or(EFAULT)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                pa_to_va(pa) as *const u8,
                dst.as_mut_ptr().add(copied),
                chunk,
            );
        }
        copied += chunk;
    }
    Ok(())
}

/// Safely write `src` bytes to user virtual address `user_va` via manual TTBR0 walk
/// and kernel direct map. Never dereferences raw EL0 pointers in EL1.
pub fn copy_to_user(
    aspace: &crate::mm::vma::AddressSpace,
    user_va: u64,
    src: &[u8],
) -> KResult<()> {
    if src.is_empty() {
        return Ok(());
    }
    let end = user_va.checked_add(src.len() as u64).ok_or(EFAULT)?;
    if user_va < MMAP_MIN_ADDR || end > USER_END {
        return Err(EFAULT);
    }

    let first_page = align_down(user_va, PAGE_SIZE as u64);
    let last_page = align_down(end - 1, PAGE_SIZE as u64);

    if first_page == last_page {
        let pa = aspace.pt.translate_user(user_va, true).ok_or(EFAULT)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                pa_to_va(pa) as *mut u8,
                src.len(),
            );
        }
        return Ok(());
    }

    let num_pages = ((last_page - first_page) >> PAGE_SHIFT) as usize + 1;
    if num_pages <= 17 {
        let mut pas = [0u64; 17];
        for i in 0..num_pages {
            let page_va = first_page + (i as u64) * PAGE_SIZE as u64;
            pas[i] = aspace.pt.translate_user(page_va, true).ok_or(EFAULT)?;
        }
        let mut copied = 0usize;
        let mut page_idx = 0usize;
        while copied < src.len() {
            let page_off = if page_idx == 0 {
                (user_va as usize) & (PAGE_SIZE - 1)
            } else {
                0
            };
            let chunk = (PAGE_SIZE - page_off).min(src.len() - copied);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(copied),
                    (pa_to_va(pas[page_idx]) as *mut u8).add(page_off),
                    chunk,
                );
            }
            copied += chunk;
            page_idx += 1;
        }
        return Ok(());
    }

    let mut page = first_page;
    while page <= last_page {
        if aspace.pt.translate_user(page, true).is_none() {
            return Err(EFAULT);
        }
        page += PAGE_SIZE as u64;
    }
    let mut copied = 0usize;
    while copied < src.len() {
        let cur_va = user_va + copied as u64;
        let page_off = (cur_va as usize) & (PAGE_SIZE - 1);
        let chunk = (PAGE_SIZE - page_off).min(src.len() - copied);
        let pa = aspace.pt.translate_user(cur_va, true).ok_or(EFAULT)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr().add(copied),
                pa_to_va(pa) as *mut u8,
                chunk,
            );
        }
        copied += chunk;
    }
    Ok(())
}

/// Copy to user with automatic COW/stack resolution in a single walk per page (up to 64 KiB,
/// even when unaligned across 17 pages).
pub fn copy_to_user_mut(
    aspace: &mut crate::mm::vma::AddressSpace,
    user_va: u64,
    src: &[u8],
) -> KResult<()> {
    if src.is_empty() {
        return Ok(());
    }
    let end = user_va.checked_add(src.len() as u64).ok_or(EFAULT)?;
    if user_va < MMAP_MIN_ADDR || end > USER_END {
        return Err(EFAULT);
    }

    let first_page = align_down(user_va, PAGE_SIZE as u64);
    let last_page = align_down(end - 1, PAGE_SIZE as u64);

    if first_page == last_page {
        let pa = match aspace.pt.translate_user(first_page, true) {
            Some(pa) => pa,
            None => aspace.ensure_writable_page(first_page)?.ok_or(EFAULT)?,
        };
        let page_off = (user_va as usize) & (PAGE_SIZE - 1);
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                (pa_to_va(pa) as *mut u8).add(page_off),
                src.len(),
            );
        }
        return Ok(());
    }

    let num_pages = ((last_page - first_page) >> PAGE_SHIFT) as usize + 1;
    if num_pages <= 17 {
        let mut pas = [0u64; 17];
        for i in 0..num_pages {
            let page_va = first_page + (i as u64) * PAGE_SIZE as u64;
            pas[i] = match aspace.pt.translate_user(page_va, true) {
                Some(pa) => pa,
                None => aspace.ensure_writable_page(page_va)?.ok_or(EFAULT)?,
            };
        }
        let mut copied = 0usize;
        let mut page_idx = 0usize;
        while copied < src.len() {
            let page_off = if page_idx == 0 {
                (user_va as usize) & (PAGE_SIZE - 1)
            } else {
                0
            };
            let chunk = (PAGE_SIZE - page_off).min(src.len() - copied);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(copied),
                    (pa_to_va(pas[page_idx]) as *mut u8).add(page_off),
                    chunk,
                );
            }
            copied += chunk;
            page_idx += 1;
        }
        return Ok(());
    }

    let mut page = first_page;
    while page <= last_page {
        if aspace.pt.translate_user(page, true).is_none()
            && aspace.ensure_writable_page(page)?.is_none()
        {
            return Err(EFAULT);
        }
        page += PAGE_SIZE as u64;
    }
    copy_to_user(aspace, user_va, src)
}

struct StackCstrBuf {
    buf: [u8; 256],
    len: usize,
}

impl Drop for StackCstrBuf {
    fn drop(&mut self) {
        if self.len > 0 {
            crate::sync::zero_volatile(self.buf.as_mut_ptr(), self.len);
        }
    }
}

/// Read a NUL-terminated UTF-8 string (up to `max_len` bytes) safely from user memory.
/// Builds `String` directly on single-page strings and volatile-scrubs the stack buffer via drop guard.
pub fn copy_cstr_from_user(
    aspace: &crate::mm::vma::AddressSpace,
    user_va: u64,
    max_len: usize,
) -> KResult<String> {
    if user_va < MMAP_MIN_ADDR || user_va >= USER_END {
        return Err(EFAULT);
    }
    let mut sb = StackCstrBuf {
        buf: [0u8; 256],
        len: 0,
    };
    let mut heap_buf: Option<Vec<u8>> = None;
    let mut cur = user_va;
    let mut total = 0usize;

    while total < max_len {
        let pa = aspace.pt.translate_user(cur, false).ok_or(EFAULT)?;
        let page_rem = PAGE_SIZE - ((cur as usize) & (PAGE_SIZE - 1));
        let budget = (max_len - total).min(page_rem);
        let slice = unsafe { core::slice::from_raw_parts(pa_to_va(pa) as *const u8, budget) };

        if let Some(nul_pos) = slice.iter().position(|&b| b == 0) {
            let tail = &slice[..nul_pos];
            if let Some(mut vec) = heap_buf {
                vec.extend_from_slice(tail);
                return Ok(match String::from_utf8(vec) {
                    Ok(s) => s,
                    Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
                });
            } else if sb.len == 0 {
                return Ok(match core::str::from_utf8(tail) {
                    Ok(s) => String::from(s),
                    Err(_) => String::from_utf8_lossy(tail).into_owned(),
                });
            } else if sb.len + tail.len() <= sb.buf.len() {
                sb.buf[sb.len..sb.len + tail.len()].copy_from_slice(tail);
                sb.len += tail.len();
                let bytes = &sb.buf[..sb.len];
                return Ok(match core::str::from_utf8(bytes) {
                    Ok(s) => String::from(s),
                    Err(_) => String::from_utf8_lossy(bytes).into_owned(),
                });
            } else {
                let mut vec = Vec::with_capacity(sb.len + tail.len());
                vec.extend_from_slice(&sb.buf[..sb.len]);
                vec.extend_from_slice(tail);
                return Ok(match String::from_utf8(vec) {
                    Ok(s) => s,
                    Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
                });
            }
        }

        if let Some(ref mut vec) = heap_buf {
            vec.extend_from_slice(slice);
        } else if sb.len + slice.len() <= sb.buf.len() {
            sb.buf[sb.len..sb.len + slice.len()].copy_from_slice(slice);
            sb.len += slice.len();
        } else {
            let mut vec = Vec::with_capacity(sb.len + slice.len());
            vec.extend_from_slice(&sb.buf[..sb.len]);
            vec.extend_from_slice(slice);
            heap_buf = Some(vec);
        }

        total += budget;
        cur = cur.checked_add(budget as u64).ok_or(EFAULT)?;
        if cur >= USER_END {
            return Err(EFAULT);
        }
    }
    Err(crate::errno::ENAMETOOLONG)
}
