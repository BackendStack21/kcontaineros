//! ARM GICv2 and GICv3 interrupt controller driver and IRQ handler registry.
//!
//! Automatically selected from the Device Tree at boot:
//! - GICv2 (`arm,cortex-a15-gic`, `arm,gic-400`, `arm,gic-v2`): MMIO GICD + GICC (QEMU TCG / KVM).
//! - GICv3 (`arm,gic-v3`): MMIO GICD + GICR + `ICC_*_EL1` system registers (macOS HVF / KVM / TCG).

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use crate::sync::VirtAddr;

const MAX_IRQS: usize = 256;

// Shared GICD register offsets (GICv2 & GICv3)
const GICD_CTLR: usize = 0x000;
const GICD_TYPER: usize = 0x004;
const GICD_IGROUPR: usize = 0x080;
const GICD_ISENABLER: usize = 0x100;
const GICD_ICENABLER: usize = 0x180;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_ITARGETSR: usize = 0x800; // GICv2 only
const GICD_ICFGR: usize = 0xC00;
const GICD_IROUTER: usize = 0x6000; // GICv3 only (64-bit per SPI)

const GICD_CTLR_RWP: u32 = 1 << 31;
const GICD_CTLR_ARE_NS: u32 = 1 << 4;
const GICD_CTLR_ENABLE_GRP1_NS: u32 = 1 << 1;

// GICv2 GICC register offsets
const GICC_CTLR: usize = 0x000;
const GICC_PMR: usize = 0x004;
const GICC_IAR: usize = 0x00C;
const GICC_EOIR: usize = 0x010;

// GICv3 GICR register offsets (RD_base at +0x00000, SGI_base at +0x10000)
const GICR_WAKER: usize = 0x014;
const GICR_WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
const GICR_WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;
const GICR_SGI_BASE: usize = 0x1_0000;
const GICR_IGROUPR0: usize = GICR_SGI_BASE + 0x080;
const GICR_ISENABLER0: usize = GICR_SGI_BASE + 0x100;
const GICR_ICENABLER0: usize = GICR_SGI_BASE + 0x180;
const GICR_IPRIORITYR: usize = GICR_SGI_BASE + 0x400;
const GICR_ICFGR1: usize = GICR_SGI_BASE + 0xC04;
const GICR_IGRPMODR0: usize = GICR_SGI_BASE + 0xD00;

static GICD_VA: AtomicU64 = AtomicU64::new(0);
static GICC_VA: AtomicU64 = AtomicU64::new(0);
static GICR_VA: AtomicU64 = AtomicU64::new(0);
static GIC_V3: AtomicBool = AtomicBool::new(false);
static CPU0_AFF: AtomicU64 = AtomicU64::new(0);
static IN_IRQ: AtomicU32 = AtomicU32::new(0);

/// Returns `true` if currently executing inside GIC IRQ dispatch context.
#[inline]
pub fn in_irq() -> bool {
    IN_IRQ.load(Ordering::Relaxed) != 0
}

const ZERO_HANDLER: AtomicUsize = AtomicUsize::new(0);
static IRQ_HANDLERS: [AtomicUsize; MAX_IRQS] = [ZERO_HANDLER; MAX_IRQS];

#[inline]
unsafe fn mmio_read32(base: usize, off: usize) -> u32 {
    ((base + off) as *const u32).read_volatile()
}

#[inline]
unsafe fn mmio_write32(base: usize, off: usize, val: u32) {
    ((base + off) as *mut u32).write_volatile(val);
}

#[inline]
unsafe fn mmio_write64(base: usize, off: usize, val: u64) {
    ((base + off) as *mut u64).write_volatile(val);
}

#[inline]
unsafe fn gicd_read(off: usize) -> u32 {
    mmio_read32(GICD_VA.load(Ordering::Relaxed) as usize, off)
}

#[inline]
unsafe fn gicd_write(off: usize, val: u32) {
    mmio_write32(GICD_VA.load(Ordering::Relaxed) as usize, off, val);
}

#[inline]
unsafe fn gicc_write(off: usize, val: u32) {
    mmio_write32(GICC_VA.load(Ordering::Relaxed) as usize, off, val);
}

#[inline]
unsafe fn gicd_wait_rwp() {
    for _ in 0..100_000 {
        if (gicd_read(GICD_CTLR) & GICD_CTLR_RWP) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

/// Extract GICv3 affinity routing value `(Aff3 << 32) | (Aff2 << 16) | (Aff1 << 8) | Aff0`
/// from `MPIDR_EL1` for single-core SPI targeting.
fn read_cpu0_affinity() -> u64 {
    let mpidr: u64;
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
    (mpidr & 0x00ff_ffff) | (mpidr & 0x0000_00ff_0000_0000)
}

/// Initialize GICv2 (MMIO GICD + GICC).
pub fn init(gicd_va: VirtAddr, gicc_va: VirtAddr) {
    GIC_V3.store(false, Ordering::Release);
    GICD_VA.store(gicd_va, Ordering::Release);
    GICC_VA.store(gicc_va, Ordering::Release);

    unsafe {
        // Disable distributor while configuring.
        gicd_write(GICD_CTLR, 0);

        let lines = (((gicd_read(GICD_TYPER) & 0x1f) + 1) * 32).min(MAX_IRQS as u32) as usize;

        // Disable all interrupts.
        for i in (0..lines).step_by(32) {
            gicd_write(GICD_ICENABLER + (i / 32) * 4, 0xffff_ffff);
        }

        // Set default priority (0x80) and route SPIs (32..) to CPU 0.
        for i in (0..lines).step_by(4) {
            gicd_write(GICD_IPRIORITYR + i, 0x8080_8080);
            if i >= 32 {
                gicd_write(GICD_ITARGETSR + i, 0x0101_0101);
            }
        }

        // Level-sensitive configuration for SPIs by default.
        for i in (32..lines).step_by(16) {
            gicd_write(GICD_ICFGR + (i / 16) * 4, 0);
        }

        // Enable distributor.
        gicd_write(GICD_CTLR, 1);

        // CPU interface: allow all priorities, enable signaling.
        gicc_write(GICC_PMR, 0xff);
        gicc_write(GICC_CTLR, 1);
    }
}

/// Initialize GICv3 (MMIO GICD + GICR + `ICC_*_EL1` system registers).
pub fn init_v3(gicd_va: VirtAddr, gicr_va: VirtAddr) {
    let aff = read_cpu0_affinity();
    CPU0_AFF.store(aff, Ordering::Release);
    GICD_VA.store(gicd_va, Ordering::Release);
    GICR_VA.store(gicr_va, Ordering::Release);
    GIC_V3.store(true, Ordering::Release);

    let gicd = gicd_va as usize;
    let gicr = gicr_va as usize;

    unsafe {
        // 1. Distributor: disable, configure Non-Secure Group 1 SPIs, enable ARE_NS + EnableGrp1NS.
        gicd_write(GICD_CTLR, 0);
        gicd_wait_rwp();

        let lines = (((gicd_read(GICD_TYPER) & 0x1f) + 1) * 32).min(MAX_IRQS as u32) as usize;

        for i in (32..lines).step_by(32) {
            gicd_write(GICD_IGROUPR + (i / 32) * 4, 0xffff_ffff);
            gicd_write(GICD_ICENABLER + (i / 32) * 4, 0xffff_ffff);
        }
        for i in (32..lines).step_by(4) {
            gicd_write(GICD_IPRIORITYR + i, 0x8080_8080);
        }
        for i in (32..lines).step_by(16) {
            gicd_write(GICD_ICFGR + (i / 16) * 4, 0);
        }
        for i in 32..lines {
            mmio_write64(gicd, GICD_IROUTER + i * 8, aff);
        }

        gicd_write(GICD_CTLR, GICD_CTLR_ARE_NS | GICD_CTLR_ENABLE_GRP1_NS);
        gicd_wait_rwp();

        // 2. Redistributor (CPU 0): wake up and configure SGIs/PPIs (0..32) as Group 1 NS.
        let waker = mmio_read32(gicr, GICR_WAKER);
        mmio_write32(gicr, GICR_WAKER, waker & !GICR_WAKER_PROCESSOR_SLEEP);
        for _ in 0..100_000 {
            if (mmio_read32(gicr, GICR_WAKER) & GICR_WAKER_CHILDREN_ASLEEP) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        mmio_write32(gicr, GICR_IGROUPR0, 0xffff_ffff);
        mmio_write32(gicr, GICR_IGRPMODR0, 0);
        mmio_write32(gicr, GICR_ICENABLER0, 0xffff_ffff);
        for i in (0..32).step_by(4) {
            mmio_write32(gicr, GICR_IPRIORITYR + i, 0x8080_8080);
        }
        mmio_write32(gicr, GICR_ICFGR1, 0);

        // 3. CPU interface via system registers (ICC_*_EL1).
        let sre: u64;
        asm!("mrs {}, S3_0_C12_C12_5", out(reg) sre, options(nomem, nostack));
        asm!(
            "msr S3_0_C12_C12_5, {sre}", // ICC_SRE_EL1 (SRE=1)
            "isb",
            "msr S3_0_C4_C6_0, {pmr}",   // ICC_PMR_EL1 = 0xff
            "msr S3_0_C12_C12_3, xzr",   // ICC_BPR1_EL1 = 0
            "msr S3_0_C12_C12_4, xzr",   // ICC_CTLR_EL1 = 0 (EOImode=0)
            "msr S3_0_C12_C12_7, {one}", // ICC_IGRPEN1_EL1 = 1
            "isb",
            sre = in(reg) (sre | 1u64),
            pmr = in(reg) 0xffu64,
            one = in(reg) 1u64,
            options(nomem, nostack)
        );
    }
}

pub fn register_irq(intid: u32, handler: fn()) {
    let idx = intid as usize;
    if idx < MAX_IRQS {
        IRQ_HANDLERS[idx].store(handler as usize, Ordering::Release);
    }
}

pub fn enable_irq(intid: u32) {
    let idx = intid as usize;
    if idx >= MAX_IRQS || GICD_VA.load(Ordering::Acquire) == 0 {
        return;
    }
    unsafe {
        if GIC_V3.load(Ordering::Acquire) {
            if idx < 32 {
                let gicr = GICR_VA.load(Ordering::Acquire) as usize;
                mmio_write32(gicr, GICR_ISENABLER0, 1u32 << idx);
            } else {
                let gicd = GICD_VA.load(Ordering::Acquire) as usize;
                let aff = CPU0_AFF.load(Ordering::Relaxed);
                mmio_write64(gicd, GICD_IROUTER + idx * 8, aff);
                gicd_write(GICD_ISENABLER + (idx / 32) * 4, 1u32 << (idx % 32));
            }
        } else {
            if idx >= 32 {
                // Route SPI to CPU 0.
                let base = GICD_VA.load(Ordering::Relaxed) as usize;
                ((base + GICD_ITARGETSR + idx) as *mut u8).write_volatile(1);
            }
            gicd_write(GICD_ISENABLER + (idx / 32) * 4, 1u32 << (idx % 32));
        }
    }
}

struct IrqContextGuard;

impl Drop for IrqContextGuard {
    #[inline]
    fn drop(&mut self) {
        IN_IRQ.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Acknowledge and dispatch all pending GICv2 / GICv3 IRQs lock-free.
pub fn dispatch_irq() {
    IN_IRQ.fetch_add(1, Ordering::Relaxed);
    let _irq_guard = IrqContextGuard;

    if GIC_V3.load(Ordering::Acquire) {
        for _ in 0..64 {
            let iar: u64;
            unsafe {
                asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nomem, nostack));
                asm!("dsb sy", options(nomem, nostack));
            }
            let intid = (iar & 0x00ff_ffff) as u32;
            if intid >= 1020 {
                break;
            }
            let raw = if (intid as usize) < MAX_IRQS {
                IRQ_HANDLERS[intid as usize].load(Ordering::Acquire)
            } else {
                0
            };
            if raw != 0 {
                let f: fn() = unsafe { core::mem::transmute(raw) };
                f();
                unsafe {
                    asm!("msr S3_0_C12_C12_1, {}", "isb", in(reg) iar, options(nomem, nostack));
                }
            } else {
                unsafe {
                    asm!("msr S3_0_C12_C12_1, {}", "isb", in(reg) iar, options(nomem, nostack));
                }
                break;
            }
        }
        return;
    }

    let gicc = GICC_VA.load(Ordering::Acquire) as usize;
    if gicc == 0 {
        return;
    }
    for _ in 0..64 {
        let iar = unsafe { ((gicc + GICC_IAR) as *const u32).read_volatile() };
        let intid = iar & 0x3ff;
        if intid >= 1020 {
            // Spurious or no more pending interrupts.
            break;
        }
        let raw = if (intid as usize) < MAX_IRQS {
            IRQ_HANDLERS[intid as usize].load(Ordering::Acquire)
        } else {
            0
        };
        if raw != 0 {
            let f: fn() = unsafe { core::mem::transmute(raw) };
            f();
            unsafe { ((gicc + GICC_EOIR) as *mut u32).write_volatile(iar) };
        } else {
            unsafe { ((gicc + GICC_EOIR) as *mut u32).write_volatile(iar) };
            break;
        }
    }
}
