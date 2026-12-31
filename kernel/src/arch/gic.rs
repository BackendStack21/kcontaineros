//! ARM GICv2 interrupt controller driver and IRQ handler registry.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use crate::sync::VirtAddr;

const MAX_IRQS: usize = 256;

// GICD registers
const GICD_CTLR: usize = 0x000;
const GICD_TYPER: usize = 0x004;
const GICD_ISENABLER: usize = 0x100;
const GICD_ICENABLER: usize = 0x180;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_ITARGETSR: usize = 0x800;
const GICD_ICFGR: usize = 0xC00;

// GICC registers
const GICC_CTLR: usize = 0x000;
const GICC_PMR: usize = 0x004;
const GICC_IAR: usize = 0x00C;
const GICC_EOIR: usize = 0x010;

static GICD_VA: AtomicU64 = AtomicU64::new(0);
static GICC_VA: AtomicU64 = AtomicU64::new(0);
static IN_IRQ: AtomicU32 = AtomicU32::new(0);

/// Returns `true` if currently executing inside GIC IRQ dispatch context.
#[inline]
pub fn in_irq() -> bool {
    IN_IRQ.load(Ordering::Relaxed) != 0
}

const ZERO_HANDLER: AtomicUsize = AtomicUsize::new(0);
static IRQ_HANDLERS: [AtomicUsize; MAX_IRQS] = [ZERO_HANDLER; MAX_IRQS];

#[inline]
unsafe fn gicd_read(off: usize) -> u32 {
    let base = GICD_VA.load(Ordering::Relaxed) as usize;
    ((base + off) as *const u32).read_volatile()
}

#[inline]
unsafe fn gicd_write(off: usize, val: u32) {
    let base = GICD_VA.load(Ordering::Relaxed) as usize;
    ((base + off) as *mut u32).write_volatile(val);
}

#[inline]
unsafe fn gicc_write(off: usize, val: u32) {
    let base = GICC_VA.load(Ordering::Relaxed) as usize;
    ((base + off) as *mut u32).write_volatile(val);
}

pub fn init(gicd_va: VirtAddr, gicc_va: VirtAddr) {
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
        if idx >= 32 {
            // Route SPI to CPU 0.
            let base = GICD_VA.load(Ordering::Relaxed) as usize;
            ((base + GICD_ITARGETSR + idx) as *mut u8).write_volatile(1);
        }
        gicd_write(GICD_ISENABLER + (idx / 32) * 4, 1u32 << (idx % 32));
    }
}

struct IrqContextGuard;

impl Drop for IrqContextGuard {
    #[inline]
    fn drop(&mut self) {
        IN_IRQ.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Acknowledge and dispatch all pending GICv2 IRQs lock-free.
pub fn dispatch_irq() {
    IN_IRQ.fetch_add(1, Ordering::Relaxed);
    let _irq_guard = IrqContextGuard;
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
