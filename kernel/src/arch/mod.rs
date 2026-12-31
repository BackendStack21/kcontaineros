//! ARM64 (AArch64) architecture support for QEMU `virt` (GICv2, Generic Timer, 39-bit MMU).

pub mod boot;
pub mod context;
pub mod fdt;
pub mod gic;
pub mod mmu;
pub mod psci;
pub mod timer;
pub mod trap;

use core::arch::asm;

/// Enable EL1 IRQ delivery (clears PSTATE.I).
#[inline]
pub fn enable_irqs() {
    unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) };
}

/// Disable EL1 IRQ delivery (sets PSTATE.I).
#[inline]
pub fn disable_irqs() {
    unsafe { asm!("msr daifset, #2", options(nomem, nostack)) };
}

/// Wait for an interrupt (sleeps CPU until next IRQ; QEMU yields host CPU).
#[inline]
pub fn wfi() {
    unsafe { asm!("wfi", options(nomem, nostack)) };
}
