//! ARM Generic Timer (EL1 Virtual Timer, PPI INTID 27).
//! Works uniformly across QEMU TCG (GICv2/GICv3), Linux ARM64 KVM, and macOS HVF.
//! Provides monotonic clock (`monotonic_ns`, `uptime_secs_and_centis`) and 100 Hz tick IRQ.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use crate::arch::gic;

/// EL1 virtual timer PPI on ARM64 `virt` (GICv2 and GICv3).
pub const TIMER_INTID: u32 = 27;
/// Tick frequency in Hz (10 ms tick).
pub const TICK_HZ: u64 = 100;

static FREQ: AtomicU64 = AtomicU64::new(62_500_000);
static TICK_INTERVAL: AtomicU64 = AtomicU64::new(625_000);
static NS_MULT: AtomicU64 = AtomicU64::new(16u64 << 32);
static NS_SHIFT: AtomicU32 = AtomicU32::new(32);
static BOOT_CNT: AtomicU64 = AtomicU64::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn read_cntfrq() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
pub fn read_cntvct() -> u64 {
    let v: u64;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
fn rearm() {
    let interval = TICK_INTERVAL.load(Ordering::Relaxed).max(1);
    unsafe {
        asm!(
            "msr cntv_tval_el0, {ival}",
            "mov x9, #1",
            "msr cntv_ctl_el0, x9",
            ival = in(reg) interval,
            out("x9") _,
            options(nomem, nostack)
        );
    }
}

fn on_timer_irq() {
    rearm();
    TICKS.fetch_add(1, Ordering::Relaxed);
    crate::proc::sched::on_timer_tick();
}

pub fn init() {
    let freq = read_cntfrq().max(1);
    FREQ.store(freq, Ordering::Release);
    TICK_INTERVAL.store((freq / TICK_HZ).max(1), Ordering::Release);
    // 1_000_000_000 << 32 = 4_294_967_296_000_000_000 < u64::MAX, so pure u64 division
    // computes an exact-or-sub-ppb fixed-point multiplier with zero u128 division.
    const SHIFT: u32 = 32;
    let num = 1_000_000_000u64 << SHIFT;
    let mult = (num.saturating_add(freq / 2) / freq).max(1);
    NS_MULT.store(mult, Ordering::Release);
    NS_SHIFT.store(SHIFT, Ordering::Release);
    BOOT_CNT.store(read_cntvct(), Ordering::Release);
    gic::register_irq(TIMER_INTID, on_timer_irq);
    gic::enable_irq(TIMER_INTID);
    rearm();
}

/// Monotonic nanoseconds elapsed since timer initialization (fixed-point, zero u128 division).
pub fn monotonic_ns() -> u64 {
    let boot = BOOT_CNT.load(Ordering::Relaxed);
    let now = read_cntvct().saturating_sub(boot);
    let mult = NS_MULT.load(Ordering::Relaxed);
    let shift = NS_SHIFT.load(Ordering::Relaxed);
    (((now as u128) * (mult as u128)) >> shift) as u64
}

/// Uptime as `(whole_seconds, centiseconds 0..99)` for `/proc/uptime`.
pub fn uptime_secs_and_centis() -> (u64, u64) {
    let ns = monotonic_ns();
    let secs = ns / 1_000_000_000;
    let centis = (ns % 1_000_000_000) / 10_000_000;
    (secs, centis)
}

pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}
