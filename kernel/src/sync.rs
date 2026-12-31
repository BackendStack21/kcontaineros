//! Core synchronization, address constants, memory scrubbing, and sanitization helpers.
//! Zero external crates (`core` only).

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, Ordering};

pub const PAGE_SIZE: usize = 4096;
pub const PAGE_SHIFT: usize = 12;

/// 39-bit TTBR1 high-half direct map offset for physical RAM.
pub const PHYS_OFFSET: u64 = 0xFFFF_FF80_0000_0000;
/// 39-bit TTBR1 MMIO mapping base.
pub const MMIO_OFFSET: u64 = 0xFFFF_FFC0_0000_0000;

/// User address space bounds (39-bit TTBR0).
pub const MMAP_MIN_ADDR: u64 = 0x0000_0000_0001_0000;
pub const USER_END: u64 = 0x0000_007F_FFFF_0000;

pub type PhysAddr = u64;
pub type VirtAddr = u64;

#[inline]
pub const fn pa_to_va(pa: PhysAddr) -> VirtAddr {
    pa.wrapping_add(PHYS_OFFSET)
}

#[inline]
pub const fn va_to_pa(va: VirtAddr) -> PhysAddr {
    va.wrapping_sub(PHYS_OFFSET)
}

#[inline]
pub const fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

#[inline]
pub const fn checked_align_up(v: u64, a: u64) -> Option<u64> {
    if a == 0 || !a.is_power_of_two() {
        return None;
    }
    match v.checked_add(a - 1) {
        Some(x) => Some(x & !(a - 1)),
        None => None,
    }
}

#[inline]
pub const fn align_down(v: u64, a: u64) -> u64 {
    v & !(a - 1)
}

/// Volatile zero-scrubbing that the compiler cannot optimize away.
/// Privacy invariant: used on frame free, heap free, tmpfs unlink/truncate,
/// pipe/socket drop, framebuffer release, FDT rng-seed scrub, and CSPRNG state.
#[inline(never)]
pub fn zero_volatile(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let mut i = 0;
    // Fast 8-byte volatile writes when aligned.
    if (ptr as usize) % 8 == 0 {
        let words = len / 8;
        let wptr = ptr as *mut u64;
        let mut w = 0;
        while w < words {
            unsafe { wptr.add(w).write_volatile(0) };
            w += 1;
        }
        i = words * 8;
    }
    while i < len {
        unsafe { ptr.add(i).write_volatile(0) };
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
pub fn zero_slice_volatile(buf: &mut [u8]) {
    zero_volatile(buf.as_mut_ptr(), buf.len());
}

/// Sanitize untrusted bytes into printable ASCII (`0x20..=0x7E`), replacing
/// control/escape/non-ASCII bytes with `?`.
pub fn sanitize_ascii_into(src: &[u8], dst: &mut [u8]) -> usize {
    let n = src.len().min(dst.len());
    for i in 0..n {
        let b = src[i];
        dst[i] = if (0x20..=0x7e).contains(&b) { b } else { b'?' };
    }
    n
}

/// Read current DAIF interrupt mask bits and disable IRQs.
#[inline]
pub fn irq_save() -> u64 {
    let daif: u64;
    unsafe {
        asm!("mrs {}, daif", "msr daifset, #2", out(reg) daif, options(nomem, nostack));
    }
    daif
}

/// Restore previously saved DAIF bits.
#[inline]
pub fn irq_restore(daif: u64) {
    unsafe {
        asm!("msr daif, {}", in(reg) daif, options(nomem, nostack));
    }
}

static SPINLOCK_DEPTH: AtomicU32 = AtomicU32::new(0);

/// Returns `true` if the current CPU holds at least one `IrqSpinLock`.
#[inline]
pub fn in_spinlock() -> bool {
    SPINLOCK_DEPTH.load(Ordering::Relaxed) != 0
}

#[inline(never)]
fn raw_lock(locked: &AtomicBool) -> u64 {
    let saved_daif = irq_save();
    while locked
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    SPINLOCK_DEPTH.fetch_add(1, Ordering::Relaxed);
    saved_daif
}

#[inline(never)]
fn raw_try_lock(locked: &AtomicBool) -> Option<u64> {
    let saved_daif = irq_save();
    if locked
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        SPINLOCK_DEPTH.fetch_add(1, Ordering::Relaxed);
        Some(saved_daif)
    } else {
        irq_restore(saved_daif);
        None
    }
}

#[inline(never)]
fn raw_unlock(locked: &AtomicBool, saved_daif: u64) {
    SPINLOCK_DEPTH.fetch_sub(1, Ordering::Relaxed);
    locked.store(false, Ordering::Release);
    irq_restore(saved_daif);
}

/// IRQ-safe spinlock for single-core and SMP safety without external crates.
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

pub struct IrqSpinGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    saved_daif: u64,
}

impl<T> IrqSpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub fn lock(&self) -> IrqSpinGuard<'_, T> {
        let saved_daif = raw_lock(&self.locked);
        IrqSpinGuard {
            lock: self,
            saved_daif,
        }
    }

    #[inline]
    pub fn try_lock(&self) -> Option<IrqSpinGuard<'_, T>> {
        let saved_daif = raw_try_lock(&self.locked)?;
        Some(IrqSpinGuard {
            lock: self,
            saved_daif,
        })
    }
}

impl<T> Deref for IrqSpinGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        raw_unlock(&self.lock.locked, self.saved_daif);
    }
}
