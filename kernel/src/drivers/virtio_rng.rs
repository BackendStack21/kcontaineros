//! VirtIO-RNG Hardware Entropy Driver (VirtIO Device ID 4).
//!
//! Implements `EntropyDevice` and registers itself as the primary hardware
//! entropy source for `sec::rng` (ChaCha20 CSPRNG). Volatile-scrubs its DMA
//! bounce buffer after every transfer so raw entropy never lingers in RAM.

use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::arch::gic::{enable_irq, register_irq};
use crate::arch::timer::monotonic_ns;
use crate::drivers::traits::{BusKind, DeviceDesc, DmaBuf, Driver, EntropyDevice};
use crate::drivers::virtio::{VirtioMmio, VirtqBuf, Virtqueue, VIRTIO_DEV_RNG};
use crate::errno::{Errno, KResult, EBUSY, EIO, ENOMEM};
use crate::kprintln;
use crate::mm::frame::{alloc_dma_pages, free_dma_pages};
use crate::proc::sched::{current_pid, yield_now, WaitQueue};
use crate::sec::rng;
use crate::sync::{zero_volatile, IrqSpinLock, PAGE_SIZE};

/// Monotonic completion deadline per VirtIO-RNG chunk (200 ms).
const RNG_TIMEOUT_NS: u64 = 200_000_000;

/// Lock-free IRQ-context MMIO accessor for acknowledging VirtIO-RNG interrupts.
struct IrqMmioCell {
    ready: AtomicBool,
    mmio: UnsafeCell<Option<VirtioMmio>>,
}

unsafe impl Sync for IrqMmioCell {}

impl IrqMmioCell {
    const fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            mmio: UnsafeCell::new(None),
        }
    }

    fn set(&self, mmio: VirtioMmio) {
        if !self.ready.load(Ordering::Acquire) {
            unsafe {
                *self.mmio.get() = Some(mmio);
            }
            self.ready.store(true, Ordering::Release);
        }
    }

    #[inline]
    fn ack(&self) {
        if self.ready.load(Ordering::Acquire) {
            if let Some(mmio) = unsafe { *self.mmio.get() } {
                mmio.ack_interrupt();
            }
        }
    }
}

static RNG_IRQ_MMIO: IrqMmioCell = IrqMmioCell::new();
static RNG_IO_WQ: WaitQueue = WaitQueue::new();
static RNG_BUSY_WQ: WaitQueue = WaitQueue::new();

fn virtio_rng_irq_handler() {
    RNG_IRQ_MMIO.ack();
    RNG_IO_WQ.wake_all();
}

#[inline]
fn can_sleep_wait() -> bool {
    current_pid() != 0 && !crate::sync::in_spinlock() && !crate::arch::gic::in_irq()
}

fn wait_for_completion(has_irq: bool, deadline_ns: u64, mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..64u32 {
        if check() {
            return true;
        }
        core::hint::spin_loop();
    }
    if has_irq && can_sleep_wait() {
        while monotonic_ns() < deadline_ns {
            if RNG_IO_WQ.wait_until_timeout(deadline_ns, || check()) {
                return true;
            }
            if check() {
                return true;
            }
            if monotonic_ns() < deadline_ns {
                yield_now();
            }
        }
        return check();
    }
    while monotonic_ns() < deadline_ns {
        if check() {
            return true;
        }
        core::hint::spin_loop();
    }
    check()
}

struct VirtioRngInner {
    mmio: VirtioMmio,
    vq: Virtqueue,
    bounce: DmaBuf,
    busy: bool,
    faulted: bool,
    has_irq: bool,
}

impl Drop for VirtioRngInner {
    fn drop(&mut self) {
        free_dma_pages(self.bounce);
    }
}

pub struct VirtioRngDevice {
    inner: IrqSpinLock<VirtioRngInner>,
}

unsafe impl Send for VirtioRngDevice {}
unsafe impl Sync for VirtioRngDevice {}

impl VirtioRngDevice {
    fn acquire_busy(&self) -> Result<(u64, u64, bool), Errno> {
        let deadline = monotonic_ns().saturating_add(RNG_TIMEOUT_NS);
        loop {
            {
                let mut g = self.inner.lock();
                if g.faulted {
                    return Err(EIO);
                }
                if !g.busy {
                    g.busy = true;
                    return Ok((g.bounce.virt, g.bounce.phys, g.has_irq));
                }
            }
            if !can_sleep_wait() {
                return Err(EBUSY);
            }
            if monotonic_ns() >= deadline {
                return Err(EIO);
            }
            if !RNG_BUSY_WQ.wait_until_timeout(deadline, || {
                let g = self.inner.lock();
                !g.busy || g.faulted
            }) && monotonic_ns() < deadline
            {
                yield_now();
            }
        }
    }

    fn release_busy(&self, mark_faulted: bool) {
        {
            let mut g = self.inner.lock();
            if mark_faulted {
                g.faulted = true;
                g.mmio.ack_interrupt();
            }
            g.busy = false;
        }
        RNG_BUSY_WQ.wake_all();
    }
}

impl EntropyDevice for VirtioRngDevice {
    fn name(&self) -> &'static str {
        "virtio-rng"
    }

    fn fill_entropy(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }

        let mut total = 0usize;

        while total < out.len() {
            let chunk = (out.len() - total).min(PAGE_SIZE);
            let (bounce_virt, bounce_phys, has_irq) = match self.acquire_busy() {
                Ok(v) => v,
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            };

            let buf = VirtqBuf {
                phys: bounce_phys,
                len: chunk as u32,
                device_writable: true,
            };

            let submitted_id = {
                let mut g = self.inner.lock();
                let Some(id) = g.vq.push_chain(&[buf]) else {
                    g.busy = false;
                    drop(g);
                    RNG_BUSY_WQ.wake_all();
                    return if total > 0 { Ok(total) } else { Err(EIO) };
                };
                g.mmio.notify_queue(0);
                id
            };

            let deadline = monotonic_ns().saturating_add(RNG_TIMEOUT_NS);
            let mut completed_len: Option<usize> = None;

            let ok = wait_for_completion(has_irq, deadline, || {
                let mut g = self.inner.lock();
                while let Some((id, written)) = g.vq.pop_used() {
                    if id == submitted_id {
                        completed_len = Some((written as usize).min(chunk));
                        g.mmio.ack_interrupt();
                        return true;
                    }
                }
                false
            });

            if !ok {
                // Timeout: latch faulted so subsequent calls never reuse an in-flight DMA buffer.
                self.release_busy(true);
                return if total > 0 { Ok(total) } else { Err(EIO) };
            }

            let got = completed_len.unwrap_or(0);
            if got == 0 {
                zero_volatile(bounce_virt as *mut u8, chunk);
                self.release_busy(false);
                return if total > 0 { Ok(total) } else { Err(EIO) };
            }

            // Copy & volatile-scrub outside IrqSpinLock while `busy == true` guards `bounce`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bounce_virt as *const u8,
                    out.as_mut_ptr().add(total),
                    got,
                );
            }
            // Privacy invariant: scrub DMA bounce buffer immediately after copy.
            zero_volatile(bounce_virt as *mut u8, chunk);
            self.release_busy(false);
            total += got;
        }

        Ok(total)
    }
}

pub struct VirtioRngDriver;

pub static VIRTIO_RNG_DRIVER: VirtioRngDriver = VirtioRngDriver;

impl Driver for VirtioRngDriver {
    fn name(&self) -> &'static str {
        "virtio-rng"
    }

    fn bus(&self) -> BusKind {
        BusKind::VirtioMmio
    }

    fn matches(&self, desc: &DeviceDesc) -> bool {
        desc.virtio_device_id == VIRTIO_DEV_RNG
    }

    fn probe(&self, desc: &DeviceDesc) -> KResult<()> {
        let mmio = VirtioMmio::from_desc(desc)?;
        mmio.init_device(0)?;
        let vq = Virtqueue::init(&mmio, 0)?;
        let bounce = alloc_dma_pages(1).ok_or(ENOMEM)?;
        mmio.driver_ok();

        let has_irq = if let Some(intid) = desc.irq {
            RNG_IRQ_MMIO.set(mmio);
            register_irq(intid, virtio_rng_irq_handler);
            enable_irq(intid);
            true
        } else {
            false
        };

        let dev = Arc::new(VirtioRngDevice {
            inner: IrqSpinLock::new(VirtioRngInner {
                mmio,
                vq,
                bounce,
                busy: false,
                faulted: false,
                has_irq,
            }),
        });

        rng::register_hw_source(dev);
        kprintln!("drivers: virtio-rng online (CSPRNG hardware entropy source)");
        Ok(())
    }
}
