//! VirtIO-Input Driver (VirtIO Device ID 18: keyboard, mouse, tablet).
//!
//! Pre-posts 32 device-writable 8-byte `VirtioInputEvent` slots on `eventq`,
//! converts incoming events into Linux AArch64 24-byte `struct input_event`
//! timestamped via `arch::timer::monotonic_ns()`, buffers them in a 256-entry
//! ring buffer, and registers into `drivers::evdev` (`/dev/input/eventN`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};
use crate::arch::gic::{enable_irq, register_irq};
use crate::arch::timer::monotonic_ns;
use crate::drivers::evdev;
use crate::drivers::traits::{
    BusKind, DeviceDesc, DmaBuf, Driver, InputDevice, InputEvent, InputKind,
};
use crate::drivers::virtio::{
    dsb_sy, VirtioMmio, VirtqBuf, Virtqueue, QUEUE_SIZE, VIRTIO_DEV_INPUT, VIRTIO_MMIO_STATUS,
};
use crate::errno::{KResult, ENOMEM, ENOSPC};
use crate::kprintln;
use crate::mm::frame::{alloc_dma_pages, free_dma_pages};
use crate::sync::{zero_volatile, IrqSpinLock};

const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;

const EV_KEY: u8 = 0x01;
const EV_REL: u8 = 0x02;
const EV_ABS: u8 = 0x03;

const EVENT_SLOTS: usize = 32;
const RING_CAP: usize = 256;
const INVALID_SLOT: u8 = 0xFF;

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct VirtioInputRawEvent {
    type_: u16,
    code: u16,
    value: u32,
}

struct EventRing {
    buf: Box<[InputEvent]>,
    head: usize,
    tail: usize,
    count: usize,
}

impl Drop for EventRing {
    fn drop(&mut self) {
        // Privacy invariant: volatile-scrub any unconsumed events before freeing heap ring.
        zero_volatile(
            self.buf.as_mut_ptr() as *mut u8,
            self.buf.len() * core::mem::size_of::<InputEvent>(),
        );
    }
}

impl EventRing {
    fn try_new() -> KResult<Self> {
        let mut v = Vec::new();
        v.try_reserve_exact(RING_CAP).map_err(|_| ENOMEM)?;
        v.resize(RING_CAP, InputEvent::default());
        Ok(Self {
            buf: v.into_boxed_slice(),
            head: 0,
            tail: 0,
            count: 0,
        })
    }

    fn push(&mut self, ev: InputEvent) {
        if self.count == RING_CAP {
            // Drop oldest event to keep latest input responsive (slot is immediately overwritten below).
            self.head = (self.head + 1) & (RING_CAP - 1);
            self.count -= 1;
        }
        self.buf[self.tail] = ev;
        self.tail = (self.tail + 1) & (RING_CAP - 1);
        self.count += 1;
    }

    fn pop(&mut self) -> Option<InputEvent> {
        if self.count == 0 {
            return None;
        }
        let ev = self.buf[self.head];
        // Privacy invariant: volatile-scrub consumed keystrokes/events from kernel ring.
        zero_volatile(
            (&mut self.buf[self.head] as *mut InputEvent) as *mut u8,
            core::mem::size_of::<InputEvent>(),
        );
        self.head = (self.head + 1) & (RING_CAP - 1);
        self.count -= 1;
        Some(ev)
    }

    fn is_empty(&self) -> bool {
        self.count == 0
    }
}

struct VirtioInputInner {
    mmio: VirtioMmio,
    eventq: Virtqueue,
    slots_dma: DmaBuf,
    /// Map descriptor head index -> event slot index (0..EVENT_SLOTS), or `INVALID_SLOT`.
    desc_to_slot: [u8; QUEUE_SIZE],
    ring: EventRing,
    evdev_idx: usize,
}

impl Drop for VirtioInputInner {
    fn drop(&mut self) {
        free_dma_pages(self.slots_dma);
    }
}

impl VirtioInputInner {
    fn repost_slot(&mut self, slot: usize) {
        let off = slot * core::mem::size_of::<VirtioInputRawEvent>();
        let buf = VirtqBuf {
            phys: self.slots_dma.phys + off as u64,
            len: core::mem::size_of::<VirtioInputRawEvent>() as u32,
            device_writable: true,
        };
        if let Some(head) = self.eventq.push_chain(&[buf]) {
            if (head as usize) < self.desc_to_slot.len() {
                self.desc_to_slot[head as usize] = slot as u8;
            }
        }
    }

    /// Drain at most `EVENT_SLOTS` completions per call (bounded IRQ-off work),
    /// validating `len >= 8` and `desc_to_slot`, sampling `monotonic_ns()` once per batch,
    /// and volatile-scrubbing each consumed DMA slot before reposting.
    fn drain_used(&mut self) -> bool {
        let mut got_events = false;
        let mut reposted = false;
        let mut batch_ts: Option<(i64, i64)> = None;
        let raw_size = core::mem::size_of::<VirtioInputRawEvent>();

        for _ in 0..EVENT_SLOTS {
            let Some((head, len)) = self.eventq.pop_used() else {
                break;
            };
            if (head as usize) >= self.desc_to_slot.len() {
                continue;
            }
            let slot_u8 = self.desc_to_slot[head as usize];
            self.desc_to_slot[head as usize] = INVALID_SLOT;
            if slot_u8 == INVALID_SLOT {
                continue;
            }
            let slot = slot_u8 as usize;
            if slot >= EVENT_SLOTS {
                continue;
            }

            let slot_va = self.slots_dma.virt as usize + slot * raw_size;
            if (len as usize) < raw_size {
                zero_volatile(slot_va as *mut u8, raw_size);
                self.repost_slot(slot);
                reposted = true;
                continue;
            }

            let raw = unsafe { core::ptr::read_volatile(slot_va as *const VirtioInputRawEvent) };
            // Privacy invariant: volatile-scrub consumed DMA slot before reposting to hardware.
            zero_volatile(slot_va as *mut u8, raw_size);

            let (tv_sec, tv_usec) = *batch_ts.get_or_insert_with(|| {
                let ns = monotonic_ns();
                ((ns / 1_000_000_000) as i64, ((ns % 1_000_000_000) / 1_000) as i64)
            });
            let ev = InputEvent {
                tv_sec,
                tv_usec,
                type_: raw.type_,
                code: raw.code,
                value: raw.value as i32,
            };
            self.ring.push(ev);
            self.repost_slot(slot);
            reposted = true;
            got_events = true;
        }
        if reposted {
            self.mmio.notify_queue(0);
        }
        got_events
    }
}

pub struct VirtioInputDevice {
    name: &'static str,
    kind: InputKind,
    inner: IrqSpinLock<VirtioInputInner>,
}

unsafe impl Send for VirtioInputDevice {}
unsafe impl Sync for VirtioInputDevice {}

impl InputDevice for VirtioInputDevice {
    fn name(&self) -> &'static str {
        self.name
    }

    fn kind(&self) -> InputKind {
        self.kind
    }

    fn pop_event(&self) -> Option<InputEvent> {
        let mut g = self.inner.lock();
        g.drain_used();
        g.ring.pop()
    }

    fn pop_events(&self, out: &mut [InputEvent]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let mut g = self.inner.lock();
        g.drain_used();
        let mut n = 0usize;
        while n < out.len() {
            if let Some(ev) = g.ring.pop() {
                out[n] = ev;
                n += 1;
            } else {
                break;
            }
        }
        n
    }

    fn has_events(&self) -> bool {
        let mut g = self.inner.lock();
        g.drain_used();
        !g.ring.is_empty()
    }

    fn on_irq(&self) {
        let (got, evdev_idx) = {
            let mut g = self.inner.lock();
            g.mmio.ack_interrupt();
            let got = g.drain_used();
            (got, g.evdev_idx)
        };
        if got {
            evdev::notify_input_ready(evdev_idx);
        }
    }
}

// Static IRQ dispatch slots (up to 4 VirtIO input devices: keyboard, mouse, tablet, extra).
// `INPUT_IRQ_SLOTS` retains the `Arc` for `'static` lifetime; `INPUT_IRQ_PTRS` enables
// lock-free, allocation-free IRQ dispatch without taking `INPUT_IRQ_SLOTS.lock()` or cloning `Arc`.
const MAX_INPUT_IRQS: usize = 4;
static INPUT_IRQ_SLOTS: IrqSpinLock<[Option<Arc<VirtioInputDevice>>; MAX_INPUT_IRQS]> =
    IrqSpinLock::new([None, None, None, None]);
static INPUT_IRQ_PTRS: [AtomicPtr<VirtioInputDevice>; MAX_INPUT_IRQS] = [
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
];

#[inline]
fn dispatch_slot(idx: usize) {
    let ptr = INPUT_IRQ_PTRS[idx].load(Ordering::Acquire);
    if !ptr.is_null() {
        unsafe { (*ptr).on_irq() };
    }
}

fn irq_slot_0() {
    dispatch_slot(0);
}
fn irq_slot_1() {
    dispatch_slot(1);
}
fn irq_slot_2() {
    dispatch_slot(2);
}
fn irq_slot_3() {
    dispatch_slot(3);
}

const IRQ_HANDLERS: [fn(); MAX_INPUT_IRQS] = [irq_slot_0, irq_slot_1, irq_slot_2, irq_slot_3];

fn query_input_config(mmio: &VirtioMmio) -> (&'static str, InputKind) {
    // Check EV_BITS for EV_REL, EV_ABS, EV_KEY.
    let has_ev = |subsel: u8| -> bool {
        mmio.write_cfg_u8(0, VIRTIO_INPUT_CFG_EV_BITS);
        mmio.write_cfg_u8(1, subsel);
        dsb_sy();
        mmio.read_cfg_u8(2) > 0
    };

    let has_rel = has_ev(EV_REL);
    let has_abs = has_ev(EV_ABS);
    let has_key = has_ev(EV_KEY);

    // Also query ID_NAME for sanity (reset selector cleanly afterwards).
    mmio.write_cfg_u8(0, VIRTIO_INPUT_CFG_ID_NAME);
    mmio.write_cfg_u8(1, 0);
    dsb_sy();
    let _name_len = mmio.read_cfg_u8(2);

    if has_abs {
        ("virtio-tablet", InputKind::Tablet)
    } else if has_rel {
        ("virtio-mouse", InputKind::Pointer)
    } else if has_key {
        ("virtio-keyboard", InputKind::Keyboard)
    } else {
        ("virtio-input", InputKind::Generic)
    }
}

pub struct VirtioInputDriver;

pub static VIRTIO_INPUT_DRIVER: VirtioInputDriver = VirtioInputDriver;

impl Driver for VirtioInputDriver {
    fn name(&self) -> &'static str {
        "virtio-input"
    }

    fn bus(&self) -> BusKind {
        BusKind::VirtioMmio
    }

    fn matches(&self, desc: &DeviceDesc) -> bool {
        desc.virtio_device_id == VIRTIO_DEV_INPUT
    }

    fn probe(&self, desc: &DeviceDesc) -> KResult<()> {
        let mmio = VirtioMmio::from_desc(desc)?;
        mmio.init_device(0)?;

        let (dev_name, kind) = query_input_config(&mmio);
        let ring = EventRing::try_new()?;
        let eventq = Virtqueue::init(&mmio, 0)?;
        let slots_dma = alloc_dma_pages(1).ok_or(ENOMEM)?;
        mmio.driver_ok();

        let mut inner = VirtioInputInner {
            mmio,
            eventq,
            slots_dma,
            desc_to_slot: [INVALID_SLOT; QUEUE_SIZE],
            ring,
            evdev_idx: 0,
        };

        let post_count = (inner.eventq.size() as usize).min(EVENT_SLOTS);
        for slot in 0..post_count {
            inner.repost_slot(slot);
        }
        inner.mmio.notify_queue(0);

        let dev = Arc::new(VirtioInputDevice {
            name: dev_name,
            kind,
            inner: IrqSpinLock::new(inner),
        });

        let Some(evdev_idx) = evdev::register_input(dev.clone()) else {
            // Reset device before dropping VirtioInputInner so hardware stops DMA before freeing.
            dev.inner.lock().mmio.write32(VIRTIO_MMIO_STATUS, 0);
            dsb_sy();
            return Err(ENOSPC);
        };
        dev.inner.lock().evdev_idx = evdev_idx;

        if let Some(intid) = desc.irq {
            let mut slots = INPUT_IRQ_SLOTS.lock();
            if let Some(slot_idx) = slots.iter().position(|s| s.is_none()) {
                let raw_ptr = Arc::as_ptr(&dev) as *mut VirtioInputDevice;
                slots[slot_idx] = Some(dev);
                INPUT_IRQ_PTRS[slot_idx].store(raw_ptr, Ordering::Release);
                drop(slots);
                register_irq(intid, IRQ_HANDLERS[slot_idx]);
                enable_irq(intid);
            }
        }

        kprintln!(
            "drivers: {} online -> /dev/input/event{}",
            dev_name,
            evdev_idx
        );
        Ok(())
    }
}
