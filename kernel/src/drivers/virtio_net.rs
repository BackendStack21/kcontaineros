//! VirtIO-Net Hardware Driver (VirtIO Device ID 1, MMIO v2 modern + v1 legacy).
//!
//! Zero-dependency, opt-in network interface driver (`net=1` kernel bootarg).
//! When networking is disabled by default (`!sec::net_enabled()`), `matches()`
//! returns `false` so `VirtioMmioBus` leaves the NIC untouched (`disabled-by-policy(net)`).
//!
//! Privacy & safety invariants:
//! - Negotiates only `VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_F_VERSION_1`
//!   (disables `MRG_RXBUF`, checksum offload, and GSO/TSO for a fixed header length:
//!   12 bytes on modern v2, 10 bytes on legacy v1).
//! - Volatile-scrubs every RX DMA slot before re-posting and every completed TX DMA
//!   slot upon reclamation so packet payloads never linger in RAM.
//! - IRQ handler is lock-free and allocation-free: acknowledges VirtIO interrupt
//!   status and wakes the network wait queue via `crate::net::notify_rx_irq()`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::gic::{enable_irq, register_irq};
use crate::drivers::traits::{BusKind, DeviceDesc, DmaBuf, Driver, NetDevice};
use crate::drivers::virtio::{
    VirtioMmio, VirtqBuf, Virtqueue, QUEUE_SIZE, VIRTIO_DEV_NET, VIRTIO_F_VERSION_1,
};
use crate::errno::{KResult, EAGAIN, EINVAL, EMSGSIZE, ENODEV, ENOMEM};
use crate::fs::sysfs;
use crate::kprintln;
use crate::mm::frame::alloc_dma_pages;
use crate::sync::{zero_volatile, IrqSpinLock};

// VirtIO-Net feature bits (VirtIO spec 5.1.3).
const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_F_STATUS: u64 = 1 << 16;

// VirtIO-Net link status bit (VirtIO spec 5.1.4).
const VIRTIO_NET_S_LINK_UP: u16 = 1;

// Fallback locally administered MAC if device does not advertise VIRTIO_NET_F_MAC.
const DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

// DMA ring geometry: 2048B slots (2 slots per 4 KiB page).
const SLOT_SIZE: usize = 2048;
const RX_SLOTS: usize = 32;
const TX_SLOTS: usize = 16;
const RX_DMA_PAGES: usize = 16; // 16 * 4096 = 65536 B = 32 * 2048 B
const TX_DMA_PAGES: usize = 8; // 8 * 4096 = 32768 B = 16 * 2048 B

const MIN_ETH_FRAME: usize = 14;
const MAX_ETH_FRAME: usize = 1518;
const DEFAULT_MTU: usize = 1500;
const INVALID_SLOT: u8 = 0xFF;

/// Lock-free IRQ-context accessor for acknowledging VirtIO-Net interrupts.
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

static NET_REGISTERED: AtomicBool = AtomicBool::new(false);
static NET_IRQ_MMIO: IrqMmioCell = IrqMmioCell::new();

/// GICv2 interrupt handler for VirtIO-Net: lock-free, zero allocations.
fn virtio_net_irq_handler() {
    NET_IRQ_MMIO.ack();
    crate::net::notify_rx_irq();
}

struct VirtioNetRx {
    rxq: Virtqueue,
    dma: DmaBuf,
    desc_to_slot: [u8; QUEUE_SIZE],
    posted: [bool; RX_SLOTS],
    staged: Option<(usize, usize)>,
    reposted_pending: usize,
    slot_count: usize,
}

impl VirtioNetRx {
    fn repost_slot(&mut self, slot: usize) -> bool {
        if slot >= self.slot_count || self.posted[slot] {
            return false;
        }
        let off = slot * SLOT_SIZE;
        let buf = VirtqBuf {
            phys: self.dma.phys + off as u64,
            len: SLOT_SIZE as u32,
            device_writable: true,
        };
        if let Some(head) = self.rxq.push_chain(&[buf]) {
            if (head as usize) < self.desc_to_slot.len() {
                self.desc_to_slot[head as usize] = slot as u8;
                self.posted[slot] = true;
                self.reposted_pending += 1;
                return true;
            }
        }
        false
    }

    /// Pop at most `RX_SLOTS` completions, validating `desc_to_slot` & `posted`,
    /// scrubbing and reposting runts so a hostile device cannot hang the CPU.
    fn pop_next_valid(&mut self, hdr_len: usize) -> Option<(usize, usize)> {
        for _ in 0..RX_SLOTS {
            let (head, used_len) = self.rxq.pop_used()?;
            if (head as usize) >= self.desc_to_slot.len() {
                continue;
            }
            let slot_u8 = self.desc_to_slot[head as usize];
            self.desc_to_slot[head as usize] = INVALID_SLOT;
            if slot_u8 == INVALID_SLOT {
                continue;
            }
            let slot = slot_u8 as usize;
            if slot >= self.slot_count || !self.posted[slot] {
                continue;
            }
            self.posted[slot] = false;

            let total_len = (used_len as usize).min(SLOT_SIZE);
            if total_len <= hdr_len {
                if total_len > 0 {
                    let slot_va = self.dma.virt as usize + slot * SLOT_SIZE;
                    zero_volatile(slot_va as *mut u8, total_len);
                }
                self.repost_slot(slot);
                continue;
            }
            return Some((slot, total_len));
        }
        None
    }

    #[inline]
    fn flush_notify(&mut self, mmio: &VirtioMmio, force: bool) {
        let thresh = (self.slot_count / 2).clamp(1, 8);
        if self.reposted_pending > 0 && (force || self.reposted_pending >= thresh) {
            self.reposted_pending = 0;
            mmio.notify_queue(0);
        }
    }
}

struct VirtioNetTx {
    txq: Virtqueue,
    dma: DmaBuf,
    desc_to_slot: [u8; QUEUE_SIZE],
    in_use: [bool; TX_SLOTS],
    tx_slot_len: [u16; TX_SLOTS],
    slot_count: usize,
}

impl VirtioNetTx {
    /// Reclaim completed TX descriptors (bounded) and volatile-scrub their exact payload lengths.
    fn reclaim(&mut self) {
        for _ in 0..QUEUE_SIZE {
            let Some((head, _len)) = self.txq.pop_used() else {
                break;
            };
            if (head as usize) < self.desc_to_slot.len() {
                let slot_u8 = self.desc_to_slot[head as usize];
                self.desc_to_slot[head as usize] = INVALID_SLOT;
                if slot_u8 != INVALID_SLOT {
                    let slot = slot_u8 as usize;
                    if slot < self.slot_count && self.in_use[slot] {
                        let slen = (self.tx_slot_len[slot] as usize).min(SLOT_SIZE);
                        if slen > 0 {
                            let slot_va = self.dma.virt as usize + slot * SLOT_SIZE;
                            zero_volatile(slot_va as *mut u8, slen);
                        }
                        self.tx_slot_len[slot] = 0;
                        self.in_use[slot] = false;
                    }
                }
            }
        }
    }

    fn find_free_slot(&self) -> Option<usize> {
        self.in_use[..self.slot_count]
            .iter()
            .position(|&used| !used)
    }
}

pub struct VirtioNetDevice {
    mmio: VirtioMmio,
    mac: [u8; 6],
    hdr_len: usize,
    has_status: bool,
    rx_state: IrqSpinLock<VirtioNetRx>,
    tx_state: IrqSpinLock<VirtioNetTx>,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
}

unsafe impl Send for VirtioNetDevice {}
unsafe impl Sync for VirtioNetDevice {}

impl VirtioNetDevice {
    fn link_up(&self) -> bool {
        if !self.has_status {
            return true;
        }
        let lo = self.mmio.read_cfg_u8(6) as u16;
        let hi = self.mmio.read_cfg_u8(7) as u16;
        ((lo | (hi << 8)) & VIRTIO_NET_S_LINK_UP) != 0
    }
}

impl NetDevice for VirtioNetDevice {
    fn name(&self) -> &'static str {
        "eth0"
    }

    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn has_rx(&self) -> bool {
        let mut g = self.rx_state.lock();
        if g.staged.is_some() {
            return true;
        }
        if let Some(pkt) = g.pop_next_valid(self.hdr_len) {
            g.staged = Some(pkt);
            g.flush_notify(&self.mmio, false);
            true
        } else {
            g.flush_notify(&self.mmio, true);
            false
        }
    }

    fn reclaim_tx(&self) {
        self.tx_state.lock().reclaim();
        self.rx_state.lock().flush_notify(&self.mmio, true);
    }

    fn rx(&self, out: &mut [u8]) -> KResult<usize> {
        let mut g = self.rx_state.lock();
        let pkt = if let Some(p) = g.staged.take() {
            Some(p)
        } else {
            g.pop_next_valid(self.hdr_len)
        };
        let Some((slot, total_len)) = pkt else {
            g.flush_notify(&self.mmio, true);
            return Err(EAGAIN);
        };

        let slot_va = g.dma.virt as usize + slot * SLOT_SIZE;
        let payload_len = total_len - self.hdr_len;
        if payload_len > out.len() {
            zero_volatile(slot_va as *mut u8, total_len);
            g.repost_slot(slot);
            g.flush_notify(&self.mmio, true);
            return Err(EMSGSIZE);
        }

        unsafe {
            core::ptr::copy_nonoverlapping(
                (slot_va + self.hdr_len) as *const u8,
                out.as_mut_ptr(),
                payload_len,
            );
        }

        // Privacy invariant: volatile-zero exact received DMA bytes before re-posting.
        zero_volatile(slot_va as *mut u8, total_len);
        g.repost_slot(slot);
        g.flush_notify(&self.mmio, false);
        drop(g);

        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes
            .fetch_add(payload_len as u64, Ordering::Relaxed);
        Ok(payload_len)
    }

    fn tx(&self, frame: &[u8]) -> KResult<usize> {
        if frame.len() < MIN_ETH_FRAME {
            return Err(EINVAL);
        }
        if frame.len() > MAX_ETH_FRAME || self.hdr_len + frame.len() > SLOT_SIZE {
            return Err(EMSGSIZE);
        }

        let mut g = self.tx_state.lock();
        g.reclaim();

        let Some(slot) = g.find_free_slot() else {
            return Err(EAGAIN);
        };

        let slot_va = g.dma.virt as usize + slot * SLOT_SIZE;
        let slot_pa = g.dma.phys + (slot * SLOT_SIZE) as u64;
        let total_len = self.hdr_len + frame.len();

        unsafe {
            // Write zeroed virtio_net_hdr (12B modern / 10B legacy) followed by Ethernet frame.
            core::ptr::write_bytes(slot_va as *mut u8, 0, self.hdr_len);
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                (slot_va + self.hdr_len) as *mut u8,
                frame.len(),
            );
        }

        let buf = VirtqBuf {
            phys: slot_pa,
            len: total_len as u32,
            device_writable: false,
        };
        let Some(head) = g.txq.push_chain(&[buf]) else {
            zero_volatile(slot_va as *mut u8, total_len);
            return Err(EAGAIN);
        };
        if (head as usize) < g.desc_to_slot.len() {
            g.desc_to_slot[head as usize] = slot as u8;
        }
        g.in_use[slot] = true;
        g.tx_slot_len[slot] = total_len as u16;
        self.mmio.notify_queue(1);
        drop(g);

        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes
            .fetch_add(frame.len() as u64, Ordering::Relaxed);
        Ok(frame.len())
    }
}

fn publish_sysfs(dev: &Arc<VirtioNetDevice>) {
    let mac = dev.mac;
    let mac_str = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    sysfs::register_node("class/net/eth0/address", Box::new(move || mac_str.clone()));

    sysfs::register_node(
        "class/net/eth0/mtu",
        Box::new(|| format!("{}\n", DEFAULT_MTU)),
    );

    let dev_state = Arc::clone(dev);
    sysfs::register_node(
        "class/net/eth0/operstate",
        Box::new(move || {
            if dev_state.link_up() {
                String::from("up\n")
            } else {
                String::from("down\n")
            }
        }),
    );

    let dev_rxp = Arc::clone(dev);
    sysfs::register_node(
        "class/net/eth0/rx_packets",
        Box::new(move || format!("{}\n", dev_rxp.rx_packets.load(Ordering::Relaxed))),
    );

    let dev_txp = Arc::clone(dev);
    sysfs::register_node(
        "class/net/eth0/tx_packets",
        Box::new(move || format!("{}\n", dev_txp.tx_packets.load(Ordering::Relaxed))),
    );

    let dev_rxb = Arc::clone(dev);
    sysfs::register_node(
        "class/net/eth0/rx_bytes",
        Box::new(move || format!("{}\n", dev_rxb.rx_bytes.load(Ordering::Relaxed))),
    );

    let dev_txb = Arc::clone(dev);
    sysfs::register_node(
        "class/net/eth0/tx_bytes",
        Box::new(move || format!("{}\n", dev_txb.tx_bytes.load(Ordering::Relaxed))),
    );
}

pub struct VirtioNetDriver;

pub static VIRTIO_NET_DRIVER: VirtioNetDriver = VirtioNetDriver;

impl Driver for VirtioNetDriver {
    fn name(&self) -> &'static str {
        "virtio-net"
    }

    fn bus(&self) -> BusKind {
        BusKind::VirtioMmio
    }

    fn matches(&self, desc: &DeviceDesc) -> bool {
        desc.bus == BusKind::VirtioMmio
            && desc.virtio_device_id == VIRTIO_DEV_NET
            && crate::sec::net_enabled()
    }

    fn probe(&self, desc: &DeviceDesc) -> KResult<()> {
        if NET_REGISTERED.load(Ordering::Acquire) {
            return Err(ENODEV);
        }

        let mmio = VirtioMmio::from_desc(desc)?;
        let wanted = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_F_VERSION_1;
        let agreed = mmio.init_device(wanted)?;

        let hdr_len = if mmio.version() >= 2 { 12 } else { 10 };
        let has_status = (agreed & VIRTIO_NET_F_STATUS) != 0;

        let mut mac = DEFAULT_MAC;
        if (agreed & VIRTIO_NET_F_MAC) != 0 {
            let mut hw_mac = [0u8; 6];
            for (i, b) in hw_mac.iter_mut().enumerate() {
                *b = mmio.read_cfg_u8(i);
            }
            if hw_mac.iter().any(|&b| b != 0) {
                mac = hw_mac;
            }
        }

        let rxq = Virtqueue::init(&mmio, 0)?;
        let txq = Virtqueue::init(&mmio, 1)?;
        let rx_dma = alloc_dma_pages(RX_DMA_PAGES).ok_or(ENOMEM)?;
        let tx_dma = alloc_dma_pages(TX_DMA_PAGES).ok_or(ENOMEM)?;

        mmio.driver_ok();

        let rx_slot_count = (rxq.size() as usize).min(RX_SLOTS);
        let tx_slot_count = (txq.size() as usize).min(TX_SLOTS);

        let mut rx_state = VirtioNetRx {
            rxq,
            dma: rx_dma,
            desc_to_slot: [INVALID_SLOT; QUEUE_SIZE],
            posted: [false; RX_SLOTS],
            staged: None,
            reposted_pending: 0,
            slot_count: rx_slot_count,
        };
        for slot in 0..rx_slot_count {
            rx_state.repost_slot(slot);
        }
        rx_state.reposted_pending = 0;
        mmio.notify_queue(0);

        let tx_state = VirtioNetTx {
            txq,
            dma: tx_dma,
            desc_to_slot: [INVALID_SLOT; QUEUE_SIZE],
            in_use: [false; TX_SLOTS],
            tx_slot_len: [0; TX_SLOTS],
            slot_count: tx_slot_count,
        };

        NET_REGISTERED.store(true, Ordering::Release);

        let dev = Arc::new(VirtioNetDevice {
            mmio,
            mac,
            hdr_len,
            has_status,
            rx_state: IrqSpinLock::new(rx_state),
            tx_state: IrqSpinLock::new(tx_state),
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
        });

        if let Some(intid) = desc.irq {
            NET_IRQ_MMIO.set(mmio);
            register_irq(intid, virtio_net_irq_handler);
            enable_irq(intid);
        }

        publish_sysfs(&dev);

        kprintln!(
            "drivers: virtio-net online eth0 {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );

        crate::net::register_device(dev as Arc<dyn NetDevice>);
        Ok(())
    }
}
