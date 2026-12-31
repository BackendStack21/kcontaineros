//! VirtIO-MMIO Transport Layer (VirtIO 1.x v2 modern + v1 legacy fallback).
//!
//! Zero external crates, `no_std`. Provides clean split-virtqueue management
//! over DMA-safe physically contiguous pages allocated by `mm::frame::alloc_dma_pages`.

use core::arch::asm;
use core::sync::atomic::{compiler_fence, Ordering};
use crate::arch::mmu::{map_mmio, CacheAttr};
use crate::drivers::traits::{DeviceDesc, DmaBuf};
use crate::errno::{KResult, EIO, ENODEV, ENOMEM};
use crate::mm::frame::{alloc_dma_pages, free_dma_pages};
use crate::sync::{PhysAddr, VirtAddr, PAGE_SIZE};

// Standard VirtIO-MMIO register offsets.
pub const VIRTIO_MMIO_MAGIC: usize = 0x000;
pub const VIRTIO_MMIO_VERSION: usize = 0x004;
pub const VIRTIO_MMIO_DEVICE_ID: usize = 0x008;
pub const VIRTIO_MMIO_VENDOR_ID: usize = 0x00c;
pub const VIRTIO_MMIO_DEVICE_FEATURES: usize = 0x010;
pub const VIRTIO_MMIO_DEVICE_FEATURES_SEL: usize = 0x014;
pub const VIRTIO_MMIO_DRIVER_FEATURES: usize = 0x020;
pub const VIRTIO_MMIO_DRIVER_FEATURES_SEL: usize = 0x024;
pub const VIRTIO_MMIO_GUEST_PAGE_SIZE: usize = 0x028; // v1 legacy only
pub const VIRTIO_MMIO_QUEUE_SEL: usize = 0x030;
pub const VIRTIO_MMIO_QUEUE_NUM_MAX: usize = 0x034;
pub const VIRTIO_MMIO_QUEUE_NUM: usize = 0x038;
pub const VIRTIO_MMIO_QUEUE_ALIGN: usize = 0x03c; // v1 legacy only
pub const VIRTIO_MMIO_QUEUE_PFN: usize = 0x040; // v1 legacy only
pub const VIRTIO_MMIO_QUEUE_READY: usize = 0x044; // v2 modern only
pub const VIRTIO_MMIO_QUEUE_NOTIFY: usize = 0x050;
pub const VIRTIO_MMIO_INTERRUPT_STATUS: usize = 0x060;
pub const VIRTIO_MMIO_INTERRUPT_ACK: usize = 0x064;
pub const VIRTIO_MMIO_STATUS: usize = 0x070;
pub const VIRTIO_MMIO_QUEUE_DESC_LOW: usize = 0x080;
pub const VIRTIO_MMIO_QUEUE_DESC_HIGH: usize = 0x084;
pub const VIRTIO_MMIO_QUEUE_DRIVER_LOW: usize = 0x090;
pub const VIRTIO_MMIO_QUEUE_DRIVER_HIGH: usize = 0x094;
pub const VIRTIO_MMIO_QUEUE_DEVICE_LOW: usize = 0x0a0;
pub const VIRTIO_MMIO_QUEUE_DEVICE_HIGH: usize = 0x0a4;
pub const VIRTIO_MMIO_CONFIG_GENERATION: usize = 0x0fc;
pub const VIRTIO_MMIO_CONFIG: usize = 0x100;

pub const VIRTIO_MAGIC_VALUE: u32 = 0x7472_6976; // "virt"

// VirtIO Device IDs.
pub const VIRTIO_DEV_NET: u32 = 1;
pub const VIRTIO_DEV_BLK: u32 = 2;
pub const VIRTIO_DEV_RNG: u32 = 4;
pub const VIRTIO_DEV_GPU: u32 = 16;
pub const VIRTIO_DEV_INPUT: u32 = 18;

// Device Status bits.
pub const STATUS_ACKNOWLEDGE: u32 = 1;
pub const STATUS_DRIVER: u32 = 2;
pub const STATUS_DRIVER_OK: u32 = 4;
pub const STATUS_FEATURES_OK: u32 = 8;
pub const STATUS_FAILED: u32 = 128;

// Feature bits.
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

// Descriptor flags.
pub const VIRTQ_DESC_F_NEXT: u16 = 1;
pub const VIRTQ_DESC_F_WRITE: u16 = 2;

/// Fixed split-virtqueue depth: fits cleanly into a 2-page (8 KiB) DMA layout
/// that satisfies both VirtIO v1 legacy (page-aligned `used` ring) and v2 modern.
pub const QUEUE_SIZE: usize = 64;

#[inline(always)]
pub fn dsb_sy() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("dsb sy", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(always)]
pub fn dmb_ish() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("dmb ish", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(always)]
pub fn dmb_ishst() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("dmb ishst", options(nostack));
    }
}

#[inline(always)]
pub fn dmb_ishld() {
    unsafe {
        asm!("dmb ishld", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Mapped VirtIO-MMIO register block.
#[derive(Copy, Clone)]
pub struct VirtioMmio {
    base: VirtAddr,
    version: u32,
    pub irq: Option<u32>,
}

impl VirtioMmio {
    pub fn from_desc(desc: &DeviceDesc) -> KResult<Self> {
        let va = map_mmio(desc.mmio_base, desc.mmio_size as usize, CacheAttr::Device)?;
        let mut dev = Self {
            base: va,
            version: 0,
            irq: desc.irq,
        };
        if dev.read32(VIRTIO_MMIO_MAGIC) != VIRTIO_MAGIC_VALUE {
            return Err(ENODEV);
        }
        dev.version = dev.read32(VIRTIO_MMIO_VERSION);
        if dev.version != 1 && dev.version != 2 {
            return Err(ENODEV);
        }
        Ok(dev)
    }

    #[inline]
    pub fn version(&self) -> u32 {
        self.version
    }

    #[inline]
    pub fn read32(&self, off: usize) -> u32 {
        unsafe { ((self.base as usize + off) as *const u32).read_volatile() }
    }

    #[inline]
    pub fn write32(&self, off: usize, val: u32) {
        unsafe { ((self.base as usize + off) as *mut u32).write_volatile(val) }
    }

    #[inline]
    pub fn read_cfg_u8(&self, off: usize) -> u8 {
        unsafe { ((self.base as usize + VIRTIO_MMIO_CONFIG + off) as *const u8).read_volatile() }
    }

    #[inline]
    pub fn write_cfg_u8(&self, off: usize, val: u8) {
        unsafe {
            ((self.base as usize + VIRTIO_MMIO_CONFIG + off) as *mut u8).write_volatile(val)
        }
    }

    #[inline]
    pub fn read_cfg_u32(&self, off: usize) -> u32 {
        unsafe { ((self.base as usize + VIRTIO_MMIO_CONFIG + off) as *const u32).read_volatile() }
    }

    /// Perform VirtIO device initialization up to (but not including) `DRIVER_OK`.
    /// Call `driver_ok()` after configuring all virtqueues.
    pub fn init_device(&self, wanted_features: u64) -> KResult<u64> {
        // 1. Reset device.
        self.write32(VIRTIO_MMIO_STATUS, 0);
        dsb_sy();

        // 2. Acknowledge & Driver.
        let mut status = STATUS_ACKNOWLEDGE;
        self.write32(VIRTIO_MMIO_STATUS, status);
        status |= STATUS_DRIVER;
        self.write32(VIRTIO_MMIO_STATUS, status);

        if self.version == 1 {
            // Legacy v1 requires GuestPageSize before QueuePFN.
            self.write32(VIRTIO_MMIO_GUEST_PAGE_SIZE, PAGE_SIZE as u32);
            let dev_feat = self.read32(VIRTIO_MMIO_DEVICE_FEATURES) as u64;
            let agreed = dev_feat & wanted_features & 0xFFFF_FFFF;
            self.write32(VIRTIO_MMIO_DRIVER_FEATURES, agreed as u32);
            dsb_sy();
            return Ok(agreed);
        }

        // Modern v2 feature negotiation (64-bit).
        self.write32(VIRTIO_MMIO_DEVICE_FEATURES_SEL, 0);
        let feat_lo = self.read32(VIRTIO_MMIO_DEVICE_FEATURES) as u64;
        self.write32(VIRTIO_MMIO_DEVICE_FEATURES_SEL, 1);
        let feat_hi = self.read32(VIRTIO_MMIO_DEVICE_FEATURES) as u64;
        let dev_feat = feat_lo | (feat_hi << 32);

        let agreed = dev_feat & (wanted_features | VIRTIO_F_VERSION_1);
        self.write32(VIRTIO_MMIO_DRIVER_FEATURES_SEL, 0);
        self.write32(VIRTIO_MMIO_DRIVER_FEATURES, (agreed & 0xFFFF_FFFF) as u32);
        self.write32(VIRTIO_MMIO_DRIVER_FEATURES_SEL, 1);
        self.write32(VIRTIO_MMIO_DRIVER_FEATURES, (agreed >> 32) as u32);

        status |= STATUS_FEATURES_OK;
        self.write32(VIRTIO_MMIO_STATUS, status);
        dsb_sy();

        if self.read32(VIRTIO_MMIO_STATUS) & STATUS_FEATURES_OK == 0 {
            self.write32(VIRTIO_MMIO_STATUS, STATUS_FAILED);
            return Err(EIO);
        }

        Ok(agreed)
    }

    pub fn driver_ok(&self) {
        let cur = self.read32(VIRTIO_MMIO_STATUS);
        self.write32(VIRTIO_MMIO_STATUS, cur | STATUS_DRIVER_OK);
        dsb_sy();
    }

    pub fn notify_queue(&self, queue_idx: u32) {
        dsb_sy();
        self.write32(VIRTIO_MMIO_QUEUE_NOTIFY, queue_idx);
    }

    /// Acknowledge any pending VirtIO interrupt and return the status bitmask.
    pub fn ack_interrupt(&self) -> u32 {
        let status = self.read32(VIRTIO_MMIO_INTERRUPT_STATUS);
        if status != 0 {
            self.write32(VIRTIO_MMIO_INTERRUPT_ACK, status);
            dsb_sy();
        }
        status
    }
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VirtqAvail {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; QUEUE_SIZE],
    pub used_event: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VirtqUsed {
    pub flags: u16,
    pub idx: u16,
    pub ring: [VirtqUsedElem; QUEUE_SIZE],
    pub avail_event: u16,
}

/// A single scatter-gather buffer entry for `Virtqueue::push_chain`.
#[derive(Copy, Clone)]
pub struct VirtqBuf {
    pub phys: PhysAddr,
    pub len: u32,
    /// True if device writes into this buffer (guest reads); false if device reads.
    pub device_writable: bool,
}

/// Split Virtqueue backed by 2 contiguous DMA pages (8192 bytes):
/// - Page 0 (`+0x0000`): `VirtqDesc[qsize]` (`qsize * 16` B) + `VirtqAvail` (immediately after)
/// - Page 1 (`+0x1000`): `VirtqUsed` — page-aligned for both v1 legacy and v2 modern!
pub struct Virtqueue {
    queue_idx: u32,
    size: u16,
    avail_offset: usize,
    dma: DmaBuf,
    free_head: u16,
    num_free: u16,
    last_used_idx: u16,
    /// Bitmask of descriptor head indices currently owned by the device (`size <= 64`).
    in_flight_heads: u64,
    /// Bitmask of all descriptor indices currently allocated from the free list (`size <= 64`).
    allocated: u64,
}

// Offset constants inside the 2-page DMA buffer.
const DESC_OFFSET: usize = 0;
const USED_OFFSET: usize = PAGE_SIZE; // 4096

impl Drop for Virtqueue {
    fn drop(&mut self) {
        free_dma_pages(self.dma);
    }
}

impl Virtqueue {
    /// Allocate and attach split virtqueue `queue_idx` to `mmio`.
    pub fn init(mmio: &VirtioMmio, queue_idx: u32) -> KResult<Self> {
        mmio.write32(VIRTIO_MMIO_QUEUE_SEL, queue_idx);
        let max_q = mmio.read32(VIRTIO_MMIO_QUEUE_NUM_MAX);
        if max_q == 0 {
            return Err(ENODEV);
        }
        let raw_q = (max_q as usize).min(QUEUE_SIZE);
        if raw_q < 2 {
            return Err(EIO);
        }
        // Round down to highest power of two <= min(max_q, QUEUE_SIZE) (VirtIO spec requirement).
        let qsize = (1usize << (usize::BITS - 1 - raw_q.leading_zeros())) as u16;
        let avail_offset = (qsize as usize) * core::mem::size_of::<VirtqDesc>();

        // 2 contiguous zeroed pages for desc+avail (page 0) and used (page 1).
        let dma = alloc_dma_pages(2).ok_or(ENOMEM)?;

        let mut vq = Self {
            queue_idx,
            size: qsize,
            avail_offset,
            dma,
            free_head: 0,
            num_free: qsize,
            last_used_idx: 0,
            in_flight_heads: 0,
            allocated: 0,
        };

        // Initialize free descriptor chain: 0 -> 1 -> ... -> qsize-1.
        for i in 0..qsize {
            let d = vq.desc_mut(i);
            d.next = if i + 1 < qsize { i + 1 } else { 0 };
        }

        mmio.write32(VIRTIO_MMIO_QUEUE_NUM, qsize as u32);

        if mmio.version() == 1 {
            mmio.write32(VIRTIO_MMIO_QUEUE_ALIGN, PAGE_SIZE as u32);
            mmio.write32(VIRTIO_MMIO_QUEUE_PFN, (dma.phys / PAGE_SIZE as u64) as u32);
        } else {
            let desc_pa = dma.phys + DESC_OFFSET as u64;
            let avail_pa = dma.phys + avail_offset as u64;
            let used_pa = dma.phys + USED_OFFSET as u64;

            mmio.write32(VIRTIO_MMIO_QUEUE_DESC_LOW, desc_pa as u32);
            mmio.write32(VIRTIO_MMIO_QUEUE_DESC_HIGH, (desc_pa >> 32) as u32);
            mmio.write32(VIRTIO_MMIO_QUEUE_DRIVER_LOW, avail_pa as u32);
            mmio.write32(VIRTIO_MMIO_QUEUE_DRIVER_HIGH, (avail_pa >> 32) as u32);
            mmio.write32(VIRTIO_MMIO_QUEUE_DEVICE_LOW, used_pa as u32);
            mmio.write32(VIRTIO_MMIO_QUEUE_DEVICE_HIGH, (used_pa >> 32) as u32);
            mmio.write32(VIRTIO_MMIO_QUEUE_READY, 1);
        }
        dsb_sy();

        Ok(vq)
    }

    #[inline]
    pub fn queue_idx(&self) -> u32 {
        self.queue_idx
    }

    #[inline]
    pub fn size(&self) -> u16 {
        self.size
    }

    #[inline]
    pub fn has_used(&self) -> bool {
        let used_idx = unsafe { core::ptr::read_volatile(&self.used_ref().idx) };
        used_idx != self.last_used_idx
    }

    #[inline]
    fn desc_mut(&mut self, idx: u16) -> &mut VirtqDesc {
        unsafe {
            let base = (self.dma.virt as usize + DESC_OFFSET) as *mut VirtqDesc;
            &mut *base.add(idx as usize)
        }
    }

    #[inline]
    fn avail_mut(&mut self) -> &mut VirtqAvail {
        unsafe { &mut *((self.dma.virt as usize + self.avail_offset) as *mut VirtqAvail) }
    }

    #[inline]
    fn used_ref(&self) -> &VirtqUsed {
        unsafe { &*((self.dma.virt as usize + USED_OFFSET) as *const VirtqUsed) }
    }

    /// Push a scatter-gather descriptor chain to the `avail` ring.
    /// Returns the head descriptor index on success.
    pub fn push_chain(&mut self, bufs: &[VirtqBuf]) -> Option<u16> {
        if bufs.is_empty() || (self.num_free as usize) < bufs.len() {
            return None;
        }

        let head = self.free_head;
        let mut check = head;
        let mut seen = 0u64;
        for _ in 0..bufs.len() {
            if check >= self.size {
                return None;
            }
            let bit = 1u64 << check;
            if ((self.allocated | seen) & bit) != 0 {
                return None;
            }
            seen |= bit;
            check = self.desc_mut(check).next;
        }

        let mut cur = head;
        for (i, b) in bufs.iter().enumerate() {
            let is_last = i + 1 == bufs.len();
            let next_free = self.desc_mut(cur).next;
            let d = self.desc_mut(cur);
            d.addr = b.phys;
            d.len = b.len;
            let mut flags = if b.device_writable { VIRTQ_DESC_F_WRITE } else { 0 };
            if !is_last {
                flags |= VIRTQ_DESC_F_NEXT;
            }
            d.flags = flags;
            d.next = if is_last { 0 } else { next_free };
            self.allocated |= 1u64 << cur;
            self.num_free -= 1;
            cur = next_free;
        }
        self.free_head = cur;
        self.in_flight_heads |= 1u64 << head;

        // Publish head descriptor into `avail` ring.
        // Order descriptor writes before avail.ring write, and avail.ring before avail.idx.
        dmb_ishst();
        let mask = self.size - 1;
        let avail = self.avail_mut();
        let cur_idx = avail.idx;
        let slot = (cur_idx & mask) as usize;
        unsafe {
            core::ptr::write_volatile(&mut avail.ring[slot], head);
            dmb_ishst();
            core::ptr::write_volatile(&mut avail.idx, cur_idx.wrapping_add(1));
        }

        Some(head)
    }

    /// Pop the next completed `(head_desc_id, bytes_written)` from the `used` ring
    /// and automatically recycle its descriptor chain back to the free list.
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        let used_idx = unsafe { core::ptr::read_volatile(&self.used_ref().idx) };
        if used_idx == self.last_used_idx {
            return None;
        }
        // Order read of `used.idx` before reading `used.ring[slot]` and DMA payload.
        dmb_ishld();
        let slot = (self.last_used_idx & (self.size - 1)) as usize;
        let elem = unsafe { core::ptr::read_volatile(&self.used_ref().ring[slot]) };
        self.last_used_idx = self.last_used_idx.wrapping_add(1);

        if elem.id >= self.size as u32 {
            return None;
        }
        let head = elem.id as u16;
        let head_bit = 1u64 << head;
        // Reject duplicate, unsubmitted, or mid-chain descriptor IDs from hostile/buggy devices.
        if (self.in_flight_heads & head_bit) == 0 {
            return None;
        }
        self.in_flight_heads &= !head_bit;
        self.free_chain(head);
        Some((head, elem.len))
    }

    fn free_chain(&mut self, head: u16) {
        let mut idx = head;
        let mut steps = 0u16;
        while idx < self.size && steps < self.size {
            let bit = 1u64 << idx;
            if (self.allocated & bit) == 0 {
                break;
            }
            self.allocated &= !bit;
            let (has_next, next) = {
                let d = self.desc_mut(idx);
                (d.flags & VIRTQ_DESC_F_NEXT != 0, d.next)
            };
            let free_head = self.free_head;
            let d = self.desc_mut(idx);
            d.addr = 0;
            d.len = 0;
            d.flags = 0;
            d.next = free_head;
            self.free_head = idx;
            if self.num_free < self.size {
                self.num_free += 1;
            }
            steps += 1;
            if !has_next {
                break;
            }
            idx = next;
        }
    }
}
