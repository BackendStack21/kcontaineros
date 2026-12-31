//! Extensible Driver & Bus Trait Contracts (zero external crates).
//! Adding a new hardware driver requires implementing one device trait + `Driver`
//! and registering it in `DriverRegistry`—zero changes to VFS or syscall dispatch.

use alloc::string::String;
use alloc::sync::Arc;
use crate::errno::{Errno, KResult};
use crate::sync::{PhysAddr, VirtAddr};
use crate::vfs::types::FileOps;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BusKind {
    Platform,
    VirtioMmio,
    Pseudo,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GicIrq {
    /// GICv2 interrupt ID (SPI = n + 32, PPI = n + 16).
    pub intid: u32,
    pub flags: u32,
}

/// Parsed Device Tree node handed from `arch::fdt` to `drivers::PlatformBus`.
#[derive(Clone, Debug)]
pub struct FdtNode {
    pub name: String,
    pub compatible: [Option<String>; 4],
    pub compatible_len: usize,
    pub regs: [(u64, u64); 4],
    pub regs_len: usize,
    pub irqs: [GicIrq; 4],
    pub irqs_len: usize,
    pub status_ok: bool,
}

impl FdtNode {
    pub fn has_compatible(&self, target: &str) -> bool {
        for i in 0..self.compatible_len {
            if let Some(ref c) = self.compatible[i] {
                if c == target {
                    return true;
                }
            }
        }
        false
    }
}

/// Descriptor matched against registered `Driver`s.
#[derive(Clone, Debug)]
pub struct DeviceDesc {
    pub bus: BusKind,
    pub name: String,
    pub compatible: String,
    pub mmio_base: PhysAddr,
    pub mmio_size: u64,
    pub irq: Option<u32>,
    pub virtio_device_id: u32,
}

/// Contiguous zeroed DMA buffer allocated by `mm::frame::alloc_dma_pages`.
#[derive(Copy, Clone, Debug)]
pub struct DmaBuf {
    pub phys: PhysAddr,
    pub virt: VirtAddr,
    pub len: usize,
}

/// Abstract hardware driver trait for zero-edit extensibility.
pub trait Driver: Send + Sync {
    fn name(&self) -> &'static str;
    fn bus(&self) -> BusKind;
    fn matches(&self, desc: &DeviceDesc) -> bool;
    /// Optional zero-allocation compatible-string filter for `BusKind::Platform` drivers.
    /// Return `Some(matched)` to avoid cloning `FdtNode` strings before matching.
    fn matches_platform_compat(&self, _compat: &str) -> Option<bool> {
        None
    }
    fn probe(&self, desc: &DeviceDesc) -> KResult<()>;
}

/// Character device driver interface (bridged into `/dev/*` via `devtmpfs`).
pub trait CharDevice: Send + Sync {
    fn name(&self) -> &'static str;
    fn major(&self) -> u32;
    fn minor(&self) -> u32;
    fn mode(&self) -> u32;
    fn open(&self, flags: u32) -> KResult<Arc<dyn FileOps>>;
}

/// Block device driver interface (extensible for future virtio-blk / NVMe).
pub trait BlockDevice: Send + Sync {
    fn name(&self) -> &'static str;
    fn sector_size(&self) -> usize;
    fn num_sectors(&self) -> u64;
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> KResult<()>;
    fn write_sectors(&self, lba: u64, buf: &[u8]) -> KResult<()>;
    fn flush(&self) -> KResult<()>;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Xrgb8888,
}

#[derive(Copy, Clone, Debug)]
pub struct DisplayInfo {
    pub name: &'static str,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub bpp: u32,
    pub format: PixelFormat,
    pub fb_phys: PhysAddr,
    pub fb_virt: VirtAddr,
    pub fb_size: usize,
}

#[derive(Copy, Clone, Debug)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// Display/framebuffer hardware trait (implemented by `ramfb`, `virtio-gpu`, future DRM/HDMI).
pub trait DisplayDevice: Send + Sync {
    fn info(&self) -> DisplayInfo;
    /// Flush dirty region (or full screen if `None`) to scanout.
    fn flush(&self, rect: Option<Rect>) -> KResult<()>;
}

/// Linux AArch64 `struct input_event` (24 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct InputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InputKind {
    Keyboard,
    Pointer,
    Tablet,
    Generic,
}

/// Input device trait (implemented by `virtio-input`, future USB HID / PS2).
pub trait InputDevice: Send + Sync {
    fn name(&self) -> &'static str;
    fn kind(&self) -> InputKind;
    fn pop_event(&self) -> Option<InputEvent>;
    /// Pop up to `out.len()` pending events in a single batched operation.
    fn pop_events(&self, out: &mut [InputEvent]) -> usize {
        let mut n = 0usize;
        while n < out.len() {
            if let Some(ev) = self.pop_event() {
                out[n] = ev;
                n += 1;
            } else {
                break;
            }
        }
        n
    }
    fn has_events(&self) -> bool;
    fn on_irq(&self);
}

/// Hardware entropy source trait (implemented by `virtio-rng`, future TRNG/TPM).
pub trait EntropyDevice: Send + Sync {
    fn name(&self) -> &'static str;
    fn fill_entropy(&self, out: &mut [u8]) -> Result<usize, Errno>;
}

/// Network device trait (capability-gated & disabled by default for privacy).
pub trait NetDevice: Send + Sync {
    fn name(&self) -> &'static str;
    fn mac(&self) -> [u8; 6];
    fn rx(&self, buf: &mut [u8]) -> KResult<usize>;
    fn tx(&self, buf: &[u8]) -> KResult<usize>;
    /// Fast check whether at least one RX frame is waiting in the device ring.
    fn has_rx(&self) -> bool {
        true
    }
    /// Reclaim and volatile-scrub completed TX DMA buffers (and flush batched RX reposts).
    fn reclaim_tx(&self) {}
}
