//! QEMU `ramfb` Linear Framebuffer Display Driver (via `qemu,fw-cfg-mmio`).
//!
//! Zero external crates, `no_std`. Discovers `"etc/ramfb"` through QEMU's
//! MMIO `fw_cfg` DMA interface, allocates a contiguous zeroed XRGB8888
//! framebuffer via `mm::frame::alloc_dma_pages`, programs `RAMFBCfg`, and
//! registers the display into `drivers::fbdev` (`/dev/fb0` + VT console).

use alloc::sync::Arc;
use core::arch::asm;
use core::sync::atomic::{compiler_fence, fence, Ordering};
use crate::arch::mmu::{map_mmio, CacheAttr};
use crate::drivers::fbdev;
use crate::drivers::traits::{
    BusKind, DeviceDesc, DisplayDevice, DisplayInfo, DmaBuf, Driver, PixelFormat, Rect,
};
use crate::errno::{KResult, EIO, ENODEV, ENOMEM};
use crate::kprintln;
use crate::mm::frame::{alloc_dma_pages, free_dma_pages};
use crate::sync::{VirtAddr, PAGE_SIZE};

// QEMU fw_cfg MMIO register offsets (ARM64 `virt` machine, 0x0902_0000).
const FW_CFG_DATA: usize = 0x00;
const FW_CFG_SELECTOR: usize = 0x08;
const FW_CFG_DMA: usize = 0x10;

// Standard fw_cfg selectors.
const FW_CFG_SIGNATURE: u16 = 0x0000;
const FW_CFG_ID: u16 = 0x0001;
const FW_CFG_FILE_DIR: u16 = 0x0019;

const FW_CFG_ID_DMA: u32 = 0x02;

// fw_cfg DMA control flags.
const FW_CFG_DMA_CTL_ERROR: u32 = 0x01;
const FW_CFG_DMA_CTL_READ: u32 = 0x02;
const FW_CFG_DMA_CTL_SELECT: u32 = 0x08;
const FW_CFG_DMA_CTL_WRITE: u32 = 0x10;

// DRM_FORMAT_XRGB8888 = fourcc('X', 'R', '2', '4') = 0x3432_5258.
const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;

// Default framebuffer geometry (800x600x32 = 1.83 MiB = 469 pages; fallback 640x480).
const DEFAULT_WIDTH: u32 = 800;
const DEFAULT_HEIGHT: u32 = 600;
const FALLBACK_WIDTH: u32 = 640;
const FALLBACK_HEIGHT: u32 = 480;

#[repr(C)]
struct FwCfgDmaAccess {
    control: u32, // big-endian
    length: u32,  // big-endian
    address: u64, // big-endian
}

struct FwCfg {
    base: VirtAddr,
    dma_page: DmaBuf,
}

impl FwCfg {
    fn select(&self, key: u16) {
        unsafe {
            ((self.base as usize + FW_CFG_SELECTOR) as *mut u16).write_volatile(key.to_be());
        }
        fence(Ordering::SeqCst);
    }

    fn read_byte(&self) -> u8 {
        unsafe { ((self.base as usize + FW_CFG_DATA) as *const u8).read_volatile() }
    }

    fn read_bytes_pio(&self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.read_byte();
        }
    }

    fn verify(&self) -> KResult<()> {
        self.select(FW_CFG_SIGNATURE);
        let mut sig = [0u8; 4];
        self.read_bytes_pio(&mut sig);
        if &sig != b"QEMU" {
            return Err(ENODEV);
        }

        self.select(FW_CFG_ID);
        let mut id_bytes = [0u8; 4];
        self.read_bytes_pio(&mut id_bytes);
        let id = u32::from_le_bytes(id_bytes);
        if id & FW_CFG_ID_DMA == 0 {
            return Err(ENODEV);
        }
        Ok(())
    }

    /// Execute a synchronous fw_cfg DMA transfer using `self.dma_page`.
    /// Layout inside `self.dma_page` (4 KiB):
    /// - `[0..16]`: `FwCfgDmaAccess` descriptor
    /// - `[64..4096]`: data payload buffer (max 4032 bytes per op)
    fn dma_transfer(&self, selector: Option<u16>, write: bool, data: &mut [u8]) -> KResult<()> {
        if data.len() > PAGE_SIZE - 64 {
            return Err(EIO);
        }

        let desc_va = self.dma_page.virt as *mut FwCfgDmaAccess;
        let desc_pa = self.dma_page.phys;
        let data_va = (self.dma_page.virt as usize + 64) as *mut u8;
        let data_pa = self.dma_page.phys + 64;

        if write {
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), data_va, data.len());
            }
        }

        let mut ctl = if write {
            FW_CFG_DMA_CTL_WRITE
        } else {
            FW_CFG_DMA_CTL_READ
        };
        if let Some(sel) = selector {
            ctl |= ((sel as u32) << 16) | FW_CFG_DMA_CTL_SELECT;
        }

        unsafe {
            core::ptr::write_volatile(
                desc_va,
                FwCfgDmaAccess {
                    control: ctl.to_be(),
                    length: (data.len() as u32).to_be(),
                    address: data_pa.to_be(),
                },
            );
            compiler_fence(Ordering::SeqCst);
            asm!("dsb sy", options(nostack));

            // Writing the BE physical address to FW_CFG_DMA triggers QEMU DMA.
            ((self.base as usize + FW_CFG_DMA) as *mut u64).write_volatile(desc_pa.to_be());
            asm!("dsb sy", options(nostack));
            compiler_fence(Ordering::SeqCst);
        }

        // Wait for completion (control == 0).
        for _ in 0..1_000_000u32 {
            let status = u32::from_be(unsafe { core::ptr::read_volatile(&(*desc_va).control) });
            if status & FW_CFG_DMA_CTL_ERROR != 0 {
                return Err(EIO);
            }
            if status == 0 {
                if !write {
                    unsafe {
                        core::ptr::copy_nonoverlapping(data_va as *const u8, data.as_mut_ptr(), data.len());
                    }
                }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(EIO)
    }

    /// Execute a synchronous fw_cfg DMA read directly into `self.dma_page[64..64+len]`
    /// and return a borrowed slice over the received payload (zero stack buffer / extra copy).
    fn dma_read_inplace(&self, selector: Option<u16>, len: usize) -> KResult<&[u8]> {
        if len > PAGE_SIZE - 64 {
            return Err(EIO);
        }

        let desc_va = self.dma_page.virt as *mut FwCfgDmaAccess;
        let desc_pa = self.dma_page.phys;
        let data_va = (self.dma_page.virt as usize + 64) as *const u8;
        let data_pa = self.dma_page.phys + 64;

        let mut ctl = FW_CFG_DMA_CTL_READ;
        if let Some(sel) = selector {
            ctl |= ((sel as u32) << 16) | FW_CFG_DMA_CTL_SELECT;
        }

        unsafe {
            core::ptr::write_volatile(
                desc_va,
                FwCfgDmaAccess {
                    control: ctl.to_be(),
                    length: (len as u32).to_be(),
                    address: data_pa.to_be(),
                },
            );
            compiler_fence(Ordering::SeqCst);
            asm!("dsb sy", options(nostack));

            ((self.base as usize + FW_CFG_DMA) as *mut u64).write_volatile(desc_pa.to_be());
            asm!("dsb sy", options(nostack));
            compiler_fence(Ordering::SeqCst);
        }

        for _ in 0..1_000_000u32 {
            let status = u32::from_be(unsafe { core::ptr::read_volatile(&(*desc_va).control) });
            if status & FW_CFG_DMA_CTL_ERROR != 0 {
                return Err(EIO);
            }
            if status == 0 {
                return Ok(unsafe { core::slice::from_raw_parts(data_va, len) });
            }
            core::hint::spin_loop();
        }
        Err(EIO)
    }

    /// Search `FW_CFG_FILE_DIR` for `target_name` (e.g. `"etc/ramfb"`), batching up to
    /// 62 directory entries per 4 KiB DMA read instead of one round-trip per entry.
    fn find_file_selector(&self, target_name: &str) -> KResult<Option<u16>> {
        let mut count_buf = [0u8; 4];
        self.dma_transfer(Some(FW_CFG_FILE_DIR), false, &mut count_buf)?;
        let mut remaining = (u32::from_be_bytes(count_buf) as usize).min(128);

        const ENTRY_SIZE: usize = 64;
        const MAX_BATCH: usize = 62; // 62 * 64 = 3968 <= PAGE_SIZE - 64 (4032)

        while remaining > 0 {
            let batch = remaining.min(MAX_BATCH);
            let data = self.dma_read_inplace(None, batch * ENTRY_SIZE)?;
            for entry in data.chunks_exact(ENTRY_SIZE) {
                let select = u16::from_be_bytes([entry[4], entry[5]]);
                let name_raw = &entry[8..64];
                let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
                if let Ok(name) = core::str::from_utf8(&name_raw[..nul]) {
                    if name == target_name {
                        return Ok(Some(select));
                    }
                }
            }
            remaining -= batch;
        }
        Ok(None)
    }
}

pub struct RamFbDevice {
    info: DisplayInfo,
}

unsafe impl Send for RamFbDevice {}
unsafe impl Sync for RamFbDevice {}

impl DisplayDevice for RamFbDevice {
    fn info(&self) -> DisplayInfo {
        self.info
    }

    fn flush(&self, _rect: Option<Rect>) -> KResult<()> {
        // Linear framebuffer in RAM: ensure CPU stores are visible to QEMU scanout.
        compiler_fence(Ordering::SeqCst);
        unsafe {
            asm!("dsb sy", options(nostack));
        }
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }
}

pub struct RamFbDriver;

pub static RAMFB_DRIVER: RamFbDriver = RamFbDriver;

impl Driver for RamFbDriver {
    fn name(&self) -> &'static str {
        "qemu-ramfb"
    }

    fn bus(&self) -> BusKind {
        BusKind::Platform
    }

    fn matches(&self, desc: &DeviceDesc) -> bool {
        desc.compatible == "qemu,fw-cfg-mmio"
    }

    fn matches_platform_compat(&self, compat: &str) -> Option<bool> {
        Some(compat == "qemu,fw-cfg-mmio")
    }

    fn probe(&self, desc: &DeviceDesc) -> KResult<()> {
        if desc.mmio_base == 0 {
            return Err(ENODEV);
        }
        let map_size = (desc.mmio_size as usize).max(PAGE_SIZE);
        let base = map_mmio(desc.mmio_base, map_size, CacheAttr::Device)?;
        let dma_page = alloc_dma_pages(1).ok_or(ENOMEM)?;

        let fw = FwCfg { base, dma_page };
        let res = (|| -> KResult<()> {
            fw.verify()?;
            let Some(select) = fw.find_file_selector("etc/ramfb")? else {
                return Err(ENODEV);
            };

            // Allocate contiguous linear framebuffer (800x600 primary, 640x480 fallback).
            let (width, height, fb_buf) = {
                let pages_hi = ((DEFAULT_WIDTH * DEFAULT_HEIGHT * 4) as usize + PAGE_SIZE - 1) / PAGE_SIZE;
                if let Some(buf) = alloc_dma_pages(pages_hi) {
                    (DEFAULT_WIDTH, DEFAULT_HEIGHT, buf)
                } else {
                    let pages_lo =
                        ((FALLBACK_WIDTH * FALLBACK_HEIGHT * 4) as usize + PAGE_SIZE - 1) / PAGE_SIZE;
                    let buf = alloc_dma_pages(pages_lo).ok_or(ENOMEM)?;
                    (FALLBACK_WIDTH, FALLBACK_HEIGHT, buf)
                }
            };

            let stride = width * 4;
            let fb_size = (stride * height) as usize;

            // Serialize 28-byte big-endian RAMFBCfg cleanly without struct padding.
            let mut cfg = [0u8; 28];
            cfg[0..8].copy_from_slice(&fb_buf.phys.to_be_bytes());
            cfg[8..12].copy_from_slice(&DRM_FORMAT_XRGB8888.to_be_bytes());
            cfg[12..16].copy_from_slice(&0u32.to_be_bytes()); // flags
            cfg[16..20].copy_from_slice(&width.to_be_bytes());
            cfg[20..24].copy_from_slice(&height.to_be_bytes());
            cfg[24..28].copy_from_slice(&stride.to_be_bytes());

            if let Err(e) = fw.dma_transfer(Some(select), true, &mut cfg) {
                free_dma_pages(fb_buf);
                return Err(e);
            }

            let info = DisplayInfo {
                name: "qemu-ramfb",
                width,
                height,
                stride,
                bpp: 32,
                format: PixelFormat::Xrgb8888,
                fb_phys: fb_buf.phys,
                fb_virt: fb_buf.virt,
                fb_size,
            };

            if fbdev::register_display(Arc::new(RamFbDevice { info })).is_none() {
                free_dma_pages(fb_buf);
                return Err(crate::errno::ENOSPC);
            }
            kprintln!(
                "drivers: qemu-ramfb online ({}x{}x32 XRGB8888 -> /dev/fb0)",
                width,
                height
            );
            Ok(())
        })();

        // Scratch DMA page is no longer needed once ramfb is programmed.
        free_dma_pages(fw.dma_page);
        res
    }
}
