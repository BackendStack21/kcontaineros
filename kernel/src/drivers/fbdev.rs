//! Linux-Compatible Framebuffer Subsystem Bridge (`/dev/fb0`, `/sys/class/graphics/fb0`).
//!
//! Wraps any `DisplayDevice` (`ramfb`, `virtio-gpu`, or future display drivers)
//! with zero edits to VFS or syscall dispatch.
//!
//! Privacy & Security Invariants:
//! - `FBIOGET_FSCREENINFO.smem_start` is always `0` (`kptr_restrict=2`).
//! - `mmap` unconditionally rejects `PROT_EXEC` (`-EACCES`) and sets `noexec: true`.
//! - Framebuffer pages are volatile-scrubbed on graphics handoff exit/crash.

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::drivers::traits::{DisplayDevice, Rect};
use crate::drivers::vt;
use crate::errno::{KResult, EACCES, EINVAL, ENODEV, ENOTTY};
use crate::fs::{devtmpfs, sysfs};
use crate::proc::sched::{current_pid, user_read_val, user_write_val};
use crate::sync::{align_up, zero_volatile, IrqSpinLock, PAGE_SIZE};
use crate::vfs::types::{FileOps, MmapBacking, MmapTarget, Stat, POLLIN, POLLOUT, S_IFCHR, makedev};

// Linux fbdev ioctl numbers.
const FBIOGET_VSCREENINFO: u64 = 0x4600;
const FBIOPUT_VSCREENINFO: u64 = 0x4601;
const FBIOGET_FSCREENINFO: u64 = 0x4602;
const FBIOPAN_DISPLAY: u64 = 0x4606;

const FB_TYPE_PACKED_PIXELS: u32 = 0;
const FB_VISUAL_TRUECOLOR: u32 = 2;
const PROT_WRITE: u32 = 2;
const PROT_EXEC: u32 = 4;

/// Linux `struct fb_bitfield` (12 bytes, zero implicit padding).
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct FbBitfield {
    pub offset: u32,
    pub length: u32,
    pub msb_right: u32,
}

/// Linux AArch64 `struct fb_var_screeninfo` (160 bytes, all u32 -> zero implicit padding).
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct FbVarScreeninfo {
    pub xres: u32,
    pub yres: u32,
    pub xres_virtual: u32,
    pub yres_virtual: u32,
    pub xoffset: u32,
    pub yoffset: u32,
    pub bits_per_pixel: u32,
    pub grayscale: u32,
    pub red: FbBitfield,
    pub green: FbBitfield,
    pub blue: FbBitfield,
    pub transp: FbBitfield,
    pub nonstd: u32,
    pub activate: u32,
    pub height: u32,
    pub width: u32,
    pub accel_flags: u32,
    pub pixclock: u32,
    pub left_margin: u32,
    pub right_margin: u32,
    pub upper_margin: u32,
    pub lower_margin: u32,
    pub hsync_len: u32,
    pub vsync_len: u32,
    pub sync: u32,
    pub vmode: u32,
    pub rotate: u32,
    pub colorspace: u32,
    pub reserved: [u32; 4],
}

/// Linux AArch64 `struct fb_fix_screeninfo` (80 bytes, explicit zeroed padding fields -> zero stack leak).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FbFixScreeninfo {
    pub id: [u8; 16],       // 0..16
    pub smem_start: u64,    // 16..24 (Always 0: kptr_restrict=2 privacy invariant)
    pub smem_len: u32,      // 24..28
    pub type_: u32,         // 28..32
    pub type_aux: u32,      // 32..36
    pub visual: u32,        // 36..40
    pub xpanstep: u16,      // 40..42
    pub ypanstep: u16,      // 42..44
    pub ywrapstep: u16,     // 44..46
    pub _pad1: u16,         // 46..48
    pub line_length: u32,   // 48..52
    pub _pad2: u32,         // 52..56
    pub mmio_start: u64,    // 56..64 (Always 0)
    pub mmio_len: u32,      // 64..68
    pub accel: u32,         // 68..72
    pub capabilities: u16,  // 72..74
    pub reserved: [u16; 2], // 74..78
    pub _pad3: u16,         // 78..80
}

const _: () = assert!(core::mem::size_of::<FbVarScreeninfo>() == 160);
const _: () = assert!(core::mem::size_of::<FbFixScreeninfo>() == 80);

const MAX_DISPLAYS: usize = 4;

static DISPLAYS: IrqSpinLock<[Option<Arc<dyn DisplayDevice>>; MAX_DISPLAYS]> =
    IrqSpinLock::new([None, None, None, None]);

/// Register a hardware `DisplayDevice`, exposing `/dev/fbN`, `/sys/class/graphics/fbN/*`,
/// and attaching the kernel VT console to `/dev/fb0`. Returns `None` if all slots are occupied.
pub fn register_display(dev: Arc<dyn DisplayDevice>) -> Option<usize> {
    let idx = {
        let mut list = DISPLAYS.lock();
        let slot = list.iter().position(|d| d.is_none())?;
        list[slot] = Some(dev.clone());
        slot
    };

    let info = dev.info();
    let dev_name = format!("fb{}", idx);

    // Register `/dev/fbN` (major 29, minor N, mode 0660 root:video).
    let open_fn = OPEN_FNS[idx];
    devtmpfs::register_char(&dev_name, 29, idx as u32, 0o660, open_fn);

    // Publish `/sys/class/graphics/fbN/*` metadata.
    let name_str = format!("{}\n", info.name);
    sysfs::register_node(
        &format!("class/graphics/{}/name", dev_name),
        Box::new(move || name_str.clone()),
    );

    let vsize_str = format!("{},{}\n", info.width, info.height);
    sysfs::register_node(
        &format!("class/graphics/{}/virtual_size", dev_name),
        Box::new(move || vsize_str.clone()),
    );

    let bpp_str = format!("{}\n", info.bpp);
    sysfs::register_node(
        &format!("class/graphics/{}/bits_per_pixel", dev_name),
        Box::new(move || bpp_str.clone()),
    );

    let stride_str = format!("{}\n", info.stride);
    sysfs::register_node(
        &format!("class/graphics/{}/stride", dev_name),
        Box::new(move || stride_str.clone()),
    );

    // Primary display (/dev/fb0) automatically backs the Layer-2 VT console.
    if idx == 0 {
        vt::attach_display(dev);
    }

    Some(idx)
}

/// Return the primary registered display (`/dev/fb0`), if any.
pub fn primary_display() -> Option<Arc<dyn DisplayDevice>> {
    DISPLAYS.lock()[0].clone()
}

/// Volatile-scrub the primary framebuffer RAM (used on `KD_GRAPHICS` exit/crash).
pub fn scrub_primary() {
    if let Some(dev) = primary_display() {
        let info = dev.info();
        zero_volatile(info.fb_virt as *mut u8, info.fb_size);
        let _ = dev.flush(None);
    }
}

struct FbFile {
    idx: usize,
    dev: Arc<dyn DisplayDevice>,
    dirty: AtomicBool,
    dirty_epoch: AtomicU64,
}

impl FbFile {
    #[inline]
    fn check_access(&self, pid: u32) -> KResult<()> {
        if self.idx == 0 {
            vt::check_fb_access(pid)?;
        }
        Ok(())
    }

    #[inline]
    fn mark_dirty(&self) {
        self.dirty_epoch.store(vt::scrub_epoch(), Ordering::Release);
        self.dirty.store(true, Ordering::Release);
    }
}

impl Drop for FbFile {
    fn drop(&mut self) {
        // Flush only when this handle dirtied the framebuffer and VT has not already
        // scrubbed & flushed the display since our last dirty operation.
        if self.dirty.swap(false, Ordering::AcqRel) {
            if self.idx != 0
                || (vt::scrub_epoch() == self.dirty_epoch.load(Ordering::Acquire)
                    && vt::check_fb_access(current_pid()).is_ok())
            {
                let _ = self.dev.flush(None);
            }
        }
    }
}

impl FileOps for FbFile {
    fn read(&self, offset: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        self.check_access(current_pid())?;
        let info = self.dev.info();
        if offset >= info.fb_size {
            return Ok(0);
        }
        let n = (info.fb_size - offset).min(buf.len());
        unsafe {
            core::ptr::copy_nonoverlapping(
                (info.fb_virt as usize + offset) as *const u8,
                buf.as_mut_ptr(),
                n,
            );
        }
        Ok(n)
    }

    fn write(&self, offset: usize, buf: &[u8], _flags: u32) -> KResult<usize> {
        self.check_access(current_pid())?;
        let info = self.dev.info();
        if offset >= info.fb_size {
            return Ok(0);
        }
        let n = (info.fb_size - offset).min(buf.len());
        if n == 0 {
            return Ok(0);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (info.fb_virt as usize + offset) as *mut u8,
                n,
            );
        }
        let stride = info.stride as usize;
        let flushed = if stride > 0 {
            let start_row = (offset / stride) as u32;
            let end_row = ((offset + n - 1) / stride) as u32;
            let clamped_start = start_row.min(info.height);
            let clamped_end = (end_row + 1).min(info.height);
            if clamped_end > clamped_start {
                self.dev
                    .flush(Some(Rect {
                        x: 0,
                        y: clamped_start,
                        w: info.width,
                        h: clamped_end - clamped_start,
                    }))
                    .is_ok()
            } else {
                true
            }
        } else {
            self.dev.flush(None).is_ok()
        };
        if !flushed {
            self.mark_dirty();
        }
        Ok(n)
    }

    fn ioctl(&self, req: u64, arg: u64, caller_pid: u32) -> KResult<u64> {
        let info = self.dev.info();
        match req {
            FBIOGET_VSCREENINFO => {
                // XRGB8888 little-endian memory layout: [B, G, R, X] -> B=0..8, G=8..16, R=16..24, X=24..32.
                let v = FbVarScreeninfo {
                    xres: info.width,
                    yres: info.height,
                    xres_virtual: info.width,
                    yres_virtual: info.height,
                    bits_per_pixel: info.bpp,
                    red: FbBitfield {
                        offset: 16,
                        length: 8,
                        msb_right: 0,
                    },
                    green: FbBitfield {
                        offset: 8,
                        length: 8,
                        msb_right: 0,
                    },
                    blue: FbBitfield {
                        offset: 0,
                        length: 8,
                        msb_right: 0,
                    },
                    transp: FbBitfield {
                        offset: 24,
                        length: 8,
                        msb_right: 0,
                    },
                    height: u32::MAX,
                    width: u32::MAX,
                    ..FbVarScreeninfo::default()
                };
                user_write_val(arg, &v)?;
                Ok(0)
            }
            FBIOPUT_VSCREENINFO => {
                let req_v: FbVarScreeninfo = user_read_val(arg)?;
                if req_v.xres != info.width
                    || req_v.yres != info.height
                    || req_v.bits_per_pixel != info.bpp
                {
                    return Err(EINVAL);
                }
                Ok(0)
            }
            FBIOGET_FSCREENINFO => {
                let mut id = [0u8; 16];
                let name_bytes = info.name.as_bytes();
                let copy_len = name_bytes.len().min(15);
                id[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

                let fix = FbFixScreeninfo {
                    id,
                    // Privacy invariant (`kptr_restrict=2`): NEVER expose physical/kernel addresses!
                    smem_start: 0,
                    smem_len: info.fb_size as u32,
                    type_: FB_TYPE_PACKED_PIXELS,
                    type_aux: 0,
                    visual: FB_VISUAL_TRUECOLOR,
                    xpanstep: 0,
                    ypanstep: 0,
                    ywrapstep: 0,
                    _pad1: 0,
                    line_length: info.stride,
                    _pad2: 0,
                    mmio_start: 0,
                    mmio_len: 0,
                    accel: 0,
                    capabilities: 0,
                    reserved: [0, 0],
                    _pad3: 0,
                };
                user_write_val(arg, &fix)?;
                Ok(0)
            }
            FBIOPAN_DISPLAY => {
                self.check_access(caller_pid)?;
                self.dev.flush(None)?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    fn mmap_phys(&self, offset: usize, len: usize, prot: u32) -> KResult<MmapTarget> {
        self.check_access(current_pid())?;
        // Strict W^X security invariant: framebuffer mappings are NEVER executable.
        if prot & PROT_EXEC != 0 {
            return Err(EACCES);
        }
        if len == 0 || (offset % PAGE_SIZE) != 0 {
            return Err(EINVAL);
        }
        let info = self.dev.info();
        let max_len = align_up(info.fb_size as u64, PAGE_SIZE as u64) as usize;
        let end = offset.checked_add(len).ok_or(EINVAL)?;
        if end > max_len {
            return Err(EINVAL);
        }

        if prot & PROT_WRITE != 0 {
            self.mark_dirty();
        }

        Ok(MmapTarget {
            backing: MmapBacking::Device {
                phys_base: info.fb_phys + offset as u64,
                len,
            },
            noexec: true,
        })
    }

    fn poll_events(&self) -> u16 {
        POLLIN | POLLOUT
    }

    fn stat(&self) -> KResult<Stat> {
        let info = self.dev.info();
        Ok(Stat {
            mode: S_IFCHR | 0o660,
            nlink: 1,
            rdev: makedev(29, self.idx as u32),
            size: info.fb_size as i64,
            blksize: 4096,
            ..Stat::default()
        })
    }

    fn is_device(&self) -> bool {
        true
    }
}

fn open_fb_idx(idx: usize) -> KResult<Arc<dyn FileOps>> {
    let dev = DISPLAYS.lock()[idx].clone().ok_or(ENODEV)?;
    Ok(Arc::new(FbFile {
        idx,
        dev,
        dirty: AtomicBool::new(false),
        dirty_epoch: AtomicU64::new(0),
    }))
}

fn open_fb0(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_fb_idx(0)
}
fn open_fb1(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_fb_idx(1)
}
fn open_fb2(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_fb_idx(2)
}
fn open_fb3(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_fb_idx(3)
}

const OPEN_FNS: [fn(u32) -> KResult<Arc<dyn FileOps>>; MAX_DISPLAYS] =
    [open_fb0, open_fb1, open_fb2, open_fb3];
