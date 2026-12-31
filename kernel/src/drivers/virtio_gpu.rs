//! VirtIO-GPU 2D Scanout Display Driver (VirtIO Device ID 16).
//!
//! Pluggable `DisplayDevice` implementation over `drivers::virtio` proving
//! zero-edit extensibility: if `ramfb` is absent and `-device virtio-gpu-device`
//! is attached, `/dev/fb0` and the VT console bind here automatically.

use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::arch::gic::{enable_irq, register_irq};
use crate::arch::timer::monotonic_ns;
use crate::drivers::fbdev;
use crate::drivers::traits::{
    BusKind, DeviceDesc, DisplayDevice, DisplayInfo, DmaBuf, Driver, PixelFormat, Rect,
};
use crate::drivers::virtio::{
    dsb_sy, VirtioMmio, VirtqBuf, Virtqueue, VIRTIO_DEV_GPU, VIRTIO_MMIO_STATUS,
};
use crate::errno::{KResult, EBUSY, EIO, ENOMEM, ENOSPC};
use crate::kprintln;
use crate::mm::frame::{alloc_dma_pages, free_dma_pages};
use crate::proc::sched::{current_pid, yield_now, WaitQueue};
use crate::sync::{IrqSpinLock, PAGE_SIZE};

const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;

const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;

// Little-endian [B, G, R, X] matches DRM_FORMAT_XRGB8888 / PixelFormat::Xrgb8888.
const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
const RESOURCE_ID: u32 = 1;

/// Monotonic completion deadline for VirtIO-GPU commands (500 ms).
const GPU_TIMEOUT_NS: u64 = 500_000_000;

/// Lock-free IRQ-context MMIO accessor for acknowledging VirtIO-GPU interrupts.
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

static GPU_IRQ_MMIO: IrqMmioCell = IrqMmioCell::new();
static GPU_IO_WQ: WaitQueue = WaitQueue::new();
static GPU_BUSY_WQ: WaitQueue = WaitQueue::new();

fn virtio_gpu_irq_handler() {
    GPU_IRQ_MMIO.ack();
    GPU_IO_WQ.wake_all();
}

#[inline]
fn can_sleep_wait() -> bool {
    current_pid() != 0 && !crate::sync::in_spinlock() && !crate::arch::gic::in_irq()
}

fn wait_for_completion(has_irq: bool, deadline_ns: u64, mut check: impl FnMut() -> bool) -> bool {
    // Fast path: QEMU typically finishes controlq commands synchronously on doorbell notify.
    for _ in 0..64u32 {
        if check() {
            return true;
        }
        core::hint::spin_loop();
    }
    if has_irq && can_sleep_wait() {
        while monotonic_ns() < deadline_ns {
            if GPU_IO_WQ.wait_until_timeout(deadline_ns, || check()) {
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

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct GpuCtrlHdr {
    type_: u32,
    flags: u32,
    fence_id: u64,
    ctx_id: u32,
    padding: u32,
}

impl GpuCtrlHdr {
    const fn new(type_: u32) -> Self {
        Self {
            type_,
            flags: 0,
            fence_id: 0,
            ctx_id: 0,
            padding: 0,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct GpuRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct GpuDisplayOne {
    r: GpuRect,
    enabled: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct GpuRespDisplayInfo {
    hdr: GpuCtrlHdr,
    pmodes: [GpuDisplayOne; 16],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct GpuResourceCreate2d {
    hdr: GpuCtrlHdr,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct GpuMemEntry {
    addr: u64,
    length: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct GpuResourceAttachBacking1 {
    hdr: GpuCtrlHdr,
    resource_id: u32,
    nr_entries: u32,
    entry: GpuMemEntry,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct GpuSetScanout {
    hdr: GpuCtrlHdr,
    r: GpuRect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct GpuTransferToHost2d {
    hdr: GpuCtrlHdr,
    r: GpuRect,
    offset: u64,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct GpuResourceFlush {
    hdr: GpuCtrlHdr,
    r: GpuRect,
    resource_id: u32,
    padding: u32,
}

struct VirtioGpuInner {
    mmio: VirtioMmio,
    controlq: Virtqueue,
    /// 1-page scratch DMA buffer: `[0..2048]` = request, `[2048..4096]` = response.
    cmd_dma: DmaBuf,
    busy: bool,
    faulted: bool,
    has_irq: bool,
}

impl Drop for VirtioGpuInner {
    fn drop(&mut self) {
        free_dma_pages(self.cmd_dma);
    }
}

impl VirtioGpuInner {
    /// Early-boot synchronous single command (used during `probe()` before scheduler starts).
    fn send_cmd_boot<Req: Copy, Resp: Copy>(&mut self, req: &Req) -> KResult<Resp> {
        if self.faulted {
            return Err(EIO);
        }
        let req_len = core::mem::size_of::<Req>();
        let resp_len = core::mem::size_of::<Resp>();
        let min_hdr = core::mem::size_of::<GpuCtrlHdr>();
        if req_len > 2048 || resp_len > 2048 || resp_len < min_hdr {
            return Err(EIO);
        }

        let req_va = self.cmd_dma.virt as *mut Req;
        let resp_va = (self.cmd_dma.virt as usize + 2048) as *mut Resp;
        unsafe {
            core::ptr::write_volatile(req_va, *req);
            core::ptr::write_bytes(resp_va as *mut u8, 0, resp_len);
        }

        let bufs = [
            VirtqBuf {
                phys: self.cmd_dma.phys,
                len: req_len as u32,
                device_writable: false,
            },
            VirtqBuf {
                phys: self.cmd_dma.phys + 2048,
                len: resp_len as u32,
                device_writable: true,
            },
        ];

        let submitted_id = self.controlq.push_chain(&bufs).ok_or(EIO)?;
        self.mmio.notify_queue(0);

        let deadline = monotonic_ns().saturating_add(GPU_TIMEOUT_NS);
        loop {
            while let Some((id, len)) = self.controlq.pop_used() {
                if id == submitted_id {
                    self.mmio.ack_interrupt();
                    if (len as usize) < min_hdr {
                        return Err(EIO);
                    }
                    let resp = unsafe { core::ptr::read_volatile(resp_va) };
                    return Ok(resp);
                }
            }
            if monotonic_ns() >= deadline {
                self.faulted = true;
                self.mmio.ack_interrupt();
                return Err(EIO);
            }
            core::hint::spin_loop();
        }
    }
}

pub struct VirtioGpuDevice {
    info: DisplayInfo,
    inner: IrqSpinLock<VirtioGpuInner>,
}

unsafe impl Send for VirtioGpuDevice {}
unsafe impl Sync for VirtioGpuDevice {}

impl VirtioGpuDevice {
    /// Acquire exclusive ownership of the device's scratch DMA page without holding
    /// `IrqSpinLock` while waiting for an in-flight transfer from another task.
    fn acquire_busy(&self) -> KResult<(u64, u64, bool)> {
        let deadline = monotonic_ns().saturating_add(GPU_TIMEOUT_NS);
        loop {
            {
                let mut g = self.inner.lock();
                if g.faulted {
                    return Err(EIO);
                }
                if !g.busy {
                    g.busy = true;
                    return Ok((g.cmd_dma.virt, g.cmd_dma.phys, g.has_irq));
                }
            }
            if !can_sleep_wait() {
                return Err(EBUSY);
            }
            if monotonic_ns() >= deadline {
                return Err(EIO);
            }
            if !GPU_BUSY_WQ.wait_until_timeout(deadline, || {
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
        GPU_BUSY_WQ.wake_all();
    }

    /// Pipeline two small control commands with a single doorbell notify and IRQ-enabled wait.
    fn send_cmd_pair<Req1: Copy, Resp1: Copy, Req2: Copy, Resp2: Copy>(
        &self,
        req1: &Req1,
        req2: &Req2,
    ) -> KResult<(Resp1, Resp2)> {
        let req1_len = core::mem::size_of::<Req1>();
        let req2_len = core::mem::size_of::<Req2>();
        let resp1_len = core::mem::size_of::<Resp1>();
        let resp2_len = core::mem::size_of::<Resp2>();
        let min_hdr = core::mem::size_of::<GpuCtrlHdr>();
        if req1_len > 1024
            || req2_len > 1024
            || resp1_len > 1024
            || resp2_len > 1024
            || resp1_len < min_hdr
            || resp2_len < min_hdr
        {
            return Err(EIO);
        }

        let (cmd_virt, cmd_phys, has_irq) = self.acquire_busy()?;

        let req1_va = cmd_virt as *mut Req1;
        let req2_va = (cmd_virt as usize + 1024) as *mut Req2;
        let resp1_va = (cmd_virt as usize + 2048) as *mut Resp1;
        let resp2_va = (cmd_virt as usize + 3072) as *mut Resp2;
        unsafe {
            core::ptr::write_volatile(req1_va, *req1);
            core::ptr::write_volatile(req2_va, *req2);
            core::ptr::write_bytes(resp1_va as *mut u8, 0, resp1_len);
            core::ptr::write_bytes(resp2_va as *mut u8, 0, resp2_len);
        }

        let bufs1 = [
            VirtqBuf {
                phys: cmd_phys,
                len: req1_len as u32,
                device_writable: false,
            },
            VirtqBuf {
                phys: cmd_phys + 2048,
                len: resp1_len as u32,
                device_writable: true,
            },
        ];
        let bufs2 = [
            VirtqBuf {
                phys: cmd_phys + 1024,
                len: req2_len as u32,
                device_writable: false,
            },
            VirtqBuf {
                phys: cmd_phys + 3072,
                len: resp2_len as u32,
                device_writable: true,
            },
        ];

        let (id1, id2_opt) = {
            let mut g = self.inner.lock();
            let Some(id1) = g.controlq.push_chain(&bufs1) else {
                g.busy = false;
                drop(g);
                GPU_BUSY_WQ.wake_all();
                return Err(EIO);
            };
            let id2_opt = g.controlq.push_chain(&bufs2);
            g.mmio.notify_queue(0);
            (id1, id2_opt)
        };

        let deadline = monotonic_ns().saturating_add(GPU_TIMEOUT_NS);

        let Some(id2) = id2_opt else {
            // Drain the first submitted descriptor so DMA buffer is not reused while in flight.
            let mut got1 = false;
            let ok = wait_for_completion(has_irq, deadline, || {
                let mut g = self.inner.lock();
                while let Some((id, _len)) = g.controlq.pop_used() {
                    if id == id1 {
                        got1 = true;
                        g.mmio.ack_interrupt();
                    }
                }
                got1
            });
            self.release_busy(!ok);
            return Err(EIO);
        };

        let mut got1 = false;
        let mut got2 = false;
        let mut len1 = 0usize;
        let mut len2 = 0usize;

        let ok = wait_for_completion(has_irq, deadline, || {
            let mut g = self.inner.lock();
            while let Some((id, len)) = g.controlq.pop_used() {
                if id == id1 {
                    got1 = true;
                    len1 = len as usize;
                } else if id == id2 {
                    got2 = true;
                    len2 = len as usize;
                }
            }
            if got1 && got2 {
                g.mmio.ack_interrupt();
                true
            } else {
                false
            }
        });

        if !ok {
            // Timeout: latch faulted so subsequent calls never reuse in-flight DMA buffers.
            self.release_busy(true);
            return Err(EIO);
        }

        if len1 < min_hdr || len2 < min_hdr {
            self.release_busy(false);
            return Err(EIO);
        }

        let resp1 = unsafe { core::ptr::read_volatile(resp1_va) };
        let resp2 = unsafe { core::ptr::read_volatile(resp2_va) };
        self.release_busy(false);
        Ok((resp1, resp2))
    }
}

impl DisplayDevice for VirtioGpuDevice {
    fn info(&self) -> DisplayInfo {
        self.info
    }

    fn flush(&self, rect: Option<Rect>) -> KResult<()> {
        let r = match rect {
            Some(r) => GpuRect {
                x: r.x.min(self.info.width),
                y: r.y.min(self.info.height),
                width: r.w.min(self.info.width.saturating_sub(r.x)),
                height: r.h.min(self.info.height.saturating_sub(r.y)),
            },
            None => GpuRect {
                x: 0,
                y: 0,
                width: self.info.width,
                height: self.info.height,
            },
        };
        if r.width == 0 || r.height == 0 {
            return Ok(());
        }

        let offset = (r.y as u64) * (self.info.stride as u64) + (r.x as u64) * 4;
        let xfer = GpuTransferToHost2d {
            hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D),
            r,
            offset,
            resource_id: RESOURCE_ID,
            padding: 0,
        };
        let flush_cmd = GpuResourceFlush {
            hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_FLUSH),
            r,
            resource_id: RESOURCE_ID,
            padding: 0,
        };

        let (resp1, resp2): (GpuCtrlHdr, GpuCtrlHdr) = self.send_cmd_pair(&xfer, &flush_cmd)?;
        if resp1.type_ != VIRTIO_GPU_RESP_OK_NODATA || resp2.type_ != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(EIO);
        }
        Ok(())
    }
}

pub struct VirtioGpuDriver;

pub static VIRTIO_GPU_DRIVER: VirtioGpuDriver = VirtioGpuDriver;

impl Driver for VirtioGpuDriver {
    fn name(&self) -> &'static str {
        "virtio-gpu"
    }

    fn bus(&self) -> BusKind {
        BusKind::VirtioMmio
    }

    fn matches(&self, desc: &DeviceDesc) -> bool {
        desc.virtio_device_id == VIRTIO_DEV_GPU
    }

    fn probe(&self, desc: &DeviceDesc) -> KResult<()> {
        let mmio = VirtioMmio::from_desc(desc)?;
        mmio.init_device(0)?;
        let controlq = Virtqueue::init(&mmio, 0)?;
        let cmd_dma = alloc_dma_pages(1).ok_or(ENOMEM)?;
        mmio.driver_ok();

        let mut inner = VirtioGpuInner {
            mmio,
            controlq,
            cmd_dma,
            busy: false,
            faulted: false,
            has_irq: false,
        };

        let setup_res = (|| -> KResult<(DisplayInfo, DmaBuf)> {
            // 1. Discover display dimensions (fallback to 800x600, cap at 1024x768 for RAM budget).
            let req_info = GpuCtrlHdr::new(VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
            let disp: GpuRespDisplayInfo = inner.send_cmd_boot(&req_info)?;
            let (mut width, mut height) = if disp.hdr.type_ == VIRTIO_GPU_RESP_OK_DISPLAY_INFO
                && disp.pmodes[0].enabled != 0
                && disp.pmodes[0].r.width > 0
                && disp.pmodes[0].r.height > 0
            {
                (disp.pmodes[0].r.width, disp.pmodes[0].r.height)
            } else {
                (800, 600)
            };
            if width > 1024 || height > 768 {
                width = 800;
                height = 600;
            }

            let stride = width * 4;
            let fb_size = (stride * height) as usize;
            let fb_pages = (fb_size + PAGE_SIZE - 1) / PAGE_SIZE;
            let fb_buf = alloc_dma_pages(fb_pages).ok_or(ENOMEM)?;

            // 2. Create 2D resource.
            let create = GpuResourceCreate2d {
                hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D),
                resource_id: RESOURCE_ID,
                format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                width,
                height,
            };
            match inner.send_cmd_boot::<_, GpuCtrlHdr>(&create) {
                Ok(resp) if resp.type_ == VIRTIO_GPU_RESP_OK_NODATA => {}
                _ => {
                    free_dma_pages(fb_buf);
                    return Err(EIO);
                }
            }

            // 3. Attach contiguous physical backing.
            let attach = GpuResourceAttachBacking1 {
                hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING),
                resource_id: RESOURCE_ID,
                nr_entries: 1,
                entry: GpuMemEntry {
                    addr: fb_buf.phys,
                    length: fb_size as u32,
                    padding: 0,
                },
            };
            match inner.send_cmd_boot::<_, GpuCtrlHdr>(&attach) {
                Ok(resp) if resp.type_ == VIRTIO_GPU_RESP_OK_NODATA => {}
                _ => {
                    free_dma_pages(fb_buf);
                    return Err(EIO);
                }
            }

            // 4. Bind scanout 0 to resource 1.
            let scanout = GpuSetScanout {
                hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_SET_SCANOUT),
                r: GpuRect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                scanout_id: 0,
                resource_id: RESOURCE_ID,
            };
            match inner.send_cmd_boot::<_, GpuCtrlHdr>(&scanout) {
                Ok(resp) if resp.type_ == VIRTIO_GPU_RESP_OK_NODATA => {}
                _ => {
                    free_dma_pages(fb_buf);
                    return Err(EIO);
                }
            }

            let info = DisplayInfo {
                name: "virtio-gpu",
                width,
                height,
                stride,
                bpp: 32,
                format: PixelFormat::Xrgb8888,
                fb_phys: fb_buf.phys,
                fb_virt: fb_buf.virt,
                fb_size,
            };
            Ok((info, fb_buf))
        })();

        let (info, fb_buf) = match setup_res {
            Ok(v) => v,
            Err(e) => {
                // Reset device so hardware stops touching DMA before `inner` drops (`cmd_dma` + `controlq`).
                inner.mmio.write32(VIRTIO_MMIO_STATUS, 0);
                dsb_sy();
                return Err(e);
            }
        };

        if let Some(intid) = desc.irq {
            GPU_IRQ_MMIO.set(mmio);
            inner.has_irq = true;
            register_irq(intid, virtio_gpu_irq_handler);
            enable_irq(intid);
        }

        let dev = Arc::new(VirtioGpuDevice {
            info,
            inner: IrqSpinLock::new(inner),
        });
        let _ = dev.flush(None);

        if fbdev::register_display(dev.clone()).is_none() {
            dev.inner.lock().mmio.write32(VIRTIO_MMIO_STATUS, 0);
            dsb_sy();
            free_dma_pages(fb_buf);
            return Err(ENOSPC);
        }
        kprintln!(
            "drivers: virtio-gpu 2D online ({}x{}x32 XRGB8888)",
            info.width,
            info.height
        );
        Ok(())
    }
}
