//! kcos-ui — Extensible UI/UX framebuffer & TUI demo applet.
//! Demonstrates Layer-1 Linux ABI (`/dev/fb0` + `/dev/input/event0`), Layer-2 crash-safe
//! `KD_GRAPHICS` handoff, and Layer-3 compositor-ready pixel rendering + headless CI checksum.
#![no_std]
#![no_main]

use kcos_userland::*;

pie_entry!(main);

const FBIOGET_VSCREENINFO: usize = 0x4600;
const FBIOGET_FSCREENINFO: usize = 0x4602;
const FBIOPAN_DISPLAY: usize = 0x4606;
const KDSETMODE: usize = 0x4B3A;
const KD_TEXT: usize = 0x00;
const KD_GRAPHICS: usize = 0x01;
const EVIOCGNAME_64: usize = 0x8040_4506;
const EVIOCGRAB: usize = 0x4004_4590;

#[repr(C)]
#[derive(Copy, Clone)]
struct FbBitfield {
    offset: u32,
    length: u32,
    msb_right: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct FbVarScreeninfo {
    xres: u32,
    yres: u32,
    xres_virtual: u32,
    yres_virtual: u32,
    xoffset: u32,
    yoffset: u32,
    bits_per_pixel: u32,
    grayscale: u32,
    red: FbBitfield,
    green: FbBitfield,
    blue: FbBitfield,
    transp: FbBitfield,
    nonstd: u32,
    activate: u32,
    height: u32,
    width: u32,
    accel_flags: u32,
    pixclock: u32,
    left_margin: u32,
    right_margin: u32,
    upper_margin: u32,
    lower_margin: u32,
    hsync_len: u32,
    vsync_len: u32,
    sync: u32,
    vmode: u32,
    rotate: u32,
    colorspace: u32,
    reserved: [u32; 4],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct FbFixScreeninfo {
    id: [u8; 16],
    smem_start: u64,
    smem_len: u32,
    type_: u32,
    type_aux: u32,
    visual: u32,
    xpanstep: u16,
    ypanstep: u16,
    ywrapstep: u16,
    _pad: u16,
    line_length: u32,
    mmio_start: u64,
    mmio_len: u32,
    accel: u32,
    capabilities: u16,
    reserved: [u16; 2],
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn fill_rect(fb: &mut [u32], stride_px: usize, w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, color: u32) {
    let x1 = (x0 + rw).min(w);
    let y1 = (y0 + rh).min(h);
    for y in y0..y1 {
        let row = y * stride_px;
        for x in x0..x1 {
            fb[row + x] = color;
        }
    }
}

fn render_tui() {
    puts("\x1b[1;36m+------------------------------------------------------+\x1b[0m\n");
    puts("\x1b[1;36m|  kcos-kernel :: Alpine-Inspired Security & UI Shell  |\x1b[0m\n");
    puts("\x1b[1;36m+------------------------------------------------------+\x1b[0m\n");
    let mut buf = [0u8; 128];
    for (lbl, path) in [
        ("LSM:      ", b"/sys/kernel/security/lsm\0".as_slice()),
        ("W^X:      ", b"/sys/kernel/security/wxn\0".as_slice()),
        ("hidepid:  ", b"/sys/kernel/security/hidepid\0".as_slice()),
        ("RNG:      ", b"/sys/kernel/security/rng_source\0".as_slice()),
        ("Display:  ", b"/sys/class/graphics/fb0/name\0".as_slice()),
    ] {
        puts("|  ");
        puts(lbl);
        let n = read_file_to(path, &mut buf);
        if n > 0 {
            let s = &buf[..n as usize];
            let s = if s.ends_with(b"\n") { &s[..s.len() - 1] } else { s };
            let _ = write(1, s);
        } else {
            puts("n/a");
        }
        puts("\n");
    }
    puts("\x1b[1;36m+------------------------------------------------------+\x1b[0m\n");
}

fn main(argc: usize, argv: *const *const u8, _auxv: *const [usize; 2], _base: usize) -> i32 {
    let mut tui = false;
    let mut checksum_mode = false;
    for i in 1..argc {
        let arg = unsafe { *argv.add(i) };
        if unsafe { cstr_eq(arg, "--tui") } {
            tui = true;
        } else if unsafe { cstr_eq(arg, "--checksum") } || unsafe { cstr_eq(arg, "--once") } {
            checksum_mode = true;
        }
    }

    if tui {
        render_tui();
        return 0;
    }

    let fb_fd = openat(AT_FDCWD, b"/dev/fb0\0", O_RDWR, 0);
    if fb_fd < 0 {
        puts("kcos-ui: /dev/fb0 unavailable, falling back to TUI\n");
        render_tui();
        return 0;
    }

    let mut vinfo: FbVarScreeninfo = unsafe { core::mem::zeroed() };
    let mut finfo: FbFixScreeninfo = unsafe { core::mem::zeroed() };

    if ioctl(fb_fd as usize, FBIOGET_VSCREENINFO, &mut vinfo as *mut _ as usize) < 0
        || ioctl(fb_fd as usize, FBIOGET_FSCREENINFO, &mut finfo as *mut _ as usize) < 0
    {
        puts("kcos-ui: fbdev ioctl failed\n");
        close(fb_fd as usize);
        return 1;
    }

    puts("kcos-ui: fb0 ");
    put_u64(vinfo.xres as u64);
    puts("x");
    put_u64(vinfo.yres as u64);
    puts(" bpp=");
    put_u64(vinfo.bits_per_pixel as u64);
    puts(" smem_start=");
    put_hex(finfo.smem_start);
    puts(" smem_len=");
    put_u64(finfo.smem_len as u64);
    puts("\n");

    // Privacy check: smem_start MUST be scrubbed to 0 (kptr_restrict=2).
    if finfo.smem_start != 0 {
        puts("kcos-ui: FAIL smem_start leaked physical address!\n");
        close(fb_fd as usize);
        return 2;
    }

    // Security check: PROT_EXEC on /dev/fb0 MUST be refused (-EACCES).
    let exec_map = mmap(
        0,
        finfo.smem_len as usize,
        PROT_READ | PROT_EXEC,
        MAP_SHARED,
        fb_fd,
        0,
    );
    if exec_map >= 0 {
        puts("kcos-ui: FAIL /dev/fb0 allowed PROT_EXEC mmap!\n");
        close(fb_fd as usize);
        return 3;
    }

    // Switch VT console into KD_GRAPHICS cleanly.
    let tty_fd = openat(AT_FDCWD, b"/dev/console\0", O_RDWR, 0);
    if tty_fd >= 0 {
        let _ = ioctl(tty_fd as usize, KDSETMODE, KD_GRAPHICS);
    }

    let addr = mmap(
        0,
        finfo.smem_len as usize,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fb_fd,
        0,
    );
    if addr < 0 {
        puts("kcos-ui: mmap /dev/fb0 failed\n");
        if tty_fd >= 0 {
            let _ = ioctl(tty_fd as usize, KDSETMODE, KD_TEXT);
            close(tty_fd as usize);
        }
        close(fb_fd as usize);
        return 4;
    }

    let w = vinfo.xres as usize;
    let h = vinfo.yres as usize;
    let stride_px = (finfo.line_length as usize) / 4;
    let total_px = (finfo.smem_len as usize) / 4;
    let fb = unsafe { core::slice::from_raw_parts_mut(addr as *mut u32, total_px) };

    // Render an Alpine-slate dark dashboard frame (XRGB8888):
    // Background #0D1B2A, Header bar #0D597F (Alpine Blue), 3 security tiles (#1B263B + emerald accents #2EC4B6).
    fill_rect(fb, stride_px, w, h, 0, 0, w, h, 0x000D_1B2A);
    fill_rect(fb, stride_px, w, h, 0, 0, w, 48, 0x000D_597F);
    fill_rect(fb, stride_px, w, h, 24, 72, 232, 160, 0x001B_263B);
    fill_rect(fb, stride_px, w, h, 24, 72, 232, 6, 0x002E_C4B6);
    fill_rect(fb, stride_px, w, h, 280, 72, 232, 160, 0x001B_263B);
    fill_rect(fb, stride_px, w, h, 280, 72, 232, 6, 0x002E_C4B6);
    fill_rect(fb, stride_px, w, h, 536, 72, 240, 160, 0x001B_263B);
    fill_rect(fb, stride_px, w, h, 536, 72, 240, 6, 0x00E0_FBFC);
    fill_rect(fb, stride_px, w, h, 24, 256, w.saturating_sub(48), h.saturating_sub(280), 0x0014_213D);

    let _ = ioctl(fb_fd as usize, FBIOPAN_DISPLAY, &vinfo as *const _ as usize);

    // Compute deterministic CRC32 over rendered scanline slice (first 64 KiB) for CI verification.
    let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, (finfo.smem_len as usize).min(65536)) };
    let sum = crc32(bytes);
    puts("kcos-ui: rendered frame crc32=");
    put_hex(sum as u64);
    puts("\n");

    // Probe /dev/input/event0 evdev interface + anti-keylogging EVIOCGRAB.
    let ev_fd = openat(AT_FDCWD, b"/dev/input/event0\0", O_RDONLY | O_NONBLOCK, 0);
    if ev_fd >= 0 {
        let mut name = [0u8; 64];
        let n = ioctl(ev_fd as usize, EVIOCGNAME_64, name.as_mut_ptr() as usize);
        let grab_ok = ioctl(ev_fd as usize, EVIOCGRAB, 1) == 0;
        puts("kcos-ui: evdev=/dev/input/event0 name=");
        if n > 0 {
            let mut end = (n as usize).min(64);
            while end > 0 && name[end - 1] == 0 {
                end -= 1;
            }
            let _ = write(1, &name[..end]);
        } else {
            puts("unknown");
        }
        puts(if grab_ok { " grab=ok\n" } else { " grab=err\n" });
        let _ = ioctl(ev_fd as usize, EVIOCGRAB, 0);
        close(ev_fd as usize);
    }

    let _ = munmap(addr as usize, finfo.smem_len as usize);
    if tty_fd >= 0 {
        let _ = ioctl(tty_fd as usize, KDSETMODE, KD_TEXT);
        close(tty_fd as usize);
    }
    close(fb_fd as usize);

    if checksum_mode {
        puts("kcos-ui: PASS\n");
    }
    0
}
