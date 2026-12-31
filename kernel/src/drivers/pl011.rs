//! ARM PL011 UART Driver & Linux-Compatible TTY Console (`/dev/console`, `/dev/ttyS0`, `/dev/tty0`).
//!
//! Upgrades `experimental/src/uart.rs` with an IRQ-driven 256-byte RX ring
//! buffer, `WaitQueue` blocking reads, canonical/raw termios (`TCGETS`/`TCSETS`),
//! foreground process group (`TIOCGPGRP`/`TIOCSPGRP`), window size (`TIOCGWINSZ`),
//! and VT graphics handoff (`KDSETMODE`/`KDGETMODE`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use crate::arch::gic::{enable_irq, register_irq};
use crate::arch::mmu::{map_mmio, CacheAttr};
use crate::console::{put_bytes, put_bytes_raw, set_uart_va, uart_va};
use crate::drivers::traits::{BusKind, DeviceDesc, Driver};
use crate::drivers::vt;
use crate::errno::{KResult, EAGAIN, EINTR, EINVAL, ENOTTY, EPERM};
use crate::fs::devtmpfs;
use crate::kprintln;
use crate::proc::sched::{
    find_task, for_each_task, has_deliverable_signal, user_read_val, user_write_val, WaitQueue,
};
use crate::proc::signal::{send_signal, SIGINT};
use crate::proc::task::TaskState;
use crate::sync::{zero_volatile, IrqSpinLock, PAGE_SIZE};
use crate::vfs::types::{FileOps, Stat, O_NONBLOCK, POLLIN, POLLOUT, S_IFCHR, makedev};

// PL011 register offsets.
const DR: usize = 0x00;
const FR: usize = 0x18;
const IBRD: usize = 0x24;
const FBRD: usize = 0x28;
const LCRH: usize = 0x2c;
const CR: usize = 0x30;
const IMSC: usize = 0x38;
const ICR: usize = 0x44;

const FR_RXFE: u32 = 1 << 4;
const IMSC_RXIM: u32 = 1 << 4;
const IMSC_RTIM: u32 = 1 << 6;

// Linux AArch64 TTY / VT ioctl numbers.
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
const TIOCGPGRP: u64 = 0x540f;
const TIOCSPGRP: u64 = 0x5410;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const KDSETMODE: u64 = 0x4b3a;
const KDGETMODE: u64 = 0x4b3b;

// Termios flags (Linux asm-generic).
const ICRNL: u32 = 0o000400;
const OPOST: u32 = 0o000001;
const ONLCR: u32 = 0o000004;
const ISIG: u32 = 0o000001;
const ICANON: u32 = 0o000002;
const ECHO: u32 = 0o000010;
const ECHOE: u32 = 0o000020;

/// Linux AArch64 kernel `struct termios` (36 bytes, asm-generic/termbits.h).
#[repr(C)]
#[derive(Copy, Clone)]
struct KernelTermios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
}

impl KernelTermios {
    const fn default_linux() -> Self {
        let mut cc = [0u8; 19];
        cc[0] = 3; // VINTR = ^C
        cc[1] = 28; // VQUIT = ^\
        cc[2] = 127; // VERASE = DEL
        cc[3] = 21; // VKILL = ^U
        cc[4] = 4; // VEOF = ^D
        cc[5] = 0; // VTIME
        cc[6] = 1; // VMIN
        Self {
            c_iflag: ICRNL,
            c_oflag: OPOST | ONLCR,
            c_cflag: 0o000060 | 0o000200 | 0o004002, // CS8 | CREAD | B115200
            c_lflag: ISIG | ICANON | ECHO | ECHOE,
            c_line: 0,
            c_cc: cc,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

const RX_CAP: usize = 1024;
const LINE_CAP: usize = 1024;

/// Zero-initialized RX buffers so the 3 KiB state lives in `.bss`, not `.data` ([PERF-1]).
struct RxState {
    raw: [u8; RX_CAP],
    head: usize,
    tail: usize,
    count: usize,
    /// Ready canonical line queue (when ICANON is enabled).
    ready: [u8; LINE_CAP],
    ready_len: usize,
    ready_pos: usize,
    /// In-progress canonical line edit buffer.
    edit: [u8; LINE_CAP],
    edit_len: usize,
    eof_pending: bool,
}

impl RxState {
    const fn new() -> Self {
        Self {
            raw: [0; RX_CAP],
            head: 0,
            tail: 0,
            count: 0,
            ready: [0; LINE_CAP],
            ready_len: 0,
            ready_pos: 0,
            edit: [0; LINE_CAP],
            edit_len: 0,
            eof_pending: false,
        }
    }

    fn push_raw(&mut self, b: u8) {
        if self.count < RX_CAP {
            self.raw[self.tail] = b;
            self.tail = (self.tail + 1) % RX_CAP;
            self.count += 1;
        }
    }

    fn pop_raw(&mut self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        let b = self.raw[self.head];
        // Privacy invariant: volatile-scrub consumed raw console input byte.
        zero_volatile(&mut self.raw[self.head] as *mut u8, 1);
        self.head = (self.head + 1) % RX_CAP;
        self.count -= 1;
        Some(b)
    }

    fn has_readable(&self, icanon: bool) -> bool {
        if icanon {
            self.ready_pos < self.ready_len || self.eof_pending || self.count > 0
        } else {
            self.count > 0
        }
    }

    /// Process raw bytes through canonical line discipline if ICANON is active,
    /// collecting echo bytes into `echo_buf` for emission after `RX_STATE.lock()` is dropped.
    /// Returns `(echo_len, sigint_triggered)`.
    fn pump_canonical(&mut self, termios: &KernelTermios, echo_buf: &mut [u8; 64]) -> (usize, bool) {
        if termios.c_lflag & ICANON == 0 || self.ready_pos < self.ready_len {
            return (0, false);
        }
        let echo = termios.c_lflag & ECHO != 0;
        let icrnl = termios.c_iflag & ICRNL != 0;
        let isig = termios.c_lflag & ISIG != 0;
        let mut echo_len = 0usize;

        while (!echo || echo_len + 3 <= echo_buf.len()) && self.count > 0 {
            let Some(mut b) = self.pop_raw() else { break };
            if icrnl && b == b'\r' {
                b = b'\n';
            }

            // Backspace / DEL
            if b == 0x7f || b == 0x08 {
                if self.edit_len > 0 {
                    self.edit_len -= 1;
                    zero_volatile(&mut self.edit[self.edit_len] as *mut u8, 1);
                    if echo {
                        echo_buf[echo_len..echo_len + 3].copy_from_slice(b"\x08 \x08");
                        echo_len += 3;
                    }
                }
                continue;
            }

            // Ctrl-D (EOF)
            if b == 0x04 {
                if self.edit_len > 0 {
                    self.ready[..self.edit_len].copy_from_slice(&self.edit[..self.edit_len]);
                    zero_volatile(self.edit.as_mut_ptr(), self.edit_len);
                    self.ready_len = self.edit_len;
                    self.ready_pos = 0;
                    self.edit_len = 0;
                } else {
                    self.eof_pending = true;
                }
                return (echo_len, false);
            }

            // Ctrl-C: volatile-scrub edit buffer and request SIGINT delivery to FG_PGID.
            if b == 0x03 && isig {
                if self.edit_len > 0 {
                    zero_volatile(self.edit.as_mut_ptr(), self.edit_len);
                    self.edit_len = 0;
                }
                if echo {
                    echo_buf[echo_len..echo_len + 3].copy_from_slice(b"^C\n");
                    echo_len += 3;
                }
                return (echo_len, true);
            }

            if self.edit_len < LINE_CAP {
                self.edit[self.edit_len] = b;
                self.edit_len += 1;
                if echo {
                    echo_buf[echo_len] = b;
                    echo_len += 1;
                }
            }

            if b == b'\n' || self.edit_len == LINE_CAP {
                self.ready[..self.edit_len].copy_from_slice(&self.edit[..self.edit_len]);
                zero_volatile(self.edit.as_mut_ptr(), self.edit_len);
                self.ready_len = self.edit_len;
                self.ready_pos = 0;
                self.edit_len = 0;
                return (echo_len, false);
            }
        }
        (echo_len, false)
    }
}

static RX_STATE: IrqSpinLock<RxState> = IrqSpinLock::new(RxState::new());
static TERMIOS: IrqSpinLock<KernelTermios> = IrqSpinLock::new(KernelTermios::default_linux());
static RX_WAITQ: WaitQueue = WaitQueue::new();
static FG_PGID: AtomicI32 = AtomicI32::new(1);
static REGISTERED_CONSOLE: AtomicUsize = AtomicUsize::new(0);
static NEXT_CONSOLE_HANDLE: AtomicU64 = AtomicU64::new(1);

#[inline]
fn rd(base: usize, off: usize) -> u32 {
    unsafe { ((base + off) as *const u32).read_volatile() }
}

#[inline]
fn wr(base: usize, off: usize, v: u32) {
    unsafe { ((base + off) as *mut u32).write_volatile(v) }
}

/// Deliver `SIGINT` to every live process in `FG_PGID` outside `RX_STATE.lock()`.
fn send_sigint_to_fg() {
    let pgid = FG_PGID.load(Ordering::Acquire);
    if pgid <= 0 {
        return;
    }
    let target_pgid = pgid as u32;
    let mut pids = [0u32; 32];
    let mut count = 0usize;
    for_each_task(|t| {
        if t.state != TaskState::Zombie && t.pgid == target_pgid && count < pids.len() {
            pids[count] = t.pid;
            count += 1;
        }
    });
    for &pid in &pids[..count] {
        let _ = send_signal(pid, SIGINT);
    }
}

/// Drain up to `RX_CAP` pending bytes from the PL011 RX FIFO into `RX_STATE` (bounded IRQ-off loop).
fn drain_hw_rx() -> bool {
    let base = uart_va();
    if base == 0 {
        return false;
    }
    let mut got = false;
    let mut st = RX_STATE.lock();
    for _ in 0..RX_CAP {
        if rd(base, FR) & FR_RXFE != 0 {
            break;
        }
        let b = (rd(base, DR) & 0xff) as u8;
        st.push_raw(b);
        got = true;
    }
    // Clear RX and RX-timeout interrupts.
    wr(base, ICR, IMSC_RXIM | IMSC_RTIM);
    got
}

fn pl011_irq_handler() {
    if drain_hw_rx() {
        RX_WAITQ.wake_all();
    }
}

/// Console / TTY file handle backing `/dev/console`, `/dev/ttyS0`, and `/dev/tty0`.
pub struct ConsoleFile {
    major: u32,
    minor: u32,
    handle_id: u64,
}

impl Drop for ConsoleFile {
    fn drop(&mut self) {
        // Crash-safe restore: if this handle owned KD_GRAPHICS and its last Arc ref drops,
        // automatically scrub the framebuffer and restore KD_TEXT mode.
        vt::on_handle_drop(self.handle_id);
    }
}

impl FileOps for ConsoleFile {
    fn read(&self, _offset: usize, buf: &mut [u8], flags: u32) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let nonblock = (flags & O_NONBLOCK) != 0;

        loop {
            let _ = drain_hw_rx();
            let termios = *TERMIOS.lock();
            if termios.c_lflag & ICANON != 0 {
                let mut echo_buf = [0u8; 64];
                let (read_res, echo_len, sigint, more_raw) = {
                    let mut st = RX_STATE.lock();
                    let (echo_len, sigint) = st.pump_canonical(&termios, &mut echo_buf);
                    let res = if st.ready_pos < st.ready_len {
                        let avail = st.ready_len - st.ready_pos;
                        let n = avail.min(buf.len());
                        buf[..n].copy_from_slice(&st.ready[st.ready_pos..st.ready_pos + n]);
                        // Privacy invariant: volatile-scrub consumed canonical line slice.
                        zero_volatile(unsafe { st.ready.as_mut_ptr().add(st.ready_pos) }, n);
                        st.ready_pos += n;
                        if st.ready_pos == st.ready_len {
                            st.ready_pos = 0;
                            st.ready_len = 0;
                        }
                        Some(n)
                    } else if st.eof_pending {
                        st.eof_pending = false;
                        Some(0)
                    } else {
                        None
                    };
                    let more = res.is_none() && st.count > 0;
                    (res, echo_len, sigint, more)
                };
                if echo_len > 0 {
                    put_bytes(&echo_buf[..echo_len]);
                    zero_volatile(echo_buf.as_mut_ptr(), echo_len);
                }
                if sigint {
                    send_sigint_to_fg();
                }
                if let Some(n) = read_res {
                    return Ok(n);
                }
                if sigint && has_deliverable_signal() {
                    return Err(EINTR);
                }
                if more_raw {
                    continue;
                }
            } else {
                let isig = termios.c_lflag & ISIG != 0;
                let (n, sigint) = {
                    let mut st = RX_STATE.lock();
                    let mut n = 0usize;
                    let mut sigint = false;
                    while n < buf.len() {
                        if let Some(b) = st.pop_raw() {
                            if isig && b == 0x03 {
                                sigint = true;
                                break;
                            }
                            buf[n] = b;
                            n += 1;
                        } else {
                            break;
                        }
                    }
                    (n, sigint)
                };
                if sigint {
                    send_sigint_to_fg();
                }
                if n > 0 {
                    return Ok(n);
                }
                if sigint && has_deliverable_signal() {
                    return Err(EINTR);
                }
            }

            if nonblock {
                return Err(EAGAIN);
            }
            if has_deliverable_signal() {
                return Err(EINTR);
            }

            let mut ready = false;
            RX_WAITQ.wait_until(|| {
                let _ = drain_hw_rx();
                let icanon = (TERMIOS.lock().c_lflag & ICANON) != 0;
                ready = RX_STATE.lock().has_readable(icanon);
                ready
            });
            if !ready && has_deliverable_signal() {
                return Err(EINTR);
            }
        }
    }

    fn write(&self, _offset: usize, buf: &[u8], _flags: u32) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let opost = (TERMIOS.lock().c_oflag & (OPOST | ONLCR)) == (OPOST | ONLCR);
        if opost {
            put_bytes(buf);
        } else {
            put_bytes_raw(buf);
        }
        Ok(buf.len())
    }

    fn ioctl(&self, req: u64, arg: u64, caller_pid: u32) -> KResult<u64> {
        match req {
            TCGETS => {
                let t = *TERMIOS.lock();
                user_write_val(arg, &t)?;
                Ok(0)
            }
            TCSETS | TCSETSW | TCSETSF => {
                let t: KernelTermios = user_read_val(arg)?;
                *TERMIOS.lock() = t;
                if req == TCSETSF {
                    let mut st = RX_STATE.lock();
                    zero_volatile(st.raw.as_mut_ptr(), RX_CAP);
                    if st.ready_len > 0 {
                        zero_volatile(st.ready.as_mut_ptr(), st.ready_len);
                    }
                    if st.edit_len > 0 {
                        zero_volatile(st.edit.as_mut_ptr(), st.edit_len);
                    }
                    st.head = 0;
                    st.tail = 0;
                    st.count = 0;
                    st.ready_len = 0;
                    st.ready_pos = 0;
                    st.edit_len = 0;
                    st.eof_pending = false;
                }
                Ok(0)
            }
            TIOCGPGRP => {
                let pgid = FG_PGID.load(Ordering::Acquire);
                user_write_val(arg, &pgid)?;
                Ok(0)
            }
            TIOCSPGRP => {
                let pgid: i32 = user_read_val(arg)?;
                if pgid <= 0 {
                    return Err(EINVAL);
                }
                let target_pgid = pgid as u32;
                let caller_sid = find_task(caller_pid)
                    .map(|t| t.lock().sid)
                    .ok_or(EPERM)?;
                let mut in_session = false;
                for_each_task(|t| {
                    if t.state != TaskState::Zombie
                        && t.pgid == target_pgid
                        && t.sid == caller_sid
                    {
                        in_session = true;
                    }
                });
                if !in_session {
                    return Err(EPERM);
                }
                FG_PGID.store(pgid, Ordering::Release);
                Ok(0)
            }
            TIOCGWINSZ => {
                let (rows, cols) = vt::dimensions();
                let ws = Winsize {
                    ws_row: rows,
                    ws_col: cols,
                    ws_xpixel: cols * 8,
                    ws_ypixel: rows * 8,
                };
                user_write_val(arg, &ws)?;
                Ok(0)
            }
            TIOCSWINSZ => Ok(0),
            KDSETMODE => {
                // Delegate permission checks to `vt::set_mode_for_handle` so a KD_GRAPHICS
                // owner that dropped CAP_SYS_TTY_CONFIG can still restore KD_TEXT.
                vt::set_mode_for_handle(arg as u32, caller_pid, Some(self.handle_id))?;
                Ok(0)
            }
            KDGETMODE => {
                let mode = vt::get_mode();
                user_write_val(arg, &mode)?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    fn poll_events(&self) -> u16 {
        let _ = drain_hw_rx();
        let icanon = (TERMIOS.lock().c_lflag & ICANON) != 0;
        let mut mask = POLLOUT;
        if RX_STATE.lock().has_readable(icanon) {
            mask |= POLLIN;
        }
        mask
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            mode: S_IFCHR | 0o620,
            nlink: 1,
            rdev: makedev(self.major, self.minor),
            blksize: 4096,
            ..Stat::default()
        })
    }

    fn is_device(&self) -> bool {
        true
    }

    fn is_stream(&self) -> bool {
        true
    }
}

fn new_console_handle(major: u32, minor: u32) -> KResult<Arc<dyn FileOps>> {
    let handle_id = NEXT_CONSOLE_HANDLE.fetch_add(1, Ordering::Relaxed);
    Ok(Arc::new(ConsoleFile {
        major,
        minor,
        handle_id,
    }))
}

fn open_console(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    new_console_handle(5, 1)
}

fn open_ttys0(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    new_console_handle(4, 64)
}

fn open_tty0(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    new_console_handle(4, 0)
}

/// Ensure `/dev/console`, `/dev/ttyS0`, and `/dev/tty0` exist in `devtmpfs`.
pub fn register_console_nodes() {
    if REGISTERED_CONSOLE.swap(1, Ordering::AcqRel) != 0 {
        return;
    }
    devtmpfs::register_char("console", 5, 1, 0o620, open_console);
    devtmpfs::register_char("ttyS0", 4, 64, 0o620, open_ttys0);
    devtmpfs::register_char("tty0", 4, 0, 0o620, open_tty0);
}

pub struct Pl011Driver;

pub static PL011_DRIVER: Pl011Driver = Pl011Driver;

impl Driver for Pl011Driver {
    fn name(&self) -> &'static str {
        "arm-pl011"
    }

    fn bus(&self) -> BusKind {
        BusKind::Platform
    }

    fn matches(&self, desc: &DeviceDesc) -> bool {
        desc.compatible == "arm,pl011"
    }

    fn matches_platform_compat(&self, compat: &str) -> Option<bool> {
        Some(compat == "arm,pl011")
    }

    fn probe(&self, desc: &DeviceDesc) -> KResult<()> {
        let map_len = (desc.mmio_size as usize).max(PAGE_SIZE);
        let va = map_mmio(desc.mmio_base, map_len, CacheAttr::Device)? as usize;

        // Keep UART enabled without resetting the hardware FIFO so bytes already
        // queued from piped stdin before driver probe are never discarded.
        set_uart_va(va);
        wr(va, CR, 0x301); // UARTEN | TXE | RXE
        wr(va, IMSC, IMSC_RXIM | IMSC_RTIM);

        if let Some(intid) = desc.irq {
            register_irq(intid, pl011_irq_handler);
            enable_irq(intid);
        }
        let _ = drain_hw_rx();

        register_console_nodes();
        kprintln!(
            "drivers: arm-pl011 online (irq={:?} -> /dev/console, /dev/ttyS0)",
            desc.irq
        );
        Ok(())
    }
}
