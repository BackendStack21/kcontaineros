//! Early PL011 UART output and sanitized kernel logging macros (`kprint!`, `kprintln!`).
//! Switches automatically from physical UART base (`0x0900_0000`) to high-half MMIO VA
//! once the MMU is enabled. Also mirrors output to the VT framebuffer console when active.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::sync::IrqSpinLock;

pub const EARLY_UART_PA: usize = 0x0900_0000;
const UART_TX_SPIN_LIMIT: u32 = 100_000;
const UART_LOCK_CHUNK: usize = 64;

static UART_VA: AtomicUsize = AtomicUsize::new(EARLY_UART_PA);
static LOG_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

/// Optional mirror callback for VT framebuffer console (registered once by `drivers::vt`).
/// Stored as a lock-free `AtomicUsize` (`0` = none, nonzero = `fn(&[u8])`).
static VT_MIRROR: AtomicUsize = AtomicUsize::new(0);

pub fn set_uart_va(va: usize) {
    UART_VA.store(va, Ordering::Release);
}

pub fn uart_va() -> usize {
    UART_VA.load(Ordering::Acquire)
}

pub fn register_vt_mirror(cb: fn(&[u8])) {
    VT_MIRROR.store(cb as usize, Ordering::Release);
}

#[inline]
fn put_byte_at(base: usize, b: u8) {
    unsafe {
        let fr = (base + 0x18) as *const u32;
        let dr = (base + 0x00) as *mut u32;
        for _ in 0..UART_TX_SPIN_LIMIT {
            if fr.read_volatile() & (1 << 5) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        dr.write_volatile(b as u32);
    }
}

#[inline]
pub fn put_byte(b: u8) {
    put_byte_at(UART_VA.load(Ordering::Relaxed), b);
}

#[inline]
fn write_uart_bytes(bytes: &[u8]) {
    let base = UART_VA.load(Ordering::Relaxed);
    for &b in bytes {
        if b == b'\n' {
            put_byte_at(base, b'\r');
        }
        put_byte_at(base, b);
    }
}

#[inline]
fn write_uart_bytes_raw(bytes: &[u8]) {
    let base = UART_VA.load(Ordering::Relaxed);
    for &b in bytes {
        put_byte_at(base, b);
    }
}

#[inline]
fn mirror_vt(bytes: &[u8]) {
    let ptr = VT_MIRROR.load(Ordering::Acquire);
    if ptr != 0 {
        let cb: fn(&[u8]) = unsafe { core::mem::transmute(ptr) };
        cb(bytes);
    }
}

pub fn put_bytes(bytes: &[u8]) {
    for chunk in bytes.chunks(UART_LOCK_CHUNK) {
        let _g = LOG_LOCK.lock();
        write_uart_bytes(chunk);
    }
    mirror_vt(bytes);
}

/// Write raw TTY bytes under `LOG_LOCK` (without `\n` -> `\r\n` translation) and mirror to VT.
pub fn put_bytes_raw(bytes: &[u8]) {
    for chunk in bytes.chunks(UART_LOCK_CHUNK) {
        let _g = LOG_LOCK.lock();
        write_uart_bytes_raw(chunk);
    }
    mirror_vt(bytes);
}

pub fn put_str(s: &str) {
    put_bytes(s.as_bytes());
}

struct LineBufWriter {
    buf: [u8; 256],
    len: usize,
}

impl LineBufWriter {
    const fn new() -> Self {
        Self {
            buf: [0; 256],
            len: 0,
        }
    }

    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        let data = &self.buf[..self.len];
        for chunk in data.chunks(UART_LOCK_CHUNK) {
            let _g = LOG_LOCK.lock();
            write_uart_bytes(chunk);
        }
        mirror_vt(data);
        self.len = 0;
    }
}

impl Write for LineBufWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut bytes = s.as_bytes();
        while !bytes.is_empty() {
            let space = self.buf.len() - self.len;
            let n = bytes.len().min(space);
            self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
            bytes = &bytes[n..];
            if self.len == self.buf.len() {
                self.flush();
            }
        }
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    let mut w = LineBufWriter::new();
    let _ = w.write_fmt(args);
    w.flush();
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {
        $crate::console::_print(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kprintln {
    () => {
        $crate::console::put_str("\n")
    };
    ($($arg:tt)*) => {
        $crate::console::_print(format_args!("{}\n", format_args!($($arg)*)))
    };
}
