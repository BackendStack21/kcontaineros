//! A minimal, zero-dependency HTTP/1.1 server built to run directly as PID 1
//! inside a sealed `kcos-kernel` ARM64 virtual machine with opt-in VirtIO-Net.
//!
//! - Pure `#![no_std]` static-PIE ELF (`aarch64-unknown-none`, zero crates, zero libc).
//! - Drops privileges to `nobody` (65534:65534), clears all capabilities, and sets
//!   `PR_SET_NO_NEW_PRIVS` before serving requests.
//! - Honors `PORT=<num>` passed via kernel bootargs (default: `8080`).
//! - Uses per-connection read/write timeouts and graceful `shutdown(SHUT_WR)` teardown.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

// Linux AArch64 syscall numbers supported by kcos-kernel.
mod nr {
    pub const OPENAT: u64 = 56;
    pub const CLOSE: u64 = 57;
    pub const READ: u64 = 63;
    pub const WRITE: u64 = 64;
    pub const CAPSET: u64 = 91;
    pub const EXIT_GROUP: u64 = 94;
    pub const SETGID: u64 = 144;
    pub const SETUID: u64 = 146;
    pub const PRCTL: u64 = 167;
    pub const GETEUID: u64 = 175;
    pub const SOCKET: u64 = 198;
    pub const BIND: u64 = 200;
    pub const LISTEN: u64 = 201;
    pub const ACCEPT: u64 = 202;
    pub const SETSOCKOPT: u64 = 208;
    pub const SHUTDOWN: u64 = 210;
}

const AT_FDCWD: isize = -100;
const O_RDONLY: usize = 0;

const AF_INET: usize = 2;
const SOCK_STREAM: usize = 1;
const IPPROTO_TCP: usize = 6;
const SOL_SOCKET: usize = 1;
const SO_REUSEADDR: usize = 2;
const SO_RCVTIMEO: usize = 20;
const SO_SNDTIMEO: usize = 21;
const TCP_NODELAY: usize = 1;
const SHUT_WR: usize = 1;

const PR_SET_NO_NEW_PRIVS: usize = 38;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const NOBODY_ID: usize = 65534;

const EPERM: isize = -1;
const EINTR: isize = -4;

const DEFAULT_PORT: u16 = 8080;
const LISTEN_BACKLOG: usize = 64;
const IO_TIMEOUT_SECS: i64 = 5;
const DRAIN_TIMEOUT_SECS: i64 = 1;

const RESP_HELLO_GET: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Length: 23\r\n",
    "Connection: close\r\n",
    "\r\n",
    "Hello from kcos-kernel\n",
)
.as_bytes();

const RESP_HELLO_HEAD: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Length: 23\r\n",
    "Connection: close\r\n",
    "\r\n",
)
.as_bytes();

const RESP_HEALTH_GET: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Length: 3\r\n",
    "Connection: close\r\n",
    "\r\n",
    "ok\n",
)
.as_bytes();

const RESP_HEALTH_HEAD: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Length: 3\r\n",
    "Connection: close\r\n",
    "\r\n",
)
.as_bytes();

const RESP_METHOD_NOT_ALLOWED: &[u8] = concat!(
    "HTTP/1.1 405 Method Not Allowed\r\n",
    "Allow: GET, HEAD\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Length: 19\r\n",
    "Connection: close\r\n",
    "\r\n",
    "method not allowed\n",
)
.as_bytes();

const RESP_BAD_REQUEST: &[u8] = concat!(
    "HTTP/1.1 400 Bad Request\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Length: 12\r\n",
    "Connection: close\r\n",
    "\r\n",
    "bad request\n",
)
.as_bytes();

#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16, // big-endian
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

global_asm!(
    ".section .text._start,\"ax\"",
    ".globl _start",
    "_start:",
    "mov x29, #0",
    "mov x30, #0",
    "mov x0, sp",
    "adrp x1, __ehdr_start",
    "add x1, x1, :lo12:__ehdr_start",
    "adrp x2, _DYNAMIC",
    "add x2, x2, :lo12:_DYNAMIC",
    "bl _pie_start",
);

#[no_mangle]
unsafe extern "C" fn _pie_start(
    sp: *const usize,
    base: usize,
    dynamic: *const [usize; 2],
) -> ! {
    let envp = pie_relocate(sp, base, dynamic);
    let code = run(envp);
    exit_group(code);
}

unsafe fn pie_relocate(
    sp: *const usize,
    base: usize,
    dynamic: *const [usize; 2],
) -> *const *const u8 {
    const DT_RELA: usize = 7;
    const DT_RELASZ: usize = 8;
    const R_AARCH64_RELATIVE: usize = 1027;

    let (mut rela, mut rela_size) = (0usize, 0usize);
    let mut d = dynamic;
    while (*d)[0] != 0 {
        if (*d)[0] == DT_RELA {
            rela = (*d)[1];
        } else if (*d)[0] == DT_RELASZ {
            rela_size = (*d)[1];
        }
        d = d.add(1);
    }
    let mut r = (base + rela) as *const [usize; 3];
    let end = (base + rela + rela_size) as *const [usize; 3];
    while r < end {
        if ((*r)[1] & 0xffff_ffff) == R_AARCH64_RELATIVE {
            *((base + (*r)[0]) as *mut usize) = base + (*r)[2];
        }
        r = r.add(1);
    }

    let argc = *sp;
    sp.add(1 + argc + 1) as *const *const u8
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    eputs("hello-http-kcos-kernel: panic\n");
    exit_group(101);
}

#[inline(always)]
unsafe fn sc6(n: u64, a0: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;
    asm!(
        "svc #0",
        in("x8") n,
        inout("x0") a0 => ret,
        in("x1") a1,
        in("x2") a2,
        in("x3") a3,
        in("x4") a4,
        in("x5") a5,
        options(nostack)
    );
    ret
}

#[inline(always)]
unsafe fn sc3(n: u64, a0: usize, a1: usize, a2: usize) -> isize {
    sc6(n, a0, a1, a2, 0, 0, 0)
}

#[inline(always)]
unsafe fn sc2(n: u64, a0: usize, a1: usize) -> isize {
    sc6(n, a0, a1, 0, 0, 0, 0)
}

#[inline(always)]
unsafe fn sc1(n: u64, a0: usize) -> isize {
    sc6(n, a0, 0, 0, 0, 0, 0)
}

fn exit_group(code: i32) -> ! {
    unsafe { sc1(nr::EXIT_GROUP, code as usize) };
    loop {}
}

fn write_all(fd: usize, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        let n = unsafe { sc3(nr::WRITE, fd, buf.as_ptr() as usize, buf.len()) };
        if n == EINTR {
            continue;
        }
        if n <= 0 {
            return false;
        }
        buf = &buf[n as usize..];
    }
    true
}

fn puts(s: &str) {
    let _ = write_all(1, s.as_bytes());
}

fn eputs(s: &str) {
    let _ = write_all(2, s.as_bytes());
}

fn put_u64(fd: usize, mut v: u64) {
    let mut buf = [0u8; 24];
    if v == 0 {
        let _ = write_all(fd, b"0");
        return;
    }
    let mut i = buf.len();
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let _ = write_all(fd, &buf[i..]);
}

fn put_ipv4(fd: usize, ip: [u8; 4]) {
    put_u64(fd, ip[0] as u64);
    let _ = write_all(fd, b".");
    put_u64(fd, ip[1] as u64);
    let _ = write_all(fd, b".");
    put_u64(fd, ip[2] as u64);
    let _ = write_all(fd, b".");
    put_u64(fd, ip[3] as u64);
}

fn read_sysfs_line(path_nul: &[u8], out: &mut [u8]) -> usize {
    let fd = unsafe {
        sc6(
            nr::OPENAT,
            AT_FDCWD as usize,
            path_nul.as_ptr() as usize,
            O_RDONLY,
            0,
            0,
            0,
        )
    };
    if fd < 0 {
        return 0;
    }
    let mut total = 0usize;
    while total < out.len() {
        let n = unsafe {
            sc3(
                nr::READ,
                fd as usize,
                out.as_mut_ptr().add(total) as usize,
                out.len() - total,
            )
        };
        if n == EINTR {
            continue;
        }
        if n <= 0 {
            break;
        }
        total += n as usize;
    }
    let _ = unsafe { sc1(nr::CLOSE, fd as usize) };
    while total > 0 && matches!(out[total - 1], b'\n' | b'\r') {
        total -= 1;
    }
    total
}

unsafe fn cstr_bytes<'a>(p: *const u8) -> &'a [u8] {
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
}

unsafe fn parse_port_from_env(mut envp: *const *const u8) -> Result<u16, ()> {
    if envp.is_null() {
        return Ok(DEFAULT_PORT);
    }
    while !(*envp).is_null() {
        let entry = cstr_bytes(*envp);
        if let Some(val) = entry.strip_prefix(b"PORT=") {
            if val.is_empty() {
                return Err(());
            }
            let mut n = 0u32;
            for &b in val {
                if !b.is_ascii_digit() {
                    return Err(());
                }
                n = n * 10 + (b - b'0') as u32;
                if n > 65535 {
                    return Err(());
                }
            }
            if n == 0 {
                return Err(());
            }
            return Ok(n as u16);
        }
        envp = envp.add(1);
    }
    Ok(DEFAULT_PORT)
}

fn drop_privileges() -> Result<(), &'static str> {
    if unsafe { sc1(nr::SETGID, NOBODY_ID) } < 0 {
        return Err("setgid(65534) failed");
    }
    if unsafe { sc1(nr::SETUID, NOBODY_ID) } < 0 {
        return Err("setuid(65534) failed");
    }
    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe {
        sc2(
            nr::CAPSET,
            &hdr as *const _ as usize,
            data.as_ptr() as usize,
        )
    } < 0
    {
        return Err("capset(0) failed");
    }
    if unsafe { sc6(nr::PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0) } < 0 {
        return Err("prctl(PR_SET_NO_NEW_PRIVS) failed");
    }
    Ok(())
}

fn setsockopt_i32(fd: usize, level: usize, optname: usize, val: i32) {
    let _ = unsafe {
        sc6(
            nr::SETSOCKOPT,
            fd,
            level,
            optname,
            &val as *const i32 as usize,
            core::mem::size_of::<i32>(),
            0,
        )
    };
}

fn setsockopt_timeout(fd: usize, optname: usize, secs: i64) {
    let tv = Timeval {
        tv_sec: secs,
        tv_usec: 0,
    };
    let _ = unsafe {
        sc6(
            nr::SETSOCKOPT,
            fd,
            SOL_SOCKET,
            optname,
            &tv as *const Timeval as usize,
            core::mem::size_of::<Timeval>(),
            0,
        )
    };
}

fn has_header_end(buf: &[u8]) -> bool {
    if buf.len() >= 4 {
        for i in 0..=buf.len() - 4 {
            if &buf[i..i + 4] == b"\r\n\r\n" {
                return true;
            }
        }
    }
    if buf.len() >= 2 {
        for i in 0..=buf.len() - 2 {
            if &buf[i..i + 2] == b"\n\n" {
                return true;
            }
        }
    }
    false
}

fn select_response(req: &[u8]) -> (&'static [u8], &'static str, &'static str) {
    let line_end = req
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(req.len());
    let line = &req[..line_end];

    let Some(sp1) = line.iter().position(|&b| b == b' ') else {
        return (RESP_BAD_REQUEST, "BAD", "400");
    };
    let method = &line[..sp1];
    let rest = &line[sp1 + 1..];
    let Some(sp2) = rest.iter().position(|&b| b == b' ') else {
        return (RESP_BAD_REQUEST, "BAD", "400");
    };
    let target = &rest[..sp2];
    let version = &rest[sp2 + 1..];
    if !version.starts_with(b"HTTP/1.") {
        return (RESP_BAD_REQUEST, "BAD", "400");
    }

    let path = match target.iter().position(|&b| b == b'?') {
        Some(q) => &target[..q],
        None => target,
    };

    if method == b"GET" {
        if path == b"/healthz" {
            (RESP_HEALTH_GET, "GET /healthz", "200")
        } else {
            (RESP_HELLO_GET, "GET", "200")
        }
    } else if method == b"HEAD" {
        if path == b"/healthz" {
            (RESP_HEALTH_HEAD, "HEAD /healthz", "200")
        } else {
            (RESP_HELLO_HEAD, "HEAD", "200")
        }
    } else {
        (RESP_METHOD_NOT_ALLOWED, "OTHER", "405")
    }
}

fn handle_client(fd: usize, peer_ip: [u8; 4]) {
    setsockopt_timeout(fd, SO_RCVTIMEO, IO_TIMEOUT_SECS);
    setsockopt_timeout(fd, SO_SNDTIMEO, IO_TIMEOUT_SECS);
    setsockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1);

    let mut req = [0u8; 4096];
    let mut len = 0usize;
    while len < req.len() {
        let n = unsafe {
            sc3(
                nr::READ,
                fd,
                req.as_mut_ptr().add(len) as usize,
                req.len() - len,
            )
        };
        if n == EINTR {
            continue;
        }
        if n <= 0 {
            break;
        }
        len += n as usize;
        if has_header_end(&req[..len]) {
            break;
        }
    }

    if len > 0 {
        let (resp, label, status) = select_response(&req[..len]);
        let _ = write_all(fd, resp);

        // Log only static labels and numeric peer IPv4 (no untrusted bytes to console).
        puts("hello-http-kcos-kernel: ");
        put_ipv4(1, peer_ip);
        puts(" ");
        puts(label);
        puts(" -> ");
        puts(status);
        puts("\n");

        // Graceful TCP half-close so the peer receives all bytes and FIN before close().
        // Cap drained bytes so a peer that keeps trickling data cannot stall the accept loop.
        let _ = unsafe { sc2(nr::SHUTDOWN, fd, SHUT_WR) };
        setsockopt_timeout(fd, SO_RCVTIMEO, DRAIN_TIMEOUT_SECS);
        let mut drain = [0u8; 256];
        for _ in 0..16 {
            let n = unsafe { sc3(nr::READ, fd, drain.as_mut_ptr() as usize, drain.len()) };
            if n == EINTR {
                continue;
            }
            if n <= 0 {
                break;
            }
        }
    }

    let _ = unsafe { sc1(nr::CLOSE, fd) };
}

fn run(envp: *const *const u8) -> i32 {
    let port = match unsafe { parse_port_from_env(envp) } {
        Ok(p) => p,
        Err(()) => {
            eputs("hello-http-kcos-kernel: PORT must be an integer between 1 and 65535\n");
            return 2;
        }
    };

    // Unprivileged ports: drop to nobody before touching the network stack.
    let dropped_early = port >= 1024;
    if dropped_early {
        if let Err(msg) = drop_privileges() {
            eputs("hello-http-kcos-kernel: ");
            eputs(msg);
            eputs("\n");
            return 1;
        }
    }

    let srv = unsafe { sc3(nr::SOCKET, AF_INET, SOCK_STREAM, 0) };
    if srv < 0 {
        if srv == EPERM {
            eputs("hello-http-kcos-kernel: AF_INET denied by kernel policy (boot with --net / net=1)\n");
        } else {
            eputs("hello-http-kcos-kernel: socket() failed: errno=");
            put_u64(2, (-srv) as u64);
            eputs("\n");
        }
        return 1;
    }
    let srv_fd = srv as usize;

    setsockopt_i32(srv_fd, SOL_SOCKET, SO_REUSEADDR, 1);

    let addr = SockAddrIn {
        sin_family: AF_INET as u16,
        sin_port: port.to_be(),
        sin_addr: [0, 0, 0, 0],
        sin_zero: [0; 8],
    };
    let b_res = unsafe {
        sc3(
            nr::BIND,
            srv_fd,
            &addr as *const SockAddrIn as usize,
            core::mem::size_of::<SockAddrIn>(),
        )
    };
    if b_res < 0 {
        eputs("hello-http-kcos-kernel: bind() failed: errno=");
        put_u64(2, (-b_res) as u64);
        eputs("\n");
        let _ = unsafe { sc1(nr::CLOSE, srv_fd) };
        return 1;
    }

    // Privileged ports (< 1024): drop to nobody immediately after bind().
    if !dropped_early {
        if let Err(msg) = drop_privileges() {
            eputs("hello-http-kcos-kernel: ");
            eputs(msg);
            eputs("\n");
            let _ = unsafe { sc1(nr::CLOSE, srv_fd) };
            return 1;
        }
    }

    let l_res = unsafe { sc2(nr::LISTEN, srv_fd, LISTEN_BACKLOG) };
    if l_res < 0 {
        eputs("hello-http-kcos-kernel: listen() failed: errno=");
        put_u64(2, (-l_res) as u64);
        eputs("\n");
        let _ = unsafe { sc1(nr::CLOSE, srv_fd) };
        return 1;
    }

    let mut ipv4_buf = [0u8; 64];
    let ipv4_len = read_sysfs_line(b"/sys/class/net/eth0/ipv4\0", &mut ipv4_buf);
    let euid = unsafe { sc1(nr::GETEUID, 0) } as u64;

    puts("hello-http-kcos-kernel: listening on 0.0.0.0:");
    put_u64(1, port as u64);
    puts(" (uid=");
    put_u64(1, euid);
    if ipv4_len > 0 {
        puts(", eth0=");
        let _ = write_all(1, &ipv4_buf[..ipv4_len]);
    }
    puts(")\n");

    loop {
        let mut peer = SockAddrIn {
            sin_family: 0,
            sin_port: 0,
            sin_addr: [0; 4],
            sin_zero: [0; 8],
        };
        let mut peer_len = core::mem::size_of::<SockAddrIn>() as u32;
        let cfd = unsafe {
            sc3(
                nr::ACCEPT,
                srv_fd,
                &mut peer as *mut SockAddrIn as usize,
                &mut peer_len as *mut u32 as usize,
            )
        };
        if cfd == EINTR {
            continue;
        }
        if cfd < 0 {
            continue;
        }
        handle_client(cfd as usize, peer.sin_addr);
    }
}
