//! Zero-dependency Linux AArch64 runtime and syscall wrappers for companion userland binaries.
#![no_std]

use core::arch::asm;

// Linux AArch64 syscall numbers
pub mod nr {
    pub const GETCWD: u64 = 17;
    pub const DUP3: u64 = 24;
    pub const FCNTL: u64 = 25;
    pub const IOCTL: u64 = 29;
    pub const MKDIRAT: u64 = 34;
    pub const UNLINKAT: u64 = 35;
    pub const SYMLINKAT: u64 = 36;
    pub const TRUNCATE: u64 = 45;
    pub const FTRUNCATE: u64 = 46;
    pub const OPENAT: u64 = 56;
    pub const CLOSE: u64 = 57;
    pub const PIPE2: u64 = 59;
    pub const GETDENTS64: u64 = 61;
    pub const LSEEK: u64 = 62;
    pub const READ: u64 = 63;
    pub const WRITE: u64 = 64;
    pub const PPOLL: u64 = 73;
    pub const NEWFSTATAT: u64 = 79;
    pub const FSTAT: u64 = 80;
    pub const CAPGET: u64 = 90;
    pub const CAPSET: u64 = 91;
    pub const PERSONALITY: u64 = 92;
    pub const EXIT: u64 = 93;
    pub const EXIT_GROUP: u64 = 94;
    pub const NANOSLEEP: u64 = 101;
    pub const CLOCK_GETTIME: u64 = 113;
    pub const KILL: u64 = 129;
    pub const REBOOT: u64 = 142;
    pub const SETGID: u64 = 144;
    pub const SETUID: u64 = 146;
    pub const UNAME: u64 = 160;
    pub const PRCTL: u64 = 167;
    pub const GETPID: u64 = 172;
    pub const GETUID: u64 = 174;
    pub const GETEUID: u64 = 175;
    pub const SOCKET: u64 = 198;
    pub const SOCKETPAIR: u64 = 199;
    pub const BIND: u64 = 200;
    pub const LISTEN: u64 = 201;
    pub const ACCEPT: u64 = 202;
    pub const CONNECT: u64 = 203;
    pub const GETSOCKNAME: u64 = 204;
    pub const GETPEERNAME: u64 = 205;
    pub const SENDTO: u64 = 206;
    pub const RECVFROM: u64 = 207;
    pub const SETSOCKOPT: u64 = 208;
    pub const GETSOCKOPT: u64 = 209;
    pub const SHUTDOWN: u64 = 210;
    pub const BRK: u64 = 214;
    pub const MUNMAP: u64 = 215;
    pub const CLONE: u64 = 220;
    pub const EXECVE: u64 = 221;
    pub const MMAP: u64 = 222;
    pub const SWAPON: u64 = 224;
    pub const MPROTECT: u64 = 226;
    pub const WAIT4: u64 = 260;
    pub const SECCOMP: u64 = 277;
    pub const GETRANDOM: u64 = 278;
    pub const MEMFD_CREATE: u64 = 279;
    pub const LANDLOCK_CREATE_RULESET: u64 = 444;
    pub const LANDLOCK_ADD_RULE: u64 = 445;
    pub const LANDLOCK_RESTRICT_SELF: u64 = 446;
    pub const LSM_GET_SELF_ATTR: u64 = 459;
    pub const LSM_SET_SELF_ATTR: u64 = 460;
    pub const LSM_LIST_MODULES: u64 = 461;
}

pub const AT_FDCWD: isize = -100;
pub const O_RDONLY: usize = 0;
pub const O_WRONLY: usize = 1;
pub const O_RDWR: usize = 2;
pub const O_CREAT: usize = 0o100;
pub const O_TRUNC: usize = 0o1000;
pub const O_NONBLOCK: usize = 0o4000;
pub const O_DIRECTORY: usize = 0o40000;
pub const O_NOFOLLOW: usize = 0o100000;
pub const O_CLOEXEC: usize = 0o2000000;
pub const O_PATH: usize = 0o10000000;

pub const PROT_NONE: usize = 0;
pub const PROT_READ: usize = 1;
pub const PROT_WRITE: usize = 2;
pub const PROT_EXEC: usize = 4;

pub const MAP_SHARED: usize = 1;
pub const MAP_PRIVATE: usize = 2;
pub const MAP_ANONYMOUS: usize = 0x20;

#[inline(always)]
pub unsafe fn sc6(n: u64, a0: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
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
pub unsafe fn sc3(n: u64, a0: usize, a1: usize, a2: usize) -> isize {
    sc6(n, a0, a1, a2, 0, 0, 0)
}

#[inline(always)]
pub unsafe fn sc2(n: u64, a0: usize, a1: usize) -> isize {
    sc6(n, a0, a1, 0, 0, 0, 0)
}

#[inline(always)]
pub unsafe fn sc1(n: u64, a0: usize) -> isize {
    sc6(n, a0, 0, 0, 0, 0, 0)
}

pub fn exit_group(code: i32) -> ! {
    unsafe { sc1(nr::EXIT_GROUP, code as usize) };
    loop {}
}

pub fn write(fd: usize, buf: &[u8]) -> isize {
    unsafe { sc3(nr::WRITE, fd, buf.as_ptr() as usize, buf.len()) }
}

pub fn read(fd: usize, buf: &mut [u8]) -> isize {
    unsafe { sc3(nr::READ, fd, buf.as_mut_ptr() as usize, buf.len()) }
}

pub fn openat(dirfd: isize, path_nul: &[u8], flags: usize, mode: usize) -> isize {
    unsafe { sc6(nr::OPENAT, dirfd as usize, path_nul.as_ptr() as usize, flags, mode, 0, 0) }
}

pub fn close(fd: usize) -> isize {
    unsafe { sc1(nr::CLOSE, fd) }
}

pub fn ioctl(fd: usize, req: usize, arg: usize) -> isize {
    unsafe { sc3(nr::IOCTL, fd, req, arg) }
}

pub fn mmap(addr: usize, len: usize, prot: usize, flags: usize, fd: isize, off: usize) -> isize {
    unsafe { sc6(nr::MMAP, addr, len, prot, flags, fd as usize, off) }
}

pub fn munmap(addr: usize, len: usize) -> isize {
    unsafe { sc2(nr::MUNMAP, addr, len) }
}

pub fn mprotect(addr: usize, len: usize, prot: usize) -> isize {
    unsafe { sc3(nr::MPROTECT, addr, len, prot) }
}

pub fn getrandom(buf: &mut [u8], flags: usize) -> isize {
    unsafe { sc3(nr::GETRANDOM, buf.as_mut_ptr() as usize, buf.len(), flags) }
}

pub fn getpid() -> isize {
    unsafe { sc1(nr::GETPID, 0) }
}

pub fn fork() -> isize {
    // SIGCHLD = 17
    unsafe { sc6(nr::CLONE, 17, 0, 0, 0, 0, 0) }
}

pub fn wait4(pid: isize, status: *mut i32, options: usize) -> isize {
    unsafe { sc6(nr::WAIT4, pid as usize, status as usize, options, 0, 0, 0) }
}

pub fn puts(s: &str) {
    let _ = write(1, s.as_bytes());
}

pub fn put_u64(mut v: u64) {
    let mut buf = [0u8; 24];
    if v == 0 {
        puts("0");
        return;
    }
    let mut i = buf.len();
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let _ = write(1, &buf[i..]);
}

pub fn put_hex(v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in 0..16 {
        let shift = (15 - i) * 4;
        buf[2 + i] = HEX[((v >> shift) & 0xf) as usize];
    }
    let _ = write(1, &buf);
}

pub fn read_file_to(path_nul: &[u8], out: &mut [u8]) -> isize {
    let fd = openat(AT_FDCWD, path_nul, O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut total = 0usize;
    while total < out.len() {
        let n = read(fd as usize, &mut out[total..]);
        if n <= 0 {
            break;
        }
        total += n as usize;
    }
    close(fd as usize);
    total as isize
}

/// Perform self-relocation for static PIE binary and parse argc/argv/auxv.
pub unsafe fn pie_relocate(sp: *const usize, base: usize, dynamic: *const [usize; 2]) -> (usize, *const *const u8, *const [usize; 2]) {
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
        if (*r)[1] & 0xffff_ffff == R_AARCH64_RELATIVE {
            *((base + (*r)[0]) as *mut usize) = base + (*r)[2];
        }
        r = r.add(1);
    }

    let argc = *sp;
    let argv = sp.add(1) as *const *const u8;
    let mut p = sp.add(1 + argc + 1);
    while *p != 0 {
        p = p.add(1);
    }
    let auxv = p.add(1) as *const [usize; 2];
    (argc, argv, auxv)
}

pub unsafe fn cstr_eq(p: *const u8, s: &str) -> bool {
    if p.is_null() {
        return false;
    }
    let b = s.as_bytes();
    for i in 0..b.len() {
        if *p.add(i) != b[i] {
            return false;
        }
    }
    *p.add(b.len()) == 0
}

#[macro_export]
macro_rules! pie_entry {
    ($main_fn:ident) => {
        core::arch::global_asm!(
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
            let (argc, argv, auxv) = $crate::pie_relocate(sp, base, dynamic);
            let code = $main_fn(argc, argv, auxv, base);
            $crate::exit_group(code)
        }

        #[panic_handler]
        fn _panic(_: &core::panic::PanicInfo) -> ! {
            $crate::puts("userland: panic\n");
            $crate::exit_group(101)
        }
    };
}
