//! Test helper, not part of the image: issue system calls the lockdown must
//! refuse and print what the kernel answered. Built statically and placed
//! in the test image by test/e2e.sh.
//!
//!     probe memfd_create ptrace ...    ->   "memfd_create: errno 1" ...
//!     probe raw:NR ...                 ->   system call NR with arguments no
//!                                           kernel accepts (all bits set)
//!     probe ioctl:/dev/NAME            ->   open the device for neither
//!                                           reading nor writing, then ask
//!                                           it a question (TCGETS)
//!     probe family:N[:PROTOCOL]        ->   socket(N, ..., PROTOCOL), and
//!     probe pair:N                     ->   socketpair(N, ...), with a type
//!                                           the kernel calls invalid before
//!                                           it looks at the family: no
//!                                           module is loaded for it
//!     probe request:HEX                ->   ioctl with that request on no
//!                                           descriptor at all
//!     probe listen:NAME                ->   listen on the abstract socket
//!                                           NAME for a minute
//!     probe connect:NAME               ->   connect to it

use std::arch::asm;

fn syscall(nr: usize, a: usize, b: usize) -> isize {
    syscall3(nr, a, b, 0)
}

fn syscall3(nr: usize, a: usize, b: usize, c: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!("svc 0", in("x8") nr, inlateout("x0") a => ret, in("x1") b,
             in("x2") c, in("x3") 0usize, in("x4") 0usize, in("x5") 0usize, options(nostack));
    }
    ret
}

/// Every argument with all bits set: a pointer that faults, a descriptor
/// that is not open, flags that do not exist. Whoever answers "not
/// permitted" to that has not looked at the arguments.
fn syscall_invalid(nr: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!("svc 0", in("x8") nr, inlateout("x0") usize::MAX => ret, in("x1") usize::MAX,
             in("x2") usize::MAX, in("x3") usize::MAX, in("x4") usize::MAX, in("x5") usize::MAX, options(nostack));
    }
    ret
}

/// A stream socket and the abstract address `name`, handed to bind (200) or
/// connect (203); the descriptor, or the error of whichever call failed.
fn abstract_socket(nr: usize, name: &str) -> isize {
    // struct sockaddr_un { u16 family; char path[108]; }: a path that starts
    // with a NUL is an abstract name, as long as the address says.
    let mut addr = vec![1u8, 0, 0];
    addr.extend_from_slice(name.as_bytes());
    let fd = syscall(198, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */);
    if fd < 0 {
        return fd;
    }
    let ret = syscall3(nr, fd as usize, addr.as_ptr() as usize, addr.len());
    if ret < 0 { ret } else { fd }
}

fn main() {
    const SIGCHLD: usize = 17;
    const CLONE_NEWUSER: usize = 0x1000_0000;
    for name in std::env::args().skip(1) {
        let ret = match name.as_str() {
            "memfd_create" => syscall(279, b"x\0".as_ptr() as usize, 0),
            "memfd_secret" => syscall(447, 0, 0),
            // Give this one last: where it is allowed the process is traced
            // from then on, and any signal would stop it for a tracer that
            // never comes.
            "ptrace" => syscall(117, 0 /* PTRACE_TRACEME */, 0),
            "process_vm_readv" => syscall(270, 1, 0),
            "io_uring_setup" => syscall(425, 1, 0),
            "bpf" => syscall(280, 0, 0),
            "userfaultfd" => syscall(282, 0, 0),
            "clone3" => syscall(435, 0, 0),
            "vsock" => syscall(198, 40 /* AF_VSOCK */, 1 /* SOCK_STREAM */),
            "socket" => syscall(198, 2 /* AF_INET */, 1),
            // One past the newest system call the filter knows about.
            "newer_than_filter" => syscall(467, 0, 0),
            "clone_newuser" => {
                let pid = syscall(220, CLONE_NEWUSER | SIGCHLD, 0);
                if pid == 0 {
                    std::process::exit(0); // the child, if it was allowed
                }
                if pid > 0 {
                    syscall(260, pid as usize, 0); // wait4: its SIGCHLD ends here
                }
                pid
            }
            // clone(FLAGS | CLONE_THREAD) without CLONE_SIGHAND: the kernel
            // says "invalid" before it looks at anything else, so "not
            // permitted" can only be the filter's answer to FLAGS.
            flags if flags.starts_with("clone:") => match usize::from_str_radix(&flags[6..], 16) {
                Ok(bits) => syscall(220, bits | 0x10000, 0),
                Err(_) => {
                    println!("{name}: unknown probe");
                    continue;
                }
            },
            raw if raw.starts_with("raw:") => match raw[4..].parse() {
                Ok(nr) => syscall_invalid(nr),
                Err(_) => {
                    println!("{name}: unknown probe");
                    continue;
                }
            },
            family if family.starts_with("family:") || family.starts_with("pair:") => {
                const INVALID_TYPE: usize = 0x100;
                let mut numbers = family.split(':').skip(1).map(|n| n.parse::<usize>());
                let (Some(Ok(number)), protocol) = (numbers.next(), numbers.next()) else {
                    println!("{name}: unknown probe");
                    continue;
                };
                let nr = if family.starts_with("pair:") { 199 } else { 198 };
                syscall3(nr, number, INVALID_TYPE, protocol.and_then(Result::ok).unwrap_or(0))
            }
            request if request.starts_with("request:") => match usize::from_str_radix(&request[8..], 16) {
                Ok(bits) => syscall(29, usize::MAX, bits),
                Err(_) => {
                    println!("{name}: unknown probe");
                    continue;
                }
            },
            listen if listen.starts_with("listen:") => {
                let mut ret = abstract_socket(200, &listen[7..]);
                if ret >= 0 {
                    ret = syscall(201, ret as usize, 8);
                }
                if ret >= 0 {
                    println!("{name}: ready");
                    std::thread::sleep(std::time::Duration::from_secs(60));
                    continue;
                }
                ret
            }
            connect if connect.starts_with("connect:") => abstract_socket(203, &connect[8..]),
            dev if dev.starts_with("ioctl:") => {
                let path = std::ffi::CString::new(&dev[6..]).unwrap();
                // openat(AT_FDCWD, path, 3 | O_NONBLOCK | O_NOCTTY)
                let fd = unsafe {
                    let ret: isize;
                    asm!("svc 0", in("x8") 56usize, inlateout("x0") -100isize => ret, in("x1") path.as_ptr(),
                         in("x2") 3usize | 0o4000 | 0o400, in("x3") 0usize, options(nostack));
                    ret
                };
                if fd < 0 {
                    println!("{name}: open: errno {}", -fd);
                    continue;
                }
                let mut termios = [0u8; 64];
                // ioctl(fd, TCGETS, &termios)
                let ret: isize;
                unsafe {
                    asm!("svc 0", in("x8") 29usize, inlateout("x0") fd => ret, in("x1") 0x5401usize,
                         in("x2") termios.as_mut_ptr(), options(nostack));
                }
                ret
            }
            _ => {
                println!("{name}: unknown probe");
                continue;
            }
        };
        if ret >= 0 {
            println!("{name}: allowed");
        } else {
            println!("{name}: errno {}", -ret);
        }
    }
}
