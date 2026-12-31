//! Linux AArch64 syscall dispatch table.
//! Invoked by `arch::trap` AFTER `sec::seccomp::eval()` pre-dispatch filtering.

pub mod fs_sys;
pub mod mm_sys;
pub mod nr;
pub mod proc_sys;
pub mod sec_sys;

use crate::arch::trap::TrapFrame;
use crate::errno::{KResult, ENOSYS};

#[inline]
fn res_i64(r: KResult<i64>) -> i64 {
    match r {
        Ok(v) => v,
        Err(e) => e.as_neg_i64(),
    }
}

#[inline]
fn res_u64(r: KResult<u64>) -> i64 {
    match r {
        Ok(v) => v as i64,
        Err(e) => e.as_neg_i64(),
    }
}

pub fn dispatch(frame: &mut TrapFrame) -> i64 {
    let n = frame.x[8];
    let a0 = frame.x[0];
    let a1 = frame.x[1];
    let a2 = frame.x[2];
    let a3 = frame.x[3];
    let a4 = frame.x[4];
    let a5 = frame.x[5];

    match n {
        // VFS / IO / Pipes / AF_UNIX / memfd
        nr::GETCWD => res_u64(fs_sys::sys_getcwd(a0, a1)),
        nr::DUP => res_u64(fs_sys::sys_dup(a0)),
        nr::DUP3 => res_u64(fs_sys::sys_dup3(a0, a1, a2)),
        nr::FCNTL => res_u64(fs_sys::sys_fcntl(a0, a1, a2)),
        nr::IOCTL => res_u64(fs_sys::sys_ioctl(a0, a1, a2)),
        nr::MKDIRAT => res_u64(fs_sys::sys_mkdirat(a0, a1, a2)),
        nr::UNLINKAT => res_u64(fs_sys::sys_unlinkat(a0, a1, a2)),
        nr::SYMLINKAT => res_u64(fs_sys::sys_symlinkat(a0, a1, a2)),
        nr::LINKAT => res_u64(fs_sys::sys_linkat(a0, a1, a2, a3, a4)),
        nr::UMOUNT2 => res_u64(fs_sys::sys_umount2(a0, a1)),
        nr::MOUNT => res_u64(fs_sys::sys_mount(a0, a1, a2, a3, a4)),
        nr::TRUNCATE => res_u64(fs_sys::sys_truncate(a0, a1)),
        nr::FTRUNCATE => res_u64(fs_sys::sys_ftruncate(a0, a1)),
        nr::FACCESSAT => res_u64(fs_sys::sys_faccessat(a0, a1, a2, a3)),
        nr::CHDIR => res_u64(fs_sys::sys_chdir(a0)),
        nr::FCHDIR => res_u64(fs_sys::sys_fchdir(a0)),
        nr::FCHMODAT => res_u64(fs_sys::sys_fchmodat(a0, a1, a2, a3)),
        nr::FCHOWNAT => res_u64(fs_sys::sys_fchownat(a0, a1, a2, a3, a4)),
        nr::OPENAT => res_u64(fs_sys::sys_openat(a0, a1, a2, a3)),
        nr::CLOSE => res_u64(fs_sys::sys_close(a0)),
        nr::PIPE2 => res_u64(fs_sys::sys_pipe2(a0, a1)),
        nr::GETDENTS64 => res_u64(fs_sys::sys_getdents64(a0, a1, a2)),
        nr::LSEEK => res_u64(fs_sys::sys_lseek(a0, a1, a2)),
        nr::READ => res_u64(fs_sys::sys_read(a0, a1, a2)),
        nr::WRITE => res_u64(fs_sys::sys_write(a0, a1, a2)),
        nr::READV => res_u64(fs_sys::sys_readv(a0, a1, a2)),
        nr::WRITEV => res_u64(fs_sys::sys_writev(a0, a1, a2)),
        nr::PREAD64 => res_u64(fs_sys::sys_pread64(a0, a1, a2, a3)),
        nr::PWRITE64 => res_u64(fs_sys::sys_pwrite64(a0, a1, a2, a3)),
        nr::PPOLL => res_u64(fs_sys::sys_ppoll(a0, a1, a2, a3, a4)),
        nr::READLINKAT => res_u64(fs_sys::sys_readlinkat(a0, a1, a2, a3)),
        nr::NEWFSTATAT => res_u64(fs_sys::sys_newfstatat(a0, a1, a2, a3)),
        nr::FSTAT => res_u64(fs_sys::sys_fstat(a0, a1)),
        nr::UTIMENSAT => res_u64(fs_sys::sys_utimensat(a0, a1, a2, a3)),
        nr::RENAMEAT2 => res_u64(fs_sys::sys_renameat2(a0, a1, a2, a3, a4)),
        nr::MEMFD_CREATE => res_u64(fs_sys::sys_memfd_create(a0, a1)),
        nr::STATX => res_u64(fs_sys::sys_statx(a0, a1, a2, a3, a4)),
        nr::SOCKET => res_u64(fs_sys::sys_socket(a0, a1, a2)),
        nr::SOCKETPAIR => res_u64(fs_sys::sys_socketpair(a0, a1, a2, a3)),
        nr::BIND => res_u64(fs_sys::sys_bind(a0, a1, a2)),
        nr::LISTEN => res_u64(fs_sys::sys_listen(a0, a1)),
        nr::ACCEPT => res_u64(fs_sys::sys_accept(a0, a1, a2)),
        nr::CONNECT => res_u64(fs_sys::sys_connect(a0, a1, a2)),
        nr::GETSOCKNAME => res_u64(fs_sys::sys_getsockname(a0, a1, a2)),
        nr::GETPEERNAME => res_u64(fs_sys::sys_getpeername(a0, a1, a2)),
        nr::SENDTO => res_u64(fs_sys::sys_sendto(a0, a1, a2, a3, a4, a5)),
        nr::RECVFROM => res_u64(fs_sys::sys_recvfrom(a0, a1, a2, a3, a4, a5)),
        nr::SETSOCKOPT => res_u64(fs_sys::sys_setsockopt(a0, a1, a2, a3, a4)),
        nr::GETSOCKOPT => res_u64(fs_sys::sys_getsockopt(a0, a1, a2, a3, a4)),
        nr::SHUTDOWN => res_u64(fs_sys::sys_shutdown(a0, a1)),

        // Security, Privacy, Credentials, Capabilities, Seccomp, Landlock, CSPRNG
        nr::CAPGET => res_u64(sec_sys::sys_capget(a0, a1)),
        nr::CAPSET => res_u64(sec_sys::sys_capset(a0, a1)),
        nr::PERSONALITY => res_u64(sec_sys::sys_personality(a0)),
        nr::PRCTL => res_u64(sec_sys::sys_prctl(a0, a1, a2, a3, a4)),
        nr::SECCOMP => res_u64(sec_sys::sys_seccomp(a0, a1, a2)),
        nr::GETRANDOM => res_u64(sec_sys::sys_getrandom(a0, a1, a2)),
        nr::LANDLOCK_CREATE_RULESET => res_u64(sec_sys::sys_landlock_create_ruleset(a0, a1, a2)),
        nr::LANDLOCK_ADD_RULE => res_u64(sec_sys::sys_landlock_add_rule(a0, a1, a2, a3)),
        nr::LANDLOCK_RESTRICT_SELF => res_u64(sec_sys::sys_landlock_restrict_self(a0, a1)),
        nr::LSM_GET_SELF_ATTR => res_u64(sec_sys::sys_lsm_get_self_attr(a0, a1, a2, a3)),
        nr::LSM_SET_SELF_ATTR => res_u64(sec_sys::sys_lsm_set_self_attr(a0, a1, a2, a3)),
        nr::LSM_LIST_MODULES => res_u64(sec_sys::sys_lsm_list_modules(a0, a1, a2)),
        nr::SETUID => res_u64(sec_sys::sys_setuid(a0)),
        nr::SETGID => res_u64(sec_sys::sys_setgid(a0)),
        nr::GETUID => res_u64(sec_sys::sys_getuid()),
        nr::GETEUID => res_u64(sec_sys::sys_geteuid()),
        nr::GETGID => res_u64(sec_sys::sys_getgid()),
        nr::GETEGID => res_u64(sec_sys::sys_getegid()),
        nr::GETRESUID => res_u64(sec_sys::sys_getresuid(a0, a1, a2)),
        nr::GETRESGID => res_u64(sec_sys::sys_getresgid(a0, a1, a2)),

        // Memory management
        nr::BRK => res_i64(mm_sys::sys_brk(a0)),
        nr::MUNMAP => res_i64(mm_sys::sys_munmap(a0, a1)),
        nr::MMAP => res_i64(mm_sys::sys_mmap(a0, a1, a2, a3, a4 as i64, a5)),
        nr::MPROTECT => res_i64(mm_sys::sys_mprotect(a0, a1, a2)),
        nr::MADVISE => res_i64(mm_sys::sys_madvise(a0, a1, a2)),
        nr::SWAPON => res_i64(mm_sys::sys_swapon(a0, a1)),
        nr::SWAPOFF => res_i64(mm_sys::sys_swapoff(a0)),

        // Process, Scheduler, Signals, Time, System
        nr::EXIT => proc_sys::sys_exit(a0),
        nr::EXIT_GROUP => proc_sys::sys_exit_group(a0),
        nr::SET_TID_ADDRESS => res_i64(proc_sys::sys_set_tid_address(a0)),
        nr::SET_ROBUST_LIST => res_i64(proc_sys::sys_set_robust_list(a0, a1)),
        nr::NANOSLEEP => res_i64(proc_sys::sys_nanosleep(a0, a1)),
        nr::CLOCK_GETTIME => res_i64(proc_sys::sys_clock_gettime(a0, a1)),
        nr::CLOCK_GETRES => res_i64(proc_sys::sys_clock_getres(a0, a1)),
        nr::SCHED_YIELD => res_i64(proc_sys::sys_sched_yield()),
        nr::KILL => res_i64(proc_sys::sys_kill(a0 as i64, a1)),
        nr::TKILL => res_i64(proc_sys::sys_tkill(a0 as i64, a1)),
        nr::TGKILL => res_i64(proc_sys::sys_tgkill(a0 as i64, a1 as i64, a2)),
        nr::RT_SIGSUSPEND => res_i64(proc_sys::sys_rt_sigsuspend(a0, a1)),
        nr::RT_SIGACTION => res_i64(proc_sys::sys_rt_sigaction(a0, a1, a2, a3)),
        nr::RT_SIGPROCMASK => res_i64(proc_sys::sys_rt_sigprocmask(a0, a1, a2, a3)),
        nr::RT_SIGTIMEDWAIT => res_i64(proc_sys::sys_rt_sigtimedwait(a0, a1, a2, a3)),
        nr::RT_SIGRETURN => proc_sys::sys_rt_sigreturn(frame),
        nr::REBOOT => res_i64(proc_sys::sys_reboot(a0, a1, a2, a3)),
        nr::SETPGID => res_i64(proc_sys::sys_setpgid(a0, a1)),
        nr::GETPGID => res_i64(proc_sys::sys_getpgid(a0)),
        nr::GETSID => res_i64(proc_sys::sys_getsid(a0)),
        nr::SETSID => res_i64(proc_sys::sys_setsid()),
        nr::UNAME => res_i64(proc_sys::sys_uname(a0)),
        nr::UMASK => res_i64(proc_sys::sys_umask(a0)),
        nr::GETPID => res_i64(proc_sys::sys_getpid()),
        nr::GETPPID => res_i64(proc_sys::sys_getppid()),
        nr::GETTID => res_i64(proc_sys::sys_gettid()),
        nr::SYSINFO => res_i64(proc_sys::sys_sysinfo(a0)),
        nr::CLONE => res_i64(proc_sys::sys_clone(frame)),
        nr::EXECVE => res_i64(proc_sys::sys_execve(frame)),
        nr::WAIT4 => res_i64(proc_sys::sys_wait4(a0 as i64, a1, a2, a3)),
        nr::PRLIMIT64 => res_i64(proc_sys::sys_prlimit64(a0, a1, a2, a3)),

        _ => ENOSYS.as_neg_i64(),
    }
}
