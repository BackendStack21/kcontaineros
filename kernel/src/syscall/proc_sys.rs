//! Process, signal, time, identity, limit, and system-control Linux AArch64 syscalls.

use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::mmu;
use crate::arch::trap::TrapFrame;
use crate::arch::{psci, timer};
use crate::errno::{KResult, E2BIG, EINTR, EINVAL, EPERM, ESRCH};
use crate::mm::frame;
use crate::mm::vma::AddressSpace;
use crate::proc::signal::{
    self, KernelSigAction, SignalState, SIGKILL, SIGSTOP, SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK,
};
use crate::proc::task::{Rlimit64, RLIMIT_CORE, RLIMIT_STACK};
use crate::proc::sched;
use crate::sec::cap::{CAP_SYS_BOOT, CAP_SYS_PTRACE, CAP_SYS_RESOURCE};

const MAX_EXEC_ARGS: usize = 256;
const MAX_ARG_STR: usize = 4096;
/// Cumulative byte cap across `argv` + `envp` strings & pointers (fits inside 128 KiB initial stack).
const MAX_EXEC_BYTES: usize = 120 * 1024;

/// Linux `struct utsname` (six 65-byte NUL-terminated fields = 390 bytes).
#[repr(C)]
#[derive(Copy, Clone)]
struct UtsName {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

const fn const_uts_field(s: &[u8]) -> [u8; 65] {
    let mut dst = [0u8; 65];
    let mut i = 0usize;
    let n = if s.len() < 64 { s.len() } else { 64 };
    while i < n {
        dst[i] = s[i];
        i += 1;
    }
    dst
}

static UTS_NAME: UtsName = UtsName {
    sysname: const_uts_field(b"Linux"),
    nodename: const_uts_field(b"kcos"),
    release: const_uts_field(b"6.12.0-kcos"),
    version: const_uts_field(b"#1 SMP kContainerOS-kernel 0.1.0"),
    machine: const_uts_field(b"aarch64"),
    domainname: const_uts_field(b"(none)"),
};

/// Linux `struct sysinfo` on 64-bit AArch64 (112 bytes).
#[repr(C)]
#[derive(Copy, Clone, Default)]
struct LinuxSysinfo {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    _pad2: u32,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
    _f: [u8; 4],
}

pub fn sys_exit(code: u64) -> ! {
    let wstatus = ((code as i32) & 0xff) << 8;
    sched::exit_current(wstatus)
}

pub fn sys_exit_group(code: u64) -> ! {
    let wstatus = ((code as i32) & 0xff) << 8;
    sched::exit_current(wstatus)
}

pub fn sys_getpid() -> KResult<i64> {
    Ok(sched::current_pid() as i64)
}

pub fn sys_getppid() -> KResult<i64> {
    let cur = sched::current_task();
    let ppid = cur.lock().ppid as i64;
    Ok(ppid)
}

pub fn sys_gettid() -> KResult<i64> {
    Ok(sched::current_pid() as i64)
}

pub fn sys_set_tid_address(tidptr: u64) -> KResult<i64> {
    let cur = sched::current_task();
    let mut t = cur.lock();
    t.clear_child_tid = tidptr;
    Ok(t.pid as i64)
}

pub fn sys_set_robust_list(_head: u64, len: u64) -> KResult<i64> {
    if len != 24 {
        return Err(EINVAL);
    }
    Ok(0)
}

pub fn sys_sched_yield() -> KResult<i64> {
    sched::yield_now();
    Ok(0)
}

#[inline(never)]
pub fn sys_setpgid(pid: u64, pgid: u64) -> KResult<i64> {
    if (pid as i64) < 0 || (pgid as i64) < 0 {
        return Err(EINVAL);
    }
    let cur_arc = sched::current_task();
    let (cur_pid, cur_sid, caller_sec) = {
        let g = cur_arc.lock();
        (g.pid, g.sid, g.sec.clone())
    };
    let target_pid = if pid == 0 {
        cur_pid
    } else {
        u32::try_from(pid).map_err(|_| ESRCH)?
    };
    let new_pgid = if pgid == 0 {
        target_pid
    } else {
        u32::try_from(pgid).map_err(|_| EINVAL)?
    };

    let target = if target_pid == cur_pid {
        cur_arc
    } else {
        sched::find_task(target_pid).ok_or(ESRCH)?
    };

    // Validate target visibility, parent/child relationship, session leadership, and session boundary.
    {
        let t = target.lock();
        if target_pid != cur_pid {
            if !crate::sec::proc_visible(&caller_sec, &t.sec) {
                return Err(ESRCH);
            }
            if t.ppid != cur_pid {
                return Err(EPERM);
            }
        }
        // Session leaders cannot move to another process group; target must be in caller's session.
        if t.pid == t.sid || t.sid != cur_sid {
            return Err(EPERM);
        }
    }

    // Joining an existing process group (`new_pgid != target_pid`) requires that group
    // to already exist within the SAME session.
    if new_pgid != target_pid && !sched::pgid_exists_in_session(new_pgid, cur_sid) {
        return Err(EPERM);
    }

    let mut t = target.lock();
    if t.pid == t.sid || t.sid != cur_sid {
        return Err(EPERM);
    }
    t.pgid = new_pgid;
    Ok(0)
}

#[inline(never)]
pub fn sys_getpgid(pid: u64) -> KResult<i64> {
    let cur_pid = sched::current_pid();
    let target_pid = if pid == 0 {
        cur_pid
    } else {
        u32::try_from(pid).map_err(|_| ESRCH)?
    };
    if target_pid == cur_pid {
        let cur = sched::current_task();
        let pgid = cur.lock().pgid as i64;
        return Ok(pgid);
    }
    let caller_sec = {
        let cur = sched::current_task();
        let s = cur.lock().sec.clone();
        s
    };
    let Some(target) = sched::find_task(target_pid) else {
        return Err(ESRCH);
    };
    let t = target.lock();
    if !crate::sec::proc_visible(&caller_sec, &t.sec) {
        return Err(ESRCH);
    }
    Ok(t.pgid as i64)
}

#[inline(never)]
pub fn sys_getsid(pid: u64) -> KResult<i64> {
    let cur_pid = sched::current_pid();
    let target_pid = if pid == 0 {
        cur_pid
    } else {
        u32::try_from(pid).map_err(|_| ESRCH)?
    };
    if target_pid == cur_pid {
        let cur = sched::current_task();
        let sid = cur.lock().sid as i64;
        return Ok(sid);
    }
    let caller_sec = {
        let cur = sched::current_task();
        let s = cur.lock().sec.clone();
        s
    };
    let Some(target) = sched::find_task(target_pid) else {
        return Err(ESRCH);
    };
    let t = target.lock();
    if !crate::sec::proc_visible(&caller_sec, &t.sec) {
        return Err(ESRCH);
    }
    Ok(t.sid as i64)
}

#[inline(never)]
pub fn sys_setsid() -> KResult<i64> {
    let cur_pid = sched::current_pid();
    // POSIX: fail with EPERM if any process already has pgid == calling PID.
    if sched::any_task_with_pgid(cur_pid) {
        return Err(EPERM);
    }
    let cur = sched::current_task();
    let mut t = cur.lock();
    if t.pgid == cur_pid {
        return Err(EPERM);
    }
    t.sid = cur_pid;
    t.pgid = cur_pid;
    Ok(cur_pid as i64)
}

#[inline(never)]
pub fn sys_umask(mask: u64) -> KResult<i64> {
    let cur = sched::current_task();
    let mut t = cur.lock();
    let old = t.umask;
    t.umask = (mask as u32) & 0o777;
    Ok(old as i64)
}

#[inline(never)]
pub fn sys_clone(frame: &TrapFrame) -> KResult<i64> {
    let flags = frame.x[0];
    let child_stack = frame.x[1];
    let child_pid = sched::fork_current(frame, flags, child_stack)?;
    Ok(child_pid as i64)
}

/// Read a NULL-terminated user `char *const []` array using an already-locked `AddressSpace`,
/// batching pointer reads safely within page boundaries and enforcing `MAX_EXEC_BYTES`.
fn read_user_str_array(
    mm: &AddressSpace,
    arr_ptr: u64,
    total_bytes: &mut usize,
) -> KResult<Vec<String>> {
    let mut out = Vec::new();
    if arr_ptr == 0 {
        return Ok(out);
    }
    let mut idx = 0usize;
    let mut ptr_buf = [0u64; 16];
    while idx < MAX_EXEC_ARGS {
        let cur_va = arr_ptr.checked_add((idx as u64) * 8).ok_or(crate::errno::EFAULT)?;
        // Batch-read only up to the end of the current 4 KiB page so a NULL terminator
        // near a page boundary never triggers a spurious EFAULT on the next page.
        let page_rem = (crate::sync::PAGE_SIZE as u64 - (cur_va & 0xfff)) as usize;
        let max_in_page = (page_rem / 8).max(1);
        let batch_n = (MAX_EXEC_ARGS - idx).min(ptr_buf.len()).min(max_in_page);
        let raw_dst = unsafe {
            core::slice::from_raw_parts_mut(ptr_buf.as_mut_ptr() as *mut u8, batch_n * 8)
        };
        mmu::copy_from_user(mm, cur_va, raw_dst)?;
        for &p in &ptr_buf[..batch_n] {
            if p == 0 {
                return Ok(out);
            }
            let s = mmu::copy_cstr_from_user(mm, p, MAX_ARG_STR)?;
            *total_bytes = total_bytes.saturating_add(s.len() + 1 + 8);
            if *total_bytes > MAX_EXEC_BYTES {
                return Err(E2BIG);
            }
            out.push(s);
            idx += 1;
        }
    }
    Err(E2BIG)
}

#[inline(never)]
pub fn sys_execve(frame: &mut TrapFrame) -> KResult<i64> {
    let path_ptr = frame.x[0];
    let argv_ptr = frame.x[1];
    let envp_ptr = frame.x[2];

    // Acquire `mm_arc` ONCE for reading `path`, `argv`, and `envp` (eliminates up to 1,024 lock cycles).
    let (path, argv, envp) = {
        let cur = sched::current_task();
        let mm_arc = cur.lock().mm.clone();
        let mm = mm_arc.lock();
        let path = mmu::copy_cstr_from_user(&mm, path_ptr, 4096)?;
        let mut total_bytes = path.len() + 1;
        let argv = read_user_str_array(&mm, argv_ptr, &mut total_bytes)?;
        let envp = read_user_str_array(&mm, envp_ptr, &mut total_bytes)?;
        (path, argv, envp)
    };

    sched::execve_current(frame, &path, argv, envp)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_wait4(pid: i64, wstatus_ptr: u64, options: u64, _rusage: u64) -> KResult<i64> {
    sched::wait4_current(pid, wstatus_ptr, options as u32)
}

#[inline(never)]
pub fn sys_kill(pid: i64, sig: u64) -> KResult<i64> {
    signal::kill_target(pid, sig as u32)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_tkill(tid: i64, sig: u64) -> KResult<i64> {
    if tid <= 0 {
        return Err(EINVAL);
    }
    signal::kill_target(tid, sig as u32)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_tgkill(tgid: i64, tid: i64, sig: u64) -> KResult<i64> {
    if tgid <= 0 || tid <= 0 || tgid != tid {
        return Err(ESRCH);
    }
    signal::kill_target(tid, sig as u32)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_rt_sigaction(sig: u64, act_ptr: u64, oldact_ptr: u64, sigsetsize: u64) -> KResult<i64> {
    if sigsetsize != 8 || sig == 0 || sig > 64 {
        return Err(EINVAL);
    }
    let sig_u32 = sig as u32;
    if act_ptr != 0 && (sig_u32 == SIGKILL || sig_u32 == SIGSTOP) {
        return Err(EINVAL);
    }

    let old_act = {
        let cur = sched::current_task();
        let a = cur.lock().sig.actions[(sig_u32 - 1) as usize];
        a
    };

    if oldact_ptr != 0 {
        sched::user_write_val(oldact_ptr, &old_act)?;
    }

    if act_ptr != 0 {
        let new_act: KernelSigAction = sched::user_read_val(act_ptr)?;
        let cur = sched::current_task();
        cur.lock().sig.actions[(sig_u32 - 1) as usize] = new_act;
    }
    Ok(0)
}

#[inline(never)]
pub fn sys_rt_sigprocmask(
    how: u64,
    set_ptr: u64,
    oldset_ptr: u64,
    sigsetsize: u64,
) -> KResult<i64> {
    if sigsetsize != 8 {
        return Err(EINVAL);
    }
    let old = {
        let cur = sched::current_task();
        let b = cur.lock().sig.blocked;
        b
    };
    if oldset_ptr != 0 {
        sched::user_write_val(oldset_ptr, &old)?;
    }
    if set_ptr != 0 {
        let set: u64 = sched::user_read_val(set_ptr)?;
        let unblockable = SignalState::bit(SIGKILL) | SignalState::bit(SIGSTOP);
        let new_mask = match how {
            SIG_BLOCK => (old | set) & !unblockable,
            SIG_UNBLOCK => old & !set,
            SIG_SETMASK => set & !unblockable,
            _ => return Err(EINVAL),
        };
        let cur = sched::current_task();
        cur.lock().sig.blocked = new_mask;
    }
    Ok(0)
}

#[inline(never)]
pub fn sys_rt_sigsuspend(mask_ptr: u64, sigsetsize: u64) -> KResult<i64> {
    signal::do_rt_sigsuspend(mask_ptr, sigsetsize)
}

#[inline(never)]
pub fn sys_rt_sigtimedwait(
    set_ptr: u64,
    info_ptr: u64,
    ts_ptr: u64,
    sigsetsize: u64,
) -> KResult<i64> {
    signal::do_rt_sigtimedwait(set_ptr, info_ptr, ts_ptr, sigsetsize)
}

#[inline(never)]
pub fn sys_rt_sigreturn(frame: &mut TrapFrame) -> i64 {
    signal::do_rt_sigreturn(frame)
}

#[inline(never)]
pub fn sys_nanosleep(req_ptr: u64, rem_ptr: u64) -> KResult<i64> {
    let ts: [i64; 2] = sched::user_read_val(req_ptr)?;
    if ts[0] < 0 || ts[1] < 0 || ts[1] >= 1_000_000_000 {
        return Err(EINVAL);
    }
    let ns = (ts[0] as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts[1] as u64);
    match sched::sleep_ns(ns) {
        Ok(()) => {
            if rem_ptr != 0 {
                let zero = [0i64; 2];
                let _ = sched::user_write_val(rem_ptr, &zero);
            }
            Ok(0)
        }
        Err(rem_ns) => {
            if rem_ptr != 0 {
                let rem: [i64; 2] = [
                    (rem_ns / 1_000_000_000) as i64,
                    (rem_ns % 1_000_000_000) as i64,
                ];
                let _ = sched::user_write_val(rem_ptr, &rem);
            }
            Err(EINTR)
        }
    }
}

#[inline(never)]
pub fn sys_clock_gettime(clk_id: u64, tp_ptr: u64) -> KResult<i64> {
    // Support CLOCK_REALTIME (0), CLOCK_MONOTONIC (1), CLOCK_MONOTONIC_COARSE (6), CLOCK_BOOTTIME (7).
    if !matches!(clk_id, 0 | 1 | 4 | 5 | 6 | 7) {
        return Err(EINVAL);
    }
    let ns = timer::monotonic_ns();
    // Privacy-by-design: CLOCK_REALTIME anchored to reproducible epoch without host clock leakage.
    let base_sec: u64 = if clk_id == 0 || clk_id == 5 {
        1_735_689_600 // 2025-01-01T00:00:00Z + monotonic uptime
    } else {
        0
    };
    let ts: [u64; 2] = [base_sec + ns / 1_000_000_000, ns % 1_000_000_000];
    sched::user_write_val(tp_ptr, &ts)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_clock_getres(clk_id: u64, res_ptr: u64) -> KResult<i64> {
    if !matches!(clk_id, 0 | 1 | 4 | 5 | 6 | 7) {
        return Err(EINVAL);
    }
    if res_ptr != 0 {
        let res: [u64; 2] = [0, 1_000]; // 1 us nominal resolution
        sched::user_write_val(res_ptr, &res)?;
    }
    Ok(0)
}

#[inline(never)]
pub fn sys_uname(buf_ptr: u64) -> KResult<i64> {
    sched::user_write_val(buf_ptr, &UTS_NAME)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_sysinfo(info_ptr: u64) -> KResult<i64> {
    let (total, free) = frame::stats();
    let (secs, _) = timer::uptime_secs_and_centis();
    let (caller_pid, caller_sec) = {
        let cur = sched::current_task();
        let t = cur.lock();
        (t.pid, t.sec.clone())
    };
    // Respect hidepid=2 visibility; O(1) zero-alloc fast path when caller has CAP_SYS_PTRACE.
    let procs = if caller_sec.has_cap(CAP_SYS_PTRACE) {
        sched::task_count().min(u16::MAX as usize) as u16
    } else {
        let mut count = 0u16;
        sched::for_each_task(|t| {
            if t.pid == caller_pid || crate::sec::proc_visible(&caller_sec, &t.sec) {
                count = count.saturating_add(1);
            }
        });
        count
    };

    let info = LinuxSysinfo {
        uptime: secs as i64,
        loads: [0, 0, 0],
        totalram: total as u64,
        freeram: free as u64,
        sharedram: 0,
        bufferram: 0,
        totalswap: 0,
        freeswap: 0,
        procs,
        pad: 0,
        _pad2: 0,
        totalhigh: 0,
        freehigh: 0,
        mem_unit: 1,
        _f: [0; 4],
    };
    sched::user_write_val(info_ptr, &info)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_prlimit64(
    pid: u64,
    resource: u64,
    new_rlim_ptr: u64,
    old_rlim_ptr: u64,
) -> KResult<i64> {
    let res = resource as usize;
    if res >= 16 {
        return Err(EINVAL);
    }
    let caller_pid = sched::current_pid();
    let target_pid = if pid == 0 {
        caller_pid
    } else {
        u32::try_from(pid).map_err(|_| ESRCH)?
    };
    let cur_arc = sched::current_task();

    // Fast path for read-only self-queries (zero SecurityContext clone, single current_task lookup).
    if target_pid == caller_pid && new_rlim_ptr == 0 {
        if old_rlim_ptr != 0 {
            let old = cur_arc.lock().rlimits[res];
            sched::user_write_val(old_rlim_ptr, &old)?;
        }
        return Ok(0);
    }

    let caller_sec = cur_arc.lock().sec.clone();
    let target_arc = if target_pid == caller_pid {
        cur_arc
    } else {
        sched::find_task(target_pid).ok_or(ESRCH)?
    };

    if target_pid != caller_pid {
        let t = target_arc.lock();
        if !crate::sec::proc_visible(&caller_sec, &t.sec) {
            return Err(ESRCH);
        }
        if !caller_sec.has_cap(CAP_SYS_RESOURCE)
            && !(caller_sec.euid == t.sec.uid && caller_sec.uid == t.sec.uid)
        {
            return Err(EPERM);
        }
    }

    if old_rlim_ptr != 0 {
        let old = target_arc.lock().rlimits[res];
        sched::user_write_val(old_rlim_ptr, &old)?;
    }

    if new_rlim_ptr != 0 {
        let new_lim: Rlimit64 = sched::user_read_val(new_rlim_ptr)?;
        if new_lim.rlim_cur > new_lim.rlim_max {
            return Err(EINVAL);
        }
        // Privacy-by-design invariant: RLIMIT_CORE stays permanently locked at 0.
        if res == RLIMIT_CORE && (new_lim.rlim_cur != 0 || new_lim.rlim_max != 0) {
            return Err(EPERM);
        }
        let mut t = target_arc.lock();
        if new_lim.rlim_max > t.rlimits[res].rlim_max && !caller_sec.has_cap(CAP_SYS_RESOURCE) {
            return Err(EPERM);
        }
        t.rlimits[res] = new_lim;
        if res == RLIMIT_STACK {
            t.mm.lock().stack_limit = new_lim
                .rlim_cur
                .min(crate::mm::vma::MAX_STACK_LIMIT)
                .max(crate::mm::vma::USER_STACK_INIT);
        }
    }
    Ok(0)
}

/// Linux `reboot(magic1, magic2, cmd, arg)` — capability-gated (`CAP_SYS_BOOT`).
#[inline(never)]
pub fn sys_reboot(magic1: u64, magic2: u64, cmd: u64, _arg: u64) -> KResult<i64> {
    const LINUX_REBOOT_MAGIC1: u64 = 0xfee1_dead;
    const LINUX_REBOOT_MAGIC2: u64 = 0x2812_1969;
    const LINUX_REBOOT_CMD_RESTART: u64 = 0x0123_4567;
    const LINUX_REBOOT_CMD_HALT: u64 = 0xcdef_0123;
    const LINUX_REBOOT_CMD_POWER_OFF: u64 = 0x4321_fedc;

    let has_cap = {
        let cur = sched::current_task();
        let c = cur.lock().sec.has_cap(CAP_SYS_BOOT);
        c
    };
    if !has_cap {
        return Err(EPERM);
    }
    if magic1 != LINUX_REBOOT_MAGIC1 || magic2 != LINUX_REBOOT_MAGIC2 {
        return Err(EINVAL);
    }
    match cmd {
        LINUX_REBOOT_CMD_POWER_OFF | LINUX_REBOOT_CMD_HALT => psci::power_off(),
        LINUX_REBOOT_CMD_RESTART => psci::reset(),
        _ => Err(EINVAL),
    }
}
