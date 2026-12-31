//! POSIX / Linux AArch64 signals: pending/blocked masks, `rt_sigaction`, `rt_sigprocmask`,
//! `rt_sigtimedwait`, `kill`/`tgkill`, and W^X-safe `rt_sigreturn` delivery.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::arch::context::{fp_restore, fp_save, FpState};
use crate::arch::trap::TrapFrame;
use crate::errno::{KResult, EAGAIN, EINTR, EINVAL, ENOMEM, EPERM, ESRCH};
use crate::proc::sched;
use crate::proc::task::TaskState;

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGUSR1: u32 = 10;
pub const SIGSEGV: u32 = 11;
pub const SIGUSR2: u32 = 12;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGTERM: u32 = 15;
pub const SIGCHLD: u32 = 17;
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;
pub const SIGTSTP: u32 = 20;
pub const SIGSYS: u32 = 31;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

pub const SIG_BLOCK: u64 = 0;
pub const SIG_UNBLOCK: u64 = 1;
pub const SIG_SETMASK: u64 = 2;

pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;

/// Fixed per-process read-only executable page containing `mov x8, #139; svc #0` (W^X safe).
pub const SIGRETURN_TRAMPOLINE_VA: u64 = 0x0000_007F_FFFE_0000;
/// AArch64 machine code: `mov x8, #139` (`0xd2801168`) followed by `svc #0` (`0xd4000001`).
pub const SIGRETURN_CODE: [u8; 8] = [0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];

/// Linux AArch64 `struct sigaction` (kernel ABI).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct KernelSigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// Signal frame pushed onto user stack for user signal handlers (832 bytes, 16-byte aligned, zero-padded).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RtSigFrame {
    saved_frame: TrapFrame,
    saved_fp: FpState,
    saved_mask: u64,
    sig: u64,
}

#[derive(Debug)]
pub struct SignalState {
    pub pending: u64,
    pub blocked: u64,
    pub saved_sigmask: Option<u64>,
    pub actions: Box<[KernelSigAction]>,
}

impl SignalState {
    /// Allocate a 64-entry signal action table on the heap without panicking on OOM.
    pub fn alloc_actions() -> KResult<Box<[KernelSigAction]>> {
        let mut v = Vec::new();
        v.try_reserve_exact(64).map_err(|_| ENOMEM)?;
        v.resize(64, KernelSigAction::default());
        Ok(v.into_boxed_slice())
    }

    pub fn try_new() -> KResult<Self> {
        Ok(Self {
            pending: 0,
            blocked: 0,
            saved_sigmask: None,
            actions: Self::alloc_actions()?,
        })
    }

    #[inline]
    pub fn bit(sig: u32) -> u64 {
        if sig >= 1 && sig <= 64 {
            1u64 << (sig - 1)
        } else {
            0
        }
    }

    /// Reset caught signal handlers to `SIG_DFL` across `execve` (POSIX preserves `SIG_IGN`).
    pub fn reset_on_exec(&mut self) {
        self.saved_sigmask = None;
        for act in self.actions.iter_mut() {
            if act.handler != SIG_IGN {
                *act = KernelSigAction::default();
            }
        }
    }

    pub fn enqueue(&mut self, sig: u32) {
        let b = Self::bit(sig);
        if b != 0 {
            self.pending |= b;
        }
    }

    pub fn has_deliverable(&self) -> bool {
        let unblockable = Self::bit(SIGKILL) | Self::bit(SIGSTOP);
        let eff_blocked = self.blocked & !unblockable;
        (self.pending & !eff_blocked) != 0
    }

    /// True if a pending unblocked signal will actually interrupt a blocking syscall
    /// (SIGKILL, SIGSTOP, a caught handler, or a non-ignored default action).
    pub fn has_interrupting_signal(&self, pid: u32) -> bool {
        let unblockable = Self::bit(SIGKILL) | Self::bit(SIGSTOP);
        let eff_blocked = self.blocked & !unblockable;
        let mut ready = self.pending & !eff_blocked;
        while ready != 0 {
            let idx = ready.trailing_zeros();
            ready &= !(1u64 << idx);
            let sig = idx + 1;
            if sig == SIGKILL || sig == SIGSTOP {
                if pid == 1 {
                    continue;
                }
                return true;
            }
            let handler = self.actions[idx as usize].handler;
            if handler == SIG_IGN {
                continue;
            }
            if handler == SIG_DFL {
                if matches!(sig, SIGCHLD | SIGCONT) {
                    continue;
                }
                if pid == 1
                    && !matches!(
                        sig,
                        SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGSYS
                    )
                {
                    continue;
                }
            }
            return true;
        }
        false
    }

    /// Dequeue the highest-priority deliverable signal: `SIGKILL` first, then synchronous
    /// fault signals, then lowest pending signal number.
    pub fn take_next_deliverable(&mut self) -> Option<u32> {
        let unblockable = Self::bit(SIGKILL) | Self::bit(SIGSTOP);
        let eff_blocked = self.blocked & !unblockable;
        let ready = self.pending & !eff_blocked;
        if ready == 0 {
            return None;
        }
        let kill_bit = Self::bit(SIGKILL);
        let sync_mask = Self::bit(SIGSEGV)
            | Self::bit(SIGILL)
            | Self::bit(SIGTRAP)
            | Self::bit(SIGBUS)
            | Self::bit(SIGFPE)
            | Self::bit(SIGSYS);
        let idx = if (ready & kill_bit) != 0 {
            SIGKILL - 1
        } else if (ready & sync_mask) != 0 {
            (ready & sync_mask).trailing_zeros()
        } else {
            ready.trailing_zeros()
        };
        self.pending &= !(1u64 << idx);
        Some(idx + 1)
    }

    pub fn take_from_set(&mut self, set: u64) -> Option<u32> {
        let ready = self.pending & set;
        if ready == 0 {
            return None;
        }
        let idx = ready.trailing_zeros();
        self.pending &= !(1u64 << idx);
        Some(idx + 1)
    }
}

/// Enqueue a signal to a specific PID and wake it if blocked (or stopped on `SIGCONT`/`SIGKILL`).
pub fn send_signal(pid: u32, sig: u32) -> KResult<()> {
    if sig > 64 {
        return Err(EINVAL);
    }
    let Some(task_arc) = sched::find_task(pid) else {
        return Err(ESRCH);
    };
    if sig == 0 {
        return Ok(());
    }
    let wake_stopped = sig == SIGCONT || sig == SIGKILL;
    let should_wake = {
        let mut t = task_arc.lock();
        if t.state == TaskState::Zombie {
            return Ok(());
        }
        t.sig.enqueue(sig);
        if pid == sched::current_pid() && t.sig.has_deliverable() {
            sched::set_current_sig_pending(true);
        }
        t.state == TaskState::Blocked
            || (wake_stopped && matches!(t.state, TaskState::Stopped(_)))
    };
    if should_wake {
        sched::wake_task_for_signal(pid, sig);
    }
    Ok(())
}

/// Send signal to a process, process group (`pid < -1`), current pgrp (`pid == 0`), or all (`pid == -1`).
pub fn kill_target(pid_arg: i64, sig: u32) -> KResult<()> {
    if sig > 64 {
        return Err(EINVAL);
    }
    let (caller_pid, caller_pgid, caller_sec) = {
        let cur = sched::current_task();
        let t = cur.lock();
        (t.pid, t.pgid, t.sec.clone())
    };

    if pid_arg > 0 {
        let target_pid = u32::try_from(pid_arg).map_err(|_| ESRCH)?;
        let Some(target) = sched::find_task(target_pid) else {
            return Err(ESRCH);
        };
        {
            let t = target.lock();
            crate::sec::lsm::hook_task_kill(&caller_sec, &t.sec, sig)?;
        }
        return send_signal(target_pid, sig);
    }

    let target_pgid = if pid_arg < -1 {
        let neg = pid_arg.checked_neg().ok_or(ESRCH)?;
        u32::try_from(neg).map_err(|_| ESRCH)?
    } else {
        0
    };

    let mut targets = alloc::vec::Vec::new();
    let mut matched_any = false;
    sched::for_each_task(|t| {
        if t.state == TaskState::Zombie {
            return;
        }
        let matched = if pid_arg == 0 {
            t.pgid == caller_pgid
        } else if pid_arg == -1 {
            t.pid > 1 && t.pid != caller_pid
        } else {
            t.pgid == target_pgid
        };
        if matched {
            matched_any = true;
            if crate::sec::lsm::hook_task_kill(&caller_sec, &t.sec, sig).is_ok() {
                targets.push(t.pid);
            }
        }
    });

    if targets.is_empty() {
        return Err(if matched_any { EPERM } else { ESRCH });
    }
    for pid in targets {
        let _ = send_signal(pid, sig);
    }
    Ok(())
}

/// Enqueue a synchronous fault signal (e.g. `SIGSEGV`, `SIGILL`, `SIGTRAP`) on current task.
pub fn force_signal_current(sig: u32) {
    if sig == 0 || sig > 64 {
        return;
    }
    let cur = sched::current_task();
    let mut t = cur.lock();
    let bit = SignalState::bit(sig);
    let idx = (sig - 1) as usize;
    let was_blocked = (t.sig.blocked & bit) != 0;
    // Reset to SIG_DFL if ignored or blocked so synchronous hardware faults never infinite-loop.
    if was_blocked || t.sig.actions[idx].handler == SIG_IGN {
        t.sig.actions[idx] = KernelSigAction::default();
    }
    // Unblock synchronous fault signals so they are delivered immediately.
    t.sig.blocked &= !bit;
    t.sig.pending |= bit;
    sched::set_current_sig_pending(true);
}

/// Deliver pending unblocked signals before returning to EL0.
#[inline]
pub fn deliver_pending(frame: &mut TrapFrame) {
    if !sched::current_has_sig_pending() {
        return;
    }
    deliver_pending_slow(frame);
}

/// Slow path: loops past ignored / default-noop / PID-1-protected signals until either
/// a user handler frame is pushed or no deliverable signals remain.
#[cold]
#[inline(never)]
fn deliver_pending_slow(frame: &mut TrapFrame) {
    loop {
        let next = {
            let cur = sched::current_task();
            let mut t = cur.lock();
            if let Some(sig) = t.sig.take_next_deliverable() {
                let act = t.sig.actions[(sig - 1) as usize];
                let old_mask = t.sig.saved_sigmask.unwrap_or(t.sig.blocked);
                if (act.flags & SA_RESETHAND) != 0 && act.handler > SIG_IGN {
                    t.sig.actions[(sig - 1) as usize] = KernelSigAction::default();
                }
                sched::set_current_sig_pending(
                    t.sig.has_deliverable() || t.sig.saved_sigmask.is_some(),
                );
                Some((sig, act, old_mask, t.pid))
            } else if let Some(saved) = t.sig.saved_sigmask.take() {
                t.sig.blocked = saved;
                let has_more = t.sig.has_deliverable();
                sched::set_current_sig_pending(has_more);
                if !has_more {
                    return;
                }
                None
            } else {
                sched::set_current_sig_pending(false);
                return;
            }
        };
        let Some((sig, act, old_mask, pid)) = next else {
            continue;
        };

        // PID 1 ignores unhandled fatal signals unless explicitly caught (Linux PID 1 rule),
        // except synchronous faults (SIGSEGV/SIGILL/SIGBUS/SIGFPE/SIGSYS).
        let is_sync_fault = matches!(
            sig,
            SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGSYS
        );

        if sig == SIGKILL {
            if pid != 1 {
                sched::exit_current((sig & 0x7f) as i32);
            }
            continue;
        }
        if sig == SIGSTOP || (sig == SIGTSTP && act.handler == SIG_DFL) {
            if pid != 1 {
                sched::stop_current(sig);
            }
            continue;
        }

        if act.handler == SIG_IGN {
            continue;
        }

        if act.handler == SIG_DFL {
            if matches!(sig, SIGCHLD | SIGCONT) {
                continue;
            }
            if pid == 1 && !is_sync_fault {
                continue;
            }
            // Linux wait status for signal termination: low 7 bits = signal number.
            sched::exit_current((sig & 0x7f) as i32);
        }

        // Deliver to user-space handler using W^X-safe trampoline.
        let mut saved_fp = FpState::default();
        unsafe { fp_save(&mut saved_fp) };

        let frame_size = core::mem::size_of::<RtSigFrame>() as u64;
        let new_sp = (frame.sp_el0.saturating_sub(frame_size)) & !15u64;
        let mut sigframe = RtSigFrame {
            saved_frame: *frame,
            saved_fp,
            saved_mask: old_mask,
            sig: sig as u64,
        };

        let write_res = sched::user_write_val(new_sp, &sigframe);
        saved_fp.zero_volatile();
        crate::sync::zero_volatile(
            &mut sigframe as *mut RtSigFrame as *mut u8,
            core::mem::size_of::<RtSigFrame>(),
        );
        if write_res.is_err() {
            // Cannot push signal frame onto user stack -> fatal SIGSEGV.
            sched::exit_current((SIGSEGV & 0x7f) as i32);
        }

        // Update blocked mask during handler execution (and clear any rt_sigsuspend saved mask).
        {
            let cur = sched::current_task();
            let mut t = cur.lock();
            t.sig.saved_sigmask = None;
            let mut new_mask = t.sig.blocked | act.mask;
            if (act.flags & SA_NODEFER) == 0 {
                new_mask |= SignalState::bit(sig);
            }
            new_mask &= !(SignalState::bit(SIGKILL) | SignalState::bit(SIGSTOP));
            t.sig.blocked = new_mask;
            sched::set_current_sig_pending(t.sig.has_deliverable());
        }

        let restorer = if (act.flags & SA_RESTORER) != 0 && act.restorer != 0 {
            act.restorer
        } else {
            SIGRETURN_TRAMPOLINE_VA
        };

        frame.sp_el0 = new_sp;
        frame.elr_el1 = act.handler;
        frame.x[0] = sig as u64;
        frame.x[1] = 0; // siginfo_t*
        frame.x[2] = 0; // ucontext*
        frame.x[30] = restorer;
        return;
    }
}

/// Restore user context (including FP/SIMD state) from `RtSigFrame` during `rt_sigreturn(139)`.
pub fn do_rt_sigreturn(frame: &mut TrapFrame) -> i64 {
    let sp = frame.sp_el0;
    let Ok(mut sigframe) = sched::user_read_val::<RtSigFrame>(sp) else {
        sched::exit_current((SIGSEGV & 0x7f) as i32);
    };
    if sigframe.saved_frame.elr_el1 >= crate::sync::USER_END
        || sigframe.saved_frame.sp_el0 >= crate::sync::USER_END
    {
        crate::sync::zero_volatile(
            &mut sigframe as *mut RtSigFrame as *mut u8,
            core::mem::size_of::<RtSigFrame>(),
        );
        sched::exit_current((SIGSEGV & 0x7f) as i32);
    }
    {
        let cur = sched::current_task();
        let mut t = cur.lock();
        t.sig.blocked =
            sigframe.saved_mask & !(SignalState::bit(SIGKILL) | SignalState::bit(SIGSTOP));
        sched::set_current_sig_pending(t.sig.has_deliverable());
    }
    unsafe { fp_restore(&sigframe.saved_fp) };
    *frame = sigframe.saved_frame;
    // Never trust user spsr_el1: keep only EL0 NZCV flags, forcing EL0t AArch64 with DAIF=0.
    frame.spsr_el1 = sigframe.saved_frame.spsr_el1 & 0xF000_0000;
    let ret = frame.x[0] as i64;
    crate::sync::zero_volatile(
        &mut sigframe as *mut RtSigFrame as *mut u8,
        core::mem::size_of::<RtSigFrame>(),
    );
    ret
}

/// `rt_sigtimedwait(set_ptr, info_ptr, ts_ptr, sigsetsize)`.
pub fn do_rt_sigtimedwait(
    set_ptr: u64,
    info_ptr: u64,
    ts_ptr: u64,
    sigsetsize: u64,
) -> KResult<i64> {
    if sigsetsize != 8 {
        return Err(EINVAL);
    }
    let raw_set: u64 = sched::user_read_val(set_ptr)?;
    // SIGKILL and SIGSTOP can never be caught or awaited via rt_sigtimedwait.
    let set = raw_set & !(SignalState::bit(SIGKILL) | SignalState::bit(SIGSTOP));
    let deadline_ns = if ts_ptr != 0 {
        let ts: [i64; 2] = sched::user_read_val(ts_ptr)?;
        if ts[0] < 0 || ts[1] < 0 || ts[1] >= 1_000_000_000 {
            return Err(EINVAL);
        }
        let dur = (ts[0] as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts[1] as u64);
        Some(crate::arch::timer::monotonic_ns().saturating_add(dur))
    } else {
        None
    };

    let unblockable = SignalState::bit(SIGKILL) | SignalState::bit(SIGSTOP);
    loop {
        let (taken, interrupted) = {
            let cur = sched::current_task();
            let mut t = cur.lock();
            let pid = t.pid;
            if pid != 1 && (t.sig.pending & unblockable) != 0 {
                (None, true)
            } else if let Some(sig) = t.sig.take_from_set(set) {
                sched::set_current_sig_pending(t.sig.has_deliverable());
                (Some(sig), false)
            } else {
                (None, t.sig.has_interrupting_signal(pid))
            }
        };

        if let Some(sig) = taken {
            if info_ptr != 0 {
                let mut info = [0u8; 128];
                info[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
                sched::user_write(info_ptr, &info)?;
            }
            return Ok(sig as i64);
        }
        if interrupted {
            return Err(EINTR);
        }

        if let Some(dl) = deadline_ns {
            if crate::arch::timer::monotonic_ns() >= dl {
                return Err(EAGAIN);
            }
            sched::block_for_signal_until(Some(dl), set);
        } else {
            sched::block_for_signal_until(None, set);
        }
    }
}

/// `rt_sigsuspend(mask_ptr, sigsetsize)`: atomically replace the signal mask and sleep until
/// a signal interrupts the process; the previous mask is restored on return / after handler.
pub fn do_rt_sigsuspend(mask_ptr: u64, sigsetsize: u64) -> KResult<i64> {
    if sigsetsize != 8 {
        return Err(EINVAL);
    }
    let raw_mask: u64 = sched::user_read_val(mask_ptr)?;
    let unblockable = SignalState::bit(SIGKILL) | SignalState::bit(SIGSTOP);
    let temp_mask = raw_mask & !unblockable;

    {
        let cur = sched::current_task();
        let mut t = cur.lock();
        let old = t.sig.blocked;
        t.sig.saved_sigmask = Some(old);
        t.sig.blocked = temp_mask;
        sched::set_current_sig_pending(true);
    }

    loop {
        let interrupted = {
            let cur = sched::current_task();
            let t = cur.lock();
            t.sig.has_interrupting_signal(t.pid)
        };
        if interrupted {
            sched::set_current_sig_pending(true);
            return Err(EINTR);
        }
        sched::block_for_signal_until(None, 0);
    }
}
