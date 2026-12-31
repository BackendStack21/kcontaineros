//! Preemptive round-robin scheduler, `WaitQueue`, task lifecycle (`spawn_init`, `fork`, `execve`,
//! `exit`, `wait4`), and safe current-task user-memory copy helpers.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::arch::asm;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::context::{fp_restore, fp_save, fp_zero_regs, switch_context, CalleeContext, FpState};
use crate::arch::mmu::{self, switch_ttbr0_with_gen};
use crate::arch::trap::{el0_trap_return, enter_user_frame, TrapFrame};
use crate::arch::{self, psci, timer};
use crate::errno::{KResult, EAGAIN, ECHILD, EINTR, EINVAL, ENOENT, ENOEXEC};
use crate::kprintln;
use crate::mm::vma::AddressSpace;
use crate::proc::elf::{self, ExecCreds};
use crate::proc::signal::{self, SIGCHLD};
use crate::proc::task::{Task, TaskState, RLIMIT_STACK};
use crate::sync::{irq_restore, irq_save, IrqSpinLock};

/// Hard system-wide task limit to prevent fork-bomb RAM exhaustion.
pub const MAX_TASKS: usize = 512;

/// Cap stored `/proc/<pid>/cmdline` length to avoid megabyte allocations under `execve`.
const MAX_CMDLINE_BYTES: usize = 4096;

/// Supported `clone(2)` high flags (plain `fork`, `vfork`, and tid hooks; rejects namespaces/threads).
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_VFORK: u64 = 0x0000_4000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
const SUPPORTED_CLONE_FLAGS: u64 =
    CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;

/// Blocking wait queue used by pipes, UART/TTY, `virtio-input`, `wait4`, and sockets.
pub struct WaitQueue {
    waiters: IrqSpinLock<VecDeque<u32>>,
    has_waiters: AtomicBool,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self {
            waiters: IrqSpinLock::new(VecDeque::new()),
            has_waiters: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn has_waiters(&self) -> bool {
        self.has_waiters.load(Ordering::Acquire)
    }

    pub fn wake_one(&self) {
        if !self.has_waiters.load(Ordering::Acquire) {
            return;
        }
        let pid = {
            let mut w = self.waiters.lock();
            let p = w.pop_front();
            if w.is_empty() {
                self.has_waiters.store(false, Ordering::Release);
            }
            p
        };
        if let Some(p) = pid {
            wake_task(p);
        }
    }

    /// Wake a specific waiter `pid` (if queued) without waking unrelated waiters.
    pub fn wake_pid(&self, target_pid: u32) {
        if target_pid == 0 {
            return;
        }
        if self.has_waiters.load(Ordering::Acquire) {
            let mut w = self.waiters.lock();
            if let Some(pos) = w.iter().position(|&p| p == target_pid) {
                w.remove(pos);
            }
            if w.is_empty() {
                self.has_waiters.store(false, Ordering::Release);
            }
        }
        wake_task(target_pid);
    }

    /// Wake all waiters using fixed stack batches (zero heap allocation in IRQ context).
    pub fn wake_all(&self) {
        if !self.has_waiters.load(Ordering::Acquire) {
            return;
        }
        loop {
            let mut batch = [0u32; 32];
            let mut count = 0usize;
            {
                let mut w = self.waiters.lock();
                while count < batch.len() {
                    if let Some(pid) = w.pop_front() {
                        batch[count] = pid;
                        count += 1;
                    } else {
                        break;
                    }
                }
                if w.is_empty() {
                    self.has_waiters.store(false, Ordering::Release);
                }
            }
            if count == 0 {
                break;
            }
            for &p in &batch[..count] {
                wake_task(p);
            }
            if count < batch.len() {
                break;
            }
        }
    }

    #[inline]
    fn enqueue_waiter(&self, pid: u32) {
        let mut w = self.waiters.lock();
        if !w.contains(&pid) {
            w.push_back(pid);
        }
        self.has_waiters.store(true, Ordering::Release);
    }

    #[inline]
    fn remove_waiter(&self, pid: u32) {
        if !self.has_waiters.load(Ordering::Acquire) {
            return;
        }
        let mut w = self.waiters.lock();
        w.retain(|&p| p != pid);
        if w.is_empty() {
            self.has_waiters.store(false, Ordering::Release);
        }
    }

    /// Non-generic out-of-line implementation of `wait_until` (avoids per-caller monomorph bloat).
    #[inline(never)]
    fn wait_until_dyn(&self, cond: &mut dyn FnMut() -> bool) {
        loop {
            if cond() {
                return;
            }
            let pid = current_pid();
            let saved_daif = irq_save();
            self.enqueue_waiter(pid);
            if cond() {
                self.remove_waiter(pid);
                irq_restore(saved_daif);
                return;
            }
            if has_deliverable_signal() {
                self.remove_waiter(pid);
                irq_restore(saved_daif);
                return;
            }
            {
                let cur = current_task();
                let mut t = cur.lock();
                if t.state == TaskState::Running {
                    t.state = TaskState::Blocked;
                    t.wake_deadline_ns = 0;
                }
            }
            schedule();
            irq_restore(saved_daif);
            self.remove_waiter(pid);
            // Break out if an interrupting signal arrived while blocked.
            if has_deliverable_signal() && !cond() {
                return;
            }
        }
    }

    /// Non-generic out-of-line implementation of `wait_until_timeout`.
    #[inline(never)]
    fn wait_until_timeout_dyn(&self, deadline_ns: u64, cond: &mut dyn FnMut() -> bool) -> bool {
        loop {
            if cond() {
                return true;
            }
            if timer::monotonic_ns() >= deadline_ns {
                return false;
            }
            let pid = current_pid();
            let saved_daif = irq_save();
            self.enqueue_waiter(pid);
            if cond() {
                self.remove_waiter(pid);
                irq_restore(saved_daif);
                return true;
            }
            if timer::monotonic_ns() >= deadline_ns {
                self.remove_waiter(pid);
                irq_restore(saved_daif);
                return false;
            }
            if has_deliverable_signal() {
                self.remove_waiter(pid);
                irq_restore(saved_daif);
                return cond();
            }
            {
                let cur = current_task();
                let mut t = cur.lock();
                if t.state == TaskState::Running {
                    t.state = TaskState::Blocked;
                    t.wake_deadline_ns = deadline_ns;
                    register_timer_deadline(deadline_ns);
                }
            }
            schedule();
            irq_restore(saved_daif);
            self.remove_waiter(pid);
            if has_deliverable_signal() {
                return cond();
            }
        }
    }

    /// Block current task until `cond()` returns `true` (or an interrupting signal arrives).
    /// Masks IRQs across enqueue + re-check + `TaskState::Blocked` transition to prevent lost wakeups.
    #[inline]
    pub fn wait_until(&self, mut cond: impl FnMut() -> bool) {
        self.wait_until_dyn(&mut cond);
    }

    /// Block until `cond()` is true or `deadline_ns` elapses. Returns `true` if `cond()` became true.
    #[inline]
    pub fn wait_until_timeout(&self, deadline_ns: u64, mut cond: impl FnMut() -> bool) -> bool {
        self.wait_until_timeout_dyn(deadline_ns, &mut cond)
    }
}

struct Scheduler {
    tasks: BTreeMap<u32, Arc<IrqSpinLock<Task>>>,
    ready: VecDeque<u32>,
    current: u32,
    current_arc: Option<Arc<IrqSpinLock<Task>>>,
    next_pid: u32,
}

impl Scheduler {
    const fn new() -> Self {
        Self {
            tasks: BTreeMap::new(),
            ready: VecDeque::new(),
            current: 0,
            current_arc: None,
            next_pid: 2,
        }
    }

    /// Allocate a collision-free PID skipping `0`, `1`, and all currently live/zombie tasks.
    fn alloc_pid_locked(&mut self) -> Option<u32> {
        // Bounded search; MAX_TASKS = 512 so we always find a free slot within <= MAX_TASKS + 3 steps.
        let mut cand = self.next_pid;
        for _ in 0..(MAX_TASKS + 4) {
            if cand <= 1 || cand > i32::MAX as u32 {
                cand = 2;
            }
            if !self.tasks.contains_key(&cand) {
                self.next_pid = if cand >= i32::MAX as u32 { 2 } else { cand + 1 };
                return Some(cand);
            }
            cand = cand.wrapping_add(1);
        }
        None
    }
}

static SCHED: IrqSpinLock<Scheduler> = IrqSpinLock::new(Scheduler::new());
static WAIT4_WQ: WaitQueue = WaitQueue::new();

// Lock-free fast-path state updated on context switches (IRQs masked).
static CURRENT_PID: AtomicU32 = AtomicU32::new(0);
static NEED_RESCHED: AtomicBool = AtomicBool::new(false);
static CURRENT_HAS_SECCOMP: AtomicBool = AtomicBool::new(false);
static CURRENT_SIG_PENDING: AtomicBool = AtomicBool::new(false);
static CURRENT_KSTACK_BOTTOM: AtomicU64 = AtomicU64::new(0);
static CURRENT_KSTACK_CANARY: AtomicU64 = AtomicU64::new(0);
/// Earliest wake deadline among blocked sleepers (`u64::MAX` when no timed sleepers).
static NEXT_TIMER_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);
/// Count of live non-zombie tasks with `PR_SET_CHILD_SUBREAPER` enabled (0 on fast path).
static SUBREAPER_COUNT: AtomicU32 = AtomicU32::new(0);

#[inline]
fn register_timer_deadline(dl: u64) {
    if dl != 0 {
        let _ = NEXT_TIMER_DEADLINE.fetch_min(dl, Ordering::AcqRel);
    }
}

/// Enable or disable `PR_SET_CHILD_SUBREAPER` on the current task, updating `SUBREAPER_COUNT`
/// only when the flag actually transitions.
pub fn set_current_subreaper(enable: bool) {
    let cur = current_task();
    let mut t = cur.lock();
    if t.is_child_subreaper != enable {
        t.is_child_subreaper = enable;
        if enable {
            SUBREAPER_COUNT.fetch_add(1, Ordering::AcqRel);
        } else {
            SUBREAPER_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[inline]
pub fn current_pid() -> u32 {
    CURRENT_PID.load(Ordering::Relaxed)
}

#[inline]
pub fn current_has_seccomp() -> bool {
    CURRENT_HAS_SECCOMP.load(Ordering::Acquire)
}

#[inline]
pub fn mark_current_has_seccomp() {
    CURRENT_HAS_SECCOMP.store(true, Ordering::Release);
}

pub fn sync_current_has_seccomp() {
    let cur = current_task();
    let active = cur.lock().sec.seccomp.mode() != 0;
    CURRENT_HAS_SECCOMP.store(active, Ordering::Release);
}

#[inline]
pub fn current_has_sig_pending() -> bool {
    CURRENT_SIG_PENDING.load(Ordering::Acquire)
}

#[inline]
pub fn set_current_sig_pending(pending: bool) {
    CURRENT_SIG_PENDING.store(pending, Ordering::Release);
}

pub fn sync_current_sig_pending() {
    let cur = current_task();
    let t = cur.lock();
    let pending = t.sig.has_deliverable() || t.sig.saved_sigmask.is_some();
    CURRENT_SIG_PENDING.store(pending, Ordering::Release);
}

/// O(1) current-task handle using cached `current_arc` (no `BTreeMap` walk).
#[inline]
pub fn current_task() -> Arc<IrqSpinLock<Task>> {
    SCHED
        .lock()
        .current_arc
        .as_ref()
        .expect("no current task")
        .clone()
}

pub fn find_task(pid: u32) -> Option<Arc<IrqSpinLock<Task>>> {
    SCHED.lock().tasks.get(&pid).cloned()
}

/// O(1), zero-allocation live/zombie task count.
#[inline]
pub fn task_count() -> usize {
    SCHED.lock().tasks.len()
}

/// Check if any task in session `sid` belongs to process group `pgid` (for `setpgid` validation).
pub fn pgid_exists_in_session(pgid: u32, sid: u32) -> bool {
    let s = SCHED.lock();
    s.tasks.values().any(|arc| {
        let t = arc.lock();
        t.sid == sid && t.pgid == pgid
    })
}

/// Check if any task currently has `pgid == target_pgid` (for `setsid` validation).
pub fn any_task_with_pgid(target_pgid: u32) -> bool {
    let s = SCHED.lock();
    s.tasks.values().any(|arc| arc.lock().pgid == target_pgid)
}

/// Iterate over all live/zombie tasks (snapshot Arcs first so callback never holds `SCHED`).
pub fn for_each_task<F: FnMut(&Task)>(mut f: F) {
    let snapshot: Vec<Arc<IrqSpinLock<Task>>> = {
        let s = SCHED.lock();
        s.tasks.values().cloned().collect()
    };
    for task_arc in snapshot {
        let t = task_arc.lock();
        f(&t);
    }
}

/// Returns `true` if the current task has a pending unblocked signal that should interrupt
/// blocking syscalls (SIGKILL, SIGSTOP, a caught handler, or a non-ignored default signal).
pub fn has_deliverable_signal() -> bool {
    if !CURRENT_SIG_PENDING.load(Ordering::Acquire) {
        return false;
    }
    let cur = current_task();
    let t = cur.lock();
    t.sig.has_interrupting_signal(t.pid)
}

/// Verify the current task's kernel stack canary lock-free; power off on overflow corruption.
#[inline]
pub fn check_current_canary() {
    let bottom = CURRENT_KSTACK_BOTTOM.load(Ordering::Relaxed);
    if bottom == 0 {
        return;
    }
    let expected = CURRENT_KSTACK_CANARY.load(Ordering::Relaxed);
    let observed = unsafe { (bottom as *const u64).read_volatile() };
    if observed != expected {
        let pid = CURRENT_PID.load(Ordering::Relaxed);
        kprintln!("kernel: FATAL kernel stack canary corrupted on pid={}", pid);
        psci::power_off();
    }
}

/// Wake a blocked task (or a stopped task on `SIGCONT`/`SIGKILL`) and place it on the ready queue.
/// On `SIGCONT` resuming a stopped task, records `continued = true` and notifies the parent.
pub fn wake_task_for_signal(pid: u32, sig: u32) {
    let wake_stopped = sig == signal::SIGCONT || sig == signal::SIGKILL;
    let notify_ppid = {
        let mut s = SCHED.lock();
        let Some(task_arc) = s.tasks.get(&pid).cloned() else {
            return;
        };
        let mut t = task_arc.lock();
        let was_stopped = matches!(t.state, TaskState::Stopped(_));
        let should_wake = t.state == TaskState::Blocked || (wake_stopped && was_stopped);
        if should_wake {
            let ppid = if was_stopped && sig == signal::SIGCONT {
                t.continued = true;
                t.stop_reported = false;
                t.ppid
            } else {
                0
            };
            t.state = TaskState::Runnable;
            t.wake_deadline_ns = 0;
            drop(t);
            if !s.ready.contains(&pid) {
                s.ready.push_back(pid);
            }
            ppid
        } else {
            0
        }
    };
    if notify_ppid != 0 {
        let _ = signal::send_signal(notify_ppid, SIGCHLD);
        WAIT4_WQ.wake_pid(notify_ppid);
    }
}

/// Wake a blocked task and place it on the ready queue.
pub fn wake_task(pid: u32) {
    wake_task_for_signal(pid, 0);
}

/// Wake any timed sleepers whose deadline has elapsed without allocating memory.
fn wake_expired_sleepers_locked(s: &mut Scheduler, now: u64) {
    let next_dl = NEXT_TIMER_DEADLINE.load(Ordering::Acquire);
    if now < next_dl {
        return;
    }
    // Reset to u64::MAX BEFORE scanning so concurrent `fetch_min` updates on SMP
    // are never clobbered when folding `min_remaining` back after the scan.
    NEXT_TIMER_DEADLINE.swap(u64::MAX, Ordering::AcqRel);
    let mut min_remaining = u64::MAX;
    for (&pid, task_arc) in s.tasks.iter() {
        let mut t = task_arc.lock();
        if t.state == TaskState::Blocked && t.wake_deadline_ns != 0 {
            if now >= t.wake_deadline_ns {
                t.state = TaskState::Runnable;
                t.wake_deadline_ns = 0;
                drop(t);
                if !s.ready.contains(&pid) {
                    s.ready.push_back(pid);
                }
            } else if t.wake_deadline_ns < min_remaining {
                min_remaining = t.wake_deadline_ns;
            }
        }
    }
    if min_remaining != u64::MAX {
        NEXT_TIMER_DEADLINE.fetch_min(min_remaining, Ordering::Release);
    }
}

/// Called from the 100 Hz ARM Generic Timer IRQ handler (zero heap allocation).
pub fn on_timer_tick() {
    let now = timer::monotonic_ns();
    let mut s = SCHED.lock();

    wake_expired_sleepers_locked(&mut s, now);

    // Skip locking `current_arc` completely when no other task is waiting on the ready queue.
    if s.ready.is_empty() {
        return;
    }

    // Decrement current task's time slice (20 ms quantum = 2 ticks).
    if let Some(ref cur_arc) = s.current_arc {
        let mut cur = cur_arc.lock();
        if cur.ticks_left > 1 {
            cur.ticks_left -= 1;
        } else {
            cur.ticks_left = 2;
            NEED_RESCHED.store(true, Ordering::Release);
        }
    }
}

/// Preempt current task if its time slice expired (lock-free fast path).
#[inline]
pub fn maybe_preempt() {
    if NEED_RESCHED.load(Ordering::Acquire) {
        schedule();
    }
}

pub fn yield_now() {
    schedule();
}

/// Sleep for `ns` nanoseconds. Returns `Ok(())` on completion or `Err(remaining_ns)` if
/// interrupted early by a deliverable signal.
pub fn sleep_ns(ns: u64) -> Result<(), u64> {
    if ns == 0 {
        yield_now();
        return Ok(());
    }
    let deadline = timer::monotonic_ns().saturating_add(ns);
    loop {
        let now = timer::monotonic_ns();
        if now >= deadline {
            return Ok(());
        }
        if has_deliverable_signal() {
            return Err(deadline.saturating_sub(now));
        }
        block_current(Some(deadline));
        let after = timer::monotonic_ns();
        if after >= deadline {
            return Ok(());
        }
        if has_deliverable_signal() {
            return Err(deadline.saturating_sub(after));
        }
    }
}

/// Sleep until the next timer tick (or `deadline_ns` if earlier) or deliverable signal.
/// Used by `sys_ppoll` so idle polling enters `wfi` with 0% CPU usage instead of busy-spinning.
pub fn sleep_poll_tick(deadline_ns: Option<u64>) {
    if has_deliverable_signal() {
        return;
    }
    let now = timer::monotonic_ns();
    let tick_ns = 1_000_000_000u64 / timer::TICK_HZ;
    let next_tick = now.saturating_add(tick_ns);
    let wake_at = match deadline_ns {
        Some(dl) => {
            if now >= dl {
                return;
            }
            dl.min(next_tick)
        }
        None => next_tick,
    };
    let saved_daif = irq_save();
    if has_deliverable_signal() {
        irq_restore(saved_daif);
        return;
    }
    {
        let cur = current_task();
        let mut t = cur.lock();
        if t.state == TaskState::Running {
            t.state = TaskState::Blocked;
            t.wake_deadline_ns = wake_at;
            register_timer_deadline(wake_at);
        }
    }
    schedule();
    irq_restore(saved_daif);
}

/// Block current task until woken (by `wake_task`, signal, or optional `deadline_ns`).
pub fn block_current(deadline_ns: Option<u64>) {
    let saved_daif = irq_save();
    {
        let cur = current_task();
        let mut t = cur.lock();
        if t.state == TaskState::Running {
            t.state = TaskState::Blocked;
            let dl = deadline_ns.unwrap_or(0);
            t.wake_deadline_ns = dl;
            if dl != 0 {
                register_timer_deadline(dl);
            }
        }
    }
    schedule();
    irq_restore(saved_daif);
}

/// Atomically block current task waiting for an interrupting signal, any signal in
/// `await_set`, or optional `deadline_ns`. Re-checks pending signals and deadline under
/// `irq_save()` + `cur.lock()` before setting `TaskState::Blocked` to prevent lost wakeups.
pub fn block_for_signal_until(deadline_ns: Option<u64>, await_set: u64) {
    let saved_daif = irq_save();
    let should_schedule = {
        let cur = current_task();
        let mut t = cur.lock();
        let expired = match deadline_ns {
            Some(dl) => timer::monotonic_ns() >= dl,
            None => false,
        };
        let sig_ready =
            t.sig.has_interrupting_signal(t.pid) || (t.sig.pending & await_set) != 0;
        if !expired && !sig_ready && t.state == TaskState::Running {
            t.state = TaskState::Blocked;
            let dl = deadline_ns.unwrap_or(0);
            t.wake_deadline_ns = dl;
            if dl != 0 {
                register_timer_deadline(dl);
            }
            true
        } else {
            false
        }
    };
    if should_schedule {
        schedule();
    }
    irq_restore(saved_daif);
}

/// Stop current task (`SIGSTOP`/`SIGTSTP`) and notify parent directly.
pub fn stop_current(sig: u32) {
    let ppid = {
        let cur = current_task();
        let mut t = cur.lock();
        t.state = TaskState::Stopped(sig);
        t.exit_code = ((sig as i32) << 8) | 0x7f;
        t.stop_reported = false;
        t.continued = false;
        t.ppid
    };
    if ppid != 0 {
        let _ = signal::send_signal(ppid, SIGCHLD);
        WAIT4_WQ.wake_pid(ppid);
    }
    schedule();
}

/// Core context-switch loop (race-free ARM64 `wfi` when all tasks are blocked).
pub fn schedule() {
    let saved_daif = irq_save();

    loop {
        let switch_plan: Option<(
            *mut CalleeContext,
            *const CalleeContext,
            *mut FpState,
            *const FpState,
            u64,
            u16,
            u64,
        )> = {
            let mut s = SCHED.lock();
            NEED_RESCHED.store(false, Ordering::Release);

            // Check if any timed sleepers expired before going idle (no-op when none due).
            let now = timer::monotonic_ns();
            wake_expired_sleepers_locked(&mut s, now);

            let cur_pid = s.current;
            let cur_arc = s.current_arc.clone();

            // Pick next runnable task from FIFO ready queue (preserving Arc to avoid 2nd lookup).
            let mut next_pick: Option<(u32, Arc<IrqSpinLock<Task>>)> = None;
            while let Some(cand) = s.ready.pop_front() {
                if let Some(arc) = s.tasks.get(&cand) {
                    let st = arc.lock().state;
                    if st == TaskState::Runnable {
                        next_pick = Some((cand, arc.clone()));
                        break;
                    }
                }
            }

            if let Some((npid, next_arc)) = next_pick {
                if npid == cur_pid {
                    if let Some(ref c) = cur_arc {
                        c.lock().state = TaskState::Running;
                    }
                    drop(s);
                    irq_restore(saved_daif);
                    return;
                }

                let cur_arc = cur_arc.expect("current missing");

                let (old_ctx, old_fp) = {
                    let mut c = cur_arc.lock();
                    if !c.check_canary() {
                        let bad_pid = c.pid;
                        drop(c);
                        drop(s);
                        kprintln!("kernel: FATAL kstack canary corrupted on pid={}", bad_pid);
                        psci::power_off();
                    }
                    if c.state == TaskState::Running {
                        c.state = TaskState::Runnable;
                        s.ready.push_back(cur_pid);
                    }
                    (&mut c.ctx as *mut CalleeContext, &mut c.fp as *mut FpState)
                };

                let (
                    new_ctx,
                    new_fp,
                    l1_pa,
                    asid,
                    asid_gen,
                    next_kbottom,
                    next_kcanary,
                    next_has_seccomp,
                    next_sig_pending,
                ) = {
                    let mut n = next_arc.lock();
                    if !n.check_canary() {
                        let bad_pid = n.pid;
                        drop(n);
                        drop(s);
                        kprintln!("kernel: FATAL kstack canary corrupted on pid={}", bad_pid);
                        psci::power_off();
                    }
                    n.state = TaskState::Running;
                    n.ticks_left = 2;
                    let mm = n.mm.lock();
                    let (asid, asid_gen) = mm.pt.current_asid_and_gen();
                    (
                        &n.ctx as *const CalleeContext,
                        &n.fp as *const FpState,
                        mm.pt.l1_pa,
                        asid,
                        asid_gen,
                        n.kstack_bottom,
                        n.kstack_canary,
                        n.sec.seccomp.mode() != 0,
                        n.sig.has_deliverable() || n.sig.saved_sigmask.is_some(),
                    )
                };

                s.current = npid;
                s.current_arc = Some(next_arc);
                CURRENT_PID.store(npid, Ordering::Release);
                CURRENT_HAS_SECCOMP.store(next_has_seccomp, Ordering::Release);
                CURRENT_SIG_PENDING.store(next_sig_pending, Ordering::Release);
                CURRENT_KSTACK_BOTTOM.store(next_kbottom, Ordering::Release);
                CURRENT_KSTACK_CANARY.store(next_kcanary, Ordering::Release);
                Some((old_ctx, new_ctx, old_fp, new_fp, l1_pa, asid, asid_gen))
            } else {
                // No other task in ready queue; check current under a single lock guard.
                if let Some(ref c) = cur_arc {
                    let mut cg = c.lock();
                    if cg.state == TaskState::Running || cg.state == TaskState::Runnable {
                        cg.state = TaskState::Running;
                        drop(cg);
                        drop(s);
                        irq_restore(saved_daif);
                        return;
                    }
                }
                // Check if all tasks are dead / PID 1 exited.
                let any_alive = s.tasks.values().any(|a| a.lock().state != TaskState::Zombie);
                if !any_alive {
                    drop(s);
                    kprintln!("kernel: all tasks exited; power off");
                    psci::power_off();
                }
                None
            }
        };

        if let Some((old_ctx, new_ctx, old_fp, new_fp, l1_pa, asid, asid_gen)) = switch_plan {
            unsafe {
                fp_save(old_fp);
                switch_ttbr0_with_gen(l1_pa, asid, asid_gen);
                fp_restore(new_fp);
                switch_context(old_ctx, new_ctx);
            }
            irq_restore(saved_daif);
            return;
        }

        // Race-free ARM64 WFI: IRQs are masked here, so any already-pending IRQ immediately
        // wakes `wfi`, and the brief enable/isb/disable dispatches it via `el1_irq_entry`.
        arch::wfi();
        arch::enable_irqs();
        unsafe { asm!("isb", options(nomem, nostack)) };
        arch::disable_irqs();
    }
}

/// Revoke all device/framebuffer (`is_device`) VMAs in every live task except `keep_pid`.
/// Uses fixed stack batches and locks each `AddressSpace` strictly outside `SCHED.lock()`
/// and `Task.lock()` (zero heap allocation, OOM-proof).
pub fn revoke_other_device_mappings(keep_pid: Option<u32>) {
    let mut next_pid = 0u32;
    loop {
        let mut batch: [Option<Arc<IrqSpinLock<Task>>>; 32] = [const { None }; 32];
        let mut count = 0usize;
        {
            let s = SCHED.lock();
            for (&pid, task_arc) in s.tasks.range(next_pid..) {
                next_pid = pid.saturating_add(1);
                if keep_pid == Some(pid) {
                    continue;
                }
                batch[count] = Some(task_arc.clone());
                count += 1;
                if count == batch.len() {
                    break;
                }
            }
        }
        if count == 0 {
            break;
        }
        for slot in &mut batch[..count] {
            if let Some(task_arc) = slot.take() {
                let mm_arc = {
                    let t = task_arc.lock();
                    if t.state == TaskState::Zombie {
                        continue;
                    }
                    t.mm.clone()
                };
                mm_arc.lock().revoke_device_mappings();
            }
        }
        if count < batch.len() || next_pid == u32::MAX {
            break;
        }
    }
}

/// Handle an EL0 Data or Instruction Abort on the current task (COW or stack growth).
pub fn handle_user_fault(far: u64, is_write: bool, is_exec: bool) -> bool {
    let cur = current_task();
    let mm_arc = cur.lock().mm.clone();
    let mut mm = mm_arc.lock();
    mm.handle_fault(far, is_write, is_exec)
}

/// Terminate current task with Linux `wait4` `wstatus` (`(code & 0xff) << 8` or `sig & 0x7f`).
pub fn exit_current(wait_status: i32) -> ! {
    let (pid, clear_tid) = {
        let cur = current_task();
        let t = cur.lock();
        (t.pid, t.clear_child_tid)
    };

    if clear_tid != 0 {
        let _ = user_write_val(clear_tid, &0u32);
    }

    // Take all open fds under Task.lock(), then release/drop them OUTSIDE Task.lock()
    // (avoids Task -> SCHED lock-order inversion and long IRQ-off framebuffer scrubs).
    let closed = {
        let cur = current_task();
        let mut t = cur.lock();
        t.fds.take_all()
    };
    crate::vfs::fd::release_files(pid, closed);
    // Explicitly release PID-owned VT graphics mode and evdev grabs even if a shared
    // OpenFile (e.g. PID 1's `/dev/console` or a forked helper) keeps the Arc alive.
    crate::drivers::vt::on_task_exit(pid);
    crate::drivers::evdev::on_task_exit(pid);

    if pid == 1 {
        let code = if (wait_status & 0x7f) == 0 {
            (wait_status >> 8) & 0xff
        } else {
            128 + (wait_status & 0x7f)
        };
        kprintln!("kernel: init exited with status {}; power off", code);
        psci::power_off();
    }

    // Scrub hardware FP/SIMD regs BEFORE entering the atomic zombie/reparent section so
    // neither the zombie PCB nor schedule()'s outgoing fp_save retains any user FP secrets.
    fp_zero_regs();

    // Atomically mark current task Zombie, read its live `ppid`, clear subreaper flag, and
    // reparent any children to the nearest live PR_SET_CHILD_SUBREAPER ancestor (or PID 1)
    // inside ONE `SCHED.lock()` critical section so concurrent parent exit cannot race.
    let mut reparented_zombie = false;
    let mut reaper_pid = 1u32;
    let cur_ppid = {
        let s = SCHED.lock();
        let (cur_ppid, was_subreaper) = if let Some(ref cur_arc) = s.current_arc {
            let mut cur = cur_arc.lock();
            let cur_ppid = cur.ppid;
            let was_subreaper = cur.is_child_subreaper;
            cur.is_child_subreaper = false;
            cur.fp.zero_volatile();
            cur.exit_code = wait_status;
            cur.state = TaskState::Zombie;
            (cur_ppid, was_subreaper)
        } else {
            (0, false)
        };
        if was_subreaper {
            SUBREAPER_COUNT.fetch_sub(1, Ordering::AcqRel);
        }

        // Fast path: skip ancestor walk completely when no live subreaper exists or no child exists.
        let mut reaper_resolved = SUBREAPER_COUNT.load(Ordering::Acquire) == 0;
        for (&cpid, task_arc) in s.tasks.iter() {
            if cpid == pid {
                continue;
            }
            if reaper_resolved {
                let mut t = task_arc.lock();
                if t.ppid == pid {
                    t.ppid = reaper_pid;
                    if t.state == TaskState::Zombie {
                        reparented_zombie = true;
                    }
                }
            } else {
                if task_arc.lock().ppid != pid {
                    continue;
                }
                reaper_resolved = true;
                let mut anc = cur_ppid;
                for _ in 0..MAX_TASKS {
                    if anc <= 1 {
                        break;
                    }
                    let Some(anc_arc) = s.tasks.get(&anc) else {
                        break;
                    };
                    let at = anc_arc.lock();
                    if at.state != TaskState::Zombie && at.is_child_subreaper {
                        reaper_pid = anc;
                        break;
                    }
                    let next_anc = at.ppid;
                    if next_anc == anc {
                        break;
                    }
                    anc = next_anc;
                }
                let mut t = task_arc.lock();
                t.ppid = reaper_pid;
                if t.state == TaskState::Zombie {
                    reparented_zombie = true;
                }
            }
        }
        cur_ppid
    };

    if cur_ppid != 0 {
        let _ = signal::send_signal(cur_ppid, SIGCHLD);
        WAIT4_WQ.wake_pid(cur_ppid);
    }
    if reparented_zombie && reaper_pid != cur_ppid {
        let _ = signal::send_signal(reaper_pid, SIGCHLD);
        WAIT4_WQ.wake_pid(reaper_pid);
    }

    loop {
        schedule();
    }
}

/// Fork current process (`clone(SIGCHLD)` / `vfork()`). Returns child PID to parent, `0` to child.
/// Rejects unsupported namespace/thread `clone` flags fail-closed with `EINVAL`.
pub fn fork_current(parent_frame: &TrapFrame, flags: u64, child_stack: u64) -> KResult<u32> {
    // Reject unsupported clone flags (CLONE_THREAD, CLONE_NEW*, CLONE_SETTLS, etc.).
    // Permit `CLONE_VM` strictly when paired with `CLONE_VFORK` and `child_stack == 0`
    // (standard musl/busybox `vfork()`, implemented safely as an isolated COW fork).
    let exit_sig = flags & 0xff;
    let high_flags = flags & !0xff;
    if exit_sig > 64 || (high_flags & !SUPPORTED_CLONE_FLAGS) != 0 {
        return Err(EINVAL);
    }
    if (high_flags & CLONE_VM) != 0 && ((high_flags & CLONE_VFORK) == 0 || child_stack != 0) {
        return Err(EINVAL);
    }

    // Fast-fail fork bombs before cloning page tables or allocating stacks.
    if task_count() >= MAX_TASKS {
        return Err(EAGAIN);
    }

    let parent_arc = current_task();
    let child_mm_res = {
        let mm_arc = parent_arc.lock().mm.clone();
        let mut mm = mm_arc.lock();
        mm.clone_for_fork()
    };
    // If `clone_for_fork` triggered ASID generation rollover, immediately refresh
    // the running parent's hardware TTBR0_EL1 before returning or switching tasks.
    mmu::sync_current_asid_if_rolled_over();
    let child_mm = child_mm_res?;

    // Pre-allocate boxed signal actions, kstack, random canary, and child_mm Arc BEFORE
    // acquiring `parent_arc.lock()` so IRQs are never masked across frame alloc, VirtIO-RNG
    // reseed, or OOM drops.
    let sig_actions = signal::SignalState::alloc_actions()?;
    let kstack = mmu::alloc_kstack()?;
    let canary = Task::make_canary();
    unsafe { (kstack.0 as *mut u64).write_volatile(canary) };
    let child_mm_arc = Arc::new(IrqSpinLock::new(child_mm));

    // Place a copy of the parent's TrapFrame at the top of the child's kernel stack.
    let frame_sp = (kstack.1 - size_of::<TrapFrame>() as u64) & !15u64;
    let mut child_frame = parent_frame.clone();
    child_frame.x[0] = 0; // fork returns 0 in child.
    if child_stack != 0 {
        child_frame.sp_el0 = child_stack;
    }
    unsafe {
        (frame_sp as *mut TrapFrame).write(child_frame);
    }

    let clear_child_tid = if (high_flags & CLONE_CHILD_CLEARTID) != 0 {
        parent_frame.x[4]
    } else {
        0
    };
    let ctx_x30 = el0_trap_return as *const () as usize as u64;

    let child_arc = {
        let mut p = parent_arc.lock();
        // Capture live hardware FP/SIMD registers before cloning PCB so child
        // inherits current FP state rather than stale pre-cleared registers.
        unsafe { fp_save(&mut p.fp) };
        Task::new_fork_arc(
            &p,
            0,
            child_mm_arc.clone(),
            kstack,
            canary,
            sig_actions,
            clear_child_tid,
            frame_sp,
            ctx_x30,
        )
    };

    let child_pid = {
        let mut s = SCHED.lock();
        if s.tasks.len() >= MAX_TASKS {
            drop(s);
            drop(child_arc);
            return Err(EAGAIN);
        }
        let Some(pid) = s.alloc_pid_locked() else {
            drop(s);
            drop(child_arc);
            return Err(EAGAIN);
        };
        child_arc.lock().pid = pid;
        s.tasks.insert(pid, child_arc.clone());
        pid
    };

    // Populate CLONE_PARENT_SETTID / CLONE_CHILD_SETTID strictly BEFORE enqueueing the child
    // onto `s.ready` so the child never observes a stale/zero TID on its first instruction.
    if (high_flags & CLONE_PARENT_SETTID) != 0 && parent_frame.x[2] != 0 {
        let _ = user_write_val(parent_frame.x[2], &child_pid);
    }
    if (high_flags & CLONE_CHILD_SETTID) != 0 && parent_frame.x[4] != 0 {
        let mut mm = child_mm_arc.lock();
        let _ = mmu::copy_to_user_mut(&mut mm, parent_frame.x[4], &child_pid.to_le_bytes());
    }

    {
        let mut s = SCHED.lock();
        s.ready.push_back(child_pid);
    }

    Ok(child_pid)
}

/// Build a capped `cmdline` string outside `Task.lock()` for `/proc/<pid>/cmdline`.
fn build_cmdline(argv: &[String]) -> String {
    let mut total = 0usize;
    for (i, a) in argv.iter().enumerate() {
        let add = a.len() + if i > 0 { 1 } else { 0 };
        if total + add > MAX_CMDLINE_BYTES {
            total = MAX_CMDLINE_BYTES;
            break;
        }
        total += add;
    }
    let mut out = String::with_capacity(total);
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            if out.len() >= MAX_CMDLINE_BYTES {
                break;
            }
            out.push(' ');
        }
        let rem = MAX_CMDLINE_BYTES - out.len();
        if rem == 0 {
            break;
        }
        if a.len() <= rem {
            out.push_str(a);
        } else {
            // Truncate on a valid UTF-8 boundary.
            let mut end = rem;
            while end > 0 && !a.is_char_boundary(end) {
                end -= 1;
            }
            out.push_str(&a[..end]);
            break;
        }
    }
    out
}

/// Resolve optional `#!` shebang chain (depth <= 4), enforcing VFS `MS_NOEXEC` and Landlock `EXECUTE`.
/// Updates `argv` in place when rewriting interpreter arguments and returns `(final_path, elf_bytes)`.
#[inline(never)]
fn resolve_exec_image(
    sec: &crate::sec::SecurityContext,
    cwd: &Arc<crate::vfs::path::Dentry>,
    root: &Arc<crate::vfs::path::Dentry>,
    path: &str,
    argv: &mut Vec<String>,
) -> KResult<(String, Vec<u8>)> {
    let mut cur_path = String::from(path);
    for depth in 0..=4 {
        let (bytes, _stat) = crate::vfs::read_exec_file(sec, cwd, root, &cur_path)?;
        if let Some((interp, opt_arg)) = elf::parse_shebang(&bytes) {
            if depth == 4 {
                return Err(ENOEXEC);
            }
            let mut new_argv = Vec::with_capacity(argv.len() + 2);
            new_argv.push(interp.clone());
            if let Some(arg) = opt_arg {
                new_argv.push(arg);
            }
            new_argv.push(cur_path);
            if argv.len() > 1 {
                new_argv.extend_from_slice(&argv[1..]);
            }
            *argv = new_argv;
            cur_path = interp;
        } else {
            return Ok((cur_path, bytes));
        }
    }
    Err(ENOEXEC)
}

/// Replace current process image with ELF (or `#!` script) at `path`.
pub fn execve_current(
    frame: &mut TrapFrame,
    path: &str,
    mut argv: Vec<String>,
    envp: Vec<String>,
) -> KResult<()> {
    let (sec, cwd, root, stack_limit) = {
        let cur = current_task();
        let t = cur.lock();
        (
            t.sec.clone(),
            t.cwd.clone(),
            t.root.clone(),
            t.rlimits[RLIMIT_STACK].rlim_cur,
        )
    };

    let (cur_path, file_bytes) = resolve_exec_image(&sec, &cwd, &root, path, &mut argv)?;

    if argv.is_empty() {
        argv.push(cur_path.clone());
    }

    let creds = ExecCreds {
        uid: sec.uid,
        euid: sec.euid,
        gid: sec.gid,
        egid: sec.egid,
    };

    // Build brand-new AddressSpace before mutating current task (atomic on failure!).
    let load_res = (|| -> KResult<(AddressSpace, elf::LoadedElf)> {
        let mut new_mm = AddressSpace::new()?;
        let loaded = elf::load_elf_into(
            &mut new_mm,
            &file_bytes,
            &cur_path,
            &argv,
            &envp,
            &creds,
            stack_limit,
        )?;
        Ok((new_mm, loaded))
    })();
    let (new_mm, loaded) = match load_res {
        Ok(v) => v,
        Err(e) => {
            mmu::sync_current_asid_if_rolled_over();
            return Err(e);
        }
    };

    // Build capped cmdline BEFORE acquiring `cur.lock()`.
    let new_cmdline = build_cmdline(&argv);

    // Commit execve: activate new address space, swap mm & take O_CLOEXEC fds, reset signals.
    let new_mm_arc = Arc::new(IrqSpinLock::new(new_mm));
    {
        new_mm_arc.lock().activate();
    }

    let (pid, old_mm, closed) = {
        let cur = current_task();
        let mut t = cur.lock();
        let old_mm = core::mem::replace(&mut t.mm, new_mm_arc);
        let pid = t.pid;
        let closed = t.fds.take_cloexec();
        t.sec.on_execve();
        t.sig.reset_on_exec();
        set_current_sig_pending(t.sig.has_deliverable());
        t.set_comm(&cur_path);
        t.cmdline = new_cmdline;
        t.clear_child_tid = 0;
        t.fp.zero_volatile();
        (pid, old_mm, closed)
    };
    // Drop old AddressSpace (page-table/frame scrub) and release O_CLOEXEC files OUTSIDE Task.lock().
    drop(old_mm);
    crate::vfs::fd::release_files(pid, closed);

    fp_zero_regs();
    *frame = TrapFrame {
        x: [0; 31],
        sp_el0: loaded.sp,
        elr_el1: loaded.entry,
        spsr_el1: 0, // EL0t, IRQs unmasked
        tpidr_el0: 0,
        _pad: 0,
    };
    Ok(())
}

#[inline]
fn matches_wait4_target(
    cpid: u32,
    cpgid: u32,
    pid_arg: i64,
    target_exact_pid: u32,
    parent_pgid: u32,
    target_pgid: u32,
) -> bool {
    if pid_arg == -1 {
        true
    } else if pid_arg > 0 {
        cpid == target_exact_pid
    } else if pid_arg == 0 {
        cpgid == parent_pgid
    } else {
        cpgid == target_pgid
    }
}

/// POSIX `wait4(pid, wstatus, options, rusage)`.
pub fn wait4_current(pid_arg: i64, wstatus_va: u64, options: u32) -> KResult<i64> {
    const WNOHANG: u32 = 1;
    const WUNTRACED: u32 = 2;
    const WCONTINUED: u32 = 8;

    if (options & !(WNOHANG | WUNTRACED | WCONTINUED)) != 0 {
        return Err(EINVAL);
    }

    let target_pgid = if pid_arg < -1 {
        let neg = pid_arg.checked_neg().ok_or(ECHILD)?;
        u32::try_from(neg).map_err(|_| ECHILD)?
    } else {
        0
    };
    let target_exact_pid = if pid_arg > 0 {
        u32::try_from(pid_arg).map_err(|_| ECHILD)?
    } else {
        0
    };

    let (parent_pid, parent_pgid) = {
        let cur = current_task();
        let t = cur.lock();
        (t.pid, t.pgid)
    };

    loop {
        let mut has_matching_child = false;
        let mut reaped: Option<(u32, i32, bool)> = None;
        let mut dead_task: Option<Arc<IrqSpinLock<Task>>> = None;

        {
            let mut s = SCHED.lock();
            let mut target_pid = None;
            let mut target_status = 0i32;
            let mut is_zombie = false;

            for (&cpid, arc) in s.tasks.iter() {
                let mut t = arc.lock();
                if t.ppid != parent_pid {
                    continue;
                }
                if !matches_wait4_target(
                    cpid,
                    t.pgid,
                    pid_arg,
                    target_exact_pid,
                    parent_pgid,
                    target_pgid,
                ) {
                    continue;
                }
                has_matching_child = true;
                if t.state == TaskState::Zombie {
                    target_pid = Some(cpid);
                    target_status = t.exit_code;
                    is_zombie = true;
                    break;
                }
                if (options & WUNTRACED) != 0
                    && matches!(t.state, TaskState::Stopped(_))
                    && !t.stop_reported
                {
                    t.stop_reported = true;
                    target_pid = Some(cpid);
                    target_status = t.exit_code;
                    is_zombie = false;
                    break;
                }
                if (options & WCONTINUED) != 0 && t.continued {
                    t.continued = false;
                    target_pid = Some(cpid);
                    target_status = 0xffff;
                    is_zombie = false;
                    break;
                }
            }

            if let Some(cpid) = target_pid {
                if is_zombie {
                    dead_task = s.tasks.remove(&cpid);
                }
                reaped = Some((cpid, target_status, is_zombie));
            }
        }
        // Drop dead Task (full UserPageTable + kstack scrub) OUTSIDE SCHED.lock().
        drop(dead_task);

        if let Some((cpid, status, _)) = reaped {
            if wstatus_va != 0 {
                user_write_val(wstatus_va, &status)?;
            }
            return Ok(cpid as i64);
        }

        if !has_matching_child {
            return Err(ECHILD);
        }
        if (options & WNOHANG) != 0 {
            return Ok(0);
        }

        WAIT4_WQ.wait_until(|| {
            let s = SCHED.lock();
            let mut any_match = false;
            for (&cpid, a) in s.tasks.iter() {
                let t = a.lock();
                if t.ppid != parent_pid {
                    continue;
                }
                if !matches_wait4_target(
                    cpid,
                    t.pgid,
                    pid_arg,
                    target_exact_pid,
                    parent_pgid,
                    target_pgid,
                ) {
                    continue;
                }
                any_match = true;
                if t.state == TaskState::Zombie
                    || ((options & WUNTRACED) != 0
                        && matches!(t.state, TaskState::Stopped(_))
                        && !t.stop_reported)
                    || ((options & WCONTINUED) != 0 && t.continued)
                {
                    return true;
                }
            }
            !any_match
        });

        if has_deliverable_signal() {
            return Err(EINTR);
        }
    }
}

/// Spawn PID 1 from `init_path` (fallback `/init`) with Linux-standard bootargs
/// (`KEY=VAL` forwarded to PID 1 `envp`, `-- args...` forwarded to PID 1 `argv`)
/// and optional `#!` shebang resolution. Never returns.
pub fn spawn_init(init_path: &str, bootargs: &str) -> ! {
    let root = crate::vfs::root_dentry();
    let sec = crate::sec::SecurityContext::new_root();

    let mut argv = alloc::vec![String::from(init_path)];
    let mut envp = alloc::vec![
        String::from("PATH=/sbin:/bin:/usr/sbin:/usr/bin"),
        String::from("HOME=/root"),
        String::from("TERM=linux"),
    ];

    // Forward non-kernel `KEY=VAL` tokens to PID 1 `envp` and tokens after `--` to `argv`.
    let mut after_sep = false;
    let mut extra_env = 0usize;
    let mut extra_arg = 0usize;
    for tok in bootargs.split_ascii_whitespace() {
        if !after_sep && tok == "--" {
            after_sep = true;
            continue;
        }
        if tok.len() > 256 || tok.as_bytes().contains(&0) {
            continue;
        }
        if after_sep {
            if extra_arg < 32 {
                argv.push(String::from(tok));
                extra_arg += 1;
            }
        } else if let Some((k, _)) = tok.split_once('=') {
            let is_kernel_param = matches!(k, "init" | "rdinit" | "net" | "console" | "root" | "panic");
            if !is_kernel_param && !k.is_empty() && extra_env < 32 {
                // Replace default env var if same key (e.g. PATH=... / HOME=...), else append.
                let prefix_len = k.len() + 1;
                if let Some(slot) = envp.iter_mut().find(|e| e.len() >= prefix_len && e.as_bytes()[..prefix_len] == tok.as_bytes()[..prefix_len]) {
                    *slot = String::from(tok);
                } else {
                    envp.push(String::from(tok));
                    extra_env += 1;
                }
            }
        }
    }

    // Resolve ELF or `#!` script (fallback to `/init` if `init_path` itself does not exist).
    let res = match resolve_exec_image(&sec, &root, &root, init_path, &mut argv) {
        Ok((cp, b)) => Ok((init_path, cp, b)),
        Err(e)
            if e == ENOENT
                && init_path != "/init"
                && argv.first().map(|s| s.as_str()) == Some(init_path) =>
        {
            argv[0] = String::from("/init");
            resolve_exec_image(&sec, &root, &root, "/init", &mut argv)
                .map(|(cp, b)| ("/init", cp, b))
        }
        Err(e) => Err(e),
    };
    let (chosen_path, cur_path, bytes) = match res {
        Ok(v) => v,
        Err(e) => {
            kprintln!("kernel: failed to load {}: errno={}", init_path, e.0);
            psci::power_off();
        }
    };

    let creds = ExecCreds {
        uid: 0,
        euid: 0,
        gid: 0,
        egid: 0,
    };

    let mut mm = AddressSpace::new().expect("OOM creating init AddressSpace");
    let loaded = elf::load_elf_into(
        &mut mm,
        &bytes,
        &cur_path,
        &argv,
        &envp,
        &creds,
        crate::mm::vma::DEFAULT_STACK_LIMIT,
    )
    .expect("failed to load init ELF");

    let mut task = Task::new_init(mm, root, &cur_path).expect("OOM creating init Task");
    task.cmdline = build_cmdline(&argv);
    crate::vfs::open_console_fds(&mut task.fds);

    let frame_sp = (task.kstack_top - size_of::<TrapFrame>() as u64) & !15u64;
    let init_frame = TrapFrame {
        x: [0; 31],
        sp_el0: loaded.sp,
        elr_el1: loaded.entry,
        spsr_el1: 0, // EL0t, DAIF unmasked so timer & device IRQs run
        tpidr_el0: 0,
        _pad: 0,
    };
    unsafe {
        (frame_sp as *mut TrapFrame).write(init_frame);
    }

    let kbottom = task.kstack_bottom;
    let kcanary = task.kstack_canary;
    let mm_arc = task.mm.clone();
    let init_arc = Arc::new(IrqSpinLock::new(task));
    {
        let mut s = SCHED.lock();
        s.tasks.insert(1, init_arc.clone());
        s.current = 1;
        s.current_arc = Some(init_arc);
        CURRENT_PID.store(1, Ordering::Release);
        CURRENT_HAS_SECCOMP.store(false, Ordering::Release);
        CURRENT_SIG_PENDING.store(false, Ordering::Release);
        CURRENT_KSTACK_BOTTOM.store(kbottom, Ordering::Release);
        CURRENT_KSTACK_CANARY.store(kcanary, Ordering::Release);
    }

    mm_arc.lock().activate();
    fp_zero_regs();

    kprintln!("kernel: starting PID 1 ({}) at EL0", chosen_path);
    unsafe { enter_user_frame(frame_sp) }
}

// ---------------------------------------------------------------------------
// Safe current-task user-memory copy helpers (exported to all syscall modules)
// ---------------------------------------------------------------------------

pub fn user_read(va: u64, dst: &mut [u8]) -> KResult<()> {
    let cur = current_task();
    let mm_arc = cur.lock().mm.clone();
    let mm = mm_arc.lock();
    mmu::copy_from_user(&mm, va, dst)
}

pub fn user_write(va: u64, src: &[u8]) -> KResult<()> {
    let cur = current_task();
    let mm_arc = cur.lock().mm.clone();
    let mut mm = mm_arc.lock();
    mmu::copy_to_user_mut(&mut mm, va, src)
}

pub fn user_read_cstr(va: u64, max: usize) -> KResult<String> {
    let cur = current_task();
    let mm_arc = cur.lock().mm.clone();
    let mm = mm_arc.lock();
    mmu::copy_cstr_from_user(&mm, va, max)
}

pub fn user_read_val<T: Copy>(va: u64) -> KResult<T> {
    let mut uninit = core::mem::MaybeUninit::<T>::uninit();
    let slice = unsafe {
        core::slice::from_raw_parts_mut(uninit.as_mut_ptr() as *mut u8, size_of::<T>())
    };
    user_read(va, slice)?;
    Ok(unsafe { uninit.assume_init() })
}

pub fn user_write_val<T: Copy>(va: u64, val: &T) -> KResult<()> {
    let slice = unsafe {
        core::slice::from_raw_parts(val as *const T as *const u8, size_of::<T>())
    };
    user_write(va, slice)
}
