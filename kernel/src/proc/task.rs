//! Process Control Block (`Task`), PID allocator, resource limits, and kernel stack canary.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use crate::arch::context::{CalleeContext, FpState};
use crate::arch::mmu;
use crate::errno::KResult;
use crate::mm::vma::{AddressSpace, DEFAULT_STACK_LIMIT, MAX_STACK_LIMIT};
use crate::proc::signal::{KernelSigAction, SignalState};
use crate::sec::SecurityContext;
use crate::sync::{IrqSpinLock, VirtAddr};
use crate::vfs::fd::FdTable;
use crate::vfs::path::Dentry;

/// Linux `struct rlimit64`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct Rlimit64 {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

pub const RLIMIT_STACK: usize = 3;
pub const RLIMIT_CORE: usize = 4;
pub const RLIMIT_NOFILE: usize = 7;
pub const RLIMIT_AS: usize = 9;
pub const RLIM_INFINITY: u64 = u64::MAX;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TaskState {
    Runnable,
    Running,
    Blocked,
    Stopped(u32),
    Zombie,
}

impl TaskState {
    pub fn proc_stat_char(self) -> char {
        match self {
            TaskState::Running | TaskState::Runnable => 'R',
            TaskState::Blocked => 'S',
            TaskState::Stopped(_) => 'T',
            TaskState::Zombie => 'Z',
        }
    }
}

pub fn default_rlimits() -> [Rlimit64; 16] {
    let mut r = [Rlimit64 {
        rlim_cur: RLIM_INFINITY,
        rlim_max: RLIM_INFINITY,
    }; 16];
    r[RLIMIT_STACK] = Rlimit64 {
        rlim_cur: DEFAULT_STACK_LIMIT,
        rlim_max: MAX_STACK_LIMIT,
    };
    // Ephemeral RAM-only privacy invariant: no core dumps.
    r[RLIMIT_CORE] = Rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    r[RLIMIT_NOFILE] = Rlimit64 {
        rlim_cur: 1024,
        rlim_max: 1024,
    };
    r
}

/// Process Control Block (matches frozen cross-module fields in #16).
pub struct Task {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub umask: u32,
    pub comm: [u8; 16],
    pub cmdline: String,
    pub state: TaskState,
    /// Full Linux wait4 status (`(code & 0xff) << 8` on exit, `sig & 0x7f` on fatal signal).
    pub exit_code: i32,
    /// True once a `TaskState::Stopped` event has already been reported to `wait4(WUNTRACED)`.
    pub stop_reported: bool,
    /// True once a stopped task has been resumed by `SIGCONT` and not yet reported to `wait4(WCONTINUED)`.
    pub continued: bool,
    pub mm: Arc<IrqSpinLock<AddressSpace>>,
    pub cwd: Arc<Dentry>,
    pub root: Arc<Dentry>,
    pub fds: FdTable,
    pub sec: SecurityContext,
    pub clear_child_tid: u64,
    pub is_child_subreaper: bool,

    // Internal kernel scheduling, signal, limit, and stack-guard fields.
    pub sig: SignalState,
    pub rlimits: [Rlimit64; 16],
    pub kstack_bottom: VirtAddr,
    pub kstack_top: VirtAddr,
    pub kstack_canary: u64,
    pub ctx: CalleeContext,
    pub fp: FpState,
    pub wake_deadline_ns: u64,
    pub ticks_left: u32,
}

impl Task {
    /// Generate a random 64-bit kernel stack canary with a zero low byte (terminates C-string overflows).
    pub(crate) fn make_canary() -> u64 {
        (crate::sec::rng::next_u64() & !0xffu64) | 0x5a00
    }

    pub fn set_comm(&mut self, name: &str) {
        self.comm = [0u8; 16];
        let base = name.rsplit('/').next().unwrap_or(name).as_bytes();
        let n = base.len().min(15);
        self.comm[..n].copy_from_slice(&base[..n]);
    }

    pub fn comm_str(&self) -> &str {
        let len = self.comm.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.comm[..len]).unwrap_or("?")
    }

    /// Create PID 1 (`/sbin/init`) with guarded kernel stack, root credentials, and initial AddressSpace.
    pub fn new_init(mm: AddressSpace, root: Arc<Dentry>, init_path: &str) -> KResult<Self> {
        let sig = SignalState::try_new()?;
        let (kstack_bottom, kstack_top) = mmu::alloc_kstack()?;
        let canary = Self::make_canary();
        unsafe { (kstack_bottom as *mut u64).write_volatile(canary) };

        let mut task = Self {
            pid: 1,
            ppid: 0,
            pgid: 1,
            sid: 1,
            umask: 0o022,
            comm: [0; 16],
            cmdline: String::from(init_path),
            state: TaskState::Running,
            exit_code: 0,
            stop_reported: false,
            continued: false,
            mm: Arc::new(IrqSpinLock::new(mm)),
            cwd: root.clone(),
            root,
            fds: FdTable::new(),
            sec: SecurityContext::new_root(),
            clear_child_tid: 0,
            is_child_subreaper: false,
            sig,
            rlimits: default_rlimits(),
            kstack_bottom,
            kstack_top,
            kstack_canary: canary,
            ctx: CalleeContext::default(),
            fp: FpState::default(),
            wake_deadline_ns: 0,
            ticks_left: 2,
        };
        task.set_comm(init_path);
        Ok(task)
    }

    /// Create a forked child `Arc<IrqSpinLock<Task>>` directly from pre-allocated `child_mm`,
    /// `kstack`, `canary`, and `sig_actions` so `parent.lock()` is never held across
    /// `alloc_kstack`, VirtIO-RNG, or OOM drops, and `sys_clone` avoids duplicate stack copies.
    #[allow(clippy::too_many_arguments)]
    pub fn new_fork_arc(
        parent: &Task,
        pid: u32,
        child_mm: Arc<IrqSpinLock<AddressSpace>>,
        kstack: (VirtAddr, VirtAddr),
        canary: u64,
        mut sig_actions: Box<[KernelSigAction]>,
        clear_child_tid: u64,
        ctx_sp: u64,
        ctx_x30: u64,
    ) -> Arc<IrqSpinLock<Task>> {
        sig_actions.copy_from_slice(&parent.sig.actions);
        let mut ctx = CalleeContext::default();
        ctx.sp = ctx_sp;
        ctx.x30 = ctx_x30;
        Arc::new(IrqSpinLock::new(Self {
            pid,
            ppid: parent.pid,
            pgid: parent.pgid,
            sid: parent.sid,
            umask: parent.umask,
            comm: parent.comm,
            cmdline: parent.cmdline.clone(),
            state: TaskState::Runnable,
            exit_code: 0,
            stop_reported: false,
            continued: false,
            mm: child_mm,
            cwd: parent.cwd.clone(),
            root: parent.root.clone(),
            fds: parent.fds.clone_for_fork(),
            sec: parent.sec.fork_clone(),
            clear_child_tid,
            is_child_subreaper: false,
            sig: SignalState {
                pending: 0, // Pending signals are NOT inherited across fork (POSIX).
                blocked: parent.sig.blocked,
                saved_sigmask: None,
                actions: sig_actions,
            },
            rlimits: parent.rlimits,
            kstack_bottom: kstack.0,
            kstack_top: kstack.1,
            kstack_canary: canary,
            ctx,
            fp: parent.fp,
            wake_deadline_ns: 0,
            ticks_left: 2,
        }))
    }

    /// Verify the per-task kernel stack canary has not been corrupted.
    #[inline]
    pub fn check_canary(&self) -> bool {
        if self.kstack_bottom == 0 {
            return true;
        }
        let observed = unsafe { (self.kstack_bottom as *const u64).read_volatile() };
        observed == self.kstack_canary
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.fp.zero_volatile();
        if self.kstack_bottom != 0 {
            mmu::free_kstack(self.kstack_bottom);
            self.kstack_bottom = 0;
        }
    }
}
