//! Security & Privacy Architecture core module.
//!
//! Exports `SecurityContext`, capabilities (`cap`), seccomp cBPF (`seccomp`),
//! Landlock ABI v5 (`landlock`), ChaCha20 CSPRNG (`rng`), and privacy-by-design
//! predicates (`hidepid=2`, `dumpable`, `kptr_restrict=2`, zero-network default,
//! and `personality` ASLR lock).

pub mod cap;
pub mod landlock;
pub mod lsm;
pub mod rng;
pub mod seccomp;

use core::sync::atomic::{AtomicBool, Ordering};

use crate::errno::{KResult, EPERM};

/// Global network enable switch (default: `false` = zero network by default).
static NET_ENABLED: AtomicBool = AtomicBool::new(false);

// Socket address families (Linux ABI).
pub const AF_UNIX: u32 = 1;
pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
pub const AF_NETLINK: u32 = 16;
pub const AF_PACKET: u32 = 17;
pub const AF_VSOCK: u32 = 40;

/// Per-task security credentials and strictly monotonic confinement layers.
#[derive(Clone, Debug)]
pub struct SecurityContext {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub caps: cap::CapSet,
    /// Monotonic (`false -> true` only). Blocks setuid/capability elevation on `execve`
    /// and is required before unprivileged `seccomp`/`landlock` installation.
    pub no_new_privs: bool,
    /// `PR_SET_DUMPABLE` (`true` = 1, `false` = 0). When `false`, blocks cross-process
    /// memory/environ inspection via `/proc/<pid>/*`.
    pub dumpable: bool,
    pub seccomp: seccomp::SeccompState,
    pub landlock: landlock::LandlockState,
}

impl SecurityContext {
    /// Initial security context for PID 1 (root with full capabilities,
    /// ready to mount filesystems and then drop privileges / apply confinement).
    pub fn new_root() -> Self {
        Self {
            uid: 0,
            euid: 0,
            suid: 0,
            gid: 0,
            egid: 0,
            sgid: 0,
            caps: cap::CapSet::full_root(),
            no_new_privs: false,
            dumpable: true,
            seccomp: seccomp::SeccompState::new(),
            landlock: landlock::LandlockState::new(),
        }
    }

    #[inline]
    pub const fn has_cap(&self, cap_id: u32) -> bool {
        self.caps.has(cap_id)
    }

    /// Inherit credentials and all monotonic confinement layers across `fork`/`clone`.
    pub fn fork_clone(&self) -> Self {
        self.clone()
    }

    /// Update capabilities across `execve(2)` while preserving `no_new_privs`,
    /// `seccomp`, and `landlock` confinement layers.
    pub fn on_execve(&mut self) {
        self.caps.on_execve(self.uid, self.euid, self.no_new_privs);
        self.dumpable = true;
    }

    /// Apply `setuid(2)` with `CAP_SETUID` enforcement and capability drop on root->non-root.
    pub fn apply_setuid(&mut self, new_uid: u32) -> KResult<()> {
        let old_uid = self.uid;
        let old_euid = self.euid;
        if self.has_cap(cap::CAP_SETUID) {
            let was_root = self.euid == 0 || self.uid == 0;
            self.uid = new_uid;
            self.euid = new_uid;
            self.suid = new_uid;
            if was_root && new_uid != 0 {
                self.caps.clear_active();
            }
            if self.uid != old_uid || self.euid != old_euid {
                self.dumpable = false;
            }
            Ok(())
        } else if new_uid == self.uid || new_uid == self.suid || new_uid == self.euid {
            let was_root = self.euid == 0;
            self.euid = new_uid;
            if was_root && new_uid != 0 {
                self.caps.clear_active();
            }
            if self.euid != old_euid {
                self.dumpable = false;
            }
            Ok(())
        } else {
            Err(EPERM)
        }
    }

    /// Apply `setgid(2)` with `CAP_SETGID` enforcement.
    pub fn apply_setgid(&mut self, new_gid: u32) -> KResult<()> {
        let old_gid = self.gid;
        let old_egid = self.egid;
        if self.has_cap(cap::CAP_SETGID) {
            self.gid = new_gid;
            self.egid = new_gid;
            self.sgid = new_gid;
            if self.gid != old_gid || self.egid != old_egid {
                self.dumpable = false;
            }
            Ok(())
        } else if new_gid == self.gid || new_gid == self.sgid || new_gid == self.egid {
            self.egid = new_gid;
            if self.egid != old_egid {
                self.dumpable = false;
            }
            Ok(())
        } else {
            Err(EPERM)
        }
    }
}

/// Privacy-by-design `/proc` visibility (`hidepid=2` via stacked Privacy LSM).
#[inline]
pub fn proc_visible(caller: &SecurityContext, target: &SecurityContext) -> bool {
    lsm::hook_proc_visible(caller, target)
}

/// Privacy-by-design `/proc/<pid>/{mem,environ,maps}` access gate (via stacked Yama LSM).
#[inline]
pub fn proc_can_inspect_mem(caller: &SecurityContext, target: &SecurityContext) -> bool {
    lsm::hook_ptrace_access_check(caller, target)
}

/// Zero-network-by-default gate for `socket(2)` / `socketpair(2)` (via stacked LSMs).
pub fn check_socket(sec: &SecurityContext, domain: u32) -> KResult<()> {
    lsm::hook_socket_create(sec, domain, 0, 0)
}

/// Full `socket(2)` LSM hook including `sock_type` and `protocol`.
pub fn check_socket_full(
    sec: &SecurityContext,
    domain: u32,
    sock_type: u32,
    protocol: u32,
) -> KResult<()> {
    lsm::hook_socket_create(sec, domain, sock_type, protocol)
}

/// `personality(2)` guard via Lockdown LSM.
pub fn personality_check(sec: &SecurityContext, persona: u64) -> KResult<u64> {
    let p = persona as u32;
    if p == 0xffff_ffff || p == 0 {
        Ok(0)
    } else {
        lsm::hook_locked_down(sec, lsm::LockdownReason::DisableAslr)?;
        Err(EPERM)
    }
}

/// Enable opt-in networking (`net=1` kernel bootarg) before driver enumeration.
#[inline]
pub fn enable_net_opt_in() {
    NET_ENABLED.store(true, Ordering::Release);
}

/// Global security posture accessors for `/sys/kernel/security/*`.
#[inline]
pub fn net_enabled() -> bool {
    NET_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub const fn kptr_restrict() -> u32 {
    2
}

#[inline]
pub const fn hidepid_level() -> u32 {
    2
}

#[inline]
pub const fn wxn_enabled() -> bool {
    true
}
