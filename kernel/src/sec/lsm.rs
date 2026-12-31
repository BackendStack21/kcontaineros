//! Stackable Linux Security Module (LSM) framework (`core` + `alloc`, zero external crates).
//!
//! Models Linux's stackable LSM hook architecture (`security/security.c`) and Linux 6.8+
//! LSM introspection ABI (`include/uapi/linux/lsm.h`: `lsm_list_modules` #461,
//! `lsm_get_self_attr` #459, `lsm_set_self_attr` #460).
//!
//! All registered LSMs are evaluated in registration order with strict fail-closed AND
//! semantics: every active module must approve an operation; the first error denies it.
//! Adding a custom LSM requires implementing `LsmModule` and calling `lsm::register(...)`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::errno::{KResult, EACCES, EAFNOSUPPORT, EOPNOTSUPP, EPERM};
use crate::sec::{cap, landlock, SecurityContext};
use crate::sync::IrqSpinLock;
use crate::vfs::types::InodeId;

/// Canonical Linux UAPI LSM IDs (`include/uapi/linux/lsm.h`).
pub const LSM_ID_CAPABILITY: u64 = 100;
pub const LSM_ID_YAMA: u64 = 105;
pub const LSM_ID_LOCKDOWN: u64 = 109;
pub const LSM_ID_LANDLOCK: u64 = 111;
/// Custom kContainerOS Privacy LSM ID (outside reserved Linux range < 1000).
pub const LSM_ID_KCOS_PRIVACY: u64 = 1000;

/// Canonical Linux UAPI LSM self-attribute IDs (`include/uapi/linux/lsm.h`).
pub const LSM_ATTR_CURRENT: u64 = 100;
pub const LSM_ATTR_EXEC: u64 = 101;
pub const LSM_ATTR_FSCREATE: u64 = 102;
pub const LSM_ATTR_KEYCREATE: u64 = 103;
pub const LSM_ATTR_PREV: u64 = 104;
pub const LSM_ATTR_SOCKCREATE: u64 = 105;

/// `lsm_get_self_attr` / `lsm_set_self_attr` flag: filter to a single `lsm_id` in `lsm_ctx`.
pub const LSM_FLAG_SINGLE: u32 = 0x0001;

/// Lockdown reason categories (mirrors Linux `enum lockdown_reason`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LockdownReason {
    Swap,
    DisableAslr,
    RawSocket,
    Vsock,
    KernelPointerRead,
    WxViolation,
}

/// Extensible Linux Security Module trait.
/// Implement this trait and register via `lsm::register(&MY_LSM)` to stack new policies.
pub trait LsmModule: Send + Sync {
    /// Numeric LSM ID returned by `lsm_list_modules(2)` and `lsm_get_self_attr(2)`.
    fn id(&self) -> u64;

    /// Short lowercase module name exported in `/sys/kernel/security/lsm`.
    fn name(&self) -> &'static str;

    /// Check VFS path/file access (open, create, unlink, chmod, chown, truncate).
    fn file_access(
        &self,
        _ctx: &SecurityContext,
        _ancestry: &[InodeId],
        _target_mode: u32,
        _req_access: u64,
    ) -> KResult<()> {
        Ok(())
    }

    /// Check cross-directory link/rename (`FS_REFER` anti-smuggling).
    fn path_refer(
        &self,
        _ctx: &SecurityContext,
        _src_ancestry: &[InodeId],
        _dst_ancestry: &[InodeId],
    ) -> KResult<()> {
        Ok(())
    }

    /// Check `execve(2)` binary execution (`bprm_check_security`).
    fn bprm_check_security(
        &self,
        ctx: &SecurityContext,
        ancestry: &[InodeId],
        target_mode: u32,
    ) -> KResult<()> {
        self.file_access(
            ctx,
            ancestry,
            target_mode,
            crate::vfs::types::landlock_access::EXECUTE,
        )
    }

    /// Check `mmap(2)` / `mprotect(2)` protection flags (W^X & `noexec`).
    fn mmap_prot(
        &self,
        _ctx: &SecurityContext,
        _prot: u32,
        _ever_writable: bool,
        _noexec: bool,
    ) -> KResult<()> {
        Ok(())
    }

    /// Check `socket(2)` / `socketpair(2)` creation.
    fn socket_create(
        &self,
        _ctx: &SecurityContext,
        _domain: u32,
        _sock_type: u32,
        _protocol: u32,
    ) -> KResult<()> {
        Ok(())
    }

    /// Check `bind(2)` on a socket.
    fn socket_bind(
        &self,
        _ctx: &SecurityContext,
        _domain: u32,
        _ip: [u8; 4],
        _port: u16,
    ) -> KResult<()> {
        Ok(())
    }

    /// Check `connect(2)` on a socket.
    fn socket_connect(
        &self,
        _ctx: &SecurityContext,
        _domain: u32,
        _ip: [u8; 4],
        _port: u16,
    ) -> KResult<()> {
        Ok(())
    }

    /// Check `kill(2)` / `tkill(2)` / `tgkill(2)` signal delivery.
    fn task_kill(
        &self,
        _caller: &SecurityContext,
        _target: &SecurityContext,
        _sig: u32,
    ) -> KResult<()> {
        Ok(())
    }

    /// Check `/proc/<pid>` existence visibility (`hidepid`).
    fn proc_visible(&self, _caller: &SecurityContext, _target: &SecurityContext) -> bool {
        true
    }

    /// Check `/proc/<pid>/{mem,environ,maps}` inspection (`ptrace_access_check`).
    fn ptrace_access_check(&self, _caller: &SecurityContext, _target: &SecurityContext) -> bool {
        true
    }

    /// Check kernel integrity/confidentiality lockdown gate.
    fn locked_down(&self, _ctx: &SecurityContext, _what: LockdownReason) -> KResult<()> {
        Ok(())
    }

    /// Optional per-task security attribute for `lsm_get_self_attr(2)` and `/proc/<pid>/attr/current`.
    fn get_self_attr(&self, _ctx: &SecurityContext, _attr: u64) -> Option<String> {
        None
    }

    /// Append per-task security attribute directly into `out` (zero intermediate allocs).
    /// Returns `true` if anything was written.
    fn write_self_attr(&self, ctx: &SecurityContext, attr: u64, out: &mut String) -> bool {
        if let Some(s) = self.get_self_attr(ctx, attr) {
            out.push_str(&s);
            true
        } else {
            false
        }
    }
}

// ============================================================================
// Built-in Stacked LSM Modules
// ============================================================================

/// 1. POSIX Capabilities LSM (`LSM_ID_CAPABILITY = 100`).
pub struct CapabilityLsm;

impl LsmModule for CapabilityLsm {
    fn id(&self) -> u64 {
        LSM_ID_CAPABILITY
    }

    fn name(&self) -> &'static str {
        "capability"
    }

    fn socket_create(
        &self,
        ctx: &SecurityContext,
        domain: u32,
        sock_type: u32,
        _protocol: u32,
    ) -> KResult<()> {
        const SOCK_RAW: u32 = 3;
        const AF_PACKET: u32 = 17;
        const AF_NETLINK: u32 = 16;
        if (sock_type & 0xff) == SOCK_RAW || domain == AF_PACKET || domain == AF_NETLINK {
            if !ctx.has_cap(cap::CAP_NET_RAW) {
                return Err(EPERM);
            }
        }
        Ok(())
    }

    fn socket_bind(
        &self,
        ctx: &SecurityContext,
        domain: u32,
        _ip: [u8; 4],
        port: u16,
    ) -> KResult<()> {
        const AF_INET: u32 = 2;
        if domain == AF_INET && port > 0 && port < 1024 && !ctx.has_cap(cap::CAP_NET_BIND_SERVICE) {
            return Err(EACCES);
        }
        Ok(())
    }

    fn task_kill(
        &self,
        caller: &SecurityContext,
        target: &SecurityContext,
        _sig: u32,
    ) -> KResult<()> {
        if caller.has_cap(cap::CAP_KILL)
            || caller.euid == target.uid
            || caller.euid == target.suid
            || caller.uid == target.uid
            || caller.uid == target.suid
        {
            Ok(())
        } else {
            Err(EPERM)
        }
    }
}

/// 2. Yama LSM (`LSM_ID_YAMA = 105`, `ptrace_scope = 2` admin-only + dumpable enforcement).
pub struct YamaLsm;

impl LsmModule for YamaLsm {
    fn id(&self) -> u64 {
        LSM_ID_YAMA
    }

    fn name(&self) -> &'static str {
        "yama"
    }

    fn ptrace_access_check(&self, caller: &SecurityContext, target: &SecurityContext) -> bool {
        if !target.dumpable {
            return false;
        }
        // Strict `yama_ptrace_scope = 2`: cross-process memory/maps inspection requires CAP_SYS_PTRACE.
        caller.has_cap(cap::CAP_SYS_PTRACE)
    }
}

/// 3. Kernel Lockdown LSM (`LSM_ID_LOCKDOWN = 109`, confidentiality mode).
pub struct LockdownLsm;

impl LsmModule for LockdownLsm {
    fn id(&self) -> u64 {
        LSM_ID_LOCKDOWN
    }

    fn name(&self) -> &'static str {
        "lockdown"
    }

    fn mmap_prot(
        &self,
        _ctx: &SecurityContext,
        prot: u32,
        ever_writable: bool,
        noexec: bool,
    ) -> KResult<()> {
        const PROT_WRITE: u32 = 2;
        const PROT_EXEC: u32 = 4;
        if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
            return Err(EACCES);
        }
        if (prot & PROT_EXEC) != 0 && (ever_writable || noexec) {
            return Err(EACCES);
        }
        Ok(())
    }

    fn socket_create(
        &self,
        _ctx: &SecurityContext,
        domain: u32,
        _sock_type: u32,
        _protocol: u32,
    ) -> KResult<()> {
        const AF_VSOCK: u32 = 40;
        if domain == AF_VSOCK {
            return Err(EPERM);
        }
        Ok(())
    }

    fn locked_down(&self, _ctx: &SecurityContext, what: LockdownReason) -> KResult<()> {
        match what {
            LockdownReason::Swap
            | LockdownReason::DisableAslr
            | LockdownReason::Vsock
            | LockdownReason::KernelPointerRead
            | LockdownReason::WxViolation => Err(EPERM),
            LockdownReason::RawSocket => Ok(()),
        }
    }

    fn get_self_attr(&self, _ctx: &SecurityContext, attr: u64) -> Option<String> {
        if attr == LSM_ATTR_CURRENT {
            Some(String::from("confidentiality"))
        } else {
            None
        }
    }

    fn write_self_attr(&self, _ctx: &SecurityContext, attr: u64, out: &mut String) -> bool {
        if attr == LSM_ATTR_CURRENT {
            out.push_str("confidentiality");
            true
        } else {
            false
        }
    }
}

/// 4. Landlock ABI v5 LSM (`LSM_ID_LANDLOCK = 111`).
pub struct LandlockLsm;

impl LsmModule for LandlockLsm {
    fn id(&self) -> u64 {
        LSM_ID_LANDLOCK
    }

    fn name(&self) -> &'static str {
        "landlock"
    }

    fn file_access(
        &self,
        ctx: &SecurityContext,
        ancestry: &[InodeId],
        target_mode: u32,
        req_access: u64,
    ) -> KResult<()> {
        landlock::check_vfs_access(ctx, ancestry, target_mode, req_access)
    }

    fn path_refer(
        &self,
        ctx: &SecurityContext,
        src_ancestry: &[InodeId],
        dst_ancestry: &[InodeId],
    ) -> KResult<()> {
        landlock::check_vfs_refer(ctx, src_ancestry, dst_ancestry)
    }

    fn get_self_attr(&self, ctx: &SecurityContext, attr: u64) -> Option<String> {
        if attr != LSM_ATTR_CURRENT {
            return None;
        }
        let layers = ctx.landlock.layer_count();
        if layers > 0 {
            Some(format!("confined(layers={})", layers))
        } else {
            Some(String::from("unconfined"))
        }
    }

    fn write_self_attr(&self, ctx: &SecurityContext, attr: u64, out: &mut String) -> bool {
        if attr != LSM_ATTR_CURRENT {
            return false;
        }
        let layers = ctx.landlock.layer_count();
        if layers > 0 {
            let _ = write!(out, "confined(layers={})", layers);
        } else {
            out.push_str("unconfined");
        }
        true
    }
}

/// 5. kContainerOS Privacy LSM (`LSM_ID_KCOS_PRIVACY = 1000`):
///    zero-network-by-default (`net=0`), `hidepid=2`, and anti-leak posture.
pub struct PrivacyLsm;

impl LsmModule for PrivacyLsm {
    fn id(&self) -> u64 {
        LSM_ID_KCOS_PRIVACY
    }

    fn name(&self) -> &'static str {
        "privacy"
    }

    fn socket_create(
        &self,
        ctx: &SecurityContext,
        domain: u32,
        _sock_type: u32,
        _protocol: u32,
    ) -> KResult<()> {
        const AF_UNIX: u32 = 1;
        const AF_INET: u32 = 2;
        const AF_INET6: u32 = 10;
        const AF_NETLINK: u32 = 16;
        const AF_PACKET: u32 = 17;
        const AF_VSOCK: u32 = 40;
        match domain {
            AF_UNIX => Ok(()),
            AF_VSOCK => Err(EPERM),
            AF_INET => {
                if crate::sec::net_enabled() {
                    Ok(())
                } else {
                    Err(EPERM)
                }
            }
            AF_INET6 | AF_NETLINK | AF_PACKET => {
                if crate::sec::net_enabled() && ctx.has_cap(cap::CAP_NET_RAW) {
                    Ok(())
                } else {
                    Err(EPERM)
                }
            }
            _ => Err(EAFNOSUPPORT),
        }
    }

    fn socket_bind(
        &self,
        _ctx: &SecurityContext,
        domain: u32,
        _ip: [u8; 4],
        _port: u16,
    ) -> KResult<()> {
        const AF_INET: u32 = 2;
        if domain == AF_INET && !crate::sec::net_enabled() {
            return Err(EPERM);
        }
        Ok(())
    }

    fn socket_connect(
        &self,
        _ctx: &SecurityContext,
        domain: u32,
        _ip: [u8; 4],
        _port: u16,
    ) -> KResult<()> {
        const AF_INET: u32 = 2;
        if domain == AF_INET && !crate::sec::net_enabled() {
            return Err(EPERM);
        }
        Ok(())
    }

    fn proc_visible(&self, caller: &SecurityContext, target: &SecurityContext) -> bool {
        caller.has_cap(cap::CAP_SYS_PTRACE)
            || (caller.euid == target.uid
                && caller.euid == target.euid
                && caller.euid == target.suid)
    }

    fn get_self_attr(&self, ctx: &SecurityContext, attr: u64) -> Option<String> {
        if attr != LSM_ATTR_CURRENT {
            return None;
        }
        let mut s = String::with_capacity(48);
        self.write_self_attr(ctx, attr, &mut s);
        Some(s)
    }

    fn write_self_attr(&self, ctx: &SecurityContext, attr: u64, out: &mut String) -> bool {
        if attr != LSM_ATTR_CURRENT {
            return false;
        }
        let net = if crate::sec::net_enabled() {
            "net=opt-in"
        } else {
            "net=denied"
        };
        let _ = write!(
            out,
            "hidepid=2,{},nnp={},seccomp={}",
            net,
            if ctx.no_new_privs { 1 } else { 0 },
            ctx.seccomp.mode()
        );
        true
    }
}

// ============================================================================
// Stackable LSM Registry (lock-free read path after boot)
// ============================================================================

pub const MAX_LSMS: usize = 16;

const INIT_BIT: usize = 1 << 31;
const CUSTOM_BIT: usize = 1 << 30;
const COUNT_MASK: usize = 0xff;
/// Fast-path signature: built-in 5 LSMs initialized and no custom modules registered.
const DEFAULT_5_STATE: usize = INIT_BIT | 5;

static CAPABILITY_LSM: CapabilityLsm = CapabilityLsm;
static YAMA_LSM: YamaLsm = YamaLsm;
static LOCKDOWN_LSM: LockdownLsm = LockdownLsm;
static LANDLOCK_LSM: LandlockLsm = LandlockLsm;
static PRIVACY_LSM: PrivacyLsm = PrivacyLsm;

struct LsmTable {
    modules: [Option<&'static dyn LsmModule>; MAX_LSMS],
}

static LSM_REG_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
static mut LSM_TABLE: LsmTable = LsmTable {
    modules: [None; MAX_LSMS],
};
/// Packed state: `INIT_BIT | CUSTOM_BIT | count`.
static LSM_STATE: AtomicUsize = AtomicUsize::new(0);

/// Register an LSM module into the active stack (idempotent on duplicate ID).
pub fn register(module: &'static dyn LsmModule) -> bool {
    let _g = LSM_REG_LOCK.lock();
    let state = LSM_STATE.load(Ordering::Relaxed);
    let count = state & COUNT_MASK;
    for i in 0..count {
        if let Some(existing) = unsafe { (*(&raw const LSM_TABLE)).modules[i] } {
            if existing.id() == module.id() {
                return true;
            }
        }
    }
    if count >= MAX_LSMS {
        return false;
    }
    unsafe {
        (*(&raw mut LSM_TABLE)).modules[count] = Some(module);
    }
    let flags = (state & !COUNT_MASK) | CUSTOM_BIT;
    LSM_STATE.store(flags | (count + 1), Ordering::Release);
    true
}

/// Initialize the built-in 5-module LSM stack once at boot (or lazily on first hook).
/// Deduplicates IDs in case `register()` ran prior to `init()`.
pub fn init() {
    if (LSM_STATE.load(Ordering::Acquire) & INIT_BIT) != 0 {
        return;
    }
    let _g = LSM_REG_LOCK.lock();
    let state = LSM_STATE.load(Ordering::Relaxed);
    if (state & INIT_BIT) != 0 {
        return;
    }
    let builtins: [&'static dyn LsmModule; 5] = [
        &CAPABILITY_LSM,
        &YAMA_LSM,
        &LOCKDOWN_LSM,
        &LANDLOCK_LSM,
        &PRIVACY_LSM,
    ];
    let mut idx = state & COUNT_MASK;
    for m in builtins {
        let mid = m.id();
        let mut dup = false;
        for i in 0..idx {
            if let Some(existing) = unsafe { (*(&raw const LSM_TABLE)).modules[i] } {
                if existing.id() == mid {
                    dup = true;
                    break;
                }
            }
        }
        if !dup && idx < MAX_LSMS {
            unsafe {
                (*(&raw mut LSM_TABLE)).modules[idx] = Some(m);
            }
            idx += 1;
        }
    }
    let custom = state & CUSTOM_BIT;
    LSM_STATE.store(INIT_BIT | custom | idx, Ordering::Release);
}

#[inline]
fn active_modules() -> &'static [Option<&'static dyn LsmModule>] {
    let mut state = LSM_STATE.load(Ordering::Acquire);
    if (state & INIT_BIT) == 0 {
        init();
        state = LSM_STATE.load(Ordering::Acquire);
    }
    let count = state & COUNT_MASK;
    unsafe {
        let ptr = (&raw const LSM_TABLE) as *const Option<&'static dyn LsmModule>;
        core::slice::from_raw_parts(ptr, count)
    }
}

// ============================================================================
// Stacked LSM Hook Dispatchers (Fail-Closed AND Semantics)
// ============================================================================

/// Fill `dst` with active LSM IDs (zero heap allocation) and return the count.
pub fn list_ids_into(dst: &mut [u64; MAX_LSMS]) -> usize {
    let mut n = 0usize;
    for slot in active_modules() {
        if let Some(m) = slot {
            if n < MAX_LSMS {
                dst[n] = m.id();
                n += 1;
            }
        }
    }
    n
}

/// Check whether `id` belongs to a currently registered active LSM.
pub fn is_active_id(id: u64) -> bool {
    for slot in active_modules() {
        if let Some(m) = slot {
            if m.id() == id {
                return true;
            }
        }
    }
    false
}

pub fn list_ids() -> Vec<u64> {
    let mut out = Vec::new();
    for slot in active_modules() {
        if let Some(m) = slot {
            out.push(m.id());
        }
    }
    out
}

pub fn list_names_csv() -> String {
    let mut out = String::with_capacity(48);
    for slot in active_modules() {
        if let Some(m) = slot {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(m.name());
        }
    }
    out
}

pub fn hook_file_access(
    ctx: &SecurityContext,
    ancestry: &[InodeId],
    target_mode: u32,
    req_access: u64,
) -> KResult<()> {
    if LSM_STATE.load(Ordering::Acquire) == DEFAULT_5_STATE {
        if !ctx.landlock.is_active() || req_access == 0 {
            return Ok(());
        }
        return landlock::check_vfs_access(ctx, ancestry, target_mode, req_access);
    }
    for slot in active_modules() {
        if let Some(m) = slot {
            m.file_access(ctx, ancestry, target_mode, req_access)?;
        }
    }
    Ok(())
}

pub fn hook_path_refer(
    ctx: &SecurityContext,
    src_ancestry: &[InodeId],
    dst_ancestry: &[InodeId],
) -> KResult<()> {
    if LSM_STATE.load(Ordering::Acquire) == DEFAULT_5_STATE {
        if !ctx.landlock.is_active() {
            return Ok(());
        }
        return landlock::check_vfs_refer(ctx, src_ancestry, dst_ancestry);
    }
    for slot in active_modules() {
        if let Some(m) = slot {
            m.path_refer(ctx, src_ancestry, dst_ancestry)?;
        }
    }
    Ok(())
}

pub fn hook_bprm_check(
    ctx: &SecurityContext,
    ancestry: &[InodeId],
    target_mode: u32,
) -> KResult<()> {
    if LSM_STATE.load(Ordering::Acquire) == DEFAULT_5_STATE {
        if !ctx.landlock.is_active() {
            return Ok(());
        }
        return landlock::check_vfs_access(
            ctx,
            ancestry,
            target_mode,
            crate::vfs::types::landlock_access::EXECUTE,
        );
    }
    for slot in active_modules() {
        if let Some(m) = slot {
            m.bprm_check_security(ctx, ancestry, target_mode)?;
        }
    }
    Ok(())
}

pub fn hook_mmap_prot(
    ctx: &SecurityContext,
    prot: u32,
    ever_writable: bool,
    noexec: bool,
) -> KResult<()> {
    if LSM_STATE.load(Ordering::Acquire) == DEFAULT_5_STATE {
        return LOCKDOWN_LSM.mmap_prot(ctx, prot, ever_writable, noexec);
    }
    for slot in active_modules() {
        if let Some(m) = slot {
            m.mmap_prot(ctx, prot, ever_writable, noexec)?;
        }
    }
    Ok(())
}

pub fn hook_socket_create(
    ctx: &SecurityContext,
    domain: u32,
    sock_type: u32,
    protocol: u32,
) -> KResult<()> {
    for slot in active_modules() {
        if let Some(m) = slot {
            m.socket_create(ctx, domain, sock_type, protocol)?;
        }
    }
    Ok(())
}

pub fn hook_socket_bind(
    ctx: &SecurityContext,
    domain: u32,
    ip: [u8; 4],
    port: u16,
) -> KResult<()> {
    for slot in active_modules() {
        if let Some(m) = slot {
            m.socket_bind(ctx, domain, ip, port)?;
        }
    }
    Ok(())
}

pub fn hook_socket_connect(
    ctx: &SecurityContext,
    domain: u32,
    ip: [u8; 4],
    port: u16,
) -> KResult<()> {
    for slot in active_modules() {
        if let Some(m) = slot {
            m.socket_connect(ctx, domain, ip, port)?;
        }
    }
    Ok(())
}

pub fn hook_task_kill(
    caller: &SecurityContext,
    target: &SecurityContext,
    sig: u32,
) -> KResult<()> {
    for slot in active_modules() {
        if let Some(m) = slot {
            m.task_kill(caller, target, sig)?;
        }
    }
    Ok(())
}

pub fn hook_proc_visible(caller: &SecurityContext, target: &SecurityContext) -> bool {
    if LSM_STATE.load(Ordering::Acquire) == DEFAULT_5_STATE {
        return PRIVACY_LSM.proc_visible(caller, target);
    }
    for slot in active_modules() {
        if let Some(m) = slot {
            if !m.proc_visible(caller, target) {
                return false;
            }
        }
    }
    true
}

pub fn hook_ptrace_access_check(caller: &SecurityContext, target: &SecurityContext) -> bool {
    if LSM_STATE.load(Ordering::Acquire) == DEFAULT_5_STATE {
        return YAMA_LSM.ptrace_access_check(caller, target);
    }
    for slot in active_modules() {
        if let Some(m) = slot {
            if !m.ptrace_access_check(caller, target) {
                return false;
            }
        }
    }
    true
}

pub fn hook_locked_down(ctx: &SecurityContext, what: LockdownReason) -> KResult<()> {
    if LSM_STATE.load(Ordering::Acquire) == DEFAULT_5_STATE {
        return LOCKDOWN_LSM.locked_down(ctx, what);
    }
    for slot in active_modules() {
        if let Some(m) = slot {
            m.locked_down(ctx, what)?;
        }
    }
    Ok(())
}

/// Collect `lsm_ctx` entries for `lsm_get_self_attr(2)` (optionally filtered to `single_id`).
pub fn collect_self_attrs(
    ctx: &SecurityContext,
    attr: u64,
    single_id: Option<u64>,
) -> Vec<(u64, String)> {
    let mut out = Vec::with_capacity(if single_id.is_some() { 1 } else { 4 });
    for slot in active_modules() {
        if let Some(m) = slot {
            if let Some(want) = single_id {
                if m.id() != want {
                    continue;
                }
            }
            if let Some(val) = m.get_self_attr(ctx, attr) {
                out.push((m.id(), val));
            }
        }
    }
    out
}

/// Render `/proc/<pid>/attr/current` summary across active LSMs in a single pre-sized allocation.
pub fn render_proc_attr_current(ctx: &SecurityContext) -> String {
    let mut out = String::with_capacity(128);
    for slot in active_modules() {
        if let Some(m) = slot {
            let start_len = out.len();
            if start_len > 0 {
                out.push(' ');
            }
            let prefix_len = out.len();
            out.push_str(m.name());
            out.push(':');
            if !m.write_self_attr(ctx, LSM_ATTR_CURRENT, &mut out) {
                out.truncate(start_len);
            } else if out.len() == prefix_len + m.name().len() + 1 {
                // Defensive: if a custom module returned true without writing, keep valid format.
            }
        }
    }
    if out.is_empty() {
        out.push_str("unconfined\n");
    } else {
        out.push('\n');
    }
    out
}

/// Reject runtime `lsm_set_self_attr` mutations (monotonic kernel security posture).
pub fn set_self_attr_denied() -> KResult<()> {
    Err(EOPNOTSUPP)
}
