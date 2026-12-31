//! Linux AArch64 security, capability, seccomp, Landlock, and entropy syscalls.
//!
//! Deadlock discipline: never hold `current_task().lock()` across `sched::user_*`
//! memory copy helpers (which acquire the current task's address space).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::errno::{
    KResult, EACCES, EBADF, EINTR, EINVAL, EOPNOTSUPP, EPERM, ESRCH,
};
use crate::proc::sched;
use crate::sec::cap::{
    CapUserData, CapUserHeader, CAP_SYS_ADMIN, LINUX_CAPABILITY_VERSION_3,
};
use crate::sec::landlock::{
    self, LANDLOCK_ABI_VERSION, LANDLOCK_CREATE_RULESET_VERSION, LANDLOCK_RULE_PATH_BENEATH,
};
use crate::sec::rng;
use crate::sec::seccomp::{
    self, SockFilter, SockFprog, MAX_BPF_INSNS, SECCOMP_GET_ACTION_AVAIL,
    SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT,
};
use crate::sync::zero_slice_volatile;
use crate::vfs::fd::OpenFile;
use crate::vfs::types::O_CLOEXEC;

// Linux `prctl(2)` option numbers.
const PR_SET_PDEATHSIG: u64 = 1;
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const PR_GET_SECCOMP: u64 = 21;
const PR_SET_SECCOMP: u64 = 22;
const PR_CAPBSET_READ: u64 = 23;
const PR_CAPBSET_DROP: u64 = 24;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const PR_GET_CHILD_SUBREAPER: u64 = 37;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const PR_CAP_AMBIENT: u64 = 47;

// `getrandom(2)` flags.
const GRND_NONBLOCK: u64 = 1 << 0;
const GRND_RANDOM: u64 = 1 << 1;
const GRND_INSECURE: u64 = 1 << 2;
const GRND_VALID_FLAGS: u64 = GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE;
/// Cap single `getrandom(2)` call at 64 KiB (POSIX/Linux permits short reads) to prevent DoS.
const MAX_GETRANDOM_LEN: usize = 64 * 1024;

/// `capget(2)` (#90) — Linux ABI v3.
#[inline(never)]
pub fn sys_capget(hdr_ptr: u64, data_ptr: u64) -> KResult<u64> {
    let mut hdr: CapUserHeader = sched::user_read_val(hdr_ptr)?;
    if hdr.version != LINUX_CAPABILITY_VERSION_3 {
        hdr.version = LINUX_CAPABILITY_VERSION_3;
        sched::user_write_val(hdr_ptr, &hdr)?;
        if data_ptr == 0 {
            return Ok(0);
        }
        return Err(EINVAL);
    }
    if data_ptr == 0 {
        return Ok(0);
    }
    if hdr.pid < 0 {
        return Err(EINVAL);
    }

    let cur_pid = sched::current_pid();
    let data = if hdr.pid == 0 || (hdr.pid as u32) == cur_pid {
        let task = sched::current_task();
        let g = task.lock();
        g.sec.caps.to_user_v3()
    } else {
        let caller_sec = {
            let task = sched::current_task();
            let g = task.lock();
            g.sec.clone()
        };
        let target_arc = sched::find_task(hdr.pid as u32).ok_or(ESRCH)?;
        let tg = target_arc.lock();
        if !crate::sec::proc_visible(&caller_sec, &tg.sec) {
            return Err(ESRCH);
        }
        tg.sec.caps.to_user_v3()
    };

    sched::user_write_val(data_ptr, &data)?;
    Ok(0)
}

/// `capset(2)` (#91) — Linux ABI v3, strictly drop-only.
#[inline(never)]
pub fn sys_capset(hdr_ptr: u64, data_ptr: u64) -> KResult<u64> {
    let mut hdr: CapUserHeader = sched::user_read_val(hdr_ptr)?;
    if hdr.version != LINUX_CAPABILITY_VERSION_3 {
        hdr.version = LINUX_CAPABILITY_VERSION_3;
        sched::user_write_val(hdr_ptr, &hdr)?;
        return Err(EINVAL);
    }
    let cur_pid = sched::current_pid();
    if hdr.pid != 0 && (hdr.pid as u32) != cur_pid {
        return Err(EPERM);
    }
    let data: [CapUserData; 2] = sched::user_read_val(data_ptr)?;

    let task = sched::current_task();
    let mut g = task.lock();
    g.sec.caps.apply_capset_v3(&data)?;
    Ok(0)
}

/// Shared helper to install a classic-BPF seccomp filter (used by both `seccomp(2)` and `prctl(2)`).
#[inline(never)]
fn install_seccomp_filter(flags: u32, fprog_va: u64) -> KResult<u64> {
    seccomp::validate_flags(flags)?;
    // Unprivileged tasks must have `no_new_privs` set before installing a filter.
    let permitted = {
        let task = sched::current_task();
        let g = task.lock();
        g.sec.no_new_privs || g.sec.has_cap(CAP_SYS_ADMIN)
    };
    if !permitted {
        return Err(EACCES);
    }

    let fprog: SockFprog = sched::user_read_val(fprog_va)?;
    let count = fprog.len as usize;
    if count == 0 || count > MAX_BPF_INSNS {
        return Err(EINVAL);
    }

    let byte_len = count
        .checked_mul(core::mem::size_of::<SockFilter>())
        .ok_or(EINVAL)?;
    // Read user BPF directly into `Vec<SockFilter>` and validate/wrap `Arc<[SockFilter]>`
    // BEFORE acquiring `Task.lock()`.
    let mut insns = vec![SockFilter::default(); count];
    let raw_mut = unsafe {
        core::slice::from_raw_parts_mut(insns.as_mut_ptr() as *mut u8, byte_len)
    };
    sched::user_read(fprog.filter, raw_mut)?;
    let prog = seccomp::compile_filter(insns, flags)?;

    let task = sched::current_task();
    let mut g = task.lock();
    g.sec.seccomp.push_compiled_filter(prog, flags)?;
    Ok(0)
}

/// `prctl(2)` (#167).
#[inline(never)]
pub fn sys_prctl(option: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> KResult<u64> {
    match option {
        PR_SET_PDEATHSIG => {
            if arg2 > 64 {
                return Err(EINVAL);
            }
            Ok(0)
        }
        PR_GET_DUMPABLE => {
            let task = sched::current_task();
            let g = task.lock();
            Ok(if g.sec.dumpable { 1 } else { 0 })
        }
        PR_SET_DUMPABLE => {
            if arg2 != 0 && arg2 != 1 {
                return Err(EINVAL);
            }
            let task = sched::current_task();
            let mut g = task.lock();
            g.sec.dumpable = arg2 == 1;
            Ok(0)
        }
        PR_SET_NAME => {
            let name = sched::user_read_cstr(arg2, 16)?;
            let mut comm = [0u8; 16];
            let n = name.len().min(15);
            comm[..n].copy_from_slice(&name.as_bytes()[..n]);
            let task = sched::current_task();
            let mut g = task.lock();
            g.comm = comm;
            Ok(0)
        }
        PR_GET_NAME => {
            let comm = {
                let task = sched::current_task();
                let g = task.lock();
                g.comm
            };
            sched::user_write(arg2, &comm)?;
            Ok(0)
        }
        PR_GET_SECCOMP => {
            let task = sched::current_task();
            let g = task.lock();
            Ok(g.sec.seccomp.mode() as u64)
        }
        PR_SET_SECCOMP => match arg2 {
            1 => {
                let task = sched::current_task();
                let mut g = task.lock();
                g.sec.seccomp.set_strict()?;
                Ok(0)
            }
            2 => install_seccomp_filter(0, arg3),
            _ => Err(EINVAL),
        },
        PR_CAPBSET_READ => {
            let task = sched::current_task();
            let g = task.lock();
            g.sec.caps.read_bounding(arg2)
        }
        PR_CAPBSET_DROP => {
            let task = sched::current_task();
            let mut g = task.lock();
            g.sec.caps.drop_bounding(arg2)?;
            Ok(0)
        }
        PR_SET_CHILD_SUBREAPER => {
            sched::set_current_subreaper(arg2 != 0);
            Ok(0)
        }
        PR_GET_CHILD_SUBREAPER => {
            if arg2 == 0 {
                return Err(crate::errno::EFAULT);
            }
            let val = if sched::current_task().lock().is_child_subreaper {
                1i32
            } else {
                0i32
            };
            sched::user_write_val(arg2, &val)?;
            Ok(0)
        }
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(EINVAL);
            }
            let task = sched::current_task();
            let mut g = task.lock();
            g.sec.no_new_privs = true;
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS => {
            let task = sched::current_task();
            let g = task.lock();
            Ok(if g.sec.no_new_privs { 1 } else { 0 })
        }
        PR_CAP_AMBIENT => {
            if arg4 != 0 || arg5 != 0 {
                return Err(EINVAL);
            }
            let task = sched::current_task();
            let mut g = task.lock();
            let nnp = g.sec.no_new_privs;
            g.sec.caps.ambient_op(arg2, arg3, nnp)
        }
        _ => Err(EINVAL),
    }
}

/// `seccomp(2)` (#277).
#[inline(never)]
pub fn sys_seccomp(op: u64, flags: u64, uargs: u64) -> KResult<u64> {
    match op as u32 {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || uargs != 0 {
                return Err(EINVAL);
            }
            let task = sched::current_task();
            let mut g = task.lock();
            g.sec.seccomp.set_strict()?;
            Ok(0)
        }
        SECCOMP_SET_MODE_FILTER => install_seccomp_filter(flags as u32, uargs),
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return Err(EINVAL);
            }
            let action: u32 = sched::user_read_val(uargs)?;
            if seccomp::is_action_available(action) {
                Ok(0)
            } else {
                Err(EOPNOTSUPP)
            }
        }
        _ => Err(EINVAL),
    }
}

/// `getrandom(2)` (#278) — backed by the kernel ChaCha20 CSPRNG.
/// Capped at 64 KiB per call and checks for deliverable signals every 4 KiB.
#[inline(never)]
pub fn sys_getrandom(buf_va: u64, len: u64, flags: u64) -> KResult<u64> {
    if (flags & !GRND_VALID_FLAGS) != 0 {
        return Err(EINVAL);
    }
    let total = (len as usize).min(MAX_GETRANDOM_LEN);
    if total == 0 {
        return Ok(0);
    }

    let mut chunk = [0u8; 1024];
    let mut written = 0usize;
    while written < total {
        if (written & 0xfff) == 0 && sched::has_deliverable_signal() {
            return if written > 0 {
                Ok(written as u64)
            } else {
                Err(EINTR)
            };
        }
        let n = (total - written).min(chunk.len());
        rng::fill_bytes(&mut chunk[..n]);
        let res = sched::user_write(buf_va + written as u64, &chunk[..n]);
        zero_slice_volatile(&mut chunk[..n]);
        res?;
        written += n;
    }
    Ok(written as u64)
}

/// `personality(2)` (#92) — refuses `ADDR_NO_RANDOMIZE` and non-default personas.
pub fn sys_personality(persona: u64) -> KResult<u64> {
    let sec = {
        let task = sched::current_task();
        let g = task.lock();
        g.sec.clone()
    };
    crate::sec::personality_check(&sec, persona)
}

/// `landlock_create_ruleset(2)` (#444) — Landlock ABI v5.
#[inline(never)]
pub fn sys_landlock_create_ruleset(attr_va: u64, size: u64, flags: u64) -> KResult<u64> {
    if (flags as u32) == LANDLOCK_CREATE_RULESET_VERSION {
        if attr_va != 0 || size != 0 {
            return Err(EINVAL);
        }
        return Ok(LANDLOCK_ABI_VERSION);
    }
    if flags != 0 {
        return Err(EINVAL);
    }
    if attr_va == 0 || size < 8 || size > 64 {
        return Err(EINVAL);
    }

    let handled_access_fs: u64 = sched::user_read_val(attr_va)?;
    // If caller passed a larger ABI v4+ struct, ensure unhandled extension bytes are 0.
    if size > 8 {
        let extra_len = (size as usize) - 8;
        let mut extra = [0u8; 56];
        sched::user_read(attr_va + 8, &mut extra[..extra_len])?;
        if extra[..extra_len].iter().any(|&b| b != 0) {
            return Err(EINVAL);
        }
    }

    let ops = landlock::create_ruleset_file(handled_access_fs)?;
    let open_file = OpenFile::new(ops, O_CLOEXEC, None);
    // Keep a reference declared outside `task.lock()` so on `EMFILE`, `LandlockRulesetFile::drop`
    // (which locks `RULESET_REGISTRY`) never runs while holding `Task.lock()`.
    let _keep_outside_lock = Arc::clone(&open_file);

    let fd = {
        let task = sched::current_task();
        let mut g = task.lock();
        g.fds.alloc(open_file, true)?
    };
    Ok(fd as u64)
}

/// `landlock_add_rule(2)` (#445) — attaches a `PATH_BENEATH` rule to an open VFS inode FD.
#[inline(never)]
pub fn sys_landlock_add_rule(
    ruleset_fd: u64,
    rule_type: u64,
    rule_attr_va: u64,
    flags: u64,
) -> KResult<u64> {
    if flags != 0 || (rule_type as u32) != LANDLOCK_RULE_PATH_BENEATH {
        return Err(EINVAL);
    }
    // struct landlock_path_beneath_attr { u64 allowed_access; i32 parent_fd; } (packed, 12B)
    let mut raw = [0u8; 12];
    sched::user_read(rule_attr_va, &mut raw)?;
    let allowed_access = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let parent_fd = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);

    let (ruleset_file, parent_file) = {
        let task = sched::current_task();
        let g = task.lock();
        let rs = g.fds.get(ruleset_fd as i32)?;
        let parent = g.fds.get(parent_fd)?;
        (rs, parent)
    };

    // PATH_BENEATH requires a VFS dentry-backed descriptor (reject anonymous pipes/sockets/rulesets).
    let dentry = parent_file.dentry.as_ref().ok_or(EBADF)?;
    let inode = dentry.inode();
    let st = inode.stat()?;
    let target_id = inode.id();
    let target_mode = st.mode;

    landlock::add_path_beneath_rule(ruleset_file.ops.as_ref(), target_id, target_mode, allowed_access)?;
    Ok(0)
}

/// `landlock_restrict_self(2)` (#446) — requires `no_new_privs`, freezes ruleset onto task.
#[inline(never)]
pub fn sys_landlock_restrict_self(ruleset_fd: u64, flags: u64) -> KResult<u64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    // Extract ruleset FD and drop `Task.lock()` before freezing the ruleset (avoids 3-nested locks).
    let ruleset_file = {
        let task = sched::current_task();
        let g = task.lock();
        if !g.sec.no_new_privs {
            return Err(EPERM);
        }
        g.fds.get(ruleset_fd as i32)?
    };
    let layer = landlock::freeze_ruleset(ruleset_file.ops.as_ref())?;
    let task = sched::current_task();
    let mut g = task.lock();
    if !g.sec.no_new_privs {
        return Err(EPERM);
    }
    g.sec.landlock.push_layer(layer)?;
    Ok(0)
}

/// `setuid(2)` (#146).
pub fn sys_setuid(uid: u64) -> KResult<u64> {
    let task = sched::current_task();
    let mut g = task.lock();
    g.sec.apply_setuid(uid as u32)?;
    Ok(0)
}

/// `setgid(2)` (#144).
pub fn sys_setgid(gid: u64) -> KResult<u64> {
    let task = sched::current_task();
    let mut g = task.lock();
    g.sec.apply_setgid(gid as u32)?;
    Ok(0)
}

/// `getuid(2)` (#174).
pub fn sys_getuid() -> KResult<u64> {
    let task = sched::current_task();
    let g = task.lock();
    Ok(g.sec.uid as u64)
}

/// `geteuid(2)` (#175).
pub fn sys_geteuid() -> KResult<u64> {
    let task = sched::current_task();
    let g = task.lock();
    Ok(g.sec.euid as u64)
}

/// `getgid(2)` (#176).
pub fn sys_getgid() -> KResult<u64> {
    let task = sched::current_task();
    let g = task.lock();
    Ok(g.sec.gid as u64)
}

/// `getegid(2)` (#177).
pub fn sys_getegid() -> KResult<u64> {
    let task = sched::current_task();
    let g = task.lock();
    Ok(g.sec.egid as u64)
}

/// `getresuid(2)` (#148).
#[inline(never)]
pub fn sys_getresuid(ruid_va: u64, euid_va: u64, suid_va: u64) -> KResult<u64> {
    let (uid, euid, suid) = {
        let task = sched::current_task();
        let g = task.lock();
        (g.sec.uid, g.sec.euid, g.sec.suid)
    };
    sched::user_write_val(ruid_va, &uid)?;
    sched::user_write_val(euid_va, &euid)?;
    sched::user_write_val(suid_va, &suid)?;
    Ok(0)
}

/// `getresgid(2)` (#150).
#[inline(never)]
pub fn sys_getresgid(rgid_va: u64, egid_va: u64, sgid_va: u64) -> KResult<u64> {
    let (gid, egid, sgid) = {
        let task = sched::current_task();
        let g = task.lock();
        (g.sec.gid, g.sec.egid, g.sec.sgid)
    };
    sched::user_write_val(rgid_va, &gid)?;
    sched::user_write_val(egid_va, &egid)?;
    sched::user_write_val(sgid_va, &sgid)?;
    Ok(0)
}

/// `lsm_list_modules(2)` (#461, Linux 6.8+ UAPI):
/// Writes active stacked `u64` LSM IDs to `ids_va` and updates `*size_va`, returning module count.
#[inline(never)]
pub fn sys_lsm_list_modules(ids_va: u64, size_va: u64, flags: u64) -> KResult<u64> {
    if flags != 0 || size_va == 0 {
        return Err(EINVAL);
    }
    let user_size: u32 = sched::user_read_val(size_va)?;
    let mut ids = [0u64; crate::sec::lsm::MAX_LSMS];
    let count = crate::sec::lsm::list_ids_into(&mut ids);
    let needed = count * core::mem::size_of::<u64>();
    let needed_u32 = needed as u32;
    if (user_size as usize) < needed {
        sched::user_write_val(size_va, &needed_u32)?;
        return Err(crate::errno::E2BIG);
    }
    if needed > 0 {
        if ids_va == 0 {
            return Err(crate::errno::EFAULT);
        }
        let mut raw = [0u8; crate::sec::lsm::MAX_LSMS * 8];
        for i in 0..count {
            raw[i * 8..(i + 1) * 8].copy_from_slice(&ids[i].to_le_bytes());
        }
        sched::user_write(ids_va, &raw[..needed])?;
    }
    sched::user_write_val(size_va, &needed_u32)?;
    Ok(count as u64)
}

/// `lsm_get_self_attr(2)` (#459, Linux 6.8+ UAPI):
/// Serializes one or more `struct lsm_ctx { id: u64, flags: u64, len: u64, ctx_len: u64, ctx[] }`
/// entries (8-byte aligned) into `ctx_va`, updating `*size_va`, and returning entry count.
#[inline(never)]
pub fn sys_lsm_get_self_attr(
    attr: u64,
    ctx_va: u64,
    size_va: u64,
    flags: u64,
) -> KResult<u64> {
    use crate::sec::lsm;
    if size_va == 0 {
        return Err(EINVAL);
    }
    if flags & !(lsm::LSM_FLAG_SINGLE as u64) != 0 {
        return Err(EINVAL);
    }
    if !matches!(
        attr,
        lsm::LSM_ATTR_CURRENT
            | lsm::LSM_ATTR_EXEC
            | lsm::LSM_ATTR_FSCREATE
            | lsm::LSM_ATTR_KEYCREATE
            | lsm::LSM_ATTR_PREV
            | lsm::LSM_ATTR_SOCKCREATE
    ) {
        return Err(crate::errno::EOPNOTSUPP);
    }
    let user_size: u32 = sched::user_read_val(size_va)?;
    let single_id = if (flags as u32 & lsm::LSM_FLAG_SINGLE) != 0 {
        if ctx_va == 0 || (user_size as usize) < 32 {
            return Err(EINVAL);
        }
        let id: u64 = sched::user_read_val(ctx_va)?;
        if !lsm::is_active_id(id) {
            return Err(EINVAL);
        }
        Some(id)
    } else {
        None
    };

    let sec_snap = {
        let task = sched::current_task();
        let g = task.lock();
        g.sec.clone()
    };
    let entries = lsm::collect_self_attrs(&sec_snap, attr, single_id);
    if entries.is_empty() {
        let zero: u32 = 0;
        sched::user_write_val(size_va, &zero)?;
        return Ok(0);
    }

    // Pre-size output buffer for contiguous 8-byte-aligned `struct lsm_ctx` array.
    let mut total_bytes = 0usize;
    for (_, val) in &entries {
        total_bytes += (32 + val.len() + 1 + 7) & !7;
    }
    let mut out = Vec::with_capacity(total_bytes);
    for (id, val) in &entries {
        let ctx_len = val.len() + 1; // include NUL terminator
        let total_len = (32 + ctx_len + 7) & !7;
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // flags
        out.extend_from_slice(&(total_len as u64).to_le_bytes());
        out.extend_from_slice(&(ctx_len as u64).to_le_bytes());
        out.extend_from_slice(val.as_bytes());
        out.push(0u8);
        while out.len() % 8 != 0 {
            out.push(0u8);
        }
    }

    let needed_u32 = out.len() as u32;
    if (user_size as usize) < out.len() {
        sched::user_write_val(size_va, &needed_u32)?;
        return Err(crate::errno::E2BIG);
    }
    if ctx_va == 0 {
        return Err(crate::errno::EFAULT);
    }
    sched::user_write(ctx_va, &out)?;
    sched::user_write_val(size_va, &needed_u32)?;
    Ok(entries.len() as u64)
}

/// `lsm_set_self_attr(2)` (#460, Linux 6.8+ UAPI):
/// Monotonic security posture: denies runtime weakening of LSM labels (`EOPNOTSUPP`).
#[inline(never)]
pub fn sys_lsm_set_self_attr(
    _attr: u64,
    _ctx_va: u64,
    _size: u64,
    flags: u64,
) -> KResult<u64> {
    if flags & !(crate::sec::lsm::LSM_FLAG_SINGLE as u64) != 0 {
        return Err(EINVAL);
    }
    crate::sec::lsm::set_self_attr_denied()?;
    Ok(0)
}
