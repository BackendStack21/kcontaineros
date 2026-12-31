//! Memory management syscalls: `brk`, `mmap`, `munmap`, `mprotect`, `madvise`, `swapon`/`swapoff`.

use crate::errno::{KResult, EACCES, EBADF, EINVAL, EPERM};
use crate::mm::vma::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PROT_EXEC, PROT_VALID_MASK, PROT_WRITE,
};
use crate::proc::sched;
use crate::proc::task::RLIMIT_AS;
use crate::vfs::types::{landlock_access, MS_NOEXEC, O_ACCMODE, O_PATH, O_RDONLY, O_RDWR};

#[inline(never)]
pub fn sys_brk(new_brk: u64) -> KResult<i64> {
    let (mm_arc, rlim_as) = {
        let cur = sched::current_task();
        let t = cur.lock();
        (t.mm.clone(), t.rlimits[RLIMIT_AS].rlim_cur)
    };
    let res = mm_arc.lock().set_brk(new_brk, rlim_as);
    Ok(res as i64)
}

#[inline(never)]
pub fn sys_mmap(
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: i64,
    offset: u64,
) -> KResult<i64> {
    if (prot & !(PROT_VALID_MASK as u64)) != 0 {
        return Err(EINVAL);
    }
    let prot = prot as u32;
    let flags = flags as u32;

    let share_bits = flags & (MAP_PRIVATE | MAP_SHARED);
    if share_bits == 0 || share_bits == (MAP_PRIVATE | MAP_SHARED) {
        return Err(EINVAL);
    }
    if (offset & 0xfff) != 0 {
        return Err(EINVAL);
    }

    let (mm_arc, rlim_as, sec) = {
        let cur = sched::current_task();
        let t = cur.lock();
        (t.mm.clone(), t.rlimits[RLIMIT_AS].rlim_cur, t.sec.clone())
    };

    let (backing, may_write, may_exec) = if (flags & MAP_ANONYMOUS) != 0 {
        (None, true, false)
    } else {
        if fd < 0 {
            return Err(EBADF);
        }
        let open_file = {
            let cur = sched::current_task();
            let t = cur.lock();
            t.fds.get(fd as i32)?
        };
        let fflags = open_file.get_flags();
        if (fflags & O_PATH) != 0 {
            return Err(EBADF);
        }
        // Require explicit readable open mode (rejects O_WRONLY and invalid O_ACCMODE == 3).
        let acc = fflags & O_ACCMODE;
        if acc != O_RDONLY && acc != O_RDWR {
            return Err(EACCES);
        }
        let mut may_write = if (flags & MAP_SHARED) != 0 {
            acc == O_RDWR
        } else {
            true
        };
        if (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 && !may_write {
            return Err(EACCES);
        }

        // Enforce mount-level MS_NOEXEC and stacked LSM / Landlock EXECUTE on file-backed mappings.
        let mut may_exec = false;
        if let Some(ref dentry) = open_file.dentry {
            let mount_noexec = (dentry.mount_flags() & MS_NOEXEC) != 0;
            if mount_noexec {
                if (prot & PROT_EXEC) != 0 {
                    return Err(EACCES);
                }
            } else {
                let st = dentry.inode().stat()?;
                let mut anc = crate::vfs::types::AncestorChain::new();
                dentry.fill_ancestry(&mut anc);
                if (prot & PROT_EXEC) != 0 {
                    crate::sec::lsm::hook_file_access(
                        &sec,
                        anc.as_slice(),
                        st.mode,
                        landlock_access::EXECUTE,
                    )?;
                    may_exec = true;
                } else {
                    may_exec = crate::sec::lsm::hook_file_access(
                        &sec,
                        anc.as_slice(),
                        st.mode,
                        landlock_access::EXECUTE,
                    )
                    .is_ok();
                }
            }
        } else if (prot & PROT_EXEC) != 0 {
            return Err(EACCES);
        }

        let target = open_file.ops.mmap_phys(offset as usize, len as usize, prot)?;
        if target.noexec {
            may_exec = false;
        }
        // Hardware/device mappings map physical memory directly without COW:
        // never grant write access (now or via later mprotect) unless fd was opened O_RDWR.
        if matches!(target.backing, crate::vfs::types::MmapBacking::Device { .. }) {
            may_write = acc == O_RDWR;
            may_exec = false;
            if (prot & PROT_WRITE) != 0 && !may_write {
                return Err(EACCES);
            }
        }
        (Some(target), may_write, may_exec)
    };

    let mapped = mm_arc.lock().mmap(
        addr,
        len as usize,
        prot,
        flags & (MAP_SHARED | MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS),
        backing,
        may_write,
        may_exec,
        rlim_as,
        &sec,
    )?;
    Ok(mapped as i64)
}

#[inline(never)]
pub fn sys_munmap(addr: u64, len: u64) -> KResult<i64> {
    let cur = sched::current_task();
    let mm_arc = cur.lock().mm.clone();
    mm_arc.lock().munmap(addr, len as usize)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_mprotect(addr: u64, len: u64, prot: u64) -> KResult<i64> {
    if (prot & !(PROT_VALID_MASK as u64)) != 0 {
        return Err(EINVAL);
    }
    let (mm_arc, sec) = {
        let cur = sched::current_task();
        let t = cur.lock();
        (t.mm.clone(), t.sec.clone())
    };
    mm_arc.lock().mprotect(addr, len as usize, prot as u32, &sec)?;
    Ok(0)
}

pub fn sys_madvise(_addr: u64, _len: u64, _advice: u64) -> KResult<i64> {
    // Advisory no-op.
    Ok(0)
}

/// Ephemeral RAM-only privacy invariant: swap is permanently disabled via Lockdown LSM.
pub fn sys_swapon(_path: u64, _flags: u64) -> KResult<i64> {
    let sec = {
        let cur = sched::current_task();
        let s = cur.lock().sec.clone();
        s
    };
    crate::sec::lsm::hook_locked_down(&sec, crate::sec::lsm::LockdownReason::Swap)?;
    Err(EPERM)
}

pub fn sys_swapoff(_path: u64) -> KResult<i64> {
    let sec = {
        let cur = sched::current_task();
        let s = cur.lock().sec.clone();
        s
    };
    crate::sec::lsm::hook_locked_down(&sec, crate::sec::lsm::LockdownReason::Swap)?;
    Err(EPERM)
}
