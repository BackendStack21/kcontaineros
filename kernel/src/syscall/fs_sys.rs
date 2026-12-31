//! Linux AArch64 VFS, I/O, pipe, `memfd_create`, `AF_UNIX`, and `AF_INET` socket syscalls.
//!
//! Deadlock discipline: never hold `current_task().lock()` across `sched::user_*`
//! memory copy helpers or blocking `FileOps` calls.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::errno::{
    KResult, EACCES, EADDRINUSE, EAFNOSUPPORT, EAGAIN, EBADF, EBUSY, ECONNREFUSED, EEXIST, EFAULT,
    EINTR, EINVAL, EISDIR, ELOOP, ENOENT, ENOMEM, ENOTCONN, ENOTDIR, ENOTSOCK, EOPNOTSUPP, EPERM,
    EPIPE, ERANGE, EROFS, ESPIPE,
};
use crate::fs::{devtmpfs, procfs, sysfs, tmpfs};
use crate::net::socket::{self as inet_sock, Ipv4AddrPort, SOCK_RAW};
use crate::proc::sched;
use crate::proc::task::{Task, RLIMIT_NOFILE};
use crate::sec::cap::{CAP_CHOWN, CAP_FOWNER, CAP_NET_RAW, CAP_SYS_ADMIN};
use crate::sec::SecurityContext;
use crate::sync::zero_slice_volatile;
use crate::vfs::check_dac;
use crate::vfs::fd::{self, OpenFile};
use crate::vfs::path::{self, Dentry};
use crate::vfs::pipe;
use crate::vfs::types::{
    landlock_access, AncestorChain, FileOps, Filesystem, LinuxStat, Stat, MS_NOEXEC, MS_RDONLY,
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_PATH,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, POLLNVAL, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK,
    S_IFMT, S_IFREG, S_IFSOCK, S_ISVTX,
};
use crate::vfs::unix_sock::{self, BindKey, UnixSocket, SOCK_CLOEXEC, SOCK_NONBLOCK};

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_REMOVEDIR: u32 = 0x200;
const AT_EMPTY_PATH: u32 = 0x1000;

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const FD_CLOEXEC: u64 = 1;

const SEEK_SET: u32 = 0;
const SEEK_CUR: u32 = 1;
const SEEK_END: u32 = 2;

const MSG_NOSIGNAL: u64 = 0x4000;

const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;
const UMOUNT_NOFOLLOW: u64 = 8;
const KNOWN_UMOUNT_FLAGS: u64 = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;

const MAX_IO_CHUNK: usize = 64 * 1024;
const SMALL_IO_BUF: usize = 512;
const LARGE_IO_CHUNK: usize = 4096;

#[inline]
fn try_zero_vec(len: usize) -> KResult<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    v.resize(len, 0);
    Ok(v)
}

#[inline(never)]
fn lsm_check_dentry(sec: &SecurityContext, dentry: &Dentry, mode: u32, req: u64) -> KResult<()> {
    let mut anc = AncestorChain::new();
    dentry.fill_ancestry(&mut anc);
    crate::sec::lsm::hook_file_access(sec, anc.as_slice(), mode, req)
}

#[inline(never)]
fn lsm_check_refer(sec: &SecurityContext, src_parent: &Dentry, dst_parent: &Dentry) -> KResult<()> {
    let mut src_anc = AncestorChain::new();
    src_parent.fill_ancestry(&mut src_anc);
    let mut dst_anc = AncestorChain::new();
    dst_parent.fill_ancestry(&mut dst_anc);
    crate::sec::lsm::hook_path_refer(sec, src_anc.as_slice(), dst_anc.as_slice())
}

#[inline]
fn nofile_limit(t: &Task) -> usize {
    let cur = t.rlimits[RLIMIT_NOFILE].rlim_cur;
    cur.min(fd::MAX_FDS as u64) as usize
}

#[inline]
fn raise_sigpipe_on_epipe<T>(res: KResult<T>, nosignal: bool) -> KResult<T> {
    if !nosignal && matches!(res, Err(e) if e == EPIPE) {
        let _ = crate::proc::signal::send_signal(
            sched::current_pid(),
            crate::proc::signal::SIGPIPE,
        );
    }
    res
}

#[inline]
fn is_empty_user_path(path_va: u64) -> KResult<bool> {
    let mut b = [0u8; 1];
    sched::user_read(path_va, &mut b)?;
    Ok(b[0] == 0)
}

fn task_fs_ctx(dirfd: i32) -> KResult<(Arc<Dentry>, Arc<Dentry>, SecurityContext, u32)> {
    let task = sched::current_task();
    let g = task.lock();
    let base = if dirfd == AT_FDCWD {
        g.cwd.clone()
    } else {
        let f = g.fds.get(dirfd)?;
        f.dentry.clone().ok_or(ENOTDIR)?
    };
    Ok((base, g.root.clone(), g.sec.clone(), g.umask))
}

fn task_sec() -> SecurityContext {
    let task = sched::current_task();
    let g = task.lock();
    g.sec.clone()
}

fn check_sticky(sec: &SecurityContext, parent_st: &Stat, child_st: &Stat) -> KResult<()> {
    if (parent_st.mode & S_ISVTX) != 0
        && !sec.has_cap(CAP_FOWNER)
        && sec.euid != parent_st.uid
        && sec.euid != child_st.uid
    {
        return Err(EPERM);
    }
    Ok(())
}

fn major_minor(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) as u32;
    let minor = ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32;
    (major, minor)
}

fn fill_statx(st: &Stat, buf: &mut [u8; 256]) {
    buf.fill(0);
    let put_u16 = |b: &mut [u8], off: usize, v: u16| {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    let put_u32 = |b: &mut [u8], off: usize, v: u32| {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let put_u64 = |b: &mut [u8], off: usize, v: u64| {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };
    let put_i64 = |b: &mut [u8], off: usize, v: i64| {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };

    put_u32(buf, 0, 0x07ff); // stx_mask: STATX_BASIC_STATS
    put_u32(
        buf,
        4,
        if st.blksize > 0 { st.blksize as u32 } else { 4096 },
    );
    put_u32(buf, 16, st.nlink);
    put_u32(buf, 20, st.uid);
    put_u32(buf, 24, st.gid);
    put_u16(buf, 28, st.mode as u16);
    put_u64(buf, 32, st.ino);
    put_u64(buf, 40, st.size.max(0) as u64);
    put_u64(buf, 48, st.blocks.max(0) as u64);
    // atime @ 64, ctime @ 96, mtime @ 112
    put_i64(buf, 64, st.atime_sec);
    put_u32(buf, 72, st.atime_nsec as u32);
    put_i64(buf, 96, st.ctime_sec);
    put_u32(buf, 104, st.ctime_nsec as u32);
    put_i64(buf, 112, st.mtime_sec);
    put_u32(buf, 120, st.mtime_nsec as u32);
    let (rmaj, rmin) = major_minor(st.rdev);
    put_u32(buf, 128, rmaj);
    put_u32(buf, 132, rmin);
    let (dmaj, dmin) = major_minor(st.dev);
    put_u32(buf, 136, dmaj);
    put_u32(buf, 140, dmin);
}

#[inline(never)]
fn io_read_to_user(
    file: &OpenFile,
    off: usize,
    buf_va: u64,
    to_read: usize,
    flags: u32,
) -> KResult<usize> {
    if to_read == 0 {
        return Ok(0);
    }
    if to_read <= SMALL_IO_BUF {
        let mut sbuf = [0u8; SMALL_IO_BUF];
        let n = file.ops.read(off, &mut sbuf[..to_read], flags)?;
        let wres = if n > 0 {
            sched::user_write(buf_va, &sbuf[..n])
        } else {
            Ok(())
        };
        zero_slice_volatile(&mut sbuf[..n]);
        wres?;
        return Ok(n);
    }

    let is_stream = file.ops.is_stream();
    // Heap `kbuf` is scrubbed automatically by `KernelHeap::dealloc` on drop.
    let mut kbuf = try_zero_vec(to_read.min(LARGE_IO_CHUNK))?;
    let mut total = 0usize;
    while total < to_read {
        let want = (to_read - total).min(kbuf.len());
        let chunk_flags = if is_stream && total > 0 {
            flags | O_NONBLOCK
        } else {
            flags
        };
        let read_off = if is_stream { 0 } else { off + total };
        let n = match file.ops.read(read_off, &mut kbuf[..want], chunk_flags) {
            Ok(n) => n,
            Err(e) if total > 0 && (e == EAGAIN || e == EINTR) => break,
            Err(_) if total > 0 => return Ok(total),
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        if let Err(e) = sched::user_write(buf_va + total as u64, &kbuf[..n]) {
            return if total > 0 { Ok(total) } else { Err(e) };
        }
        total += n;
        if n < want {
            break;
        }
    }
    Ok(total)
}

#[inline(never)]
fn io_write_from_user(
    file: &OpenFile,
    off: usize,
    buf_va: u64,
    to_write: usize,
    flags: u32,
) -> KResult<usize> {
    if to_write == 0 {
        return Ok(0);
    }
    if to_write <= SMALL_IO_BUF {
        let mut sbuf = [0u8; SMALL_IO_BUF];
        if let Err(e) = sched::user_read(buf_va, &mut sbuf[..to_write]) {
            zero_slice_volatile(&mut sbuf[..to_write]);
            return Err(e);
        }
        let res = file.ops.write(off, &sbuf[..to_write], flags);
        zero_slice_volatile(&mut sbuf[..to_write]);
        return res;
    }

    let is_stream = file.ops.is_stream();
    // Heap `kbuf` is scrubbed automatically by `KernelHeap::dealloc` on drop.
    let mut kbuf = try_zero_vec(to_write.min(LARGE_IO_CHUNK))?;
    let mut total = 0usize;
    while total < to_write {
        let want = (to_write - total).min(kbuf.len());
        if let Err(e) = sched::user_read(buf_va + total as u64, &mut kbuf[..want]) {
            return if total > 0 { Ok(total) } else { Err(e) };
        }
        let write_off = if is_stream { 0 } else { off + total };
        let n = match file.ops.write(write_off, &kbuf[..want], flags) {
            Ok(n) => n,
            Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
        };
        if n == 0 {
            break;
        }
        total += n;
        if n < want {
            break;
        }
    }
    Ok(total)
}

// ----------------------------------------------------------------- Basic fd & path syscalls

#[inline(never)]
pub fn sys_getcwd(buf_va: u64, size: u64) -> KResult<u64> {
    if buf_va == 0 || size == 0 {
        return Err(EINVAL);
    }
    let cwd = {
        let task = sched::current_task();
        let g = task.lock();
        g.cwd.clone()
    };
    let mut path_str = cwd.full_path();
    let needed = path_str.len() + 1;
    if needed > size as usize {
        return Err(ERANGE);
    }
    path_str.push('\0');
    sched::user_write(buf_va, path_str.as_bytes())?;
    Ok(needed as u64)
}

#[inline(never)]
pub fn sys_dup(oldfd: u64) -> KResult<u64> {
    let task = sched::current_task();
    let mut g = task.lock();
    let limit = nofile_limit(&g);
    Ok(g.fds.dup_with_limit(oldfd as i32, limit)? as u64)
}

#[inline(never)]
pub fn sys_dup3(oldfd: u64, newfd: u64, flags: u64) -> KResult<u64> {
    let (pid, new_fd, replaced) = {
        let task = sched::current_task();
        let mut g = task.lock();
        let pid = g.pid;
        let limit = nofile_limit(&g);
        let (new_fd, replaced) =
            g.fds
                .dup3_with_limit(oldfd as i32, newfd as i32, flags as u32, limit)?;
        (pid, new_fd, replaced)
    };
    if let Some(old_file) = replaced {
        fd::release_file(pid, old_file);
    }
    Ok(new_fd as u64)
}

#[inline(never)]
pub fn sys_fcntl(fd_num: u64, cmd: u64, arg: u64) -> KResult<u64> {
    let fd_num = fd_num as i32;
    let task = sched::current_task();
    let mut g = task.lock();
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let f = g.fds.get(fd_num)?;
            let limit = nofile_limit(&g);
            let min_fd = arg as i32;
            if min_fd < 0 || (min_fd as usize) >= limit || arg >= limit as u64 {
                return Err(EINVAL);
            }
            Ok(g.fds.alloc_from_with_limit(
                min_fd as usize,
                f,
                cmd == F_DUPFD_CLOEXEC,
                limit,
            )? as u64)
        }
        F_GETFD => Ok(if g.fds.get_cloexec(fd_num)? { FD_CLOEXEC } else { 0 }),
        F_SETFD => {
            g.fds.set_cloexec(fd_num, (arg & FD_CLOEXEC) != 0)?;
            Ok(0)
        }
        F_GETFL => {
            let f = g.fds.get(fd_num)?;
            Ok(f.get_flags() as u64)
        }
        F_SETFL => {
            let f = g.fds.get(fd_num)?;
            let old = f.get_flags();
            if (old & O_PATH) != 0 {
                return Err(EBADF);
            }
            let settable = O_APPEND | O_NONBLOCK;
            f.set_flags((old & !settable) | ((arg as u32) & settable));
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

#[inline(never)]
pub fn sys_ioctl(fd_num: u64, req: u64, arg: u64) -> KResult<u64> {
    let (file, sec, pid) = {
        let task = sched::current_task();
        let g = task.lock();
        (g.fds.get(fd_num as i32)?, g.sec.clone(), g.pid)
    };
    if (file.get_flags() & O_PATH) != 0 {
        return Err(EBADF);
    }
    if file.ops.is_device() {
        if let Some(ref d) = file.dentry {
            let st = d.inode().stat()?;
            lsm_check_dentry(&sec, d, st.mode, landlock_access::IOCTL_DEV)?;
        }
    }
    file.ops.ioctl(req, arg, pid)
}

#[inline(never)]
pub fn sys_openat(dirfd: u64, path_va: u64, flags: u64, mode: u64) -> KResult<u64> {
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let flags = flags as u32;
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) == 0 && acc > O_RDWR {
        return Err(EINVAL);
    }
    let (base, root, sec, umask) = task_fs_ctx(dirfd as i32)?;

    let want_read = (flags & O_PATH) == 0 && (acc == O_RDONLY || acc == O_RDWR);
    let want_write = (flags & O_PATH) == 0 && (acc == O_WRONLY || acc == O_RDWR);
    let follow_last = (flags & O_NOFOLLOW) == 0;

    let last_comp = path_str.rsplit('/').next().unwrap_or("");
    let can_create_direct = (flags & O_CREAT) != 0
        && (flags & O_PATH) == 0
        && !path_str.ends_with('/')
        && !last_comp.is_empty()
        && last_comp != "."
        && last_comp != "..";

    let mut created = false;
    let (dentry, st) = if can_create_direct {
        // Resolve parent ONCE to avoid a double path walk on O_CREAT.
        let (parent, pst, name) = path::resolve_parent_stat(&base, &root, &path_str, false, &sec)?;
        match parent.inode().lookup(&name) {
            Ok(child_inode) => {
                if (flags & O_EXCL) != 0 {
                    return Err(EEXIST);
                }
                let child_st = child_inode.stat()?;
                if (child_st.mode & S_IFMT) == S_IFLNK {
                    if !follow_last {
                        return Err(ELOOP);
                    }
                    let target = child_inode.readlink()?;
                    path::resolve_path_stat(&parent, &root, &target, true, &sec)?
                } else {
                    let (eff_inode, eff_flags, eff_st) = if (child_st.mode & S_IFMT) == S_IFDIR {
                        if let Some((mounted_fs, mflags)) = path::lookup_mount(child_inode.id()) {
                            let root_ino = mounted_fs.root();
                            let root_st = root_ino.stat()?;
                            (root_ino, mflags, root_st)
                        } else {
                            (child_inode, parent.mount_flags(), child_st)
                        }
                    } else {
                        (child_inode, parent.mount_flags(), child_st)
                    };
                    (Dentry::new_child(parent, name, eff_inode, eff_flags), eff_st)
                }
            }
            Err(ENOENT) => {
                if (parent.mount_flags() & MS_RDONLY) != 0 {
                    return Err(EROFS);
                }
                check_dac(&sec, &pst, false, true, true)?;
                lsm_check_dentry(&sec, &parent, pst.mode, landlock_access::MAKE_REG)?;
                let create_mode = (mode as u32) & !umask & 0o0777;
                let child = parent
                    .inode()
                    .create(&name, create_mode, sec.euid, sec.egid)?;
                let cst = child.stat()?;
                created = true;
                let mflags = parent.mount_flags();
                (Dentry::new_child(parent, name, child, mflags), cst)
            }
            Err(e) => return Err(e),
        }
    } else {
        match path::resolve_path_stat(&base, &root, &path_str, follow_last, &sec) {
            Ok((d, st)) => {
                if (flags & O_CREAT) != 0 && (flags & O_EXCL) != 0 {
                    return Err(EEXIST);
                }
                if (st.mode & S_IFMT) == S_IFLNK
                    && (flags & O_NOFOLLOW) != 0
                    && (flags & O_PATH) == 0
                {
                    return Err(ELOOP);
                }
                (d, st)
            }
            Err(ENOENT) if (flags & O_CREAT) != 0 && (flags & O_PATH) == 0 => {
                if path_str.ends_with('/') {
                    return Err(EISDIR);
                }
                return Err(ENOENT);
            }
            Err(e) => return Err(e),
        }
    };

    let inode = dentry.inode();
    let is_dir = (st.mode & S_IFMT) == S_IFDIR;

    if (flags & O_DIRECTORY) != 0 && !is_dir {
        return Err(ENOTDIR);
    }
    if want_write && is_dir {
        return Err(EISDIR);
    }
    if (flags & O_PATH) == 0 {
        if want_write && (dentry.mount_flags() & MS_RDONLY) != 0 {
            return Err(EROFS);
        }
        if !created {
            check_dac(&sec, &st, want_read, want_write, false)?;
        }

        let mut ll_req = 0u64;
        if is_dir {
            if want_read {
                ll_req |= landlock_access::READ_DIR;
            }
        } else {
            if want_read {
                ll_req |= landlock_access::READ_FILE;
            }
            if want_write {
                ll_req |= landlock_access::WRITE_FILE;
            }
            if (flags & O_TRUNC) != 0 {
                ll_req |= landlock_access::TRUNCATE;
            }
        }
        if ll_req != 0 {
            lsm_check_dentry(&sec, &dentry, st.mode, ll_req)?;
        }
        if (flags & O_TRUNC) != 0 && want_write && (st.mode & S_IFMT) == S_IFREG {
            inode.truncate(0)?;
        }
    }

    let ops = if (flags & O_PATH) != 0 {
        // O_PATH descriptors never invoke device/file open side effects, only carry inode identity.
        Arc::new(PathOnlyFile { inode }) as Arc<dyn crate::vfs::types::FileOps>
    } else {
        inode.open(flags)?
    };

    let open_file = OpenFile::new(ops, flags, Some(dentry));
    let _keep = Arc::clone(&open_file);
    let fd_num = {
        let task = sched::current_task();
        let mut g = task.lock();
        let limit = nofile_limit(&g);
        g.fds
            .alloc_with_limit(open_file, (flags & O_CLOEXEC) != 0, limit)?
    };
    Ok(fd_num as u64)
}

struct PathOnlyFile {
    inode: Arc<dyn crate::vfs::types::Inode>,
}

impl crate::vfs::types::FileOps for PathOnlyFile {
    fn read(&self, _off: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Err(EBADF)
    }
    fn write(&self, _off: usize, _buf: &[u8], _flags: u32) -> KResult<usize> {
        Err(EBADF)
    }
    fn stat(&self) -> KResult<Stat> {
        self.inode.stat()
    }
    fn inode_id(&self) -> Option<crate::vfs::types::InodeId> {
        Some(self.inode.id())
    }
}

#[inline(never)]
pub fn sys_close(fd_num: u64) -> KResult<u64> {
    let (pid, closed) = {
        let task = sched::current_task();
        let mut g = task.lock();
        let pid = g.pid;
        let closed = g.fds.close(fd_num as i32)?;
        (pid, closed)
    };
    fd::release_file(pid, closed);
    Ok(0)
}

#[inline(never)]
pub fn sys_pipe2(fds_va: u64, flags: u64) -> KResult<u64> {
    let flags = flags as u32;
    if (flags & !(O_CLOEXEC | O_NONBLOCK)) != 0 {
        return Err(EINVAL);
    }
    let (r_ops, w_ops) = pipe::create_pipe();
    let cloexec = (flags & O_CLOEXEC) != 0;
    let r_file = OpenFile::new(r_ops, O_RDONLY | (flags & O_NONBLOCK), None);
    let w_file = OpenFile::new(w_ops, O_WRONLY | (flags & O_NONBLOCK), None);
    let _keep_r = Arc::clone(&r_file);
    let _keep_w = Arc::clone(&w_file);

    let (rfd, wfd) = {
        let task = sched::current_task();
        let mut g = task.lock();
        let pid = g.pid;
        let limit = nofile_limit(&g);
        let rfd = g.fds.alloc_with_limit(r_file, cloexec, limit)?;
        match g.fds.alloc_with_limit(w_file, cloexec, limit) {
            Ok(wfd) => (rfd, wfd),
            Err(e) => {
                let c0 = g.fds.close(rfd).ok();
                drop(g);
                if let Some(f) = c0 {
                    fd::release_file(pid, f);
                }
                return Err(e);
            }
        }
    };
    let pair = [rfd, wfd];
    if let Err(e) = sched::user_write_val(fds_va, &pair) {
        let (pid, c0, c1) = {
            let task = sched::current_task();
            let mut g = task.lock();
            let pid = g.pid;
            (pid, g.fds.close(rfd).ok(), g.fds.close(wfd).ok())
        };
        if let Some(f) = c0 {
            fd::release_file(pid, f);
        }
        if let Some(f) = c1 {
            fd::release_file(pid, f);
        }
        return Err(e);
    }
    Ok(0)
}

// ----------------------------------------------------------------- Read / Write / Seek / Dir

#[inline(never)]
pub fn sys_read(fd_num: u64, buf_va: u64, count: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_RDONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    let to_read = (count as usize).min(MAX_IO_CHUNK);
    if to_read == 0 {
        return Ok(0);
    }
    let off = file.get_offset();
    let n = io_read_to_user(&file, off, buf_va, to_read, flags)?;
    if n > 0 && !file.ops.is_stream() {
        file.set_offset(off + n);
    }
    Ok(n as u64)
}

#[inline(never)]
pub fn sys_write(fd_num: u64, buf_va: u64, count: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_WRONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    let to_write = (count as usize).min(MAX_IO_CHUNK);
    if to_write == 0 {
        return Ok(0);
    }
    let off = if (flags & O_APPEND) != 0 && !file.ops.is_stream() {
        file.ops.stat().map(|s| s.size.max(0) as usize).unwrap_or(0)
    } else {
        file.get_offset()
    };
    let n = raise_sigpipe_on_epipe(io_write_from_user(&file, off, buf_va, to_write, flags), false)?;
    if !file.ops.is_stream() {
        file.set_offset(off + n);
    }
    Ok(n as u64)
}

#[repr(C)]
#[derive(Copy, Clone)]
struct IoVec {
    base: u64,
    len: u64,
}

#[inline(never)]
pub fn sys_readv(fd_num: u64, iov_va: u64, iovcnt: u64) -> KResult<u64> {
    let cnt = iovcnt as usize;
    if cnt > 1024 {
        return Err(EINVAL);
    }
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_RDONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    if cnt == 0 {
        return Ok(0);
    }

    let is_stream = file.ops.is_stream();
    let mut off = if is_stream { 0 } else { file.get_offset() };
    let mut total = 0u64;
    let mut batch = [IoVec { base: 0, len: 0 }; 16];
    let mut idx = 0usize;

    'outer: while idx < cnt {
        let chunk_cnt = (cnt - idx).min(batch.len());
        let byte_off = (idx * core::mem::size_of::<IoVec>()) as u64;
        let chunk_va = match iov_va.checked_add(byte_off) {
            Some(va) => va,
            None => {
                if total > 0 {
                    break 'outer;
                }
                return Err(EFAULT);
            }
        };
        let byte_len = chunk_cnt * core::mem::size_of::<IoVec>();
        let raw = unsafe {
            core::slice::from_raw_parts_mut(batch.as_mut_ptr() as *mut u8, byte_len)
        };
        if let Err(e) = sched::user_read(chunk_va, raw) {
            if total > 0 {
                break 'outer;
            }
            return Err(e);
        }

        for iov in &batch[..chunk_cnt] {
            if iov.len == 0 {
                continue;
            }
            let to_read = (iov.len as usize).min(MAX_IO_CHUNK);
            let rflags = if is_stream && total > 0 {
                flags | O_NONBLOCK
            } else {
                flags
            };
            match io_read_to_user(&file, off, iov.base, to_read, rflags) {
                Ok(n) => {
                    total += n as u64;
                    if !is_stream {
                        off += n;
                    }
                    if (n as u64) < iov.len {
                        break 'outer;
                    }
                }
                Err(e) => {
                    if total > 0 {
                        break 'outer;
                    }
                    return Err(e);
                }
            }
        }
        idx += chunk_cnt;
    }

    if total > 0 && !is_stream {
        file.set_offset(off);
    }
    Ok(total)
}

#[inline(never)]
pub fn sys_writev(fd_num: u64, iov_va: u64, iovcnt: u64) -> KResult<u64> {
    let cnt = iovcnt as usize;
    if cnt > 1024 {
        return Err(EINVAL);
    }
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_WRONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    if cnt == 0 {
        return Ok(0);
    }

    let is_stream = file.ops.is_stream();
    let mut off = if (flags & O_APPEND) != 0 && !is_stream {
        file.ops.stat().map(|s| s.size.max(0) as usize).unwrap_or(0)
    } else if !is_stream {
        file.get_offset()
    } else {
        0
    };

    let mut total = 0u64;
    let mut sbuf = [0u8; SMALL_IO_BUF];
    let mut slen = 0usize;
    let mut batch = [IoVec { base: 0, len: 0 }; 16];
    let mut idx = 0usize;
    let mut pending_err: Option<crate::errno::Errno> = None;

    let flush_sbuf = |sbuf: &mut [u8; SMALL_IO_BUF],
                      slen: &mut usize,
                      off: &mut usize,
                      total: &mut u64|
     -> Result<bool, crate::errno::Errno> {
        let len = *slen;
        if len == 0 {
            return Ok(true);
        }
        let woff = if is_stream { 0 } else { *off };
        let res = file.ops.write(woff, &sbuf[..len], flags);
        zero_slice_volatile(&mut sbuf[..len]);
        *slen = 0;
        match res {
            Ok(n) => {
                *total += n as u64;
                if !is_stream {
                    *off += n;
                }
                Ok(n == len)
            }
            Err(e) => Err(e),
        }
    };

    'outer: while idx < cnt {
        let chunk_cnt = (cnt - idx).min(batch.len());
        let byte_off = (idx * core::mem::size_of::<IoVec>()) as u64;
        let chunk_va = match iov_va.checked_add(byte_off) {
            Some(va) => va,
            None => {
                pending_err = Some(EFAULT);
                break 'outer;
            }
        };
        let byte_len = chunk_cnt * core::mem::size_of::<IoVec>();
        let raw = unsafe {
            core::slice::from_raw_parts_mut(batch.as_mut_ptr() as *mut u8, byte_len)
        };
        if let Err(e) = sched::user_read(chunk_va, raw) {
            pending_err = Some(e);
            break 'outer;
        }

        for iov in &batch[..chunk_cnt] {
            if iov.len == 0 {
                continue;
            }
            let to_write = (iov.len as usize).min(MAX_IO_CHUNK);
            if to_write <= SMALL_IO_BUF {
                if to_write > SMALL_IO_BUF - slen {
                    match flush_sbuf(&mut sbuf, &mut slen, &mut off, &mut total) {
                        Ok(true) => {}
                        Ok(false) => break 'outer,
                        Err(e) => {
                            pending_err = Some(e);
                            break 'outer;
                        }
                    }
                }
                if let Err(e) = sched::user_read(iov.base, &mut sbuf[slen..slen + to_write]) {
                    zero_slice_volatile(&mut sbuf[slen..slen + to_write]);
                    pending_err = Some(e);
                    break 'outer;
                }
                slen += to_write;
                if (to_write as u64) < iov.len {
                    break 'outer;
                }
            } else {
                match flush_sbuf(&mut sbuf, &mut slen, &mut off, &mut total) {
                    Ok(true) => {}
                    Ok(false) => break 'outer,
                    Err(e) => {
                        pending_err = Some(e);
                        break 'outer;
                    }
                }
                let woff = if is_stream { 0 } else { off };
                match io_write_from_user(&file, woff, iov.base, to_write, flags) {
                    Ok(n) => {
                        total += n as u64;
                        if !is_stream {
                            off += n;
                        }
                        if (n as u64) < iov.len {
                            break 'outer;
                        }
                    }
                    Err(e) => {
                        pending_err = Some(e);
                        break 'outer;
                    }
                }
            }
        }
        idx += chunk_cnt;
    }

    if slen > 0 {
        if let Err(e) = flush_sbuf(&mut sbuf, &mut slen, &mut off, &mut total) {
            pending_err = Some(e);
        }
    }

    if total > 0 {
        if !is_stream {
            file.set_offset(off);
        }
        return Ok(total);
    }
    if let Some(e) = pending_err {
        return raise_sigpipe_on_epipe(Err(e), false);
    }
    Ok(0)
}

#[inline(never)]
pub fn sys_pread64(fd_num: u64, buf_va: u64, count: u64, offset: u64) -> KResult<u64> {
    let off = offset as i64;
    if off < 0 {
        return Err(EINVAL);
    }
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if file.ops.is_stream() {
        return Err(ESPIPE);
    }
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_RDONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    let to_read = (count as usize).min(MAX_IO_CHUNK);
    if to_read == 0 {
        return Ok(0);
    }
    let n = io_read_to_user(&file, off as usize, buf_va, to_read, flags)?;
    Ok(n as u64)
}

#[inline(never)]
pub fn sys_pwrite64(fd_num: u64, buf_va: u64, count: u64, offset: u64) -> KResult<u64> {
    let off = offset as i64;
    if off < 0 {
        return Err(EINVAL);
    }
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if file.ops.is_stream() {
        return Err(ESPIPE);
    }
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_WRONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    let to_write = (count as usize).min(MAX_IO_CHUNK);
    if to_write == 0 {
        return Ok(0);
    }
    let n = raise_sigpipe_on_epipe(
        io_write_from_user(&file, off as usize, buf_va, to_write, flags & !O_APPEND),
        false,
    )?;
    Ok(n as u64)
}

#[inline(never)]
pub fn sys_lseek(fd_num: u64, offset: u64, whence: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if (file.get_flags() & O_PATH) != 0 {
        return Err(EBADF);
    }
    if file.ops.is_stream() {
        return Err(ESPIPE);
    }
    let delta = offset as i64;
    let base: i64 = match whence as u32 {
        SEEK_SET => 0,
        SEEK_CUR => file.get_offset() as i64,
        SEEK_END => file.ops.stat()?.size,
        _ => return Err(EINVAL),
    };
    let next = base.checked_add(delta).ok_or(EINVAL)?;
    if next < 0 {
        return Err(EINVAL);
    }
    file.set_offset(next as usize);
    Ok(next as u64)
}

#[inline(never)]
pub fn sys_getdents64(fd_num: u64, dirp_va: u64, count: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_RDONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    if file.is_dir_eof() {
        return Ok(0);
    }
    let entries = file.ops.readdir()?;
    let start_idx = file.get_offset();
    if start_idx >= entries.len() {
        file.set_dir_eof(true);
        return Ok(0);
    }

    let max_bytes = (count as usize).min(MAX_IO_CHUNK);
    let mut out = Vec::with_capacity(max_bytes.min(4096));
    let mut idx = start_idx;
    while idx < entries.len() {
        let e = &entries[idx];
        let name_bytes = e.name.as_bytes();
        let reclen = (19 + name_bytes.len() + 1 + 7) & !7;
        if out.len() + reclen > max_bytes {
            if out.is_empty() {
                return Err(EINVAL);
            }
            break;
        }
        let next_off = (idx + 1) as i64;
        out.extend_from_slice(&e.ino.to_le_bytes());
        out.extend_from_slice(&next_off.to_le_bytes());
        out.extend_from_slice(&(reclen as u16).to_le_bytes());
        out.push(e.dtype);
        out.extend_from_slice(name_bytes);
        out.push(0);
        let pad = reclen - (19 + name_bytes.len() + 1);
        out.resize(out.len() + pad, 0);
        idx += 1;
    }
    sched::user_write(dirp_va, &out)?;
    file.set_offset(idx);
    if idx >= entries.len() {
        file.set_dir_eof(true);
    }
    Ok(out.len() as u64)
}

// ----------------------------------------------------------------- Metadata & Directory Mutations

#[inline(never)]
pub fn sys_mkdirat(dirfd: u64, path_va: u64, mode: u64) -> KResult<u64> {
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, umask) = task_fs_ctx(dirfd as i32)?;
    if !path_str.is_empty() {
        let trimmed = path_str.trim_end_matches('/');
        let last = trimmed.rsplit('/').next().unwrap_or("");
        if last.is_empty() || last == "." || last == ".." {
            path::resolve_path_stat(&base, &root, &path_str, true, &sec)?;
            return Err(EEXIST);
        }
    }
    let (parent, pst, name) = path::resolve_parent_stat(&base, &root, &path_str, true, &sec)?;
    if (parent.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    check_dac(&sec, &pst, false, true, true)?;
    lsm_check_dentry(&sec, &parent, pst.mode, landlock_access::MAKE_DIR)?;
    let m = (mode as u32) & !umask & 0o1777;
    parent.inode().mkdir(&name, m, sec.euid, sec.egid)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_unlinkat(dirfd: u64, path_va: u64, flags: u64) -> KResult<u64> {
    let flags = flags as u32;
    if (flags & !AT_REMOVEDIR) != 0 {
        return Err(EINVAL);
    }
    let is_dir = (flags & AT_REMOVEDIR) != 0;
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
    let (parent, pst, name) = path::resolve_parent_stat(&base, &root, &path_str, is_dir, &sec)?;
    if (parent.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    check_dac(&sec, &pst, false, true, true)?;
    let req = if is_dir {
        landlock_access::REMOVE_DIR
    } else {
        landlock_access::REMOVE_FILE
    };
    lsm_check_dentry(&sec, &parent, pst.mode, req)?;
    let target = parent.inode().lookup(&name)?;
    let tst = target.stat()?;
    check_sticky(&sec, &pst, &tst)?;
    parent.inode().unlink(&name, is_dir)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_symlinkat(target_va: u64, newdirfd: u64, linkpath_va: u64) -> KResult<u64> {
    let target = sched::user_read_cstr(target_va, path::MAX_PATH_LEN)?;
    let linkpath = sched::user_read_cstr(linkpath_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(newdirfd as i32)?;
    let (parent, pst, name) = path::resolve_parent_stat(&base, &root, &linkpath, false, &sec)?;
    if (parent.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    check_dac(&sec, &pst, false, true, true)?;
    lsm_check_dentry(&sec, &parent, pst.mode, landlock_access::MAKE_SYM)?;
    parent.inode().symlink(&name, &target, sec.euid, sec.egid)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_linkat(
    olddirfd: u64,
    oldpath_va: u64,
    newdirfd: u64,
    newpath_va: u64,
    flags: u64,
) -> KResult<u64> {
    let oldpath = sched::user_read_cstr(oldpath_va, path::MAX_PATH_LEN)?;
    let newpath = sched::user_read_cstr(newpath_va, path::MAX_PATH_LEN)?;
    let follow = (flags as u32 & 0x400 /* AT_SYMLINK_FOLLOW */) != 0;
    let (old_base, root, sec, _) = task_fs_ctx(olddirfd as i32)?;
    let (new_base, _, _, _) = task_fs_ctx(newdirfd as i32)?;

    let (src_dentry, src_st) = path::resolve_path_stat(&old_base, &root, &oldpath, follow, &sec)?;
    // Enforce `fs.protected_hardlinks`: require CAP_FOWNER, ownership, or R+W DAC on a regular file.
    if !sec.has_cap(CAP_FOWNER) && sec.euid != src_st.uid {
        if (src_st.mode & S_IFMT) != S_IFREG
            || check_dac(&sec, &src_st, true, true, false).is_err()
        {
            return Err(EPERM);
        }
    }

    let (dst_parent, dpst, dst_name) =
        path::resolve_parent_stat(&new_base, &root, &newpath, false, &sec)?;
    if (dst_parent.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    check_dac(&sec, &dpst, false, true, true)?;
    let mk_req = match src_st.mode & S_IFMT {
        S_IFLNK => landlock_access::MAKE_SYM,
        S_IFSOCK => landlock_access::MAKE_SOCK,
        S_IFIFO => landlock_access::MAKE_FIFO,
        S_IFCHR => landlock_access::MAKE_CHAR,
        S_IFBLK => landlock_access::MAKE_BLOCK,
        _ => landlock_access::MAKE_REG,
    };
    lsm_check_dentry(&sec, &dst_parent, dpst.mode, mk_req)?;
    if let Some(src_parent) = src_dentry.parent() {
        lsm_check_refer(&sec, &src_parent, &dst_parent)?;
    }
    dst_parent.inode().link(&dst_name, &src_dentry.inode())?;
    Ok(0)
}

#[inline(never)]
pub fn sys_renameat2(
    olddirfd: u64,
    oldpath_va: u64,
    newdirfd: u64,
    newpath_va: u64,
    flags: u64,
) -> KResult<u64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    let oldpath = sched::user_read_cstr(oldpath_va, path::MAX_PATH_LEN)?;
    let newpath = sched::user_read_cstr(newpath_va, path::MAX_PATH_LEN)?;
    let (old_base, root, sec, _) = task_fs_ctx(olddirfd as i32)?;
    let (new_base, _, _, _) = task_fs_ctx(newdirfd as i32)?;

    let (src_parent, spst, src_name) =
        path::resolve_parent_stat(&old_base, &root, &oldpath, true, &sec)?;
    let (dst_parent, dpst, dst_name) =
        path::resolve_parent_stat(&new_base, &root, &newpath, true, &sec)?;
    if (src_parent.mount_flags() & MS_RDONLY) != 0 || (dst_parent.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }

    check_dac(&sec, &spst, false, true, true)?;
    check_dac(&sec, &dpst, false, true, true)?;

    let src_child = src_parent.inode().lookup(&src_name)?;
    let src_st = src_child.stat()?;
    check_sticky(&sec, &spst, &src_st)?;

    let is_dir = (src_st.mode & S_IFMT) == S_IFDIR;
    if (oldpath.ends_with('/') || newpath.ends_with('/')) && !is_dir {
        return Err(ENOTDIR);
    }

    // Walk the complete `parent` chain (no 64-entry truncation) to prevent cyclic directory trees.
    if dst_parent.is_descendant_of(src_child.id()) {
        return Err(EINVAL);
    }

    let rm_req = if is_dir {
        landlock_access::REMOVE_DIR
    } else {
        landlock_access::REMOVE_FILE
    };
    let mk_req = match src_st.mode & S_IFMT {
        S_IFDIR => landlock_access::MAKE_DIR,
        S_IFLNK => landlock_access::MAKE_SYM,
        S_IFSOCK => landlock_access::MAKE_SOCK,
        S_IFIFO => landlock_access::MAKE_FIFO,
        S_IFCHR => landlock_access::MAKE_CHAR,
        S_IFBLK => landlock_access::MAKE_BLOCK,
        _ => landlock_access::MAKE_REG,
    };
    lsm_check_dentry(&sec, &src_parent, spst.mode, rm_req)?;
    lsm_check_dentry(&sec, &dst_parent, dpst.mode, mk_req)?;

    // If destination entry already exists, enforce sticky bit and stacked LSM REMOVE_* on dst_parent.
    if let Ok(dst_child) = dst_parent.inode().lookup(&dst_name) {
        let dst_st = dst_child.stat()?;
        check_sticky(&sec, &dpst, &dst_st)?;
        let dst_rm_req = if (dst_st.mode & S_IFMT) == S_IFDIR {
            landlock_access::REMOVE_DIR
        } else {
            landlock_access::REMOVE_FILE
        };
        lsm_check_dentry(&sec, &dst_parent, dpst.mode, dst_rm_req)?;
    }

    if src_parent.inode_id() != dst_parent.inode_id() {
        lsm_check_refer(&sec, &src_parent, &dst_parent)?;
    }
    src_parent
        .inode()
        .rename(&src_name, &dst_parent.inode(), &dst_name)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_truncate(path_va: u64, length: u64) -> KResult<u64> {
    if (length as i64) < 0 {
        return Err(EINVAL);
    }
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(AT_FDCWD)?;
    let (dentry, st) = path::resolve_path_stat(&base, &root, &path_str, true, &sec)?;
    if (dentry.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    check_dac(&sec, &st, false, true, false)?;
    lsm_check_dentry(
        &sec,
        &dentry,
        st.mode,
        landlock_access::TRUNCATE | landlock_access::WRITE_FILE,
    )?;
    dentry.inode().truncate(length as usize)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_ftruncate(fd_num: u64, length: u64) -> KResult<u64> {
    if (length as i64) < 0 {
        return Err(EINVAL);
    }
    let (file, sec) = {
        let task = sched::current_task();
        let g = task.lock();
        (g.fds.get(fd_num as i32)?, g.sec.clone())
    };
    let flags = file.get_flags();
    let acc = flags & O_ACCMODE;
    if (flags & O_PATH) != 0 || (acc != O_WRONLY && acc != O_RDWR) {
        return Err(EBADF);
    }
    if let Some(ref d) = file.dentry {
        if (d.mount_flags() & MS_RDONLY) != 0 {
            return Err(EROFS);
        }
        let st = d.inode().stat()?;
        lsm_check_dentry(&sec, d, st.mode, landlock_access::TRUNCATE)?;
    }
    file.ops.truncate(length as usize)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_faccessat(dirfd: u64, path_va: u64, mode: u64, _flags: u64) -> KResult<u64> {
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
    let (dentry, st) = path::resolve_path_stat(&base, &root, &path_str, true, &sec)?;
    let m = mode as u32;
    let want_r = (m & 4) != 0;
    let want_w = (m & 2) != 0;
    let want_x = (m & 1) != 0;
    if want_w && (dentry.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    if want_x && (st.mode & S_IFMT) == S_IFREG && (dentry.mount_flags() & MS_NOEXEC) != 0 {
        return Err(EACCES);
    }
    check_dac(&sec, &st, want_r, want_w, want_x)?;
    if want_x && (st.mode & S_IFMT) == S_IFREG {
        lsm_check_dentry(&sec, &dentry, st.mode, landlock_access::EXECUTE)?;
    }
    Ok(0)
}

#[inline(never)]
pub fn sys_chdir(path_va: u64) -> KResult<u64> {
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(AT_FDCWD)?;
    let (dentry, st) = path::resolve_path_stat(&base, &root, &path_str, true, &sec)?;
    if (st.mode & S_IFMT) != S_IFDIR {
        return Err(ENOTDIR);
    }
    check_dac(&sec, &st, false, false, true)?;
    let task = sched::current_task();
    task.lock().cwd = dentry;
    Ok(0)
}

#[inline(never)]
pub fn sys_fchdir(fd_num: u64) -> KResult<u64> {
    let (file, sec) = {
        let task = sched::current_task();
        let g = task.lock();
        (g.fds.get(fd_num as i32)?, g.sec.clone())
    };
    let dentry = file.dentry.clone().ok_or(ENOTDIR)?;
    let st = dentry.inode().stat()?;
    if (st.mode & S_IFMT) != S_IFDIR {
        return Err(ENOTDIR);
    }
    check_dac(&sec, &st, false, false, true)?;
    let task = sched::current_task();
    task.lock().cwd = dentry;
    Ok(0)
}

#[inline(never)]
pub fn sys_fchmodat(dirfd: u64, path_va: u64, mode: u64, _flags: u64) -> KResult<u64> {
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
    let (dentry, st) = path::resolve_path_stat(&base, &root, &path_str, true, &sec)?;
    if (dentry.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    if sec.euid != st.uid && !sec.has_cap(CAP_FOWNER) {
        return Err(EPERM);
    }
    lsm_check_dentry(&sec, &dentry, st.mode, landlock_access::WRITE_FILE)?;
    dentry.inode().chmod(mode as u32)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_fchownat(
    dirfd: u64,
    path_va: u64,
    uid: u64,
    gid: u64,
    flags: u64,
) -> KResult<u64> {
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let follow = (flags as u32 & AT_SYMLINK_NOFOLLOW) == 0;
    let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
    let (dentry, st) = path::resolve_path_stat(&base, &root, &path_str, follow, &sec)?;
    if (dentry.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    let uid_val = uid as u32;
    let gid_val = gid as u32;
    let new_uid = if uid_val == u32::MAX { None } else { Some(uid_val) };
    let new_gid = if gid_val == u32::MAX { None } else { Some(gid_val) };
    if (new_uid.is_some() || new_gid.is_some()) && !sec.has_cap(CAP_CHOWN) {
        return Err(EPERM);
    }
    lsm_check_dentry(&sec, &dentry, st.mode, landlock_access::WRITE_FILE)?;
    dentry.inode().chown(new_uid, new_gid)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_readlinkat(dirfd: u64, path_va: u64, buf_va: u64, bufsiz: u64) -> KResult<u64> {
    if bufsiz == 0 {
        return Err(EINVAL);
    }
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
    let dentry = path::resolve_path(&base, &root, &path_str, false, &sec)?;
    let target = dentry.inode().readlink()?;
    let bytes = target.as_bytes();
    let n = bytes.len().min(bufsiz as usize);
    sched::user_write(buf_va, &bytes[..n])?;
    Ok(n as u64)
}

#[inline(never)]
pub fn sys_newfstatat(dirfd: u64, path_va: u64, statbuf_va: u64, flags: u64) -> KResult<u64> {
    let flags = flags as u32;
    let st = if (flags & AT_EMPTY_PATH) != 0 && is_empty_user_path(path_va)? {
        let file = {
            let task = sched::current_task();
            let g = task.lock();
            g.fds.get(dirfd as i32)?
        };
        file.ops.stat()?
    } else {
        let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
        let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
        let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
        let (_dentry, st) = path::resolve_path_stat(&base, &root, &path_str, follow, &sec)?;
        st
    };
    let linux_st: LinuxStat = st.into();
    sched::user_write_val(statbuf_va, &linux_st)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_fstat(fd_num: u64, statbuf_va: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let linux_st: LinuxStat = file.ops.stat()?.into();
    sched::user_write_val(statbuf_va, &linux_st)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_statx(
    dirfd: u64,
    path_va: u64,
    flags: u64,
    _mask: u64,
    statxbuf_va: u64,
) -> KResult<u64> {
    let flags = flags as u32;
    let st = if (flags & AT_EMPTY_PATH) != 0 && is_empty_user_path(path_va)? {
        let file = {
            let task = sched::current_task();
            let g = task.lock();
            g.fds.get(dirfd as i32)?
        };
        file.ops.stat()?
    } else {
        let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
        let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
        let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
        let (_dentry, st) = path::resolve_path_stat(&base, &root, &path_str, follow, &sec)?;
        st
    };
    let mut raw = [0u8; 256];
    fill_statx(&st, &mut raw);
    sched::user_write(statxbuf_va, &raw)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_utimensat(dirfd: u64, path_va: u64, _times_va: u64, flags: u64) -> KResult<u64> {
    let flags = flags as u32;
    if path_va == 0 {
        let (file, sec) = {
            let task = sched::current_task();
            let g = task.lock();
            (g.fds.get(dirfd as i32)?, g.sec.clone())
        };
        if (file.get_flags() & O_PATH) != 0 {
            return Err(EBADF);
        }
        if let Some(ref d) = file.dentry {
            if (d.mount_flags() & MS_RDONLY) != 0 {
                return Err(EROFS);
            }
            let st = d.inode().stat()?;
            if !sec.has_cap(CAP_FOWNER) && sec.euid != st.uid {
                check_dac(&sec, &st, false, true, false)?;
            }
            lsm_check_dentry(&sec, d, st.mode, landlock_access::WRITE_FILE)?;
            d.inode().set_times(None, None)?;
        }
        return Ok(0);
    }
    let path_str = sched::user_read_cstr(path_va, path::MAX_PATH_LEN)?;
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let (base, root, sec, _) = task_fs_ctx(dirfd as i32)?;
    let (dentry, st) = path::resolve_path_stat(&base, &root, &path_str, follow, &sec)?;
    if (dentry.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    if !sec.has_cap(CAP_FOWNER) && sec.euid != st.uid {
        check_dac(&sec, &st, false, true, false)?;
    }
    lsm_check_dentry(&sec, &dentry, st.mode, landlock_access::WRITE_FILE)?;
    dentry.inode().set_times(None, None)?;
    Ok(0)
}

pub fn sys_umask(mask: u64) -> KResult<u64> {
    let task = sched::current_task();
    let mut g = task.lock();
    let old = g.umask;
    g.umask = (mask as u32) & 0o0777;
    Ok(old as u64)
}

// ----------------------------------------------------------------- Mount / Umount / Ppoll / Memfd

#[inline(never)]
pub fn sys_mount(
    source_va: u64,
    target_va: u64,
    fstype_va: u64,
    mountflags: u64,
    _data_va: u64,
) -> KResult<u64> {
    let sec = task_sec();
    if !sec.has_cap(CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    let source = if source_va != 0 {
        sched::user_read_cstr(source_va, 256)?
    } else {
        String::from("none")
    };
    let target = sched::user_read_cstr(target_va, path::MAX_PATH_LEN)?;
    let fstype = sched::user_read_cstr(fstype_va, 64)?;
    let flags = mountflags as u32;

    let (base, root, sec, _) = task_fs_ctx(AT_FDCWD)?;
    let (mp, _mp_st) = path::resolve_path_stat(&base, &root, &target, true, &sec)?;
    if mp.inode_id() == root.inode_id() {
        return Err(EBUSY);
    }
    let fs: Arc<dyn Filesystem> = match fstype.as_str() {
        "tmpfs" => tmpfs::TmpFs::new(flags, 0o1777),
        "proc" => procfs::ProcFs::new(),
        "sysfs" => sysfs::SysFs::new(),
        "devtmpfs" => devtmpfs::DevTmpFs::new(),
        _ => return Err(EINVAL),
    };
    let eff_flags = flags | fs.mount_flags();
    path::mount_at(&mp, fs, &source, eff_flags, "")?;
    Ok(0)
}

#[inline(never)]
pub fn sys_umount2(target_va: u64, flags: u64) -> KResult<u64> {
    let sec = task_sec();
    if !sec.has_cap(CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    if (flags & !KNOWN_UMOUNT_FLAGS) != 0 {
        return Err(EINVAL);
    }
    let target = sched::user_read_cstr(target_va, path::MAX_PATH_LEN)?;
    let (base, root, sec, _) = task_fs_ctx(AT_FDCWD)?;
    let follow = (flags & UMOUNT_NOFOLLOW) == 0;
    let (mp, _st) = path::resolve_path_stat(&base, &root, &target, follow, &sec)?;
    path::umount_dentry(&mp)?;
    Ok(0)
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct PollFd {
    fd: i32,
    events: u16,
    revents: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[inline(never)]
pub fn sys_ppoll(
    fds_va: u64,
    nfds: u64,
    tmo_va: u64,
    _sigmask_va: u64,
    _sigsetsize: u64,
) -> KResult<u64> {
    let n = nfds as usize;
    if n > 256 {
        return Err(EINVAL);
    }
    let byte_len = n * core::mem::size_of::<PollFd>();
    let mut stack_pfds = [PollFd::default(); 16];
    let mut heap_pfds: Vec<PollFd> = Vec::new();
    let pfds: &mut [PollFd] = if n <= stack_pfds.len() {
        &mut stack_pfds[..n]
    } else {
        heap_pfds.try_reserve_exact(n).map_err(|_| ENOMEM)?;
        heap_pfds.resize(n, PollFd::default());
        &mut heap_pfds[..n]
    };
    if n > 0 {
        let raw_in =
            unsafe { core::slice::from_raw_parts_mut(pfds.as_mut_ptr() as *mut u8, byte_len) };
        sched::user_read(fds_va, raw_in)?;
    }

    let deadline_ns: Option<u64> = if tmo_va != 0 {
        let ts: Timespec = sched::user_read_val(tmo_va)?;
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            return Err(EINVAL);
        }
        let dur = (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64);
        Some(crate::arch::timer::monotonic_ns().saturating_add(dur))
    } else {
        None
    };

    const NONE_FILE: Option<Arc<OpenFile>> = None;
    let mut stack_files: [Option<Arc<OpenFile>>; 16] = [NONE_FILE; 16];
    let mut heap_files: Vec<Option<Arc<OpenFile>>> = Vec::new();
    let files: &mut [Option<Arc<OpenFile>>] = if n <= stack_files.len() {
        &mut stack_files[..n]
    } else {
        heap_files.try_reserve_exact(n).map_err(|_| ENOMEM)?;
        heap_files.resize_with(n, || None);
        &mut heap_files[..n]
    };

    let mut has_inet = false;
    if crate::sec::net_enabled() && n > 0 {
        let task = sched::current_task();
        let g = task.lock();
        for p in pfds.iter() {
            if p.fd >= 0 {
                if let Ok(f) = g.fds.get(p.fd) {
                    if inet_sock::is_inet_file(&f) {
                        has_inet = true;
                        break;
                    }
                }
            }
        }
    }

    loop {
        if crate::sec::net_enabled() && (has_inet || crate::net::has_rx_irq_pending()) {
            crate::net::poll();
        }
        let mut ready = 0u64;
        if n > 0 {
            // [R9-SEC-6]: Snapshot OpenFile handles under Task.lock(), then drop Task.lock()
            // BEFORE calling FileOps::poll_events() to prevent lock-order inversions.
            {
                let task = sched::current_task();
                let g = task.lock();
                for (p, slot) in pfds.iter().zip(files.iter_mut()) {
                    *slot = if p.fd >= 0 {
                        g.fds.get(p.fd).ok()
                    } else {
                        None
                    };
                }
            }
            for (p, slot) in pfds.iter_mut().zip(files.iter_mut()) {
                if p.fd < 0 {
                    p.revents = 0;
                    continue;
                }
                match slot.take() {
                    Some(f) => {
                        let ev = f.ops.poll_events();
                        p.revents = ev & (p.events | 0x0018 /* POLLERR|POLLHUP */);
                        if p.revents != 0 {
                            ready += 1;
                        }
                    }
                    None => {
                        p.revents = POLLNVAL;
                        ready += 1;
                    }
                }
            }
        }
        if ready > 0 {
            if n > 0 {
                let raw_out =
                    unsafe { core::slice::from_raw_parts(pfds.as_ptr() as *const u8, byte_len) };
                sched::user_write(fds_va, raw_out)?;
            }
            return Ok(ready);
        }
        if let Some(dl) = deadline_ns {
            if crate::arch::timer::monotonic_ns() >= dl {
                if n > 0 {
                    let raw_out = unsafe {
                        core::slice::from_raw_parts(pfds.as_ptr() as *const u8, byte_len)
                    };
                    sched::user_write(fds_va, raw_out)?;
                }
                return Ok(0);
            }
        }
        if sched::has_deliverable_signal() {
            return Err(EINTR);
        }
        sched::sleep_poll_tick(deadline_ns);
        if sched::has_deliverable_signal() {
            return Err(EINTR);
        }
    }
}

#[inline(never)]
pub fn sys_memfd_create(name_va: u64, flags: u64) -> KResult<u64> {
    let _name = sched::user_read_cstr(name_va, 249)?;
    // MFD_CLOEXEC = 1; always enforce MFD_NOEXEC_SEAL semantics.
    let cloexec = (flags & 1) != 0;
    let ops = tmpfs::MemfdFile::new();
    let open_file = OpenFile::new(ops, O_RDWR | if cloexec { O_CLOEXEC } else { 0 }, None);
    let _keep = Arc::clone(&open_file);
    let fd_num = {
        let task = sched::current_task();
        let mut g = task.lock();
        let limit = nofile_limit(&g);
        g.fds.alloc_with_limit(open_file, cloexec, limit)?
    };
    Ok(fd_num as u64)
}

// ----------------------------------------------------------------- AF_UNIX & AF_INET Socket Syscalls

enum UnixAddr {
    Abstract(String),
    Path(String),
}

fn read_sockaddr_un(addr_va: u64, addrlen: u64) -> KResult<UnixAddr> {
    let len_i32 = addrlen as i32;
    if len_i32 < 0 {
        return Err(EINVAL);
    }
    let len = len_i32 as usize;
    if addr_va == 0 || len < 2 || len > 110 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 110];
    sched::user_read(addr_va, &mut raw[..len])?;
    let family = u16::from_le_bytes([raw[0], raw[1]]) as u32;
    if family != unix_sock::AF_UNIX {
        return Err(EINVAL);
    }
    let path_bytes = &raw[2..len];
    if path_bytes.is_empty() {
        return Err(EINVAL);
    }
    // Abstract sockets begin with a leading NUL byte (`\0name`); literal `'@'` is a filesystem path.
    if path_bytes[0] == 0 {
        let rest = &path_bytes[1..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        if end == 0 {
            return Err(EINVAL);
        }
        let s = core::str::from_utf8(&rest[..end]).map_err(|_| EINVAL)?;
        return Ok(UnixAddr::Abstract(String::from(s)));
    }
    let end = path_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_bytes.len());
    if end == 0 {
        return Err(EINVAL);
    }
    let s = core::str::from_utf8(&path_bytes[..end]).map_err(|_| EINVAL)?;
    Ok(UnixAddr::Path(String::from(s)))
}

/// Safely read 16-byte Linux `struct sockaddr_in` from user space.
fn read_sockaddr_in(addr_va: u64, addrlen: u64) -> KResult<Ipv4AddrPort> {
    let len_i32 = addrlen as i32;
    if addr_va == 0 || len_i32 < 16 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 16];
    sched::user_read(addr_va, &mut raw)?;
    let family = u16::from_le_bytes([raw[0], raw[1]]) as u32;
    if family != crate::sec::AF_INET {
        return Err(EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = [raw[4], raw[5], raw[6], raw[7]];
    Ok(Ipv4AddrPort { ip, port })
}

/// Safely write 16-byte Linux `struct sockaddr_in` to user space (respecting caller's `*addrlen`).
fn write_sockaddr_in(addr_va: u64, addrlen_va: u64, addr: Ipv4AddrPort) -> KResult<()> {
    if addr_va == 0 {
        return Ok(());
    }
    if addrlen_va == 0 {
        return Err(EFAULT);
    }
    let user_len_i32: i32 = sched::user_read_val(addrlen_va)?;
    if user_len_i32 < 0 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&(crate::sec::AF_INET as u16).to_le_bytes());
    raw[2..4].copy_from_slice(&addr.port.to_be_bytes());
    raw[4..8].copy_from_slice(&addr.ip);
    let to_copy = (user_len_i32 as usize).min(16);
    if to_copy > 0 {
        sched::user_write(addr_va, &raw[..to_copy])?;
    }
    sched::user_write_val(addrlen_va, &16u32)?;
    Ok(())
}

fn write_sockaddr_un(addr_va: u64, addrlen_va: u64) -> KResult<()> {
    if addr_va == 0 {
        return Ok(());
    }
    if addrlen_va == 0 {
        return Err(EFAULT);
    }
    let user_len_i32: i32 = sched::user_read_val(addrlen_va)?;
    if user_len_i32 < 0 {
        return Err(EINVAL);
    }
    let fam = (unix_sock::AF_UNIX as u16).to_le_bytes();
    let to_copy = (user_len_i32 as usize).min(2);
    if to_copy > 0 {
        sched::user_write(addr_va, &fam[..to_copy])?;
    }
    sched::user_write_val(addrlen_va, &2u32)?;
    Ok(())
}

#[inline(never)]
pub fn sys_socket(domain: u64, sock_type: u64, protocol: u64) -> KResult<u64> {
    let sec = task_sec();
    let dom = domain as u32;
    let stype = sock_type as u32;
    if (stype & !(0xff | SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return Err(EINVAL);
    }
    crate::sec::check_socket_full(&sec, dom, stype, protocol as u32)?;
    let base_type = stype & 0xff;
    let nonblock = (stype & SOCK_NONBLOCK) != 0;
    let cloexec = (stype & SOCK_CLOEXEC) != 0;
    let flags = O_RDWR
        | if nonblock { O_NONBLOCK } else { 0 }
        | if cloexec { O_CLOEXEC } else { 0 };

    let sock: Arc<dyn FileOps> = match dom {
        crate::sec::AF_UNIX => UnixSocket::new(stype)? as Arc<dyn FileOps>,
        crate::sec::AF_INET => {
            if base_type == SOCK_RAW && !sec.has_cap(CAP_NET_RAW) {
                return Err(EPERM);
            }
            crate::net::create_inet_socket(stype, protocol as u32, nonblock)?
        }
        _ => return Err(EAFNOSUPPORT),
    };

    let open_file = OpenFile::new(sock, flags, None);
    let _keep = Arc::clone(&open_file);
    let fd_num = {
        let task = sched::current_task();
        let mut g = task.lock();
        let limit = nofile_limit(&g);
        g.fds.alloc_with_limit(open_file, cloexec, limit)?
    };
    Ok(fd_num as u64)
}

#[inline(never)]
pub fn sys_socketpair(domain: u64, sock_type: u64, protocol: u64, sv_va: u64) -> KResult<u64> {
    let sec = task_sec();
    let dom = domain as u32;
    let stype = sock_type as u32;
    if (stype & !(0xff | SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return Err(EINVAL);
    }
    crate::sec::check_socket_full(&sec, dom, stype, protocol as u32)?;
    if dom != crate::sec::AF_UNIX {
        return Err(EOPNOTSUPP);
    }
    let (a, b) = UnixSocket::new_pair(stype)?;
    let nonblock = (stype & SOCK_NONBLOCK) != 0;
    let cloexec = (stype & SOCK_CLOEXEC) != 0;
    let flags = O_RDWR
        | if nonblock { O_NONBLOCK } else { 0 }
        | if cloexec { O_CLOEXEC } else { 0 };
    let fa = OpenFile::new(a, flags, None);
    let fb = OpenFile::new(b, flags, None);
    let _keep_a = Arc::clone(&fa);
    let _keep_b = Arc::clone(&fb);
    let (fd0, fd1) = {
        let task = sched::current_task();
        let mut g = task.lock();
        let pid = g.pid;
        let limit = nofile_limit(&g);
        let fd0 = g.fds.alloc_with_limit(fa, cloexec, limit)?;
        match g.fds.alloc_with_limit(fb, cloexec, limit) {
            Ok(fd1) => (fd0, fd1),
            Err(e) => {
                let c0 = g.fds.close(fd0).ok();
                drop(g);
                if let Some(f) = c0 {
                    fd::release_file(pid, f);
                }
                return Err(e);
            }
        }
    };
    let pair = [fd0, fd1];
    if let Err(e) = sched::user_write_val(sv_va, &pair) {
        let (pid, c0, c1) = {
            let task = sched::current_task();
            let mut g = task.lock();
            let pid = g.pid;
            (pid, g.fds.close(fd0).ok(), g.fds.close(fd1).ok())
        };
        if let Some(f) = c0 {
            fd::release_file(pid, f);
        }
        if let Some(f) = c1 {
            fd::release_file(pid, f);
        }
        return Err(e);
    }
    Ok(0)
}

#[inline(never)]
pub fn sys_bind(fd_num: u64, addr_va: u64, addrlen: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if let Ok(inet) = inet_sock::from_file(&file) {
        let addr = read_sockaddr_in(addr_va, addrlen)?;
        let sec = task_sec();
        crate::sec::lsm::hook_socket_bind(&sec, crate::sec::AF_INET, addr.ip, addr.port)?;
        inet.bind(addr, &sec)?;
        return Ok(0);
    }
    let sock = unix_sock::from_file(&file)?;
    let addr = read_sockaddr_un(addr_va, addrlen)?;
    let path_str = match addr {
        UnixAddr::Abstract(name) => {
            let sec = task_sec();
            crate::sec::lsm::hook_socket_bind(&sec, unix_sock::AF_UNIX, [0; 4], 0)?;
            sock.bind(BindKey::Abstract(name))?;
            return Ok(0);
        }
        UnixAddr::Path(p) => p,
    };
    if !sock.is_unbound() {
        return Err(EINVAL);
    }

    let (base, root, sec, umask) = task_fs_ctx(AT_FDCWD)?;
    crate::sec::lsm::hook_socket_bind(&sec, unix_sock::AF_UNIX, [0; 4], 0)?;
    let (parent, pst, name) = path::resolve_parent_stat(&base, &root, &path_str, false, &sec)?;
    if (parent.mount_flags() & MS_RDONLY) != 0 {
        return Err(EROFS);
    }
    check_dac(&sec, &pst, false, true, true)?;
    lsm_check_dentry(&sec, &parent, pst.mode, landlock_access::MAKE_SOCK)?;

    let sock_mode = S_IFSOCK | (0o777 & !umask);
    let child = match parent.inode().create(&name, sock_mode, sec.euid, sec.egid) {
        Ok(c) => c,
        Err(EEXIST) => return Err(EADDRINUSE),
        Err(e) => return Err(e),
    };
    if let Err(e) = sock.bind(BindKey::Inode(child.id())) {
        let _ = parent.inode().unlink(&name, false);
        return Err(e);
    }
    Ok(0)
}

#[inline(never)]
pub fn sys_listen(fd_num: u64, backlog: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if let Ok(inet) = inet_sock::from_file(&file) {
        inet.listen(backlog as usize)?;
        return Ok(0);
    }
    let sock = unix_sock::from_file(&file)?;
    sock.listen(backlog as usize)?;
    Ok(0)
}

#[inline(never)]
pub fn sys_accept(fd_num: u64, addr_va: u64, addrlen_va: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let nonblock = (file.get_flags() & O_NONBLOCK) != 0;
    if let Ok(inet) = inet_sock::from_file(&file) {
        let (client, peer) = inet.accept(nonblock)?;
        if let Err(e) = write_sockaddr_in(addr_va, addrlen_va, peer) {
            drop(client);
            return Err(e);
        }
        let open_file = OpenFile::new(client, O_RDWR, None);
        let _keep = Arc::clone(&open_file);
        let new_fd = {
            let task = sched::current_task();
            let mut g = task.lock();
            let limit = nofile_limit(&g);
            g.fds.alloc_with_limit(open_file, false, limit)?
        };
        return Ok(new_fd as u64);
    }
    let sock = unix_sock::from_file(&file)?;
    let client = sock.accept(nonblock)?;
    if let Err(e) = write_sockaddr_un(addr_va, addrlen_va) {
        drop(client);
        return Err(e);
    }
    let open_file = OpenFile::new(client, O_RDWR, None);
    let _keep = Arc::clone(&open_file);
    let new_fd = {
        let task = sched::current_task();
        let mut g = task.lock();
        let limit = nofile_limit(&g);
        g.fds.alloc_with_limit(open_file, false, limit)?
    };
    Ok(new_fd as u64)
}

#[inline(never)]
pub fn sys_connect(fd_num: u64, addr_va: u64, addrlen: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if let Ok(inet) = inet_sock::from_file(&file) {
        let addr = read_sockaddr_in(addr_va, addrlen)?;
        let sec = task_sec();
        crate::sec::lsm::hook_socket_connect(&sec, crate::sec::AF_INET, addr.ip, addr.port)?;
        let nonblock = (file.get_flags() & O_NONBLOCK) != 0;
        inet.connect(addr, nonblock)?;
        return Ok(0);
    }
    let sock = unix_sock::from_file(&file)?;
    let addr = read_sockaddr_un(addr_va, addrlen)?;
    let path_str = match addr {
        UnixAddr::Abstract(name) => {
            let sec = task_sec();
            crate::sec::lsm::hook_socket_connect(&sec, unix_sock::AF_UNIX, [0; 4], 0)?;
            sock.connect(&BindKey::Abstract(name))?;
            return Ok(0);
        }
        UnixAddr::Path(p) => p,
    };

    let (base, root, sec, _) = task_fs_ctx(AT_FDCWD)?;
    crate::sec::lsm::hook_socket_connect(&sec, unix_sock::AF_UNIX, [0; 4], 0)?;
    let (dentry, st) = path::resolve_path_stat(&base, &root, &path_str, true, &sec)?;
    if (st.mode & S_IFMT) != S_IFSOCK {
        return Err(ECONNREFUSED);
    }
    check_dac(&sec, &st, false, true, false)?;
    lsm_check_dentry(&sec, &dentry, st.mode, landlock_access::WRITE_FILE)?;
    sock.connect(&BindKey::Inode(dentry.inode_id()))?;
    Ok(0)
}

#[inline(never)]
pub fn sys_getsockname(fd_num: u64, addr_va: u64, addrlen_va: u64) -> KResult<u64> {
    if addr_va == 0 || addrlen_va == 0 {
        return Err(EFAULT);
    }
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if let Ok(inet) = inet_sock::from_file(&file) {
        let local = inet.getsockname()?;
        write_sockaddr_in(addr_va, addrlen_va, local)?;
        return Ok(0);
    }
    if unix_sock::from_file(&file).is_ok() {
        write_sockaddr_un(addr_va, addrlen_va)?;
        return Ok(0);
    }
    Err(ENOTSOCK)
}

#[inline(never)]
pub fn sys_getpeername(fd_num: u64, addr_va: u64, addrlen_va: u64) -> KResult<u64> {
    if addr_va == 0 || addrlen_va == 0 {
        return Err(EFAULT);
    }
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if let Ok(inet) = inet_sock::from_file(&file) {
        let peer = inet.getpeername()?;
        write_sockaddr_in(addr_va, addrlen_va, peer)?;
        return Ok(0);
    }
    if let Ok(unix) = unix_sock::from_file(&file) {
        if unix.is_unbound() {
            return Err(ENOTCONN);
        }
        write_sockaddr_un(addr_va, addrlen_va)?;
        return Ok(0);
    }
    Err(ENOTSOCK)
}

#[inline(never)]
pub fn sys_sendto(
    fd_num: u64,
    buf_va: u64,
    len: u64,
    flags: u64,
    dest_addr: u64,
    addrlen: u64,
) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let mut fflags = file.get_flags();
    if (flags & 0x40 /* MSG_DONTWAIT */) != 0 {
        fflags |= O_NONBLOCK;
    }
    let nonblock = (fflags & O_NONBLOCK) != 0;
    let nosignal = (flags & MSG_NOSIGNAL) != 0;

    if let Ok(inet) = inet_sock::from_file(&file) {
        let dest = if dest_addr != 0 && addrlen > 0 {
            Some(read_sockaddr_in(dest_addr, addrlen)?)
        } else {
            None
        };
        if let Some(d) = dest {
            let sec = task_sec();
            crate::sec::lsm::hook_socket_connect(&sec, crate::sec::AF_INET, d.ip, d.port)?;
        }
        let to_send = (len as usize).min(MAX_IO_CHUNK);
        if to_send == 0 {
            let n = raise_sigpipe_on_epipe(inet.sendto(&[], dest, nonblock), nosignal)?;
            return Ok(n as u64);
        }
        if to_send <= SMALL_IO_BUF {
            let mut sbuf = [0u8; SMALL_IO_BUF];
            if let Err(e) = sched::user_read(buf_va, &mut sbuf[..to_send]) {
                zero_slice_volatile(&mut sbuf[..to_send]);
                return Err(e);
            }
            let res = inet.sendto(&sbuf[..to_send], dest, nonblock);
            zero_slice_volatile(&mut sbuf[..to_send]);
            return Ok(raise_sigpipe_on_epipe(res, nosignal)? as u64);
        }
        let mut kbuf = try_zero_vec(to_send)?;
        sched::user_read(buf_va, &mut kbuf)?;
        let n = raise_sigpipe_on_epipe(inet.sendto(&kbuf, dest, nonblock), nosignal)?;
        return Ok(n as u64);
    }

    let _ = unix_sock::from_file(&file)?;
    let to_send = (len as usize).min(MAX_IO_CHUNK);
    if to_send == 0 {
        return Ok(0);
    }
    let n = raise_sigpipe_on_epipe(
        io_write_from_user(&file, 0, buf_va, to_send, fflags),
        nosignal,
    )?;
    Ok(n as u64)
}

#[inline(never)]
pub fn sys_recvfrom(
    fd_num: u64,
    buf_va: u64,
    len: u64,
    flags: u64,
    src_addr: u64,
    addrlen_va: u64,
) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let mut fflags = file.get_flags();
    if (flags & 0x40 /* MSG_DONTWAIT */) != 0 {
        fflags |= O_NONBLOCK;
    }
    let nonblock = (fflags & O_NONBLOCK) != 0;
    let peek = (flags & 0x02 /* MSG_PEEK */) != 0;

    if let Ok(inet) = inet_sock::from_file(&file) {
        let to_recv = (len as usize).min(MAX_IO_CHUNK);
        if to_recv == 0 {
            let (n, peer) = inet.recvfrom(&mut [], nonblock, peek)?;
            write_sockaddr_in(src_addr, addrlen_va, peer)?;
            return Ok(n as u64);
        }
        if to_recv <= SMALL_IO_BUF {
            let mut sbuf = [0u8; SMALL_IO_BUF];
            let (n, peer) = inet.recvfrom(&mut sbuf[..to_recv], nonblock, peek)?;
            let wres = if n > 0 {
                sched::user_write(buf_va, &sbuf[..n])
            } else {
                Ok(())
            };
            zero_slice_volatile(&mut sbuf[..n]);
            wres?;
            write_sockaddr_in(src_addr, addrlen_va, peer)?;
            return Ok(n as u64);
        }
        let mut kbuf = try_zero_vec(to_recv)?;
        let (n, peer) = inet.recvfrom(&mut kbuf, nonblock, peek)?;
        if n > 0 {
            sched::user_write(buf_va, &kbuf[..n])?;
        }
        write_sockaddr_in(src_addr, addrlen_va, peer)?;
        return Ok(n as u64);
    }

    let _ = unix_sock::from_file(&file)?;
    let to_recv = (len as usize).min(MAX_IO_CHUNK);
    if to_recv == 0 {
        return Ok(0);
    }
    let n = io_read_to_user(&file, 0, buf_va, to_recv, fflags)?;
    Ok(n as u64)
}

#[inline(never)]
pub fn sys_setsockopt(
    fd_num: u64,
    level: u64,
    optname: u64,
    optval_va: u64,
    optlen: u64,
) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let len_i32 = optlen as i32;
    if len_i32 <= 0 {
        return Err(EINVAL);
    }
    let len = len_i32 as usize;
    if optval_va == 0 || len > 64 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 64];
    if let Err(e) = sched::user_read(optval_va, &mut raw[..len]) {
        zero_slice_volatile(&mut raw[..len]);
        return Err(e);
    }

    if let Ok(inet) = inet_sock::from_file(&file) {
        let res = inet.setsockopt(level as u32, optname as u32, &raw[..len]);
        zero_slice_volatile(&mut raw[..len]);
        res?;
        return Ok(0);
    }
    zero_slice_volatile(&mut raw[..len]);
    if unix_sock::from_file(&file).is_ok() {
        if level as u32 == inet_sock::SOL_SOCKET
            && matches!(
                optname as u32,
                inet_sock::SO_REUSEADDR | inet_sock::SO_KEEPALIVE
            )
        {
            return Ok(0);
        }
        return Err(EOPNOTSUPP);
    }
    Err(ENOTSOCK)
}

#[inline(never)]
pub fn sys_getsockopt(
    fd_num: u64,
    level: u64,
    optname: u64,
    optval_va: u64,
    optlen_va: u64,
) -> KResult<u64> {
    if optval_va == 0 || optlen_va == 0 {
        return Err(EFAULT);
    }
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    let user_len_i32: i32 = sched::user_read_val(optlen_va)?;
    if user_len_i32 < 0 {
        return Err(EINVAL);
    }
    let val: i32 = if let Ok(inet) = inet_sock::from_file(&file) {
        inet.getsockopt(level as u32, optname as u32)?
    } else if let Ok(unix) = unix_sock::from_file(&file) {
        match (level as u32, optname as u32) {
            (inet_sock::SOL_SOCKET, inet_sock::SO_ERROR) => 0,
            (inet_sock::SOL_SOCKET, inet_sock::SO_TYPE) => unix.sock_type() as i32,
            _ => return Err(EOPNOTSUPP),
        }
    } else {
        return Err(ENOTSOCK);
    };
    let bytes = val.to_le_bytes();
    let to_copy = (user_len_i32 as usize).min(bytes.len());
    if to_copy > 0 {
        sched::user_write(optval_va, &bytes[..to_copy])?;
    }
    sched::user_write_val(optlen_va, &(to_copy as u32))?;
    Ok(0)
}

#[inline(never)]
pub fn sys_shutdown(fd_num: u64, how: u64) -> KResult<u64> {
    let file = {
        let task = sched::current_task();
        let g = task.lock();
        g.fds.get(fd_num as i32)?
    };
    if let Ok(inet) = inet_sock::from_file(&file) {
        inet.shutdown(how as i32)?;
        return Ok(0);
    }
    let sock = unix_sock::from_file(&file)?;
    sock.shutdown(how as i32)?;
    Ok(0)
}
