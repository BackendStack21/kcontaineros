//! Virtual File System core initialization, DAC/Landlock exec checking, and console fd setup.

pub mod fd;
pub mod path;
pub mod pipe;
pub mod types;
pub mod unix_sock;

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::errno::{KResult, EACCES, EFBIG, ENOENT};
use crate::fs::{cpio, devtmpfs, procfs, sysfs, tmpfs};
use crate::sec::cap::{CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH};
use crate::sec::SecurityContext;
use crate::sync::{pa_to_va, IrqSpinLock};
use crate::vfs::fd::{FdTable, OpenFile};
use crate::vfs::path::Dentry;
use crate::vfs::types::{
    Filesystem, Stat, MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_RDONLY, O_RDONLY,
    O_RDWR, S_IFDIR, S_IFMT, S_IFREG,
};

const MAX_EXEC_SIZE: usize = 16 * 1024 * 1024;

static ROOT_DENTRY: IrqSpinLock<Option<Arc<Dentry>>> = IrqSpinLock::new(None);

/// Initialize the Alpine-inspired ephemeral RAM-only rootfs, unpack initramfs (`cpio newc`),
/// scrub and free initrd physical pages, and auto-mount `/dev`, `/dev/shm`, `/tmp`, `/run`,
/// `/var/tmp`, `/proc` (`hidepid=2`), and `/sys`.
pub fn init(initrd_start: u64, initrd_end: u64) {
    let root_fs = tmpfs::TmpFs::new(0, 0o755);
    let root_tmp = root_fs.root_tmp();

    if initrd_end > initrd_start {
        let len = (initrd_end - initrd_start) as usize;
        let va = pa_to_va(initrd_start) as *const u8;
        let archive = unsafe { core::slice::from_raw_parts(va, len) };
        match cpio::unpack_newc(archive, &root_tmp) {
            Ok(n) => crate::kprintln!("vfs: unpacked initramfs ({} entries, {} KiB)", n, len / 1024),
            Err(e) => crate::kprintln!("vfs: initramfs unpack warning: errno {}", e.0),
        }
        // Privacy & RAM efficiency: scrub and return raw initrd frames to the buddy allocator.
        crate::mm::frame::free_initrd_pages(initrd_start, initrd_end);
    } else {
        crate::kprintln!("vfs: no initrd provided, booting empty tmpfs root");
    }

    // Ensure standard mountpoint directories exist on root tmpfs.
    let _ = root_tmp.ensure_child_dir("dev", 0o755, 0, 0);
    let _ = root_tmp.ensure_child_dir("proc", 0o555, 0, 0);
    let _ = root_tmp.ensure_child_dir("sys", 0o555, 0, 0);
    let _ = root_tmp.ensure_child_dir("tmp", 0o1777, 0, 0);
    let _ = root_tmp.ensure_child_dir("run", 0o755, 0, 0);
    if let Ok(var_dir) = root_tmp.ensure_child_dir("var", 0o755, 0, 0) {
        let _ = var_dir.ensure_child_dir("tmp", 0o1777, 0, 0);
    }

    path::register_root_mount(root_fs.clone(), "tmpfs", 0);
    let root_d = Dentry::new_root(root_fs.root(), 0);
    *ROOT_DENTRY.lock() = Some(root_d.clone());

    // Initialize built-in pseudo-devices & security sysfs nodes (preserves already-registered drivers).
    devtmpfs::init_builtins();
    sysfs::init_builtins();

    // Auto-mount virtual filesystems.
    mount_helper(&root_d, "/dev", devtmpfs::DevTmpFs::new(), "devtmpfs", MS_NOSUID | MS_NOEXEC, "");
    mount_helper(
        &root_d,
        "/dev/shm",
        tmpfs::TmpFs::new(MS_NOSUID | MS_NOEXEC | MS_NODEV, 0o1777),
        "tmpfs",
        MS_NOSUID | MS_NOEXEC | MS_NODEV,
        "",
    );
    mount_helper(
        &root_d,
        "/tmp",
        tmpfs::TmpFs::new(MS_NOSUID | MS_NOEXEC | MS_NODEV, 0o1777),
        "tmpfs",
        MS_NOSUID | MS_NOEXEC | MS_NODEV,
        "",
    );
    mount_helper(
        &root_d,
        "/run",
        tmpfs::TmpFs::new(MS_NOSUID | MS_NOEXEC | MS_NODEV, 0o755),
        "tmpfs",
        MS_NOSUID | MS_NOEXEC | MS_NODEV,
        "",
    );
    mount_helper(
        &root_d,
        "/var/tmp",
        tmpfs::TmpFs::new(MS_NOSUID | MS_NOEXEC | MS_NODEV, 0o1777),
        "tmpfs",
        MS_NOSUID | MS_NOEXEC | MS_NODEV,
        "",
    );
    mount_helper(
        &root_d,
        "/proc",
        procfs::ProcFs::new(),
        "proc",
        MS_RDONLY | MS_NOSUID | MS_NOEXEC | MS_NODEV,
        "hidepid=2",
    );
    mount_helper(
        &root_d,
        "/sys",
        sysfs::SysFs::new(),
        "sysfs",
        MS_RDONLY | MS_NOSUID | MS_NOEXEC | MS_NODEV,
        "",
    );

    crate::kprintln!("vfs: mounted /dev, /dev/shm, /tmp (noexec), /run (noexec), /proc (hidepid=2), /sys (ro)");
}

fn mount_helper(
    root: &Arc<Dentry>,
    target: &str,
    fs: Arc<dyn Filesystem>,
    source: &str,
    flags: u32,
    extra_opts: &'static str,
) {
    let root_sec = SecurityContext::new_root();
    if let Ok(mp) = path::resolve_path(root, root, target, true, &root_sec) {
        let _ = path::mount_at(&mp, fs, source, flags, extra_opts);
    }
}

/// Return the global root `/` dentry.
pub fn root_dentry() -> Arc<Dentry> {
    ROOT_DENTRY
        .lock()
        .clone()
        .expect("vfs::init() must be called before vfs::root_dentry()")
}

/// Open `/dev/console` onto file descriptors 0, 1, and 2 for PID 1.
pub fn open_console_fds(fds: &mut FdTable) {
    let root = root_dentry();
    let root_sec = SecurityContext::new_root();
    let console_file = match path::resolve_path(&root, &root, "/dev/console", true, &root_sec) {
        Ok(d) => match d.inode().open(O_RDWR) {
            Ok(ops) => OpenFile::new(ops, O_RDWR, Some(d)),
            Err(_) => OpenFile::new(Arc::new(devtmpfs::EarlyConsoleFile), O_RDWR, None),
        },
        Err(_) => OpenFile::new(Arc::new(devtmpfs::EarlyConsoleFile), O_RDWR, None),
    };
    let _ = fds.insert_at(0, console_file.clone(), false);
    let _ = fds.insert_at(1, console_file.clone(), false);
    let _ = fds.insert_at(2, console_file, false);
}

/// Standard POSIX discretionary access control check (honoring `CAP_DAC_OVERRIDE`
/// and `CAP_DAC_READ_SEARCH`; never bypassing on `euid == 0` alone).
pub fn check_dac(
    sec: &SecurityContext,
    st: &Stat,
    want_r: bool,
    want_w: bool,
    want_x: bool,
) -> KResult<()> {
    let mode = st.mode & 0o777;
    let is_dir = (st.mode & S_IFMT) == S_IFDIR;

    if sec.has_cap(CAP_DAC_OVERRIDE) {
        if want_x && !is_dir && (mode & 0o111) == 0 {
            return Err(EACCES);
        }
        return Ok(());
    }

    let perm = if sec.euid == st.uid {
        (mode >> 6) & 7
    } else if sec.egid == st.gid {
        (mode >> 3) & 7
    } else {
        mode & 7
    };

    if want_r && (perm & 4) == 0 && !sec.has_cap(CAP_DAC_READ_SEARCH) {
        return Err(EACCES);
    }
    if want_w && (perm & 2) == 0 {
        return Err(EACCES);
    }
    if want_x && (perm & 1) == 0 && !(is_dir && sec.has_cap(CAP_DAC_READ_SEARCH)) {
        return Err(EACCES);
    }
    Ok(())
}

/// Resolve and read an executable file for `execve(2)`, enforcing:
/// 1. Regular file (`S_IFREG`)
/// 2. Not on a `MS_NOEXEC` mount (`/tmp`, `/run`, `/dev`, `/proc`, `/sys`)
/// 3. POSIX DAC execute permission
/// 4. Landlock `FS_EXECUTE` confinement on the resolved `AncestorChain`
pub fn read_exec_file(
    sec: &SecurityContext,
    cwd: &Arc<Dentry>,
    root: &Arc<Dentry>,
    path_str: &str,
) -> KResult<(Vec<u8>, Stat)> {
    let (dentry, st) = path::resolve_path_stat(cwd, root, path_str, true, sec)?;
    let inode = dentry.inode();
    if (st.mode & S_IFMT) != S_IFREG {
        return Err(EACCES);
    }
    if (dentry.mount_flags() & MS_NOEXEC) != 0 {
        return Err(EACCES);
    }
    check_dac(sec, &st, true, false, true)?;

    let mut ancestry = crate::vfs::types::AncestorChain::new();
    dentry.fill_ancestry(&mut ancestry);
    crate::sec::lsm::hook_bprm_check(sec, ancestry.as_slice(), st.mode)?;

    if st.size < 0 || (st.size as usize) > MAX_EXEC_SIZE {
        return Err(EFBIG);
    }

    let ops = inode.open(O_RDONLY)?;
    let init_size = st.size as usize;
    let mut out = Vec::new();
    if init_size > 0 {
        out.resize(init_size, 0);
    }
    let mut off = 0usize;
    loop {
        if off == out.len() {
            let mut probe = [0u8; 1];
            let extra = ops.read(off, &mut probe, O_RDONLY)?;
            if extra == 0 {
                break;
            }
            if off >= MAX_EXEC_SIZE {
                crate::sync::zero_slice_volatile(&mut probe);
                return Err(EFBIG);
            }
            let new_len = (off + 4096).min(MAX_EXEC_SIZE);
            out.resize(new_len, 0);
            out[off] = probe[0];
            crate::sync::zero_slice_volatile(&mut probe);
            off += 1;
            continue;
        }
        let n = ops.read(off, &mut out[off..], O_RDONLY)?;
        if n == 0 {
            out.truncate(off);
            break;
        }
        off += n;
    }
    if out.is_empty() && st.size == 0 {
        return Err(ENOENT);
    }
    Ok((out, st))
}
