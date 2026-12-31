//! Shared VFS contracts agreed across Arch, Security, VFS, and Drivers.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::errno::{KResult, ENOSYS, ENOTTY, EOPNOTSUPP};
use crate::sync::PhysAddr;

/// Globally unique inode identity (used by VFS, Dentry, and Landlock ABI v5).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InodeId {
    pub dev: u32,
    pub ino: u64,
}

/// Stack-allocated inode ancestry chain for zero-alloc Landlock checks.
pub const MAX_ANCESTRY: usize = 64;

#[derive(Copy, Clone, Debug)]
pub struct AncestorChain {
    pub items: [InodeId; MAX_ANCESTRY],
    pub len: usize,
}

impl AncestorChain {
    pub const fn new() -> Self {
        Self {
            items: [InodeId { dev: 0, ino: 0 }; MAX_ANCESTRY],
            len: 0,
        }
    }

    pub fn push(&mut self, id: InodeId) {
        if self.len < MAX_ANCESTRY {
            self.items[self.len] = id;
            self.len += 1;
        }
    }

    pub fn as_slice(&self) -> &[InodeId] {
        &self.items[..self.len]
    }
}

/// File type / mode constants (Linux ABI).
pub const S_IFMT: u32 = 0o170000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFSOCK: u32 = 0o140000;

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;

/// Linux AArch64 `openat` flags.
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_ACCMODE: u32 = 3;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_NOCTTY: u32 = 0o400;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DIRECTORY: u32 = 0o40000;
pub const O_NOFOLLOW: u32 = 0o100000;
pub const O_CLOEXEC: u32 = 0o2000000;
pub const O_PATH: u32 = 0o10000000;

/// Mount flags.
pub const MS_RDONLY: u32 = 1;
pub const MS_NOSUID: u32 = 2;
pub const MS_NODEV: u32 = 4;
pub const MS_NOEXEC: u32 = 8;

/// Poll event mask (Linux ABI).
pub const POLLIN: u16 = 0x0001;
pub const POLLPRI: u16 = 0x0002;
pub const POLLOUT: u16 = 0x0004;
pub const POLLERR: u16 = 0x0008;
pub const POLLHUP: u16 = 0x0010;
pub const POLLNVAL: u16 = 0x0020;

/// Landlock ABI v5 filesystem access bitmask constants.
pub mod landlock_access {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
    pub const REFER: u64 = 1 << 13;
    pub const TRUNCATE: u64 = 1 << 14;
    pub const IOCTL_DEV: u64 = 1 << 15;
    pub const ALL_FS_V5: u64 = (1 << 16) - 1;
}

/// Kernel-internal metadata, convertible to Linux AArch64 `struct stat` (128B) and `statx` (256B).
#[derive(Copy, Clone, Debug, Default)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: i64,
    pub blksize: i32,
    pub blocks: i64,
    pub atime_sec: i64,
    pub atime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

/// Linux AArch64 `struct stat` (asm-generic, 128 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub __unused: [i32; 2],
}

impl From<Stat> for LinuxStat {
    fn from(s: Stat) -> Self {
        Self {
            st_dev: s.dev,
            st_ino: s.ino,
            st_mode: s.mode,
            st_nlink: s.nlink,
            st_uid: s.uid,
            st_gid: s.gid,
            st_rdev: s.rdev,
            __pad1: 0,
            st_size: s.size,
            st_blksize: if s.blksize > 0 { s.blksize } else { 4096 },
            __pad2: 0,
            st_blocks: s.blocks,
            st_atime: s.atime_sec,
            st_atime_nsec: s.atime_nsec,
            st_mtime: s.mtime_sec,
            st_mtime_nsec: s.mtime_nsec,
            st_ctime: s.ctime_sec,
            st_ctime_nsec: s.ctime_nsec,
            __unused: [0, 0],
        }
    }
}

/// Directory entry for `getdents64`.
#[derive(Clone, Debug)]
pub struct DirEntry {
    pub ino: u64,
    pub dtype: u8,
    pub name: String,
}

pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

/// RAII guard for refcounted 4 KiB physical RAM pages returned by `FileOps::mmap_phys`.
/// Releases all refcounts (and credits `tmpfs` for frames dropping to refcount 0) if dropped
/// on an early error before `AddressSpace::mmap` consumes the pages via `take()`.
#[derive(Debug)]
pub struct MmapPages(Vec<PhysAddr>);

impl MmapPages {
    #[inline]
    pub fn new(pages: Vec<PhysAddr>) -> Self {
        Self(pages)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub fn as_slice(&self) -> &[PhysAddr] {
        &self.0
    }

    /// Consume the guard and take ownership of the inner refcounted page list without releasing it.
    #[inline]
    pub fn take(mut self) -> Vec<PhysAddr> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for MmapPages {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            let freed = crate::mm::frame::free_frames_batch_count(&self.0);
            if freed > 0 {
                crate::fs::tmpfs::credit_freed_pages(freed);
            }
            self.0.clear();
        }
    }
}

/// Backing storage for file/device `mmap` mappings.
#[derive(Debug)]
pub enum MmapBacking {
    /// Contiguous hardware MMIO/framebuffer range (never freed on VMA drop).
    Device { phys_base: PhysAddr, len: usize },
    /// Refcounted 4 KiB physical RAM pages (`ref_inc`'d atomically inside `mmap_phys`, freed on drop/munmap).
    Pages(MmapPages),
}

/// Describes how a file or device backs `mmap`.
#[derive(Debug)]
pub struct MmapTarget {
    pub backing: MmapBacking,
    /// True if execution (`PROT_EXEC`) is unconditionally forbidden (e.g. fb0, memfd).
    pub noexec: bool,
}

/// Open file handle operations (implemented by tmpfs, devtmpfs, procfs, sysfs, pipes, sockets, drivers).
pub trait FileOps: Send + Sync {
    fn read(&self, offset: usize, buf: &mut [u8], flags: u32) -> KResult<usize> {
        let _ = (offset, buf, flags);
        Err(EOPNOTSUPP)
    }

    fn write(&self, offset: usize, buf: &[u8], flags: u32) -> KResult<usize> {
        let _ = (offset, buf, flags);
        Err(EOPNOTSUPP)
    }

    fn ioctl(&self, req: u64, arg: u64, caller_pid: u32) -> KResult<u64> {
        let _ = (req, arg, caller_pid);
        Err(ENOTTY)
    }

    fn poll_events(&self) -> u16 {
        POLLIN | POLLOUT
    }

    fn mmap_phys(&self, offset: usize, len: usize, prot: u32) -> KResult<MmapTarget> {
        let _ = (offset, len, prot);
        Err(crate::errno::ENODEV)
    }

    fn stat(&self) -> KResult<Stat> {
        Err(ENOSYS)
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        Err(crate::errno::ENOTDIR)
    }

    fn truncate(&self, _len: usize) -> KResult<()> {
        Err(crate::errno::EINVAL)
    }

    fn inode_id(&self) -> Option<InodeId> {
        None
    }

    /// True if this file is a character/block device (triggers Landlock `FS_IOCTL_DEV`).
    fn is_device(&self) -> bool {
        false
    }

    /// True if this file is non-seekable (pipes, sockets, char devices).
    fn is_stream(&self) -> bool {
        false
    }

    /// Called when an open file description is closed or owning process exits/crashes.
    /// Used for crash-safe `KD_GRAPHICS` restore, framebuffer zero-scrub, and `EVIOCGRAB` release.
    fn release(&self, _owner_pid: u32) {}
}

/// VFS Inode abstraction.
pub trait Inode: Send + Sync {
    fn id(&self) -> InodeId;
    fn stat(&self) -> KResult<Stat>;

    fn lookup(&self, _name: &str) -> KResult<Arc<dyn Inode>> {
        Err(crate::errno::ENOTDIR)
    }

    fn create(&self, _name: &str, _mode: u32, _uid: u32, _gid: u32) -> KResult<Arc<dyn Inode>> {
        Err(crate::errno::EROFS)
    }

    fn mkdir(&self, _name: &str, _mode: u32, _uid: u32, _gid: u32) -> KResult<Arc<dyn Inode>> {
        Err(crate::errno::EROFS)
    }

    fn symlink(&self, _name: &str, _target: &str, _uid: u32, _gid: u32) -> KResult<Arc<dyn Inode>> {
        Err(crate::errno::EROFS)
    }

    fn link(&self, _name: &str, _target: &Arc<dyn Inode>) -> KResult<()> {
        Err(crate::errno::EROFS)
    }

    fn unlink(&self, _name: &str, _is_dir: bool) -> KResult<()> {
        Err(crate::errno::EROFS)
    }

    fn rename(
        &self,
        _old_name: &str,
        _new_dir: &Arc<dyn Inode>,
        _new_name: &str,
    ) -> KResult<()> {
        Err(crate::errno::EROFS)
    }

    fn readlink(&self) -> KResult<String> {
        Err(crate::errno::EINVAL)
    }

    fn chmod(&self, _mode: u32) -> KResult<()> {
        Err(crate::errno::EROFS)
    }

    fn chown(&self, _uid: Option<u32>, _gid: Option<u32>) -> KResult<()> {
        Err(crate::errno::EROFS)
    }

    fn truncate(&self, _len: usize) -> KResult<()> {
        Err(crate::errno::EROFS)
    }

    fn set_times(&self, _atime: Option<(i64, i64)>, _mtime: Option<(i64, i64)>) -> KResult<()> {
        Err(crate::errno::EROFS)
    }

    fn open(&self, flags: u32) -> KResult<Arc<dyn FileOps>>;

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        Err(crate::errno::ENOTDIR)
    }
}

/// Mountable filesystem abstraction.
pub trait Filesystem: Send + Sync {
    fn name(&self) -> &'static str;
    fn fs_id(&self) -> u32;
    fn mount_flags(&self) -> u32;
    fn root(&self) -> Arc<dyn Inode>;
}

/// Make Linux `rdev` from major/minor.
#[inline]
pub const fn makedev(major: u32, minor: u32) -> u64 {
    (((major as u64) & 0xfff) << 8)
        | ((minor as u64) & 0xff)
        | ((((minor as u64) & !0xff) << 12))
}
