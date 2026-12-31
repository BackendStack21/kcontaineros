//! Dynamic `devtmpfs` (`/dev`) bridging kernel pseudo-devices and `DriverRegistry` char devices.
//! Boot-order independent: drivers may call `register_char` before or after `vfs::init()`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Bound;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::errno::{KResult, EBADF, EISDIR, ENOENT, ENOSPC};
use crate::sync::IrqSpinLock;
use crate::vfs::types::{
    makedev, DirEntry, FileOps, Filesystem, Inode, InodeId, MmapTarget, Stat, DT_CHR, DT_DIR,
    MS_NOEXEC, MS_NOSUID, O_ACCMODE, O_RDONLY, O_RDWR, O_WRONLY, S_IFCHR, S_IFDIR,
};

pub const DEVTMPFS_ID: u32 = 2;
const ROOT_INO: u64 = 1;
const SHM_DIR_INO: u64 = 2;

static NEXT_DEV_INO: AtomicU64 = AtomicU64::new(100);

#[derive(Copy, Clone)]
struct CharRegEntry {
    ino: u64,
    major: u32,
    minor: u32,
    mode: u32,
    open_fn: fn(u32) -> KResult<Arc<dyn FileOps>>,
}

static REGISTRY: IrqSpinLock<BTreeMap<String, CharRegEntry>> = IrqSpinLock::new(BTreeMap::new());

fn hash_dir_ino(path: &str) -> u64 {
    if path.is_empty() {
        return ROOT_INO;
    }
    if path == "shm" {
        return SHM_DIR_INO;
    }
    let mut h: u64 = 0xcbf29ce484222325;
    for b in path.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    0x8000_0000 | (h & 0x7fff_ffff)
}

fn join_dev_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        String::from(name)
    } else {
        let mut s = String::with_capacity(prefix.len() + 1 + name.len());
        s.push_str(prefix);
        s.push('/');
        s.push_str(name);
        s
    }
}

fn dev_dir_stat(ino: u64) -> Stat {
    Stat {
        dev: DEVTMPFS_ID as u64,
        ino,
        mode: S_IFDIR | 0o755,
        nlink: 2,
        uid: 0,
        gid: 0,
        blksize: 4096,
        ..Default::default()
    }
}

fn dev_dir_readdir(prefix: &str, ino: u64) -> KResult<Vec<DirEntry>> {
    let pfx = if prefix.is_empty() {
        String::new()
    } else {
        let mut s = String::with_capacity(prefix.len() + 1);
        s.push_str(prefix);
        s.push('/');
        s
    };

    // Snapshot matching keys with O(log N) prefix range, then drop REGISTRY.lock()
    // before deduplicating subdirectories and constructing DirEntry output.
    let mut snap: Vec<(String, u64)> = Vec::new();
    {
        let reg = REGISTRY.lock();
        if pfx.is_empty() {
            snap.reserve(reg.len());
            for (k, entry) in reg.iter() {
                snap.push((k.clone(), entry.ino));
            }
        } else {
            for (k, entry) in
                reg.range::<str, _>((Bound::Included(pfx.as_str()), Bound::Unbounded))
            {
                let Some(rest) = k.strip_prefix(pfx.as_str()) else {
                    break;
                };
                snap.push((String::from(rest), entry.ino));
            }
        }
    }

    let mut out = Vec::with_capacity(snap.len() + 3);
    out.push(DirEntry {
        ino,
        dtype: DT_DIR,
        name: String::from("."),
    });
    out.push(DirEntry {
        ino: ROOT_INO,
        dtype: DT_DIR,
        name: String::from(".."),
    });

    let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
    if prefix.is_empty() {
        seen_dirs.insert(String::from("shm"));
        out.push(DirEntry {
            ino: SHM_DIR_INO,
            dtype: DT_DIR,
            name: String::from("shm"),
        });
    }

    for (rest, entry_ino) in snap {
        if let Some(slash) = rest.find('/') {
            let sub = &rest[..slash];
            if seen_dirs.insert(String::from(sub)) {
                let sub_full = join_dev_path(prefix, sub);
                out.push(DirEntry {
                    ino: hash_dir_ino(&sub_full),
                    dtype: DT_DIR,
                    name: String::from(sub),
                });
            }
        } else {
            out.push(DirEntry {
                ino: entry_ino,
                dtype: DT_CHR,
                name: rest,
            });
        }
    }
    Ok(out)
}

/// Register (or replace) a character device under `/dev/<rel_path>`.
/// Nested paths like `"input/event0"` automatically synthesize parent directories.
pub fn register_char(
    rel_path: &str,
    major: u32,
    minor: u32,
    mode: u32,
    open_fn: fn(u32) -> KResult<Arc<dyn FileOps>>,
) {
    let key = rel_path.trim_start_matches('/').to_string();
    if key.is_empty() {
        return;
    }
    let mut reg = REGISTRY.lock();
    let ino = reg
        .get(&key)
        .map(|e| e.ino)
        .unwrap_or_else(|| NEXT_DEV_INO.fetch_add(1, Ordering::Relaxed));
    reg.insert(
        key,
        CharRegEntry {
            ino,
            major,
            minor,
            mode: mode & 0o777,
            open_fn,
        },
    );
}

/// Register built-in kernel pseudo-devices (`/dev/{null,zero,full,random,urandom,tty}`
/// and early UART fallback for `/dev/console` if not already registered by `drivers::pl011`).
pub fn init_builtins() {
    register_char("null", 1, 3, 0o666, |_| Ok(Arc::new(DevNull)));
    register_char("zero", 1, 5, 0o666, |_| Ok(Arc::new(DevZero)));
    register_char("full", 1, 7, 0o666, |_| Ok(Arc::new(DevFull)));
    register_char("random", 1, 8, 0o666, |_| {
        Ok(Arc::new(crate::sec::rng::CharRngDevice {
            rdev: makedev(1, 8),
        }))
    });
    register_char("urandom", 1, 9, 0o666, |_| {
        Ok(Arc::new(crate::sec::rng::CharRngDevice {
            rdev: makedev(1, 9),
        }))
    });
    register_char("tty", 5, 0, 0o620, open_console_or_early);

    let has_console = REGISTRY.lock().contains_key("console");
    if !has_console {
        register_char("console", 5, 1, 0o600, |_| Ok(Arc::new(EarlyConsoleFile)));
    }
}

fn open_console_or_early(flags: u32) -> KResult<Arc<dyn FileOps>> {
    let open_fn = REGISTRY.lock().get("console").map(|e| e.open_fn);
    if let Some(f) = open_fn {
        f(flags)
    } else {
        Ok(Arc::new(EarlyConsoleFile))
    }
}

// ----------------------------------------------------------------- Built-in pseudo-devices

struct DevNull;
impl FileOps for DevNull {
    fn read(&self, _off: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Ok(0)
    }
    fn write(&self, _off: usize, buf: &[u8], _flags: u32) -> KResult<usize> {
        Ok(buf.len())
    }
    fn is_device(&self) -> bool {
        true
    }
    fn is_stream(&self) -> bool {
        true
    }
}

struct DevZero;
impl FileOps for DevZero {
    fn read(&self, _off: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        buf.fill(0);
        Ok(buf.len())
    }
    fn write(&self, _off: usize, buf: &[u8], _flags: u32) -> KResult<usize> {
        Ok(buf.len())
    }
    fn is_device(&self) -> bool {
        true
    }
    fn is_stream(&self) -> bool {
        true
    }
}

struct DevFull;
impl FileOps for DevFull {
    fn read(&self, _off: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        buf.fill(0);
        Ok(buf.len())
    }
    fn write(&self, _off: usize, _buf: &[u8], _flags: u32) -> KResult<usize> {
        Err(ENOSPC)
    }
    fn is_device(&self) -> bool {
        true
    }
    fn is_stream(&self) -> bool {
        true
    }
}

/// Minimal early UART console fallback if `drivers::pl011` is not registered.
pub struct EarlyConsoleFile;
impl FileOps for EarlyConsoleFile {
    fn read(&self, _off: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Ok(0)
    }
    fn write(&self, _off: usize, buf: &[u8], _flags: u32) -> KResult<usize> {
        crate::console::put_bytes(buf);
        Ok(buf.len())
    }
    fn is_device(&self) -> bool {
        true
    }
    fn is_stream(&self) -> bool {
        true
    }
}

// ----------------------------------------------------------------- DevTmpFs Inodes & FileOps wrapper

struct DevCharFile {
    id: InodeId,
    major: u32,
    minor: u32,
    mode: u32,
    inner: Arc<dyn FileOps>,
}

impl FileOps for DevCharFile {
    fn read(&self, offset: usize, buf: &mut [u8], flags: u32) -> KResult<usize> {
        let acc = flags & O_ACCMODE;
        if acc != O_RDONLY && acc != O_RDWR {
            return Err(EBADF);
        }
        self.inner.read(offset, buf, flags)
    }

    fn write(&self, offset: usize, buf: &[u8], flags: u32) -> KResult<usize> {
        let acc = flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Err(EBADF);
        }
        self.inner.write(offset, buf, flags)
    }

    fn ioctl(&self, req: u64, arg: u64, caller_pid: u32) -> KResult<u64> {
        self.inner.ioctl(req, arg, caller_pid)
    }

    fn poll_events(&self) -> u16 {
        self.inner.poll_events()
    }

    fn mmap_phys(&self, offset: usize, len: usize, prot: u32) -> KResult<MmapTarget> {
        self.inner.mmap_phys(offset, len, prot)
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: self.id.dev as u64,
            ino: self.id.ino,
            mode: S_IFCHR | self.mode,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: makedev(self.major, self.minor),
            size: 0,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(self.id)
    }

    fn is_device(&self) -> bool {
        true
    }

    fn is_stream(&self) -> bool {
        self.inner.is_stream()
    }

    fn release(&self, owner_pid: u32) {
        self.inner.release(owner_pid);
    }
}

struct DevCharInode {
    id: InodeId,
    major: u32,
    minor: u32,
    mode: u32,
    open_fn: fn(u32) -> KResult<Arc<dyn FileOps>>,
}

impl Inode for DevCharInode {
    fn id(&self) -> InodeId {
        self.id
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: self.id.dev as u64,
            ino: self.id.ino,
            mode: S_IFCHR | self.mode,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: makedev(self.major, self.minor),
            size: 0,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn open(&self, flags: u32) -> KResult<Arc<dyn FileOps>> {
        let inner = (self.open_fn)(flags)?;
        Ok(Arc::new(DevCharFile {
            id: self.id,
            major: self.major,
            minor: self.minor,
            mode: self.mode,
            inner,
        }))
    }
}

struct DevDirInode {
    prefix: String,
    ino: u64,
}

impl Inode for DevDirInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: DEVTMPFS_ID,
            ino: self.ino,
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(dev_dir_stat(self.ino))
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        let full = join_dev_path(&self.prefix, name);
        if full == "shm" {
            return Ok(Arc::new(DevDirInode {
                prefix: full,
                ino: SHM_DIR_INO,
            }));
        }
        let mut dir_prefix = String::with_capacity(full.len() + 1);
        dir_prefix.push_str(&full);
        dir_prefix.push('/');

        let found_entry: Option<CharRegEntry>;
        let is_dir: bool;
        {
            let reg = REGISTRY.lock();
            if let Some(&entry) = reg.get(&full) {
                found_entry = Some(entry);
                is_dir = false;
            } else {
                found_entry = None;
                is_dir = reg
                    .range::<str, _>((Bound::Included(dir_prefix.as_str()), Bound::Unbounded))
                    .next()
                    .map(|(k, _)| k.starts_with(dir_prefix.as_str()))
                    .unwrap_or(false);
            }
        }

        if let Some(entry) = found_entry {
            return Ok(Arc::new(DevCharInode {
                id: InodeId {
                    dev: DEVTMPFS_ID,
                    ino: entry.ino,
                },
                major: entry.major,
                minor: entry.minor,
                mode: entry.mode,
                open_fn: entry.open_fn,
            }));
        }
        if is_dir {
            return Ok(Arc::new(DevDirInode {
                ino: hash_dir_ino(&full),
                prefix: full,
            }));
        }
        Err(ENOENT)
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        Ok(Arc::new(DevDirFile {
            prefix: self.prefix.clone(),
            ino: self.ino,
        }))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        dev_dir_readdir(&self.prefix, self.ino)
    }
}

struct DevDirFile {
    prefix: String,
    ino: u64,
}

impl FileOps for DevDirFile {
    fn read(&self, _off: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Err(EISDIR)
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(dev_dir_stat(self.ino))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        dev_dir_readdir(&self.prefix, self.ino)
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(InodeId {
            dev: DEVTMPFS_ID,
            ino: self.ino,
        })
    }
}

pub struct DevTmpFs;

impl DevTmpFs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

impl Filesystem for DevTmpFs {
    fn name(&self) -> &'static str {
        "devtmpfs"
    }

    fn fs_id(&self) -> u32 {
        DEVTMPFS_ID
    }

    fn mount_flags(&self) -> u32 {
        MS_NOSUID | MS_NOEXEC
    }

    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(DevDirInode {
            prefix: String::new(),
            ino: ROOT_INO,
        })
    }
}
