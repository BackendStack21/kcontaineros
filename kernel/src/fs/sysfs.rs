//! Dynamic read-only `sysfs` (`/sys`) exposing security state and the extensible driver registry.
//! Boot-order independent: drivers and subsystems call `register_node` before or after `vfs::init()`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::errno::{KResult, EISDIR, ENOENT, EROFS};
use crate::sync::IrqSpinLock;
use crate::vfs::types::{
    DirEntry, FileOps, Filesystem, Inode, InodeId, Stat, DT_DIR, DT_REG, MS_NODEV, MS_NOEXEC,
    MS_NOSUID, MS_RDONLY, S_IFDIR, S_IFREG,
};

pub const SYSFS_ID: u32 = 4;
const ROOT_INO: u64 = 1;

type ReadCallback = Arc<dyn Fn() -> String + Send + Sync>;

static NODES: IrqSpinLock<BTreeMap<String, ReadCallback>> = IrqSpinLock::new(BTreeMap::new());

fn hash_ino(path: &str, is_dir: bool) -> u64 {
    if path.is_empty() {
        return ROOT_INO;
    }
    let mut h: u64 = 0xcbf29ce484222325;
    for b in path.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let tag = if is_dir { 0x4000_0000 } else { 0x2000_0000 };
    tag | (h & 0x1fff_ffff)
}

/// Register a dynamic read-only sysfs attribute at `/sys/<rel_path>`.
/// All intermediate directories (e.g. `class/graphics/fb0`, `bus/virtio/devices/...`)
/// are synthesized automatically.
pub fn register_node(rel_path: &str, read_fn: Box<dyn Fn() -> String + Send + Sync>) {
    let key = rel_path.trim_start_matches('/').to_string();
    if key.is_empty() {
        return;
    }
    NODES.lock().insert(key, Arc::from(read_fn));
}

/// Register built-in `/sys/kernel/security/*` introspection attributes.
pub fn init_builtins() {
    register_node(
        "kernel/security/lsm",
        Box::new(|| format!("{}\n", crate::sec::lsm::list_names_csv())),
    );
    register_node(
        "kernel/security/lockdown",
        Box::new(|| String::from("[confidentiality]\n")),
    );
    register_node(
        "kernel/security/yama_ptrace_scope",
        Box::new(|| String::from("2\n")),
    );
    register_node("kernel/security/wxn", Box::new(|| String::from("1\n")));
    register_node("kernel/security/hidepid", Box::new(|| String::from("2\n")));
    register_node(
        "kernel/security/kptr_restrict",
        Box::new(|| String::from("2\n")),
    );
    register_node(
        "kernel/security/landlock_abi",
        Box::new(|| String::from("5\n")),
    );
    register_node(
        "kernel/security/rng_source",
        Box::new(|| format!("{}\n", crate::sec::rng::source_name())),
    );
    register_node(
        "kernel/security/entropy_avail",
        Box::new(|| format!("{}\n", crate::sec::rng::entropy_avail())),
    );
    register_node(
        "kernel/security/net_default",
        Box::new(|| {
            if crate::sec::net_enabled() {
                String::from("enabled\n")
            } else {
                String::from("disabled\n")
            }
        }),
    );
}

struct SysFileInode {
    ino: u64,
    cb: ReadCallback,
}

impl Inode for SysFileInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: SYSFS_ID,
            ino: self.ino,
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: SYSFS_ID as u64,
            ino: self.ino,
            mode: S_IFREG | 0o444,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: 0,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        let snapshot = (self.cb)().into_bytes();
        Ok(Arc::new(SysReadOnlyFile {
            id: self.id(),
            data: snapshot,
        }))
    }
}

struct SysReadOnlyFile {
    id: InodeId,
    data: Vec<u8>,
}

impl FileOps for SysReadOnlyFile {
    fn read(&self, offset: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        if offset >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - offset).min(buf.len());
        buf[..n].copy_from_slice(&self.data[offset..offset + n]);
        Ok(n)
    }

    fn write(&self, _offset: usize, _buf: &[u8], _flags: u32) -> KResult<usize> {
        Err(EROFS)
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: self.id.dev as u64,
            ino: self.id.ino,
            mode: S_IFREG | 0o444,
            nlink: 1,
            size: self.data.len() as i64,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(self.id)
    }
}

struct SysDirInode {
    prefix: String,
    ino: u64,
}

impl SysDirInode {
    fn child_path(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            name.to_string()
        } else {
            let mut s = self.prefix.clone();
            s.push('/');
            s.push_str(name);
            s
        }
    }
}

impl Inode for SysDirInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: SYSFS_ID,
            ino: self.ino,
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: SYSFS_ID as u64,
            ino: self.ino,
            mode: S_IFDIR | 0o555,
            nlink: 2,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        let full = self.child_path(name);
        let mut dir_pfx = String::with_capacity(full.len() + 1);
        dir_pfx.push_str(&full);
        dir_pfx.push('/');

        let found = {
            use core::ops::Bound;
            let nodes = NODES.lock();
            if let Some(cb) = nodes.get(&full) {
                Some(Ok(cb.clone()))
            } else if nodes
                .range::<str, _>((Bound::Included(dir_pfx.as_str()), Bound::Unbounded))
                .next()
                .is_some_and(|(k, _)| k.starts_with(&dir_pfx))
            {
                Some(Err(()))
            } else {
                None
            }
        };

        match found {
            Some(Ok(cb)) => Ok(Arc::new(SysFileInode {
                ino: hash_ino(&full, false),
                cb,
            })),
            Some(Err(())) => Ok(Arc::new(SysDirInode {
                ino: hash_ino(&full, true),
                prefix: full,
            })),
            None => Err(ENOENT),
        }
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        Ok(Arc::new(SysDirFile {
            prefix: self.prefix.clone(),
            ino: self.ino,
        }))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let pfx = if self.prefix.is_empty() {
            String::new()
        } else {
            let mut s = String::with_capacity(self.prefix.len() + 1);
            s.push_str(&self.prefix);
            s.push('/');
            s
        };

        // Snapshot matching child names under NODES.lock() using O(log N) range start
        // and lexicographical deduplication (no BTreeSet needed).
        let mut items: Vec<(String, bool)> = Vec::new();
        {
            use core::ops::Bound;
            let nodes = NODES.lock();
            for (k, _) in nodes.range::<str, _>((Bound::Included(pfx.as_str()), Bound::Unbounded)) {
                let Some(rest) = k.strip_prefix(&pfx) else {
                    break;
                };
                if let Some(slash) = rest.find('/') {
                    let sub = &rest[..slash];
                    let dup = items
                        .last()
                        .is_some_and(|(prev, is_dir)| *is_dir && prev.as_str() == sub);
                    if !dup {
                        items.push((sub.to_string(), true));
                    }
                } else {
                    items.push((rest.to_string(), false));
                }
            }
        }

        let mut out = Vec::with_capacity(items.len() + 2);
        out.push(DirEntry {
            ino: self.ino,
            dtype: DT_DIR,
            name: String::from("."),
        });
        out.push(DirEntry {
            ino: ROOT_INO,
            dtype: DT_DIR,
            name: String::from(".."),
        });
        for (name, is_dir) in items {
            let full = self.child_path(&name);
            out.push(DirEntry {
                ino: hash_ino(&full, is_dir),
                dtype: if is_dir { DT_DIR } else { DT_REG },
                name,
            });
        }
        Ok(out)
    }
}

struct SysDirFile {
    prefix: String,
    ino: u64,
}

impl FileOps for SysDirFile {
    fn read(&self, _off: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Err(EISDIR)
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: SYSFS_ID as u64,
            ino: self.ino,
            mode: S_IFDIR | 0o555,
            nlink: 2,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        SysDirInode {
            prefix: self.prefix.clone(),
            ino: self.ino,
        }
        .readdir()
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(InodeId {
            dev: SYSFS_ID,
            ino: self.ino,
        })
    }
}

pub struct SysFs;

impl SysFs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

impl Filesystem for SysFs {
    fn name(&self) -> &'static str {
        "sysfs"
    }

    fn fs_id(&self) -> u32 {
        SYSFS_ID
    }

    fn mount_flags(&self) -> u32 {
        MS_RDONLY | MS_NOSUID | MS_NOEXEC | MS_NODEV
    }

    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(SysDirInode {
            prefix: String::new(),
            ino: ROOT_INO,
        })
    }
}
