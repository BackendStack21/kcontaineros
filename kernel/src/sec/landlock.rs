//! Linux Landlock ABI v5 path/inode confinement.
//!
//! Rules attach to open file/directory descriptors (`InodeId`), never raw path
//! strings, so symbolic links and renames cannot bypass confinement. Stacked
//! layers are strictly monotonic and inherited across `fork` and `execve`.
//!
//! Supports `kcontaineros`'s `src/lock.rs::confine_files()` natively:
//! `LANDLOCK_CREATE_RULESET_VERSION` returns `5`, `LANDLOCK_RULE_PATH_BENEATH`
//! binds `O_PATH | O_NOFOLLOW` descriptors, and `FS_REFER` prevents smuggling
//! writable files into executable directories.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::errno::{KResult, EACCES, EBADF, EINVAL, ENOMEM, ENOMSG, EPERM, EXDEV};
use crate::sec::SecurityContext;
use crate::sync::IrqSpinLock;
use crate::vfs::types::{landlock_access, FileOps, InodeId, Stat, S_IFDIR, S_IFMT};

/// Landlock ABI version advertised to userspace (`LANDLOCK_CREATE_RULESET_VERSION`).
pub const LANDLOCK_ABI_VERSION: u64 = 5;

/// Flags & rule types (Linux ABI).
pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

/// Hard caps to keep confinement checks bounded and DoS-resistant.
pub const MAX_RULES_PER_LAYER: usize = 128;
pub const MAX_LANDLOCK_LAYERS: usize = 8;

/// Access rights valid when attached to a non-directory inode (file or device node).
const FILE_ONLY_RIGHTS: u64 = landlock_access::EXECUTE
    | landlock_access::WRITE_FILE
    | landlock_access::READ_FILE
    | landlock_access::TRUNCATE
    | landlock_access::IOCTL_DEV;

/// Sentinel `dev` ID identifying anonymous Landlock ruleset file descriptors.
/// Never collides with VFS filesystem IDs (1..1000).
pub const LANDLOCK_DEV_ID: u32 = 0x4c4c_4f43; // "LLOC"

/// Linux `struct landlock_ruleset_attr` (v1..v3: 8 bytes; v4+: 16 bytes with net).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
}

/// Linux `struct landlock_path_beneath_attr` (packed, 12 bytes).
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PathBeneathRule {
    pub inode: InodeId,
    pub allowed_access: u64,
}

/// Mutable ruleset under construction (backed by an open ruleset fd).
#[derive(Clone, Debug)]
pub struct LandlockRuleset {
    pub handled_access_fs: u64,
    pub rules: Vec<PathBeneathRule>,
}

/// Frozen, immutable confinement layer attached to one or more tasks.
#[derive(Clone, Debug)]
pub struct LandlockLayer {
    pub handled_access_fs: u64,
    pub rules: Arc<[PathBeneathRule]>,
}

impl LandlockLayer {
    /// Compute the union of allowed access bits granted by any rule matching
    /// any inode in `ancestry`. Rules are sorted by `(dev, ino)` for O(log R) lookup;
    /// walks deepest-first and exits early once all `needed` bits are satisfied.
    #[inline]
    fn allowed_on_ancestry(&self, ancestry: &[InodeId], needed: u64) -> u64 {
        let mut granted = 0u64;
        for &id in ancestry.iter().rev() {
            let key = (id.dev, id.ino);
            if let Ok(idx) = self
                .rules
                .binary_search_by_key(&key, |r| (r.inode.dev, r.inode.ino))
            {
                granted |= self.rules[idx].allowed_access;
                if needed != 0 && (granted & needed) == needed {
                    break;
                }
            }
        }
        granted
    }
}

/// Per-task stacked Landlock confinement domain (strictly monotonic).
/// Uses `Option<Arc<Vec<...>>>` so `SecurityContext::clone()` is zero-allocation.
#[derive(Clone, Debug, Default)]
pub struct LandlockState {
    layers: Option<Arc<Vec<Arc<LandlockLayer>>>>,
}

impl LandlockState {
    pub const fn new() -> Self {
        Self { layers: None }
    }

    #[inline]
    pub fn layer_count(&self) -> usize {
        self.layers.as_ref().map_or(0, |v| v.len())
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.layer_count() > 0
    }

    pub fn push_layer(&mut self, layer: Arc<LandlockLayer>) -> KResult<()> {
        if self.layer_count() >= MAX_LANDLOCK_LAYERS {
            return Err(EPERM);
        }
        let vec = Arc::make_mut(self.layers.get_or_insert_with(|| Arc::new(Vec::new())));
        vec.push(layer);
        Ok(())
    }
}

/// Registry mapping anonymous ruleset FD sentinel IDs to their mutable ruleset objects.
/// Entries are automatically removed when the last `Arc<LandlockRulesetFile>` drops.
static NEXT_RULESET_ID: AtomicU64 = AtomicU64::new(1);
static RULESET_REGISTRY: IrqSpinLock<BTreeMap<u64, Arc<IrqSpinLock<LandlockRuleset>>>> =
    IrqSpinLock::new(BTreeMap::new());

/// Anonymous `FileOps` object representing an open Landlock ruleset file descriptor.
pub struct LandlockRulesetFile {
    id: u64,
}

impl Drop for LandlockRulesetFile {
    fn drop(&mut self) {
        RULESET_REGISTRY.lock().remove(&self.id);
    }
}

impl FileOps for LandlockRulesetFile {
    fn inode_id(&self) -> Option<InodeId> {
        Some(InodeId {
            dev: LANDLOCK_DEV_ID,
            ino: self.id,
        })
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: LANDLOCK_DEV_ID as u64,
            ino: self.id,
            mode: 0o600,
            nlink: 1,
            blksize: 4096,
            ..Stat::default()
        })
    }
}

/// Create a new Landlock ruleset and return its `FileOps` handle.
pub fn create_ruleset_file(handled_access_fs: u64) -> KResult<Arc<dyn FileOps>> {
    if handled_access_fs == 0 || (handled_access_fs & !landlock_access::ALL_FS_V5) != 0 {
        return Err(EINVAL);
    }
    let id = NEXT_RULESET_ID.fetch_add(1, Ordering::Relaxed);
    let rs = Arc::new(IrqSpinLock::new(LandlockRuleset {
        handled_access_fs,
        rules: Vec::new(),
    }));
    RULESET_REGISTRY.lock().insert(id, rs);
    Ok(Arc::new(LandlockRulesetFile { id }))
}

/// Look up the mutable ruleset backing a `FileOps` handle.
fn lookup_ruleset(ops: &dyn FileOps) -> KResult<Arc<IrqSpinLock<LandlockRuleset>>> {
    let id = ops.inode_id().ok_or(EBADF)?;
    if id.dev != LANDLOCK_DEV_ID {
        return Err(EBADF);
    }
    RULESET_REGISTRY
        .lock()
        .get(&id.ino)
        .cloned()
        .ok_or(EBADF)
}

/// Add a `LANDLOCK_RULE_PATH_BENEATH` rule to `ruleset_ops` targeting `target_id`.
pub fn add_path_beneath_rule(
    ruleset_ops: &dyn FileOps,
    target_id: InodeId,
    target_mode: u32,
    allowed_access: u64,
) -> KResult<()> {
    if allowed_access == 0 {
        return Err(ENOMSG);
    }
    let rs_arc = lookup_ruleset(ruleset_ops)?;
    let mut rs = rs_arc.lock();

    // Every allowed right must be handled by this ruleset.
    if (allowed_access & !rs.handled_access_fs) != 0 {
        return Err(EINVAL);
    }
    // Non-directory targets may only carry file/device rights (matches Linux Landlock).
    let is_dir = (target_mode & S_IFMT) == S_IFDIR;
    if !is_dir && (allowed_access & !FILE_ONLY_RIGHTS) != 0 {
        return Err(EINVAL);
    }

    // Keep rules sorted by `(dev, ino)` so freezing requires no sort and lookup is O(log R).
    let key = (target_id.dev, target_id.ino);
    match rs
        .rules
        .binary_search_by_key(&key, |r| (r.inode.dev, r.inode.ino))
    {
        Ok(idx) => {
            rs.rules[idx].allowed_access |= allowed_access;
            return Ok(());
        }
        Err(idx) => {
            if rs.rules.len() >= MAX_RULES_PER_LAYER {
                return Err(ENOMEM);
            }
            rs.rules.insert(
                idx,
                PathBeneathRule {
                    inode: target_id,
                    allowed_access,
                },
            );
        }
    }
    Ok(())
}

/// Freeze a ruleset FD into an immutable `LandlockLayer` for `landlock_restrict_self`.
pub fn freeze_ruleset(ruleset_ops: &dyn FileOps) -> KResult<Arc<LandlockLayer>> {
    let rs_arc = lookup_ruleset(ruleset_ops)?;
    let (handled_access_fs, rules) = {
        let rs = rs_arc.lock();
        let rules: Arc<[PathBeneathRule]> = Arc::from(rs.rules.as_slice());
        (rs.handled_access_fs, rules)
    };
    Ok(Arc::new(LandlockLayer {
        handled_access_fs,
        rules,
    }))
}

/// Check whether `sec`'s stacked Landlock layers permit `req` access on an object
/// whose root-to-target inode ancestry is `ancestry`.
///
/// Every active layer that handles any bit of `req` must independently grant
/// all handled bits of `req` via at least one rule along `ancestry`.
pub fn check_vfs_access(
    sec: &SecurityContext,
    ancestry: &[InodeId],
    _target_mode: u32,
    req: u64,
) -> KResult<()> {
    let Some(ref layers) = sec.landlock.layers else {
        return Ok(());
    };
    if layers.is_empty() || req == 0 {
        return Ok(());
    }
    for layer in layers.iter() {
        let needed = req & layer.handled_access_fs;
        if needed == 0 {
            continue;
        }
        let granted = layer.allowed_on_ancestry(ancestry, needed);
        if (granted & needed) != needed {
            return Err(EACCES);
        }
    }
    Ok(())
}

/// Check cross-directory `renameat2`/`linkat` (`FS_REFER` anti-smuggling rule).
///
/// Prevents moving or hard-linking a file from a lower-privilege directory (e.g.
/// writable `/tmp`) into a directory with broader rights (e.g. executable `/bin`).
pub fn check_vfs_refer(
    sec: &SecurityContext,
    src_ancestry: &[InodeId],
    dst_ancestry: &[InodeId],
) -> KResult<()> {
    let Some(ref layers) = sec.landlock.layers else {
        return Ok(());
    };
    if layers.is_empty() {
        return Ok(());
    }
    // Same-directory rename does not reparent.
    if src_ancestry == dst_ancestry {
        return Ok(());
    }
    for layer in layers.iter() {
        let handled = layer.handled_access_fs;
        if handled == 0 {
            continue;
        }
        // Fail closed (Linux Landlock ABI v1 semantics): a layer handling any FS
        // access without FS_REFER unconditionally denies cross-directory reparenting.
        if (handled & landlock_access::REFER) == 0 {
            return Err(EXDEV);
        }
        let src_granted = layer.allowed_on_ancestry(src_ancestry, 0) & handled;
        let dst_granted = layer.allowed_on_ancestry(dst_ancestry, 0) & handled;

        if (src_granted & landlock_access::REFER) == 0
            || (dst_granted & landlock_access::REFER) == 0
        {
            return Err(EXDEV);
        }
        // Destination must not grant any handled right that source lacks
        // (e.g. cannot smuggle a writable non-exec file into an exec dir).
        let src_no_refer = src_granted & !landlock_access::REFER;
        let dst_no_refer = dst_granted & !landlock_access::REFER;
        if (dst_no_refer & !src_no_refer) != 0 {
            return Err(EXDEV);
        }
    }
    Ok(())
}
