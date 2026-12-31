//! Dentry tree, mount table, and symlink-safe path resolution.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::errno::{KResult, EBUSY, EINVAL, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR};
use crate::sec::SecurityContext;
use crate::sync::IrqSpinLock;
use crate::vfs::types::{
    AncestorChain, Filesystem, Inode, InodeId, Stat, MS_NOEXEC, MS_NODEV, MS_NOSUID, MS_RDONLY,
    S_IFDIR, S_IFLNK, S_IFMT,
};

pub const MAX_SYMLINKS: usize = 40;
const MAX_SYMLINK_NESTING: usize = 8;
pub const MAX_PATH_LEN: usize = 4096;
pub const NAME_MAX: usize = 255;

/// A resolved directory entry node retaining its parent chain for O(depth) `getcwd`,
/// mount-crossing `..`, root clamping, and zero-alloc Landlock `AncestorChain` checks.
pub struct Dentry {
    inode: Arc<dyn Inode>,
    parent: Option<Arc<Dentry>>,
    name: String,
    mount_flags: u32,
}

impl Dentry {
    pub fn new_root(inode: Arc<dyn Inode>, mount_flags: u32) -> Arc<Self> {
        Arc::new(Self {
            inode,
            parent: None,
            name: String::new(),
            mount_flags,
        })
    }

    pub fn new_child(
        parent: Arc<Dentry>,
        name: String,
        inode: Arc<dyn Inode>,
        mount_flags: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            inode,
            parent: Some(parent),
            name,
            mount_flags,
        })
    }

    #[inline]
    pub fn inode(&self) -> Arc<dyn Inode> {
        self.inode.clone()
    }

    #[inline]
    pub fn inode_id(&self) -> InodeId {
        self.inode.id()
    }

    #[inline]
    pub fn mount_flags(&self) -> u32 {
        self.mount_flags
    }

    #[inline]
    pub fn parent(&self) -> Option<Arc<Dentry>> {
        self.parent.clone()
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Reconstruct canonical absolute path (e.g. `"/proc/1/status"` or `"/"`)
    /// without silent depth truncation and with a single pre-sized allocation
    /// (+1 byte spare so callers like `sys_getcwd` can append `'\0'` in place).
    pub fn full_path(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        let mut total_len = 0usize;
        let mut cur: Option<&Dentry> = Some(self);
        while let Some(d) = cur {
            if !d.name.is_empty() {
                total_len += 1 + d.name.len();
                parts.push(&d.name);
            }
            cur = d.parent.as_deref();
        }
        if parts.is_empty() {
            let mut out = String::with_capacity(2);
            out.push('/');
            return out;
        }
        parts.reverse();
        let mut out = String::with_capacity(total_len + 1);
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        out
    }

    /// Return `true` if `self` is `target` or any descendant of `target`,
    /// walking the complete `parent` chain without depth truncation.
    pub fn is_descendant_of(&self, target: InodeId) -> bool {
        let mut cur: Option<&Dentry> = Some(self);
        while let Some(d) = cur {
            if d.inode.id() == target {
                return true;
            }
            cur = d.parent.as_deref();
        }
        false
    }

    /// Populate `out` in-place with `InodeId` ancestry from self up to `/`,
    /// avoiding returning the 1,024-byte `AncestorChain` by value on the stack.
    pub fn fill_ancestry(&self, out: &mut AncestorChain) {
        out.len = 0;
        let mut cur: Option<&Dentry> = Some(self);
        while let Some(d) = cur {
            out.push(d.inode.id());
            cur = d.parent.as_deref();
        }
    }
}

struct MountEntry {
    /// Underlying mountpoint inode being covered (`None` for the root mount `/`).
    mountpoint_id: Option<InodeId>,
    source: String,
    target_path: String,
    fs: Arc<dyn Filesystem>,
    flags: u32,
    extra_opts: &'static str,
}

static MOUNTS: IrqSpinLock<Vec<MountEntry>> = IrqSpinLock::new(Vec::new());

pub fn register_root_mount(fs: Arc<dyn Filesystem>, source: &str, flags: u32) {
    let mut mounts = MOUNTS.lock();
    mounts.clear();
    mounts.push(MountEntry {
        mountpoint_id: None,
        source: String::from(source),
        target_path: String::from("/"),
        fs,
        flags,
        extra_opts: "",
    });
}

pub fn mount_at(
    mountpoint: &Arc<Dentry>,
    fs: Arc<dyn Filesystem>,
    source: &str,
    flags: u32,
    extra_opts: &'static str,
) -> KResult<()> {
    if mountpoint.parent().is_none() {
        return Err(EBUSY);
    }
    let st = mountpoint.inode().stat()?;
    if (st.mode & S_IFMT) != S_IFDIR {
        return Err(ENOTDIR);
    }
    let mp_id = mountpoint.inode_id();
    let target_path = mountpoint.full_path();
    let mut mounts = MOUNTS.lock();
    // Replace any existing mount on the same target path.
    mounts.retain(|m| m.mountpoint_id != Some(mp_id));
    mounts.push(MountEntry {
        mountpoint_id: Some(mp_id),
        source: String::from(source),
        target_path,
        fs,
        flags,
        extra_opts,
    });
    Ok(())
}

pub fn umount_dentry(mountpoint: &Arc<Dentry>) -> KResult<()> {
    if mountpoint.parent().is_none() {
        return Err(EBUSY);
    }
    let resolved_id = mountpoint.inode_id();
    let mut mounts = MOUNTS.lock();
    let pos = mounts
        .iter()
        .rposition(|m| m.mountpoint_id.is_some() && m.fs.root().id() == resolved_id)
        .ok_or(EINVAL)?;
    mounts.remove(pos);
    Ok(())
}

pub fn umount_path(target_path: &str) -> KResult<()> {
    if target_path == "/" {
        return Err(EBUSY);
    }
    let norm = target_path.trim_end_matches('/');
    let mut mounts = MOUNTS.lock();
    let pos = mounts
        .iter()
        .rposition(|m| m.target_path == norm && m.mountpoint_id.is_some())
        .ok_or(EINVAL)?;
    mounts.remove(pos);
    Ok(())
}

pub fn lookup_mount(id: InodeId) -> Option<(Arc<dyn Filesystem>, u32)> {
    let mounts = MOUNTS.lock();
    for m in mounts.iter().rev() {
        if m.mountpoint_id == Some(id) {
            return Some((m.fs.clone(), m.flags));
        }
    }
    None
}

/// Snapshot of active mounts for `/proc/mounts`: `(source, target, fstype, options)`.
pub fn list_mounts() -> Vec<(String, String, &'static str, String)> {
    let mounts = MOUNTS.lock();
    let mut out = Vec::with_capacity(mounts.len());
    for m in mounts.iter() {
        let mut opts = String::new();
        if (m.flags & MS_RDONLY) != 0 {
            opts.push_str("ro");
        } else {
            opts.push_str("rw");
        }
        if (m.flags & MS_NOSUID) != 0 {
            opts.push_str(",nosuid");
        }
        if (m.flags & MS_NODEV) != 0 {
            opts.push_str(",nodev");
        }
        if (m.flags & MS_NOEXEC) != 0 {
            opts.push_str(",noexec");
        }
        if !m.extra_opts.is_empty() {
            opts.push(',');
            opts.push_str(m.extra_opts);
        }
        out.push((m.source.clone(), m.target_path.clone(), m.fs.name(), opts));
    }
    out
}

/// Resolve `path` starting from `base` (for relative paths) or `root` (for absolute paths),
/// returning both the resolved `Dentry` and its `Stat` to avoid duplicate `stat()` calls.
/// Enforces directory traverse (`+x`) DAC on every traversed directory, component length
/// (`NAME_MAX = 255`), global symlink expansion budget (`MAX_SYMLINKS = 40`), bounded
/// symlink recursion nesting (`<= 8`), `..` clamping at `root`, mount crossing, and `follow_last`.
pub fn resolve_path_stat(
    base: &Arc<Dentry>,
    root: &Arc<Dentry>,
    path: &str,
    follow_last: bool,
    sec: &SecurityContext,
) -> KResult<(Arc<Dentry>, Stat)> {
    let mut total_symlinks = 0usize;
    resolve_inner(base, root, path, follow_last, sec, &mut total_symlinks, 0)
}

/// Resolve `path` starting from `base` (for relative paths) or `root` (for absolute paths).
pub fn resolve_path(
    base: &Arc<Dentry>,
    root: &Arc<Dentry>,
    path: &str,
    follow_last: bool,
    sec: &SecurityContext,
) -> KResult<Arc<Dentry>> {
    Ok(resolve_path_stat(base, root, path, follow_last, sec)?.0)
}

fn resolve_inner(
    base: &Arc<Dentry>,
    root: &Arc<Dentry>,
    path: &str,
    follow_last: bool,
    sec: &SecurityContext,
    total_symlinks: &mut usize,
    nesting: usize,
) -> KResult<(Arc<Dentry>, Stat)> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() > MAX_PATH_LEN {
        return Err(ENAMETOOLONG);
    }

    let trailing_slash = path.ends_with('/');
    let mut cur = if path.starts_with('/') {
        root.clone()
    } else {
        base.clone()
    };

    let mut cur_stat = cur.inode().stat()?;
    let mut comps = path.split('/').filter(|s| !s.is_empty()).peekable();

    while let Some(comp) = comps.next() {
        if comp.len() > NAME_MAX {
            return Err(ENAMETOOLONG);
        }
        let is_last = comps.peek().is_none();

        // Current node must be a directory and caller must have traverse (+x) DAC permission.
        if (cur_stat.mode & S_IFMT) != S_IFDIR {
            return Err(ENOTDIR);
        }
        crate::vfs::check_dac(sec, &cur_stat, false, false, true)?;

        if comp == "." {
            continue;
        }
        if comp == ".." {
            if cur.inode_id() != root.inode_id() {
                if let Some(p) = cur.parent() {
                    cur = p;
                    cur_stat = cur.inode().stat()?;
                }
            }
            continue;
        }

        let child_inode = cur.inode().lookup(comp)?;
        let child_st = child_inode.stat()?;
        let (effective_inode, effective_flags, st) = if (child_st.mode & S_IFMT) == S_IFDIR {
            if let Some((mounted_fs, mflags)) = lookup_mount(child_inode.id()) {
                let root_ino = mounted_fs.root();
                let root_st = root_ino.stat()?;
                (root_ino, mflags, root_st)
            } else {
                (child_inode, cur.mount_flags(), child_st)
            }
        } else {
            (child_inode, cur.mount_flags(), child_st)
        };

        let is_symlink = (st.mode & S_IFMT) == S_IFLNK;

        if is_symlink && (!is_last || follow_last || trailing_slash) {
            if *total_symlinks >= MAX_SYMLINKS || nesting >= MAX_SYMLINK_NESTING {
                return Err(ELOOP);
            }
            *total_symlinks += 1;
            let target = effective_inode.readlink()?;
            let (resolved, resolved_st) = resolve_inner(
                &cur,
                root,
                &target,
                true,
                sec,
                total_symlinks,
                nesting + 1,
            )?;
            cur = resolved;
            cur_stat = resolved_st;
        } else {
            cur = Dentry::new_child(cur, String::from(comp), effective_inode, effective_flags);
            cur_stat = st;
        }
    }

    if trailing_slash && (cur_stat.mode & S_IFMT) != S_IFDIR {
        return Err(ENOTDIR);
    }

    Ok((cur, cur_stat))
}

/// Resolve the parent directory (with its `Stat`) and extract the final path component name.
/// When `allow_trailing_slash` is `false`, a trailing `'/'` is rejected with `ENOTDIR`.
pub fn resolve_parent_stat(
    base: &Arc<Dentry>,
    root: &Arc<Dentry>,
    path: &str,
    allow_trailing_slash: bool,
    sec: &SecurityContext,
) -> KResult<(Arc<Dentry>, Stat, String)> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() > MAX_PATH_LEN {
        return Err(ENAMETOOLONG);
    }
    if !allow_trailing_slash && path.ends_with('/') {
        return Err(ENOTDIR);
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(EINVAL);
    }

    let (parent_part, name) = match trimmed.rfind('/') {
        Some(0) => ("/", &trimmed[1..]),
        Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
        None => ("", trimmed),
    };

    if name.is_empty() || name == "." || name == ".." {
        return Err(EINVAL);
    }
    if name.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }

    let (parent, pst) = if parent_part.is_empty() {
        let st = base.inode().stat()?;
        (base.clone(), st)
    } else {
        resolve_path_stat(base, root, parent_part, true, sec)?
    };

    if (pst.mode & S_IFMT) != S_IFDIR {
        return Err(ENOTDIR);
    }
    crate::vfs::check_dac(sec, &pst, false, false, true)?;

    Ok((parent, pst, String::from(name)))
}

/// Resolve the parent directory and extract the final path component name
/// (used by `open(O_CREAT)`, `mkdirat`, `unlinkat`, `symlinkat`, `linkat`, `renameat2`, `bind`).
pub fn resolve_parent(
    base: &Arc<Dentry>,
    root: &Arc<Dentry>,
    path: &str,
    sec: &SecurityContext,
) -> KResult<(Arc<Dentry>, String)> {
    let (parent, _pst, name) = resolve_parent_stat(base, root, path, true, sec)?;
    Ok((parent, name))
}
