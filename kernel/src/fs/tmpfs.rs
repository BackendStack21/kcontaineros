//! RAM-backed `tmpfs` with POSIX permissions, hardlinks, symlinks, atomic rename,
//! global byte/inode quotas, page-backed file storage, and privacy-by-design
//! volatile zero-scrubbing on truncate/unlink/drop.
//! Also provides `MemfdFile` (`memfd_create`) with forced `NOEXEC` semantics.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::errno::{
    KResult, EACCES, EEXIST, EFBIG, EINVAL, EISDIR, ENOENT, ENOMEM, ENOSPC, ENOTDIR, ENOTEMPTY,
    ENXIO, EXDEV,
};
use crate::sync::{checked_align_up, pa_to_va, zero_volatile, IrqSpinLock, PhysAddr, PAGE_SIZE};
use crate::vfs::types::{
    DirEntry, FileOps, Filesystem, Inode, InodeId, MmapBacking, MmapPages, MmapTarget, Stat,
    DT_DIR, DT_LNK, DT_REG, DT_SOCK, DT_UNKNOWN, O_ACCMODE, O_APPEND, O_RDWR, O_WRONLY, S_IFDIR,
    S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};

const MAX_TMPFS_FILE_SIZE: usize = 4 * 1024 * 1024;
const MAX_TMPFS_BYTES_HARD: usize = 64 * 1024 * 1024;
const MIN_TMPFS_BYTES_FLOOR: usize = 4 * 1024 * 1024;
const MAX_TMPFS_INODES: usize = 8192;

static NEXT_FS_ID: AtomicU32 = AtomicU32::new(10);
static NEXT_INO: AtomicU64 = AtomicU64::new(1);
static TMPFS_BYTES: AtomicUsize = AtomicUsize::new(0);
static TMPFS_INODES: AtomicUsize = AtomicUsize::new(0);

static TMP_INODES: IrqSpinLock<BTreeMap<InodeId, Weak<TmpInode>>> =
    IrqSpinLock::new(BTreeMap::new());

fn alloc_fs_id() -> u32 {
    NEXT_FS_ID.fetch_add(1, Ordering::Relaxed)
}

fn alloc_ino() -> u64 {
    NEXT_INO.fetch_add(1, Ordering::Relaxed)
}

fn tmpfs_byte_limit() -> usize {
    let (total_bytes, _) = crate::mm::frame::stats();
    if total_bytes == 0 {
        MAX_TMPFS_BYTES_HARD
    } else {
        (total_bytes / 2).clamp(MIN_TMPFS_BYTES_FLOOR, MAX_TMPFS_BYTES_HARD)
    }
}

fn try_charge_bytes(bytes: usize) -> KResult<()> {
    if bytes == 0 {
        return Ok(());
    }
    let limit = tmpfs_byte_limit();
    TMPFS_BYTES
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let next = cur.checked_add(bytes)?;
            (next <= limit).then_some(next)
        })
        .map(|_| ())
        .map_err(|_| ENOSPC)
}

fn credit_bytes(bytes: usize) {
    if bytes == 0 {
        return;
    }
    let _ = TMPFS_BYTES.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        Some(cur.saturating_sub(bytes))
    });
}

fn try_charge_inode() -> KResult<()> {
    TMPFS_INODES
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let next = cur.checked_add(1)?;
            (next <= MAX_TMPFS_INODES).then_some(next)
        })
        .map(|_| ())
        .map_err(|_| ENOSPC)
}

fn credit_inode() {
    let _ = TMPFS_INODES.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        Some(cur.saturating_sub(1))
    });
}

#[inline]
fn pages_for_len(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        ((len - 1) / PAGE_SIZE) + 1
    }
}

fn now_timespec() -> (i64, i64) {
    let ns = crate::arch::timer::monotonic_ns();
    ((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64)
}

fn dtype_from_mode(mode: u32) -> u8 {
    match mode & S_IFMT {
        S_IFDIR => DT_DIR,
        S_IFREG => DT_REG,
        S_IFLNK => DT_LNK,
        S_IFSOCK => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

/// Allocate `count` zeroed 4 KiB frames charged against `TMPFS_BYTES` outside any inode lock.
fn alloc_charged_pages(count: usize) -> KResult<Vec<PhysAddr>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let charge_bytes = count.checked_mul(PAGE_SIZE).ok_or(EFBIG)?;
    try_charge_bytes(charge_bytes)?;

    let mut new_pages: Vec<PhysAddr> = Vec::new();
    if new_pages.try_reserve_exact(count).is_err() {
        credit_bytes(charge_bytes);
        return Err(ENOMEM);
    }
    for _ in 0..count {
        match crate::mm::frame::alloc_frame() {
            Some(pa) => new_pages.push(pa),
            None => {
                crate::mm::frame::free_frames_batch(&new_pages);
                credit_bytes(charge_bytes);
                return Err(ENOMEM);
            }
        }
    }
    Ok(new_pages)
}

/// Credit `TMPFS_BYTES` when `count` tmpfs/memfd-backed frames actually drop to refcount 0
/// outside `fs::tmpfs` (e.g. `munmap`, `MmapPages::drop`, or `UserPageTable::drop`).
#[inline]
pub fn credit_freed_pages(count: usize) {
    if count > 0 {
        credit_bytes(count.saturating_mul(PAGE_SIZE));
    }
}

/// Release and credit a slice of previously charged 4 KiB frames outside any inode lock.
/// Credits `TMPFS_BYTES` strictly for frames whose refcount actually dropped to 0, preventing
/// `memfd_create` + `mmap` + `ftruncate(0)` loops from bypassing the global quota.
fn free_charged_pages(pages: &[PhysAddr]) {
    if pages.is_empty() {
        return;
    }
    let freed = crate::mm::frame::free_frames_batch_count(pages);
    credit_freed_pages(freed);
}

/// 4 KiB page-backed file storage shared by `TmpKind::File` and `MemfdFile`.
/// Eliminates buddy power-of-two amplification and IRQ-off multi-MiB realloc/scrub copies.
struct FilePages {
    pages: Vec<PhysAddr>,
    size: usize,
}

impl FilePages {
    const fn new() -> Self {
        Self {
            pages: Vec::new(),
            size: 0,
        }
    }

    fn read_into(&self, offset: usize, buf: &mut [u8]) -> usize {
        if offset >= self.size || buf.is_empty() {
            return 0;
        }
        let total = (self.size - offset).min(buf.len());
        let mut done = 0usize;
        while done < total {
            let cur = offset + done;
            let pg_idx = cur / PAGE_SIZE;
            let pg_off = cur % PAGE_SIZE;
            let chunk = (PAGE_SIZE - pg_off).min(total - done);
            let pa = self.pages[pg_idx];
            let src = (pa_to_va(pa) as *const u8).wrapping_add(pg_off);
            unsafe {
                core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr().add(done), chunk);
            }
            done += chunk;
        }
        total
    }

    fn write_from(&mut self, pos: usize, buf: &[u8]) {
        let mut done = 0usize;
        while done < buf.len() {
            let cur = pos + done;
            let pg_idx = cur / PAGE_SIZE;
            let pg_off = cur % PAGE_SIZE;
            let chunk = (PAGE_SIZE - pg_off).min(buf.len() - done);
            let pa = self.pages[pg_idx];
            let dst = (pa_to_va(pa) as *mut u8).wrapping_add(pg_off);
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr().add(done), dst, chunk);
            }
            done += chunk;
        }
        let end = pos + buf.len();
        if end > self.size {
            self.size = end;
        }
    }

    /// Volatile-scrub only the partial tail (< 4096 bytes) of the last kept page on shrink.
    /// Full discarded tail pages are popped and scrubbed by `free_frames_batch` outside locks.
    fn zero_partial_tail(&self, new_len: usize) {
        if new_len < self.size && (new_len % PAGE_SIZE) != 0 {
            let pg_idx = new_len / PAGE_SIZE;
            let pg_off = new_len % PAGE_SIZE;
            if let Some(&pa) = self.pages.get(pg_idx) {
                let dst = (pa_to_va(pa) as *mut u8).wrapping_add(pg_off);
                zero_volatile(dst, PAGE_SIZE - pg_off);
            }
        }
    }
}

impl Drop for FilePages {
    fn drop(&mut self) {
        // `free_frames_batch` volatile-zeros every detached frame outside `BUDDY.lock()`.
        if !self.pages.is_empty() {
            free_charged_pages(&self.pages);
            self.pages.clear();
            self.size = 0;
        }
    }
}

enum TmpKind {
    Dir(BTreeMap<String, Arc<TmpInode>>),
    File(FilePages),
    Symlink(String),
    Socket,
}

struct TmpInodeData {
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime: (i64, i64),
    mtime: (i64, i64),
    ctime: (i64, i64),
    kind: TmpKind,
}

pub struct TmpInode {
    id: InodeId,
    dtype: u8,
    data: IrqSpinLock<TmpInodeData>,
}

impl TmpInode {
    fn new_node_charged(
        fs_id: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        kind: TmpKind,
        enforce_quota: bool,
    ) -> KResult<Arc<Self>> {
        if enforce_quota {
            try_charge_inode()?;
        } else {
            TMPFS_INODES.fetch_add(1, Ordering::AcqRel);
        }
        let now = now_timespec();
        let nlink = if matches!(kind, TmpKind::Dir(_)) { 2 } else { 1 };
        let id = InodeId {
            dev: fs_id,
            ino: alloc_ino(),
        };
        let node = Arc::new(Self {
            id,
            dtype: dtype_from_mode(mode),
            data: IrqSpinLock::new(TmpInodeData {
                mode,
                uid,
                gid,
                nlink,
                atime: now,
                mtime: now,
                ctime: now,
                kind,
            }),
        });
        TMP_INODES.lock().insert(id, Arc::downgrade(&node));
        Ok(node)
    }

    fn new_dir_unchecked(fs_id: u32, mode: u32, uid: u32, gid: u32) -> Arc<Self> {
        Self::new_node_charged(
            fs_id,
            S_IFDIR | (mode & 0o1777),
            uid,
            gid,
            TmpKind::Dir(BTreeMap::new()),
            false,
        )
        .expect("unchecked root dir")
    }

    pub fn new_dir(fs_id: u32, mode: u32, uid: u32, gid: u32) -> KResult<Arc<Self>> {
        Self::new_node_charged(
            fs_id,
            S_IFDIR | (mode & 0o1777),
            uid,
            gid,
            TmpKind::Dir(BTreeMap::new()),
            true,
        )
    }

    pub fn new_file(fs_id: u32, mode: u32, uid: u32, gid: u32) -> KResult<Arc<Self>> {
        Self::new_node_charged(
            fs_id,
            S_IFREG | (mode & 0o1777),
            uid,
            gid,
            TmpKind::File(FilePages::new()),
            true,
        )
    }

    pub fn new_symlink(fs_id: u32, target: String, uid: u32, gid: u32) -> KResult<Arc<Self>> {
        Self::new_node_charged(
            fs_id,
            S_IFLNK | 0o777,
            uid,
            gid,
            TmpKind::Symlink(target),
            true,
        )
    }

    pub fn new_socket(fs_id: u32, mode: u32, uid: u32, gid: u32) -> KResult<Arc<Self>> {
        Self::new_node_charged(
            fs_id,
            S_IFSOCK | (mode & 0o0777),
            uid,
            gid,
            TmpKind::Socket,
            true,
        )
    }

    /// Direct kernel helper for `cpio` unpacker to populate file bytes without permission checks.
    /// Allocates, copies, and frees any previous pages strictly outside `self.data.lock()`.
    pub fn set_file_bytes(&self, bytes: &[u8]) -> KResult<()> {
        if bytes.len() > MAX_TMPFS_FILE_SIZE {
            return Err(EFBIG);
        }
        if self.dtype != DT_REG {
            return Err(EINVAL);
        }
        let needed_pages = pages_for_len(bytes.len());
        let mut new_pages = alloc_charged_pages(needed_pages)?;
        let mut done = 0usize;
        while done < bytes.len() {
            let pg_idx = done / PAGE_SIZE;
            let chunk = PAGE_SIZE.min(bytes.len() - done);
            let dst = pa_to_va(new_pages[pg_idx]) as *mut u8;
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr().add(done), dst, chunk);
            }
            done += chunk;
        }

        let old_pages = {
            let mut d = self.data.lock();
            if let TmpKind::File(ref mut fp) = d.kind {
                let old = core::mem::replace(&mut fp.pages, new_pages);
                fp.size = bytes.len();
                let now = now_timespec();
                d.mtime = now;
                d.ctime = now;
                new_pages = Vec::new();
                old
            } else {
                Vec::new()
            }
        };

        free_charged_pages(&old_pages);
        if !new_pages.is_empty() {
            free_charged_pages(&new_pages);
            return Err(EINVAL);
        }
        Ok(())
    }

    /// Direct kernel helper for `cpio` unpacker to set exact mode/owner.
    pub fn set_meta(&self, mode: u32, uid: u32, gid: u32) {
        let mut d = self.data.lock();
        let ftype = d.mode & S_IFMT;
        d.mode = ftype | (mode & 0o1777); // never keep S_ISUID / S_ISGID
        d.uid = uid;
        d.gid = gid;
    }

    /// Direct kernel helper for `cpio` unpacker to increment hardlink count.
    pub fn inc_nlink(&self) {
        let mut d = self.data.lock();
        d.nlink = d.nlink.saturating_add(1);
    }

    /// Direct kernel helper to insert or get a child directory during initramfs unpack / boot.
    pub fn ensure_child_dir(
        &self,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> KResult<Arc<TmpInode>> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        {
            let d = self.data.lock();
            let entries = match &d.kind {
                TmpKind::Dir(map) => map,
                _ => return Err(ENOTDIR),
            };
            if let Some(existing) = entries.get(name) {
                if existing.dtype != DT_DIR {
                    return Err(ENOTDIR);
                }
                return Ok(existing.clone());
            }
        }

        let key = String::from(name);
        let child = TmpInode::new_dir(self.id.dev, mode, uid, gid)?;
        let mut dropped: Option<Arc<TmpInode>> = None;
        let res = {
            let mut d = self.data.lock();
            if let TmpKind::Dir(ref mut entries) = d.kind {
                if let Some(existing) = entries.get(name) {
                    dropped = Some(child);
                    if existing.dtype != DT_DIR {
                        Err(ENOTDIR)
                    } else {
                        Ok(existing.clone())
                    }
                } else {
                    entries.insert(key, child.clone());
                    d.nlink += 1;
                    Ok(child)
                }
            } else {
                dropped = Some(child);
                Err(ENOTDIR)
            }
        };
        drop(dropped);
        res
    }

    /// Direct kernel helper to insert any `TmpInode` child (replacing if present) during unpack.
    /// Rejects overwriting an existing directory with a non-directory so parent `nlink` stays exact,
    /// and drops any replaced inode strictly outside `self.data.lock()`.
    pub fn insert_child_unchecked(&self, name: &str, child: Arc<TmpInode>) -> KResult<()> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        let key = String::from(name);
        let child_is_dir = child.dtype == DT_DIR;
        let mut dropped_inode: Option<Arc<TmpInode>> = None;
        let mut child_slot = Some(child);
        let res = {
            let mut d = self.data.lock();
            if let TmpKind::Dir(ref mut entries) = d.kind {
                if let Some(existing) = entries.get(name) {
                    if existing.dtype == DT_DIR && !child_is_dir {
                        Err(EISDIR)
                    } else {
                        let child = child_slot.take().unwrap();
                        if let Some(old) = entries.insert(key, child) {
                            let old_is_dir = old.dtype == DT_DIR;
                            {
                                let mut od = old.data.lock();
                                od.nlink = od.nlink.saturating_sub(1);
                            }
                            if child_is_dir && !old_is_dir {
                                d.nlink += 1;
                            }
                            dropped_inode = Some(old);
                        } else if child_is_dir {
                            d.nlink += 1;
                        }
                        Ok(())
                    }
                } else {
                    let child = child_slot.take().unwrap();
                    entries.insert(key, child);
                    if child_is_dir {
                        d.nlink += 1;
                    }
                    Ok(())
                }
            } else {
                Err(ENOTDIR)
            }
        };
        drop(dropped_inode);
        drop(child_slot);
        res
    }

    fn ensure_file_pages(&self, needed: usize) -> KResult<()> {
        if needed == 0 {
            return Ok(());
        }
        if needed > MAX_TMPFS_FILE_SIZE {
            return Err(EFBIG);
        }
        let needed_pages = pages_for_len(needed);
        let cur_pages = {
            let d = self.data.lock();
            match &d.kind {
                TmpKind::File(fp) => fp.pages.len(),
                TmpKind::Dir(_) => return Err(EISDIR),
                TmpKind::Symlink(_) => return Err(EINVAL),
                TmpKind::Socket => return Err(ENXIO),
            }
        };
        if needed_pages <= cur_pages {
            return Ok(());
        }

        let mut new_pages = alloc_charged_pages(needed_pages - cur_pages)?;
        let mut err = None;
        {
            let mut d = self.data.lock();
            match &mut d.kind {
                TmpKind::File(fp) => {
                    let still_needed = needed_pages.saturating_sub(fp.pages.len());
                    if still_needed > 0 {
                        if fp.pages.try_reserve(still_needed).is_err() {
                            err = Some(ENOMEM);
                        } else {
                            let take = still_needed.min(new_pages.len());
                            fp.pages.extend(new_pages.drain(..take));
                        }
                    }
                }
                TmpKind::Dir(_) => err = Some(EISDIR),
                TmpKind::Symlink(_) => err = Some(EINVAL),
                TmpKind::Socket => err = Some(ENXIO),
            }
        }

        if !new_pages.is_empty() {
            free_charged_pages(&new_pages);
        }
        if let Some(e) = err {
            return Err(e);
        }
        Ok(())
    }

    fn drain_excess_file_pages(&self) {
        let mut batch = [0u64; 64];
        loop {
            let mut n = 0usize;
            {
                let mut d = self.data.lock();
                if let TmpKind::File(ref mut fp) = d.kind {
                    let keep = pages_for_len(fp.size);
                    while fp.pages.len() > keep && n < batch.len() {
                        batch[n] = fp.pages.pop().unwrap();
                        n += 1;
                    }
                }
            }
            if n == 0 {
                break;
            }
            free_charged_pages(&batch[..n]);
        }
    }

    fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let mut d = self.data.lock();
        let fp = match &d.kind {
            TmpKind::File(fp) => fp,
            TmpKind::Dir(_) => return Err(EISDIR),
            TmpKind::Symlink(_) => return Err(EINVAL),
            TmpKind::Socket => return Err(ENXIO),
        };
        if offset >= fp.size {
            return Ok(0);
        }
        let n = fp.read_into(offset, buf);
        d.atime = now_timespec();
        Ok(n)
    }

    fn write_at(&self, offset: usize, buf: &[u8], append: bool) -> KResult<(usize, usize)> {
        loop {
            let needed_end = {
                let mut d = self.data.lock();
                let fp = match &mut d.kind {
                    TmpKind::File(fp) => fp,
                    TmpKind::Dir(_) => return Err(EISDIR),
                    TmpKind::Symlink(_) => return Err(EINVAL),
                    TmpKind::Socket => return Err(ENXIO),
                };
                let pos = if append { fp.size } else { offset };
                let end = pos.checked_add(buf.len()).ok_or(EFBIG)?;
                if end > MAX_TMPFS_FILE_SIZE {
                    return Err(EFBIG);
                }
                if buf.is_empty() {
                    let now = now_timespec();
                    d.mtime = now;
                    d.ctime = now;
                    return Ok((0, pos));
                }
                let needed_pages = pages_for_len(end);
                if needed_pages <= fp.pages.len() {
                    fp.write_from(pos, buf);
                    let now = now_timespec();
                    d.mtime = now;
                    d.ctime = now;
                    return Ok((buf.len(), end));
                }
                end
            };
            self.ensure_file_pages(needed_end)?;
        }
    }

    fn truncate_to(&self, new_len: usize) -> KResult<()> {
        if new_len > MAX_TMPFS_FILE_SIZE {
            return Err(EFBIG);
        }
        let keep_pages = pages_for_len(new_len);
        loop {
            let cur_pages = {
                let d = self.data.lock();
                match &d.kind {
                    TmpKind::File(fp) => fp.pages.len(),
                    TmpKind::Dir(_) => return Err(EISDIR),
                    TmpKind::Symlink(_) => return Err(EINVAL),
                    TmpKind::Socket => return Err(ENXIO),
                }
            };
            if keep_pages > cur_pages {
                self.ensure_file_pages(new_len)?;
                continue;
            }
            let mut popped: Vec<PhysAddr> = Vec::new();
            if cur_pages > keep_pages {
                let _ = popped.try_reserve_exact(cur_pages - keep_pages);
            }
            let mut need_grow = false;
            let mut need_more_drain = false;
            {
                let mut d = self.data.lock();
                let fp = match &mut d.kind {
                    TmpKind::File(fp) => fp,
                    TmpKind::Dir(_) => return Err(EISDIR),
                    TmpKind::Symlink(_) => return Err(EINVAL),
                    TmpKind::Socket => return Err(ENXIO),
                };
                if keep_pages > fp.pages.len() {
                    need_grow = true;
                } else {
                    if new_len < fp.size {
                        fp.zero_partial_tail(new_len);
                    }
                    fp.size = new_len;
                    while fp.pages.len() > keep_pages && popped.len() < popped.capacity() {
                        popped.push(fp.pages.pop().unwrap());
                    }
                    need_more_drain = fp.pages.len() > keep_pages;
                    let now = now_timespec();
                    d.mtime = now;
                    d.ctime = now;
                }
            }
            if need_grow {
                self.ensure_file_pages(new_len)?;
                continue;
            }
            if !popped.is_empty() {
                free_charged_pages(&popped);
            }
            if need_more_drain {
                self.drain_excess_file_pages();
            }
            return Ok(());
        }
    }
}

impl Drop for TmpInode {
    fn drop(&mut self) {
        TMP_INODES.lock().remove(&self.id);
        credit_inode();
    }
}

fn lookup_tmp_inode(id: InodeId) -> Option<Arc<TmpInode>> {
    TMP_INODES.lock().get(&id).and_then(|w| w.upgrade())
}

impl Inode for TmpInode {
    fn id(&self) -> InodeId {
        self.id
    }

    fn stat(&self) -> KResult<Stat> {
        let d = self.data.lock();
        let size = match &d.kind {
            TmpKind::File(fp) => fp.size as i64,
            TmpKind::Dir(map) => (map.len() * 64) as i64,
            TmpKind::Symlink(s) => s.len() as i64,
            TmpKind::Socket => 0,
        };
        Ok(Stat {
            dev: self.id.dev as u64,
            ino: self.id.ino,
            mode: d.mode,
            nlink: d.nlink,
            uid: d.uid,
            gid: d.gid,
            rdev: 0,
            size,
            blksize: 4096,
            blocks: (size + 511) / 512,
            atime_sec: d.atime.0,
            atime_nsec: d.atime.1,
            mtime_sec: d.mtime.0,
            mtime_nsec: d.mtime.1,
            ctime_sec: d.ctime.0,
            ctime_nsec: d.ctime.1,
        })
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        let d = self.data.lock();
        match &d.kind {
            TmpKind::Dir(map) => map
                .get(name)
                .map(|n| n.clone() as Arc<dyn Inode>)
                .ok_or(ENOENT),
            _ => Err(ENOTDIR),
        }
    }

    fn create(&self, name: &str, mode: u32, uid: u32, gid: u32) -> KResult<Arc<dyn Inode>> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        {
            let d = self.data.lock();
            match &d.kind {
                TmpKind::Dir(map) => {
                    if map.contains_key(name) {
                        return Err(EEXIST);
                    }
                }
                _ => return Err(ENOTDIR),
            }
        }
        let key = name.to_string();
        let child = if (mode & S_IFMT) == S_IFSOCK {
            TmpInode::new_socket(self.id.dev, mode & 0o0777, uid, gid)?
        } else {
            TmpInode::new_file(self.id.dev, mode & 0o0777, uid, gid)?
        };
        let mut dropped: Option<Arc<TmpInode>> = None;
        let res = {
            let mut d = self.data.lock();
            if let TmpKind::Dir(ref mut map) = d.kind {
                if map.contains_key(name) {
                    dropped = Some(child);
                    Err(EEXIST)
                } else {
                    map.insert(key, child.clone());
                    let now = now_timespec();
                    d.mtime = now;
                    d.ctime = now;
                    Ok(child as Arc<dyn Inode>)
                }
            } else {
                dropped = Some(child);
                Err(ENOTDIR)
            }
        };
        drop(dropped);
        res
    }

    fn mkdir(&self, name: &str, mode: u32, uid: u32, gid: u32) -> KResult<Arc<dyn Inode>> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        {
            let d = self.data.lock();
            match &d.kind {
                TmpKind::Dir(map) => {
                    if map.contains_key(name) {
                        return Err(EEXIST);
                    }
                }
                _ => return Err(ENOTDIR),
            }
        }
        let key = name.to_string();
        let child = TmpInode::new_dir(self.id.dev, mode & 0o1777, uid, gid)?;
        let mut dropped: Option<Arc<TmpInode>> = None;
        let res = {
            let mut d = self.data.lock();
            if let TmpKind::Dir(ref mut map) = d.kind {
                if map.contains_key(name) {
                    dropped = Some(child);
                    Err(EEXIST)
                } else {
                    map.insert(key, child.clone());
                    d.nlink += 1;
                    let now = now_timespec();
                    d.mtime = now;
                    d.ctime = now;
                    Ok(child as Arc<dyn Inode>)
                }
            } else {
                dropped = Some(child);
                Err(ENOTDIR)
            }
        };
        drop(dropped);
        res
    }

    fn symlink(&self, name: &str, target: &str, uid: u32, gid: u32) -> KResult<Arc<dyn Inode>> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        {
            let d = self.data.lock();
            match &d.kind {
                TmpKind::Dir(map) => {
                    if map.contains_key(name) {
                        return Err(EEXIST);
                    }
                }
                _ => return Err(ENOTDIR),
            }
        }
        let key = name.to_string();
        let child = TmpInode::new_symlink(self.id.dev, target.to_string(), uid, gid)?;
        let mut dropped: Option<Arc<TmpInode>> = None;
        let res = {
            let mut d = self.data.lock();
            if let TmpKind::Dir(ref mut map) = d.kind {
                if map.contains_key(name) {
                    dropped = Some(child);
                    Err(EEXIST)
                } else {
                    map.insert(key, child.clone());
                    let now = now_timespec();
                    d.mtime = now;
                    d.ctime = now;
                    Ok(child as Arc<dyn Inode>)
                }
            } else {
                dropped = Some(child);
                Err(ENOTDIR)
            }
        };
        drop(dropped);
        res
    }

    fn link(&self, name: &str, target: &Arc<dyn Inode>) -> KResult<()> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        if target.id().dev != self.id.dev {
            return Err(EXDEV);
        }
        let target_tmp = lookup_tmp_inode(target.id()).ok_or(EXDEV)?;
        if target_tmp.dtype == DT_DIR {
            return Err(crate::errno::EPERM);
        }
        let key = name.to_string();
        let mut d = self.data.lock();
        let map = match &mut d.kind {
            TmpKind::Dir(m) => m,
            _ => return Err(ENOTDIR),
        };
        if map.contains_key(name) {
            return Err(EEXIST);
        }
        target_tmp.data.lock().nlink += 1;
        map.insert(key, target_tmp);
        let now = now_timespec();
        d.mtime = now;
        d.ctime = now;
        Ok(())
    }

    fn unlink(&self, name: &str, is_dir: bool) -> KResult<()> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        // Declare removed inode outside directory lock so Drop (TMP_INODES + page scrub/free)
        // never runs while holding `self.data.lock()` with IRQs masked.
        let mut dropped_inode: Option<Arc<TmpInode>> = None;
        {
            let mut d = self.data.lock();
            let map = match &mut d.kind {
                TmpKind::Dir(m) => m,
                _ => return Err(ENOTDIR),
            };
            {
                let target = map.get(name).ok_or(ENOENT)?;
                let target_is_dir = target.dtype == DT_DIR;
                if is_dir && !target_is_dir {
                    return Err(ENOTDIR);
                }
                if !is_dir && target_is_dir {
                    return Err(EISDIR);
                }
                if target_is_dir {
                    let td = target.data.lock();
                    if let TmpKind::Dir(ref sub) = td.kind {
                        if !sub.is_empty() {
                            return Err(ENOTEMPTY);
                        }
                    }
                }
            }
            if let Some(removed) = map.remove(name) {
                if is_dir {
                    d.nlink = d.nlink.saturating_sub(1);
                }
                {
                    let mut td = removed.data.lock();
                    td.nlink = td.nlink.saturating_sub(1);
                }
                dropped_inode = Some(removed);
            }
            let now = now_timespec();
            d.mtime = now;
            d.ctime = now;
        }
        drop(dropped_inode);
        Ok(())
    }

    fn rename(
        &self,
        old_name: &str,
        new_dir: &Arc<dyn Inode>,
        new_name: &str,
    ) -> KResult<()> {
        if new_dir.id().dev != self.id.dev {
            return Err(EXDEV);
        }
        let dst_dir = lookup_tmp_inode(new_dir.id()).ok_or(EXDEV)?;
        let same_dir = self.id == dst_dir.id;
        if same_dir && old_name == new_name {
            return Ok(());
        }

        let new_key = new_name.to_string();
        let mut dropped_inode: Option<Arc<TmpInode>> = None;

        if same_dir {
            {
                let mut d = self.data.lock();
                let map = match &mut d.kind {
                    TmpKind::Dir(m) => m,
                    _ => return Err(ENOTDIR),
                };
                let (src_id, src_is_dir) = {
                    let src = map.get(old_name).ok_or(ENOENT)?;
                    if src.id == self.id {
                        return Err(EINVAL);
                    }
                    (src.id, src.dtype == DT_DIR)
                };
                if let Some(existing) = map.get(new_name) {
                    if existing.id == src_id {
                        return Ok(());
                    }
                    if existing.id == self.id {
                        return Err(EINVAL);
                    }
                    let dst_is_dir = existing.dtype == DT_DIR;
                    if src_is_dir && !dst_is_dir {
                        return Err(ENOTDIR);
                    }
                    if !src_is_dir && dst_is_dir {
                        return Err(EISDIR);
                    }
                    if dst_is_dir {
                        let ed = existing.data.lock();
                        if let TmpKind::Dir(ref sub) = ed.kind {
                            if !sub.is_empty() {
                                return Err(ENOTEMPTY);
                            }
                        }
                    }
                }
                let src = map.remove(old_name).ok_or(ENOENT)?;
                if let Some(old_dst) = map.insert(new_key, src) {
                    {
                        let mut od = old_dst.data.lock();
                        od.nlink = od.nlink.saturating_sub(1);
                    }
                    if old_dst.dtype == DT_DIR {
                        d.nlink = d.nlink.saturating_sub(1);
                    }
                    dropped_inode = Some(old_dst);
                }
                let now = now_timespec();
                d.mtime = now;
                d.ctime = now;
            }
            drop(dropped_inode);
            return Ok(());
        }

        // Cross-directory move within the same tmpfs: lock in inode order to prevent deadlock.
        {
            let (first, second) = if self.id.ino < dst_dir.id.ino {
                (self as &TmpInode, dst_dir.as_ref())
            } else {
                (dst_dir.as_ref(), self as &TmpInode)
            };
            let mut g1 = first.data.lock();
            let mut g2 = second.data.lock();
            let (src_d, dst_d) = if self.id.ino < dst_dir.id.ino {
                (&mut *g1, &mut *g2)
            } else {
                (&mut *g2, &mut *g1)
            };

            let src_map = match &mut src_d.kind {
                TmpKind::Dir(m) => m,
                _ => return Err(ENOTDIR),
            };
            let dst_map = match &mut dst_d.kind {
                TmpKind::Dir(m) => m,
                _ => return Err(ENOTDIR),
            };

            let (src_id, src_is_dir) = {
                let src = src_map.get(old_name).ok_or(ENOENT)?;
                // Guard against self-deadlock when moving a directory into itself (e.g. rename("/tmp/a", "/tmp/a/x")).
                if src.id == self.id || src.id == dst_dir.id {
                    return Err(EINVAL);
                }
                (src.id, src.dtype == DT_DIR)
            };
            if let Some(existing) = dst_map.get(new_name) {
                if existing.id == src_id {
                    return Ok(());
                }
                if existing.id == self.id || existing.id == dst_dir.id {
                    return Err(EINVAL);
                }
                let dst_is_dir = existing.dtype == DT_DIR;
                if src_is_dir && !dst_is_dir {
                    return Err(ENOTDIR);
                }
                if !src_is_dir && dst_is_dir {
                    return Err(EISDIR);
                }
                if dst_is_dir {
                    let ed = existing.data.lock();
                    if let TmpKind::Dir(ref sub) = ed.kind {
                        if !sub.is_empty() {
                            return Err(ENOTEMPTY);
                        }
                    }
                }
            }
            let src = src_map.remove(old_name).ok_or(ENOENT)?;
            if src_is_dir {
                src_d.nlink = src_d.nlink.saturating_sub(1);
                dst_d.nlink += 1;
            }
            if let Some(old_dst) = dst_map.insert(new_key, src) {
                {
                    let mut od = old_dst.data.lock();
                    od.nlink = od.nlink.saturating_sub(1);
                }
                if old_dst.dtype == DT_DIR {
                    dst_d.nlink = dst_d.nlink.saturating_sub(1);
                }
                dropped_inode = Some(old_dst);
            }
            let now = now_timespec();
            src_d.mtime = now;
            src_d.ctime = now;
            dst_d.mtime = now;
            dst_d.ctime = now;
        }
        drop(dropped_inode);
        Ok(())
    }

    fn readlink(&self) -> KResult<String> {
        let d = self.data.lock();
        match &d.kind {
            TmpKind::Symlink(s) => Ok(s.clone()),
            _ => Err(EINVAL),
        }
    }

    fn chmod(&self, mode: u32) -> KResult<()> {
        let mut d = self.data.lock();
        let ftype = d.mode & S_IFMT;
        // Strip S_ISUID / S_ISGID (hardened default).
        d.mode = ftype | (mode & 0o1777);
        d.ctime = now_timespec();
        Ok(())
    }

    fn chown(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        let mut d = self.data.lock();
        if let Some(u) = uid {
            d.uid = u;
        }
        if let Some(g) = gid {
            d.gid = g;
        }
        // Strip S_ISUID / S_ISGID on ownership change.
        d.mode &= !(0o4000 | 0o2000);
        d.ctime = now_timespec();
        Ok(())
    }

    fn truncate(&self, len: usize) -> KResult<()> {
        self.truncate_to(len)
    }

    fn set_times(&self, atime: Option<(i64, i64)>, mtime: Option<(i64, i64)>) -> KResult<()> {
        let mut d = self.data.lock();
        let now = now_timespec();
        d.atime = atime.unwrap_or(now);
        d.mtime = mtime.unwrap_or(now);
        d.ctime = now;
        Ok(())
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        if self.dtype == DT_SOCK {
            return Err(ENXIO);
        }
        let me = lookup_tmp_inode(self.id).ok_or(ENOENT)?;
        Ok(Arc::new(TmpFile { inode: me }))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        if self.dtype != DT_DIR {
            return Err(ENOTDIR);
        }
        let d = self.data.lock();
        let map = match &d.kind {
            TmpKind::Dir(m) => m,
            _ => return Err(ENOTDIR),
        };
        let mut out = Vec::with_capacity(map.len() + 2);
        out.push(DirEntry {
            ino: self.id.ino,
            dtype: DT_DIR,
            name: String::from("."),
        });
        out.push(DirEntry {
            ino: self.id.ino,
            dtype: DT_DIR,
            name: String::from(".."),
        });
        for (name, child) in map.iter() {
            out.push(DirEntry {
                ino: child.id.ino,
                dtype: child.dtype,
                name: name.clone(),
            });
        }
        Ok(out)
    }
}

struct TmpFile {
    inode: Arc<TmpInode>,
}

impl FileOps for TmpFile {
    fn read(&self, offset: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        self.inode.read_at(offset, buf)
    }

    fn write(&self, offset: usize, buf: &[u8], flags: u32) -> KResult<usize> {
        let acc = flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Err(crate::errno::EBADF);
        }
        let append = (flags & O_APPEND) != 0;
        let (n, _) = self.inode.write_at(offset, buf, append)?;
        Ok(n)
    }

    fn stat(&self) -> KResult<Stat> {
        self.inode.stat()
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        self.inode.readdir()
    }

    fn truncate(&self, len: usize) -> KResult<()> {
        self.inode.truncate_to(len)
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(self.inode.id)
    }
}

pub struct TmpFs {
    fs_id: u32,
    mount_flags: u32,
    root: Arc<TmpInode>,
}

impl TmpFs {
    pub fn new(mount_flags: u32, root_mode: u32) -> Arc<Self> {
        let fs_id = alloc_fs_id();
        let root = TmpInode::new_dir_unchecked(fs_id, root_mode, 0, 0);
        Arc::new(Self {
            fs_id,
            mount_flags,
            root,
        })
    }

    pub fn root_tmp(&self) -> Arc<TmpInode> {
        self.root.clone()
    }
}

impl Filesystem for TmpFs {
    fn name(&self) -> &'static str {
        "tmpfs"
    }

    fn fs_id(&self) -> u32 {
        self.fs_id
    }

    fn mount_flags(&self) -> u32 {
        self.mount_flags
    }

    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }
}

// ----------------------------------------------------------------- memfd_create

const PROT_EXEC: u32 = 4;
const MAX_MEMFD_SIZE: usize = 16 * 1024 * 1024;

/// Anonymous RAM-backed shared memory file (`memfd_create`) with forced `NOEXEC`,
/// stable per-page physical frames (safe across growth and `close` while `mmap`'d),
/// global `TMPFS_BYTES` quota enforcement, and volatile zero-scrubbing on shrink/drop.
pub struct MemfdFile {
    ino: u64,
    inner: IrqSpinLock<FilePages>,
}

impl MemfdFile {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ino: alloc_ino(),
            inner: IrqSpinLock::new(FilePages::new()),
        })
    }

    /// Ensure at least enough 4 KiB frames are attached to cover `needed` bytes.
    /// Charges `TMPFS_BYTES` and allocates/zeroes new physical frames OUTSIDE `self.inner.lock()`
    /// (IRQs enabled), freeing and crediting any excess frames outside the lock on race/error.
    fn ensure_pages(&self, needed: usize) -> KResult<()> {
        if needed == 0 {
            return Ok(());
        }
        if needed > MAX_MEMFD_SIZE {
            return Err(EFBIG);
        }
        let needed_pages = pages_for_len(needed);

        let cur_pages = self.inner.lock().pages.len();
        if needed_pages <= cur_pages {
            return Ok(());
        }

        let mut new_pages = alloc_charged_pages(needed_pages - cur_pages)?;

        let reserve_err = {
            let mut st = self.inner.lock();
            let still_needed = needed_pages.saturating_sub(st.pages.len());
            if still_needed > 0 {
                if st.pages.try_reserve(still_needed).is_err() {
                    true
                } else {
                    let take = still_needed.min(new_pages.len());
                    st.pages.extend(new_pages.drain(..take));
                    false
                }
            } else {
                false
            }
        };

        // Free and credit any unused frames (race excess or reservation error) outside `self.inner.lock()`.
        if !new_pages.is_empty() {
            free_charged_pages(&new_pages);
        }
        if reserve_err {
            return Err(ENOMEM);
        }
        Ok(())
    }

    fn drain_excess_pages(&self) {
        let mut batch = [0u64; 64];
        loop {
            let mut n = 0usize;
            {
                let mut st = self.inner.lock();
                let keep = pages_for_len(st.size);
                while st.pages.len() > keep && n < batch.len() {
                    batch[n] = st.pages.pop().unwrap();
                    n += 1;
                }
            }
            if n == 0 {
                break;
            }
            free_charged_pages(&batch[..n]);
        }
    }
}

impl FileOps for MemfdFile {
    fn read(&self, offset: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        let st = self.inner.lock();
        Ok(st.read_into(offset, buf))
    }

    fn write(&self, offset: usize, buf: &[u8], flags: u32) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let needed_end = {
                let mut st = self.inner.lock();
                let pos = if (flags & O_APPEND) != 0 { st.size } else { offset };
                let end = pos.checked_add(buf.len()).ok_or(EFBIG)?;
                if end > MAX_MEMFD_SIZE {
                    return Err(EFBIG);
                }
                let needed_pages = pages_for_len(end);
                if needed_pages <= st.pages.len() {
                    st.write_from(pos, buf);
                    return Ok(buf.len());
                }
                end
            };
            self.ensure_pages(needed_end)?;
        }
    }

    fn truncate(&self, len: usize) -> KResult<()> {
        if len > MAX_MEMFD_SIZE {
            return Err(EFBIG);
        }
        let keep_pages = pages_for_len(len);
        loop {
            let cur_pages = self.inner.lock().pages.len();
            if keep_pages > cur_pages {
                self.ensure_pages(len)?;
                continue;
            }
            let mut popped: Vec<PhysAddr> = Vec::new();
            if cur_pages > keep_pages {
                let _ = popped.try_reserve_exact(cur_pages - keep_pages);
            }
            let mut need_grow = false;
            let mut need_more_drain = false;
            {
                let mut st = self.inner.lock();
                if keep_pages > st.pages.len() {
                    need_grow = true;
                } else {
                    if len < st.size {
                        st.zero_partial_tail(len);
                    }
                    st.size = len;
                    while st.pages.len() > keep_pages && popped.len() < popped.capacity() {
                        popped.push(st.pages.pop().unwrap());
                    }
                    need_more_drain = st.pages.len() > keep_pages;
                }
            }
            if need_grow {
                self.ensure_pages(len)?;
                continue;
            }
            if !popped.is_empty() {
                free_charged_pages(&popped);
            }
            if need_more_drain {
                self.drain_excess_pages();
            }
            return Ok(());
        }
    }

    fn mmap_phys(&self, offset: usize, len: usize, prot: u32) -> KResult<MmapTarget> {
        if (prot & PROT_EXEC) != 0 {
            return Err(EACCES);
        }
        if (offset % PAGE_SIZE) != 0 || len == 0 {
            return Err(EINVAL);
        }
        let aligned_len =
            checked_align_up(len as u64, PAGE_SIZE as u64).ok_or(EINVAL)? as usize;
        let num_pages = aligned_len / PAGE_SIZE;
        let start_pg = offset / PAGE_SIZE;
        let end_pg = start_pg.checked_add(num_pages).ok_or(EINVAL)?;

        let mut pages = Vec::new();
        pages.try_reserve_exact(num_pages).map_err(|_| ENOMEM)?;
        {
            let st = self.inner.lock();
            let valid_pages = pages_for_len(st.size);
            if st.size == 0 || end_pg > valid_pages || end_pg > st.pages.len() {
                return Err(EINVAL);
            }
            let slice = &st.pages[start_pg..end_pg];
            // Increment refcounts atomically while holding `self.inner.lock()` so a concurrent
            // `ftruncate(0)` cannot free any frame before `AddressSpace::mmap` maps it.
            crate::mm::frame::ref_inc_batch(slice);
            pages.extend_from_slice(slice);
        }
        Ok(MmapTarget {
            backing: MmapBacking::Pages(MmapPages::new(pages)),
            noexec: true,
        })
    }

    fn stat(&self) -> KResult<Stat> {
        let st = self.inner.lock();
        Ok(Stat {
            dev: 1,
            ino: self.ino,
            mode: S_IFREG | 0o600,
            nlink: 1,
            size: st.size as i64,
            blksize: PAGE_SIZE as i32,
            blocks: ((st.size + 511) / 512) as i64,
            ..Default::default()
        })
    }
}
