//! Per-process File Descriptor Table (`FdTable`) and `OpenFile` description.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::errno::{KResult, EBADF, EINVAL, EMFILE};
use crate::vfs::path::Dentry;
use crate::vfs::types::{FileOps, O_CLOEXEC};

pub const MAX_FDS: usize = 1024;
const MIN_FD_SLOTS: usize = 16;

/// Kernel open file description (shared across `dup` and `fork`).
pub struct OpenFile {
    pub ops: Arc<dyn FileOps>,
    pub flags: u32,
    status_flags: AtomicU32,
    pub offset: AtomicUsize,
    dir_eof: AtomicBool,
    pub dentry: Option<Arc<Dentry>>,
}

impl OpenFile {
    pub fn new(ops: Arc<dyn FileOps>, flags: u32, dentry: Option<Arc<Dentry>>) -> Arc<Self> {
        Arc::new(Self {
            ops,
            flags,
            status_flags: AtomicU32::new(flags),
            offset: AtomicUsize::new(0),
            dir_eof: AtomicBool::new(false),
            dentry,
        })
    }

    #[inline]
    pub fn get_flags(&self) -> u32 {
        self.status_flags.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_flags(&self, new_flags: u32) {
        self.status_flags.store(new_flags, Ordering::Release);
    }

    #[inline]
    pub fn get_offset(&self) -> usize {
        self.offset.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_offset(&self, off: usize) {
        self.offset.store(off, Ordering::Release);
        self.dir_eof.store(false, Ordering::Release);
    }

    #[inline]
    pub fn is_dir_eof(&self) -> bool {
        self.dir_eof.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_dir_eof(&self, eof: bool) {
        self.dir_eof.store(eof, Ordering::Release);
    }
}

/// Release and drop a closed `OpenFile` outside `Task.lock()`.
pub fn release_file(owner_pid: u32, file: Arc<OpenFile>) {
    file.ops.release(owner_pid);
    drop(file);
}

/// Release and drop multiple closed `OpenFile`s outside `Task.lock()`.
pub fn release_files(owner_pid: u32, files: Vec<Arc<OpenFile>>) {
    for file in files {
        file.ops.release(owner_pid);
        drop(file);
    }
}

#[derive(Clone)]
struct FdSlot {
    file: Arc<OpenFile>,
    cloexec: bool,
}

/// Per-process file descriptor table.
pub struct FdTable {
    slots: Vec<Option<FdSlot>>,
}

impl FdTable {
    pub fn new() -> Self {
        Self {
            slots: vec![None; MIN_FD_SLOTS],
        }
    }

    pub fn clone_for_fork(&self) -> Self {
        Self {
            slots: self.slots.clone(),
        }
    }

    fn trim_trailing(&mut self) {
        while self.slots.len() > MIN_FD_SLOTS && self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
        }
        if self.slots.capacity() > 64 && self.slots.len() <= 32 {
            self.slots.shrink_to(32);
        }
    }

    /// Take all descriptors marked `O_CLOEXEC` (caller must invoke `release_files` after dropping `Task.lock()`).
    pub fn take_cloexec(&mut self) -> Vec<Arc<OpenFile>> {
        let mut closed = Vec::new();
        for slot in self.slots.iter_mut() {
            if let Some(entry) = slot {
                if entry.cloexec {
                    if let Some(removed) = slot.take() {
                        closed.push(removed.file);
                    }
                }
            }
        }
        self.trim_trailing();
        closed
    }

    /// Take every descriptor on process exit/crash (caller must invoke `release_files` after dropping `Task.lock()`).
    pub fn take_all(&mut self) -> Vec<Arc<OpenFile>> {
        let mut closed = Vec::new();
        for slot in self.slots.iter_mut() {
            if let Some(entry) = slot.take() {
                closed.push(entry.file);
            }
        }
        closed
    }

    pub fn alloc_with_limit(
        &mut self,
        file: Arc<OpenFile>,
        cloexec: bool,
        limit: usize,
    ) -> KResult<i32> {
        self.alloc_from_with_limit(0, file, cloexec, limit)
    }

    pub fn alloc(&mut self, file: Arc<OpenFile>, cloexec: bool) -> KResult<i32> {
        self.alloc_from_with_limit(0, file, cloexec, MAX_FDS)
    }

    pub fn alloc_from_with_limit(
        &mut self,
        min_fd: usize,
        file: Arc<OpenFile>,
        cloexec: bool,
        limit: usize,
    ) -> KResult<i32> {
        let cap = limit.min(MAX_FDS);
        if min_fd >= cap {
            return Err(EMFILE);
        }
        if self.slots.len() <= min_fd {
            self.slots.resize(min_fd + 1, None);
        }
        let scan_end = self.slots.len().min(cap);
        for fd in min_fd..scan_end {
            if self.slots[fd].is_none() {
                self.slots[fd] = Some(FdSlot { file, cloexec });
                return Ok(fd as i32);
            }
        }
        if self.slots.len() >= cap {
            return Err(EMFILE);
        }
        let fd = self.slots.len();
        self.slots.push(Some(FdSlot { file, cloexec }));
        Ok(fd as i32)
    }

    pub fn alloc_from(&mut self, min_fd: usize, file: Arc<OpenFile>, cloexec: bool) -> KResult<i32> {
        self.alloc_from_with_limit(min_fd, file, cloexec, MAX_FDS)
    }

    /// Insert `file` at `fd` enforcing `limit`, returning any previously installed `OpenFile`
    /// so the caller can call `release_file` and drop it after releasing `Task.lock()`.
    pub fn insert_at_with_limit(
        &mut self,
        fd: i32,
        file: Arc<OpenFile>,
        cloexec: bool,
        limit: usize,
    ) -> KResult<Option<Arc<OpenFile>>> {
        let cap = limit.min(MAX_FDS);
        if fd < 0 || (fd as usize) >= cap {
            return Err(EBADF);
        }
        let idx = fd as usize;
        if idx >= self.slots.len() {
            self.slots.resize(idx + 1, None);
        }
        let old = self.slots[idx].take().map(|e| e.file);
        self.slots[idx] = Some(FdSlot { file, cloexec });
        Ok(old)
    }

    /// Insert `file` at `fd`, returning any previously installed `OpenFile` so the caller
    /// can call `release_file` and drop it after releasing `Task.lock()`.
    pub fn insert_at(
        &mut self,
        fd: i32,
        file: Arc<OpenFile>,
        cloexec: bool,
    ) -> KResult<Option<Arc<OpenFile>>> {
        self.insert_at_with_limit(fd, file, cloexec, MAX_FDS)
    }

    pub fn get(&self, fd: i32) -> KResult<Arc<OpenFile>> {
        if fd < 0 {
            return Err(EBADF);
        }
        self.slots
            .get(fd as usize)
            .and_then(|s| s.as_ref())
            .map(|e| e.file.clone())
            .ok_or(EBADF)
    }

    pub fn get_cloexec(&self, fd: i32) -> KResult<bool> {
        if fd < 0 {
            return Err(EBADF);
        }
        self.slots
            .get(fd as usize)
            .and_then(|s| s.as_ref())
            .map(|e| e.cloexec)
            .ok_or(EBADF)
    }

    pub fn set_cloexec(&mut self, fd: i32, cloexec: bool) -> KResult<()> {
        if fd < 0 {
            return Err(EBADF);
        }
        let entry = self
            .slots
            .get_mut(fd as usize)
            .and_then(|s| s.as_mut())
            .ok_or(EBADF)?;
        entry.cloexec = cloexec;
        Ok(())
    }

    /// Remove `fd` and return its `OpenFile` so the caller can release/drop it outside `Task.lock()`.
    pub fn close(&mut self, fd: i32) -> KResult<Arc<OpenFile>> {
        if fd < 0 {
            return Err(EBADF);
        }
        let slot = self.slots.get_mut(fd as usize).ok_or(EBADF)?;
        let entry = slot.take().ok_or(EBADF)?;
        self.trim_trailing();
        Ok(entry.file)
    }

    pub fn dup_with_limit(&mut self, old: i32, limit: usize) -> KResult<i32> {
        let file = self.get(old)?;
        self.alloc_with_limit(file, false, limit)
    }

    pub fn dup(&mut self, old: i32) -> KResult<i32> {
        self.dup_with_limit(old, MAX_FDS)
    }

    pub fn dup3_with_limit(
        &mut self,
        old: i32,
        new: i32,
        flags: u32,
        limit: usize,
    ) -> KResult<(i32, Option<Arc<OpenFile>>)> {
        if (flags & !O_CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        if old == new {
            return Err(EINVAL);
        }
        let cap = limit.min(MAX_FDS);
        if new < 0 || (new as usize) >= cap {
            return Err(EBADF);
        }
        let file = self.get(old)?;
        let cloexec = (flags & O_CLOEXEC) != 0;
        let replaced = self.insert_at_with_limit(new, file, cloexec, cap)?;
        Ok((new, replaced))
    }

    pub fn dup3(&mut self, old: i32, new: i32, flags: u32) -> KResult<(i32, Option<Arc<OpenFile>>)> {
        self.dup3_with_limit(old, new, flags, MAX_FDS)
    }
}
