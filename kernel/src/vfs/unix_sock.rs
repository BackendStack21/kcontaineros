//! Local `AF_UNIX` sockets (`socket`, `socketpair`, `bind`, `listen`, `accept`, `connect`,
//! `sendto`, `recvfrom`, `shutdown`) for UI compositor IPC and local process communication.
//! Zero external crates; buffers are volatile-scrubbed on drop.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::errno::{
    KResult, EADDRINUSE, EAGAIN, ECONNREFUSED, ECONNRESET, EINTR, EINVAL, EISCONN, ENOTCONN,
    ENOTSOCK, EOPNOTSUPP, EPIPE, EPROTONOSUPPORT,
};
use crate::proc::sched::{self, WaitQueue};
use crate::sync::{zero_slice_volatile, IrqSpinLock};
use crate::vfs::fd::OpenFile;
use crate::vfs::types::{
    FileOps, InodeId, Stat, O_NONBLOCK, POLLERR, POLLHUP, POLLIN, POLLOUT, S_IFSOCK,
};

pub const AF_UNIX: u32 = 1;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_NONBLOCK: u32 = 0o4000;
pub const SOCK_CLOEXEC: u32 = 0o2000000;

const UNIX_SOCK_DEV: u32 = 0x534F_434B; // "SOCK"
const SOCK_BUF_CAP: usize = 16 * 1024;

/// Addressing key for bound `AF_UNIX` sockets:
/// - Abstract sockets (`@name`) are string-keyed.
/// - Filesystem-path sockets are keyed by their VFS `InodeId` so DAC, `MS_RDONLY`,
///   Landlock, symlinks, and renames are enforced through the VFS.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BindKey {
    Abstract(String),
    Inode(InodeId),
}

static NEXT_SOCK_ID: AtomicU64 = AtomicU64::new(1);
static SOCK_TABLE: IrqSpinLock<BTreeMap<u64, Weak<UnixSocket>>> =
    IrqSpinLock::new(BTreeMap::new());
static BIND_TABLE: IrqSpinLock<BTreeMap<BindKey, Weak<UnixSocket>>> =
    IrqSpinLock::new(BTreeMap::new());

struct RingBuf {
    buf: Box<[u8]>,
    head: usize,
    tail: usize,
    len: usize,
    closed_rd: bool,
    closed_wr: bool,
}

impl RingBuf {
    fn new() -> Self {
        Self {
            buf: vec![0u8; SOCK_BUF_CAP].into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
            closed_rd: false,
            closed_wr: false,
        }
    }

    fn read_bytes(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        if n == 0 {
            return 0;
        }
        let first = n.min(SOCK_BUF_CAP - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        zero_slice_volatile(&mut self.buf[self.head..self.head + first]);
        let second = n - first;
        if second > 0 {
            out[first..n].copy_from_slice(&self.buf[..second]);
            zero_slice_volatile(&mut self.buf[..second]);
        }
        self.head = (self.head + n) % SOCK_BUF_CAP;
        self.len -= n;
        n
    }

    fn write_bytes(&mut self, src: &[u8]) -> usize {
        let free = SOCK_BUF_CAP - self.len;
        let n = src.len().min(free);
        if n == 0 {
            return 0;
        }
        let first = n.min(SOCK_BUF_CAP - self.tail);
        self.buf[self.tail..self.tail + first].copy_from_slice(&src[..first]);
        let second = n - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&src[first..n]);
        }
        self.tail = (self.tail + n) % SOCK_BUF_CAP;
        self.len += n;
        n
    }
}

// Note: `RingBuf::buf` (`Box<[u8]>`, 16 KiB) is scrubbed automatically by
// `KernelHeap::dealloc` -> `frame::free_order` when dropped, avoiding a redundant
// double-scrub here. Consumed bytes are still scrubbed immediately in `read_bytes`.

struct HalfPipe {
    ring: IrqSpinLock<RingBuf>,
    read_wq: WaitQueue,
    write_wq: WaitQueue,
}

impl HalfPipe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ring: IrqSpinLock::new(RingBuf::new()),
            read_wq: WaitQueue::new(),
            write_wq: WaitQueue::new(),
        })
    }
}

enum SockState {
    Unbound,
    Bound {
        key: BindKey,
    },
    Listening {
        key: BindKey,
        backlog: usize,
        pending: VecDeque<Arc<UnixSocket>>,
    },
    Connected {
        rx: Arc<HalfPipe>,
        tx: Arc<HalfPipe>,
    },
}

pub struct UnixSocket {
    id: u64,
    sock_type: u32,
    state: IrqSpinLock<SockState>,
    accept_wq: WaitQueue,
}

impl UnixSocket {
    pub fn new(sock_type: u32) -> KResult<Arc<Self>> {
        let base_type = sock_type & 0xff;
        if base_type != SOCK_STREAM && base_type != SOCK_DGRAM {
            return Err(EOPNOTSUPP);
        }
        let id = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
        let sock = Arc::new(Self {
            id,
            sock_type: base_type,
            state: IrqSpinLock::new(SockState::Unbound),
            accept_wq: WaitQueue::new(),
        });
        SOCK_TABLE.lock().insert(id, Arc::downgrade(&sock));
        Ok(sock)
    }

    pub fn new_pair(sock_type: u32) -> KResult<(Arc<Self>, Arc<Self>)> {
        let base_type = sock_type & 0xff;
        if base_type != SOCK_STREAM && base_type != SOCK_DGRAM {
            return Err(EOPNOTSUPP);
        }
        let a_to_b = HalfPipe::new();
        let b_to_a = HalfPipe::new();
        let id_a = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
        let id_b = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);

        let a = Arc::new(Self {
            id: id_a,
            sock_type: base_type,
            state: IrqSpinLock::new(SockState::Connected {
                rx: b_to_a.clone(),
                tx: a_to_b.clone(),
            }),
            accept_wq: WaitQueue::new(),
        });
        let b = Arc::new(Self {
            id: id_b,
            sock_type: base_type,
            state: IrqSpinLock::new(SockState::Connected {
                rx: a_to_b,
                tx: b_to_a,
            }),
            accept_wq: WaitQueue::new(),
        });
        {
            let mut tbl = SOCK_TABLE.lock();
            tbl.insert(id_a, Arc::downgrade(&a));
            tbl.insert(id_b, Arc::downgrade(&b));
        }
        Ok((a, b))
    }

    #[inline]
    pub fn sock_type(&self) -> u32 {
        self.sock_type
    }

    pub fn is_unbound(&self) -> bool {
        matches!(*self.state.lock(), SockState::Unbound)
    }

    pub fn bind(self: &Arc<Self>, key: BindKey) -> KResult<()> {
        if let BindKey::Abstract(ref s) = key {
            if s.is_empty() {
                return Err(EINVAL);
            }
        }
        if !matches!(*self.state.lock(), SockState::Unbound) {
            return Err(EINVAL);
        }
        let key_copy = key.clone();
        let weak_self = Arc::downgrade(self);
        {
            let mut binds = BIND_TABLE.lock();
            if let Some(existing) = binds.get(&key) {
                if existing.upgrade().is_some() {
                    return Err(EADDRINUSE);
                }
            }
            binds.insert(key_copy, weak_self);
        }
        let mut st = self.state.lock();
        if !matches!(*st, SockState::Unbound) {
            drop(st);
            let mut binds = BIND_TABLE.lock();
            if let Some(existing) = binds.get(&key) {
                if existing.ptr_eq(&Arc::downgrade(self)) {
                    binds.remove(&key);
                }
            }
            return Err(EINVAL);
        }
        *st = SockState::Bound { key };
        Ok(())
    }

    pub fn listen(&self, backlog: usize) -> KResult<()> {
        if self.sock_type != SOCK_STREAM {
            return Err(EOPNOTSUPP);
        }
        let clamped = backlog.clamp(1, 64);
        let mut st = self.state.lock();
        match &mut *st {
            SockState::Listening { backlog: b, .. } => {
                *b = clamped;
                Ok(())
            }
            SockState::Bound { .. } => {
                let prev = core::mem::replace(&mut *st, SockState::Unbound);
                if let SockState::Bound { key } = prev {
                    *st = SockState::Listening {
                        key,
                        backlog: clamped,
                        pending: VecDeque::new(),
                    };
                }
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }

    pub fn connect(&self, key: &BindKey) -> KResult<()> {
        let listener = {
            let binds = BIND_TABLE.lock();
            binds
                .get(key)
                .and_then(|w| w.upgrade())
                .ok_or(ECONNREFUSED)?
        };

        if self.sock_type != listener.sock_type {
            return Err(EPROTONOSUPPORT);
        }

        // Ensure caller is neither already connected nor a listening socket.
        {
            let st = self.state.lock();
            match *st {
                SockState::Connected { .. } => return Err(EISCONN),
                SockState::Listening { .. } => return Err(EINVAL),
                SockState::Unbound | SockState::Bound { .. } => {}
            }
        }

        // Pre-check listener state and backlog BEFORE allocating 32 KiB of HalfPipe rings.
        {
            let lst = listener.state.lock();
            match &*lst {
                SockState::Listening {
                    backlog, pending, ..
                } => {
                    if pending.len() >= *backlog {
                        return Err(EAGAIN);
                    }
                }
                _ => return Err(ECONNREFUSED),
            }
        }

        let c_to_s = HalfPipe::new();
        let s_to_c = HalfPipe::new();

        let server_end_id = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
        let server_end = Arc::new(Self {
            id: server_end_id,
            sock_type: self.sock_type,
            state: IrqSpinLock::new(SockState::Connected {
                rx: c_to_s.clone(),
                tx: s_to_c.clone(),
            }),
            accept_wq: WaitQueue::new(),
        });
        SOCK_TABLE
            .lock()
            .insert(server_end_id, Arc::downgrade(&server_end));

        {
            let mut lst = listener.state.lock();
            match &mut *lst {
                SockState::Listening {
                    backlog, pending, ..
                } => {
                    if pending.len() >= *backlog {
                        drop(lst);
                        return Err(EAGAIN);
                    }
                    pending.push_back(server_end);
                }
                _ => {
                    drop(lst);
                    return Err(ECONNREFUSED);
                }
            }
        }
        listener.accept_wq.wake_one();

        // Replace state and drop any previous state OUTSIDE `self.state.lock()`.
        let prev = {
            let mut st = self.state.lock();
            match *st {
                SockState::Connected { .. } => return Err(EISCONN),
                SockState::Listening { .. } => return Err(EINVAL),
                SockState::Unbound | SockState::Bound { .. } => core::mem::replace(
                    &mut *st,
                    SockState::Connected {
                        rx: s_to_c,
                        tx: c_to_s,
                    },
                ),
            }
        };
        drop(prev);
        Ok(())
    }

    pub fn accept(&self, nonblock: bool) -> KResult<Arc<UnixSocket>> {
        loop {
            {
                let mut st = self.state.lock();
                match &mut *st {
                    SockState::Listening { pending, .. } => {
                        if let Some(sock) = pending.pop_front() {
                            return Ok(sock);
                        }
                        if nonblock {
                            return Err(EAGAIN);
                        }
                    }
                    _ => return Err(EINVAL),
                }
            }
            self.accept_wq.wait_until(|| {
                let st = self.state.lock();
                match &*st {
                    SockState::Listening { pending, .. } => !pending.is_empty(),
                    _ => true,
                }
            });
            if sched::has_deliverable_signal() {
                return Err(EINTR);
            }
        }
    }

    pub fn shutdown(&self, how: i32) -> KResult<()> {
        if !(0..=2).contains(&how) {
            return Err(EINVAL);
        }
        let (rx, tx) = {
            let st = self.state.lock();
            match &*st {
                SockState::Connected { rx, tx } => (rx.clone(), tx.clone()),
                _ => return Err(ENOTCONN),
            }
        };
        // SHUT_RD = 0, SHUT_WR = 1, SHUT_RDWR = 2
        if how == 0 || how == 2 {
            rx.ring.lock().closed_rd = true;
            rx.write_wq.wake_all();
            rx.read_wq.wake_all();
        }
        if how == 1 || how == 2 {
            tx.ring.lock().closed_wr = true;
            tx.read_wq.wake_all();
            tx.write_wq.wake_all();
        }
        Ok(())
    }

    fn connected_pipes(&self) -> KResult<(Arc<HalfPipe>, Arc<HalfPipe>)> {
        let st = self.state.lock();
        match &*st {
            SockState::Connected { rx, tx } => Ok((rx.clone(), tx.clone())),
            _ => Err(ENOTCONN),
        }
    }
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        SOCK_TABLE.lock().remove(&self.id);
        // Release `self.state.lock()` BEFORE calling `WaitQueue::wake_all()` or touching `BIND_TABLE`.
        let prev = {
            let mut st = self.state.lock();
            core::mem::replace(&mut *st, SockState::Unbound)
        };
        match prev {
            SockState::Bound { key } | SockState::Listening { key, .. } => {
                let mut binds = BIND_TABLE.lock();
                if let Some(w) = binds.get(&key) {
                    if w.upgrade().is_none() {
                        binds.remove(&key);
                    }
                }
            }
            SockState::Connected { rx, tx } => {
                rx.ring.lock().closed_rd = true;
                rx.write_wq.wake_all();
                rx.read_wq.wake_all();
                tx.ring.lock().closed_wr = true;
                tx.read_wq.wake_all();
                tx.write_wq.wake_all();
            }
            SockState::Unbound => {}
        }
    }
}

impl FileOps for UnixSocket {
    fn read(&self, _offset: usize, buf: &mut [u8], flags: u32) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (rx, _) = self.connected_pipes()?;
        loop {
            {
                let mut r = rx.ring.lock();
                if r.len > 0 {
                    let n = r.read_bytes(buf);
                    drop(r);
                    rx.write_wq.wake_all();
                    return Ok(n);
                }
                if r.closed_wr {
                    return Ok(0);
                }
                if (flags & O_NONBLOCK) != 0 {
                    return Err(EAGAIN);
                }
            }
            rx.read_wq.wait_until(|| {
                let r = rx.ring.lock();
                r.len > 0 || r.closed_wr
            });
            if sched::has_deliverable_signal() {
                return Err(EINTR);
            }
        }
    }

    fn write(&self, _offset: usize, buf: &[u8], flags: u32) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (_, tx) = self.connected_pipes()?;
        let mut written = 0usize;
        while written < buf.len() {
            {
                let mut r = tx.ring.lock();
                if r.closed_rd || r.closed_wr {
                    return if written > 0 {
                        Ok(written)
                    } else {
                        Err(if r.closed_rd { EPIPE } else { ECONNRESET })
                    };
                }
                if r.len < SOCK_BUF_CAP {
                    let n = r.write_bytes(&buf[written..]);
                    written += n;
                    drop(r);
                    tx.read_wq.wake_all();
                    if written == buf.len() || (flags & O_NONBLOCK) != 0 {
                        return Ok(written);
                    }
                    continue;
                }
                if (flags & O_NONBLOCK) != 0 {
                    return if written > 0 { Ok(written) } else { Err(EAGAIN) };
                }
            }
            tx.write_wq.wait_until(|| {
                let r = tx.ring.lock();
                r.len < SOCK_BUF_CAP || r.closed_rd || r.closed_wr
            });
            if sched::has_deliverable_signal() {
                return if written > 0 { Ok(written) } else { Err(EINTR) };
            }
        }
        Ok(written)
    }

    fn poll_events(&self) -> u16 {
        let st = self.state.lock();
        match &*st {
            SockState::Listening { pending, .. } => {
                if !pending.is_empty() {
                    POLLIN
                } else {
                    0
                }
            }
            SockState::Connected { rx, tx } => {
                let mut mask = 0u16;
                {
                    let r = rx.ring.lock();
                    if r.len > 0 {
                        mask |= POLLIN;
                    }
                    if r.closed_wr {
                        mask |= POLLHUP;
                    }
                }
                {
                    let t = tx.ring.lock();
                    if t.closed_rd {
                        mask |= POLLERR;
                    } else if t.len < SOCK_BUF_CAP {
                        mask |= POLLOUT;
                    }
                }
                mask
            }
            _ => 0,
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: UNIX_SOCK_DEV as u64,
            ino: self.id,
            mode: S_IFSOCK | 0o600,
            nlink: 1,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(InodeId {
            dev: UNIX_SOCK_DEV,
            ino: self.id,
        })
    }

    fn is_stream(&self) -> bool {
        true
    }
}

/// Recover the underlying `Arc<UnixSocket>` from an `OpenFile` without modifying `FileOps`.
pub fn from_file(file: &OpenFile) -> KResult<Arc<UnixSocket>> {
    let id = file.ops.inode_id().ok_or(ENOTSOCK)?;
    if id.dev != UNIX_SOCK_DEV {
        return Err(ENOTSOCK);
    }
    SOCK_TABLE
        .lock()
        .get(&id.ino)
        .and_then(|w| w.upgrade())
        .ok_or(ENOTSOCK)
}
