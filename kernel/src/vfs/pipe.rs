//! Kernel pipes (`pipe2`) with volatile zero-scrubbing on drop and WaitQueue wakeups.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;

use crate::errno::{KResult, EAGAIN, EBADF, EINTR, EPIPE};
use crate::proc::sched::{self, WaitQueue};
use crate::sync::{zero_slice_volatile, IrqSpinLock};
use crate::vfs::types::{
    FileOps, Stat, O_NONBLOCK, POLLERR, POLLHUP, POLLIN, POLLOUT, S_IFIFO,
};

const PIPE_BUF_CAP: usize = 16 * 1024;

struct PipeInner {
    buf: Box<[u8]>,
    head: usize,
    tail: usize,
    len: usize,
    readers: usize,
    writers: usize,
}

impl PipeInner {
    fn new() -> Self {
        Self {
            buf: vec![0u8; PIPE_BUF_CAP].into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
            readers: 1,
            writers: 1,
        }
    }

    fn read_bytes(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        if n == 0 {
            return 0;
        }
        let first = n.min(PIPE_BUF_CAP - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        zero_slice_volatile(&mut self.buf[self.head..self.head + first]);
        let second = n - first;
        if second > 0 {
            out[first..n].copy_from_slice(&self.buf[..second]);
            zero_slice_volatile(&mut self.buf[..second]);
        }
        self.head = (self.head + n) % PIPE_BUF_CAP;
        self.len -= n;
        n
    }

    fn write_bytes(&mut self, src: &[u8]) -> usize {
        let free = PIPE_BUF_CAP - self.len;
        let n = src.len().min(free);
        if n == 0 {
            return 0;
        }
        let first = n.min(PIPE_BUF_CAP - self.tail);
        self.buf[self.tail..self.tail + first].copy_from_slice(&src[..first]);
        let second = n - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&src[first..n]);
        }
        self.tail = (self.tail + n) % PIPE_BUF_CAP;
        self.len += n;
        n
    }
}

// Note: `PipeInner::buf` (`Box<[u8]>`, 16 KiB) is scrubbed automatically by
// `KernelHeap::dealloc` -> `frame::free_order` when dropped, avoiding a redundant
// double-scrub here. Consumed bytes are still scrubbed immediately in `read_bytes`.

struct PipeShared {
    inner: IrqSpinLock<PipeInner>,
    read_wq: WaitQueue,
    write_wq: WaitQueue,
}

pub struct PipeReader {
    shared: Arc<PipeShared>,
}

pub struct PipeWriter {
    shared: Arc<PipeShared>,
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        {
            let mut st = self.shared.inner.lock();
            st.readers = st.readers.saturating_sub(1);
        }
        self.shared.write_wq.wake_all();
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        {
            let mut st = self.shared.inner.lock();
            st.writers = st.writers.saturating_sub(1);
        }
        self.shared.read_wq.wake_all();
    }
}

impl FileOps for PipeReader {
    fn read(&self, _offset: usize, buf: &mut [u8], flags: u32) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            {
                let mut st = self.shared.inner.lock();
                if st.len > 0 {
                    let n = st.read_bytes(buf);
                    drop(st);
                    self.shared.write_wq.wake_all();
                    return Ok(n);
                }
                if st.writers == 0 {
                    return Ok(0); // EOF
                }
                if (flags & O_NONBLOCK) != 0 {
                    return Err(EAGAIN);
                }
            }
            self.shared.read_wq.wait_until(|| {
                let st = self.shared.inner.lock();
                st.len > 0 || st.writers == 0
            });
            if sched::has_deliverable_signal() {
                return Err(EINTR);
            }
        }
    }

    fn write(&self, _offset: usize, _buf: &[u8], _flags: u32) -> KResult<usize> {
        Err(EBADF)
    }

    fn poll_events(&self) -> u16 {
        let st = self.shared.inner.lock();
        let mut mask = 0u16;
        if st.len > 0 {
            mask |= POLLIN;
        }
        if st.writers == 0 {
            mask |= POLLHUP;
        }
        mask
    }

    fn stat(&self) -> KResult<Stat> {
        let st = self.shared.inner.lock();
        Ok(Stat {
            mode: S_IFIFO | 0o600,
            nlink: 1,
            size: st.len as i64,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn is_stream(&self) -> bool {
        true
    }
}

impl FileOps for PipeWriter {
    fn read(&self, _offset: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Err(EBADF)
    }

    fn write(&self, _offset: usize, buf: &[u8], flags: u32) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < buf.len() {
            {
                let mut st = self.shared.inner.lock();
                if st.readers == 0 {
                    return if written > 0 { Ok(written) } else { Err(EPIPE) };
                }
                if st.len < PIPE_BUF_CAP {
                    let n = st.write_bytes(&buf[written..]);
                    written += n;
                    drop(st);
                    self.shared.read_wq.wake_all();
                    if written == buf.len() || (flags & O_NONBLOCK) != 0 {
                        return Ok(written);
                    }
                    continue;
                }
                if (flags & O_NONBLOCK) != 0 {
                    return if written > 0 { Ok(written) } else { Err(EAGAIN) };
                }
            }
            self.shared.write_wq.wait_until(|| {
                let st = self.shared.inner.lock();
                st.len < PIPE_BUF_CAP || st.readers == 0
            });
            if sched::has_deliverable_signal() {
                return if written > 0 { Ok(written) } else { Err(EINTR) };
            }
        }
        Ok(written)
    }

    fn poll_events(&self) -> u16 {
        let st = self.shared.inner.lock();
        let mut mask = 0u16;
        if st.readers == 0 {
            mask |= POLLERR;
        } else if st.len < PIPE_BUF_CAP {
            mask |= POLLOUT;
        }
        mask
    }

    fn stat(&self) -> KResult<Stat> {
        let st = self.shared.inner.lock();
        Ok(Stat {
            mode: S_IFIFO | 0o600,
            nlink: 1,
            size: st.len as i64,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn is_stream(&self) -> bool {
        true
    }
}

/// Create a connected `(reader, writer)` pipe pair.
pub fn create_pipe() -> (Arc<dyn FileOps>, Arc<dyn FileOps>) {
    let shared = Arc::new(PipeShared {
        inner: IrqSpinLock::new(PipeInner::new()),
        read_wq: WaitQueue::new(),
        write_wq: WaitQueue::new(),
    });
    (
        Arc::new(PipeReader {
            shared: shared.clone(),
        }),
        Arc::new(PipeWriter { shared }),
    )
}
