//! Linux `AF_INET` sockets: UDP (`InetUdpSocket`), ICMP (`InetIcmpSocket`), and
//! RFC 793 TCP (`InetTcpSocket`) unified behind `InetSocket: FileOps`.
//!
//! Zero external crates (`core` + `alloc` only).
//! Privacy invariant: retained `VecDeque` slices and stack buffers are volatile-scrubbed
//! on consumption/drop; heap `Vec` buffers are volatile-scrubbed by `KernelHeap::dealloc`.
//! Deadlock invariant:
//! - Lock hierarchy: `BIND_LOCK` -> leaf protocol tables (`*_SOCKETS`) / socket locks (`st.lock()`).
//! - Protocol table locks are strict leaf locks; never hold them across `st.lock()` or `Arc` drops.
//! - Socket locks are NEVER held across `net::poll()`, `net::send_ipv4_with()`, `net::wake_waiters()`,
//!   or child `InetSocket` drops.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::arch::timer;
use crate::errno::{
    KResult, EACCES, EADDRINUSE, EADDRNOTAVAIL, EAGAIN, EALREADY, ECONNREFUSED, ECONNRESET,
    EDESTADDRREQ, EINPROGRESS, EINVAL, EISCONN, EMSGSIZE, ENOBUFS, ENOMEM, ENOTCONN, ENOTSOCK,
    EOPNOTSUPP, EPERM, EPIPE, EPROTONOSUPPORT, ETIMEDOUT,
};
use crate::net::proto::{
    self, TcpHeader, ICMP_ECHO_REQUEST, ICMP_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP,
    TCP_ACK, TCP_DEFAULT_MSS, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, UDP_HDR_LEN,
};
use crate::proc::sched;
use crate::sec::cap::CAP_NET_BIND_SERVICE;
use crate::sec::SecurityContext;
use crate::sync::{zero_slice_volatile, IrqSpinLock};
use crate::vfs::fd::OpenFile;
use crate::vfs::types::{
    FileOps, InodeId, Stat, O_NONBLOCK, POLLERR, POLLHUP, POLLIN, POLLOUT, S_IFSOCK,
};

pub const AF_INET: u32 = 2;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_RAW: u32 = 3;

pub const IPPROTO_IP: u32 = 0;
pub const IPPROTO_ICMP: u32 = 1;
pub const IPPROTO_TCP: u32 = 6;
pub const IPPROTO_UDP: u32 = 17;

pub const SOL_SOCKET: u32 = 1;
pub const SO_REUSEADDR: u32 = 2;
pub const SO_TYPE: u32 = 3;
pub const SO_ERROR: u32 = 4;
pub const SO_BROADCAST: u32 = 6;
pub const SO_KEEPALIVE: u32 = 9;
pub const SO_RCVTIMEO: u32 = 20;
pub const SO_SNDTIMEO: u32 = 21;
pub const SO_RCVTIMEO_NEW: u32 = 66;
pub const SO_SNDTIMEO_NEW: u32 = 67;
pub const TCP_NODELAY: u32 = 1;

const INET_SOCK_DEV: u32 = 0x494E_4554; // "INET"
const EPHEMERAL_START: u16 = 49152;
const EPHEMERAL_COUNT: u16 = 16384; // 49152..=65535

const UDP_MAX_PAYLOAD: usize = 1472;
const UDP_RX_QUEUE_MAX: usize = 64;
const ICMP_MAX_PAYLOAD: usize = 1480;
const ICMP_RX_QUEUE_MAX: usize = 32;

const TCP_RX_BUF_CAP: usize = 64 * 1024;
const TCP_TX_BUF_CAP: usize = 32 * 1024;
const TCP_RETRANS_NS: u64 = 250_000_000; // 250 ms
const TCP_MAX_RETRIES: u8 = 4;
const TCP_CONNECT_TIMEOUT_NS: u64 = 2_500_000_000; // 2.5 s
const TCP_SEND_TIMEOUT_NS: u64 = 2_500_000_000; // 2.5 s
const TCP_TIME_WAIT_NS: u64 = 1_000_000_000; // 1.0 s

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ipv4AddrPort {
    pub ip: [u8; 4],
    pub port: u16,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct SockOpts {
    pub reuse_addr: bool,
    pub broadcast: bool,
    pub keep_alive: bool,
    pub tcp_nodelay: bool,
    pub rcv_timeout_ns: Option<u64>,
    pub snd_timeout_ns: Option<u64>,
    pub last_error: i32,
}

struct SockEntry {
    weak: Weak<InetSocket>,
    port: u16,
    is_raw: bool,
}

static NEXT_INET_SOCK_ID: AtomicU64 = AtomicU64::new(1);
static BIND_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
static INET_SOCK_TABLE: IrqSpinLock<BTreeMap<u64, SockEntry>> = IrqSpinLock::new(BTreeMap::new());
static UDP_SOCKETS: IrqSpinLock<BTreeMap<u64, SockEntry>> = IrqSpinLock::new(BTreeMap::new());
static ICMP_SOCKETS: IrqSpinLock<BTreeMap<u64, SockEntry>> = IrqSpinLock::new(BTreeMap::new());
static TCP_SOCKETS: IrqSpinLock<BTreeMap<u64, SockEntry>> = IrqSpinLock::new(BTreeMap::new());

/// Count of TCP sockets with an armed retransmit or `TIME_WAIT` timer (fast-path skip when 0).
static ACTIVE_TCP_TIMERS: AtomicUsize = AtomicUsize::new(0);
/// Earliest armed TCP timer deadline in ns (`u64::MAX` when no TCP timers are armed).
static NEXT_TCP_TIMER_NS: AtomicU64 = AtomicU64::new(u64::MAX);
/// Count of TCP sockets with a deferred/coalesced ACK pending flush.
static PENDING_TCP_ACKS: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub(crate) fn next_tcp_timer_ns() -> u64 {
    if ACTIVE_TCP_TIMERS.load(Ordering::Acquire) == 0 {
        u64::MAX
    } else {
        NEXT_TCP_TIMER_NS.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------
// Small Inline Candidate Container (avoids RX-path heap Vec allocation)
// ---------------------------------------------------------------------------

struct SmallSocks {
    inline: [Option<Arc<InetSocket>>; 8],
    len: usize,
    overflow: Vec<Arc<InetSocket>>,
}

impl SmallSocks {
    fn new() -> Self {
        Self {
            inline: [None, None, None, None, None, None, None, None],
            len: 0,
            overflow: Vec::new(),
        }
    }

    fn push(&mut self, sock: Arc<InetSocket>) {
        if self.len < self.inline.len() {
            self.inline[self.len] = Some(sock);
            self.len += 1;
        } else {
            self.overflow.push(sock);
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0 && self.overflow.is_empty()
    }

    fn for_each(&self, mut f: impl FnMut(&Arc<InetSocket>) -> bool) {
        for slot in &self.inline[..self.len] {
            if let Some(ref s) = slot {
                if !f(s) {
                    return;
                }
            }
        }
        for s in &self.overflow {
            if !f(s) {
                return;
            }
        }
    }
}

fn collect_by_port(table: &IrqSpinLock<BTreeMap<u64, SockEntry>>, port: u16) -> SmallSocks {
    let mut out = SmallSocks::new();
    let tbl = table.lock();
    for e in tbl.values() {
        if e.port == port {
            if let Some(arc) = e.weak.upgrade() {
                out.push(arc);
            }
        }
    }
    out
}

fn collect_icmp_candidates(icmp_id: u16) -> SmallSocks {
    let mut out = SmallSocks::new();
    let tbl = ICMP_SOCKETS.lock();
    for e in tbl.values() {
        if e.is_raw || e.port == icmp_id {
            if let Some(arc) = e.weak.upgrade() {
                out.push(arc);
            }
        }
    }
    out
}

fn snapshot_all_tcp() -> Vec<Arc<InetSocket>> {
    let tbl = TCP_SOCKETS.lock();
    let mut out = Vec::with_capacity(tbl.len());
    for e in tbl.values() {
        if let Some(arc) = e.weak.upgrade() {
            out.push(arc);
        }
    }
    out
}

fn set_table_port(table: &IrqSpinLock<BTreeMap<u64, SockEntry>>, id: u64, port: u16) {
    if let Some(e) = table.lock().get_mut(&id) {
        e.port = port;
    }
}

fn prune_dead_entries(table: &IrqSpinLock<BTreeMap<u64, SockEntry>>) {
    let mut dead = [0u64; 16];
    let mut n = 0usize;
    {
        let tbl = table.lock();
        for (&id, e) in tbl.iter() {
            if e.weak.strong_count() == 0 && n < dead.len() {
                dead[n] = id;
                n += 1;
            }
        }
    }
    if n > 0 {
        let mut tbl = table.lock();
        for &id in &dead[..n] {
            if let Some(e) = tbl.get(&id) {
                if e.weak.strong_count() == 0 {
                    tbl.remove(&id);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Scrubbing, Port Allocation & Sequence Number Helpers
// ---------------------------------------------------------------------------

#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn scrub_vecdeque(q: &mut VecDeque<u8>) {
    let (a, b) = q.as_mut_slices();
    zero_slice_volatile(a);
    zero_slice_volatile(b);
    q.clear();
}

fn discard_vecdeque(q: &mut VecDeque<u8>, count: usize) {
    let n = count.min(q.len());
    if n == 0 {
        return;
    }
    let (a, b) = q.as_mut_slices();
    let first = n.min(a.len());
    zero_slice_volatile(&mut a[..first]);
    let second = n - first;
    if second > 0 {
        zero_slice_volatile(&mut b[..second]);
    }
    q.drain(..n);
}

fn consume_vecdeque(q: &mut VecDeque<u8>, out: &mut [u8]) -> usize {
    let n = out.len().min(q.len());
    if n == 0 {
        return 0;
    }
    let (a, b) = q.as_mut_slices();
    let first = n.min(a.len());
    out[..first].copy_from_slice(&a[..first]);
    zero_slice_volatile(&mut a[..first]);
    let second = n - first;
    if second > 0 {
        out[first..n].copy_from_slice(&b[..second]);
        zero_slice_volatile(&mut b[..second]);
    }
    q.drain(..n);
    n
}

fn peek_vecdeque(q: &VecDeque<u8>, out: &mut [u8]) -> usize {
    let n = out.len().min(q.len());
    if n == 0 {
        return 0;
    }
    let (a, b) = q.as_slices();
    let first = n.min(a.len());
    out[..first].copy_from_slice(&a[..first]);
    let second = n - first;
    if second > 0 {
        out[first..n].copy_from_slice(&b[..second]);
    }
    n
}

fn insertion_sort_u16(slice: &mut [u16]) {
    for i in 1..slice.len() {
        let key = slice[i];
        let mut j = i;
        while j > 0 && slice[j - 1] > key {
            slice[j] = slice[j - 1];
            j -= 1;
        }
        slice[j] = key;
    }
}

/// Caller must hold `BIND_LOCK` and must have sampled `rand_seed` BEFORE acquiring `BIND_LOCK`.
/// Reads port index directly with zero `Arc` upgrades or socket locks, and avoids heap allocation
/// on the 99.9% non-colliding fast path.
fn alloc_ephemeral_port_locked(is_tcp: bool, rand_seed: u64) -> KResult<u16> {
    let table = if is_tcp { &TCP_SOCKETS } else { &UDP_SOCKETS };
    let start_off = (rand_seed as u16) % EPHEMERAL_COUNT;
    let first_cand = EPHEMERAL_START + start_off;

    let mut used: Vec<u16> = Vec::new();
    {
        let tbl = table.lock();
        let mut first_busy = false;
        for e in tbl.values() {
            if e.port == first_cand && e.weak.strong_count() > 0 {
                first_busy = true;
                break;
            }
        }
        if !first_busy {
            return Ok(first_cand);
        }
        let _ = used.try_reserve(tbl.len());
        for e in tbl.values() {
            if e.port >= EPHEMERAL_START && e.weak.strong_count() > 0 {
                if used.len() == used.capacity() && used.try_reserve(16).is_err() {
                    return Err(ENOMEM);
                }
                used.push(e.port);
            }
        }
    }
    insertion_sort_u16(&mut used);
    for delta in 1..EPHEMERAL_COUNT {
        let port = EPHEMERAL_START + ((start_off.wrapping_add(delta)) % EPHEMERAL_COUNT);
        if used.binary_search(&port).is_err() {
            return Ok(port);
        }
    }
    Err(EADDRINUSE)
}

/// Allocate a unique non-privileged `icmp_id` (`1024..=32767`) for a `SOCK_DGRAM` ICMP socket.
/// Caller must hold `BIND_LOCK` and must have sampled `rand_seed` BEFORE acquiring `BIND_LOCK`.
fn alloc_icmp_id_locked(rand_seed: u64) -> KResult<u16> {
    const START: u16 = 1024;
    const COUNT: u16 = 31744; // 1024..=32767
    let start_off = (rand_seed as u16) % COUNT;
    let first_cand = START + start_off;

    let mut used: Vec<u16> = Vec::new();
    {
        let tbl = ICMP_SOCKETS.lock();
        let mut first_busy = false;
        for e in tbl.values() {
            if !e.is_raw && e.port == first_cand && e.weak.strong_count() > 0 {
                first_busy = true;
                break;
            }
        }
        if !first_busy {
            return Ok(first_cand);
        }
        let _ = used.try_reserve(tbl.len());
        for e in tbl.values() {
            if !e.is_raw && e.weak.strong_count() > 0 {
                if used.len() == used.capacity() && used.try_reserve(16).is_err() {
                    return Err(ENOMEM);
                }
                used.push(e.port);
            }
        }
    }
    insertion_sort_u16(&mut used);
    for delta in 1..COUNT {
        let id = START + ((start_off.wrapping_add(delta)) % COUNT);
        if used.binary_search(&id).is_err() {
            return Ok(id);
        }
    }
    Err(EADDRINUSE)
}

fn deadline_from_opt(timeout_ns: Option<u64>) -> Option<u64> {
    timeout_ns.map(|d| timer::monotonic_ns().saturating_add(d))
}

fn validate_bind_ip(ip: [u8; 4]) -> KResult<()> {
    if ip == [0; 4] || super::is_loopback(ip) {
        return Ok(());
    }
    let our = super::our_ip();
    if our != [0; 4] && ip == our {
        return Ok(());
    }
    Err(EADDRNOTAVAIL)
}

/// Select and validate source IPv4 address for `(local_ip, dst_ip)`.
/// Rejects sending from a loopback-bound socket to a non-loopback destination (`[R1-SEC-5]`).
fn select_src_ip_checked(local_ip: [u8; 4], dst_ip: [u8; 4]) -> KResult<[u8; 4]> {
    if super::is_loopback(dst_ip) {
        return Ok(if super::is_loopback(local_ip) {
            local_ip
        } else {
            [127, 0, 0, 1]
        });
    }
    if super::is_loopback(local_ip) {
        return Err(EINVAL);
    }
    if local_ip != [0; 4] {
        Ok(local_ip)
    } else {
        let our = super::our_ip();
        if our == [0; 4] {
            Err(super::ENETUNREACH)
        } else {
            Ok(our)
        }
    }
}

fn current_euid() -> u32 {
    if sched::current_pid() == 0 {
        0
    } else {
        sched::current_task().lock().sec.euid
    }
}

// ---------------------------------------------------------------------------
// Datagram Queue (shared by UDP & ICMP)
// ---------------------------------------------------------------------------

struct Datagram {
    src: Ipv4AddrPort,
    data: Vec<u8>,
}

struct DgramRx {
    queue: VecDeque<Datagram>,
    shut_rd: bool,
}

impl DgramRx {
    const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            shut_rd: false,
        }
    }

    fn try_read(&mut self, out: &mut [u8], peek: bool) -> Option<(usize, Ipv4AddrPort)> {
        if peek {
            if let Some(pkt) = self.queue.front() {
                let n = out.len().min(pkt.data.len());
                out[..n].copy_from_slice(&pkt.data[..n]);
                return Some((n, pkt.src));
            }
        } else if let Some(pkt) = self.queue.pop_front() {
            let n = out.len().min(pkt.data.len());
            out[..n].copy_from_slice(&pkt.data[..n]);
            let src = pkt.src;
            return Some((n, src));
        }
        if self.shut_rd {
            return Some((0, Ipv4AddrPort::default()));
        }
        None
    }

    #[inline]
    fn is_ready(&self) -> bool {
        !self.queue.is_empty() || self.shut_rd
    }
}

/// Shared blocking/non-blocking datagram receive path for UDP and ICMP (`[R1-PERF-9]`).
#[inline(never)]
fn recvfrom_dgram(
    out: &mut [u8],
    nonblock: bool,
    peek: bool,
    deadline: Option<u64>,
    try_pop: &mut dyn FnMut(&mut [u8], bool) -> Option<(usize, Ipv4AddrPort)>,
    is_ready: &mut dyn FnMut() -> bool,
) -> KResult<(usize, Ipv4AddrPort)> {
    let mut polled_nonblock = false;
    loop {
        if let Some(res) = try_pop(out, peek) {
            return Ok(res);
        }
        if nonblock {
            if !polled_nonblock {
                polled_nonblock = true;
                super::poll();
                continue;
            }
            return Err(EAGAIN);
        }
        let ready = super::wait_net_event(deadline, is_ready)?;
        if !ready {
            return Err(EAGAIN);
        }
    }
}

// ---------------------------------------------------------------------------
// UDP & ICMP Socket State
// ---------------------------------------------------------------------------

struct UdpState {
    local: Ipv4AddrPort,
    peer: Option<Ipv4AddrPort>,
    rx: DgramRx,
    shut_wr: bool,
    opts: SockOpts,
}

impl UdpState {
    fn new() -> Self {
        Self {
            local: Ipv4AddrPort::default(),
            peer: None,
            rx: DgramRx::new(),
            shut_wr: false,
            opts: SockOpts::default(),
        }
    }
}

struct IcmpState {
    is_raw: bool,
    bound: bool,
    icmp_id: u16,
    local_ip: [u8; 4],
    peer: Option<Ipv4AddrPort>,
    rx: DgramRx,
    shut_wr: bool,
    opts: SockOpts,
}

impl IcmpState {
    fn new(is_raw: bool, icmp_id: u16) -> Self {
        Self {
            is_raw,
            bound: false,
            icmp_id,
            local_ip: [0; 4],
            peer: None,
            rx: DgramRx::new(),
            shut_wr: false,
            opts: SockOpts::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// TCP Socket State (RFC 793 + RFC 5961 §3.2)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    TimeWait,
}

/// Zero-allocation retransmit metadata; data payload is backed by `TcpInner::snd_buf`.
#[derive(Copy, Clone)]
struct RetransmitEntry {
    seq: u32,
    ack: u32,
    flags: u8,
    mss: Option<u16>,
    sent_at_ns: u64,
    retries: u8,
}

/// Stack-allocated TCP header descriptor (zero heap allocation; pairs with borrowed `&[u8]`).
#[derive(Copy, Clone)]
struct OutgoingTcpHdr {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
}

struct TcpInner {
    state: TcpState,
    local: Ipv4AddrPort,
    remote: Ipv4AddrPort,
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u16,
    rcv_nxt: u32,
    peer_mss: u16,
    rx_buf: VecDeque<u8>,
    snd_buf: VecDeque<u8>,
    peer_fin: bool,
    shut_rd: bool,
    shut_wr: bool,
    rst_received: bool,
    backlog: usize,
    accept_queue: VecDeque<Arc<InetSocket>>,
    syn_children: Vec<Arc<InetSocket>>,
    parent_listener: Option<Weak<InetSocket>>,
    retrans: Option<RetransmitEntry>,
    time_wait_since_ns: u64,
    timer_armed: bool,
    pending_ack: bool,
    unacked_rx_segs: u8,
    opts: SockOpts,
}

impl TcpInner {
    fn new() -> Self {
        Self {
            state: TcpState::Closed,
            local: Ipv4AddrPort::default(),
            remote: Ipv4AddrPort::default(),
            snd_una: 0,
            snd_nxt: 0,
            snd_wnd: 65535,
            rcv_nxt: 0,
            peer_mss: TCP_DEFAULT_MSS,
            rx_buf: VecDeque::new(),
            snd_buf: VecDeque::new(),
            peer_fin: false,
            shut_rd: false,
            shut_wr: false,
            rst_received: false,
            backlog: 0,
            accept_queue: VecDeque::new(),
            syn_children: Vec::new(),
            parent_listener: None,
            retrans: None,
            time_wait_since_ns: 0,
            timer_armed: false,
            pending_ack: false,
            unacked_rx_segs: 0,
            opts: SockOpts::default(),
        }
    }

    #[inline]
    fn rcv_window(&self) -> u16 {
        TCP_RX_BUF_CAP.saturating_sub(self.rx_buf.len()).min(65535) as u16
    }

    fn timer_deadline(&self) -> Option<u64> {
        let mut dl: Option<u64> = None;
        if let Some(ref r) = self.retrans {
            let d = r.sent_at_ns.saturating_add(TCP_RETRANS_NS);
            dl = Some(match dl {
                Some(cur) => cur.min(d),
                None => d,
            });
        }
        if self.state == TcpState::TimeWait {
            let d = self.time_wait_since_ns.saturating_add(TCP_TIME_WAIT_NS);
            dl = Some(match dl {
                Some(cur) => cur.min(d),
                None => d,
            });
        }
        dl
    }

    fn sync_timer(&mut self) {
        match self.timer_deadline() {
            Some(dl) => {
                if !self.timer_armed {
                    self.timer_armed = true;
                    ACTIVE_TCP_TIMERS.fetch_add(1, Ordering::AcqRel);
                }
                NEXT_TCP_TIMER_NS.fetch_min(dl, Ordering::AcqRel);
            }
            None => {
                if self.timer_armed {
                    self.timer_armed = false;
                    let prev = ACTIVE_TCP_TIMERS.fetch_sub(1, Ordering::AcqRel);
                    if prev == 1 {
                        NEXT_TCP_TIMER_NS.store(u64::MAX, Ordering::Release);
                    }
                }
            }
        }
    }

    fn set_pending_ack(&mut self, pending: bool) {
        if pending && !self.pending_ack {
            self.pending_ack = true;
            PENDING_TCP_ACKS.fetch_add(1, Ordering::AcqRel);
        } else if !pending && self.pending_ack {
            self.pending_ack = false;
            self.unacked_rx_segs = 0;
            PENDING_TCP_ACKS.fetch_sub(1, Ordering::AcqRel);
        } else if !pending {
            self.unacked_rx_segs = 0;
        }
    }

    fn make_hdr(&self, seq: u32, ack: u32, flags: u8, mss: Option<u16>) -> OutgoingTcpHdr {
        let src_ip = if super::is_loopback(self.remote.ip) {
            if super::is_loopback(self.local.ip) {
                self.local.ip
            } else {
                [127, 0, 0, 1]
            }
        } else if self.local.ip != [0; 4] {
            self.local.ip
        } else {
            super::our_ip()
        };
        OutgoingTcpHdr {
            src_ip,
            dst_ip: self.remote.ip,
            src_port: self.local.port,
            dst_port: self.remote.port,
            seq,
            ack,
            flags,
            window: self.rcv_window(),
            mss,
        }
    }
}

impl Drop for TcpInner {
    fn drop(&mut self) {
        scrub_vecdeque(&mut self.rx_buf);
        scrub_vecdeque(&mut self.snd_buf);
        self.retrans = None;
        self.state = TcpState::Closed;
        self.sync_timer();
        self.set_pending_ack(false);
    }
}

#[inline(never)]
fn send_tcp_hdr_inner(seg: OutgoingTcpHdr, payload: &[u8], nowait: bool) -> KResult<()> {
    let hdr_len = if seg.mss.is_some() {
        proto::TCP_MSS_HDR_LEN
    } else {
        proto::TCP_MIN_HDR_LEN
    };
    let l4_len = hdr_len.checked_add(payload.len()).ok_or(EMSGSIZE)?;
    super::send_ipv4_with(
        seg.src_ip,
        seg.dst_ip,
        IP_PROTO_TCP,
        l4_len,
        nowait,
        &mut |out| {
            proto::encode_tcp(
                seg.src_ip,
                seg.dst_ip,
                seg.src_port,
                seg.dst_port,
                seg.seq,
                seg.ack,
                seg.flags,
                seg.window,
                seg.mss,
                payload,
                out,
            )
        },
    )
}

#[inline]
fn send_tcp_hdr(seg: OutgoingTcpHdr, payload: &[u8]) -> KResult<()> {
    send_tcp_hdr_inner(seg, payload, false)
}

#[inline]
fn send_tcp_hdr_nowait(seg: OutgoingTcpHdr, payload: &[u8]) -> KResult<()> {
    send_tcp_hdr_inner(seg, payload, true)
}

// ---------------------------------------------------------------------------
// Unified `InetSocket` (`FileOps`)
// ---------------------------------------------------------------------------

enum InetKind {
    Udp(IrqSpinLock<UdpState>),
    Icmp(IrqSpinLock<IcmpState>),
    Tcp(IrqSpinLock<TcpInner>),
}

pub struct InetSocket {
    id: u64,
    sock_type: u32,
    owner_euid: u32,
    kind: InetKind,
}

impl InetSocket {
    fn register_new(
        sock_type: u32,
        owner_euid: u32,
        init_port: u16,
        is_raw_icmp: bool,
        kind: InetKind,
    ) -> Arc<Self> {
        let id = NEXT_INET_SOCK_ID.fetch_add(1, Ordering::Relaxed);
        let sock = Arc::new(Self {
            id,
            sock_type,
            owner_euid,
            kind,
        });
        let weak = Arc::downgrade(&sock);
        let entry = SockEntry {
            weak: weak.clone(),
            port: init_port,
            is_raw: is_raw_icmp,
        };
        INET_SOCK_TABLE.lock().insert(
            id,
            SockEntry {
                weak,
                port: init_port,
                is_raw: is_raw_icmp,
            },
        );
        match &sock.kind {
            InetKind::Udp(_) => {
                UDP_SOCKETS.lock().insert(id, entry);
            }
            InetKind::Icmp(_) => {
                ICMP_SOCKETS.lock().insert(id, entry);
            }
            InetKind::Tcp(_) => {
                TCP_SOCKETS.lock().insert(id, entry);
            }
        }
        sock
    }

    pub fn bind(&self, addr: Ipv4AddrPort, sec: &SecurityContext) -> KResult<()> {
        validate_bind_ip(addr.ip)?;
        if addr.port > 0 && addr.port < 1024 && !sec.has_cap(CAP_NET_BIND_SERVICE) {
            return Err(EACCES);
        }

        // [R9-PERF-2]: Sample RNG seed strictly before BIND_LOCK (avoids VirtIO-RNG reseed
        // under IrqSpinLock) and declare `drop_peers` before `_bind_guard` so peer Arcs drop
        // strictly AFTER BIND_LOCK is released (Rust drops locals in reverse declaration order).
        let rand_seed = if addr.port == 0 {
            crate::sec::rng::next_u64()
        } else {
            0
        };
        let drop_peers: SmallSocks;
        let _bind_guard = BIND_LOCK.lock();
        match &self.kind {
            InetKind::Udp(st) => {
                let reuse = {
                    let s = st.lock();
                    if s.local.port != 0 {
                        return Err(EINVAL);
                    }
                    s.opts.reuse_addr
                };
                let port = if addr.port == 0 {
                    alloc_ephemeral_port_locked(false, rand_seed)?
                } else {
                    addr.port
                };
                if addr.port != 0 {
                    drop_peers = collect_by_port(&UDP_SOCKETS, port);
                    let mut conflict = false;
                    drop_peers.for_each(|p| {
                        if p.id == self.id {
                            return true;
                        }
                        if let InetKind::Udp(ref pst) = p.kind {
                            let ps = pst.lock();
                            if ps.local.port == port {
                                let overlap = ps.local.ip == [0; 4]
                                    || addr.ip == [0; 4]
                                    || ps.local.ip == addr.ip;
                                if overlap {
                                    let same_owner = self.owner_euid == p.owner_euid
                                        || sec.has_cap(CAP_NET_BIND_SERVICE);
                                    if !(reuse && ps.opts.reuse_addr && same_owner) {
                                        conflict = true;
                                        return false;
                                    }
                                }
                            }
                        }
                        true
                    });
                    if conflict {
                        return Err(EADDRINUSE);
                    }
                }
                let mut s = st.lock();
                if s.local.port != 0 {
                    return Err(EINVAL);
                }
                s.local = Ipv4AddrPort { ip: addr.ip, port };
                drop(s);
                set_table_port(&UDP_SOCKETS, self.id, port);
                Ok(())
            }
            InetKind::Icmp(st) => {
                let is_raw = {
                    let s = st.lock();
                    if s.bound {
                        return Err(EINVAL);
                    }
                    s.is_raw
                };
                let new_id = if addr.port != 0 {
                    if !is_raw {
                        let tbl = ICMP_SOCKETS.lock();
                        for (&pid, e) in tbl.iter() {
                            if pid != self.id
                                && !e.is_raw
                                && e.port == addr.port
                                && e.weak.strong_count() > 0
                            {
                                return Err(EADDRINUSE);
                            }
                        }
                    }
                    addr.port
                } else {
                    st.lock().icmp_id
                };
                {
                    let mut s = st.lock();
                    if s.bound {
                        return Err(EINVAL);
                    }
                    s.local_ip = addr.ip;
                    s.icmp_id = new_id;
                    s.bound = true;
                }
                set_table_port(&ICMP_SOCKETS, self.id, new_id);
                Ok(())
            }
            InetKind::Tcp(st) => {
                let reuse = {
                    let s = st.lock();
                    if s.state != TcpState::Closed || s.local.port != 0 {
                        return Err(EINVAL);
                    }
                    s.opts.reuse_addr
                };
                let port = if addr.port == 0 {
                    alloc_ephemeral_port_locked(true, rand_seed)?
                } else {
                    addr.port
                };
                if addr.port != 0 {
                    drop_peers = collect_by_port(&TCP_SOCKETS, port);
                    let mut conflict = false;
                    drop_peers.for_each(|p| {
                        if p.id == self.id {
                            return true;
                        }
                        if let InetKind::Tcp(ref pst) = p.kind {
                            let ps = pst.lock();
                            if ps.local.port == port {
                                let overlap = ps.local.ip == [0; 4]
                                    || addr.ip == [0; 4]
                                    || ps.local.ip == addr.ip;
                                if overlap {
                                    let same_owner = self.owner_euid == p.owner_euid
                                        || sec.has_cap(CAP_NET_BIND_SERVICE);
                                    let allowed = if ps.state == TcpState::TimeWait {
                                        reuse && same_owner
                                    } else if ps.local.ip == addr.ip {
                                        // Disallow sharing identical (ip, port) with active Listen
                                        // or any active non-TimeWait TCP connection.
                                        false
                                    } else {
                                        reuse && ps.opts.reuse_addr && same_owner
                                    };
                                    if !allowed {
                                        conflict = true;
                                        return false;
                                    }
                                }
                            }
                        }
                        true
                    });
                    if conflict {
                        return Err(EADDRINUSE);
                    }
                }
                let mut s = st.lock();
                if s.state != TcpState::Closed || s.local.port != 0 {
                    return Err(EINVAL);
                }
                s.local = Ipv4AddrPort { ip: addr.ip, port };
                drop(s);
                set_table_port(&TCP_SOCKETS, self.id, port);
                Ok(())
            }
        }
    }

    pub fn listen(&self, backlog: usize) -> KResult<()> {
        let InetKind::Tcp(ref st) = self.kind else {
            return Err(EOPNOTSUPP);
        };
        let rand_seed = crate::sec::rng::next_u64();
        let _bind_guard = BIND_LOCK.lock();
        let need_port = {
            let s = st.lock();
            if !matches!(s.state, TcpState::Closed | TcpState::Listen) {
                return Err(EINVAL);
            }
            s.local.port == 0
        };
        let ephem = if need_port {
            Some(alloc_ephemeral_port_locked(true, rand_seed)?)
        } else {
            None
        };
        let assigned_port = {
            let mut s = st.lock();
            if let Some(p) = ephem {
                if s.local.port == 0 {
                    s.local.port = p;
                }
            }
            s.state = TcpState::Listen;
            s.backlog = backlog.clamp(1, 64);
            s.local.port
        };
        set_table_port(&TCP_SOCKETS, self.id, assigned_port);
        Ok(())
    }

    pub fn accept(&self, nonblock: bool) -> KResult<(Arc<InetSocket>, Ipv4AddrPort)> {
        let InetKind::Tcp(ref st) = self.kind else {
            return Err(EOPNOTSUPP);
        };
        let deadline = {
            let s = st.lock();
            if s.state != TcpState::Listen {
                return Err(EINVAL);
            }
            deadline_from_opt(s.opts.rcv_timeout_ns)
        };

        let mut polled_nonblock = false;
        loop {
            {
                let mut s = st.lock();
                if s.state != TcpState::Listen {
                    return Err(EINVAL);
                }
                if let Some(child) = s.accept_queue.pop_front() {
                    drop(s);
                    let peer = child.getpeername().unwrap_or_default();
                    return Ok((child, peer));
                }
            }
            if nonblock {
                if !polled_nonblock {
                    polled_nonblock = true;
                    super::poll();
                    continue;
                }
                return Err(EAGAIN);
            }
            let ready = super::wait_net_event(deadline, &mut || {
                let s = st.lock();
                s.state != TcpState::Listen || !s.accept_queue.is_empty()
            })?;
            if !ready {
                return Err(EAGAIN);
            }
        }
    }

    pub fn connect(&self, dst: Ipv4AddrPort, nonblock: bool) -> KResult<()> {
        match &self.kind {
            InetKind::Udp(st) => {
                if dst.port == 0 || dst.ip == [0; 4] {
                    return Err(EINVAL);
                }
                let rand_seed = crate::sec::rng::next_u64();
                let _bind_guard = BIND_LOCK.lock();
                let (need_port, local_ip, allow_bcast) = {
                    let s = st.lock();
                    (s.local.port == 0, s.local.ip, s.opts.broadcast)
                };
                if super::is_broadcast_dst(dst.ip) && !allow_bcast {
                    return Err(EACCES);
                }
                let _ = select_src_ip_checked(local_ip, dst.ip)?;
                let ephem = if need_port {
                    Some(alloc_ephemeral_port_locked(false, rand_seed)?)
                } else {
                    None
                };
                let port = {
                    let mut s = st.lock();
                    if let Some(p) = ephem {
                        if s.local.port == 0 {
                            s.local.port = p;
                        }
                    }
                    s.peer = Some(dst);
                    s.local.port
                };
                set_table_port(&UDP_SOCKETS, self.id, port);
                Ok(())
            }
            InetKind::Icmp(st) => {
                if dst.ip == [0; 4] {
                    return Err(EINVAL);
                }
                let (local_ip, allow_bcast) = {
                    let s = st.lock();
                    (s.local_ip, s.opts.broadcast)
                };
                if super::is_broadcast_dst(dst.ip) && !allow_bcast {
                    return Err(EACCES);
                }
                let _ = select_src_ip_checked(local_ip, dst.ip)?;
                st.lock().peer = Some(dst);
                Ok(())
            }
            InetKind::Tcp(st) => {
                // [R1-SEC-11]: TCP connect requires unicast non-zero, non-broadcast destination.
                if dst.port == 0 || !proto::is_unicast_ip(dst.ip) || super::is_broadcast_dst(dst.ip)
                {
                    return Err(EINVAL);
                }
                // [R9-PERF-2]: Sample RNG seeds strictly BEFORE acquiring BIND_LOCK.
                let port_seed = crate::sec::rng::next_u64();
                let iss = crate::sec::rng::next_u64() as u32;
                let syn_hdr = {
                    let _bind_guard = BIND_LOCK.lock();
                    let (need_port, local_ip) = {
                        let s = st.lock();
                        match s.state {
                            TcpState::Established => return Err(EISCONN),
                            TcpState::SynSent => return Err(EALREADY),
                            TcpState::Closed => (s.local.port == 0, s.local.ip),
                            _ => return Err(EINVAL),
                        }
                    };
                    let src_ip = select_src_ip_checked(local_ip, dst.ip)?;
                    let ephem = if need_port {
                        Some(alloc_ephemeral_port_locked(true, port_seed)?)
                    } else {
                        None
                    };
                    let now = timer::monotonic_ns();
                    let (hdr, port) = {
                        let mut s = st.lock();
                        if s.state != TcpState::Closed {
                            return Err(EINVAL);
                        }
                        if let Some(p) = ephem {
                            if s.local.port == 0 {
                                s.local.port = p;
                            }
                        }
                        s.local.ip = src_ip;
                        s.remote = dst;
                        s.state = TcpState::SynSent;
                        s.snd_una = iss;
                        s.snd_nxt = iss.wrapping_add(1);
                        s.rcv_nxt = 0;
                        s.peer_fin = false;
                        s.rst_received = false;
                        s.opts.last_error = 0;
                        s.retrans = Some(RetransmitEntry {
                            seq: iss,
                            ack: 0,
                            flags: TCP_SYN,
                            mss: Some(TCP_DEFAULT_MSS),
                            sent_at_ns: now,
                            retries: 0,
                        });
                        s.sync_timer();
                        (
                            s.make_hdr(iss, 0, TCP_SYN, Some(TCP_DEFAULT_MSS)),
                            s.local.port,
                        )
                    };
                    set_table_port(&TCP_SOCKETS, self.id, port);
                    hdr
                };

                if let Err(e) = send_tcp_hdr(syn_hdr, &[]) {
                    let mut s = st.lock();
                    s.state = TcpState::Closed;
                    s.retrans = None;
                    s.sync_timer();
                    return Err(e);
                }

                if nonblock {
                    let cur = st.lock().state;
                    return match cur {
                        TcpState::Established | TcpState::CloseWait => Ok(()),
                        TcpState::SynSent => Err(EINPROGRESS),
                        _ => Err(ECONNREFUSED),
                    };
                }

                let deadline = timer::monotonic_ns().saturating_add(TCP_CONNECT_TIMEOUT_NS);
                let completed = super::wait_net_event(Some(deadline), &mut || {
                    st.lock().state != TcpState::SynSent
                })?;
                let mut s = st.lock();
                match s.state {
                    TcpState::Established | TcpState::CloseWait => Ok(()),
                    TcpState::Closed if s.rst_received => Err(ECONNREFUSED),
                    TcpState::Closed => Err(ETIMEDOUT),
                    TcpState::SynSent if !completed => {
                        s.state = TcpState::Closed;
                        s.retrans = None;
                        s.sync_timer();
                        Err(ETIMEDOUT)
                    }
                    _ => Err(ECONNREFUSED),
                }
            }
        }
    }

    pub fn sendto(
        &self,
        data: &[u8],
        dest: Option<Ipv4AddrPort>,
        nonblock: bool,
    ) -> KResult<usize> {
        match &self.kind {
            InetKind::Udp(st) => {
                if data.len() > UDP_MAX_PAYLOAD {
                    return Err(EMSGSIZE);
                }
                let (dst, need_port, local_ip, allow_bcast) = {
                    let s = st.lock();
                    if s.shut_wr {
                        return Err(EPIPE);
                    }
                    let d = dest.or(s.peer).ok_or(EDESTADDRREQ)?;
                    if d.port == 0 || d.ip == [0; 4] {
                        return Err(EINVAL);
                    }
                    (d, s.local.port == 0, s.local.ip, s.opts.broadcast)
                };
                if super::is_broadcast_dst(dst.ip) && !allow_bcast {
                    return Err(EACCES);
                }
                let src_ip = select_src_ip_checked(local_ip, dst.ip)?;
                let src_port = if need_port {
                    let rand_seed = crate::sec::rng::next_u64();
                    let _bind_guard = BIND_LOCK.lock();
                    let p = alloc_ephemeral_port_locked(false, rand_seed)?;
                    let port = {
                        let mut s = st.lock();
                        if s.local.port == 0 {
                            s.local.port = p;
                        }
                        s.local.port
                    };
                    set_table_port(&UDP_SOCKETS, self.id, port);
                    port
                } else {
                    st.lock().local.port
                };
                super::send_ipv4_with(
                    src_ip,
                    dst.ip,
                    IP_PROTO_UDP,
                    UDP_HDR_LEN + data.len(),
                    false,
                    &mut |out| proto::encode_udp(src_ip, dst.ip, src_port, dst.port, data, out),
                )?;
                Ok(data.len())
            }
            InetKind::Icmp(st) => {
                if data.len() < ICMP_HDR_LEN {
                    return Err(EINVAL);
                }
                if data.len() > ICMP_MAX_PAYLOAD {
                    return Err(EMSGSIZE);
                }
                let (dst, is_raw, icmp_id, local_ip, allow_bcast, id_updated) = {
                    let mut s = st.lock();
                    if s.shut_wr {
                        return Err(EPIPE);
                    }
                    let d = dest.or(s.peer).ok_or(EDESTADDRREQ)?;
                    if d.ip == [0; 4] {
                        return Err(EINVAL);
                    }
                    let mut updated = false;
                    if s.is_raw && data[0] == ICMP_ECHO_REQUEST {
                        let caller_id = u16::from_be_bytes([data[4], data[5]]);
                        if caller_id != 0 && caller_id != s.icmp_id {
                            s.icmp_id = caller_id;
                            updated = true;
                        }
                    }
                    (d, s.is_raw, s.icmp_id, s.local_ip, s.opts.broadcast, updated)
                };
                if id_updated {
                    set_table_port(&ICMP_SOCKETS, self.id, icmp_id);
                }
                if super::is_broadcast_dst(dst.ip) && !allow_bcast {
                    return Err(EACCES);
                }
                if !is_raw && (data[0] != ICMP_ECHO_REQUEST || data[1] != 0) {
                    return Err(EPERM);
                }
                let src_ip = select_src_ip_checked(local_ip, dst.ip)?;
                super::send_ipv4_with(
                    src_ip,
                    dst.ip,
                    IP_PROTO_ICMP,
                    data.len(),
                    false,
                    &mut |out| {
                        if out.len() < data.len() {
                            return None;
                        }
                        out[..data.len()].copy_from_slice(data);
                        if !is_raw {
                            out[4..6].copy_from_slice(&icmp_id.to_be_bytes());
                        }
                        proto::recompute_icmp_checksum(&mut out[..data.len()]);
                        Some(data.len())
                    },
                )?;
                Ok(data.len())
            }
            InetKind::Tcp(st) => {
                if data.is_empty() {
                    return Ok(0);
                }
                let mut sent_total = 0usize;
                while sent_total < data.len() {
                    // [R1-PERF-5]: pipeline up to `min(snd_wnd, TCP_TX_BUF_CAP)` in flight;
                    // borrow `&[u8]` directly without double `chunk.to_vec()` under lock.
                    let avail_now = {
                        let s = st.lock();
                        if s.rst_received {
                            return if sent_total > 0 {
                                Ok(sent_total)
                            } else {
                                Err(ECONNRESET)
                            };
                        }
                        if s.shut_wr {
                            return if sent_total > 0 {
                                Ok(sent_total)
                            } else {
                                Err(EPIPE)
                            };
                        }
                        match s.state {
                            TcpState::Established | TcpState::CloseWait => {}
                            TcpState::FinWait1
                            | TcpState::FinWait2
                            | TcpState::LastAck
                            | TcpState::TimeWait => {
                                return if sent_total > 0 {
                                    Ok(sent_total)
                                } else {
                                    Err(EPIPE)
                                };
                            }
                            _ => return Err(ENOTCONN),
                        }
                        let cap = (s.snd_wnd as usize).min(TCP_TX_BUF_CAP);
                        cap.saturating_sub(s.snd_buf.len())
                    };

                    if avail_now == 0 {
                        super::poll();
                        let still_full = {
                            let s = st.lock();
                            let cap = (s.snd_wnd as usize).min(TCP_TX_BUF_CAP);
                            cap.saturating_sub(s.snd_buf.len()) == 0
                                && !s.rst_received
                                && !s.shut_wr
                                && matches!(s.state, TcpState::Established | TcpState::CloseWait)
                        };
                        if still_full {
                            if nonblock {
                                return if sent_total > 0 {
                                    Ok(sent_total)
                                } else {
                                    Err(EAGAIN)
                                };
                            }
                            let tmo = st.lock().opts.snd_timeout_ns.unwrap_or(TCP_SEND_TIMEOUT_NS);
                            let dl = timer::monotonic_ns().saturating_add(tmo);
                            let drained = super::wait_net_event(Some(dl), &mut || {
                                let s = st.lock();
                                let cap = (s.snd_wnd as usize).min(TCP_TX_BUF_CAP);
                                cap.saturating_sub(s.snd_buf.len()) > 0
                                    || s.rst_received
                                    || s.shut_wr
                                    || !matches!(
                                        s.state,
                                        TcpState::Established | TcpState::CloseWait
                                    )
                            })?;
                            if !drained {
                                return if sent_total > 0 {
                                    Ok(sent_total)
                                } else {
                                    Err(ETIMEDOUT)
                                };
                            }
                        }
                        continue;
                    }

                    let (hdr, chunk_len, seg_seq, seg_end) = {
                        let mut s = st.lock();
                        if s.rst_received {
                            return if sent_total > 0 {
                                Ok(sent_total)
                            } else {
                                Err(ECONNRESET)
                            };
                        }
                        if s.shut_wr
                            || !matches!(s.state, TcpState::Established | TcpState::CloseWait)
                        {
                            return if sent_total > 0 {
                                Ok(sent_total)
                            } else {
                                Err(EPIPE)
                            };
                        }
                        let cap = (s.snd_wnd as usize).min(TCP_TX_BUF_CAP);
                        let avail = cap.saturating_sub(s.snd_buf.len());
                        if avail == 0 {
                            continue;
                        }
                        let mss = (s.peer_mss as usize).clamp(536, TCP_DEFAULT_MSS as usize);
                        let chunk_len = (data.len() - sent_total).min(mss).min(avail);
                        let chunk = &data[sent_total..sent_total + chunk_len];
                        let seq = s.snd_nxt;
                        let end = seq.wrapping_add(chunk_len as u32);
                        s.snd_buf.extend(chunk);
                        s.snd_nxt = end;
                        if s.retrans.is_none() {
                            s.retrans = Some(RetransmitEntry {
                                seq,
                                ack: s.rcv_nxt,
                                flags: TCP_PSH | TCP_ACK,
                                mss: None,
                                sent_at_ns: timer::monotonic_ns(),
                                retries: 0,
                            });
                            s.sync_timer();
                        }
                        // Piggyback any coalesced ACK on outgoing data segment.
                        s.set_pending_ack(false);
                        let hdr = s.make_hdr(seq, s.rcv_nxt, TCP_PSH | TCP_ACK, None);
                        (hdr, chunk_len, seq, end)
                    };

                    let chunk = &data[sent_total..sent_total + chunk_len];
                    let mut tx_res = send_tcp_hdr(hdr, chunk);
                    if tx_res == Err(EAGAIN) && !nonblock {
                        // TX ring momentarily full: reclaim completed descriptors once and retry.
                        super::poll();
                        tx_res = send_tcp_hdr(hdr, chunk);
                    }
                    if let Err(e) = tx_res {
                        if e != EAGAIN {
                            // Roll back unsent tail if nothing else advanced snd_nxt.
                            let mut s = st.lock();
                            if s.snd_nxt == seg_end && s.snd_buf.len() >= chunk_len {
                                let new_len = s.snd_buf.len() - chunk_len;
                                let (a, b) = s.snd_buf.as_mut_slices();
                                let a_len = a.len();
                                if new_len < a_len {
                                    zero_slice_volatile(&mut a[new_len..]);
                                    zero_slice_volatile(b);
                                } else {
                                    zero_slice_volatile(&mut b[new_len - a_len..]);
                                }
                                s.snd_buf.truncate(new_len);
                                s.snd_nxt = seg_seq;
                                if s.snd_buf.is_empty() {
                                    s.retrans = None;
                                    s.sync_timer();
                                }
                            }
                            return if sent_total > 0 {
                                Ok(sent_total)
                            } else {
                                Err(e)
                            };
                        }
                        // On EAGAIN (ring full), bytes remain queued in `snd_buf` under retransmit timer.
                    }

                    sent_total += chunk_len;
                    if nonblock {
                        break;
                    }
                }
                Ok(sent_total)
            }
        }
    }

    pub fn recvfrom(
        &self,
        out: &mut [u8],
        nonblock: bool,
        peek: bool,
    ) -> KResult<(usize, Ipv4AddrPort)> {
        match &self.kind {
            InetKind::Udp(st) => {
                let deadline = deadline_from_opt(st.lock().opts.rcv_timeout_ns);
                recvfrom_dgram(
                    out,
                    nonblock,
                    peek,
                    deadline,
                    &mut |buf, pk| st.lock().rx.try_read(buf, pk),
                    &mut || st.lock().rx.is_ready(),
                )
            }
            InetKind::Icmp(st) => {
                let deadline = deadline_from_opt(st.lock().opts.rcv_timeout_ns);
                recvfrom_dgram(
                    out,
                    nonblock,
                    peek,
                    deadline,
                    &mut |buf, pk| st.lock().rx.try_read(buf, pk),
                    &mut || st.lock().rx.is_ready(),
                )
            }
            InetKind::Tcp(st) => {
                if out.is_empty() {
                    return Ok((0, st.lock().remote));
                }
                let deadline = deadline_from_opt(st.lock().opts.rcv_timeout_ns);
                let mut polled_nonblock = false;
                loop {
                    {
                        let mut s = st.lock();
                        if !s.rx_buf.is_empty() {
                            let n = if peek {
                                peek_vecdeque(&s.rx_buf, out)
                            } else {
                                consume_vecdeque(&mut s.rx_buf, out)
                            };
                            return Ok((n, s.remote));
                        }
                        if s.peer_fin
                            || s.shut_rd
                            || matches!(
                                s.state,
                                TcpState::CloseWait | TcpState::LastAck | TcpState::TimeWait
                            )
                        {
                            return Ok((0, s.remote));
                        }
                        if s.rst_received {
                            return Err(ECONNRESET);
                        }
                        if matches!(
                            s.state,
                            TcpState::Closed | TcpState::Listen | TcpState::SynSent
                        ) {
                            return Err(ENOTCONN);
                        }
                    }
                    if nonblock {
                        if !polled_nonblock {
                            polled_nonblock = true;
                            super::poll();
                            continue;
                        }
                        return Err(EAGAIN);
                    }
                    let ready = super::wait_net_event(deadline, &mut || {
                        let s = st.lock();
                        !s.rx_buf.is_empty()
                            || s.peer_fin
                            || s.shut_rd
                            || s.rst_received
                            || matches!(
                                s.state,
                                TcpState::Closed
                                    | TcpState::CloseWait
                                    | TcpState::LastAck
                                    | TcpState::TimeWait
                            )
                    })?;
                    if !ready {
                        return Err(EAGAIN);
                    }
                }
            }
        }
    }

    pub fn shutdown(&self, how: i32) -> KResult<()> {
        if !(0..=2).contains(&how) {
            return Err(EINVAL);
        }
        let rd = how == 0 || how == 2;
        let wr = how == 1 || how == 2;
        match &self.kind {
            InetKind::Udp(st) => {
                let mut s = st.lock();
                if rd {
                    s.rx.shut_rd = true;
                }
                if wr {
                    s.shut_wr = true;
                }
                drop(s);
                super::wake_waiters();
                Ok(())
            }
            InetKind::Icmp(st) => {
                let mut s = st.lock();
                if rd {
                    s.rx.shut_rd = true;
                }
                if wr {
                    s.shut_wr = true;
                }
                drop(s);
                super::wake_waiters();
                Ok(())
            }
            InetKind::Tcp(st) => {
                let fin_hdr = {
                    let mut s = st.lock();
                    if matches!(s.state, TcpState::Closed | TcpState::Listen) {
                        return Err(ENOTCONN);
                    }
                    if rd {
                        s.shut_rd = true;
                    }
                    if wr && !s.shut_wr {
                        s.shut_wr = true;
                        match s.state {
                            TcpState::Established | TcpState::CloseWait => {
                                let seq = s.snd_nxt;
                                s.snd_nxt = seq.wrapping_add(1);
                                s.state = if s.state == TcpState::Established {
                                    TcpState::FinWait1
                                } else {
                                    TcpState::LastAck
                                };
                                if s.retrans.is_none() {
                                    s.retrans = Some(RetransmitEntry {
                                        seq,
                                        ack: s.rcv_nxt,
                                        flags: TCP_FIN | TCP_ACK,
                                        mss: None,
                                        sent_at_ns: timer::monotonic_ns(),
                                        retries: 0,
                                    });
                                    s.sync_timer();
                                }
                                s.set_pending_ack(false);
                                Some(s.make_hdr(seq, s.rcv_nxt, TCP_FIN | TCP_ACK, None))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    }
                };
                if let Some(hdr) = fin_hdr {
                    let _ = send_tcp_hdr_nowait(hdr, &[]);
                }
                super::wake_waiters();
                Ok(())
            }
        }
    }

    pub fn getsockname(&self) -> KResult<Ipv4AddrPort> {
        match &self.kind {
            InetKind::Udp(st) => Ok(st.lock().local),
            InetKind::Icmp(st) => {
                let s = st.lock();
                Ok(Ipv4AddrPort {
                    ip: s.local_ip,
                    port: s.icmp_id,
                })
            }
            InetKind::Tcp(st) => Ok(st.lock().local),
        }
    }

    pub fn getpeername(&self) -> KResult<Ipv4AddrPort> {
        match &self.kind {
            InetKind::Udp(st) => st.lock().peer.ok_or(ENOTCONN),
            InetKind::Icmp(st) => st.lock().peer.ok_or(ENOTCONN),
            InetKind::Tcp(st) => {
                let s = st.lock();
                if matches!(
                    s.state,
                    TcpState::Established
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                        | TcpState::CloseWait
                        | TcpState::LastAck
                        | TcpState::TimeWait
                        | TcpState::SynReceived
                ) {
                    Ok(s.remote)
                } else {
                    Err(ENOTCONN)
                }
            }
        }
    }

    pub fn setsockopt(&self, level: u32, optname: u32, val: &[u8]) -> KResult<()> {
        let apply = |opts: &mut SockOpts| -> KResult<()> {
            match (level, optname) {
                (SOL_SOCKET, SO_REUSEADDR) => {
                    if val.len() < 4 {
                        return Err(EINVAL);
                    }
                    let v = i32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                    opts.reuse_addr = v != 0;
                    Ok(())
                }
                (SOL_SOCKET, SO_BROADCAST) => {
                    if val.len() < 4 {
                        return Err(EINVAL);
                    }
                    let v = i32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                    opts.broadcast = v != 0;
                    Ok(())
                }
                (SOL_SOCKET, SO_KEEPALIVE) => {
                    if val.len() < 4 {
                        return Err(EINVAL);
                    }
                    let v = i32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                    opts.keep_alive = v != 0;
                    Ok(())
                }
                (IPPROTO_TCP, TCP_NODELAY) => {
                    if val.len() < 4 {
                        return Err(EINVAL);
                    }
                    let v = i32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                    opts.tcp_nodelay = v != 0;
                    Ok(())
                }
                (SOL_SOCKET, SO_RCVTIMEO | SO_RCVTIMEO_NEW) => {
                    opts.rcv_timeout_ns = parse_timeval_ns(val)?;
                    Ok(())
                }
                (SOL_SOCKET, SO_SNDTIMEO | SO_SNDTIMEO_NEW) => {
                    opts.snd_timeout_ns = parse_timeval_ns(val)?;
                    Ok(())
                }
                _ => Err(EOPNOTSUPP),
            }
        };
        match &self.kind {
            InetKind::Udp(st) => apply(&mut st.lock().opts),
            InetKind::Icmp(st) => apply(&mut st.lock().opts),
            InetKind::Tcp(st) => apply(&mut st.lock().opts),
        }
    }

    pub fn getsockopt(&self, level: u32, optname: u32) -> KResult<i32> {
        let sock_type = self.sock_type as i32;
        let query = |opts: &mut SockOpts| -> KResult<i32> {
            match (level, optname) {
                (SOL_SOCKET, SO_ERROR) => {
                    let e = opts.last_error;
                    opts.last_error = 0;
                    Ok(e)
                }
                (SOL_SOCKET, SO_TYPE) => Ok(sock_type),
                (SOL_SOCKET, SO_REUSEADDR) => Ok(if opts.reuse_addr { 1 } else { 0 }),
                (SOL_SOCKET, SO_BROADCAST) => Ok(if opts.broadcast { 1 } else { 0 }),
                (SOL_SOCKET, SO_KEEPALIVE) => Ok(if opts.keep_alive { 1 } else { 0 }),
                (IPPROTO_TCP, TCP_NODELAY) => Ok(if opts.tcp_nodelay { 1 } else { 0 }),
                _ => Err(EOPNOTSUPP),
            }
        };
        match &self.kind {
            InetKind::Udp(st) => query(&mut st.lock().opts),
            InetKind::Icmp(st) => query(&mut st.lock().opts),
            InetKind::Tcp(st) => query(&mut st.lock().opts),
        }
    }
}

fn parse_timeval_ns(val: &[u8]) -> KResult<Option<u64>> {
    if val.len() < 16 {
        return Err(EINVAL);
    }
    let tv_sec = i64::from_le_bytes([
        val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
    ]);
    let tv_usec = i64::from_le_bytes([
        val[8], val[9], val[10], val[11], val[12], val[13], val[14], val[15],
    ]);
    if tv_sec < 0 || tv_usec < 0 || tv_usec >= 1_000_000 {
        return Err(EINVAL);
    }
    if tv_sec == 0 && tv_usec == 0 {
        return Ok(None);
    }
    let ns = (tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add((tv_usec as u64).saturating_mul(1_000));
    Ok(Some(ns))
}

impl Drop for InetSocket {
    fn drop(&mut self) {
        INET_SOCK_TABLE.lock().remove(&self.id);
        match &self.kind {
            InetKind::Udp(st) => {
                UDP_SOCKETS.lock().remove(&self.id);
                let q = core::mem::take(&mut st.lock().rx.queue);
                drop(q);
            }
            InetKind::Icmp(st) => {
                ICMP_SOCKETS.lock().remove(&self.id);
                let q = core::mem::take(&mut st.lock().rx.queue);
                drop(q);
            }
            InetKind::Tcp(st) => {
                TCP_SOCKETS.lock().remove(&self.id);
                // [R1-SEC-4] / [R1-PERF-1]: move buffers & child queues out of `st.lock()`
                // before scrubbing, dropping children, or sending teardown FIN (via nowait TX).
                let (fin_hdr, mut rx_buf, mut snd_buf, accept_q, syn_kids) = {
                    let mut s = st.lock();
                    let hdr = if matches!(s.state, TcpState::Established | TcpState::CloseWait)
                        && !s.shut_wr
                    {
                        let seq = s.snd_nxt;
                        s.snd_nxt = seq.wrapping_add(1);
                        Some(s.make_hdr(seq, s.rcv_nxt, TCP_FIN | TCP_ACK, None))
                    } else {
                        None
                    };
                    s.state = TcpState::Closed;
                    s.retrans = None;
                    s.sync_timer();
                    s.set_pending_ack(false);
                    let rx_buf = core::mem::take(&mut s.rx_buf);
                    let snd_buf = core::mem::take(&mut s.snd_buf);
                    let accept_q = core::mem::take(&mut s.accept_queue);
                    let syn_kids = core::mem::take(&mut s.syn_children);
                    (hdr, rx_buf, snd_buf, accept_q, syn_kids)
                };
                scrub_vecdeque(&mut rx_buf);
                scrub_vecdeque(&mut snd_buf);
                drop(accept_q);
                drop(syn_kids);
                if let Some(hdr) = fin_hdr {
                    let _ = send_tcp_hdr_nowait(hdr, &[]);
                }
            }
        }
    }
}

impl FileOps for InetSocket {
    fn read(&self, _offset: usize, buf: &mut [u8], flags: u32) -> KResult<usize> {
        let nonblock = (flags & O_NONBLOCK) != 0;
        let (n, _) = self.recvfrom(buf, nonblock, false)?;
        Ok(n)
    }

    fn write(&self, _offset: usize, buf: &[u8], flags: u32) -> KResult<usize> {
        let nonblock = (flags & O_NONBLOCK) != 0;
        self.sendto(buf, None, nonblock)
    }

    /// Lock-safe poll readiness (NEVER calls `net::poll()` or `wake_waiters()` because
    /// `sys_ppoll` invokes `poll_events()` while holding `current_task().lock()`).
    fn poll_events(&self) -> u16 {
        match &self.kind {
            InetKind::Udp(st) => {
                let s = st.lock();
                let mut mask = 0u16;
                if s.rx.is_ready() {
                    mask |= POLLIN;
                }
                if !s.shut_wr {
                    mask |= POLLOUT;
                }
                mask
            }
            InetKind::Icmp(st) => {
                let s = st.lock();
                let mut mask = 0u16;
                if s.rx.is_ready() {
                    mask |= POLLIN;
                }
                if !s.shut_wr {
                    mask |= POLLOUT;
                }
                mask
            }
            InetKind::Tcp(st) => {
                let s = st.lock();
                match s.state {
                    TcpState::Listen => {
                        if !s.accept_queue.is_empty() {
                            POLLIN
                        } else {
                            0
                        }
                    }
                    TcpState::SynSent | TcpState::SynReceived => 0,
                    TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2 => {
                        let mut mask = 0u16;
                        if !s.rx_buf.is_empty() || s.peer_fin || s.shut_rd {
                            mask |= POLLIN;
                        }
                        let cap = (s.snd_wnd as usize).min(TCP_TX_BUF_CAP);
                        if s.state == TcpState::Established && !s.shut_wr && s.snd_buf.len() < cap {
                            mask |= POLLOUT;
                        }
                        if s.peer_fin {
                            mask |= POLLHUP;
                        }
                        if s.rst_received {
                            mask |= POLLERR | POLLHUP;
                        }
                        mask
                    }
                    TcpState::CloseWait | TcpState::LastAck | TcpState::TimeWait => {
                        let mut mask = POLLIN | POLLHUP;
                        if s.state == TcpState::CloseWait && !s.shut_wr {
                            mask |= POLLOUT;
                        }
                        if s.rst_received {
                            mask |= POLLERR;
                        }
                        mask
                    }
                    TcpState::Closed => {
                        if s.rst_received {
                            POLLERR | POLLHUP
                        } else {
                            POLLHUP
                        }
                    }
                }
            }
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: INET_SOCK_DEV as u64,
            ino: self.id,
            mode: S_IFSOCK | 0o600,
            nlink: 1,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(InodeId {
            dev: INET_SOCK_DEV,
            ino: self.id,
        })
    }

    fn is_stream(&self) -> bool {
        true
    }
}

/// Create a new `AF_INET` socket (`SOCK_DGRAM` UDP, `SOCK_DGRAM`/`SOCK_RAW` ICMP,
/// or `SOCK_STREAM` TCP).
pub fn create_inet_socket(
    sock_type: u32,
    protocol: u32,
    _nonblock: bool,
) -> KResult<Arc<dyn FileOps>> {
    let base_type = sock_type & 0xff;
    let owner_euid = current_euid();
    let sock = match (base_type, protocol) {
        (SOCK_DGRAM, IPPROTO_IP | IPPROTO_UDP) => InetSocket::register_new(
            SOCK_DGRAM,
            owner_euid,
            0,
            false,
            InetKind::Udp(IrqSpinLock::new(UdpState::new())),
        ),
        (SOCK_DGRAM, IPPROTO_ICMP) => {
            let rand_seed = crate::sec::rng::next_u64();
            let _bind_guard = BIND_LOCK.lock();
            let id = alloc_icmp_id_locked(rand_seed)?;
            InetSocket::register_new(
                SOCK_DGRAM,
                owner_euid,
                id,
                false,
                InetKind::Icmp(IrqSpinLock::new(IcmpState::new(false, id))),
            )
        }
        (SOCK_RAW, IPPROTO_ICMP) => {
            let id = ((crate::sec::rng::next_u64() as u16) & 0x7fff).max(1);
            InetSocket::register_new(
                SOCK_RAW,
                owner_euid,
                id,
                true,
                InetKind::Icmp(IrqSpinLock::new(IcmpState::new(true, id))),
            )
        }
        (SOCK_STREAM, IPPROTO_IP | IPPROTO_TCP) => InetSocket::register_new(
            SOCK_STREAM,
            owner_euid,
            0,
            false,
            InetKind::Tcp(IrqSpinLock::new(TcpInner::new())),
        ),
        (SOCK_STREAM | SOCK_DGRAM | SOCK_RAW, _) => return Err(EPROTONOSUPPORT),
        _ => return Err(EOPNOTSUPP),
    };
    Ok(sock as Arc<dyn FileOps>)
}

/// Fast lock-free check whether `file` is an `AF_INET` socket (used by `sys_ppoll`).
#[inline]
pub fn is_inet_file(file: &OpenFile) -> bool {
    file.ops
        .inode_id()
        .map(|id| id.dev == INET_SOCK_DEV)
        .unwrap_or(false)
}

/// Recover the underlying `Arc<InetSocket>` from an `OpenFile` without modifying `FileOps`.
pub fn from_file(file: &OpenFile) -> KResult<Arc<InetSocket>> {
    let id = file.ops.inode_id().ok_or(ENOTSOCK)?;
    if id.dev != INET_SOCK_DEV {
        return Err(ENOTSOCK);
    }
    INET_SOCK_TABLE
        .lock()
        .get(&id.ino)
        .and_then(|e| e.weak.upgrade())
        .ok_or(ENOTSOCK)
}

// ---------------------------------------------------------------------------
// Packet Delivery, ACK Coalescing & TCP Timer Engine (called from `net::mod`)
// ---------------------------------------------------------------------------

pub(crate) fn deliver_udp(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> bool {
    let socks = collect_by_port(&UDP_SOCKETS, dst_port);
    if socks.is_empty() {
        return false;
    }

    let is_bcast_or_mcast = super::is_broadcast_dst(dst_ip) || proto::is_multicast_ip(dst_ip);
    if !is_bcast_or_mcast {
        // [R1-SEC-6]: deliver unicast UDP to ONE best-matching socket (exact IP before wildcard).
        let mut best: Option<(u8, Arc<InetSocket>)> = None;
        socks.for_each(|sock| {
            if let InetKind::Udp(ref st) = sock.kind {
                let s = st.lock();
                if s.rx.shut_rd || s.local.port == 0 || s.local.port != dst_port {
                    return true;
                }
                if s.local.ip != [0; 4] && s.local.ip != dst_ip {
                    return true;
                }
                if let Some(peer) = s.peer {
                    if peer.ip != src_ip || peer.port != src_port {
                        return true;
                    }
                }
                let mut score = 0u8;
                if s.local.ip == dst_ip {
                    score += 2;
                }
                if s.peer.is_some() {
                    score += 1;
                }
                if best.as_ref().map(|(bs, _)| score > *bs).unwrap_or(true) {
                    best = Some((score, Arc::clone(sock)));
                }
            }
            true
        });

        let Some((_, target)) = best else {
            return false;
        };
        // [R1-PERF-7]: allocate Datagram outside socket `IrqSpinLock`.
        let dgram = Datagram {
            src: Ipv4AddrPort {
                ip: src_ip,
                port: src_port,
            },
            data: payload.to_vec(),
        };
        let mut rejected = None;
        let mut delivered = false;
        if let InetKind::Udp(ref st) = target.kind {
            let mut s = st.lock();
            if !s.rx.shut_rd && s.rx.queue.len() < UDP_RX_QUEUE_MAX {
                s.rx.queue.push_back(dgram);
                delivered = true;
            } else {
                rejected = Some(dgram);
            }
        }
        drop(rejected);
        return delivered;
    }

    // Broadcast/multicast delivery: fan out to matching sockets, allocating outside locks.
    let mut any = false;
    socks.for_each(|sock| {
        if let InetKind::Udp(ref st) = sock.kind {
            let matches = {
                let s = st.lock();
                !s.rx.shut_rd
                    && s.local.port == dst_port
                    && (s.local.ip == [0; 4] || s.local.ip == dst_ip)
                    && s.peer
                        .map(|p| p.ip == src_ip && p.port == src_port)
                        .unwrap_or(true)
                    && s.rx.queue.len() < UDP_RX_QUEUE_MAX
            };
            if matches {
                let dgram = Datagram {
                    src: Ipv4AddrPort {
                        ip: src_ip,
                        port: src_port,
                    },
                    data: payload.to_vec(),
                };
                let mut rejected = None;
                {
                    let mut s = st.lock();
                    if !s.rx.shut_rd && s.rx.queue.len() < UDP_RX_QUEUE_MAX {
                        s.rx.queue.push_back(dgram);
                        any = true;
                    } else {
                        rejected = Some(dgram);
                    }
                }
                drop(rejected);
            }
        }
        true
    });
    any
}

pub(crate) fn deliver_icmp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    icmp_id: u16,
    raw_icmp: &[u8],
) -> bool {
    let socks = collect_icmp_candidates(icmp_id);
    if socks.is_empty() {
        return false;
    }
    let mut any = false;
    socks.for_each(|sock| {
        if let InetKind::Icmp(ref st) = sock.kind {
            let matches = {
                let s = st.lock();
                !s.rx.shut_rd
                    && (s.is_raw || s.icmp_id == icmp_id)
                    && (s.local_ip == [0; 4] || s.local_ip == dst_ip)
                    && s.peer
                        .map(|p| p.ip == [0; 4] || p.ip == src_ip)
                        .unwrap_or(true)
                    && s.rx.queue.len() < ICMP_RX_QUEUE_MAX
            };
            if matches {
                // [R1-PERF-7]: allocate Datagram outside socket lock.
                let dgram = Datagram {
                    src: Ipv4AddrPort {
                        ip: src_ip,
                        port: 0,
                    },
                    data: raw_icmp.to_vec(),
                };
                let mut rejected = None;
                {
                    let mut s = st.lock();
                    if !s.rx.shut_rd && s.rx.queue.len() < ICMP_RX_QUEUE_MAX {
                        s.rx.queue.push_back(dgram);
                        any = true;
                    } else {
                        rejected = Some(dgram);
                    }
                }
                drop(rejected);
            }
        }
        true
    });
    any
}

pub(crate) fn deliver_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    hdr: TcpHeader,
    payload: &[u8],
) -> bool {
    let socks = collect_by_port(&TCP_SOCKETS, hdr.dst_port);

    // 1. Exact 4-tuple match for active (non-Listen, non-Closed) connections;
    //    prefer exact-IP listener over wildcard listener.
    let mut exact: Option<Arc<InetSocket>> = None;
    let mut listener: Option<(bool, Arc<InetSocket>)> = None;

    socks.for_each(|sock| {
        if let InetKind::Tcp(ref st) = sock.kind {
            let s = st.lock();
            if s.local.port != hdr.dst_port {
                return true;
            }
            let ip_ok = s.local.ip == [0; 4] || s.local.ip == dst_ip;
            if !ip_ok {
                return true;
            }
            if s.state == TcpState::Listen {
                let exact_ip = s.local.ip == dst_ip;
                if listener.as_ref().map(|(ex, _)| exact_ip && !*ex).unwrap_or(true) {
                    listener = Some((exact_ip, Arc::clone(sock)));
                }
            } else if s.state != TcpState::Closed
                && s.remote.ip == src_ip
                && s.remote.port == hdr.src_port
            {
                exact = Some(Arc::clone(sock));
                return false;
            }
        }
        true
    });

    if let Some(sock) = exact {
        return handle_tcp_active(&sock, hdr, payload);
    }

    if let Some((_, lsock)) = listener {
        return handle_tcp_listen(&lsock, src_ip, dst_ip, hdr);
    }

    // 3. No matching socket -> send RST via nowait TX (unless incoming segment is itself a RST).
    if (hdr.flags & TCP_RST) == 0 {
        let rst = if (hdr.flags & TCP_ACK) != 0 {
            OutgoingTcpHdr {
                src_ip: dst_ip,
                dst_ip: src_ip,
                src_port: hdr.dst_port,
                dst_port: hdr.src_port,
                seq: hdr.ack,
                ack: 0,
                flags: TCP_RST,
                window: 0,
                mss: None,
            }
        } else {
            let mut ack_inc = payload.len() as u32;
            if (hdr.flags & TCP_SYN) != 0 {
                ack_inc = ack_inc.wrapping_add(1);
            }
            if (hdr.flags & TCP_FIN) != 0 {
                ack_inc = ack_inc.wrapping_add(1);
            }
            OutgoingTcpHdr {
                src_ip: dst_ip,
                dst_ip: src_ip,
                src_port: hdr.dst_port,
                dst_port: hdr.src_port,
                seq: 0,
                ack: hdr.seq.wrapping_add(ack_inc),
                flags: TCP_RST | TCP_ACK,
                window: 0,
                mss: None,
            }
        };
        let _ = send_tcp_hdr_nowait(rst, &[]);
    }
    false
}

fn handle_tcp_listen(
    listener: &Arc<InetSocket>,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    hdr: TcpHeader,
) -> bool {
    if (hdr.flags & TCP_RST) != 0 {
        return false;
    }
    if (hdr.flags & TCP_ACK) != 0 {
        let rst = OutgoingTcpHdr {
            src_ip: dst_ip,
            dst_ip: src_ip,
            src_port: hdr.dst_port,
            dst_port: hdr.src_port,
            seq: hdr.ack,
            ack: 0,
            flags: TCP_RST,
            window: 0,
            mss: None,
        };
        let _ = send_tcp_hdr_nowait(rst, &[]);
        return false;
    }
    if (hdr.flags & TCP_SYN) == 0 {
        return false;
    }

    let InetKind::Tcp(ref lst) = listener.kind else {
        return false;
    };
    let can_accept = {
        let s = lst.lock();
        s.state == TcpState::Listen
            && (s.accept_queue.len() + s.syn_children.len()) < s.backlog.saturating_mul(2).max(2)
    };
    if !can_accept {
        return false;
    }

    let iss = crate::sec::rng::next_u64() as u32;
    let now = timer::monotonic_ns();
    let mut child_inner = TcpInner::new();
    child_inner.state = TcpState::SynReceived;
    child_inner.local = Ipv4AddrPort {
        ip: dst_ip,
        port: hdr.dst_port,
    };
    child_inner.remote = Ipv4AddrPort {
        ip: src_ip,
        port: hdr.src_port,
    };
    child_inner.snd_una = iss;
    child_inner.snd_nxt = iss.wrapping_add(1);
    child_inner.snd_wnd = hdr.window;
    child_inner.rcv_nxt = hdr.seq.wrapping_add(1);
    child_inner.peer_mss = hdr
        .mss
        .unwrap_or(TCP_DEFAULT_MSS)
        .clamp(536, TCP_DEFAULT_MSS);
    child_inner.parent_listener = Some(Arc::downgrade(listener));
    child_inner.retrans = Some(RetransmitEntry {
        seq: iss,
        ack: child_inner.rcv_nxt,
        flags: TCP_SYN | TCP_ACK,
        mss: Some(TCP_DEFAULT_MSS),
        sent_at_ns: now,
        retries: 0,
    });
    child_inner.sync_timer();
    let syn_ack = child_inner.make_hdr(
        iss,
        child_inner.rcv_nxt,
        TCP_SYN | TCP_ACK,
        Some(TCP_DEFAULT_MSS),
    );

    let child = InetSocket::register_new(
        SOCK_STREAM,
        listener.owner_euid,
        hdr.dst_port,
        false,
        InetKind::Tcp(IrqSpinLock::new(child_inner)),
    );
    let mut rejected_child = None;
    {
        let mut s = lst.lock();
        if s.state == TcpState::Listen {
            s.syn_children.push(child);
        } else {
            rejected_child = Some(child);
        }
    }
    drop(rejected_child);
    let _ = send_tcp_hdr_nowait(syn_ack, &[]);
    false
}

fn handle_tcp_active(sock: &Arc<InetSocket>, hdr: TcpHeader, payload: &[u8]) -> bool {
    let InetKind::Tcp(ref st) = sock.kind else {
        return false;
    };

    let mut reply: Option<OutgoingTcpHdr> = None;
    let mut promote_parent: Option<Weak<InetSocket>> = None;
    let mut detach_parent: Option<Weak<InetSocket>> = None;
    let mut changed = false;

    {
        let mut s = st.lock();
        match s.state {
            TcpState::SynSent => {
                if (hdr.flags & TCP_RST) != 0 {
                    if (hdr.flags & TCP_ACK) != 0 && hdr.ack == s.snd_nxt {
                        s.state = TcpState::Closed;
                        s.rst_received = true;
                        s.retrans = None;
                        s.sync_timer();
                        s.opts.last_error = ECONNREFUSED.0;
                        changed = true;
                    }
                } else if (hdr.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) {
                    if hdr.ack == s.snd_nxt {
                        s.snd_una = hdr.ack;
                        s.rcv_nxt = hdr.seq.wrapping_add(1);
                        s.snd_wnd = hdr.window;
                        if let Some(m) = hdr.mss {
                            s.peer_mss = m.clamp(536, TCP_DEFAULT_MSS);
                        }
                        s.retrans = None;
                        s.state = TcpState::Established;
                        s.sync_timer();
                        s.set_pending_ack(false);
                        reply = Some(s.make_hdr(s.snd_nxt, s.rcv_nxt, TCP_ACK, None));
                        changed = true;
                    }
                } else if (hdr.flags & TCP_SYN) != 0 {
                    s.rcv_nxt = hdr.seq.wrapping_add(1);
                    s.state = TcpState::SynReceived;
                    reply = Some(s.make_hdr(
                        s.snd_una,
                        s.rcv_nxt,
                        TCP_SYN | TCP_ACK,
                        Some(TCP_DEFAULT_MSS),
                    ));
                    changed = true;
                }
            }
            TcpState::SynReceived => {
                if (hdr.flags & TCP_RST) != 0 {
                    // [R1-SEC-7]: RFC 5961 §3.2 RST validation.
                    let wnd = s.rcv_window() as u32;
                    if hdr.seq == s.rcv_nxt {
                        s.state = TcpState::Closed;
                        s.rst_received = true;
                        s.retrans = None;
                        s.sync_timer();
                        s.set_pending_ack(false);
                        detach_parent = s.parent_listener.take();
                        changed = true;
                    } else if wnd > 0
                        && seq_gt(hdr.seq, s.rcv_nxt)
                        && seq_lt(hdr.seq, s.rcv_nxt.wrapping_add(wnd))
                    {
                        // In-window non-exact RST -> challenge ACK, do NOT reset.
                        s.set_pending_ack(false);
                        reply = Some(s.make_hdr(s.snd_nxt, s.rcv_nxt, TCP_ACK, None));
                    }
                } else if (hdr.flags & TCP_ACK) != 0 && hdr.ack == s.snd_nxt {
                    s.snd_una = hdr.ack;
                    s.snd_wnd = hdr.window;
                    s.retrans = None;
                    s.state = TcpState::Established;
                    s.sync_timer();
                    promote_parent = s.parent_listener.take();
                    changed = true;
                    // Process any piggybacked payload/FIN on the 3rd handshake ACK.
                    let mut need_ack = false;
                    if !payload.is_empty() && hdr.seq == s.rcv_nxt {
                        let space = TCP_RX_BUF_CAP.saturating_sub(s.rx_buf.len());
                        let take = payload.len().min(space);
                        s.rx_buf.extend(&payload[..take]);
                        s.rcv_nxt = s.rcv_nxt.wrapping_add(take as u32);
                        need_ack = true;
                    }
                    if (hdr.flags & TCP_FIN) != 0
                        && hdr.seq.wrapping_add(payload.len() as u32) == s.rcv_nxt
                    {
                        s.rcv_nxt = s.rcv_nxt.wrapping_add(1);
                        s.peer_fin = true;
                        s.state = TcpState::CloseWait;
                        need_ack = true;
                    }
                    if need_ack {
                        s.set_pending_ack(false);
                        reply = Some(s.make_hdr(s.snd_nxt, s.rcv_nxt, TCP_ACK, None));
                    }
                }
            }
            TcpState::Established
            | TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::CloseWait
            | TcpState::LastAck
            | TcpState::TimeWait => {
                if (hdr.flags & TCP_RST) != 0 {
                    // [R1-SEC-7]: RFC 5961 §3.2 RST validation.
                    let wnd = s.rcv_window() as u32;
                    if hdr.seq == s.rcv_nxt {
                        s.state = TcpState::Closed;
                        s.rst_received = true;
                        s.peer_fin = true;
                        s.retrans = None;
                        s.sync_timer();
                        s.set_pending_ack(false);
                        s.opts.last_error = ECONNRESET.0;
                        changed = true;
                    } else if wnd > 0
                        && seq_gt(hdr.seq, s.rcv_nxt)
                        && seq_lt(hdr.seq, s.rcv_nxt.wrapping_add(wnd))
                    {
                        // In-window non-exact RST -> challenge ACK, do NOT reset.
                        s.set_pending_ack(false);
                        reply = Some(s.make_hdr(s.snd_nxt, s.rcv_nxt, TCP_ACK, None));
                    }
                } else {
                    // 1. Process ACK & advance `snd_buf` / `snd_wnd`.
                    if (hdr.flags & TCP_ACK) != 0 {
                        let old_wnd = s.snd_wnd;
                        s.snd_wnd = hdr.window;
                        if old_wnd == 0 && hdr.window > 0 {
                            changed = true;
                        }
                        if seq_gt(hdr.ack, s.snd_una) && seq_le(hdr.ack, s.snd_nxt) {
                            let acked = hdr.ack.wrapping_sub(s.snd_una) as usize;
                            s.snd_una = hdr.ack;
                            discard_vecdeque(&mut s.snd_buf, acked);
                            changed = true;
                            if s.snd_una == s.snd_nxt {
                                s.retrans = None;
                                match s.state {
                                    TcpState::FinWait1 => s.state = TcpState::FinWait2,
                                    TcpState::LastAck => s.state = TcpState::Closed,
                                    _ => {}
                                }
                            } else if !s.snd_buf.is_empty() {
                                s.retrans = Some(RetransmitEntry {
                                    seq: s.snd_una,
                                    ack: s.rcv_nxt,
                                    flags: TCP_PSH | TCP_ACK,
                                    mss: None,
                                    sent_at_ns: timer::monotonic_ns(),
                                    retries: 0,
                                });
                            } else {
                                // Only trailing FIN remains unacked.
                                s.retrans = Some(RetransmitEntry {
                                    seq: s.snd_una,
                                    ack: s.rcv_nxt,
                                    flags: TCP_FIN | TCP_ACK,
                                    mss: None,
                                    sent_at_ns: timer::monotonic_ns(),
                                    retries: 0,
                                });
                            }
                            s.sync_timer();
                        }
                    }

                    // 2. Process payload (accept in-order and trim overlapping retransmits)
                    let mut immediate_ack = false;
                    let mut coalesce_ack = false;
                    if !payload.is_empty()
                        && matches!(
                            s.state,
                            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                        )
                    {
                        if seq_le(hdr.seq, s.rcv_nxt) {
                            let skip = s.rcv_nxt.wrapping_sub(hdr.seq) as usize;
                            if skip < payload.len() {
                                let fresh = &payload[skip..];
                                let space = TCP_RX_BUF_CAP.saturating_sub(s.rx_buf.len());
                                let take = fresh.len().min(space);
                                if take > 0 {
                                    s.rx_buf.extend(&fresh[..take]);
                                    s.rcv_nxt = s.rcv_nxt.wrapping_add(take as u32);
                                    changed = true;
                                }
                            }
                            // [R1-PERF-8]: coalesce ACKs across RX drain batch (every 2 MSS or end of poll).
                            coalesce_ack = true;
                        } else {
                            // Out-of-order segment: send immediate duplicate ACK.
                            immediate_ack = true;
                        }
                    }

                    // 3. Process FIN when in-order
                    if (hdr.flags & TCP_FIN) != 0 {
                        let fin_seq = hdr.seq.wrapping_add(payload.len() as u32);
                        if fin_seq == s.rcv_nxt {
                            s.rcv_nxt = s.rcv_nxt.wrapping_add(1);
                            s.peer_fin = true;
                            immediate_ack = true;
                            changed = true;
                            match s.state {
                                TcpState::Established => s.state = TcpState::CloseWait,
                                TcpState::FinWait1 => {
                                    if s.snd_una == s.snd_nxt {
                                        s.state = TcpState::TimeWait;
                                        s.time_wait_since_ns = timer::monotonic_ns();
                                    } else {
                                        s.state = TcpState::LastAck;
                                    }
                                }
                                TcpState::FinWait2 => {
                                    s.state = TcpState::TimeWait;
                                    s.time_wait_since_ns = timer::monotonic_ns();
                                }
                                TcpState::TimeWait => {
                                    s.time_wait_since_ns = timer::monotonic_ns();
                                }
                                _ => {}
                            }
                            s.sync_timer();
                        } else if seq_lt(fin_seq, s.rcv_nxt) {
                            immediate_ack = true;
                        }
                    }

                    if s.state != TcpState::Closed {
                        if immediate_ack {
                            s.set_pending_ack(false);
                            reply = Some(s.make_hdr(s.snd_nxt, s.rcv_nxt, TCP_ACK, None));
                        } else if coalesce_ack {
                            s.unacked_rx_segs = s.unacked_rx_segs.saturating_add(1);
                            if s.unacked_rx_segs >= 2 {
                                s.set_pending_ack(false);
                                reply = Some(s.make_hdr(s.snd_nxt, s.rcv_nxt, TCP_ACK, None));
                            } else {
                                s.set_pending_ack(true);
                            }
                        }
                    } else {
                        s.set_pending_ack(false);
                    }
                }
            }
            TcpState::Closed | TcpState::Listen => {}
        }
    }

    // Move promoted child from listener's syn_children -> accept_queue OUTSIDE child lock.
    if let Some(weak_parent) = promote_parent {
        if let Some(parent) = weak_parent.upgrade() {
            let mut dropped = None;
            if let InetKind::Tcp(ref plst) = parent.kind {
                let mut ps = plst.lock();
                if let Some(pos) = ps.syn_children.iter().position(|c| c.id == sock.id) {
                    dropped = Some(ps.syn_children.swap_remove(pos));
                }
                if ps.state == TcpState::Listen && ps.accept_queue.len() < ps.backlog {
                    ps.accept_queue.push_back(sock.clone());
                }
            }
            drop(dropped);
        }
    }
    if let Some(weak_parent) = detach_parent {
        if let Some(parent) = weak_parent.upgrade() {
            let mut dropped = None;
            if let InetKind::Tcp(ref plst) = parent.kind {
                let mut ps = plst.lock();
                if let Some(pos) = ps.syn_children.iter().position(|c| c.id == sock.id) {
                    dropped = Some(ps.syn_children.swap_remove(pos));
                }
            }
            drop(dropped);
        }
    }

    if let Some(seg) = reply {
        let _ = send_tcp_hdr_nowait(seg, &[]);
    }
    changed
}

/// Flush any coalesced TCP ACKs deferred during an RX drain batch (`[R1-PERF-8]`).
/// O(1) atomic fast-path when no ACKs are pending. Must NEVER be called with socket locks held.
pub(crate) fn flush_pending_acks() {
    if PENDING_TCP_ACKS.load(Ordering::Acquire) == 0 {
        return;
    }
    let socks = snapshot_all_tcp();
    let mut acks: [Option<OutgoingTcpHdr>; 16] = [None; 16];
    let mut ack_len = 0usize;
    let mut overflow: Vec<OutgoingTcpHdr> = Vec::new();

    for sock in socks {
        if let InetKind::Tcp(ref st) = sock.kind {
            let mut s = st.lock();
            if s.pending_ack {
                s.set_pending_ack(false);
                if s.state != TcpState::Closed {
                    let hdr = s.make_hdr(s.snd_nxt, s.rcv_nxt, TCP_ACK, None);
                    if ack_len < acks.len() {
                        acks[ack_len] = Some(hdr);
                        ack_len += 1;
                    } else {
                        overflow.push(hdr);
                    }
                }
            }
        }
    }

    for hdr in acks[..ack_len].iter().flatten() {
        let _ = send_tcp_hdr_nowait(*hdr, &[]);
    }
    for hdr in overflow {
        let _ = send_tcp_hdr_nowait(hdr, &[]);
    }
}

/// Drive TCP retransmission and `TIME_WAIT` expiry timers across all active TCP sockets.
/// Fast-path skips completely when 0 TCP timers are armed (`[R1-PERF-7]`).
/// Cleans up timed-out `SynReceived` children from `parent.syn_children` (`[R1-SEC-3]`).
/// Must NEVER be called with any net or socket lock held.
pub(crate) fn drive_tcp_timers() -> bool {
    if ACTIVE_TCP_TIMERS.load(Ordering::Acquire) == 0 {
        return false;
    }
    let now = timer::monotonic_ns();
    if now < NEXT_TCP_TIMER_NS.load(Ordering::Acquire) {
        return false;
    }

    // Reset earliest deadline BEFORE scanning so concurrent arms via `fetch_min` are preserved.
    NEXT_TCP_TIMER_NS.store(u64::MAX, Ordering::Release);

    let socks = snapshot_all_tcp();
    if socks.is_empty() {
        return false;
    }

    let mut to_send: Vec<(OutgoingTcpHdr, Vec<u8>)> = Vec::new();
    let mut detach_parents: Vec<(u64, Weak<InetSocket>)> = Vec::new();
    let mut any_state_change = false;
    let mut earliest = u64::MAX;

    for sock in socks {
        if let InetKind::Tcp(ref st) = sock.kind {
            let mut s = st.lock();
            if s.state == TcpState::TimeWait
                && now.saturating_sub(s.time_wait_since_ns) >= TCP_TIME_WAIT_NS
            {
                s.state = TcpState::Closed;
                s.retrans = None;
                s.sync_timer();
                s.set_pending_ack(false);
                any_state_change = true;
                continue;
            }
            let action = match s.retrans {
                Some(ref mut r) if now.saturating_sub(r.sent_at_ns) >= TCP_RETRANS_NS => {
                    if r.retries >= TCP_MAX_RETRIES {
                        Some(None) // Exhausted retries -> fail/close
                    } else {
                        r.retries += 1;
                        r.sent_at_ns = now;
                        Some(Some((r.seq, r.ack, r.flags, r.mss)))
                    }
                }
                _ => None,
            };
            match action {
                Some(Some((seq, ack, flags, mss))) => {
                    let payload = if (flags & (TCP_SYN | TCP_FIN)) == 0 && !s.snd_buf.is_empty() {
                        let mss_len = (s.peer_mss as usize).clamp(536, TCP_DEFAULT_MSS as usize);
                        let n = s.snd_buf.len().min(mss_len);
                        let mut buf = vec![0u8; n];
                        peek_vecdeque(&s.snd_buf, &mut buf);
                        buf
                    } else {
                        Vec::new()
                    };
                    let hdr = s.make_hdr(seq, ack, flags, mss);
                    to_send.push((hdr, payload));
                    s.sync_timer();
                }
                Some(None) => {
                    s.retrans = None;
                    s.state = TcpState::Closed;
                    s.opts.last_error = ETIMEDOUT.0;
                    s.sync_timer();
                    s.set_pending_ack(false);
                    if let Some(wp) = s.parent_listener.take() {
                        detach_parents.push((sock.id, wp));
                    }
                    any_state_change = true;
                }
                None => {}
            }
            if let Some(dl) = s.timer_deadline() {
                if dl < earliest {
                    earliest = dl;
                }
            }
        }
    }

    if earliest < u64::MAX {
        NEXT_TCP_TIMER_NS.fetch_min(earliest, Ordering::AcqRel);
    }

    // [R1-SEC-3]: detach timed-out SynReceived children from parent listeners outside child locks,
    // dropping removed child Arcs strictly outside parent locks.
    let mut dead_children: Vec<Arc<InetSocket>> = Vec::new();
    for (child_id, weak_parent) in detach_parents {
        if let Some(parent) = weak_parent.upgrade() {
            if let InetKind::Tcp(ref plst) = parent.kind {
                let mut ps = plst.lock();
                if let Some(pos) = ps.syn_children.iter().position(|c| c.id == child_id) {
                    dead_children.push(ps.syn_children.swap_remove(pos));
                }
            }
        }
    }
    drop(dead_children);

    if any_state_change {
        // Prune any dead Weak refs from TCP_SOCKETS and INET_SOCK_TABLE.
        prune_dead_entries(&TCP_SOCKETS);
        prune_dead_entries(&INET_SOCK_TABLE);
    }

    // [R1-SEC-2]: timer-driven retransmissions use nowait TX (never sleep on ARP).
    for (hdr, payload) in to_send {
        let _ = send_tcp_hdr_nowait(hdr, &payload);
    }
    any_state_change
}

// Keep ENOBUFS available cleanly without dead-import warnings.
const _ENOBUFS_KEEP: crate::errno::Errno = ENOBUFS;
