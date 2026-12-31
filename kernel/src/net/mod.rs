//! Zero-dependency kernel TCP/IPv4 stack (`core` + `alloc` only).
//!
//! Lock hierarchy (strict — never inverted):
//! - `NET_STATE` is a leaf lock; NEVER held across `dev.rx()`, `dev.tx()`, `poll()`,
//!   `NET_WAITQ.wake_all()`, or socket locks.
//! - `LOOPBACK_QUEUE` is drained iteratively (O(1) kernel stack depth) outside all locks.
//! - `POLL_IN_PROGRESS` prevents recursive `net::poll()` re-entry; RX/timer/Drop TX paths
//!   use non-blocking `send_ipv4_with(..., true, ...)` (ARP-cache lookup only).
//! - `notify_rx_irq()` is lock-free / zero-alloc and safe directly from GICv2 IRQ handlers.

pub mod proto;
pub mod socket;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use crate::arch::timer;
use crate::drivers::traits::NetDevice;
use crate::errno::{Errno, KResult, EAGAIN, EINTR, EINVAL, EMSGSIZE, ETIMEDOUT};
use crate::kprintln;
use crate::proc::sched::{self, WaitQueue};
use crate::sync::{zero_slice_volatile, IrqSpinLock};
use crate::vfs::types::FileOps;

use self::proto::{
    ArpPacket, DhcpMessage, ARP_OP_REPLY, ARP_OP_REQUEST, ARP_PKT_LEN, BROADCAST_MAC,
    DHCP_CLIENT_PORT, DHCP_MSG_ACK, DHCP_MSG_OFFER, DHCP_SERVER_PORT, ETH_HDR_LEN, ETH_TYPE_ARP,
    ETH_TYPE_IPV4, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IPV4_MIN_HDR_LEN, IP_PROTO_ICMP,
    IP_PROTO_TCP, IP_PROTO_UDP,
};

const ARP_CACHE_SIZE: usize = 16;
const ARP_TTL_NS: u64 = 60_000_000_000; // 60 seconds
const ARP_RETRY_NS: u64 = 300_000_000; // 300 ms per attempt
const ARP_TIMEOUT_NS: u64 = 1_500_000_000; // 1.5 s total timeout

const DHCP_PHASE_NS: u64 = 400_000_000; // 400 ms DISCOVER + 400 ms REQUEST (~800 ms max)
const DHCP_RESEND_NS: u64 = 200_000_000;

const SLIRP_DEFAULT_IP: [u8; 4] = [10, 0, 2, 15];
const SLIRP_DEFAULT_MASK: [u8; 4] = [255, 255, 255, 0];
const SLIRP_DEFAULT_GW: [u8; 4] = [10, 0, 2, 2];
const SLIRP_DEFAULT_DNS: [u8; 4] = [10, 0, 2, 3];

#[derive(Copy, Clone, Debug)]
struct ArpEntry {
    valid: bool,
    ip: [u8; 4],
    mac: [u8; 6],
    updated_ns: u64,
}

impl ArpEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            ip: [0; 4],
            mac: [0; 6],
            updated_ns: 0,
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct DhcpSlot {
    valid: bool,
    msg_type: u8,
    xid: u32,
    chaddr: [u8; 6],
    yiaddr: [u8; 4],
    has_server_id: bool,
    server_id: [u8; 4],
    has_subnet_mask: bool,
    subnet_mask: [u8; 4],
    has_router: bool,
    router: [u8; 4],
    has_dns: bool,
    dns: [u8; 4],
}

impl DhcpSlot {
    const fn empty() -> Self {
        Self {
            valid: false,
            msg_type: 0,
            xid: 0,
            chaddr: [0; 6],
            yiaddr: [0; 4],
            has_server_id: false,
            server_id: [0; 4],
            has_subnet_mask: false,
            subnet_mask: [0; 4],
            has_router: false,
            router: [0; 4],
            has_dns: false,
            dns: [0; 4],
        }
    }

    fn from_msg(m: DhcpMessage) -> Self {
        Self {
            valid: true,
            msg_type: m.msg_type,
            xid: m.xid,
            chaddr: m.chaddr,
            yiaddr: m.yiaddr,
            has_server_id: m.server_id.is_some(),
            server_id: m.server_id.unwrap_or([0; 4]),
            has_subnet_mask: m.subnet_mask.is_some(),
            subnet_mask: m.subnet_mask.unwrap_or([0; 4]),
            has_router: m.router.is_some(),
            router: m.router.unwrap_or([0; 4]),
            has_dns: m.dns.is_some(),
            dns: m.dns.unwrap_or([0; 4]),
        }
    }

    fn to_msg(&self) -> DhcpMessage {
        DhcpMessage {
            msg_type: self.msg_type,
            xid: self.xid,
            chaddr: self.chaddr,
            yiaddr: self.yiaddr,
            server_id: if self.has_server_id {
                Some(self.server_id)
            } else {
                None
            },
            subnet_mask: if self.has_subnet_mask {
                Some(self.subnet_mask)
            } else {
                None
            },
            router: if self.has_router {
                Some(self.router)
            } else {
                None
            },
            dns: if self.has_dns { Some(self.dns) } else { None },
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct Ipv4Config {
    ip: [u8; 4],
    mask: [u8; 4],
    gw: [u8; 4],
    dns: [u8; 4],
    dhcp_configured: bool,
}

impl Ipv4Config {
    /// All-zero initial config so `NET_STATE` resides in `.bss` (zero bytes in `kcos-Image`).
    const fn zeroed() -> Self {
        Self {
            ip: [0; 4],
            mask: [0; 4],
            gw: [0; 4],
            dns: [0; 4],
            dhcp_configured: false,
        }
    }

    const fn slirp_default() -> Self {
        Self {
            ip: SLIRP_DEFAULT_IP,
            mask: SLIRP_DEFAULT_MASK,
            gw: SLIRP_DEFAULT_GW,
            dns: SLIRP_DEFAULT_DNS,
            dhcp_configured: false,
        }
    }

    fn prefix_len(&self) -> u32 {
        u32::from_be_bytes(self.mask).leading_ones()
    }
}

struct NetState {
    dev: Option<Arc<dyn NetDevice>>,
    mac: [u8; 6],
    cfg: Ipv4Config,
    arp_cache: [ArpEntry; ARP_CACHE_SIZE],
    arp_next_slot: usize,
    dhcp_active: bool,
    dhcp_xid: u32,
    dhcp_inbox: DhcpSlot,
}

impl NetState {
    const fn new() -> Self {
        Self {
            dev: None,
            mac: [0; 6],
            cfg: Ipv4Config::zeroed(),
            arp_cache: [ArpEntry::empty(); ARP_CACHE_SIZE],
            arp_next_slot: 0,
            dhcp_active: false,
            dhcp_xid: 0,
            dhcp_inbox: DhcpSlot::empty(),
        }
    }
}

static NET_STATE: IrqSpinLock<NetState> = IrqSpinLock::new(NetState::new());
static NET_WAITQ: WaitQueue = WaitQueue::new();
static RX_IRQ_PENDING: AtomicBool = AtomicBool::new(false);
static POLL_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static NEXT_IP_IDENT: AtomicU16 = AtomicU16::new(1);

/// Reusable RX scratch buffer in `.bss` (exclusively owned while `POLL_IN_PROGRESS` is set).
static mut RX_SCRATCH: [u8; 2048] = [0; 2048];

static LOOPBACK_QUEUE: IrqSpinLock<VecDeque<Vec<u8>>> = IrqSpinLock::new(VecDeque::new());
static LOOPBACK_DRAINING: AtomicBool = AtomicBool::new(false);

/// Linux `ENETUNREACH` (101).
pub(crate) const ENETUNREACH: Errno = Errno(101);

struct PollGuard;
impl Drop for PollGuard {
    fn drop(&mut self) {
        POLL_IN_PROGRESS.store(false, Ordering::Release);
    }
}

// Re-export the socket constructor required by the frozen cross-module contract.
pub fn create_inet_socket(
    sock_type: u32,
    protocol: u32,
    nonblock: bool,
) -> KResult<Arc<dyn FileOps>> {
    socket::create_inet_socket(sock_type, protocol, nonblock)
}

/// Register the primary network device (`eth0`), attempt a fast DHCPv4 handshake
/// (falling back cleanly to QEMU/Docker SLIRP `10.0.2.15/24`), and publish
/// `/sys/class/net/eth0/ipv4` in `sysfs`.
pub fn register_device(dev: Arc<dyn NetDevice>) {
    let mac = dev.mac();
    {
        let mut st = NET_STATE.lock();
        st.dev = Some(dev);
        st.mac = mac;
        st.cfg = Ipv4Config::slirp_default();
        st.arp_cache = [ArpEntry::empty(); ARP_CACHE_SIZE];
        st.arp_next_slot = 0;
        st.dhcp_active = false;
        st.dhcp_inbox = DhcpSlot::empty();
    }

    run_dhcp_handshake();

    let cfg = { NET_STATE.lock().cfg };
    let mode = if cfg.dhcp_configured { "dhcp" } else { "slirp" };
    kprintln!(
        "net: eth0 {}.{}.{}.{}/{} gw {}.{}.{}.{} ({})",
        cfg.ip[0],
        cfg.ip[1],
        cfg.ip[2],
        cfg.ip[3],
        cfg.prefix_len(),
        cfg.gw[0],
        cfg.gw[1],
        cfg.gw[2],
        cfg.gw[3],
        mode
    );

    crate::fs::sysfs::register_node(
        "class/net/eth0/ipv4",
        Box::new(|| {
            let c = NET_STATE.lock().cfg;
            format!(
                "{}.{}.{}.{}/{}\n",
                c.ip[0],
                c.ip[1],
                c.ip[2],
                c.ip[3],
                c.prefix_len()
            )
        }),
    );
}

/// Lightweight IRQ wakeup safe to call directly from the GICv2 VirtIO-Net IRQ handler.
/// Never allocates and never takes `NET_STATE` or any driver/socket lock.
pub fn notify_rx_irq() {
    RX_IRQ_PENDING.store(true, Ordering::Release);
    NET_WAITQ.wake_all();
}

/// Fast lock-free check used by `sys_ppoll` to avoid unnecessary `net::poll()` calls.
#[inline]
pub fn has_rx_irq_pending() -> bool {
    RX_IRQ_PENDING.load(Ordering::Acquire)
}

/// Wake all tasks sleeping on network events (must be called with NO net/socket locks held).
#[inline]
pub(crate) fn wake_waiters() {
    NET_WAITQ.wake_all();
}

/// Drain loopback packets, up to 32 available Ethernet frames from `eth0`, flush coalesced
/// TCP ACKs, reclaim completed TX DMA slots, and drive TCP timers.
/// Re-entrancy guarded (`POLL_IN_PROGRESS`); must NEVER be called while holding `NET_STATE`
/// or any socket lock.
pub fn poll() {
    if POLL_IN_PROGRESS
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let guard = PollGuard;
    let mut changed = false;

    RX_IRQ_PENDING.store(false, Ordering::Release);
    changed |= drain_loopback();

    let dev = { NET_STATE.lock().dev.clone() };
    if let Some(dev) = dev {
        if dev.has_rx() {
            // SAFETY: exclusively accessed while `POLL_IN_PROGRESS` is held.
            let frame: &mut [u8; 2048] = unsafe { &mut *(&raw mut RX_SCRATCH) };
            for _ in 0..32 {
                match dev.rx(frame) {
                    Ok(n) if n >= ETH_HDR_LEN => {
                        changed |= handle_rx_frame(&frame[..n]);
                        zero_slice_volatile(&mut frame[..n]);
                    }
                    Ok(n) => {
                        if n > 0 {
                            zero_slice_volatile(&mut frame[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        dev.reclaim_tx();
    }

    socket::flush_pending_acks();
    changed |= drain_loopback();
    changed |= socket::drive_tcp_timers();
    socket::flush_pending_acks();
    changed |= drain_loopback();

    drop(guard);
    if changed {
        NET_WAITQ.wake_all();
    }
}

/// Poll network RX/timers and sleep on `NET_WAITQ` until `ready()` becomes true,
/// `deadline_ns` elapses (if `Some`), or a deliverable signal arrives.
/// Non-generic (`&mut dyn FnMut() -> bool`) to prevent 8x monomorphization bloat.
#[inline(never)]
pub(crate) fn wait_net_event(
    deadline_ns: Option<u64>,
    ready: &mut dyn FnMut() -> bool,
) -> KResult<bool> {
    loop {
        poll();
        if ready() {
            return Ok(true);
        }
        if let Some(dl) = deadline_ns {
            if timer::monotonic_ns() >= dl {
                return Ok(false);
            }
        }
        if sched::current_pid() != 0 && sched::has_deliverable_signal() {
            return Err(EINTR);
        }
        if sched::current_pid() == 0 {
            // Early boot (before PID 1 is created): gentle spin pause.
            for _ in 0..256 {
                core::hint::spin_loop();
            }
            continue;
        }
        let tcp_dl = socket::next_tcp_timer_ns();
        let wake_dl = match deadline_ns {
            Some(dl) => dl.min(tcp_dl),
            None => tcp_dl,
        };
        if wake_dl == u64::MAX {
            NET_WAITQ.wait_until(|| RX_IRQ_PENDING.load(Ordering::Acquire) || ready());
        } else {
            let _ = NET_WAITQ.wait_until_timeout(wake_dl, || {
                RX_IRQ_PENDING.load(Ordering::Acquire) || ready()
            });
        }
        if sched::has_deliverable_signal() && !ready() {
            return Err(EINTR);
        }
    }
}

#[inline]
pub(crate) fn our_ip() -> [u8; 4] {
    NET_STATE.lock().cfg.ip
}

#[inline]
pub(crate) fn is_loopback(ip: [u8; 4]) -> bool {
    ip[0] == 127
}

#[inline]
pub(crate) fn is_broadcast_dst(ip: [u8; 4]) -> bool {
    if ip == [255, 255, 255, 255] {
        return true;
    }
    let cfg = NET_STATE.lock().cfg;
    cfg.ip != [0; 4] && proto::is_subnet_broadcast(ip, cfg.ip, cfg.mask)
}

#[inline]
fn same_subnet(a: [u8; 4], b: [u8; 4], mask: [u8; 4]) -> bool {
    (a[0] & mask[0]) == (b[0] & mask[0])
        && (a[1] & mask[1]) == (b[1] & mask[1])
        && (a[2] & mask[2]) == (b[2] & mask[2])
        && (a[3] & mask[3]) == (b[3] & mask[3])
}

fn tx_frame(frame: &[u8]) -> KResult<()> {
    let dev = { NET_STATE.lock().dev.clone() };
    let Some(dev) = dev else {
        return Err(ENETUNREACH);
    };
    let _ = dev.tx(frame)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// ARP Cache & Resolution
// ---------------------------------------------------------------------------

fn arp_insert(ip: [u8; 4], mac: [u8; 6]) -> bool {
    if !proto::is_unicast_ip(ip) || is_loopback(ip) || !proto::is_valid_unicast_mac(mac) {
        return false;
    }
    let now = timer::monotonic_ns();
    let mut st = NET_STATE.lock();
    if st.cfg.ip != [0; 4]
        && (ip == st.cfg.ip
            || !same_subnet(ip, st.cfg.ip, st.cfg.mask)
            || proto::is_subnet_broadcast(ip, st.cfg.ip, st.cfg.mask))
    {
        return false;
    }
    for e in st.arp_cache.iter_mut() {
        if e.valid && e.ip == ip {
            e.mac = mac;
            e.updated_ns = now;
            return true;
        }
    }
    let idx = st.arp_next_slot % ARP_CACHE_SIZE;
    st.arp_cache[idx] = ArpEntry {
        valid: true,
        ip,
        mac,
        updated_ns: now,
    };
    st.arp_next_slot = (idx + 1) % ARP_CACHE_SIZE;
    true
}

fn arp_lookup(ip: [u8; 4]) -> Option<[u8; 6]> {
    let now = timer::monotonic_ns();
    let st = NET_STATE.lock();
    for e in st.arp_cache.iter() {
        if e.valid && e.ip == ip && now.saturating_sub(e.updated_ns) < ARP_TTL_NS {
            return Some(e.mac);
        }
    }
    None
}

fn send_arp_request(target_ip: [u8; 4]) -> KResult<()> {
    let (our_mac, our_ip) = {
        let st = NET_STATE.lock();
        (st.mac, st.cfg.ip)
    };
    let mut frame = [0u8; ETH_HDR_LEN + ARP_PKT_LEN];
    proto::encode_eth(BROADCAST_MAC, our_mac, ETH_TYPE_ARP, &mut frame);
    let pkt = ArpPacket {
        op: ARP_OP_REQUEST,
        sha: our_mac,
        spa: our_ip,
        tha: [0; 6],
        tpa: target_ip,
    };
    proto::encode_arp(&pkt, &mut frame[ETH_HDR_LEN..]);
    let res = tx_frame(&frame);
    zero_slice_volatile(&mut frame);
    res
}

fn send_arp_reply(dst_mac: [u8; 6], dst_ip: [u8; 4]) -> KResult<()> {
    let (our_mac, our_ip) = {
        let st = NET_STATE.lock();
        (st.mac, st.cfg.ip)
    };
    let mut frame = [0u8; ETH_HDR_LEN + ARP_PKT_LEN];
    proto::encode_eth(dst_mac, our_mac, ETH_TYPE_ARP, &mut frame);
    let pkt = ArpPacket {
        op: ARP_OP_REPLY,
        sha: our_mac,
        spa: our_ip,
        tha: dst_mac,
        tpa: dst_ip,
    };
    proto::encode_arp(&pkt, &mut frame[ETH_HDR_LEN..]);
    let res = tx_frame(&frame);
    zero_slice_volatile(&mut frame);
    res
}

fn resolve_mac(next_hop: [u8; 4]) -> KResult<[u8; 6]> {
    if let Some(mac) = arp_lookup(next_hop) {
        return Ok(mac);
    }
    let overall_dl = timer::monotonic_ns().saturating_add(ARP_TIMEOUT_NS);
    loop {
        send_arp_request(next_hop)?;
        let step_dl = timer::monotonic_ns()
            .saturating_add(ARP_RETRY_NS)
            .min(overall_dl);
        let found = wait_net_event(Some(step_dl), &mut || arp_lookup(next_hop).is_some())?;
        if found {
            if let Some(mac) = arp_lookup(next_hop) {
                return Ok(mac);
            }
        }
        if timer::monotonic_ns() >= overall_dl {
            return Err(ETIMEDOUT);
        }
    }
}

// ---------------------------------------------------------------------------
// Boot-Time DHCPv4 Handshake
// ---------------------------------------------------------------------------

fn send_dhcp_udp_broadcast(payload: &[u8]) -> KResult<()> {
    let our_mac = { NET_STATE.lock().mac };
    let udp_len = proto::UDP_HDR_LEN + payload.len();
    let ip_len = IPV4_MIN_HDR_LEN + udp_len;
    let total = ETH_HDR_LEN + ip_len;
    if total > 1518 {
        return Err(EMSGSIZE);
    }
    let mut frame = vec![0u8; total];
    proto::encode_eth(BROADCAST_MAC, our_mac, ETH_TYPE_IPV4, &mut frame);
    let ident = NEXT_IP_IDENT.fetch_add(1, Ordering::Relaxed);
    let src_ip = [0, 0, 0, 0];
    let dst_ip = [255, 255, 255, 255];
    proto::encode_ipv4(
        src_ip,
        dst_ip,
        IP_PROTO_UDP,
        ident,
        udp_len,
        &mut frame[ETH_HDR_LEN..],
    );
    proto::encode_udp(
        src_ip,
        dst_ip,
        DHCP_CLIENT_PORT,
        DHCP_SERVER_PORT,
        payload,
        &mut frame[ETH_HDR_LEN + IPV4_MIN_HDR_LEN..],
    );
    tx_frame(&frame)
}

fn take_dhcp_reply(xid: u32, our_mac: [u8; 6], want_type: u8) -> Option<DhcpMessage> {
    let mut st = NET_STATE.lock();
    if st.dhcp_inbox.valid {
        let msg = st.dhcp_inbox.to_msg();
        st.dhcp_inbox = DhcpSlot::empty();
        if msg.xid == xid && msg.chaddr == our_mac && msg.msg_type == want_type {
            return Some(msg);
        }
    }
    None
}

fn dhcp_wait_step(dev: &Arc<dyn NetDevice>, until_ns: u64) {
    if sched::current_pid() != 0 {
        let _ = wait_net_event(Some(until_ns), &mut || dev.has_rx());
        return;
    }
    // Early boot (PID 0): avoid spamming `poll()`; wake immediately when RX arrives or 5ms elapses.
    let step_end = timer::monotonic_ns().saturating_add(5_000_000).min(until_ns);
    while timer::monotonic_ns() < step_end {
        if dev.has_rx() {
            break;
        }
        for _ in 0..2048 {
            core::hint::spin_loop();
        }
    }
}

fn run_dhcp_handshake() {
    let xid = (crate::sec::rng::next_u64() as u32) | 1;
    let (mac, dev) = {
        let mut st = NET_STATE.lock();
        st.dhcp_active = true;
        st.dhcp_xid = xid;
        st.dhcp_inbox = DhcpSlot::empty();
        (st.mac, st.dev.clone())
    };
    let Some(dev) = dev else {
        NET_STATE.lock().dhcp_active = false;
        return;
    };

    let mut pkt = [0u8; 320];

    // Phase 1: DISCOVER -> OFFER (up to ~400 ms, resend once at 200 ms)
    let mut offer: Option<DhcpMessage> = None;
    if let Some(dlen) = proto::encode_dhcp_discover(mac, xid, &mut pkt) {
        let start = timer::monotonic_ns();
        let phase_dl = start.saturating_add(DHCP_PHASE_NS);
        let mut next_send = start;
        while timer::monotonic_ns() < phase_dl {
            let now = timer::monotonic_ns();
            if now >= next_send {
                let _ = send_dhcp_udp_broadcast(&pkt[..dlen]);
                next_send = now.saturating_add(DHCP_RESEND_NS);
            }
            if dev.has_rx() {
                poll();
                if let Some(msg) = take_dhcp_reply(xid, mac, DHCP_MSG_OFFER) {
                    if proto::is_unicast_ip(msg.yiaddr) && !is_loopback(msg.yiaddr) {
                        offer = Some(msg);
                        break;
                    }
                }
            } else {
                dhcp_wait_step(&dev, next_send.min(phase_dl));
            }
        }
    }

    // Phase 2: REQUEST -> ACK (up to ~400 ms, resend once at 200 ms)
    if let Some(off) = offer {
        let server_id = off
            .server_id
            .filter(|&ip| proto::is_unicast_ip(ip) && !is_loopback(ip))
            .unwrap_or(SLIRP_DEFAULT_GW);
        if let Some(rlen) = proto::encode_dhcp_request(mac, xid, off.yiaddr, server_id, &mut pkt) {
            let start = timer::monotonic_ns();
            let phase_dl = start.saturating_add(DHCP_PHASE_NS);
            let mut next_send = start;
            while timer::monotonic_ns() < phase_dl {
                let now = timer::monotonic_ns();
                if now >= next_send {
                    let _ = send_dhcp_udp_broadcast(&pkt[..rlen]);
                    next_send = now.saturating_add(DHCP_RESEND_NS);
                }
                if dev.has_rx() {
                    poll();
                    if let Some(ack) = take_dhcp_reply(xid, mac, DHCP_MSG_ACK) {
                        let ip = if ack.yiaddr != [0; 4] {
                            ack.yiaddr
                        } else {
                            off.yiaddr
                        };
                        let raw_mask = ack.subnet_mask.or(off.subnet_mask);
                        let mask_ok = match raw_mask {
                            Some(m) => proto::is_valid_netmask(m),
                            None => true,
                        };
                        if !proto::is_unicast_ip(ip) || is_loopback(ip) || !mask_ok {
                            continue;
                        }
                        let mask = raw_mask.unwrap_or(SLIRP_DEFAULT_MASK);
                        let gw = ack
                            .router
                            .or(off.router)
                            .filter(|&g| proto::is_unicast_ip(g) && !is_loopback(g))
                            .unwrap_or(SLIRP_DEFAULT_GW);
                        let dns = ack
                            .dns
                            .or(off.dns)
                            .filter(|&d| proto::is_unicast_ip(d) && !is_loopback(d))
                            .unwrap_or(SLIRP_DEFAULT_DNS);
                        let mut st = NET_STATE.lock();
                        st.cfg = Ipv4Config {
                            ip,
                            mask,
                            gw,
                            dns,
                            dhcp_configured: true,
                        };
                        break;
                    }
                } else {
                    dhcp_wait_step(&dev, next_send.min(phase_dl));
                }
            }
        }
    }

    zero_slice_volatile(&mut pkt);
    let mut st = NET_STATE.lock();
    st.dhcp_active = false;
    st.dhcp_inbox = DhcpSlot::empty();
}

// ---------------------------------------------------------------------------
// IPv4 TX (Loopback Fast-Path + Single-Buffer Ethernet/ARP Encapsulation)
// ---------------------------------------------------------------------------

fn drain_loopback() -> bool {
    let mut any_changed = false;
    let mut processed = 0usize;
    while processed < 64 {
        if LOOPBACK_DRAINING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return any_changed;
        }
        while processed < 64 {
            let pkt = LOOPBACK_QUEUE.lock().pop_front();
            let Some(pkt) = pkt else {
                break;
            };
            any_changed |= handle_rx_ipv4(&pkt, None);
            // `pkt` is a heap `Vec`; `KernelHeap::dealloc` volatile-scrubs it on drop.
            processed += 1;
        }
        LOOPBACK_DRAINING.store(false, Ordering::Release);
        if LOOPBACK_QUEUE.lock().is_empty() {
            break;
        }
    }
    any_changed
}

/// Transmit an IPv4 packet whose L4 payload is written directly into the final buffer by
/// `encode_l4`, eliminating intermediate L4 heap allocations and using a 64B stack buffer
/// for small/control frames (TCP SYN/ACK/FIN/RST, small ICMP/UDP).
///
/// When `nowait` is `true` (RX-driven, timer-driven, or `Drop`-driven TX), ARP resolution
/// never sleeps or calls `poll()`: on ARP miss it emits one ARP request and returns `Err(EAGAIN)`.
/// Must NEVER be called while holding `NET_STATE` or any socket lock.
#[inline(never)]
pub(crate) fn send_ipv4_with(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto_num: u8,
    l4_len: usize,
    nowait: bool,
    encode_l4: &mut dyn FnMut(&mut [u8]) -> Option<usize>,
) -> KResult<()> {
    if dst_ip == [0; 4] {
        return Err(EINVAL);
    }
    let ip_len = IPV4_MIN_HDR_LEN.checked_add(l4_len).ok_or(EMSGSIZE)?;
    if ip_len > 1500 {
        return Err(EMSGSIZE);
    }

    let (our_mac, cfg) = {
        let st = NET_STATE.lock();
        (st.mac, st.cfg)
    };
    let is_dst_local = is_loopback(dst_ip) || (cfg.ip != [0; 4] && dst_ip == cfg.ip);

    // [R1-SEC-1] / [R1-SEC-5]: never emit loopback source address onto external eth0.
    if !is_dst_local && is_loopback(src_ip) {
        return Err(EINVAL);
    }

    let ident = NEXT_IP_IDENT.fetch_add(1, Ordering::Relaxed);

    // Loopback fast-path: `127.0.0.0/8` or our own `eth0` IP.
    if is_dst_local {
        let mut pkt = vec![0u8; ip_len];
        let written = encode_l4(&mut pkt[IPV4_MIN_HDR_LEN..]).ok_or(EMSGSIZE)?;
        let actual_ip_len = IPV4_MIN_HDR_LEN + written;
        pkt.truncate(actual_ip_len);
        proto::encode_ipv4(src_ip, dst_ip, proto_num, ident, written, &mut pkt).ok_or(EMSGSIZE)?;
        let dropped = {
            let mut q = LOOPBACK_QUEUE.lock();
            if q.len() < 128 {
                q.push_back(pkt);
                None
            } else {
                Some(pkt)
            }
        };
        // Drop outside `LOOPBACK_QUEUE.lock()` (`KernelHeap::dealloc` scrubs on drop).
        drop(dropped);
        if !POLL_IN_PROGRESS.load(Ordering::Acquire) {
            let mut changed = drain_loopback();
            socket::flush_pending_acks();
            changed |= drain_loopback();
            if changed {
                NET_WAITQ.wake_all();
            }
        }
        return Ok(());
    }

    let is_bcast = dst_ip == [255, 255, 255, 255]
        || (cfg.ip != [0; 4] && proto::is_subnet_broadcast(dst_ip, cfg.ip, cfg.mask));
    let dst_mac = if is_bcast {
        BROADCAST_MAC
    } else {
        let next_hop = if same_subnet(dst_ip, cfg.ip, cfg.mask) {
            dst_ip
        } else {
            cfg.gw
        };
        if nowait {
            match arp_lookup(next_hop) {
                Some(m) => m,
                None => {
                    let _ = send_arp_request(next_hop);
                    return Err(EAGAIN);
                }
            }
        } else {
            resolve_mac(next_hop)?
        }
    };

    let total = ETH_HDR_LEN + ip_len;
    if total <= 64 {
        let mut frame = [0u8; 64];
        let written = encode_l4(&mut frame[ETH_HDR_LEN + IPV4_MIN_HDR_LEN..total])
            .ok_or(EMSGSIZE)?;
        let actual_total = ETH_HDR_LEN + IPV4_MIN_HDR_LEN + written;
        proto::encode_eth(dst_mac, our_mac, ETH_TYPE_IPV4, &mut frame).ok_or(EMSGSIZE)?;
        proto::encode_ipv4(
            src_ip,
            dst_ip,
            proto_num,
            ident,
            written,
            &mut frame[ETH_HDR_LEN..],
        )
        .ok_or(EMSGSIZE)?;
        let res = tx_frame(&frame[..actual_total]);
        zero_slice_volatile(&mut frame[..actual_total]);
        return res;
    }

    let mut frame = vec![0u8; total];
    let written = encode_l4(&mut frame[ETH_HDR_LEN + IPV4_MIN_HDR_LEN..]).ok_or(EMSGSIZE)?;
    let actual_total = ETH_HDR_LEN + IPV4_MIN_HDR_LEN + written;
    proto::encode_eth(dst_mac, our_mac, ETH_TYPE_IPV4, &mut frame).ok_or(EMSGSIZE)?;
    proto::encode_ipv4(
        src_ip,
        dst_ip,
        proto_num,
        ident,
        written,
        &mut frame[ETH_HDR_LEN..],
    )
    .ok_or(EMSGSIZE)?;
    tx_frame(&frame[..actual_total])
}

// ---------------------------------------------------------------------------
// RX Dispatch (Ethernet -> ARP / IPv4 -> ICMP / UDP / TCP)
// ---------------------------------------------------------------------------

fn handle_rx_frame(frame: &[u8]) -> bool {
    let Some((eth, payload)) = proto::parse_eth(frame) else {
        return false;
    };
    let our_mac = { NET_STATE.lock().mac };
    let for_us = eth.dst == our_mac || eth.dst == BROADCAST_MAC || (eth.dst[0] & 1) != 0;
    if !for_us {
        return false;
    }

    match eth.ethertype {
        ETH_TYPE_ARP => handle_rx_arp(payload),
        ETH_TYPE_IPV4 => handle_rx_ipv4(payload, Some(eth.src)),
        _ => false,
    }
}

fn handle_rx_arp(data: &[u8]) -> bool {
    let Some(pkt) = proto::parse_arp(data) else {
        return false;
    };
    // [R1-SEC-11]: validate ARP op, unicast SHA, and on-subnet non-self unicast SPA.
    if pkt.op != ARP_OP_REQUEST && pkt.op != ARP_OP_REPLY {
        return false;
    }
    if !proto::is_valid_unicast_mac(pkt.sha) {
        return false;
    }
    let cfg = { NET_STATE.lock().cfg };
    if !proto::is_unicast_ip(pkt.spa)
        || is_loopback(pkt.spa)
        || (cfg.ip != [0; 4]
            && (pkt.spa == cfg.ip
                || !same_subnet(pkt.spa, cfg.ip, cfg.mask)
                || proto::is_subnet_broadcast(pkt.spa, cfg.ip, cfg.mask)))
    {
        return false;
    }
    let updated = arp_insert(pkt.spa, pkt.sha);
    if pkt.op == ARP_OP_REQUEST && cfg.ip != [0; 4] && pkt.tpa == cfg.ip {
        let _ = send_arp_reply(pkt.sha, pkt.spa);
    }
    updated
}

fn handle_rx_ipv4(packet: &[u8], src_mac: Option<[u8; 6]>) -> bool {
    let Some((ip, payload)) = proto::parse_ipv4(packet) else {
        return false;
    };
    let (our_mac, cfg, dhcp_active) = {
        let st = NET_STATE.lock();
        (st.mac, st.cfg, st.dhcp_active)
    };

    // [R1-SEC-1]: drop martian loopback packets arriving on external NIC.
    let from_nic = src_mac.is_some();
    if from_nic && (is_loopback(ip.dst) || is_loopback(ip.src)) {
        return false;
    }

    let is_bcast_dst = ip.dst == [255, 255, 255, 255]
        || (cfg.ip != [0; 4] && proto::is_subnet_broadcast(ip.dst, cfg.ip, cfg.mask));
    let is_mcast_dst = proto::is_multicast_ip(ip.dst);
    let dst_for_us = (!from_nic && is_loopback(ip.dst))
        || (cfg.ip != [0; 4] && ip.dst == cfg.ip)
        || is_bcast_dst
        || is_mcast_dst
        || (dhcp_active && ip.proto == IP_PROTO_UDP);
    if !dst_for_us {
        return false;
    }

    // [R1-SEC-11]: passive IPv4 ARP learning removed to prevent ARP cache poisoning.
    let src_is_bcast = cfg.ip != [0; 4] && proto::is_subnet_broadcast(ip.src, cfg.ip, cfg.mask);

    match ip.proto {
        IP_PROTO_ICMP => {
            let Some((icmp, icmp_payload)) = proto::parse_icmp(payload) else {
                return false;
            };
            if icmp.icmp_type == ICMP_ECHO_REQUEST && icmp.code == 0 {
                // [R1-SEC-11]: drop broadcast/multicast ICMP Echo Requests and non-unicast ip.src.
                if is_bcast_dst || is_mcast_dst || !proto::is_unicast_ip(ip.src) || src_is_bcast {
                    return false;
                }
                let reply_src = if !from_nic && is_loopback(ip.dst) {
                    ip.dst
                } else if cfg.ip != [0; 4] && ip.dst == cfg.ip {
                    cfg.ip
                } else {
                    return false;
                };
                // [R1-SEC-2]: RX-driven reply uses nowait TX (never recurses into poll/ARP sleep).
                let _ = send_ipv4_with(
                    reply_src,
                    ip.src,
                    IP_PROTO_ICMP,
                    payload.len(),
                    true,
                    &mut |out| {
                        proto::encode_icmp_echo(
                            ICMP_ECHO_REPLY,
                            0,
                            icmp.id,
                            icmp.seq,
                            icmp_payload,
                            out,
                        )
                    },
                );
                false
            } else if icmp.icmp_type == ICMP_ECHO_REPLY {
                socket::deliver_icmp(ip.src, ip.dst, icmp.id, payload)
            } else {
                false
            }
        }
        IP_PROTO_UDP => {
            let Some((udp, udp_payload)) = proto::parse_udp(ip.src, ip.dst, payload) else {
                return false;
            };
            let mut changed = false;
            if udp.dst_port == DHCP_CLIENT_PORT && dhcp_active {
                if let Some(msg) = proto::parse_dhcp(udp_payload) {
                    let mut st = NET_STATE.lock();
                    if st.dhcp_active && msg.xid == st.dhcp_xid && msg.chaddr == our_mac {
                        st.dhcp_inbox = DhcpSlot::from_msg(msg);
                        changed = true;
                    }
                }
            }
            changed |= socket::deliver_udp(ip.src, udp.src_port, ip.dst, udp.dst_port, udp_payload);
            changed
        }
        IP_PROTO_TCP => {
            // [R1-SEC-11]: TCP is strictly unicast-to-unicast.
            if is_bcast_dst
                || is_mcast_dst
                || !proto::is_unicast_ip(ip.src)
                || !proto::is_unicast_ip(ip.dst)
                || src_is_bcast
            {
                return false;
            }
            let Some((tcp, tcp_payload)) = proto::parse_tcp(ip.src, ip.dst, payload) else {
                return false;
            };
            socket::deliver_tcp(ip.src, ip.dst, tcp, tcp_payload)
        }
        _ => false,
    }
}
