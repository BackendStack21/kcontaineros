//! Zero-dependency network protocol encoders & bounds-checked parsers (`core` only).
//!
//! Covers Ethernet II, ARP (IPv4-over-Ethernet), IPv4, ICMP (Echo Request/Reply),
//! UDP, BOOTP/DHCPv4, and TCP with RFC 1071 checksums and pure byte-slice I/O
//! (no unaligned raw pointer casts).

pub const ETH_HDR_LEN: usize = 14;
pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const ETH_TYPE_ARP: u16 = 0x0806;
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

pub const ARP_PKT_LEN: usize = 28;
pub const ARP_HTYPE_ETH: u16 = 1;
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

pub const IPV4_MIN_HDR_LEN: usize = 20;
pub const IPV4_DEFAULT_TTL: u8 = 64;
pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

pub const ICMP_HDR_LEN: usize = 8;
pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_ECHO_REQUEST: u8 = 8;

pub const UDP_HDR_LEN: usize = 8;

pub const TCP_MIN_HDR_LEN: usize = 20;
pub const TCP_MSS_HDR_LEN: usize = 24;
pub const TCP_DEFAULT_MSS: u16 = 1460;
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
pub const DHCP_MSG_DISCOVER: u8 = 1;
pub const DHCP_MSG_OFFER: u8 = 2;
pub const DHCP_MSG_REQUEST: u8 = 3;
pub const DHCP_MSG_ACK: u8 = 5;
pub const DHCP_MSG_NAK: u8 = 6;

const DHCP_OPT_PAD: u8 = 0;
const DHCP_OPT_SUBNET_MASK: u8 = 1;
const DHCP_OPT_ROUTER: u8 = 3;
const DHCP_OPT_DNS: u8 = 6;
const DHCP_OPT_REQUESTED_IP: u8 = 50;
const DHCP_OPT_MSG_TYPE: u8 = 53;
const DHCP_OPT_SERVER_ID: u8 = 54;
const DHCP_OPT_PARAM_REQ: u8 = 55;
const DHCP_OPT_END: u8 = 255;

// ---------------------------------------------------------------------------
// RFC 1071 Internet Checksum
// ---------------------------------------------------------------------------

/// Accumulate 16-bit big-endian one's-complement sum over `data`.
#[inline]
pub fn checksum_sum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        let word = u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    sum
}

/// Fold 32-bit accumulator into 16-bit one's-complement checksum.
#[inline]
pub fn checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
pub fn internet_checksum(data: &[u8]) -> u16 {
    checksum_finish(checksum_sum(data))
}

/// Compute IPv4 pseudo-header accumulator for UDP/TCP checksums.
#[inline]
pub fn pseudo_header_sum(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += len as u32;
    sum
}

/// Compute RFC 1071 checksum over IPv4 pseudo-header + transport segment.
#[inline]
pub fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let len = segment.len() as u16;
    let sum = pseudo_header_sum(src, dst, proto, len).wrapping_add(checksum_sum(segment));
    checksum_finish(sum)
}

// ---------------------------------------------------------------------------
// Ethernet II (14 bytes)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ethertype: u16,
}

pub fn parse_eth(frame: &[u8]) -> Option<(EthHeader, &[u8])> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    dst.copy_from_slice(&frame[0..6]);
    src.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Some((
        EthHeader {
            dst,
            src,
            ethertype,
        },
        &frame[ETH_HDR_LEN..],
    ))
}

pub fn encode_eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, out: &mut [u8]) -> Option<usize> {
    if out.len() < ETH_HDR_LEN {
        return None;
    }
    out[0..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    out[12..14].copy_from_slice(&ethertype.to_be_bytes());
    Some(ETH_HDR_LEN)
}

// ---------------------------------------------------------------------------
// ARP (28 bytes, Ethernet/IPv4)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub op: u16,
    pub sha: [u8; 6],
    pub spa: [u8; 4],
    pub tha: [u8; 6],
    pub tpa: [u8; 4],
}

pub fn parse_arp(data: &[u8]) -> Option<ArpPacket> {
    if data.len() < ARP_PKT_LEN {
        return None;
    }
    let htype = u16::from_be_bytes([data[0], data[1]]);
    let ptype = u16::from_be_bytes([data[2], data[3]]);
    let hlen = data[4];
    let plen = data[5];
    if htype != ARP_HTYPE_ETH || ptype != ETH_TYPE_IPV4 || hlen != 6 || plen != 4 {
        return None;
    }
    let op = u16::from_be_bytes([data[6], data[7]]);
    let mut sha = [0u8; 6];
    let mut spa = [0u8; 4];
    let mut tha = [0u8; 6];
    let mut tpa = [0u8; 4];
    sha.copy_from_slice(&data[8..14]);
    spa.copy_from_slice(&data[14..18]);
    tha.copy_from_slice(&data[18..24]);
    tpa.copy_from_slice(&data[24..28]);
    Some(ArpPacket {
        op,
        sha,
        spa,
        tha,
        tpa,
    })
}

pub fn encode_arp(pkt: &ArpPacket, out: &mut [u8]) -> Option<usize> {
    if out.len() < ARP_PKT_LEN {
        return None;
    }
    out[0..2].copy_from_slice(&ARP_HTYPE_ETH.to_be_bytes());
    out[2..4].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    out[4] = 6;
    out[5] = 4;
    out[6..8].copy_from_slice(&pkt.op.to_be_bytes());
    out[8..14].copy_from_slice(&pkt.sha);
    out[14..18].copy_from_slice(&pkt.spa);
    out[18..24].copy_from_slice(&pkt.tha);
    out[24..28].copy_from_slice(&pkt.tpa);
    Some(ARP_PKT_LEN)
}

// ---------------------------------------------------------------------------
// IPv4 (20+ bytes)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    pub ihl: usize,
    pub total_len: usize,
    pub ident: u16,
    pub flags_frag: u16,
    pub ttl: u8,
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
}

pub fn parse_ipv4(data: &[u8]) -> Option<(Ipv4Header, &[u8])> {
    if data.len() < IPV4_MIN_HDR_LEN {
        return None;
    }
    let version = data[0] >> 4;
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if version != 4 || ihl < IPV4_MIN_HDR_LEN || ihl > data.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if total_len < ihl || total_len > data.len() {
        return None;
    }
    if internet_checksum(&data[..ihl]) != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([data[4], data[5]]);
    let flags_frag = u16::from_be_bytes([data[6], data[7]]);
    // Drop IPv4 fragments (MF bit or non-zero fragment offset).
    if (flags_frag & 0x3fff) != 0 {
        return None;
    }
    let ttl = data[8];
    let proto = data[9];
    let src = [data[12], data[13], data[14], data[15]];
    let dst = [data[16], data[17], data[18], data[19]];
    let hdr = Ipv4Header {
        ihl,
        total_len,
        ident,
        flags_frag,
        ttl,
        proto,
        src,
        dst,
    };
    Some((hdr, &data[ihl..total_len]))
}

pub fn encode_ipv4(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    ident: u16,
    payload_len: usize,
    out: &mut [u8],
) -> Option<usize> {
    let total_len = IPV4_MIN_HDR_LEN.checked_add(payload_len)?;
    if total_len > u16::MAX as usize || out.len() < IPV4_MIN_HDR_LEN {
        return None;
    }
    out[0] = 0x45; // version=4, ihl=5 (20 bytes)
    out[1] = 0; // DSCP/ECN
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&ident.to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1, frag_off=0
    out[8] = IPV4_DEFAULT_TTL;
    out[9] = proto;
    out[10] = 0;
    out[11] = 0;
    out[12..16].copy_from_slice(&src);
    out[16..20].copy_from_slice(&dst);
    let csum = internet_checksum(&out[..IPV4_MIN_HDR_LEN]);
    out[10..12].copy_from_slice(&csum.to_be_bytes());
    Some(IPV4_MIN_HDR_LEN)
}

// ---------------------------------------------------------------------------
// ICMP (8+ bytes)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IcmpHeader {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub id: u16,
    pub seq: u16,
}

pub fn parse_icmp(data: &[u8]) -> Option<(IcmpHeader, &[u8])> {
    if data.len() < ICMP_HDR_LEN {
        return None;
    }
    if internet_checksum(data) != 0 {
        return None;
    }
    let hdr = IcmpHeader {
        icmp_type: data[0],
        code: data[1],
        checksum: u16::from_be_bytes([data[2], data[3]]),
        id: u16::from_be_bytes([data[4], data[5]]),
        seq: u16::from_be_bytes([data[6], data[7]]),
    };
    Some((hdr, &data[ICMP_HDR_LEN..]))
}

pub fn encode_icmp_echo(
    icmp_type: u8,
    code: u8,
    id: u16,
    seq: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = ICMP_HDR_LEN.checked_add(payload.len())?;
    if out.len() < total {
        return None;
    }
    out[0] = icmp_type;
    out[1] = code;
    out[2] = 0;
    out[3] = 0;
    out[4..6].copy_from_slice(&id.to_be_bytes());
    out[6..8].copy_from_slice(&seq.to_be_bytes());
    out[ICMP_HDR_LEN..total].copy_from_slice(payload);
    let csum = internet_checksum(&out[..total]);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(total)
}

pub fn recompute_icmp_checksum(pkt: &mut [u8]) -> bool {
    if pkt.len() < ICMP_HDR_LEN {
        return false;
    }
    pkt[2] = 0;
    pkt[3] = 0;
    let csum = internet_checksum(pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    true
}

// ---------------------------------------------------------------------------
// UDP (8+ bytes)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
}

pub fn parse_udp(src_ip: [u8; 4], dst_ip: [u8; 4], data: &[u8]) -> Option<(UdpHeader, &[u8])> {
    if data.len() < UDP_HDR_LEN {
        return None;
    }
    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let length = u16::from_be_bytes([data[4], data[5]]);
    let checksum = u16::from_be_bytes([data[6], data[7]]);
    let len_usize = length as usize;
    if len_usize < UDP_HDR_LEN || len_usize > data.len() {
        return None;
    }
    if checksum != 0 && transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &data[..len_usize]) != 0 {
        return None;
    }
    Some((
        UdpHeader {
            src_port,
            dst_port,
            length,
            checksum,
        },
        &data[UDP_HDR_LEN..len_usize],
    ))
}

pub fn encode_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = UDP_HDR_LEN.checked_add(payload.len())?;
    if total > u16::MAX as usize || out.len() < total {
        return None;
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..6].copy_from_slice(&(total as u16).to_be_bytes());
    out[6] = 0;
    out[7] = 0;
    out[UDP_HDR_LEN..total].copy_from_slice(payload);
    let mut csum = transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &out[..total]);
    if csum == 0 {
        csum = 0xffff;
    }
    out[6..8].copy_from_slice(&csum.to_be_bytes());
    Some(total)
}

// ---------------------------------------------------------------------------
// TCP (20+ bytes, MSS option)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_off: usize,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub mss: Option<u16>,
}

pub fn parse_tcp(src_ip: [u8; 4], dst_ip: [u8; 4], data: &[u8]) -> Option<(TcpHeader, &[u8])> {
    if data.len() < TCP_MIN_HDR_LEN {
        return None;
    }
    let data_off = ((data[12] >> 4) as usize) * 4;
    if data_off < TCP_MIN_HDR_LEN || data_off > data.len() {
        return None;
    }
    if transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, data) != 0 {
        return None;
    }
    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let seq = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ack = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let flags = data[13] & 0x3f;
    let window = u16::from_be_bytes([data[14], data[15]]);
    let checksum = u16::from_be_bytes([data[16], data[17]]);

    // Parse TCP options defensively (bounded by `data_off`).
    let mut mss = None;
    let mut i = TCP_MIN_HDR_LEN;
    while i < data_off {
        let kind = data[i];
        if kind == 0 {
            break; // End of option list
        }
        if kind == 1 {
            i += 1; // NOP
            continue;
        }
        if i + 1 >= data_off {
            break;
        }
        let opt_len = data[i + 1] as usize;
        if opt_len < 2 || i + opt_len > data_off {
            break;
        }
        if kind == 2 && opt_len == 4 {
            mss = Some(u16::from_be_bytes([data[i + 2], data[i + 3]]));
        }
        i += opt_len;
    }

    Some((
        TcpHeader {
            src_port,
            dst_port,
            seq,
            ack,
            data_off,
            flags,
            window,
            checksum,
            mss,
        },
        &data[data_off..],
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn encode_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let hdr_len = if mss.is_some() {
        TCP_MSS_HDR_LEN
    } else {
        TCP_MIN_HDR_LEN
    };
    let total = hdr_len.checked_add(payload.len())?;
    if total > u16::MAX as usize || out.len() < total {
        return None;
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..8].copy_from_slice(&seq.to_be_bytes());
    out[8..12].copy_from_slice(&ack.to_be_bytes());
    out[12] = ((hdr_len / 4) as u8) << 4;
    out[13] = flags & 0x3f;
    out[14..16].copy_from_slice(&window.to_be_bytes());
    out[16] = 0;
    out[17] = 0;
    out[18] = 0;
    out[19] = 0;
    if let Some(m) = mss {
        out[20] = 2; // MSS option kind
        out[21] = 4; // length
        out[22..24].copy_from_slice(&m.to_be_bytes());
    }
    out[hdr_len..total].copy_from_slice(payload);
    let csum = transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, &out[..total]);
    out[16..18].copy_from_slice(&csum.to_be_bytes());
    Some(total)
}

// ---------------------------------------------------------------------------
// BOOTP / DHCPv4 client packet encode & parse
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DhcpMessage {
    pub msg_type: u8,
    pub xid: u32,
    pub chaddr: [u8; 6],
    pub yiaddr: [u8; 4],
    pub server_id: Option<[u8; 4]>,
    pub subnet_mask: Option<[u8; 4]>,
    pub router: Option<[u8; 4]>,
    pub dns: Option<[u8; 4]>,
}

/// True if `mac` is a valid non-zero unicast Ethernet address.
#[inline]
pub fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    mac != [0; 6] && (mac[0] & 1) == 0
}

/// True if `ip` is in IPv4 multicast range `224.0.0.0/4`.
#[inline]
pub fn is_multicast_ip(ip: [u8; 4]) -> bool {
    (ip[0] & 0xf0) == 0xe0
}

/// True if `ip` is a valid unicast IPv4 host address (excludes `0.0.0.0/8`,
/// multicast `224.0.0.0/4`, and reserved/broadcast `240.0.0.0/4`).
#[inline]
pub fn is_unicast_ip(ip: [u8; 4]) -> bool {
    ip[0] != 0 && !is_multicast_ip(ip) && ip[0] < 240
}

/// True if `mask` is a contiguous non-zero CIDR subnet mask (`/1`..=`/31`).
#[inline]
pub fn is_valid_netmask(mask: [u8; 4]) -> bool {
    let m = u32::from_be_bytes(mask);
    if m == 0 || m == u32::MAX {
        return false;
    }
    let inv = !m;
    (inv & inv.wrapping_add(1)) == 0
}

/// True if `dst` is the directed subnet broadcast address for `(our_ip, mask)`.
#[inline]
pub fn is_subnet_broadcast(dst: [u8; 4], our_ip: [u8; 4], mask: [u8; 4]) -> bool {
    let m = u32::from_be_bytes(mask);
    if m == 0 || (!m) < 3 {
        return false;
    }
    let bcast = [
        our_ip[0] | !mask[0],
        our_ip[1] | !mask[1],
        our_ip[2] | !mask[2],
        our_ip[3] | !mask[3],
    ];
    dst == bcast
}

const DHCP_MIN_PACKET: usize = 300;

fn init_dhcp_bootp_header(mac: [u8; 6], xid: u32, out: &mut [u8]) -> Option<()> {
    if out.len() < DHCP_MIN_PACKET {
        return None;
    }
    for b in out[..DHCP_MIN_PACKET].iter_mut() {
        *b = 0;
    }
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet
    out[2] = 6; // MAC length
    out[3] = 0; // hops
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    // secs (8..10) = 0, flags (10..12) = 0 (unicast/SLIRP compatible)
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    Some(())
}

pub fn encode_dhcp_discover(mac: [u8; 6], xid: u32, out: &mut [u8]) -> Option<usize> {
    init_dhcp_bootp_header(mac, xid, out)?;
    let mut i = 240;
    // Option 53: DHCP Message Type = DISCOVER
    out[i] = DHCP_OPT_MSG_TYPE;
    out[i + 1] = 1;
    out[i + 2] = DHCP_MSG_DISCOVER;
    i += 3;
    // Option 55: Parameter Request List (subnet mask, router, DNS)
    out[i] = DHCP_OPT_PARAM_REQ;
    out[i + 1] = 3;
    out[i + 2] = DHCP_OPT_SUBNET_MASK;
    out[i + 3] = DHCP_OPT_ROUTER;
    out[i + 4] = DHCP_OPT_DNS;
    i += 5;
    out[i] = DHCP_OPT_END;
    i += 1;
    Some(i.max(DHCP_MIN_PACKET))
}

pub fn encode_dhcp_request(
    mac: [u8; 6],
    xid: u32,
    requested_ip: [u8; 4],
    server_id: [u8; 4],
    out: &mut [u8],
) -> Option<usize> {
    init_dhcp_bootp_header(mac, xid, out)?;
    let mut i = 240;
    // Option 53: DHCP Message Type = REQUEST
    out[i] = DHCP_OPT_MSG_TYPE;
    out[i + 1] = 1;
    out[i + 2] = DHCP_MSG_REQUEST;
    i += 3;
    // Option 50: Requested IP Address
    out[i] = DHCP_OPT_REQUESTED_IP;
    out[i + 1] = 4;
    out[i + 2..i + 6].copy_from_slice(&requested_ip);
    i += 6;
    // Option 54: Server Identifier
    out[i] = DHCP_OPT_SERVER_ID;
    out[i + 1] = 4;
    out[i + 2..i + 6].copy_from_slice(&server_id);
    i += 6;
    // Option 55: Parameter Request List
    out[i] = DHCP_OPT_PARAM_REQ;
    out[i + 1] = 3;
    out[i + 2] = DHCP_OPT_SUBNET_MASK;
    out[i + 3] = DHCP_OPT_ROUTER;
    out[i + 4] = DHCP_OPT_DNS;
    i += 5;
    out[i] = DHCP_OPT_END;
    i += 1;
    Some(i.max(DHCP_MIN_PACKET))
}

pub fn parse_dhcp(data: &[u8]) -> Option<DhcpMessage> {
    if data.len() < 240 {
        return None;
    }
    if data[0] != 2 || data[1] != 1 || data[2] != 6 {
        return None; // BOOTREPLY for Ethernet (hlen=6) only
    }
    if data[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let xid = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let yiaddr = [data[16], data[17], data[18], data[19]];
    let siaddr = [data[20], data[21], data[22], data[23]];
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&data[28..34]);

    let mut msg_type = 0u8;
    let mut server_id: Option<[u8; 4]> = None;
    let mut subnet_mask: Option<[u8; 4]> = None;
    let mut router: Option<[u8; 4]> = None;
    let mut dns: Option<[u8; 4]> = None;

    let mut i = 240;
    while i < data.len() {
        let opt = data[i];
        if opt == DHCP_OPT_PAD {
            i += 1;
            continue;
        }
        if opt == DHCP_OPT_END {
            break;
        }
        if i + 1 >= data.len() {
            break;
        }
        let olen = data[i + 1] as usize;
        if i + 2 + olen > data.len() {
            break;
        }
        let val = &data[i + 2..i + 2 + olen];
        match opt {
            DHCP_OPT_MSG_TYPE if olen >= 1 => msg_type = val[0],
            DHCP_OPT_SERVER_ID if olen == 4 => {
                server_id = Some([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_SUBNET_MASK if olen == 4 => {
                subnet_mask = Some([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_ROUTER if olen >= 4 => {
                router = Some([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_DNS if olen >= 4 => {
                dns = Some([val[0], val[1], val[2], val[3]]);
            }
            _ => {}
        }
        i += 2 + olen;
    }

    if msg_type == 0 {
        return None;
    }
    if server_id.is_none() && siaddr != [0; 4] {
        server_id = Some(siaddr);
    }
    Some(DhcpMessage {
        msg_type,
        xid,
        chaddr,
        yiaddr,
        server_id,
        subnet_mask,
        router,
        dns,
    })
}
