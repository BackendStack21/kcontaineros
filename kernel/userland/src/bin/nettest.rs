//! nettest — End-to-end QEMU & Docker network driver verification binary.
//! Tests VirtIO-Net (/sys/class/net/eth0), DHCP/SLIRP IPv4 config, loopback UDP,
//! ARP + ICMP Echo (ping 10.0.2.2), real UDP echo, and real TCP 3-way handshake + echo.
#![no_std]
#![no_main]

use kcos_userland::*;

pie_entry!(main);

const AF_INET: usize = 2;
const AF_VSOCK: usize = 40;
const SOCK_STREAM: usize = 1;
const SOCK_DGRAM: usize = 2;
const IPPROTO_ICMP: usize = 1;

const EPERM: isize = -1;

const GW_IP: [u8; 4] = [10, 0, 2, 2];
const LOOPBACK_IP: [u8; 4] = [127, 0, 0, 1];
const UDP_ECHO_PORT: u16 = 18080;
const TCP_ECHO_PORT: u16 = 18081;

#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16, // big-endian
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

impl SockAddrIn {
    fn new(ip: [u8; 4], port: u16) -> Self {
        Self {
            sin_family: AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: ip,
            sin_zero: [0; 8],
        }
    }
}

struct Stats {
    pass: u32,
    fail: u32,
}

impl Stats {
    fn check(&mut self, name: &str, ok: bool) {
        if ok {
            self.pass += 1;
            puts("[PASS] ");
        } else {
            self.fail += 1;
            puts("[FAIL] ");
        }
        puts(name);
        puts("\n");
    }
}

fn parse_u64_ascii(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        if b.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as u64);
        } else if b == b'\n' || b == b' ' {
            break;
        }
    }
    v
}

fn main(_argc: usize, _argv: *const *const u8, _auxv: *const [usize; 2], _base: usize) -> i32 {
    let mut st = Stats { pass: 0, fail: 0 };
    puts("=== kcos-kernel QEMU & Docker Network Driver Suite ===\n");

    // 1. Verify opt-in security posture + VirtIO-Net sysfs interface (/sys/class/net/eth0)
    {
        let mut net_pol = [0u8; 32];
        let mut mac = [0u8; 32];
        let mut state = [0u8; 32];
        let mut ipv4 = [0u8; 64];
        let n_pol = read_file_to(b"/sys/kernel/security/net_default\0", &mut net_pol);
        let n_mac = read_file_to(b"/sys/class/net/eth0/address\0", &mut mac);
        let n_st = read_file_to(b"/sys/class/net/eth0/operstate\0", &mut state);
        let n_ip = read_file_to(b"/sys/class/net/eth0/ipv4\0", &mut ipv4);

        puts("  eth0 mac=");
        if n_mac > 0 {
            let _ = write(1, &mac[..(n_mac as usize).saturating_sub(1)]);
        }
        puts(" state=");
        if n_st > 0 {
            let _ = write(1, &state[..(n_st as usize).saturating_sub(1)]);
        }
        puts(" ipv4=");
        if n_ip > 0 {
            let _ = write(1, &ipv4[..(n_ip as usize).saturating_sub(1)]);
        }
        puts("\n");

        let ok = n_pol >= 7
            && &net_pol[..7] == b"enabled"
            && n_mac >= 17
            && n_st >= 2
            && &state[..2] == b"up"
            && n_ip >= 7;
        st.check("1. VirtIO-Net opt-in interface & sysfs (/sys/class/net/eth0 up, IPv4 configured)", ok);
    }

    // 2. Loopback UDP (127.0.0.1) sendto / recvfrom
    {
        let srv = unsafe { sc3(nr::SOCKET, AF_INET, SOCK_DGRAM, 0) };
        let cli = unsafe { sc3(nr::SOCKET, AF_INET, SOCK_DGRAM, 0) };
        let mut ok = false;
        if srv >= 0 && cli >= 0 {
            let addr = SockAddrIn::new(LOOPBACK_IP, 29090);
            let b_res = unsafe { sc3(nr::BIND, srv as usize, &addr as *const _ as usize, 16) };
            let msg = b"kcos-loopback-ok";
            let s_res = unsafe {
                sc6(
                    nr::SENDTO,
                    cli as usize,
                    msg.as_ptr() as usize,
                    msg.len(),
                    0,
                    &addr as *const _ as usize,
                    16,
                )
            };
            let mut rx = [0u8; 64];
            let mut from: SockAddrIn = unsafe { core::mem::zeroed() };
            let mut from_len: u32 = 16;
            let r_res = unsafe {
                sc6(
                    nr::RECVFROM,
                    srv as usize,
                    rx.as_mut_ptr() as usize,
                    rx.len(),
                    0,
                    &mut from as *mut _ as usize,
                    &mut from_len as *mut _ as usize,
                )
            };
            ok = b_res == 0 && s_res == msg.len() as isize && r_res == msg.len() as isize && &rx[..msg.len()] == msg;
        }
        if cli >= 0 {
            close(cli as usize);
        }
        if srv >= 0 {
            close(srv as usize);
        }
        st.check("2. Loopback IPv4 UDP (127.0.0.1:29090 sendto/recvfrom)", ok);
    }

    // 3. Real ARP + ICMP Echo Request/Reply (ping 10.0.2.2 over VirtIO-Net)
    {
        let sock = unsafe { sc3(nr::SOCKET, AF_INET, SOCK_DGRAM, IPPROTO_ICMP) };
        let mut ok = false;
        if sock >= 0 {
            let dst = SockAddrIn::new(GW_IP, 0);
            // ICMP Echo Request: type=8, code=0, csum=0 (kernel computes), id=0x1234, seq=1, payload="KCOSPING"
            let req: [u8; 16] = [
                8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01,
                b'K', b'C', b'O', b'S', b'P', b'I', b'N', b'G',
            ];
            let sent = unsafe {
                sc6(
                    nr::SENDTO,
                    sock as usize,
                    req.as_ptr() as usize,
                    req.len(),
                    0,
                    &dst as *const _ as usize,
                    16,
                )
            };
            let mut rep = [0u8; 64];
            let mut from: SockAddrIn = unsafe { core::mem::zeroed() };
            let mut flen: u32 = 16;
            let got = unsafe {
                sc6(
                    nr::RECVFROM,
                    sock as usize,
                    rep.as_mut_ptr() as usize,
                    rep.len(),
                    0,
                    &mut from as *mut _ as usize,
                    &mut flen as *mut _ as usize,
                )
            };
            ok = sent == req.len() as isize
                && got >= 16
                && rep[0] == 0 // Echo Reply
                && &rep[8..16] == b"KCOSPING"
                && from.sin_addr == GW_IP;
            close(sock as usize);
        }
        st.check("3. VirtIO-Net ARP + ICMP Echo Reply (ping 10.0.2.2)", ok);
    }

    // 4. Real UDP Echo across VirtIO-Net -> QEMU SLIRP -> Host/Docker server (10.0.2.2:18080)
    {
        let sock = unsafe { sc3(nr::SOCKET, AF_INET, SOCK_DGRAM, 0) };
        let mut ok = false;
        if sock >= 0 {
            let dst = SockAddrIn::new(GW_IP, UDP_ECHO_PORT);
            let msg = b"hello-udp-virtio-net";
            let sent = unsafe {
                sc6(
                    nr::SENDTO,
                    sock as usize,
                    msg.as_ptr() as usize,
                    msg.len(),
                    0,
                    &dst as *const _ as usize,
                    16,
                )
            };
            let mut rep = [0u8; 64];
            let mut from: SockAddrIn = unsafe { core::mem::zeroed() };
            let mut flen: u32 = 16;
            let got = unsafe {
                sc6(
                    nr::RECVFROM,
                    sock as usize,
                    rep.as_mut_ptr() as usize,
                    rep.len(),
                    0,
                    &mut from as *mut _ as usize,
                    &mut flen as *mut _ as usize,
                )
            };
            ok = sent == msg.len() as isize
                && got == (msg.len() + 5) as isize
                && &rep[..5] == b"ECHO:"
                && &rep[5..5 + msg.len()] == msg;
            close(sock as usize);
        }
        st.check("4. VirtIO-Net UDP Echo (10.0.2.2:18080 guest <-> QEMU/Docker)", ok);
    }

    // 5. Real TCP 3-way handshake + Echo + FIN close across VirtIO-Net -> QEMU/Docker (10.0.2.2:18081)
    {
        let sock = unsafe { sc3(nr::SOCKET, AF_INET, SOCK_STREAM, 0) };
        let mut ok = false;
        if sock >= 0 {
            let dst = SockAddrIn::new(GW_IP, TCP_ECHO_PORT);
            let c_res = unsafe { sc3(nr::CONNECT, sock as usize, &dst as *const _ as usize, 16) };
            if c_res == 0 {
                let msg = b"hello-tcp-virtio-net-from-scratch";
                let sent = write(sock as usize, msg);
                let mut rep = [0u8; 128];
                let mut total = 0usize;
                let expect_len = msg.len() + 5;
                while total < expect_len {
                    let n = read(sock as usize, &mut rep[total..]);
                    if n <= 0 {
                        break;
                    }
                    total += n as usize;
                }
                ok = sent == msg.len() as isize
                    && total == expect_len
                    && &rep[..5] == b"ECHO:"
                    && &rep[5..expect_len] == msg;
            }
            close(sock as usize);
        }
        st.check("5. VirtIO-Net TCP Handshake, Echo & FIN Teardown (10.0.2.2:18081)", ok);
    }

    // 6. Verify VirtIO-Net packet counters > 0 AND AF_VSOCK remains permanently blocked (-EPERM)
    {
        let mut rx_b = [0u8; 32];
        let mut tx_b = [0u8; 32];
        let nr = read_file_to(b"/sys/class/net/eth0/rx_packets\0", &mut rx_b);
        let nt = read_file_to(b"/sys/class/net/eth0/tx_packets\0", &mut tx_b);
        let rx_pkts = if nr > 0 { parse_u64_ascii(&rx_b[..nr as usize]) } else { 0 };
        let tx_pkts = if nt > 0 { parse_u64_ascii(&tx_b[..nt as usize]) } else { 0 };
        let vsock = unsafe { sc3(nr::SOCKET, AF_VSOCK, SOCK_STREAM, 0) };
        puts("  eth0 stats: rx_packets=");
        put_u64(rx_pkts);
        puts(" tx_packets=");
        put_u64(tx_pkts);
        puts("\n");
        st.check("6. VirtIO-Net RX/TX counters active & AF_VSOCK still blocked (-EPERM)", rx_pkts >= 4 && tx_pkts >= 4 && vsock == EPERM);
    }

    puts("=== nettest summary: ");
    put_u64(st.pass as u64);
    puts(" passed, ");
    put_u64(st.fail as u64);
    puts(" failed ===\n");
    if st.fail == 0 { 0 } else { 1 }
}
