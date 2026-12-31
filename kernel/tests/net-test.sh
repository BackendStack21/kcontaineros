#!/usr/bin/env bash
# End-to-end network driver verification for kcos-kernel (Host QEMU and Docker).
# Tests:
#   1. Privacy default control: without --net (net=0), virtio-net stays disabled-by-policy & AF_INET -> -EPERM.
#   2. Opt-in --net (net=1): virtio-net binds eth0, DHCP/SLIRP configures 10.0.2.15/24,
#      loopback UDP, ARP + ICMP Echo (ping 10.0.2.2), real UDP echo, and real TCP 3-way handshake + echo
#      against live Python3 UDP (:18080) & TCP (:18081) servers across QEMU/Docker SLIRP.
set -euo pipefail

KDIR=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$KDIR/.." && pwd)
IMG="${IMG:-kcos-kernel}"

if [ "${DOCKER:-0}" = "1" ]; then
    echo "==> Building Docker image $IMG from kernel/Dockerfile"
    docker build -f "$KDIR/Dockerfile" -t "$IMG" "$ROOT"
    run_vm() {
        local secs="$1"; shift
        timeout "$secs" docker run -i --rm --network host "$IMG" "$@"
    }
    MODE_LABEL="Docker ($IMG)"
else
    "$KDIR/tools/build.sh"
    run_vm() {
        local secs="$1"; shift
        timeout "$secs" "$KDIR/tools/run-qemu.sh" "$@"
    }
    MODE_LABEL="Host QEMU"
fi

# Start live UDP (:18080) and TCP (:18081) echo servers on 127.0.0.1 (reachable from guest as 10.0.2.2).
python3 - <<'PY' &
import socket, threading

def udp_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 18080))
    while True:
        data, addr = s.recvfrom(4096)
        s.sendto(b"ECHO:" + data, addr)

def handle_tcp(conn):
    try:
        data = conn.recv(4096)
        if data:
            conn.sendall(b"ECHO:" + data)
    finally:
        conn.close()

def tcp_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 18081))
    s.listen(8)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()

threading.Thread(target=udp_srv, daemon=True).start()
tcp_srv()
PY
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true' EXIT
sleep 0.3

pass=0
fail=0
assert_contains() {
    local name="$1" hay="$2" needle="$3"
    if printf '%s' "$hay" | grep -Fq -- "$needle"; then
        pass=$((pass + 1))
        echo "  PASS: $name"
    else
        fail=$((fail + 1))
        echo "  FAIL: $name (missing: $needle)"
        echo "  --- output ---"
        printf '%s\n' "$hay" | sed 's/^/    /'
    fi
}

echo ""
echo "[1/2] Privacy Default Control (no --net: air-gapped, AF_INET denied)"
out_ctrl=$(run_vm 20 --gpu none --append "init=/bin/sectest" < /dev/null 2>&1 | tr -d '\r')
assert_contains "default boot keeps AF_INET denied" "$out_ctrl" "sectest summary: 13 passed, 0 failed"

echo ""
echo "[2/2] Opt-In VirtIO-Net End-to-End (DHCP/ARP/ICMP/UDP/TCP across $MODE_LABEL)"
out_net=$(run_vm 25 --gpu none --net --append "init=/bin/nettest" < /dev/null 2>&1 | tr -d '\r')
assert_contains "virtio-net driver bound" "$out_net" "drivers: virtio-net online"
assert_contains "all 6 network tests pass" "$out_net" "nettest summary: 6 passed, 0 failed"
assert_contains "clean PID 1 exit 0" "$out_net" "kernel: init exited with status 0; power off"

echo ""
echo "================================================================"
echo "kcos-kernel Network suite [$MODE_LABEL]: $pass passed, $fail failed"
echo "================================================================"
[ "$fail" -eq 0 ]
