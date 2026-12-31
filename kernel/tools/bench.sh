#!/usr/bin/env bash
# Reproducible head-to-head efficiency benchmark:
#   kcos-kernel (zero-dependency ARM64 kernel) vs Alpine 3.24 (linux-virt ARM64)
#
# Both kernels run on the exact same QEMU ARM64 virt machine:
#   qemu-system-aarch64 -M virt,gic-version=2 -cpu cortex-a72 -m 256 \
#       -display none -serial stdio -monitor none -device virtio-rng-device
#
# Usage:
#   ./kernel/tools/bench.sh [--runs N]
set -euo pipefail

RUNS=7
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            echo "usage: bench.sh [--runs N]   (default: 7)" >&2
            exit 0
            ;;
        --runs)
            [ $# -ge 2 ] || { echo "bench.sh: --runs requires an argument" >&2; exit 1; }
            RUNS="$2"
            shift 2
            ;;
        *)
            echo "bench.sh: unknown option: $1" >&2
            exit 1
            ;;
    esac
done

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KDIR="$ROOT/kernel"
BDIR="$KDIR/target/bench-alpine"
KCOS_IMG="$KDIR/target/kcos-Image"
KCOS_INITRD="$KDIR/target/initramfs.cpio"
KCOS_SEALED_INITRD="$KDIR/target/initramfs-sealed.cpio"
ALPINE_IMG='alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf'

if [ ! -f "$KCOS_IMG" ] || [ ! -f "$KCOS_INITRD" ] || [ ! -f "$KCOS_SEALED_INITRD" ]; then
    "$KDIR/tools/build.sh"
fi

mkdir -p "$BDIR"

# Fetch official Alpine 3.24 aarch64 linux-virt + busybox + musl if not cached.
if [ ! -f "$BDIR/vmlinuz-virt" ] || [ ! -f "$BDIR/alpine-initrd.cpio.gz" ]; then
    echo "==> Fetching official Alpine 3.24 aarch64 linux-virt, busybox, and musl"
    KEYDIR=$(mktemp -d "${TMPDIR:-/tmp}/kcos-apk-keys.XXXXXX")
    key_cid=""
    cleanup_apk() {
        [ -n "$key_cid" ] && docker rm -f "$key_cid" >/dev/null 2>&1 || true
        rm -rf "$KEYDIR"
    }
    trap cleanup_apk EXIT
    key_cid=$(docker create --platform linux/arm64 "$ALPINE_IMG" /bin/true)
    docker cp "$key_cid:/etc/apk/keys" "$KEYDIR/keys"
    docker rm -f "$key_cid" >/dev/null 2>&1 || true
    key_cid=""
    docker run --rm -v "$BDIR:/out" -v "$KEYDIR/keys:/etc/apk/keys:ro" "$ALPINE_IMG" sh -eu -c '
        mkdir -p /tmp/apk /tmp/root /tmp/initrd/bin /tmp/initrd/lib /tmp/initrd/proc /tmp/initrd/dev /tmp/initrd/sys /tmp/initrd/tmp
        apk --arch aarch64 --no-cache fetch -o /tmp/apk linux-virt busybox musl
        for f in /tmp/apk/linux-virt-*.apk; do tar -xzf "$f" -C /tmp/root 2>/dev/null || true; done
        for f in /tmp/apk/busybox-*.apk; do tar -xzf "$f" -C /tmp/initrd 2>/dev/null || true; done
        for f in /tmp/apk/musl-*.apk; do tar -xzf "$f" -C /tmp/initrd 2>/dev/null || true; done

        cp /tmp/root/boot/vmlinuz-virt /out/vmlinuz-virt
        ls /tmp/apk/linux-virt-*.apk | sed "s|.*/||; s|\.apk$||" > /out/alpine-kernel-version.txt

        # Minimal Alpine /init that mounts /proc, prints BENCH_READY + meminfo, and powers off cleanly.
        cat > /tmp/initrd/init << "INITEOF"
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox echo "BENCH_READY"
/bin/busybox cat /proc/meminfo
/bin/busybox poweroff -f
INITEOF
        chmod 755 /tmp/initrd/init

        # Create uncompressed and gzip-compressed initramfs archives.
        (cd /tmp/initrd && find . | sort | cpio -o -H newc --quiet > /out/alpine-initrd.cpio)
        gzip -9 -c /out/alpine-initrd.cpio > /out/alpine-initrd.cpio.gz
    '
    cleanup_apk
    trap - EXIT
fi

# Inspect vmlinuz-virt format (raw gzip or Linux ARM64 EFI zboot "MZ\0\0zimg") and extract
# the uncompressed ARM64 Image so we report exact on-disk and uncompressed sizes.
python3 - "$BDIR/vmlinuz-virt" "$BDIR/Image-virt" <<'PY'
import gzip, struct, sys
src, dst = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()
if data[:2] == b"\x1f\x8b":
    raw = gzip.decompress(data)
    open(dst, "wb").write(raw)
    print(f"Alpine vmlinuz-virt: {len(data):,} B (gzip) -> {len(raw):,} B uncompressed")
elif data[:8] == b"MZ\x00\x00zimg":
    pay_off, pay_sz = struct.unpack_from("<II", data, 8)
    comp = data[24:32].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    payload = data[pay_off : pay_off + pay_sz]
    if comp == "gzip" or payload[:2] == b"\x1f\x8b":
        raw = gzip.decompress(payload)
        open(dst, "wb").write(raw)
        print(f"Alpine vmlinuz-virt: {len(data):,} B (EFI zboot/{comp}) -> {len(raw):,} B uncompressed")
    else:
        open(dst, "wb").write(data)
        print(f"Alpine vmlinuz-virt: {len(data):,} B (EFI zboot/{comp})")
else:
    open(dst, "wb").write(data)
    print(f"Alpine vmlinuz-virt: {len(data):,} B (uncompressed)")
PY

ALPINE_VER=$(cat "$BDIR/alpine-kernel-version.txt")
QEMU_VER=$(qemu-system-aarch64 --version | head -n 1)

echo ""
echo "==> Running $RUNS cold-boot iterations each on $QEMU_VER"
echo "    Machine: -M virt,gic-version=2 -cpu cortex-a72 -m 256 -device virtio-rng-device"
echo ""

python3 - "$RUNS" "$KCOS_IMG" "$KCOS_INITRD" "$KCOS_SEALED_INITRD" \
    "$BDIR/vmlinuz-virt" "$BDIR/Image-virt" "$BDIR/alpine-initrd.cpio.gz" "$BDIR/alpine-initrd.cpio" \
    "$ALPINE_VER" <<'PY'
import os, re, statistics, subprocess, sys, threading, time

runs = int(sys.argv[1])
kcos_img, kcos_initrd, kcos_sealed = sys.argv[2:5]
alp_vmlinuz, alp_image, alp_initrd_gz, alp_initrd_raw, alp_ver = sys.argv[5:10]

COMMON = [
    "qemu-system-aarch64",
    "-M", "virt,gic-version=2",
    "-cpu", "cortex-a72",
    "-display", "none",
    "-serial", "stdio",
    "-monitor", "none",
    "-device", "virtio-rng-device",
]

def run_once(cmd, stdin_bytes=b"", timeout_s=20):
    t0 = time.perf_counter()
    t_ready = None
    p = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    timer = threading.Timer(timeout_s, p.kill)
    timer.daemon = True
    timer.start()
    out_chunks = []
    try:
        if p.stdin is not None:
            if stdin_bytes:
                try:
                    p.stdin.write(stdin_bytes)
                    p.stdin.flush()
                except BrokenPipeError:
                    pass
            try:
                p.stdin.close()
            except BrokenPipeError:
                pass
        assert p.stdout is not None
        while True:
            line = p.stdout.readline()
            if not line:
                break
            out_chunks.append(line)
            if t_ready is None and line.strip() == b"BENCH_READY":
                t_ready = (time.perf_counter() - t0) * 1000.0
            if time.perf_counter() - t0 > timeout_s:
                p.kill()
                break
        p.wait(timeout=5)
    finally:
        timer.cancel()
        if p.poll() is None:
            p.kill()
            p.wait(timeout=5)
    t_exit = (time.perf_counter() - t0) * 1000.0
    out = b"".join(out_chunks).decode("utf-8", errors="replace")
    return p.returncode, t_ready, t_exit, out

def parse_mem_used_kb(out):
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", out)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", out)
    if m_tot and m_free:
        tot, free = int(m_tot.group(1)), int(m_free.group(1))
        return tot, free, tot - free
    return None, None, None

kcos_cmd = COMMON + [
    "-m", "256",
    "-kernel", kcos_img,
    "-initrd", kcos_initrd,
    "-append", "init=/bin/sh",
]
kcos_stdin = b"echo BENCH_''READY; cat /proc/meminfo; exit 0\n"

alp_cmd = COMMON + [
    "-m", "256",
    "-kernel", alp_vmlinuz,
    "-initrd", alp_initrd_gz,
    "-append", "quiet console=ttyAMA0 panic=-1",
]

# Verify Alpine boots with vmlinuz-virt; fall back to uncompressed Image-virt if QEMU needs it.
rc, tr, te, out = run_once(alp_cmd)
if tr is None:
    alp_cmd = COMMON + [
        "-m", "256",
        "-kernel", alp_image,
        "-initrd", alp_initrd_gz,
        "-append", "quiet console=ttyAMA0 panic=-1",
    ]
    rc, tr, te, out = run_once(alp_cmd)
    if tr is None:
        print("ERROR: Alpine failed to boot in QEMU:\n" + out[:1000], file=sys.stderr)
        sys.exit(1)

# Warm-up run for kcos too so host page cache is equal.
rc_k, tr_k, te_k, out_k = run_once(kcos_cmd, kcos_stdin)
if tr_k is None:
    print("ERROR: kcos-kernel failed to boot in QEMU:\n" + out_k[:1000], file=sys.stderr)
    sys.exit(1)

k_ready, k_exit, k_used = [], [], None
a_ready, a_exit, a_used = [], [], None

for i in range(runs):
    _, r, e, o = run_once(kcos_cmd, kcos_stdin)
    assert r is not None, f"kcos run {i} missed BENCH_READY"
    k_ready.append(r)
    k_exit.append(e)
    if k_used is None:
        k_used = parse_mem_used_kb(o)

    _, r, e, o = run_once(alp_cmd)
    assert r is not None, f"alpine run {i} missed BENCH_READY"
    a_ready.append(r)
    a_exit.append(e)
    if a_used is None:
        a_used = parse_mem_used_kb(o)

# Probe minimum bootable RAM (-m MB) for both kernels.
def min_bootable_ram(base_cmd, stdin_bytes=b""):
    for mb in (8, 12, 16, 24, 32, 48, 64, 96, 128):
        cmd = [x for x in base_cmd]
        idx = cmd.index("-m")
        cmd[idx + 1] = str(mb)
        rc, r, _, _ = run_once(cmd, stdin_bytes, timeout_s=12)
        if r is not None and rc == 0:
            return mb
    return 256

k_min_mb = min_bootable_ram(kcos_cmd, kcos_stdin)
a_min_mb = min_bootable_ram(alp_cmd)

def fmt_sz(n):
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MiB ({n:,} B)"
    return f"{n / 1024:.1f} KiB ({n:,} B)"

k_img_sz = os.path.getsize(kcos_img)
k_rd_sz = os.path.getsize(kcos_initrd)
k_rd_sealed_sz = os.path.getsize(kcos_sealed)
a_vml_sz = os.path.getsize(alp_vmlinuz)
a_img_sz = os.path.getsize(alp_image)
a_rd_gz_sz = os.path.getsize(alp_initrd_gz)
a_rd_raw_sz = os.path.getsize(alp_initrd_raw)

print(f"{'Metric':<38} {'kcos-kernel':<28} {'Alpine 3.24 (' + alp_ver + ')':<30}")
print("-" * 98)
print(f"{'Kernel image (on disk)':<38} {fmt_sz(k_img_sz):<28} {fmt_sz(a_vml_sz) + ' zboot':<30}")
print(f"{'Kernel image (uncompressed)':<38} {fmt_sz(k_img_sz):<28} {fmt_sz(a_img_sz):<30}")
print(f"{'Initramfs (full / busybox+musl)':<38} {fmt_sz(k_rd_sz):<28} {fmt_sz(a_rd_gz_sz) + ' gz':<30}")
print(f"{'Initramfs (sealed, init-only)':<38} {fmt_sz(k_rd_sealed_sz):<28} {'n/a':<30}")
print(f"{'Total boot payload (kernel+initrd)':<38} {fmt_sz(k_img_sz + k_rd_sz):<28} {fmt_sz(a_vml_sz + a_rd_gz_sz):<30}")
print(f"{'Cold boot -> PID 1 ready (median)':<38} {f'{statistics.median(k_ready):.0f} ms ({min(k_ready):.0f}-{max(k_ready):.0f} ms)':<28} {f'{statistics.median(a_ready):.0f} ms ({min(a_ready):.0f}-{max(a_ready):.0f} ms)':<30}")
print(f"{'Cold boot -> clean shutdown (median)':<38} {f'{statistics.median(k_exit):.0f} ms ({min(k_exit):.0f}-{max(k_exit):.0f} ms)':<28} {f'{statistics.median(a_exit):.0f} ms ({min(a_exit):.0f}-{max(a_exit):.0f} ms)':<30}")
if k_used and a_used:
    print(f"{'RAM used at PID 1 (MemTotal-MemFree)':<38} {f'{k_used[2]/1024:.2f} MiB ({k_used[2]} KiB)':<28} {f'{a_used[2]/1024:.2f} MiB ({a_used[2]} KiB)':<30}")
print(f"{'Minimum bootable guest RAM (-m)':<38} {f'{k_min_mb} MiB':<28} {f'{a_min_mb} MiB':<30}")
print("-" * 98)
print(f"Speedup (PID 1 ready): {statistics.median(a_ready)/statistics.median(k_ready):.1f}x faster")
print(f"Kernel size ratio (on disk): {a_vml_sz/k_img_sz:.1f}x smaller ({a_img_sz/k_img_sz:.1f}x uncompressed)")
print(f"Boot payload ratio: {(a_vml_sz + a_rd_gz_sz)/(k_img_sz + k_rd_sz):.1f}x smaller (full), {(a_vml_sz + a_rd_gz_sz)/(k_img_sz + k_rd_sealed_sz):.1f}x smaller (sealed)")
if k_used and a_used:
    print(f"Booted RAM ratio: {a_used[2]/k_used[2]:.1f}x less RAM at PID 1")
PY
