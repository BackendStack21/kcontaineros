#!/usr/bin/env bash
# Boot kcos-kernel + Alpine-inspired initramfs in QEMU virt (ARM64).
#
# Usage:
#   run-qemu.sh [--gpu ramfb|virtio-gpu|none] [--mem MB] [--accel tcg|hvf|kvm|auto]
#               [--sealed] [--kernel PATH] [--initrd PATH] [--append "ARGS"] [--no-rng]
#               [--net] [--net-mode user|tap|socket] [--net-fwd SPEC]...
#               [--net-mac MAC] [--net-tap IFNAME] [--net-sock HOST:PORT]
set -euo pipefail

KDIR=$(cd "$(dirname "$0")/.." && pwd)
IMG="${KCOS_IMAGE:-$KDIR/target/kcos-Image}"
INITRD="${KCOS_INITRD:-$KDIR/target/initramfs.cpio}"
GPU="virtio-gpu"
MEM="256"
ACCEL="tcg"
APPEND=""
USE_RNG=1
USE_NET=0
NET_MODE="user"
NET_MAC="52:54:00:12:34:56"
NET_TAP="tap0"
NET_SOCK="127.0.0.1:12340"
NET_FWDS=()

usage() {
    cat >&2 <<'EOF'
usage: run-qemu.sh [options]
  --gpu ramfb|virtio-gpu|none   Display device (default: virtio-gpu)
  --mem MB                      Guest RAM in MiB (default: 256)
  --accel tcg|hvf|kvm|auto      QEMU accelerator (default: tcg; auto picks hvf/kvm)
  --sealed                      Boot initramfs-sealed.cpio (init-only, no shell)
  --kernel PATH                 Path to ARM64 Image (default: $KCOS_IMAGE)
  --initrd PATH                 Path to initramfs.cpio (default: $KCOS_INITRD)
  --append ARGS                 Kernel command line (e.g. "init=/bin/sectest")
  --no-rng                      Disable virtio-rng-device (test jitter CSPRNG)
  --net                         Enable VirtIO-Net (opt-in; prepends net=1)
  --net-mode user|tap|socket    QEMU netdev backend (default: user)
  --net-fwd SPEC                QEMU user-mode hostfwd (e.g. tcp::8080-:8080)
  --net-mac MAC                 Guest MAC address
  --net-tap IFNAME              Attach to host TAP interface
  --net-sock HOST:PORT          Connect QEMU socket netdev
EOF
    exit "${1:-1}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)  usage 0 ;;
        --gpu)      [ $# -ge 2 ] || usage 1; GPU="$2"; shift 2 ;;
        --mem)      [ $# -ge 2 ] || usage 1; MEM="$2"; shift 2 ;;
        --accel)    [ $# -ge 2 ] || usage 1; ACCEL="$2"; shift 2 ;;
        --sealed)   INITRD="${KCOS_SEALED_INITRD:-$KDIR/target/initramfs-sealed.cpio}"; shift ;;
        --kernel)   [ $# -ge 2 ] || usage 1; IMG="$2"; shift 2 ;;
        --initrd)   [ $# -ge 2 ] || usage 1; INITRD="$2"; shift 2 ;;
        --append)   [ $# -ge 2 ] || usage 1; APPEND="$2"; shift 2 ;;
        --no-rng)   USE_RNG=0; shift ;;
        --net)      USE_NET=1; shift ;;
        --net-mode) [ $# -ge 2 ] || usage 1; USE_NET=1; NET_MODE="$2"; shift 2 ;;
        --net-fwd)  [ $# -ge 2 ] || usage 1; USE_NET=1; NET_FWDS+=("$2"); shift 2 ;;
        --net-mac)  [ $# -ge 2 ] || usage 1; NET_MAC="$2"; shift 2 ;;
        --net-tap)  [ $# -ge 2 ] || usage 1; USE_NET=1; NET_MODE="tap"; NET_TAP="$2"; shift 2 ;;
        --net-sock) [ $# -ge 2 ] || usage 1; USE_NET=1; NET_MODE="socket"; NET_SOCK="$2"; shift 2 ;;
        *)
            echo "run-qemu.sh: unknown option: $1" >&2
            usage 1
            ;;
    esac
done

# Strictly validate CLI values interpolated into QEMU option strings against comma injection.
re_mem='^[0-9]+$'
re_mac='^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$'
re_tap='^[A-Za-z0-9_.-]+$'
re_sock='^[][A-Za-z0-9._:-]+:[0-9]+$'
re_fwd='^(tcp|udp):[0-9.]*:[0-9]+-[0-9.]*:[0-9]+$'

if ! [[ "$MEM" =~ $re_mem ]] || (( 10#$MEM <= 0 )); then
    echo "run-qemu.sh: invalid --mem (expected positive integer MiB): $MEM" >&2
    exit 1
fi
if ! [[ "$NET_MAC" =~ $re_mac ]]; then
    echo "run-qemu.sh: invalid --net-mac (expected xx:xx:xx:xx:xx:xx): $NET_MAC" >&2
    exit 1
fi
if ! [[ "$NET_TAP" =~ $re_tap ]]; then
    echo "run-qemu.sh: invalid --net-tap: $NET_TAP" >&2
    exit 1
fi
if ! [[ "$NET_SOCK" =~ $re_sock ]]; then
    echo "run-qemu.sh: invalid --net-sock (expected HOST:PORT): $NET_SOCK" >&2
    exit 1
fi
for fwd in ${NET_FWDS[@]+"${NET_FWDS[@]}"}; do
    if ! [[ "$fwd" =~ $re_fwd ]]; then
        echo "run-qemu.sh: invalid --net-fwd (expected (tcp|udp):[IP]:PORT-[IP]:PORT): $fwd" >&2
        exit 1
    fi
done

if ! command -v qemu-system-aarch64 >/dev/null 2>&1; then
    echo "run-qemu.sh: qemu-system-aarch64 not found (install qemu-system-arm or use 'make kernel-docker-run')" >&2
    exit 1
fi

case "$ACCEL" in
    tcg|hvf|kvm) ;;
    auto)
        host_os=$(uname -s)
        host_arch=$(uname -m)
        avail_accels=$(qemu-system-aarch64 -accel help 2>/dev/null || true)
        if [ "$host_os" = "Darwin" ] && [ "$host_arch" = "arm64" ] && printf '%s\n' "$avail_accels" | grep -qx 'hvf'; then
            ACCEL="hvf"
        elif [ "$host_os" = "Linux" ] && [ "$host_arch" = "aarch64" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] && printf '%s\n' "$avail_accels" | grep -qx 'kvm'; then
            ACCEL="kvm"
        else
            ACCEL="tcg"
        fi
        ;;
    *)
        echo "run-qemu.sh: unknown --accel (expected tcg|hvf|kvm|auto): $ACCEL" >&2
        exit 1
        ;;
esac

if [ ! -f "$IMG" ]; then
    echo "run-qemu.sh: kernel image not found at $IMG (run 'make kernel-build' first)" >&2
    exit 1
fi
if [ ! -f "$INITRD" ]; then
    echo "run-qemu.sh: initramfs not found at $INITRD (run 'make kernel-build' first)" >&2
    exit 1
fi

case "$ACCEL" in
    hvf)
        MACHINE_ARGS=(-M virt,gic-version=3 -accel hvf -cpu host)
        ;;
    kvm)
        MACHINE_ARGS=(-M virt,gic-version=host -accel kvm -cpu host)
        ;;
    tcg)
        MACHINE_ARGS=(-M virt,gic-version=2 -cpu cortex-a72)
        ;;
esac

ARGS=(
    "${MACHINE_ARGS[@]}"
    -m "$MEM"
    -display none
    -chardev stdio,id=ser0,signal=off
    -serial chardev:ser0
    -monitor none
    -device virtio-keyboard-device
    -kernel "$IMG"
    -initrd "$INITRD"
)

if [ "$USE_RNG" -eq 1 ]; then
    ARGS+=(-device virtio-rng-device)
fi

case "$GPU" in
    virtio-gpu) ARGS+=(-device virtio-gpu-device) ;;
    ramfb)      ARGS+=(-device ramfb) ;;
    none)       ;;
    *) echo "unknown --gpu: $GPU" >&2; exit 1 ;;
esac

if [ "$USE_NET" -eq 1 ]; then
    case "$NET_MODE" in
        user)
            netdev="user,id=net0"
            for fwd in ${NET_FWDS[@]+"${NET_FWDS[@]}"}; do
                netdev="${netdev},hostfwd=${fwd}"
            done
            ARGS+=(-netdev "$netdev")
            ;;
        tap)
            ARGS+=(-netdev "tap,id=net0,ifname=${NET_TAP},script=no,downscript=no")
            ;;
        socket)
            ARGS+=(-netdev "socket,id=net0,connect=${NET_SOCK}")
            ;;
        *)
            echo "unknown --net-mode: $NET_MODE" >&2
            exit 1
            ;;
    esac
    ARGS+=(-device "virtio-net-device,netdev=net0,mac=${NET_MAC}")
    has_net1=0
    if [ -n "$APPEND" ]; then
        IFS=$' \t\r\n' read -r -d '' -a _append_toks < <(printf '%s\0' "$APPEND") || true
        for _tok in "${_append_toks[@]}"; do
            [ "$_tok" = "--" ] && break
            if [ "$_tok" = "net=1" ]; then
                has_net1=1
                break
            fi
        done
    fi
    if [ "$has_net1" -eq 0 ]; then
        APPEND="net=1${APPEND:+ $APPEND}"
    fi
fi

if [ -n "$APPEND" ]; then
    ARGS+=(-append "$APPEND")
fi

exec qemu-system-aarch64 "${ARGS[@]}"
