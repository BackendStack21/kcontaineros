#!/usr/bin/env bash
# Run hello-http-kcos-kernel natively on the host with hardware virtualization
# (macOS Apple Silicon HVF or Linux ARM64 KVM) instead of Docker + QEMU TCG.
#
# Usage:
#   ./examples/hello-http-kcos-kernel-native/run.sh
#   PORT=3000 MEM=16 ./examples/hello-http-kcos-kernel-native/run.sh
#   ACCEL=hvf PORT=3000 ./examples/hello-http-kcos-kernel-native/run.sh
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
APP_DIR="$ROOT/examples/hello-http-kcos-kernel"
OUT_DIR="$ROOT/kernel/out"
IMG="$OUT_DIR/kcos-Image"
INITRD="$OUT_DIR/hello-http-initramfs.cpio"

PORT="${PORT:-8080}"
MEM="${MEM:-16}"
ACCEL="${ACCEL:-auto}"
BIND_ADDR="${BIND_ADDR-127.0.0.1}"
REBUILD="${REBUILD:-0}"

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( 10#$PORT < 1 || 10#$PORT > 65535 )); then
    echo "run.sh: PORT must be an integer between 1 and 65535 (got: $PORT)" >&2
    exit 1
fi
if ! [[ "$MEM" =~ ^[0-9]+$ ]] || (( 10#$MEM < 8 )); then
    echo "run.sh: MEM must be at least 8 MiB (got: $MEM)" >&2
    exit 1
fi
if ! command -v qemu-system-aarch64 >/dev/null 2>&1; then
    echo "run.sh: qemu-system-aarch64 not found (macOS: 'brew install qemu'; Linux: install qemu-system-arm)" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

# 1. Build or export kcos-Image if missing (or REBUILD=1).
if [ "$REBUILD" = "1" ] || [ ! -f "$IMG" ]; then
    echo "==> Exporting kcos-Image into $OUT_DIR"
    if command -v docker >/dev/null 2>&1; then
        (cd "$ROOT" && make kernel-export)
    else
        "$ROOT/kernel/tools/build.sh" "$OUT_DIR"
    fi
fi

# 2. Build the sealed hello-http initramfs if missing or source changed (or REBUILD=1).
if [ "$REBUILD" = "1" ] || [ ! -f "$INITRD" ] || [ "$APP_DIR/src/main.rs" -nt "$INITRD" ] || [ "$APP_DIR/Cargo.toml" -nt "$INITRD" ] || [ "$ROOT/kernel/tools/mkinitramfs.sh" -nt "$INITRD" ]; then
    echo "==> Building sealed hello-http initramfs into $INITRD"
    if command -v docker >/dev/null 2>&1; then
        docker build -f "$APP_DIR/Dockerfile" --target initramfs -o "$OUT_DIR" "$ROOT"
    else
        (
            cd "$APP_DIR"
            RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=pic -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-z -C link-arg=relro -C link-arg=-z -C link-arg=now" \
                cargo build --release --target aarch64-unknown-none
        )
        sh "$ROOT/kernel/tools/mkinitramfs.sh" --sealed \
            --add "$APP_DIR/target/aarch64-unknown-none/release/hello-http-kcos-kernel:/sbin/init" \
            "$INITRD"
    fi
fi

echo "==> Booting hello-http-kcos-kernel natively (accel=$ACCEL, mem=${MEM}MiB, http://${BIND_ADDR}:${PORT}/)"
exec "$ROOT/kernel/tools/run-qemu.sh" \
    --accel "$ACCEL" \
    --gpu none \
    --mem "$MEM" \
    --net \
    --net-fwd "tcp:${BIND_ADDR}:${PORT}-:${PORT}" \
    --kernel "$IMG" \
    --initrd "$INITRD" \
    --append "PORT=${PORT}" \
    "$@"
