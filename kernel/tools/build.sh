#!/usr/bin/env bash
# Build kcos-kernel (ARM64 Linux Image), companion static-PIE userland tools,
# root kcontaineros ARM64 binaries (full + sealed), and initramfs archives.
#
# Usage:
#   build.sh [--kernel-only] [OUT_DIR]
set -euo pipefail

KERNEL_ONLY=0
OUT=""

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            echo "usage: build.sh [--kernel-only] [OUT_DIR]" >&2
            exit 0
            ;;
        --kernel-only)
            KERNEL_ONLY=1
            shift
            ;;
        -*)
            echo "build.sh: unknown option: $1" >&2
            exit 1
            ;;
        *)
            OUT="$1"
            shift
            ;;
    esac
done

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KDIR="$ROOT/kernel"
OUT="${OUT:-$KDIR/target}"
mkdir -p "$OUT/bin"

if [ "$KERNEL_ONLY" -eq 0 ]; then
    echo "==> Building root kcontaineros (static-PIE ARM64 Linux userland: full + sealed)"
    (cd "$ROOT" && cargo build --release --quiet)
    (cd "$ROOT" && cargo build --release --quiet --no-default-features --target-dir "$KDIR/target/sealed-userland")

    echo "==> Building companion userland tools (secstatus, kcos-ui, sectest, nettest)"
    (cd "$KDIR/userland" && cargo build --release --quiet)
    cp \
        "$KDIR/userland/target/aarch64-unknown-none/release/secstatus" \
        "$KDIR/userland/target/aarch64-unknown-none/release/kcos-ui" \
        "$KDIR/userland/target/aarch64-unknown-none/release/sectest" \
        "$KDIR/userland/target/aarch64-unknown-none/release/nettest" \
        "$OUT/bin/"
fi

echo "==> Building kcos-kernel (zero-dep aarch64-unknown-none-softfloat)"
(cd "$KDIR" && cargo build --release --quiet)

ELF="$KDIR/target/aarch64-unknown-none-softfloat/release/kcos-kernel"
IMG="$OUT/kcos-Image"

python3 - "$ELF" "$IMG" <<'PY'
import struct, sys
elf_path, img_path = sys.argv[1], sys.argv[2]
data = open(elf_path, "rb").read()
e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
segs = []
for i in range(e_phnum):
    p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
        "<IIQQQQQQ", data, e_phoff + i * e_phentsize
    )
    if p_type == 1 and p_filesz > 0:
        segs.append((p_paddr, p_off, p_filesz))
base = min(s[0] for s in segs)
end = max(s[0] + s[2] for s in segs)
out = bytearray(end - base)
for p_paddr, p_off, p_filesz in segs:
    out[p_paddr - base : p_paddr - base + p_filesz] = data[p_off : p_off + p_filesz]
assert out[0x38:0x3C] == b"ARM\x64", f"bad ARM64 Image magic: {out[0x38:0x3C]!r}"
open(img_path, "wb").write(out)
print(f"kcos-Image: base={hex(base)} size={len(out)} bytes")
PY

if [ "$KERNEL_ONLY" -eq 0 ]; then
    echo "==> Assembling Alpine-inspired initramfs archives (full + sealed)"
    "$KDIR/tools/mkinitramfs.sh" \
        --kcos-bin "$ROOT/target/aarch64-unknown-none/release/kcontaineros" \
        --bin-dir "$OUT/bin" \
        "$OUT/initramfs.cpio"
    "$KDIR/tools/mkinitramfs.sh" \
        --sealed \
        --kcos-bin "$KDIR/target/sealed-userland/aarch64-unknown-none/release/kcontaineros" \
        "$OUT/initramfs-sealed.cpio"
fi
