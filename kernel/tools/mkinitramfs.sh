#!/bin/sh
# Assemble a deterministic, hardened Alpine-inspired initramfs (SVR4 cpio newc "070701").
#
# Usage:
#   mkinitramfs.sh [--sealed] [--kcos-bin PATH] [--bin-dir DIR] [--add SRC:DST]... [--writable-dir DIR]... OUT.cpio
#
# Options:
#   --sealed             Init-only rootfs (no /bin/sh, no utilities, no /tmp)
#   --kcos-bin PATH      Install static-PIE kcontaineros binary (+ applets unless --sealed)
#   --bin-dir DIR        Install extra static ARM64 binaries into /bin (or /sbin/init if named init)
#   --add SRC:DST        Copy a custom file SRC into DST inside the initramfs (repeatable)
#   --writable-dir DIR   Create a writable (1777) directory DIR in the initramfs (repeatable)
#
# Produces an ephemeral RAM-only rootfs layout:
#   - Read-only /bin, /sbin, /usr/bin, /etc (0555 dirs, 0444 configs, 0555 binaries, uid=0)
#   - Writable /tmp, /var/tmp (1777), /run (0755), /var/run -> ../run (omits /tmp in --sealed)
#   - Mount points /dev, /proc, /sys

set -eu

sealed=0
kcos_bin=""
bin_dir=""
adds=""
writable_dirs=""

usage() {
    cat >&2 <<'EOF'
usage: mkinitramfs.sh [--sealed] [--kcos-bin PATH] [--bin-dir DIR] [--add SRC:DST]... [--writable-dir DIR]... OUT.cpio
EOF
    exit "${1:-1}"
}

validate_rel_path() {
    _label="$1"
    _p="$2"
    _clean=$(printf '%sx' "$_p" | LC_ALL=C tr -d '\001-\037\177')
    if [ "$_clean" != "${_p}x" ]; then
        echo "mkinitramfs: $_label must not contain control characters" >&2
        exit 1
    fi
    while [ "${_p#/}" != "$_p" ]; do _p=${_p#/}; done
    while [ "${_p%/}" != "$_p" ]; do _p=${_p%/}; done
    if [ -z "$_p" ]; then
        echo "mkinitramfs: $_label must be a non-empty relative path" >&2
        exit 1
    fi
    case "/$_p/" in
        */../*|*/./*|*//*)
            echo "mkinitramfs: $_label contains invalid path component: '$2'" >&2
            exit 1
            ;;
    esac
    VALIDATED_PATH="$_p"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage 0
            ;;
        --sealed)
            sealed=1
            shift
            ;;
        --kcos-bin)
            [ $# -ge 2 ] || usage 1
            kcos_bin="$2"
            shift 2
            ;;
        --bin-dir)
            [ $# -ge 2 ] || usage 1
            bin_dir="$2"
            shift 2
            ;;
        --add)
            [ $# -ge 2 ] || usage 1
            _clean=$(printf '%sx' "$2" | LC_ALL=C tr -d '\001-\037\177')
            if [ "$_clean" != "${2}x" ]; then
                echo "mkinitramfs: --add must not contain control characters" >&2
                exit 1
            fi
            _src=${2%%:*}
            _dst=${2#*:}
            if [ -z "$_src" ] || [ -z "$_dst" ] || [ "$_src" = "$2" ]; then
                echo "mkinitramfs: --add expects SRC:DST (got '$2')" >&2
                exit 1
            fi
            validate_rel_path "--add destination" "$_dst"
            adds="${adds}${_src}:${VALIDATED_PATH}
"
            shift 2
            ;;
        --writable-dir)
            [ $# -ge 2 ] || usage 1
            validate_rel_path "--writable-dir" "$2"
            d="$VALIDATED_PATH"
            case "$d" in
                bin|bin/*|sbin|sbin/*|usr|usr/*|etc|etc/*|dev|dev/*|proc|proc/*|sys|sys/*|root|root/*|run|run/*|var/run|var/run/*)
                    echo "mkinitramfs: --writable-dir refuses protected path: '$2'" >&2
                    exit 1
                    ;;
            esac
            writable_dirs="${writable_dirs}${d}
"
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "mkinitramfs: unknown option: $1" >&2
            usage 1
            ;;
        *)
            break
            ;;
    esac
done

if [ $# -ne 1 ]; then
    usage 1
fi

out="$1"
here=$(cd "$(dirname "$0")/../.." && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/kcos-initramfs.XXXXXX")
trap 'chmod -R u+w "$stage" 2>/dev/null || true; rm -rf "$stage"' EXIT

if [ "$sealed" -eq 1 ]; then
    mkdir -p "$stage/sbin" "$stage/usr/local/bin" "$stage/etc" \
             "$stage/dev" "$stage/proc" "$stage/sys" "$stage/run"
else
    mkdir -p "$stage/bin" "$stage/sbin" "$stage/usr/bin" "$stage/usr/local/bin" "$stage/etc" \
             "$stage/dev" "$stage/proc" "$stage/sys" "$stage/tmp" \
             "$stage/run" "$stage/var/tmp" "$stage/root" "$stage/home"
    ln -s ../run "$stage/var/run"
fi

# Alpine-inspired /etc metadata (ephemeral, zero telemetry, hardened defaults).
cat > "$stage/etc/os-release" <<'EOF'
NAME="kContainerOS"
ID=kcontaineros
ID_LIKE=alpine
VERSION_ID=0.1.0
PRETTY_NAME="kContainerOS 0.1.0 (Alpine-inspired Hardened ARM64)"
HOME_URL="https://kcos.21no.de"
EOF

cat > "$stage/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/:/bin/false
EOF

cat > "$stage/etc/group" <<'EOF'
root:x:0:
nobody:x:65534:
EOF

cat > "$stage/etc/nsswitch.conf" <<'EOF'
hosts: files
EOF

cat > "$stage/etc/fstab" <<'EOF'
tmpfs    /        tmpfs    rw,relatime                         0 0
devtmpfs /dev     devtmpfs rw,nosuid,noexec                    0 0
tmpfs    /dev/shm tmpfs    rw,nosuid,nodev,noexec,mode=1777    0 0
tmpfs    /tmp     tmpfs    rw,nosuid,nodev,noexec,mode=1777    0 0
tmpfs    /run     tmpfs    rw,nosuid,nodev,noexec,mode=0755    0 0
proc     /proc    proc     ro,nosuid,nodev,noexec,hidepid=2    0 0
sysfs    /sys     sysfs    ro,nosuid,nodev,noexec              0 0
EOF

if [ "$sealed" -eq 0 ]; then
    cat > "$stage/etc/motd" <<'EOF'
Welcome to kContainerOS (Alpine-inspired Hardened ARM64 Kernel)
  - RAM-only ephemeral rootfs | W^X + PAN | hidepid=2 | kptr_restrict=2
  - Zero network by default | 5-module LSM | Landlock ABI v5 | Seccomp cBPF
EOF
fi

# Optional: install real static-PIE kContainerOS binary.
if [ -n "$kcos_bin" ]; then
    if [ "$sealed" -eq 1 ]; then
        cp "$kcos_bin" "$stage/sbin/init"
        chmod 755 "$stage/sbin/init"
    else
        cp "$kcos_bin" "$stage/bin/kcontaineros"
        chmod 755 "$stage/bin/kcontaineros"
        if [ -f "$here/src/applets.rs" ]; then
            for a in sh $(sed -n 's/^    (b"\([a-z]*\)", .*/\1/p' "$here/src/applets.rs"); do
                ln -sf kcontaineros "$stage/bin/$a"
            done
        else
            ln -sf kcontaineros "$stage/bin/sh"
        fi
        ln -sf ../bin/kcontaineros "$stage/sbin/init"
        ln -sf ../../bin/kcontaineros "$stage/usr/bin/env"
    fi
fi

# Optional: install additional static AArch64 userland binaries (init, sh, kcos-ui, sectest, ...).
if [ -n "$bin_dir" ] && [ -d "$bin_dir" ]; then
    for f in "$bin_dir"/*; do
        [ -f "$f" ] || continue
        name=$(basename "$f")
        if [ "$name" = "init" ]; then
            rm -f "$stage/sbin/init"
            cp "$f" "$stage/sbin/init"
            chmod 755 "$stage/sbin/init"
        else
            mkdir -p "$stage/bin"
            rm -f "$stage/bin/$name"
            cp "$f" "$stage/bin/$name"
            chmod 755 "$stage/bin/$name"
        fi
    done
fi

# Optional: install explicit SRC:DST pairs (e.g. custom static app binaries or configs).
stage_real=$(cd -P "$stage" && pwd)
if [ -n "$adds" ]; then
    printf '%s' "$adds" | while IFS= read -r spec; do
        [ -n "$spec" ] || continue
        src=${spec%%:*}
        dst=${spec#*:}
        dst_dir=$(dirname "$dst")
        if [ "$dst_dir" = "." ]; then
            parent="$stage"
        else
            parent="$stage/$dst_dir"
            mkdir -p "$parent"
        fi
        parent_real=$(cd -P "$parent" && pwd)
        case "$parent_real/" in
            "$stage_real/"*) ;;
            *)
                echo "mkinitramfs: --add destination escapes staging root: '$dst'" >&2
                exit 1
                ;;
        esac
        rm -f "$stage/$dst"
        cp "$src" "$stage/$dst"
    done
fi

# Optional: create explicit writable (1777) directories.
if [ -n "$writable_dirs" ]; then
    printf '%s' "$writable_dirs" | while IFS= read -r d; do
        [ -n "$d" ] || continue
        mkdir -p "$stage/$d"
        d_real=$(cd -P "$stage/$d" && pwd)
        case "$d_real/" in
            "$stage_real/"*) ;;
            *)
                echo "mkinitramfs: --writable-dir escapes staging root: '$d'" >&2
                exit 1
                ;;
        esac
    done
fi

# Ensure /init fallback points to /sbin/init when present.
if [ -e "$stage/sbin/init" ] || [ -L "$stage/sbin/init" ]; then
    ln -sf sbin/init "$stage/init"
fi

mkdir -p "$(dirname "$out")"

# Deterministic SVR4 cpio newc ("070701") packer forcing uid=0, gid=0, mtime=0,
# and hardened Alpine/kContainerOS file/directory modes without requiring root.
python3 - "$stage" "$out" "$writable_dirs" <<'PY'
import os
import stat
import sys

stage, out_path = sys.argv[1], sys.argv[2]
writable_set = {line.strip().strip("/") for line in sys.argv[3].splitlines() if line.strip()}

def pad4(n: int) -> int:
    return (4 - (n % 4)) % 4

def write_entry(fp, name: str, mode: int, data: bytes, ino: int, nlink: int):
    name_bytes = name.encode("utf-8") + b"\x00"
    hdr = (
        f"070701"
        f"{ino:08x}"
        f"{mode:08x}"
        f"{0:08x}"          # uid = 0
        f"{0:08x}"          # gid = 0
        f"{nlink:08x}"
        f"{0:08x}"          # mtime = 0 (reproducible)
        f"{len(data):08x}"
        f"{0:08x}"          # devmajor
        f"{0:08x}"          # devminor
        f"{0:08x}"          # rdevmajor
        f"{0:08x}"          # rdevminor
        f"{len(name_bytes):08x}"
        f"{0:08x}"          # check
    ).encode("ascii")
    assert len(hdr) == 110
    fp.write(hdr)
    fp.write(name_bytes)
    fp.write(b"\x00" * pad4(len(hdr) + len(name_bytes)))
    if data:
        fp.write(data)
        fp.write(b"\x00" * pad4(len(data)))

def hardened_mode(rel: str, st) -> int:
    if stat.S_ISLNK(st.st_mode):
        return stat.S_IFLNK | 0o777
    if stat.S_ISDIR(st.st_mode):
        if rel in ("tmp", "var/tmp") or rel in writable_set:
            return stat.S_IFDIR | 0o1777
        if rel in ("run", "dev"):
            return stat.S_IFDIR | 0o755
        if rel == "root":
            return stat.S_IFDIR | 0o500
        return stat.S_IFDIR | 0o555
    # Regular files: executables 0555, config/data 0444 (never writable, never setuid).
    if rel.startswith(("bin/", "sbin/", "usr/bin/", "usr/local/bin/")) or (st.st_mode & 0o111):
        return stat.S_IFREG | 0o555
    return stat.S_IFREG | 0o444

entries = []
for root, dirs, files in os.walk(stage):
    dirs.sort()
    files.sort()
    for name in dirs + files:
        full = os.path.join(root, name)
        rel = os.path.relpath(full, stage).replace(os.sep, "/")
        entries.append((rel, full))

entries.sort(key=lambda x: x[0])

with open(out_path, "wb") as fp:
    ino = 1
    for rel, full in entries:
        st = os.lstat(full)
        mode = hardened_mode(rel, st)
        if stat.S_ISLNK(st.st_mode):
            data = os.readlink(full).encode("utf-8")
            nlink = 1
        elif stat.S_ISDIR(st.st_mode):
            data = b""
            nlink = 2
        else:
            with open(full, "rb") as f:
                data = f.read()
            nlink = 1
        write_entry(fp, rel, mode, data, ino, nlink)
        ino += 1
    write_entry(fp, "TRAILER!!!", 0, b"", 0, 1)

size = os.path.getsize(out_path)
print(f"mkinitramfs: wrote {out_path} ({len(entries)} entries, {size} bytes)")
PY
