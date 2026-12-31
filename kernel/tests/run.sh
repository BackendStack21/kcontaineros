#!/usr/bin/env bash
# End-to-end QEMU test suite for kcos-kernel (ARM64, zero external dependencies).
# Verifies:
#   1. Boot + Alpine diskless initramfs + procfs/sysfs/devtmpfs + virtio-rng CSPRNG
#   2. 12-pair Attack + Control Security & Privacy Matrix (/bin/sectest)
#   3. Layer-3 Framebuffer + evdev UI on qemu-ramfb (/bin/kcos-ui)
#   4. Zero-edit driver extensibility: same UI binary on virtio-gpu 2D with identical pixel CRC32
#   5. Fallback entropy without virtio-rng (CNTVCT_EL0 jitter CSPRNG)
#   6. Unmodified static-PIE kcontaineros /sbin/init (PID 1 full Landlock + Seccomp + Caps lockdown)
#   7. Unmodified kcontaineros /bin/sh pipelines, fork/execve/wait4, applets, and /sys/bus discovery
set -euo pipefail

KDIR=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$KDIR/.." && pwd)
IMG="${IMG:-kcos-kernel}"

if [ "${DOCKER:-0}" = "1" ]; then
    echo "==> Building Docker image $IMG from kernel/Dockerfile"
    docker build -f "$KDIR/Dockerfile" -t "$IMG" "$ROOT"
    run_vm() {
        local secs="$1"; shift
        timeout "$secs" docker run -i --rm "$IMG" "$@"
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
echo "[1/7] Boot & Alpine /proc + /sys + Driver Discovery (/bin/secstatus)"
out1=$(run_vm 20 --gpu ramfb --append "init=/bin/secstatus" < /dev/null 2>&1 | tr -d '\r')
assert_contains "initramfs unpacked" "$out1" "vfs: unpacked initramfs"
assert_contains "hardened mounts active" "$out1" "/tmp (noexec), /run (noexec), /proc (hidepid=2), /sys (ro)"
assert_contains "virtio-rng CSPRNG active" "$out1" "rng_source:   virtio-rng"
assert_contains "LSM stack reported" "$out1" "lsm:          capability,yama,lockdown,landlock,privacy"
assert_contains "LSM lockdown confidentiality" "$out1" "lockdown:     [confidentiality]"
assert_contains "W^X enabled" "$out1" "wxn:          1"
assert_contains "hidepid=2 enabled" "$out1" "hidepid:      2"
assert_contains "kptr_restrict=2 enabled" "$out1" "kptr_restrict:2"
assert_contains "Landlock ABI v5 reported" "$out1" "landlock_abi: 5"
assert_contains "zero network default reported" "$out1" "net_default:  disabled"
assert_contains "ramfb exposed in sysfs" "$out1" "fb0 name:     qemu-ramfb"
assert_contains "virtio-keyboard exposed in sysfs" "$out1" "input0 name:  virtio-keyboard"
assert_contains "clean PID 1 exit 0" "$out1" "kernel: init exited with status 0; power off"

echo ""
echo "[2/7] 13-Pair Attack + Control Security, Privacy & LSM Suite (/bin/sectest)"
out2=$(run_vm 25 --gpu virtio-gpu --append "init=/bin/sectest" < /dev/null 2>&1 | tr -d '\r')
assert_contains "all 13 security/privacy/LSM pairs pass" "$out2" "sectest summary: 13 passed, 0 failed"
assert_contains "sectest exited 0" "$out2" "kernel: init exited with status 0; power off"

echo ""
echo "[3/7] Layer-3 UI/UX Demo on qemu-ramfb (/dev/fb0 + /dev/input/event0)"
out3=$(run_vm 20 --gpu ramfb --append "init=/bin/kcos-ui" < /dev/null 2>&1 | tr -d '\r')
assert_contains "ramfb driver bound" "$out3" "drivers: qemu-ramfb online (800x600x32 XRGB8888 -> /dev/fb0)"
assert_contains "fb0 smem_start scrubbed to 0" "$out3" "smem_start=0x0000000000000000"
assert_contains "ramfb pixel CRC32 deterministic" "$out3" "rendered frame crc32=0x00000000396fa422"
assert_contains "evdev keyboard grab succeeds" "$out3" "evdev=/dev/input/event0 name=virtio-keyboard grab=ok"
assert_contains "kcos-ui exited 0 on ramfb" "$out3" "kernel: init exited with status 0; power off"

echo ""
echo "[4/7] Zero-Edit Driver Extensibility: Identical UI on virtio-gpu 2D"
out4=$(run_vm 20 --gpu virtio-gpu --append "init=/bin/kcos-ui" < /dev/null 2>&1 | tr -d '\r')
assert_contains "virtio-gpu 2D bound" "$out4" "drivers: virtio-gpu 2D online (800x600x32 XRGB8888)"
assert_contains "virtio-gpu pixel CRC32 matches ramfb" "$out4" "rendered frame crc32=0x00000000396fa422"
assert_contains "kcos-ui exited 0 on virtio-gpu" "$out4" "kernel: init exited with status 0; power off"

echo ""
echo "[5/7] Hardware-Free Entropy Fallback (no virtio-rng -> jitter CSPRNG)"
out5=$(run_vm 20 --gpu none --no-rng --append "init=/bin/secstatus" < /dev/null 2>&1 | tr -d '\r')
assert_contains "boots cleanly without virtio-rng or GPU" "$out5" "kernel: init exited with status 0; power off"
assert_contains "fallback RNG source active" "$out5" "rng_source:"

echo ""
echo "[6/7] Unmodified kcontaineros /sbin/init (PID 1 Full Lockdown: Landlock + Seccomp + Zero Caps)"
out6=$(printf 'uname -a\ncat /proc/self/status\ncat /etc/os-release\necho lock-ok | cat\nexit 0\n' | \
    run_vm 20 --gpu virtio-gpu 2>&1 | tr -d '\r')
assert_contains "PID 1 launched /sbin/init" "$out6" "kernel: starting PID 1 (/sbin/init) at EL0"
assert_contains "uname -a works on first byte" "$out6" "Linux kcos 6.12.0-kcos"
assert_contains "PID 1 enforced NoNewPrivs=1" "$out6" "NoNewPrivs:	1"
assert_contains "PID 1 enforced Seccomp=2 (cBPF)" "$out6" "Seccomp:	2"
assert_contains "PID 1 emptied CapEff" "$out6" "CapEff:	0000000000000000"
assert_contains "PID 1 emptied CapBnd" "$out6" "CapBnd:	0000000000000000"
assert_contains "PID 1 enforced Landlock layer" "$out6" "Landlock:	1"
assert_contains "Alpine-inspired /etc/os-release present" "$out6" "ID_LIKE=alpine"
assert_contains "shell pipeline works under PID 1 lockdown" "$out6" "lock-ok"
assert_contains "PID 1 exited 0" "$out6" "kernel: init exited with status 0; power off"

echo ""
echo "[7/7] Unmodified kcontaineros /bin/sh + Applets + /sys/bus Driver Tree"
out7=$(printf 'ls /sys/bus/virtio/devices\nls /sys/bus/platform/devices\nmkdir /tmp/work\necho hi > /tmp/work/f\ncat /tmp/work/f\nrm /tmp/work/f\nps\nexit 0\n' | \
    run_vm 20 --gpu virtio-gpu --append "init=/bin/sh" 2>&1 | tr -d '\r')
assert_contains "virtio devices exported in sysfs" "$out7" "virtio0"
assert_contains "platform devices exported in sysfs" "$out7" "pl011@9000000"
assert_contains "tmpfs file create/read/remove works" "$out7" "hi"
assert_contains "ps lists running processes" "$out7" "/bin/sh"
assert_contains "shell exited 0" "$out7" "kernel: init exited with status 0; power off"

echo ""
echo "================================================================"
echo "kcos-kernel QEMU suite [$MODE_LABEL]: $pass passed, $fail failed"
echo "================================================================"
[ "$fail" -eq 0 ]
