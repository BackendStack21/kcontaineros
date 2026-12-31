#!/usr/bin/env bash
# Full end-to-end compatibility test suite for the unmodified root kcontaineros
# userland module (PID 1 /sbin/init, /bin/sh, all 19 applets, src/lock.rs)
# running directly on kcos-kernel (both Host QEMU and Docker).
#
# Exercises:
#   1. All 8 official test/cases/*.sh scripts (exact byte-for-byte .out + rc)
#   2. All 19 applets, flags, error paths, /dev/full write errors, & sh syntax errors
#   3. /sbin/init full lifecycle: signal forwarding (128+sig), orphan zombie reaping,
#      SIGTSTP auto-resume, nested non-PID-1 PR_SET_CHILD_SUBREAPER cleanup, sealed init
#   4. Full src/lock.rs lockdown + control pairs on kcos-kernel:
#      Landlock run-or-write, read-only program dirs, root /proc & /sys write denial,
#      KCOS_EXEC, KCOS_EXEC symlink refusal, /dev allowlist + KCOS_DEV, & test/probe.rs
#   5. Interactive PTY session (test/term.py): echo, Ctrl-C, Ctrl-D clean exit
set -euo pipefail

KDIR=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$KDIR/.." && pwd)
IMG="${IMG:-kcos-kernel}"
CDIR="$KDIR/target/compat"
BUSYBOX_IMG='busybox:1.38.0-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6'
RUST_IMG='rust:1.100.0-alpine3.24@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33'

mkdir -p "$CDIR"

# 1. Extract static ARM64 busybox (cached).
if [ ! -x "$CDIR/busybox" ]; then
    echo "==> Extracting static ARM64 busybox from $BUSYBOX_IMG"
    cid=$(docker create --platform linux/arm64 "$BUSYBOX_IMG" /bin/busybox)
    trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
    docker cp "$cid:/bin/busybox" "$CDIR/busybox"
    docker rm -f "$cid" >/dev/null 2>&1 || true
    trap - EXIT
    chmod 755 "$CDIR/busybox"
fi

# 2. Cross-compile unmodified test/probe.rs to compact static ARM64 ELF (cached).
if [ ! -x "$CDIR/probe" ] || [ "$ROOT/test/probe.rs" -nt "$CDIR/probe" ]; then
    echo "==> Cross-compiling unmodified test/probe.rs (static ARM64 ELF)"
    docker run --rm \
        -v "$ROOT/test/probe.rs:/probe.rs:ro" \
        -v "$CDIR:/out" \
        "$RUST_IMG" sh -eu -c '
            rustup target add aarch64-unknown-linux-musl >/dev/null 2>&1
            rustc -C opt-level=z -C strip=symbols -C panic=abort \
                --target aarch64-unknown-linux-musl \
                -C linker=rust-lld -C target-feature=+crt-static \
                /probe.rs -o /out/probe
            chmod 755 /out/probe
        '
fi

# 3. Build kcos-kernel + unmodified root kcontaineros (full & sealed).
if [ "${DOCKER:-0}" = "1" ]; then
    echo "==> Building Docker image $IMG from kernel/Dockerfile"
    docker build -f "$KDIR/Dockerfile" -t "$IMG" "$ROOT"
    echo "==> Extracting bin/kcontaineros from $IMG:/initramfs.cpio"
    img_cid=$(docker create "$IMG")
    trap 'docker rm -f "$img_cid" >/dev/null 2>&1 || true; rm -f "$CDIR/img-initramfs.cpio"' EXIT
    docker cp "$img_cid:/initramfs.cpio" "$CDIR/img-initramfs.cpio"
    docker rm -f "$img_cid" >/dev/null 2>&1 || true
    python3 - "$CDIR/img-initramfs.cpio" "$CDIR/kcontaineros" <<'PY'
import sys
cpio_path, out_path = sys.argv[1], sys.argv[2]
data = open(cpio_path, "rb").read()
off = 0
found = False
while off + 110 <= len(data):
    magic = data[off : off + 6]
    assert magic == b"070701", f"unexpected cpio magic {magic!r} at {off}"
    filesize = int(data[off + 54 : off + 62], 16)
    namesize = int(data[off + 94 : off + 102], 16)
    name_start = off + 110
    name = data[name_start : name_start + namesize - 1].decode("utf-8")
    data_start = (name_start + namesize + 3) & ~3
    data_end = data_start + filesize
    if name == "TRAILER!!!":
        break
    if name in ("bin/kcontaineros", "./bin/kcontaineros"):
        with open(out_path, "wb") as f:
            f.write(data[data_start:data_end])
        found = True
        break
    off = (data_end + 3) & ~3
assert found, f"bin/kcontaineros not found in {cpio_path}"
PY
    rm -f "$CDIR/img-initramfs.cpio"
    trap - EXIT
    chmod 755 "$CDIR/kcontaineros"
    KCOS_BIN="$CDIR/kcontaineros"
    run_vm() {
        local secs="$1"; shift
        timeout "$secs" docker run -i --rm \
            -v "$CDIR:/compat:ro" \
            "$IMG" "$@"
    }
    COMPAT_INITRD_ARG="/compat/initramfs-compat.cpio"
    SEALED_INITRD_ARG="/initramfs-sealed.cpio"
    MODE_LABEL="Docker ($IMG)"
else
    "$KDIR/tools/build.sh"
    KCOS_BIN="$ROOT/target/aarch64-unknown-none/release/kcontaineros"
    run_vm() {
        local secs="$1"; shift
        timeout "$secs" "$KDIR/tools/run-qemu.sh" "$@"
    }
    COMPAT_INITRD_ARG="$CDIR/initramfs-compat.cpio"
    SEALED_INITRD_ARG="$KDIR/target/initramfs-sealed.cpio"
    MODE_LABEL="Host QEMU"
fi

# 4. Generate in-guest test driver scripts (executed by /bb/busybox sh inside kcos-kernel).
cat > "$CDIR/run-cases.sh" <<'EOF'
#!/bb/busybox sh
set -u
export PATH=/bin:/sbin:/usr/bin:/usr/local/bin
export HOME=/root
/bb/busybox mkdir -p /t/redirect
fail=0
for f in /cases/*.sh; do
    name=$(/bb/busybox basename "$f" .sh)
    out=$(/bin/sh "$f" a1 "a 2" c3 </dev/null 2>&1)
    rc=$?
    got="${out}
[rc ${rc}]"
    want=$(/bb/busybox cat "/cases/${name}.out")
    if [ "$got" = "$want" ]; then
        echo "CASE_PASS:${name}"
    else
        echo "CASE_FAIL:${name}"
        echo "--- expected ---"
        printf '%s\n' "$want"
        echo "--- actual ---"
        printf '%s\n' "$got"
        echo "--- end ---"
        fail=1
    fi
done
exit "$fail"
EOF
chmod 755 "$CDIR/run-cases.sh"

cat > "$CDIR/run-applets.sh" <<'EOF'
#!/bb/busybox sh
set -u
export PATH=/bin:/sbin:/usr/bin:/usr/local/bin
pass=0
fail=0
check_eq() {
    name="$1"; want_rc="$2"; want_out="$3"; shift 3
    got_out=$("$@" </dev/null 2>&1); got_rc=$?
    if [ "$got_rc" -eq "$want_rc" ] && [ "$got_out" = "$want_out" ]; then
        echo "APPLET_PASS:${name}"
        pass=$((pass + 1))
    else
        echo "APPLET_FAIL:${name} (want rc=${want_rc} out=[${want_out}], got rc=${got_rc} out=[${got_out}])"
        fail=$((fail + 1))
    fi
}

/bb/busybox mkdir -p /t/app
cd /t/app

# Meta CLI
check_eq "version" 0 "kcontaineros 1.2.0" /bin/kcontaineros --version
check_eq "unknown-applet" 127 "kcontaineros: nope: applet not found" /bin/kcontaineros nope

# true / false / echo / pwd / cat / touch / mkdir / mv / ln / cp / chmod / chown / ls / rm / env / sleep / uname / kill / ps
check_eq "true" 0 "" /bin/true
check_eq "false" 1 "" /bin/false
check_eq "echo-plain" 0 "hello world" /bin/echo hello world
check_eq "echo-ne" 0 "a	b" /bin/echo -ne 'a\tb'
check_eq "pwd" 0 "/t/app" /bin/pwd

/bin/touch /t/app/f1
check_eq "touch-and-cat" 0 "" /bin/cat /t/app/f1
/bin/sh -c 'echo hello > /t/app/f1'
check_eq "cat-content" 0 "hello" /bin/cat /t/app/f1

/bin/mkdir -p /t/app/d1/d2
check_eq "mkdir-p" 0 "/t/app/d1/d2" /bin/sh -c 'cd /t/app/d1/d2 && /bin/pwd'

/bin/cp /t/app/f1 /t/app/f2
check_eq "cp-regular" 0 "hello" /bin/cat /t/app/f2
check_eq "cp-self-refused" 1 "cp: /t/app/f1: source and destination are the same file" /bin/cp /t/app/f1 /t/app/f1

/bin/chmod 0755 /t/app/f2
mode_f2=$(/bin/ls -l /t/app/f2 | /bb/busybox awk '{print $1}')
check_eq "chmod-0755" 0 "-rwxr-xr-x" /bin/echo "$mode_f2"

/bin/chown 65534:65534 /t/app/f2
own_f2=$(/bin/ls -l /t/app/f2 | /bb/busybox awk '{print $2 ":" $3}')
check_eq "chown-nobody" 0 "65534:65534" /bin/echo "$own_f2"

/bin/ln /t/app/f1 /t/app/f1-hard
check_eq "ln-hard" 0 "hello" /bin/cat /t/app/f1-hard
/bin/ln -s f1 /t/app/f1-sym
check_eq "ln-sym" 0 "hello" /bin/cat /t/app/f1-sym
sym_ls=$(/bin/ls -l /t/app/f1-sym)
case "$sym_ls" in
    l*"f1-sym -> f1") echo "APPLET_PASS:ls-l-symlink"; pass=$((pass + 1)) ;;
    *) echo "APPLET_FAIL:ls-l-symlink (got: $sym_ls)"; fail=$((fail + 1)) ;;
esac

/bin/mv /t/app/f2 /t/app/f2-moved
check_eq "mv-rename" 0 "hello" /bin/cat /t/app/f2-moved

check_eq "env-clean" 0 "A=1" /bin/env -i A=1 /bin/env
check_eq "env-unset" 0 "KEEP=yes" /bin/env -i KEEP=yes DROP=no /bin/env -u DROP /bin/env

check_eq "sleep-frac" 0 "" /bin/sleep 0.05
check_eq "sleep-invalid" 1 "sleep: invalid time interval: nope" /bin/sleep nope

check_eq "uname-s" 0 "Linux" /bin/uname -s
check_eq "uname-m" 0 "aarch64" /bin/uname -m
check_eq "uname-bad-opt" 1 "uname: invalid option: -z" /bin/uname -z

check_eq "kill-zero-refused" 1 "kill: invalid pid: 0" /bin/kill 0
check_eq "kill-neg1-refused" 1 "kill: invalid pid: -1" /bin/kill -- -1

# Real kill -s TERM against a child process
/bb/busybox sleep 30 &
spid=$!
/bin/kill -s TERM "$spid"
wait "$spid"
krc=$?
if [ "$krc" -eq 143 ]; then
    echo "APPLET_PASS:kill-sigterm"
    pass=$((pass + 1))
else
    echo "APPLET_FAIL:kill-sigterm (got rc=$krc)"
    fail=$((fail + 1))
fi

# rm -rf + safety refusals
/bin/mkdir -p /t/app/rmtree/sub
/bin/touch /t/app/rmtree/sub/x
/bin/ln -s /etc /t/app/rmtree/etc-link
/bin/rm -rf /t/app/rmtree
if [ ! -e /t/app/rmtree ] && [ -f /etc/passwd ]; then
    echo "APPLET_PASS:rm-rf-symlink-safe"
    pass=$((pass + 1))
else
    echo "APPLET_FAIL:rm-rf-symlink-safe"
    fail=$((fail + 1))
fi
/bin/rm -rf / 2>/dev/null
rc_rmroot=$?
if [ "$rc_rmroot" -ne 0 ]; then
    echo "APPLET_PASS:rm-refuses-root"
    pass=$((pass + 1))
else
    echo "APPLET_FAIL:rm-refuses-root"
    fail=$((fail + 1))
fi

# ps works and lists processes
ps_out=$(/bin/ps)
case "$ps_out" in
    *"PID S COMMAND"*) echo "APPLET_PASS:ps-header"; pass=$((pass + 1)) ;;
    *) echo "APPLET_FAIL:ps-header (got: $ps_out)"; fail=$((fail + 1)) ;;
esac

# Output failure (/dev/full) exits 1
/bin/sh -c '/bin/echo hi > /dev/full' 2>/dev/null
rc_full=$?
if [ "$rc_full" -eq 1 ]; then
    echo "APPLET_PASS:write-dev-full-exits-1"
    pass=$((pass + 1))
else
    echo "APPLET_FAIL:write-dev-full-exits-1 (got rc=$rc_full)"
    fail=$((fail + 1))
fi

# Shell syntax errors reject BEFORE running first line
for bad in \
    'echo LEAKED; if true; then echo x; fi' \
    'echo LEAKED; for x in a; do echo $x; done' \
    'echo LEAKED; echo $(echo x)' \
    'echo LEAKED; echo *' \
    'echo LEAKED; echo ~' \
    'echo LEAKED; [ 1 = 1 ]' \
    'echo LEAKED; cat <<EOF' \
    'echo LEAKED; echo x &> /tmp/o'
do
    sout=$(/bin/sh -c "$bad" 2>&1)
    src=$?
    case "$sout" in
        *LEAKED*)
            echo "APPLET_FAIL:sh-syntax-reject ($bad -> ran first line!)"
            fail=$((fail + 1))
            ;;
        *)
            if [ "$src" -eq 2 ]; then
                echo "APPLET_PASS:sh-syntax-reject"
                pass=$((pass + 1))
            else
                echo "APPLET_FAIL:sh-syntax-reject ($bad -> rc=$src out=$sout)"
                fail=$((fail + 1))
            fi
            ;;
    esac
done

echo "APPLETS_SUMMARY:pass=${pass},fail=${fail}"
[ "$fail" -eq 0 ]
EOF
chmod 755 "$CDIR/run-applets.sh"

cat > "$CDIR/run-init-tests.sh" <<'EOF'
#!/bb/busybox sh
set -u
export PATH=/bin:/sbin:/usr/bin:/usr/local/bin
fail=0

# 1. Signal forwarding & 128+sig exit status (nested /sbin/init -> child killed by SIGTERM)
/bb/busybox sh -c '
    /sbin/init /bb/busybox sleep 30 &
    ipid=$!
    /bb/busybox sleep 0.25
    /bin/kill -s TERM "$ipid"
    wait "$ipid"
    exit $?
'
rc=$?
if [ "$rc" -eq 143 ]; then
    echo "INIT_PASS:sigterm-forward-143"
else
    echo "INIT_FAIL:sigterm-forward-143 (got rc=$rc)"
    fail=1
fi

# 2. Nested non-PID-1 /sbin/init PR_SET_CHILD_SUBREAPER: adopts and stops orphaned grandchild
/bb/busybox rm -f /t/orphan.pid
/sbin/init /bb/busybox sh -c '(/bb/busybox sleep 60 & echo $! > /t/orphan.pid); exit 0'
rc=$?
opid=$(/bb/busybox cat /t/orphan.pid 2>/dev/null || echo "")
if [ "$rc" -eq 0 ] && [ -n "$opid" ] && [ ! -d "/proc/${opid}" ]; then
    echo "INIT_PASS:subreaper-stops-orphan"
else
    echo "INIT_FAIL:subreaper-stops-orphan (rc=$rc opid=$opid proc_exists=$(test -d /proc/$opid && echo yes || echo no))"
    fail=1
fi

# 3. SIGTSTP on child of /sbin/init is auto-continued (SIGCONT)
/bb/busybox sh -c '
    /sbin/init /bb/busybox sh -c "
        /bin/kill -s TSTP \$\$
        echo RESUMED_OK
        exit 0
    "
' > /t/tstp.out 2>&1
rc=$?
if [ "$rc" -eq 0 ] && /bb/busybox grep -Fq "RESUMED_OK" /t/tstp.out; then
    echo "INIT_PASS:sigtstp-auto-resumed"
else
    echo "INIT_FAIL:sigtstp-auto-resumed (rc=$rc out=$(/bb/busybox cat /t/tstp.out))"
    fail=1
fi

exit "$fail"
EOF
chmod 755 "$CDIR/run-init-tests.sh"

cat > "$CDIR/run-lockdown.sh" <<'EOF'
#!/bb/busybox sh
set -u
export PATH=/bin:/sbin:/usr/bin:/usr/local/bin
mode="$1"  # "locked" (under /sbin/init) or "control" (no /sbin/init)
fail=0

# 1. Run-or-write Landlock rule on writable (non-noexec) /t
# Name the copy `true` because kcontaineros dispatches on argv[0].
/bin/cp /bin/true /t/true
/bin/chmod 0755 /t/true
/t/true 2>/dev/null
rc_runme=$?
if [ "$mode" = "locked" ]; then
    if [ "$rc_runme" -ne 0 ]; then echo "LOCK_PASS:landlock-blocks-exec-in-writable-dir"; else echo "LOCK_FAIL:landlock-blocks-exec-in-writable-dir (rc=0)"; fail=1; fi
else
    if [ "$rc_runme" -eq 0 ]; then echo "CTRL_PASS:exec-in-writable-dir-allowed"; else echo "CTRL_FAIL:exec-in-writable-dir-allowed (rc=$rc_runme)"; fail=1; fi
fi

# 2. Program directory write refusal (/usr/local/bin)
/bin/touch /usr/local/bin/evil 2>/dev/null
rc_wbin=$?
if [ "$mode" = "locked" ]; then
    if [ "$rc_wbin" -ne 0 ]; then echo "LOCK_PASS:landlock-blocks-write-program-dir"; else echo "LOCK_FAIL:landlock-blocks-write-program-dir (rc=0)"; fail=1; fi
fi

# 3. Top-level mkdir /app refused under init
/bin/mkdir /app 2>/dev/null
rc_mkapp=$?
if [ "$mode" = "locked" ]; then
    if [ "$rc_mkapp" -ne 0 ]; then echo "LOCK_PASS:landlock-blocks-top-level-mkdir"; else echo "LOCK_FAIL:landlock-blocks-top-level-mkdir (rc=0)"; fail=1; fi
else
    if [ "$rc_mkapp" -eq 0 ]; then echo "CTRL_PASS:top-level-mkdir-allowed"; else echo "CTRL_FAIL:top-level-mkdir-allowed (rc=$rc_mkapp)"; fail=1; fi
fi

# 4. KCOS_EXEC=/bb makes /bb executable AND non-writable
/bin/touch /bb/evil 2>/dev/null
rc_wbb=$?
if [ "$mode" = "locked" ]; then
    if [ "$rc_wbb" -ne 0 ]; then echo "LOCK_PASS:kcos-exec-dir-not-writable"; else echo "LOCK_FAIL:kcos-exec-dir-not-writable (rc=0)"; fail=1; fi
fi

# 5. Root cannot write /proc or /sys under init
/bin/sh -c ': >> /proc/sys/kernel/kptr_restrict' 2>/dev/null
rc_proc=$?
if [ "$mode" = "locked" ]; then
    if [ "$rc_proc" -ne 0 ]; then echo "LOCK_PASS:root-cannot-write-proc"; else echo "LOCK_FAIL:root-cannot-write-proc (rc=0)"; fail=1; fi
fi

# 6. /dev/fb0 allowlist check (blocked without KCOS_DEV=/dev/fb0, allowed in control)
/bb/busybox head -c 1 /dev/fb0 >/dev/null 2>&1
rc_fb0=$?
if [ "$mode" = "locked" ]; then
    if [ "$rc_fb0" -ne 0 ]; then echo "LOCK_PASS:dev-fb0-denied-without-kcos-dev"; else echo "LOCK_FAIL:dev-fb0-denied-without-kcos-dev (rc=0)"; fail=1; fi
else
    if [ "$rc_fb0" -eq 0 ]; then echo "CTRL_PASS:dev-fb0-allowed-without-init"; else echo "CTRL_FAIL:dev-fb0-allowed-without-init (rc=$rc_fb0)"; fail=1; fi
fi

# 7. Standard /dev devices still work under init
if /bb/busybox head -c 4 /dev/urandom >/dev/null 2>&1 && /bin/echo ok >/dev/null; then
    echo "${mode}_PASS:std-devices-work"
else
    echo "${mode}_FAIL:std-devices-work"
    fail=1
fi

# 8. PID 1 orphan zombie reaping under /sbin/init
if [ "$mode" = "locked" ]; then
    /bb/busybox sh -c '(/bb/busybox true &); exit 0'
    /bb/busybox sleep 0.2
    zombies=$(/bin/ps | /bb/busybox grep -c ' Z ' || true)
    if [ "$zombies" -eq 0 ]; then
        echo "LOCK_PASS:pid1-reaps-orphan-zombies"
    else
        echo "LOCK_FAIL:pid1-reaps-orphan-zombies (zombies=$zombies)"
        fail=1
    fi
fi

# 9. Unmodified test/probe.rs seccomp checks (clone3 intentionally returns ENOSYS=38 in src/lock.rs)
if [ "$mode" = "locked" ]; then
    pout=$(/bb/probe memfd_create memfd_secret ptrace process_vm_readv io_uring_setup bpf userfaultfd clone3 vsock clone_newuser newer_than_filter raw:40 family:40 pair:40 request:5412 request:541c)
    for exp in \
        "memfd_create: errno 1" \
        "memfd_secret: errno 1" \
        "ptrace: errno 1" \
        "process_vm_readv: errno 1" \
        "io_uring_setup: errno 1" \
        "bpf: errno 1" \
        "userfaultfd: errno 1" \
        "clone3: errno 38" \
        "vsock: errno 1" \
        "clone_newuser: errno 1" \
        "newer_than_filter: errno 38" \
        "raw:40: errno 1" \
        "family:40: errno 1" \
        "pair:40: errno 1" \
        "request:5412: errno 1" \
        "request:541c: errno 1"
    do
        if printf '%s\n' "$pout" | /bb/busybox grep -Fq -- "$exp"; then
            echo "LOCK_PASS:probe(${exp})"
        else
            echo "LOCK_FAIL:probe(${exp}) -- got: $(printf '%s' "$pout" | /bb/busybox tr '\n' ';')"
            fail=1
        fi
    done
else
    # Control: memfd_create succeeds outside kcontaineros's seccomp filter!
    pout=$(/bb/probe memfd_create)
    if printf '%s\n' "$pout" | /bb/busybox grep -Fq "memfd_create: allowed"; then
        echo "CTRL_PASS:probe(memfd_create: allowed)"
    else
        echo "CTRL_FAIL:probe(memfd_create: allowed) -- got: $pout"
        fail=1
    fi
fi

exit "$fail"
EOF
chmod 755 "$CDIR/run-lockdown.sh"

# 5. Assemble compat initramfs with unmodified kcontaineros + /bb/{busybox,probe} + /cases/*.{sh,out} + /t
ADD_ARGS=(
    --kcos-bin "$KCOS_BIN"
    --writable-dir /t
    --add "$CDIR/busybox:/bb/busybox"
    --add "$CDIR/probe:/bb/probe"
    --add "$CDIR/run-cases.sh:/bb/run-cases.sh"
    --add "$CDIR/run-applets.sh:/bb/run-applets.sh"
    --add "$CDIR/run-init-tests.sh:/bb/run-init-tests.sh"
    --add "$CDIR/run-lockdown.sh:/bb/run-lockdown.sh"
)
for f in "$ROOT"/test/cases/*.sh "$ROOT"/test/cases/*.out; do
    base=$(basename "$f")
    ADD_ARGS+=(--add "$f:/cases/$base")
done

"$KDIR/tools/mkinitramfs.sh" "${ADD_ARGS[@]}" "$CDIR/initramfs-compat.cpio"
chmod 755 "$CDIR"
chmod 644 "$CDIR/initramfs-compat.cpio"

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
echo "[1/6] All 8 Official test/cases/*.sh Scripts (Exact Golden .out + rc Match) [$MODE_LABEL]"
out1=$(run_vm 30 --gpu none --initrd "$COMPAT_INITRD_ARG" --append "init=/bb/run-cases.sh" < /dev/null 2>&1 | tr -d '\r')
for f in "$ROOT"/test/cases/*.sh; do
    name=$(basename "$f" .sh)
    assert_contains "test/cases/${name}.sh matches ${name}.out byte-for-byte" "$out1" "CASE_PASS:${name}"
done
assert_contains "cases runner exited 0" "$out1" "kernel: init exited with status 0; power off"

echo ""
echo "[2/6] All 19 Applets, Flags, /dev/full Errors & Shell Syntax Rejection [$MODE_LABEL]"
out2=$(run_vm 30 --gpu none --initrd "$COMPAT_INITRD_ARG" --append "init=/bb/run-applets.sh" < /dev/null 2>&1 | tr -d '\r')
assert_contains "all applet and syntax checks passed (fail=0)" "$out2" ",fail=0"
assert_contains "applets runner exited 0" "$out2" "kernel: init exited with status 0; power off"

echo ""
echo "[3/6] /sbin/init Full Lifecycle: Signals, Subreaper, SIGTSTP & Orphan Reaping [$MODE_LABEL]"
out3=$(run_vm 30 --gpu none --initrd "$COMPAT_INITRD_ARG" --append "KCOS_EXEC=/bb init=/bb/run-init-tests.sh" < /dev/null 2>&1 | tr -d '\r')
assert_contains "SIGTERM forwarded to child (exit 143)" "$out3" "INIT_PASS:sigterm-forward-143"
assert_contains "nested non-PID-1 init subreaper stops orphaned grandchild" "$out3" "INIT_PASS:subreaper-stops-orphan"
assert_contains "SIGTSTP on child auto-resumed with SIGCONT" "$out3" "INIT_PASS:sigtstp-auto-resumed"
assert_contains "init lifecycle runner exited 0" "$out3" "kernel: init exited with status 0; power off"

echo ""
echo "[4/6] PID 1 Orphan Reaping & Full src/lock.rs Lockdown vs Control Pairs [$MODE_LABEL]"
# Control run (outside kcontaineros completely: no /sbin/init Landlock, no kcontaineros seccomp)
out4_ctrl=$(run_vm 25 --gpu ramfb --initrd "$COMPAT_INITRD_ARG" --append "init=/bb/run-lockdown.sh -- control" < /dev/null 2>&1 | tr -d '\r')
assert_contains "control: exec in /t allowed outside init" "$out4_ctrl" "CTRL_PASS:exec-in-writable-dir-allowed"
assert_contains "control: mkdir /app allowed outside init" "$out4_ctrl" "CTRL_PASS:top-level-mkdir-allowed"
assert_contains "control: /dev/fb0 allowed outside init" "$out4_ctrl" "CTRL_PASS:dev-fb0-allowed-without-init"
assert_contains "control: memfd_create allowed outside init" "$out4_ctrl" "CTRL_PASS:probe(memfd_create: allowed)"

# Locked run (under real PID 1 /sbin/init with KCOS_EXEC=/bb)
out4_lock=$(printf '/bb/run-lockdown.sh locked\nexit $?\n' | \
    run_vm 30 --gpu ramfb --initrd "$COMPAT_INITRD_ARG" --append "KCOS_EXEC=/bb init=/sbin/init" 2>&1 | tr -d '\r')
assert_contains "locked: Landlock blocks exec in writable /t" "$out4_lock" "LOCK_PASS:landlock-blocks-exec-in-writable-dir"
assert_contains "locked: Landlock blocks write in program dir" "$out4_lock" "LOCK_PASS:landlock-blocks-write-program-dir"
assert_contains "locked: Landlock blocks top-level mkdir /app" "$out4_lock" "LOCK_PASS:landlock-blocks-top-level-mkdir"
assert_contains "locked: KCOS_EXEC=/bb is non-writable" "$out4_lock" "LOCK_PASS:kcos-exec-dir-not-writable"
assert_contains "locked: root cannot write /proc" "$out4_lock" "LOCK_PASS:root-cannot-write-proc"
assert_contains "locked: /dev/fb0 denied without KCOS_DEV" "$out4_lock" "LOCK_PASS:dev-fb0-denied-without-kcos-dev"
assert_contains "locked: standard /dev devices still work" "$out4_lock" "locked_PASS:std-devices-work"
assert_contains "locked: PID 1 reaps orphan zombies" "$out4_lock" "LOCK_PASS:pid1-reaps-orphan-zombies"
for exp in \
    "memfd_create: errno 1" \
    "memfd_secret: errno 1" \
    "ptrace: errno 1" \
    "process_vm_readv: errno 1" \
    "io_uring_setup: errno 1" \
    "bpf: errno 1" \
    "userfaultfd: errno 1" \
    "clone3: errno 38" \
    "vsock: errno 1" \
    "clone_newuser: errno 1" \
    "newer_than_filter: errno 38" \
    "raw:40: errno 1" \
    "family:40: errno 1" \
    "pair:40: errno 1" \
    "request:5412: errno 1" \
    "request:541c: errno 1"
do
    assert_contains "locked: probe $exp" "$out4_lock" "LOCK_PASS:probe(${exp})"
done
assert_contains "locked: PID 1 exited 0" "$out4_lock" "kernel: init exited with status 0; power off"

# KCOS_DEV=/dev/fb0 control: explicitly naming /dev/fb0 allows reading it under /sbin/init!
out4_dev=$(printf '/bb/busybox head -c 1 /dev/fb0 >/dev/null 2>&1 && echo FB0_KCOS_DEV_OK\nexit $?\n' | \
    run_vm 25 --gpu ramfb --initrd "$COMPAT_INITRD_ARG" --append "KCOS_EXEC=/bb KCOS_DEV=/dev/fb0 init=/sbin/init" 2>&1 | tr -d '\r')
assert_contains "locked + KCOS_DEV=/dev/fb0: /dev/fb0 readable" "$out4_dev" "FB0_KCOS_DEV_OK"

# Without KCOS_EXEC=/bb: executing /bb/busybox fails under /sbin/init!
out4_nobb=$(printf '/bb/busybox true 2>&1; echo RC=$?\nexit 0\n' | \
    run_vm 25 --gpu none --initrd "$COMPAT_INITRD_ARG" --append "init=/sbin/init" 2>&1 | tr -d '\r')
assert_contains "locked without KCOS_EXEC=/bb: /bb/busybox exec refused" "$out4_nobb" "RC=126"

# KCOS_EXEC symlink refusal: symlink to /bb is ignored with warning and exec is refused!
out4_sym=$(printf '/bin/ln -s /bb /t/linkbb\nKCOS_EXEC=/t/linkbb /sbin/init /bin/sh -c "/t/linkbb/busybox true; echo SYM_RC=\\$?"\nexit 0\n' | \
    run_vm 25 --gpu none --initrd "$COMPAT_INITRD_ARG" --append "init=/bb/busybox -- sh" 2>&1 | tr -d '\r')
assert_contains "locked: KCOS_EXEC symlink ignored with warning" "$out4_sym" "symbolic links are not followed"
assert_contains "locked: KCOS_EXEC symlink target exec refused" "$out4_sym" "SYM_RC=126"

echo ""
echo "[5/6] Sealed Userland Image (kcontaineros --no-default-features as PID 1) [$MODE_LABEL]"
out5=$(run_vm 20 --gpu none --initrd "$SEALED_INITRD_ARG" --append "init=/sbin/init" < /dev/null 2>&1 | tr -d '\r')
assert_contains "sealed /sbin/init starts as PID 1" "$out5" "kernel: starting PID 1 (/sbin/init) at EL0"
assert_contains "sealed /sbin/init refuses missing /bin/sh cleanly (127)" "$out5" "kernel: init exited with status 127; power off"

echo ""
echo "[6/6] Interactive PTY Session via test/term.py (echo, Ctrl-C, Ctrl-D) [$MODE_LABEL]"
if [ "${DOCKER:-0}" = "1" ]; then
    out6=$(python3 "$ROOT/test/term.py" 'echo pty-compat-ok\n' '\x03' '\x04' -- \
        docker run -it --rm "$IMG" --gpu none 2>&1 | tr -d '\r')
else
    out6=$(python3 "$ROOT/test/term.py" 'echo pty-compat-ok\n' '\x03' '\x04' -- \
        "$KDIR/tools/run-qemu.sh" --gpu none 2>&1 | tr -d '\r')
fi
assert_contains "PTY session ran echo command" "$out6" "pty-compat-ok"
assert_contains "PTY session exited cleanly on Ctrl-D" "$out6" "kernel: init exited with status 0; power off"

echo ""
echo "================================================================"
echo "kcos-kernel Userland Compatibility Suite [$MODE_LABEL]: $pass passed, $fail failed"
echo "================================================================"
[ "$fail" -eq 0 ]
