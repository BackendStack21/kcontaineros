//! sectest — 12-pair Attack + Control Security & Privacy Verification Suite.
//! Runs directly on kcos-kernel via real Linux AArch64 syscalls inside QEMU.
#![no_std]
#![no_main]

use kcos_userland::*;

pie_entry!(main);

const EPERM: isize = -1;
const ENOENT: isize = -2;
const EACCES: isize = -13;
const EFAULT: isize = -14;
const EINVAL: isize = -22;
const ENOSYS: isize = -38;

const PR_SET_DUMPABLE: usize = 4;
const PR_GET_DUMPABLE: usize = 3;
const PR_CAPBSET_DROP: usize = 24;
const PR_SET_NO_NEW_PRIVS: usize = 38;
const PR_GET_NO_NEW_PRIVS: usize = 39;
const PR_CAP_AMBIENT: usize = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;

const ADDR_NO_RANDOMIZE: usize = 0x0040_000;

const AF_UNIX: usize = 1;
const AF_INET: usize = 2;
const AF_VSOCK: usize = 40;
const SOCK_STREAM: usize = 1;

const SECCOMP_SET_MODE_FILTER: usize = 1;

const LANDLOCK_CREATE_RULESET_VERSION: usize = 1;
const LANDLOCK_RULE_PATH_BENEATH: usize = 1;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    _pad: [u8; 6],
    filter: *const SockFilter,
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
    _pad: u32,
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
            puts(name);
            puts("\n");
        } else {
            self.fail += 1;
            puts("[FAIL] ");
            puts(name);
            puts("\n");
        }
    }
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    for i in 0..=(hay.len() - needle.len()) {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

fn main(_argc: usize, _argv: *const *const u8, auxv: *const [usize; 2], base: usize) -> i32 {
    let mut st = Stats { pass: 0, fail: 0 };
    puts("=== kcos-kernel Security & Privacy Test Matrix (12 Attack+Control Pairs) ===\n");

    // 1. Strict W^X (PaX): mmap(RWX) & mprotect(RW->RX) refused; Control: mmap(RW) & mprotect(RW->RO) succeed.
    {
        let rwx = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        let rw = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        let mut ok = rwx == EACCES && rw > 0;
        if rw > 0 {
            let rw_to_rx = mprotect(rw as usize, 4096, PROT_READ | PROT_EXEC);
            let rw_to_ro = mprotect(rw as usize, 4096, PROT_READ);
            ok = ok && rw_to_rx == EACCES && rw_to_ro == 0;
            let _ = munmap(rw as usize, 4096);
        }
        st.check("1. Strict W^X (RWX & RW->RX denied; RW & RELRO RW->RO allowed)", ok);
    }

    // 2. Safe copy_*_user: read into kernel VA / null returns -EFAULT without crashing; Control: valid USER_RW succeeds.
    {
        let fd = openat(AT_FDCWD, b"/dev/zero\0", O_RDONLY, 0);
        let bad_kern = unsafe { sc3(nr::READ, fd as usize, 0xffff_ff80_4020_0000usize, 16) };
        let bad_null = unsafe { sc3(nr::READ, fd as usize, 0usize, 16) };
        let mut good_buf = [0xAAu8; 16];
        let good = read(fd as usize, &mut good_buf);
        close(fd as usize);
        let ok = fd >= 0 && bad_kern == EFAULT && bad_null == EFAULT && good == 16 && good_buf[0] == 0;
        st.check("2. Safe copy_*_user (kernel/null ptr -> -EFAULT; valid buf succeeds)", ok);
    }

    // 3. Guard Pages: child faulting on null/guard page dies with SIGSEGV while parent survives cleanly.
    {
        let pid = fork();
        if pid == 0 {
            // Dereference null guard page (0x0..0x10000 unmapped).
            unsafe {
                let p = 0x1000usize as *const u8;
                let _ = core::ptr::read_volatile(p);
            }
            exit_group(0);
        }
        let mut wstatus: i32 = 0;
        let wp = wait4(pid, &mut wstatus as *mut i32, 0);
        let sig = wstatus & 0x7f;
        st.check("3. Unmapped Guard Pages (faulting child killed by SIGSEGV=11, kernel intact)", wp == pid && sig == 11);
    }

    // 4. ASLR & AT_RANDOM & personality: AT_RANDOM nonzero, PIE base randomized, personality(ADDR_NO_RANDOMIZE) -> -EPERM.
    {
        let mut at_random_ptr = 0usize;
        let mut p = auxv;
        unsafe {
            while (*p)[0] != 0 {
                if (*p)[0] == 25 {
                    at_random_ptr = (*p)[1];
                }
                p = p.add(1);
            }
        }
        let mut nonzero = false;
        if at_random_ptr != 0 {
            let r = unsafe { core::slice::from_raw_parts(at_random_ptr as *const u8, 16) };
            for &b in r {
                if b != 0 {
                    nonzero = true;
                }
            }
        }
        let query = unsafe { sc1(nr::PERSONALITY, 0xffff_ffffusize) };
        let disable_aslr = unsafe { sc1(nr::PERSONALITY, ADDR_NO_RANDOMIZE) };
        st.check("4. ASLR & AT_RANDOM (PIE/AT_RANDOM active, ADDR_NO_RANDOMIZE -> -EPERM)", base > 0x10000 && nonzero && query == 0 && disable_aslr == EPERM);
    }

    // 5. Zero-on-Alloc & Zero-on-Free Scrubbing: child writes secret to mmap + /tmp/secret & exits; parent allocates & scans -> 0 hits.
    {
        let secret: [u8; 8] = *b"KCOSSCRB";
        let pid = fork();
        if pid == 0 {
            let m = mmap(0, 4096 * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if m > 0 {
                let s = unsafe { core::slice::from_raw_parts_mut(m as *mut u8, 4096 * 4) };
                for chunk in s.chunks_exact_mut(8) {
                    chunk.copy_from_slice(&secret);
                }
            }
            let fd = openat(AT_FDCWD, b"/tmp/scrub_test\0", O_RDWR | O_CREAT | O_TRUNC, 0o600);
            if fd >= 0 {
                let _ = write(fd as usize, &secret);
                close(fd as usize);
                unsafe { sc3(nr::UNLINKAT, AT_FDCWD as usize, b"/tmp/scrub_test\0".as_ptr() as usize, 0) };
            }
            exit_group(0);
        }
        let mut ws = 0i32;
        let _ = wait4(pid, &mut ws, 0);
        // Allocate fresh pages and verify every byte is zero (no residue).
        let m2 = mmap(0, 4096 * 8, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        let mut clean = m2 > 0;
        if m2 > 0 {
            let s2 = unsafe { core::slice::from_raw_parts(m2 as *const u8, 4096 * 8) };
            if contains_bytes(s2, &secret) || s2.iter().any(|&b| b != 0) {
                clean = false;
            }
            let _ = munmap(m2 as usize, 4096 * 8);
        }
        st.check("5. Zero-on-Alloc & Zero-on-Free (no secret residue across processes)", clean);
    }

    // 6. hidepid=2 & dumpable=0: drop to UID 65534 in child -> /proc/1/status returns -ENOENT, /proc/self/status succeeds.
    {
        let pid = fork();
        if pid == 0 {
            let r_gid = unsafe { sc1(nr::SETGID, 65534) };
            let r_uid = unsafe { sc1(nr::SETUID, 65534) };
            let p1 = openat(AT_FDCWD, b"/proc/1/status\0", O_RDONLY, 0);
            let pself = openat(AT_FDCWD, b"/proc/self/status\0", O_RDONLY, 0);
            let d0 = unsafe { sc2(nr::PRCTL, PR_SET_DUMPABLE, 0) };
            let dg = unsafe { sc1(nr::PRCTL, PR_GET_DUMPABLE) };
            let ok = r_gid == 0 && r_uid == 0 && p1 == ENOENT && pself >= 0 && d0 == 0 && dg == 0;
            if pself >= 0 {
                close(pself as usize);
            }
            exit_group(if ok { 0 } else { 1 });
        }
        let mut ws = 0i32;
        let _ = wait4(pid, &mut ws, 0);
        // Control: root (UID 0) can read /proc/1/status.
        let ctrl = openat(AT_FDCWD, b"/proc/1/status\0", O_RDONLY, 0);
        let ctrl_ok = ctrl >= 0;
        if ctrl >= 0 {
            close(ctrl as usize);
        }
        st.check("6. Privacy hidepid=2 & dumpable=0 (UID 65534 blocked on /proc/1; root control ok)", ws == 0 && ctrl_ok);
    }

    // 7. kptr_restrict=2: /proc/self/{status,maps} & /sys/kernel/security/* leak zero TTBR1 kernel pointers.
    {
        let mut buf = [0u8; 512];
        let n1 = read_file_to(b"/proc/self/status\0", &mut buf);
        let leak1 = n1 > 0
            && (contains_bytes(&buf[..n1 as usize], b"ffffff80")
                || contains_bytes(&buf[..n1 as usize], b"ffffffc0"));
        let mut maps = [0u8; 1024];
        let nm = read_file_to(b"/proc/self/maps\0", &mut maps);
        let leak_maps = nm > 0
            && (contains_bytes(&maps[..nm as usize], b"ffffff80")
                || contains_bytes(&maps[..nm as usize], b"ffffffc0"));
        let mut buf2 = [0u8; 64];
        let n2 = read_file_to(b"/sys/kernel/security/kptr_restrict\0", &mut buf2);
        let kr_ok = n2 > 0 && buf2[0] == b'2';
        st.check("7. kptr_restrict=2 (immutable policy active, zero kernel addresses in /proc)", n1 > 0 && nm > 0 && !leak1 && !leak_maps && kr_ok);
    }

    // 8. No Priv Gain & Drop-Only Capabilities: NNP + capset(0) + capbset_drop monotonic.
    {
        let pid = fork();
        if pid == 0 {
            let nnp = unsafe { sc2(nr::PRCTL, PR_SET_NO_NEW_PRIVS, 1) };
            let nnp_get = unsafe { sc1(nr::PRCTL, PR_GET_NO_NEW_PRIVS) };
            let nnp_clear = unsafe { sc2(nr::PRCTL, PR_SET_NO_NEW_PRIVS, 0) };
            let amb = unsafe { sc2(nr::PRCTL, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL) };
            let bdrop = unsafe { sc2(nr::PRCTL, PR_CAPBSET_DROP, 21) }; // CAP_SYS_ADMIN
            let hdr = CapHeader { version: 0x2008_0522, pid: 0 };
            let zero = [
                CapData { effective: 0, permitted: 0, inheritable: 0 },
                CapData { effective: 0, permitted: 0, inheritable: 0 },
            ];
            let drop_ok = unsafe { sc2(nr::CAPSET, &hdr as *const _ as usize, zero.as_ptr() as usize) };
            let regain = [
                CapData { effective: 1 << 21, permitted: 1 << 21, inheritable: 0 },
                CapData { effective: 0, permitted: 0, inheritable: 0 },
            ];
            let regain_res = unsafe { sc2(nr::CAPSET, &hdr as *const _ as usize, regain.as_ptr() as usize) };
            let ok = nnp == 0 && nnp_get == 1 && nnp_clear == EINVAL && amb == 0 && bdrop == 0 && drop_ok == 0 && regain_res == EPERM;
            exit_group(if ok { 0 } else { 1 });
        }
        let mut ws = 0i32;
        let _ = wait4(pid, &mut ws, 0);
        st.check("8. Monotonic NO_NEW_PRIVS & Drop-Only Capabilities (regain -> -EPERM)", ws == 0);
    }

    // 9. Seccomp classic-BPF VM: install filter blocking memfd_create (-> -EPERM) & unknown nr (-> -ENOSYS), inherited across fork.
    {
        let pid = fork();
        if pid == 0 {
            let _ = unsafe { sc2(nr::PRCTL, PR_SET_NO_NEW_PRIVS, 1) };
            // BPF program:
            //   0: LD nr (offset 0)
            //   1: JEQ memfd_create (279) -> 2, else -> 3
            //   2: RET SECCOMP_RET_ERRNO | EPERM (0x0005_0001)
            //   3: JGT 446 -> 4, else -> 5
            //   4: RET SECCOMP_RET_ERRNO | ENOSYS (0x0005_0026)
            //   5: RET SECCOMP_RET_ALLOW (0x7fff_0000)
            let insns = [
                SockFilter { code: 0x20, jt: 0, jf: 0, k: 0 },
                SockFilter { code: 0x15, jt: 0, jf: 1, k: nr::MEMFD_CREATE as u32 },
                SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x0005_0001 },
                SockFilter { code: 0x25, jt: 0, jf: 1, k: 446 },
                SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x0005_0026 },
                SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x7fff_0000 },
            ];
            let prog = SockFprog { len: insns.len() as u16, _pad: [0; 6], filter: insns.as_ptr() };
            let r_inst = unsafe { sc3(nr::SECCOMP, SECCOMP_SET_MODE_FILTER, 0, &prog as *const _ as usize) };
            let r_memfd = unsafe { sc2(nr::MEMFD_CREATE, b"x\0".as_ptr() as usize, 0) };
            let r_unk = unsafe { sc1(999, 0) };
            let r_pid = getpid();
            let ok = r_inst == 0 && r_memfd == EPERM && r_unk == ENOSYS && r_pid > 0;
            exit_group(if ok { 0 } else { 1 });
        }
        let mut ws = 0i32;
        let _ = wait4(pid, &mut ws, 0);
        // Control: unfiltered parent can create a NOEXEC memfd cleanly.
        let ctrl_fd = unsafe { sc2(nr::MEMFD_CREATE, b"ctrl\0".as_ptr() as usize, 0) };
        let ctrl_ok = ctrl_fd >= 0;
        if ctrl_fd >= 0 {
            close(ctrl_fd as usize);
        }
        st.check("9. Seccomp cBPF Filter (blocks memfd_create & unknown nr; unfiltered control ok)", ws == 0 && ctrl_ok);
    }

    // 10. Landlock ABI v5 Run-or-Write + Device Allowlist.
    {
        let ver = unsafe { sc3(nr::LANDLOCK_CREATE_RULESET, 0, 0, LANDLOCK_CREATE_RULESET_VERSION) };
        let pid = fork();
        if pid == 0 {
            let _ = unsafe { sc2(nr::PRCTL, PR_SET_NO_NEW_PRIVS, 1) };
            let attr = LandlockRulesetAttr { handled_access_fs: 0xffff };
            let rs = unsafe { sc3(nr::LANDLOCK_CREATE_RULESET, &attr as *const _ as usize, 8, 0) };
            // Allow READ_FILE + WRITE_FILE on /dev/null only (O_PATH | O_NOFOLLOW).
            let null_fd = openat(AT_FDCWD, b"/dev/null\0", O_PATH | O_NOFOLLOW, 0);
            let rule = LandlockPathBeneathAttr {
                allowed_access: (1 << 1) | (1 << 2),
                parent_fd: null_fd as i32,
                _pad: 0,
            };
            let add_ok = unsafe { sc6(nr::LANDLOCK_ADD_RULE, rs as usize, LANDLOCK_RULE_PATH_BENEATH, &rule as *const _ as usize, 0, 0, 0) };
            close(null_fd as usize);
            let restrict_ok = unsafe { sc2(nr::LANDLOCK_RESTRICT_SELF, rs as usize, 0) };
            close(rs as usize);
            // Allowed: /dev/null. Denied: /dev/zero & /tmp/ll_denied.
            let ok_null = openat(AT_FDCWD, b"/dev/null\0", O_RDWR, 0);
            let deny_zero = openat(AT_FDCWD, b"/dev/zero\0", O_RDONLY, 0);
            let deny_tmp = openat(AT_FDCWD, b"/tmp/ll_denied\0", O_RDWR | O_CREAT, 0o600);
            let ok = rs >= 0 && add_ok == 0 && restrict_ok == 0 && ok_null >= 0 && deny_zero == EACCES && deny_tmp == EACCES;
            if ok_null >= 0 {
                close(ok_null as usize);
            }
            exit_group(if ok { 0 } else { 1 });
        }
        let mut ws = 0i32;
        let _ = wait4(pid, &mut ws, 0);
        // Control: unconfined parent opens /dev/zero.
        let ctrl = openat(AT_FDCWD, b"/dev/zero\0", O_RDONLY, 0);
        let ctrl_ok = ctrl >= 0;
        if ctrl >= 0 {
            close(ctrl as usize);
        }
        st.check("10. Landlock ABI v5 (device allowlist & fs confinement; unconfined control ok)", ver == 5 && ws == 0 && ctrl_ok);
    }

    // 11. Zero Network by Default & Ephemeral No-Swap: AF_INET/AF_VSOCK/swapon -> -EPERM; Control: AF_UNIX socketpair succeeds.
    {
        let inet = unsafe { sc3(nr::SOCKET, AF_INET, SOCK_STREAM, 0) };
        let vsock = unsafe { sc3(nr::SOCKET, AF_VSOCK, SOCK_STREAM, 0) };
        let swap = unsafe { sc2(nr::SWAPON, b"/tmp/swap\0".as_ptr() as usize, 0) };
        let mut sv = [-1i32; 2];
        let unix = unsafe { sc6(nr::SOCKETPAIR, AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as usize, 0, 0) };
        let mut ipc_ok = false;
        if unix == 0 && sv[0] >= 0 && sv[1] >= 0 {
            let _ = write(sv[0] as usize, b"ok");
            let mut r = [0u8; 2];
            if read(sv[1] as usize, &mut r) == 2 && &r == b"ok" {
                ipc_ok = true;
            }
            close(sv[0] as usize);
            close(sv[1] as usize);
        }
        st.check("11. Zero Network Default & No-Swap (AF_INET/AF_VSOCK/swapon -> -EPERM; AF_UNIX ok)", inet == EPERM && vsock == EPERM && swap == EPERM && ipc_ok);
    }

    // 12. ChaCha20 CSPRNG & virtio-rng: getrandom(32) & /dev/urandom produce distinct high-entropy bytes.
    {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let ra = getrandom(&mut a, 0);
        let fd = openat(AT_FDCWD, b"/dev/urandom\0", O_RDONLY, 0);
        let rb = if fd >= 0 { read(fd as usize, &mut b) } else { -1 };
        if fd >= 0 {
            close(fd as usize);
        }
        let distinct = a != b && a.iter().any(|&x| x != 0) && b.iter().any(|&x| x != 0);
        st.check("12. ChaCha20 CSPRNG (getrandom & /dev/urandom distinct non-zero entropy)", ra == 32 && rb == 32 && distinct);
    }

    // 13. Stackable Linux Security Module (LSM) Framework & Linux 6.8+ LSM Syscalls.
    {
        let mut ids = [0u64; 8];
        let mut sz: u32 = (ids.len() * 8) as u32;
        let cnt = unsafe { sc3(nr::LSM_LIST_MODULES, ids.as_mut_ptr() as usize, &mut sz as *mut u32 as usize, 0) };
        let mut ctx_buf = [0u8; 512];
        let mut ctx_sz: u32 = ctx_buf.len() as u32;
        let attr_cnt = unsafe {
            sc6(
                nr::LSM_GET_SELF_ATTR,
                100, // LSM_ATTR_CURRENT
                ctx_buf.as_mut_ptr() as usize,
                &mut ctx_sz as *mut u32 as usize,
                0,
                0,
                0,
            )
        };
        let set_denied = unsafe { sc6(nr::LSM_SET_SELF_ATTR, 100, ctx_buf.as_ptr() as usize, 32, 0, 0, 0) };
        let mut lsm_txt = [0u8; 128];
        let nl = read_file_to(b"/sys/kernel/security/lsm\0", &mut lsm_txt);
        let mut attr_txt = [0u8; 256];
        let na = read_file_to(b"/proc/self/attr/current\0", &mut attr_txt);
        let ok = cnt == 5
            && ids[0] == 100 // capability
            && ids[1] == 105 // yama
            && ids[2] == 109 // lockdown
            && ids[3] == 111 // landlock
            && ids[4] == 1000 // privacy
            && attr_cnt >= 3
            && ctx_sz >= 96
            && set_denied == -95 // -EOPNOTSUPP
            && nl > 0
            && contains_bytes(&lsm_txt[..nl as usize], b"capability,yama,lockdown,landlock,privacy")
            && na > 0
            && contains_bytes(&attr_txt[..na as usize], b"lockdown:confidentiality");
        st.check("13. Stackable LSM Framework (5 LSMs, lsm_list_modules/get_self_attr/set_self_attr, /proc/self/attr)", ok);
    }

    puts("=== sectest summary: ");
    put_u64(st.pass as u64);
    puts(" passed, ");
    put_u64(st.fail as u64);
    puts(" failed ===\n");
    if st.fail == 0 { 0 } else { 1 }
}
