//! Virtual read-only `procfs` (`/proc`) with `hidepid=2`, `PR_SET_DUMPABLE=0` protection,
//! `kptr_restrict=2` (zero kernel pointers), sanitized `Name:`, and Linux-compatible
//! `/proc/<pid>/{stat,cmdline,status,comm,maps,mem,environ}` + `/proc/self`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::errno::{KResult, EACCES, EINVAL, EISDIR, ENOENT, EROFS};
use crate::mm::vma::{PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::proc::sched;
use crate::sec::SecurityContext;
use crate::sync::{sanitize_ascii_into, USER_END};
use crate::vfs::path;
use crate::vfs::types::{
    DirEntry, FileOps, Filesystem, Inode, InodeId, Stat, DT_DIR, DT_LNK, DT_REG, MS_NODEV,
    MS_NOEXEC, MS_NOSUID, MS_RDONLY, S_IFDIR, S_IFLNK, S_IFREG,
};

pub const PROCFS_ID: u32 = 3;
const ROOT_INO: u64 = 1;
const SELF_INO: u64 = 2;
const VERSION_INO: u64 = 3;
const MEMINFO_INO: u64 = 4;
const UPTIME_INO: u64 = 5;
const CPUINFO_INO: u64 = 6;
const MOUNTS_INO: u64 = 7;

fn caller_pid_and_sec() -> (u32, SecurityContext) {
    let task = sched::current_task();
    let g = task.lock();
    (g.pid, g.sec.clone())
}

fn sanitize_comm(comm: &[u8; 16]) -> String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    let mut clean = [0u8; 16];
    let n = sanitize_ascii_into(&comm[..end], &mut clean);
    core::str::from_utf8(&clean[..n])
        .unwrap_or("?")
        .to_string()
}

fn state_char_and_label(state: crate::proc::task::TaskState) -> (char, &'static str) {
    match state.proc_stat_char() {
        'R' => ('R', "R (running)"),
        'T' => ('T', "T (stopped)"),
        'Z' => ('Z', "Z (zombie)"),
        _ => ('S', "S (sleeping)"),
    }
}

struct StaticProcFile {
    ino: u64,
    data: Vec<u8>,
}

impl FileOps for StaticProcFile {
    fn read(&self, offset: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        if offset >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - offset).min(buf.len());
        buf[..n].copy_from_slice(&self.data[offset..offset + n]);
        Ok(n)
    }

    fn write(&self, _offset: usize, _buf: &[u8], _flags: u32) -> KResult<usize> {
        Err(EROFS)
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: self.ino,
            mode: S_IFREG | 0o444,
            nlink: 1,
            size: self.data.len() as i64,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(InodeId {
            dev: PROCFS_ID,
            ino: self.ino,
        })
    }
}

enum GlobalKind {
    Version,
    Meminfo,
    Uptime,
    Cpuinfo,
    Mounts,
}

impl GlobalKind {
    fn ino(&self) -> u64 {
        match self {
            Self::Version => VERSION_INO,
            Self::Meminfo => MEMINFO_INO,
            Self::Uptime => UPTIME_INO,
            Self::Cpuinfo => CPUINFO_INO,
            Self::Mounts => MOUNTS_INO,
        }
    }

    fn render(&self) -> String {
        match self {
            Self::Version => String::from(
                "Linux version 6.6.0-kcos (kcos-kernel 0.1.0) (aarch64-unknown-none) #1 SMP PREEMPT\n",
            ),
            Self::Meminfo => {
                let (total, free) = crate::mm::frame::stats();
                let total_kb = total / 1024;
                let free_kb = free / 1024;
                format!(
                    "MemTotal:       {:8} kB\n\
                     MemFree:        {:8} kB\n\
                     MemAvailable:   {:8} kB\n\
                     Buffers:               0 kB\n\
                     Cached:                0 kB\n\
                     SwapTotal:             0 kB\n\
                     SwapFree:              0 kB\n",
                    total_kb, free_kb, free_kb
                )
            }
            Self::Uptime => {
                let (sec, cs) = crate::arch::timer::uptime_secs_and_centis();
                format!("{}.{:02} {}.{:02}\n", sec, cs, sec, cs)
            }
            Self::Cpuinfo => String::from(
                "processor\t: 0\n\
                 BogoMIPS\t: 125.00\n\
                 Features\t: fp asimd evtstrm crc32 cpuid\n\
                 CPU implementer\t: 0x41\n\
                 CPU architecture: 8\n\
                 CPU variant\t: 0x0\n\
                 CPU part\t: 0xd08\n\
                 CPU revision\t: 0x3\n\n",
            ),
            Self::Mounts => {
                use core::fmt::Write as _;
                let mounts = path::list_mounts();
                let mut s = String::with_capacity(mounts.len() * 64);
                for (src, target, fstype, opts) in mounts {
                    let _ = writeln!(s, "{} {} {} {} 0 0", src, target, fstype, opts);
                }
                s
            }
        }
    }
}

struct ProcGlobalInode {
    kind: GlobalKind,
}

impl Inode for ProcGlobalInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: PROCFS_ID,
            ino: self.kind.ino(),
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: self.kind.ino(),
            mode: S_IFREG | 0o444,
            nlink: 1,
            size: 0,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        Ok(Arc::new(StaticProcFile {
            ino: self.kind.ino(),
            data: self.kind.render().into_bytes(),
        }))
    }
}

#[inline]
fn decimal_digits_u32(mut n: u32) -> i64 {
    let mut digits = 1i64;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

struct ProcSelfSymlink;

impl Inode for ProcSelfSymlink {
    fn id(&self) -> InodeId {
        InodeId {
            dev: PROCFS_ID,
            ino: SELF_INO,
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: SELF_INO,
            mode: S_IFLNK | 0o777,
            nlink: 1,
            size: decimal_digits_u32(sched::current_pid()),
            blksize: 4096,
            ..Default::default()
        })
    }

    fn readlink(&self) -> KResult<String> {
        Ok(format!("{}", sched::current_pid()))
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        Err(EINVAL)
    }
}

#[derive(Copy, Clone)]
enum PidFileKind {
    Stat,
    Cmdline,
    Comm,
    Status,
    Maps,
    Mem,
    Environ,
}

impl PidFileKind {
    fn ino_offset(self) -> u64 {
        match self {
            Self::Stat => 1,
            Self::Cmdline => 2,
            Self::Comm => 3,
            Self::Status => 4,
            Self::Maps => 5,
            Self::Mem => 6,
            Self::Environ => 7,
        }
    }
}

struct ProcPidFileInode {
    pid: u32,
    kind: PidFileKind,
}

impl ProcPidFileInode {
    fn ino(&self) -> u64 {
        0x1000 + (self.pid as u64) * 16 + self.kind.ino_offset()
    }

    fn render(&self) -> KResult<Vec<u8>> {
        use core::fmt::Write as _;

        let (caller_pid, caller_sec) = caller_pid_and_sec();
        let target_arc = sched::find_task(self.pid).ok_or(ENOENT)?;
        let is_self = caller_pid == self.pid;

        // Validate visibility and snapshot scalars/Arcs under `Task.lock()`,
        // then release `Task.lock()` BEFORE any heap allocation or formatting.
        match self.kind {
            PidFileKind::Stat => {
                let (pid, ppid, pgid, sid, comm_raw, state) = {
                    let tg = target_arc.lock();
                    if !is_self && !crate::sec::proc_visible(&caller_sec, &tg.sec) {
                        return Err(ENOENT);
                    }
                    (tg.pid, tg.ppid, tg.pgid, tg.sid, tg.comm, tg.state)
                };
                let comm = sanitize_comm(&comm_raw);
                let (st_ch, _) = state_char_and_label(state);
                let mut s = String::with_capacity(96);
                let _ = write!(
                    s,
                    "{} ({}) {} {} {} {} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n",
                    pid, comm, st_ch, ppid, pgid, sid
                );
                Ok(s.into_bytes())
            }
            PidFileKind::Comm => {
                let comm_raw = {
                    let tg = target_arc.lock();
                    if !is_self && !crate::sec::proc_visible(&caller_sec, &tg.sec) {
                        return Err(ENOENT);
                    }
                    tg.comm
                };
                let mut comm = sanitize_comm(&comm_raw);
                comm.push('\n');
                Ok(comm.into_bytes())
            }
            PidFileKind::Cmdline => {
                let cmdline = {
                    let tg = target_arc.lock();
                    if !is_self && !crate::sec::proc_visible(&caller_sec, &tg.sec) {
                        return Err(ENOENT);
                    }
                    let can_inspect =
                        is_self || crate::sec::proc_can_inspect_mem(&caller_sec, &tg.sec);
                    if !is_self && !tg.sec.dumpable && !can_inspect {
                        return Err(EACCES);
                    }
                    tg.cmdline.clone()
                };
                let mut bytes = cmdline.into_bytes();
                if !bytes.is_empty() && *bytes.last().unwrap() != 0 {
                    bytes.push(0);
                }
                Ok(bytes)
            }
            PidFileKind::Status => {
                let (pid, ppid, comm_raw, state, sec, mm_arc) = {
                    let tg = target_arc.lock();
                    if !is_self && !crate::sec::proc_visible(&caller_sec, &tg.sec) {
                        return Err(ENOENT);
                    }
                    (
                        tg.pid,
                        tg.ppid,
                        tg.comm,
                        tg.state,
                        tg.sec.clone(),
                        Arc::clone(&tg.mm),
                    )
                };
                let rss_kb = mm_arc.lock().vm_rss_bytes() / 1024;
                let comm = sanitize_comm(&comm_raw);
                let (_, st_lbl) = state_char_and_label(state);
                let mut s = String::with_capacity(384);
                let _ = write!(
                    s,
                    "Name:\t{}\n\
                     State:\t{}\n\
                     Pid:\t{}\n\
                     PPid:\t{}\n\
                     Uid:\t{}\t{}\t{}\t{}\n\
                     Gid:\t{}\t{}\t{}\t{}\n\
                     VmRSS:\t{} kB\n\
                     NoNewPrivs:\t{}\n\
                     Seccomp:\t{}\n\
                     CapInh:\t{:016x}\n\
                     CapPrm:\t{:016x}\n\
                     CapEff:\t{:016x}\n\
                     CapBnd:\t{:016x}\n\
                     CapAmb:\t{:016x}\n\
                     Landlock:\t{}\n",
                    comm,
                    st_lbl,
                    pid,
                    ppid,
                    sec.uid,
                    sec.euid,
                    sec.suid,
                    sec.euid,
                    sec.gid,
                    sec.egid,
                    sec.sgid,
                    sec.egid,
                    rss_kb,
                    if sec.no_new_privs { 1 } else { 0 },
                    sec.seccomp.mode(),
                    sec.caps.inheritable,
                    sec.caps.permitted,
                    sec.caps.effective,
                    sec.caps.bounding,
                    sec.caps.ambient,
                    sec.landlock.layer_count(),
                );
                Ok(s.into_bytes())
            }
            PidFileKind::Maps => {
                let mm_arc = {
                    let tg = target_arc.lock();
                    if !is_self && !crate::sec::proc_visible(&caller_sec, &tg.sec) {
                        return Err(ENOENT);
                    }
                    let can_inspect =
                        is_self || crate::sec::proc_can_inspect_mem(&caller_sec, &tg.sec);
                    if !can_inspect {
                        return Err(EACCES);
                    }
                    Arc::clone(&tg.mm)
                };
                // Snapshot VMA descriptors without formatting under `mm.lock()`.
                let mut stack_snap = [(0u64, 0u64, 0u32, false, false); 32];
                let mut stack_len = 0usize;
                let mut heap_snap: Option<Vec<(u64, u64, u32, bool, bool)>> = None;
                {
                    let mm = mm_arc.lock();
                    if mm.vmas.len() <= stack_snap.len() {
                        for v in &mm.vmas {
                            if v.start >= USER_END || v.end > USER_END {
                                continue;
                            }
                            stack_snap[stack_len] =
                                (v.start, v.end, v.prot, v.is_stack, v.is_device);
                            stack_len += 1;
                        }
                    } else {
                        let mut vec = Vec::with_capacity(mm.vmas.len());
                        for v in &mm.vmas {
                            if v.start >= USER_END || v.end > USER_END {
                                continue;
                            }
                            vec.push((v.start, v.end, v.prot, v.is_stack, v.is_device));
                        }
                        heap_snap = Some(vec);
                    }
                }
                let slice = match heap_snap.as_deref() {
                    Some(s) => s,
                    None => &stack_snap[..stack_len],
                };
                let mut out = String::with_capacity(slice.len() * 64);
                for &(start, end, prot, is_stack, is_device) in slice {
                    let r = if (prot & PROT_READ) != 0 { 'r' } else { '-' };
                    let w = if (prot & PROT_WRITE) != 0 { 'w' } else { '-' };
                    let x = if (prot & PROT_EXEC) != 0 { 'x' } else { '-' };
                    let label = if is_stack {
                        " [stack]"
                    } else if is_device {
                        " [device]"
                    } else {
                        ""
                    };
                    let _ = write!(
                        out,
                        "{:012x}-{:012x} {}{}{}p 00000000 00:00 0{}\n",
                        start, end, r, w, x, label
                    );
                }
                Ok(out.into_bytes())
            }
            PidFileKind::Mem => {
                let tg = target_arc.lock();
                if !is_self && !crate::sec::proc_visible(&caller_sec, &tg.sec) {
                    return Err(ENOENT);
                }
                Err(EACCES)
            }
            PidFileKind::Environ => {
                let tg = target_arc.lock();
                if !is_self && !crate::sec::proc_visible(&caller_sec, &tg.sec) {
                    return Err(ENOENT);
                }
                let can_inspect =
                    is_self || crate::sec::proc_can_inspect_mem(&caller_sec, &tg.sec);
                if !can_inspect {
                    return Err(EACCES);
                }
                Ok(Vec::new())
            }
        }
    }
}

fn check_pid_visible(pid: u32) -> KResult<(u32, u32)> {
    let (caller_pid, caller_sec) = caller_pid_and_sec();
    let t = sched::find_task(pid).ok_or(ENOENT)?;
    let g = t.lock();
    if caller_pid != pid && !crate::sec::proc_visible(&caller_sec, &g.sec) {
        return Err(ENOENT);
    }
    Ok((g.sec.uid, g.sec.gid))
}

impl Inode for ProcPidFileInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: PROCFS_ID,
            ino: self.ino(),
        }
    }

    fn stat(&self) -> KResult<Stat> {
        let (uid, gid) = check_pid_visible(self.pid)?;
        let mode = match self.kind {
            PidFileKind::Mem | PidFileKind::Environ => S_IFREG | 0o400,
            _ => S_IFREG | 0o444,
        };
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: self.ino(),
            mode,
            nlink: 1,
            uid,
            gid,
            size: 0,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        let data = self.render()?;
        Ok(Arc::new(StaticProcFile {
            ino: self.ino(),
            data,
        }))
    }
}

struct ProcPidDirInode {
    pid: u32,
}

impl ProcPidDirInode {
    fn ino(&self) -> u64 {
        0x1000 + (self.pid as u64) * 16
    }
}

impl Inode for ProcPidDirInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: PROCFS_ID,
            ino: self.ino(),
        }
    }

    fn stat(&self) -> KResult<Stat> {
        let (uid, gid) = check_pid_visible(self.pid)?;
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: self.ino(),
            mode: S_IFDIR | 0o555,
            nlink: 2,
            uid,
            gid,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        let _ = check_pid_visible(self.pid)?;
        if name == "attr" {
            return Ok(Arc::new(ProcPidAttrDirInode { pid: self.pid }));
        }
        let kind = match name {
            "stat" => PidFileKind::Stat,
            "cmdline" => PidFileKind::Cmdline,
            "comm" => PidFileKind::Comm,
            "status" => PidFileKind::Status,
            "maps" => PidFileKind::Maps,
            "mem" => PidFileKind::Mem,
            "environ" => PidFileKind::Environ,
            _ => return Err(ENOENT),
        };
        Ok(Arc::new(ProcPidFileInode {
            pid: self.pid,
            kind,
        }))
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        let _ = check_pid_visible(self.pid)?;
        Ok(Arc::new(ProcDirFile {
            ino: self.ino(),
            pid: Some(self.pid),
        }))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let _ = check_pid_visible(self.pid)?;
        let base = self.ino();
        Ok(alloc::vec![
            DirEntry { ino: base, dtype: DT_DIR, name: String::from(".") },
            DirEntry { ino: ROOT_INO, dtype: DT_DIR, name: String::from("..") },
            DirEntry { ino: base + 1, dtype: DT_REG, name: String::from("stat") },
            DirEntry { ino: base + 2, dtype: DT_REG, name: String::from("cmdline") },
            DirEntry { ino: base + 3, dtype: DT_REG, name: String::from("comm") },
            DirEntry { ino: base + 4, dtype: DT_REG, name: String::from("status") },
            DirEntry { ino: base + 5, dtype: DT_REG, name: String::from("maps") },
            DirEntry { ino: base + 6, dtype: DT_REG, name: String::from("mem") },
            DirEntry { ino: base + 7, dtype: DT_REG, name: String::from("environ") },
            DirEntry { ino: base + 8, dtype: DT_DIR, name: String::from("attr") },
        ])
    }
}

struct ProcPidAttrDirInode {
    pid: u32,
}

impl ProcPidAttrDirInode {
    fn ino(&self) -> u64 {
        0x1000 + (self.pid as u64) * 16 + 8
    }
}

impl Inode for ProcPidAttrDirInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: PROCFS_ID,
            ino: self.ino(),
        }
    }

    fn stat(&self) -> KResult<Stat> {
        let (uid, gid) = check_pid_visible(self.pid)?;
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: self.ino(),
            mode: S_IFDIR | 0o555,
            nlink: 2,
            uid,
            gid,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        let _ = check_pid_visible(self.pid)?;
        if name == "current" {
            Ok(Arc::new(ProcPidAttrCurrentInode { pid: self.pid }))
        } else {
            Err(ENOENT)
        }
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        let _ = check_pid_visible(self.pid)?;
        Ok(Arc::new(ProcAttrDirFile { pid: self.pid }))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let _ = check_pid_visible(self.pid)?;
        let base = self.ino();
        Ok(alloc::vec![
            DirEntry { ino: base, dtype: DT_DIR, name: String::from(".") },
            DirEntry { ino: base - 8, dtype: DT_DIR, name: String::from("..") },
            DirEntry { ino: base + 1, dtype: DT_REG, name: String::from("current") },
        ])
    }
}

struct ProcAttrDirFile {
    pid: u32,
}

impl FileOps for ProcAttrDirFile {
    fn read(&self, _off: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Err(EISDIR)
    }
    fn stat(&self) -> KResult<Stat> {
        ProcPidAttrDirInode { pid: self.pid }.stat()
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        ProcPidAttrDirInode { pid: self.pid }.readdir()
    }
    fn inode_id(&self) -> Option<InodeId> {
        Some(ProcPidAttrDirInode { pid: self.pid }.id())
    }
}

struct ProcPidAttrCurrentInode {
    pid: u32,
}

impl ProcPidAttrCurrentInode {
    fn ino(&self) -> u64 {
        0x1000 + (self.pid as u64) * 16 + 9
    }
}

impl Inode for ProcPidAttrCurrentInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: PROCFS_ID,
            ino: self.ino(),
        }
    }

    fn stat(&self) -> KResult<Stat> {
        let (uid, gid) = check_pid_visible(self.pid)?;
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: self.ino(),
            mode: S_IFREG | 0o444,
            nlink: 1,
            uid,
            gid,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        let (caller_pid, caller_sec) = caller_pid_and_sec();
        let task = sched::find_task(self.pid).ok_or(ENOENT)?;
        let sec_snap = {
            let g = task.lock();
            if caller_pid != self.pid && !crate::sec::proc_visible(&caller_sec, &g.sec) {
                return Err(ENOENT);
            }
            g.sec.clone()
        };
        let data = crate::sec::lsm::render_proc_attr_current(&sec_snap).into_bytes();
        Ok(Arc::new(StaticProcFile {
            ino: self.ino(),
            data,
        }))
    }
}

struct ProcRootInode;

impl Inode for ProcRootInode {
    fn id(&self) -> InodeId {
        InodeId {
            dev: PROCFS_ID,
            ino: ROOT_INO,
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            dev: PROCFS_ID as u64,
            ino: ROOT_INO,
            mode: S_IFDIR | 0o555,
            nlink: 2,
            blksize: 4096,
            ..Default::default()
        })
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        match name {
            "self" => return Ok(Arc::new(ProcSelfSymlink)),
            "version" => return Ok(Arc::new(ProcGlobalInode { kind: GlobalKind::Version })),
            "meminfo" => return Ok(Arc::new(ProcGlobalInode { kind: GlobalKind::Meminfo })),
            "uptime" => return Ok(Arc::new(ProcGlobalInode { kind: GlobalKind::Uptime })),
            "cpuinfo" => return Ok(Arc::new(ProcGlobalInode { kind: GlobalKind::Cpuinfo })),
            "mounts" => return Ok(Arc::new(ProcGlobalInode { kind: GlobalKind::Mounts })),
            _ => {}
        }
        let pid: u32 = name.parse().map_err(|_| ENOENT)?;
        let (caller_pid, caller_sec) = caller_pid_and_sec();
        let t = sched::find_task(pid).ok_or(ENOENT)?;
        let visible = {
            let g = t.lock();
            caller_pid == pid || crate::sec::proc_visible(&caller_sec, &g.sec)
        };
        if !visible {
            return Err(ENOENT);
        }
        Ok(Arc::new(ProcPidDirInode { pid }))
    }

    fn open(&self, _flags: u32) -> KResult<Arc<dyn FileOps>> {
        Ok(Arc::new(ProcDirFile {
            ino: ROOT_INO,
            pid: None,
        }))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let (caller_pid, caller_sec) = caller_pid_and_sec();
        let mut visible_pids = Vec::with_capacity(sched::task_count());
        sched::for_each_task(|task| {
            if task.pid == caller_pid || crate::sec::proc_visible(&caller_sec, &task.sec) {
                visible_pids.push(task.pid);
            }
        });

        let mut out = Vec::with_capacity(8 + visible_pids.len());
        out.push(DirEntry { ino: ROOT_INO, dtype: DT_DIR, name: String::from(".") });
        out.push(DirEntry { ino: ROOT_INO, dtype: DT_DIR, name: String::from("..") });
        out.push(DirEntry { ino: SELF_INO, dtype: DT_LNK, name: String::from("self") });
        out.push(DirEntry { ino: VERSION_INO, dtype: DT_REG, name: String::from("version") });
        out.push(DirEntry { ino: MEMINFO_INO, dtype: DT_REG, name: String::from("meminfo") });
        out.push(DirEntry { ino: UPTIME_INO, dtype: DT_REG, name: String::from("uptime") });
        out.push(DirEntry { ino: CPUINFO_INO, dtype: DT_REG, name: String::from("cpuinfo") });
        out.push(DirEntry { ino: MOUNTS_INO, dtype: DT_REG, name: String::from("mounts") });

        for pid in visible_pids {
            out.push(DirEntry {
                ino: 0x1000 + (pid as u64) * 16,
                dtype: DT_DIR,
                name: format!("{}", pid),
            });
        }
        Ok(out)
    }
}

struct ProcDirFile {
    ino: u64,
    pid: Option<u32>,
}

impl FileOps for ProcDirFile {
    fn read(&self, _off: usize, _buf: &mut [u8], _flags: u32) -> KResult<usize> {
        Err(EISDIR)
    }

    fn stat(&self) -> KResult<Stat> {
        match self.pid {
            Some(pid) => ProcPidDirInode { pid }.stat(),
            None => ProcRootInode.stat(),
        }
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        match self.pid {
            Some(pid) => ProcPidDirInode { pid }.readdir(),
            None => ProcRootInode.readdir(),
        }
    }

    fn inode_id(&self) -> Option<InodeId> {
        Some(InodeId {
            dev: PROCFS_ID,
            ino: self.ino,
        })
    }
}

pub struct ProcFs;

impl ProcFs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

impl Filesystem for ProcFs {
    fn name(&self) -> &'static str {
        "proc"
    }

    fn fs_id(&self) -> u32 {
        PROCFS_ID
    }

    fn mount_flags(&self) -> u32 {
        MS_RDONLY | MS_NOSUID | MS_NOEXEC | MS_NODEV
    }

    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(ProcRootInode)
    }
}
