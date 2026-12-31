//! Linux ABI v3 64-bit capability bitmasks and drop-only enforcement.
//! Zero external crates (`core` only).

use crate::errno::{KResult, EINVAL, EPERM};

/// `_LINUX_CAPABILITY_VERSION_3` (two 32-bit words = 64 capability bits).
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
/// Older v1/v2 versions (accepted only for version probing in `capget`).
pub const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
pub const LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;

// Canonical Linux capability numbers.
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_LINUX_IMMUTABLE: u32 = 9;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_BROADCAST: u32 = 11;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_IPC_LOCK: u32 = 14;
pub const CAP_IPC_OWNER: u32 = 15;
pub const CAP_SYS_MODULE: u32 = 16;
pub const CAP_SYS_RAWIO: u32 = 17;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_PACCT: u32 = 20;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_BOOT: u32 = 22;
pub const CAP_SYS_NICE: u32 = 23;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_SYS_TIME: u32 = 25;
pub const CAP_SYS_TTY_CONFIG: u32 = 26;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_LEASE: u32 = 28;
pub const CAP_AUDIT_WRITE: u32 = 29;
pub const CAP_AUDIT_CONTROL: u32 = 30;
pub const CAP_SETFCAP: u32 = 31;
pub const CAP_MAC_OVERRIDE: u32 = 32;
pub const CAP_MAC_ADMIN: u32 = 33;
pub const CAP_SYSLOG: u32 = 34;
pub const CAP_WAKE_ALARM: u32 = 35;
pub const CAP_BLOCK_SUSPEND: u32 = 36;
pub const CAP_AUDIT_READ: u32 = 37;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;
pub const CAP_CHECKPOINT_RESTORE: u32 = 40;

pub const CAP_LAST_CAP: u32 = CAP_CHECKPOINT_RESTORE;
pub const CAP_VALID_MASK: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

// `prctl(PR_CAP_AMBIENT, ...)` sub-operations.
pub const PR_CAP_AMBIENT_IS_SET: u64 = 1;
pub const PR_CAP_AMBIENT_RAISE: u64 = 2;
pub const PR_CAP_AMBIENT_LOWER: u64 = 3;
pub const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

/// Linux `__user_cap_header_struct`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}

/// Linux `__user_cap_data_struct` (two of these make up ABI v3).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

/// Per-task capability sets.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapSet {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
}

impl CapSet {
    /// Initial capability set for PID 1 (root).
    pub const fn full_root() -> Self {
        Self {
            effective: CAP_VALID_MASK,
            permitted: CAP_VALID_MASK,
            inheritable: 0,
            bounding: CAP_VALID_MASK,
            ambient: 0,
        }
    }

    /// Empty capability set (no privileges).
    pub const fn empty() -> Self {
        Self {
            effective: 0,
            permitted: 0,
            inheritable: 0,
            bounding: 0,
            ambient: 0,
        }
    }

    #[inline]
    pub const fn has(&self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && (self.effective & (1u64 << cap)) != 0
    }

    #[inline]
    pub const fn has_permitted(&self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && (self.permitted & (1u64 << cap)) != 0
    }

    /// Drop effective/permitted/ambient capabilities (e.g. when dropping from root to non-root).
    pub fn clear_active(&mut self) {
        self.effective = 0;
        self.permitted = 0;
        self.ambient = 0;
    }

    /// Read a capability bit in the bounding set (`PR_CAPBSET_READ`).
    pub fn read_bounding(&self, cap: u64) -> KResult<u64> {
        if cap > CAP_LAST_CAP as u64 {
            return Err(EINVAL);
        }
        Ok((self.bounding >> cap) & 1)
    }

    /// Permanently drop a capability from the bounding set (`PR_CAPBSET_DROP`).
    /// Requires `CAP_SETPCAP`.
    pub fn drop_bounding(&mut self, cap: u64) -> KResult<()> {
        if !self.has(CAP_SETPCAP) {
            return Err(EPERM);
        }
        if cap > CAP_LAST_CAP as u64 {
            return Err(EINVAL);
        }
        self.bounding &= !(1u64 << cap);
        Ok(())
    }

    /// Handle `prctl(PR_CAP_AMBIENT, subop, cap, 0, 0)`.
    pub fn ambient_op(&mut self, subop: u64, cap: u64, no_new_privs: bool) -> KResult<u64> {
        match subop {
            PR_CAP_AMBIENT_CLEAR_ALL => {
                if cap != 0 {
                    return Err(EINVAL);
                }
                self.ambient = 0;
                Ok(0)
            }
            PR_CAP_AMBIENT_IS_SET => {
                if cap > CAP_LAST_CAP as u64 {
                    return Err(EINVAL);
                }
                Ok((self.ambient >> cap) & 1)
            }
            PR_CAP_AMBIENT_LOWER => {
                if cap > CAP_LAST_CAP as u64 {
                    return Err(EINVAL);
                }
                self.ambient &= !(1u64 << cap);
                Ok(0)
            }
            PR_CAP_AMBIENT_RAISE => {
                if cap > CAP_LAST_CAP as u64 {
                    return Err(EINVAL);
                }
                let bit = 1u64 << cap;
                if no_new_privs || (self.permitted & bit) == 0 || (self.inheritable & bit) == 0 {
                    return Err(EPERM);
                }
                self.ambient |= bit;
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }

    /// Serialize to Linux ABI v3 `[CapUserData; 2]`.
    pub const fn to_user_v3(&self) -> [CapUserData; 2] {
        [
            CapUserData {
                effective: self.effective as u32,
                permitted: self.permitted as u32,
                inheritable: self.inheritable as u32,
            },
            CapUserData {
                effective: (self.effective >> 32) as u32,
                permitted: (self.permitted >> 32) as u32,
                inheritable: (self.inheritable >> 32) as u32,
            },
        ]
    }

    /// Apply drop-only `capset(2)` with Linux ABI v3 semantics.
    pub fn apply_capset_v3(&mut self, data: &[CapUserData; 2]) -> KResult<()> {
        let new_eff = ((data[0].effective as u64) | ((data[1].effective as u64) << 32))
            & CAP_VALID_MASK;
        let new_perm = ((data[0].permitted as u64) | ((data[1].permitted as u64) << 32))
            & CAP_VALID_MASK;
        let new_inh = ((data[0].inheritable as u64) | ((data[1].inheritable as u64) << 32))
            & CAP_VALID_MASK;

        // Permitted set is strictly drop-only.
        if (new_perm & !self.permitted) != 0 {
            return Err(EPERM);
        }
        // Effective set must be a subset of the new permitted set.
        if (new_eff & !new_perm) != 0 {
            return Err(EPERM);
        }
        // Inheritable set cannot add bits outside permitted (or bounding with CAP_SETPCAP).
        let max_inh = if self.has(CAP_SETPCAP) {
            self.inheritable | self.permitted | self.bounding
        } else {
            self.inheritable | self.permitted
        };
        if (new_inh & !max_inh) != 0 {
            return Err(EPERM);
        }

        self.effective = new_eff;
        self.permitted = new_perm;
        self.inheritable = new_inh;
        // Linux invariant: ambient is always a subset of (permitted & inheritable).
        self.ambient &= self.permitted & self.inheritable;
        Ok(())
    }

    /// Recalculate capability sets across `execve(2)`.
    /// Respects `no_new_privs` and `bounding` so dropped privileges can never return.
    pub fn on_execve(&mut self, uid: u32, euid: u32, no_new_privs: bool) {
        if uid == 0 || euid == 0 {
            let mut new_perm = self.bounding & CAP_VALID_MASK;
            if no_new_privs {
                new_perm &= self.permitted;
            }
            self.permitted = new_perm;
            self.effective = if euid == 0 { new_perm } else { 0 };
            self.ambient &= self.permitted & self.inheritable;
        } else {
            self.ambient &= self.permitted & self.inheritable;
            self.permitted = self.ambient;
            self.effective = self.ambient;
        }
    }
}
