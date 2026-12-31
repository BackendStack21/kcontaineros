//! Linux-compatible Seccomp syscall filter with bounded classic-BPF (cBPF) VM.
//!
//! Supports `SECCOMP_SET_MODE_STRICT` (0), `SECCOMP_SET_MODE_FILTER` (1), and
//! `SECCOMP_GET_ACTION_AVAIL` (2). Stacked filters are evaluated newest-to-oldest
//! and the most restrictive action wins. Forward-only jump verification ensures
//! guaranteed termination with zero loop risk.
//!
//! Runs unmodified `kcontaineros` `src/lock.rs` cBPF programs natively.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::errno::{Errno, KResult, EINVAL, EPERM};
use crate::sec::SecurityContext;
use crate::syscall::nr;

// `seccomp(2)` operations.
pub const SECCOMP_SET_MODE_STRICT: u32 = 0;
pub const SECCOMP_SET_MODE_FILTER: u32 = 1;
pub const SECCOMP_GET_ACTION_AVAIL: u32 = 2;

// `seccomp(2)` filter flags.
pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1 << 0;
pub const SECCOMP_FILTER_FLAG_LOG: u32 = 1 << 1;
pub const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u32 = 1 << 2;
const SECCOMP_VALID_FLAGS: u32 =
    SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG | SECCOMP_FILTER_FLAG_SPEC_ALLOW;

// Seccomp return actions.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

/// Linux AArch64 `AUDIT_ARCH_AARCH64`.
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

/// Hard bounds to keep filter validation and evaluation O(1) bounded.
pub const MAX_BPF_INSNS: usize = 512;
pub const MAX_STACKED_FILTERS: usize = 8;

/// Classic BPF instruction (`struct sock_filter`, 8 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Linux `struct sock_fprog` on 64-bit AArch64.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct SockFprog {
    pub len: u16,
    pub _pad: [u8; 6],
    pub filter: u64,
}

/// Linux `struct seccomp_data` (64 bytes, little-endian).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    /// Read a 32-bit little-endian word at 4-byte-aligned offset `off < 64`.
    #[inline]
    fn load_u32(&self, off: u32) -> u32 {
        match off {
            0 => self.nr as u32,
            4 => self.arch,
            8 => self.instruction_pointer as u32,
            12 => (self.instruction_pointer >> 32) as u32,
            16..=60 => {
                let rel = (off - 16) as usize;
                let idx = rel / 8;
                let val = self.args[idx];
                if rel % 8 == 0 {
                    val as u32
                } else {
                    (val >> 32) as u32
                }
            }
            _ => 0,
        }
    }
}

// Classic BPF opcode constants.
const BPF_LD_IMM: u16 = 0x00;
const BPF_LDX_IMM: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_STX: u16 = 0x03;
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_LD_MEM: u16 = 0x60;
const BPF_LDX_MEM: u16 = 0x61;
const BPF_LD_W_LEN: u16 = 0x80;
const BPF_LDX_W_LEN: u16 = 0x81;

const BPF_ALU_ADD_K: u16 = 0x04;
const BPF_ALU_SUB_K: u16 = 0x14;
const BPF_ALU_MUL_K: u16 = 0x24;
const BPF_ALU_DIV_K: u16 = 0x34;
const BPF_ALU_OR_K: u16 = 0x44;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_ALU_LSH_K: u16 = 0x64;
const BPF_ALU_RSH_K: u16 = 0x74;
const BPF_ALU_NEG: u16 = 0x84;
const BPF_ALU_MOD_K: u16 = 0x94;
const BPF_ALU_XOR_K: u16 = 0xa4;

const BPF_ALU_ADD_X: u16 = 0x0c;
const BPF_ALU_SUB_X: u16 = 0x1c;
const BPF_ALU_MUL_X: u16 = 0x2c;
const BPF_ALU_DIV_X: u16 = 0x3c;
const BPF_ALU_OR_X: u16 = 0x4c;
const BPF_ALU_AND_X: u16 = 0x5c;
const BPF_ALU_LSH_X: u16 = 0x6c;
const BPF_ALU_RSH_X: u16 = 0x7c;
const BPF_ALU_MOD_X: u16 = 0x9c;
const BPF_ALU_XOR_X: u16 = 0xac;

const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGT_K: u16 = 0x25;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_JMP_JEQ_X: u16 = 0x1d;
const BPF_JMP_JGT_X: u16 = 0x2d;
const BPF_JMP_JGE_X: u16 = 0x3d;
const BPF_JMP_JSET_X: u16 = 0x4d;

const BPF_RET_K: u16 = 0x06;
const BPF_RET_A: u16 = 0x16;

const BPF_MISC_TAX: u16 = 0x07;
const BPF_MISC_TXA: u16 = 0x87;

/// Outcome of seccomp evaluation before syscall dispatch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SeccompDecision {
    Allow,
    Errno(Errno),
    Kill,
}

/// Per-task seccomp state (strictly monotonic, inherited across `fork` and `execve`).
/// Uses `Option<Arc<Vec<...>>>` so `SecurityContext::clone()` is zero-allocation.
#[derive(Clone, Debug, Default)]
pub struct SeccompState {
    /// 0 = disabled, 1 = strict, 2 = filter (matches `/proc/<pid>/status` `Seccomp:`).
    mode: u8,
    filters: Option<Arc<Vec<Arc<[SockFilter]>>>>,
}

impl SeccompState {
    pub const fn new() -> Self {
        Self {
            mode: 0,
            filters: None,
        }
    }

    #[inline]
    pub fn mode(&self) -> u8 {
        self.mode
    }

    #[inline]
    pub fn filter_count(&self) -> usize {
        self.filters.as_ref().map_or(0, |v| v.len())
    }

    /// Enter `SECCOMP_SET_MODE_STRICT` (monotonic; cannot switch from filter mode).
    pub fn set_strict(&mut self) -> KResult<()> {
        if self.mode == 2 {
            return Err(EINVAL);
        }
        self.mode = 1;
        Ok(())
    }

    /// Append a pre-validated, pre-wrapped classic-BPF filter onto this task.
    pub fn push_compiled_filter(&mut self, prog: Arc<[SockFilter]>, flags: u32) -> KResult<()> {
        validate_flags(flags)?;
        if self.mode == 1 {
            return Err(EINVAL);
        }
        if self.filter_count() >= MAX_STACKED_FILTERS {
            return Err(EPERM);
        }
        let vec = Arc::make_mut(self.filters.get_or_insert_with(|| Arc::new(Vec::new())));
        vec.push(prog);
        self.mode = 2;
        Ok(())
    }

    /// Validate and append a classic-BPF filter program onto this task.
    pub fn add_filter(&mut self, insns: Vec<SockFilter>, flags: u32) -> KResult<()> {
        let prog = compile_filter(insns, flags)?;
        self.push_compiled_filter(prog, flags)
    }
}

/// Validate `seccomp(SECCOMP_SET_MODE_FILTER)` flags.
#[inline]
pub fn validate_flags(flags: u32) -> KResult<()> {
    if (flags & !SECCOMP_VALID_FLAGS) != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

/// Validate and wrap a classic-BPF filter into an immutable `Arc<[SockFilter]>`
/// outside `Task.lock()`.
pub fn compile_filter(insns: Vec<SockFilter>, flags: u32) -> KResult<Arc<[SockFilter]>> {
    validate_flags(flags)?;
    validate_program(&insns)?;
    Ok(Arc::from(insns.as_slice()))
}

/// Check whether an action is supported by `SECCOMP_GET_ACTION_AVAIL`.
pub fn is_action_available(action: u32) -> bool {
    matches!(
        action,
        SECCOMP_RET_KILL_PROCESS
            | SECCOMP_RET_KILL_THREAD
            | SECCOMP_RET_TRAP
            | SECCOMP_RET_ERRNO
            | SECCOMP_RET_LOG
            | SECCOMP_RET_ALLOW
    )
}

/// Validate a cBPF seccomp program: bounded length, safe opcodes, valid offsets,
/// forward-only jumps (DAG), and guaranteed `BPF_RET` termination.
pub fn validate_program(insns: &[SockFilter]) -> KResult<()> {
    let len = insns.len();
    if len == 0 || len > MAX_BPF_INSNS {
        return Err(EINVAL);
    }
    // Last instruction must be a return so control cannot fall off the end.
    match insns[len - 1].code {
        BPF_RET_K | BPF_RET_A => {}
        _ => return Err(EINVAL),
    }

    for (i, ins) in insns.iter().enumerate() {
        match ins.code {
            BPF_LD_W_ABS => {
                // Must read an aligned 32-bit word within `struct seccomp_data` (64 bytes).
                if ins.k >= 64 || (ins.k & 3) != 0 {
                    return Err(EINVAL);
                }
            }
            BPF_LD_IMM | BPF_LDX_IMM | BPF_LD_W_LEN | BPF_LDX_W_LEN => {}
            BPF_LD_MEM | BPF_LDX_MEM | BPF_ST | BPF_STX => {
                if ins.k >= 16 {
                    return Err(EINVAL);
                }
            }
            BPF_ALU_DIV_K | BPF_ALU_MOD_K => {
                if ins.k == 0 {
                    return Err(EINVAL);
                }
            }
            BPF_ALU_LSH_K | BPF_ALU_RSH_K => {
                if ins.k >= 32 {
                    return Err(EINVAL);
                }
            }
            BPF_ALU_ADD_K
            | BPF_ALU_SUB_K
            | BPF_ALU_MUL_K
            | BPF_ALU_OR_K
            | BPF_ALU_AND_K
            | BPF_ALU_NEG
            | BPF_ALU_XOR_K
            | BPF_ALU_ADD_X
            | BPF_ALU_SUB_X
            | BPF_ALU_MUL_X
            | BPF_ALU_DIV_X
            | BPF_ALU_OR_X
            | BPF_ALU_AND_X
            | BPF_ALU_LSH_X
            | BPF_ALU_RSH_X
            | BPF_ALU_MOD_X
            | BPF_ALU_XOR_X
            | BPF_MISC_TAX
            | BPF_MISC_TXA
            | BPF_RET_K
            | BPF_RET_A => {}
            BPF_JMP_JA => {
                let target = (i + 1).checked_add(ins.k as usize).ok_or(EINVAL)?;
                if target >= len {
                    return Err(EINVAL);
                }
            }
            BPF_JMP_JEQ_K
            | BPF_JMP_JGT_K
            | BPF_JMP_JGE_K
            | BPF_JMP_JSET_K
            | BPF_JMP_JEQ_X
            | BPF_JMP_JGT_X
            | BPF_JMP_JGE_X
            | BPF_JMP_JSET_X => {
                let t_target = i + 1 + ins.jt as usize;
                let f_target = i + 1 + ins.jf as usize;
                if t_target >= len || f_target >= len {
                    return Err(EINVAL);
                }
            }
            _ => return Err(EINVAL),
        }
    }
    Ok(())
}

/// Execute a validated cBPF program over `data`. Guaranteed to terminate.
fn run_filter(prog: &[SockFilter], data: &SeccompData) -> u32 {
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem: [u32; 16] = [0; 16];
    let mut pc: usize = 0;

    while pc < prog.len() {
        let ins = prog[pc];
        pc += 1;
        match ins.code {
            BPF_LD_W_ABS => a = data.load_u32(ins.k),
            BPF_LD_IMM => a = ins.k,
            BPF_LDX_IMM => x = ins.k,
            BPF_LD_W_LEN => a = 64,
            BPF_LDX_W_LEN => x = 64,
            BPF_LD_MEM => a = mem[ins.k as usize],
            BPF_LDX_MEM => x = mem[ins.k as usize],
            BPF_ST => mem[ins.k as usize] = a,
            BPF_STX => mem[ins.k as usize] = x,
            BPF_MISC_TAX => x = a,
            BPF_MISC_TXA => a = x,

            BPF_ALU_ADD_K => a = a.wrapping_add(ins.k),
            BPF_ALU_SUB_K => a = a.wrapping_sub(ins.k),
            BPF_ALU_MUL_K => a = a.wrapping_mul(ins.k),
            BPF_ALU_DIV_K => a = a.wrapping_div(ins.k),
            BPF_ALU_MOD_K => a = a.wrapping_rem(ins.k),
            BPF_ALU_OR_K => a |= ins.k,
            BPF_ALU_AND_K => a &= ins.k,
            BPF_ALU_XOR_K => a ^= ins.k,
            BPF_ALU_LSH_K => a = a.wrapping_shl(ins.k),
            BPF_ALU_RSH_K => a = a.wrapping_shr(ins.k),
            BPF_ALU_NEG => a = a.wrapping_neg(),

            BPF_ALU_ADD_X => a = a.wrapping_add(x),
            BPF_ALU_SUB_X => a = a.wrapping_sub(x),
            BPF_ALU_MUL_X => a = a.wrapping_mul(x),
            BPF_ALU_DIV_X => {
                if x == 0 {
                    return SECCOMP_RET_KILL_THREAD;
                }
                a = a.wrapping_div(x);
            }
            BPF_ALU_MOD_X => {
                if x == 0 {
                    return SECCOMP_RET_KILL_THREAD;
                }
                a = a.wrapping_rem(x);
            }
            BPF_ALU_OR_X => a |= x,
            BPF_ALU_AND_X => a &= x,
            BPF_ALU_XOR_X => a ^= x,
            BPF_ALU_LSH_X => a = a.wrapping_shl(x & 31),
            BPF_ALU_RSH_X => a = a.wrapping_shr(x & 31),

            BPF_JMP_JA => pc += ins.k as usize,
            BPF_JMP_JEQ_K => pc += if a == ins.k { ins.jt } else { ins.jf } as usize,
            BPF_JMP_JGT_K => pc += if a > ins.k { ins.jt } else { ins.jf } as usize,
            BPF_JMP_JGE_K => pc += if a >= ins.k { ins.jt } else { ins.jf } as usize,
            BPF_JMP_JSET_K => pc += if (a & ins.k) != 0 { ins.jt } else { ins.jf } as usize,
            BPF_JMP_JEQ_X => pc += if a == x { ins.jt } else { ins.jf } as usize,
            BPF_JMP_JGT_X => pc += if a > x { ins.jt } else { ins.jf } as usize,
            BPF_JMP_JGE_X => pc += if a >= x { ins.jt } else { ins.jf } as usize,
            BPF_JMP_JSET_X => pc += if (a & x) != 0 { ins.jt } else { ins.jf } as usize,

            BPF_RET_K => return ins.k,
            BPF_RET_A => return a,
            _ => return SECCOMP_RET_KILL_PROCESS,
        }
    }
    SECCOMP_RET_KILL_PROCESS
}

/// Precedence ranking (lower = more restrictive), matching Linux seccomp semantics.
/// Note: `SECCOMP_RET_KILL_PROCESS` (0x8000_0000) is MORE restrictive than
/// `SECCOMP_RET_KILL_THREAD` (0x0000_0000) despite its higher numeric bit.
#[inline]
fn action_rank(ret: u32) -> u8 {
    match ret & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_PROCESS => 0,
        SECCOMP_RET_KILL_THREAD => 1,
        SECCOMP_RET_TRAP => 2,
        SECCOMP_RET_ERRNO => 3,
        SECCOMP_RET_TRACE => 4,
        SECCOMP_RET_LOG => 5,
        SECCOMP_RET_ALLOW => 6,
        // Unknown action fails closed.
        _ => 0,
    }
}

/// Evaluate all active seccomp rules for the current task **before** syscall dispatch.
pub fn eval(sec: &SecurityContext, nr_num: u64, args: &[u64; 6], pc: u64) -> SeccompDecision {
    match sec.seccomp.mode {
        0 => SeccompDecision::Allow,
        1 => match nr_num {
            nr::READ | nr::WRITE | nr::EXIT | nr::EXIT_GROUP | nr::RT_SIGRETURN => {
                SeccompDecision::Allow
            }
            _ => SeccompDecision::Kill,
        },
        2 => {
            let nr_i32 = if nr_num <= u32::MAX as u64 {
                nr_num as i32
            } else {
                -1
            };
            let data = SeccompData {
                nr: nr_i32,
                arch: AUDIT_ARCH_AARCH64,
                instruction_pointer: pc,
                args: *args,
            };
            let mut best = SECCOMP_RET_ALLOW;
            let mut best_rank = action_rank(best);
            // Evaluate newest-to-oldest (matching Linux): on tie, newest wins.
            if let Some(ref filters) = sec.seccomp.filters {
                for prog in filters.iter().rev() {
                    let res = run_filter(prog, &data);
                    let rank = action_rank(res);
                    if rank < best_rank {
                        best = res;
                        best_rank = rank;
                        if best_rank == 0 {
                            break;
                        }
                    }
                }
            }
            match best & SECCOMP_RET_ACTION_FULL {
                SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => SeccompDecision::Allow,
                SECCOMP_RET_ERRNO => {
                    let e = (best & SECCOMP_RET_DATA) & 0x0fff;
                    SeccompDecision::Errno(Errno(e as i32))
                }
                SECCOMP_RET_KILL_PROCESS | SECCOMP_RET_KILL_THREAD | SECCOMP_RET_TRAP => {
                    SeccompDecision::Kill
                }
                _ => SeccompDecision::Kill,
            }
        }
        _ => SeccompDecision::Kill,
    }
}
