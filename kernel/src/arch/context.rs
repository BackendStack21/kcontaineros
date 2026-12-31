//! Kernel thread callee-saved context switch and EL0 FP/SIMD state management.

use core::arch::global_asm;

/// Callee-saved registers saved across kernel `switch_context` calls.
#[repr(C)]
#[derive(Clone, Debug, Default)]
pub struct CalleeContext {
    pub x19: u64,
    pub x20: u64,
    pub x21: u64,
    pub x22: u64,
    pub x23: u64,
    pub x24: u64,
    pub x25: u64,
    pub x26: u64,
    pub x27: u64,
    pub x28: u64,
    pub x29: u64, // fp
    pub x30: u64, // lr
    pub sp: u64,
}

/// EL0 AArch64 floating-point / NEON register state (528 bytes).
/// Kernel is compiled softfloat so FP state only needs saving/restoring on task switches.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct FpState {
    pub v: [[u64; 2]; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}

impl Default for FpState {
    fn default() -> Self {
        Self {
            v: [[0; 2]; 32],
            fpcr: 0,
            fpsr: 0,
        }
    }
}

impl FpState {
    /// Volatile-zero all saved FP/SIMD register state so secrets never linger in RAM.
    #[inline]
    pub fn zero_volatile(&mut self) {
        crate::sync::zero_volatile(
            self as *mut Self as *mut u8,
            core::mem::size_of::<Self>(),
        );
    }
}

global_asm!(
    r#"
    .section .text
    .global switch_context
    // switch_context(old: *mut CalleeContext, new: *const CalleeContext)
switch_context:
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]

    ldp x19, x20, [x1, #0]
    ldp x21, x22, [x1, #16]
    ldp x23, x24, [x1, #32]
    ldp x25, x26, [x1, #48]
    ldp x27, x28, [x1, #64]
    ldp x29, x30, [x1, #80]
    ldr x9, [x1, #96]
    mov sp, x9
    ret

    .arch_extension fp
    .arch_extension simd
    .global fp_save
    // fp_save(state: *mut FpState)
fp_save:
    stp q0,  q1,  [x0, #0]
    stp q2,  q3,  [x0, #32]
    stp q4,  q5,  [x0, #64]
    stp q6,  q7,  [x0, #96]
    stp q8,  q9,  [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    stp q16, q17, [x0, #256]
    stp q18, q19, [x0, #288]
    stp q20, q21, [x0, #320]
    stp q22, q23, [x0, #352]
    stp q24, q25, [x0, #384]
    stp q26, q27, [x0, #416]
    stp q28, q29, [x0, #448]
    stp q30, q31, [x0, #480]
    mrs x9, fpcr
    mrs x10, fpsr
    add x1, x0, #512
    stp x9, x10, [x1]
    ret

    .global fp_restore
    // fp_restore(state: *const FpState)
fp_restore:
    ldp q0,  q1,  [x0, #0]
    ldp q2,  q3,  [x0, #32]
    ldp q4,  q5,  [x0, #64]
    ldp q6,  q7,  [x0, #96]
    ldp q8,  q9,  [x0, #128]
    ldp q10, q11, [x0, #160]
    ldp q12, q13, [x0, #192]
    ldp q14, q15, [x0, #224]
    ldp q16, q17, [x0, #256]
    ldp q18, q19, [x0, #288]
    ldp q20, q21, [x0, #320]
    ldp q22, q23, [x0, #352]
    ldp q24, q25, [x0, #384]
    ldp q26, q27, [x0, #416]
    ldp q28, q29, [x0, #448]
    ldp q30, q31, [x0, #480]
    add x1, x0, #512
    ldp x9, x10, [x1]
    msr fpcr, x9
    msr fpsr, x10
    ret

    .global fp_zero_regs_asm
fp_zero_regs_asm:
    movi v0.16b,  #0
    movi v1.16b,  #0
    movi v2.16b,  #0
    movi v3.16b,  #0
    movi v4.16b,  #0
    movi v5.16b,  #0
    movi v6.16b,  #0
    movi v7.16b,  #0
    movi v8.16b,  #0
    movi v9.16b,  #0
    movi v10.16b, #0
    movi v11.16b, #0
    movi v12.16b, #0
    movi v13.16b, #0
    movi v14.16b, #0
    movi v15.16b, #0
    movi v16.16b, #0
    movi v17.16b, #0
    movi v18.16b, #0
    movi v19.16b, #0
    movi v20.16b, #0
    movi v21.16b, #0
    movi v22.16b, #0
    movi v23.16b, #0
    movi v24.16b, #0
    movi v25.16b, #0
    movi v26.16b, #0
    movi v27.16b, #0
    movi v28.16b, #0
    movi v29.16b, #0
    movi v30.16b, #0
    movi v31.16b, #0
    msr fpcr, xzr
    msr fpsr, xzr
    isb
    ret
    "#
);

extern "C" {
    pub fn switch_context(old: *mut CalleeContext, new: *const CalleeContext);
    pub fn fp_save(state: *mut FpState);
    pub fn fp_restore(state: *const FpState);
    fn fp_zero_regs_asm();
}

/// Zero all EL0 FP/SIMD registers on `execve` / `exit` / initial user entry so no prior
/// process FP data leaks across execution boundaries (0 stack, 0 memory traffic).
#[inline]
pub fn fp_zero_regs() {
    unsafe {
        fp_zero_regs_asm();
    }
}
