//! ARM64 exception vectors (`VBAR_EL1`), `TrapFrame`, EL0 sync/IRQ dispatch, and EL1 IRQ handling.

use core::arch::{asm, global_asm};
use crate::arch::{gic, psci};
use crate::kprintln;
use crate::proc::signal::{SIGILL, SIGSEGV, SIGSYS, SIGTRAP};
use crate::sec::seccomp::{self, SeccompDecision};

/// Full EL0 register context saved on the task's kernel stack on trap entry (288 bytes, 16B aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub tpidr_el0: u64,
    pub _pad: u64,
}

global_asm!(
    r#"
    .macro fatal_vec n
    .balign 128
    mov x0, #\n
    b trap_fatal_entry
    .endm

    .macro save_el0_frame
    sub sp, sp, #288
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x9,  sp_el0
    stp x30, x9,  [sp, #240]
    mrs x10, elr_el1
    mrs x11, spsr_el1
    stp x10, x11, [sp, #256]
    mrs x12, tpidr_el0
    stp x12, xzr, [sp, #272]
    .endm

    .macro restore_el0_frame
    ldr x12, [sp, #272]
    msr tpidr_el0, x12
    ldp x10, x11, [sp, #256]
    msr elr_el1, x10
    msr spsr_el1, x11
    ldp x30, x9,  [sp, #240]
    msr sp_el0, x9
    ldp x28, x29, [sp, #224]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp, #0]
    add sp, sp, #288
    .endm

    .section .text
    .balign 2048
    .global exception_vectors
exception_vectors:
    // EL1t (SP_EL0 — unused)
    fatal_vec 0
    fatal_vec 1
    fatal_vec 2
    fatal_vec 3

    // EL1h (kernel)
    fatal_vec 4
    .balign 128
    b el1_irq_entry
    fatal_vec 6
    fatal_vec 7

    // EL0 64-bit
    .balign 128
    b el0_sync_entry
    .balign 128
    b el0_irq_entry
    fatal_vec 10
    fatal_vec 11

    // EL0 32-bit (unsupported)
    fatal_vec 12
    fatal_vec 13
    fatal_vec 14
    fatal_vec 15

trap_fatal_entry:
    bl trap_fatal

el1_irq_entry:
    sub sp, sp, #176
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x30, [sp, #144]
    mrs x9,  elr_el1
    mrs x10, spsr_el1
    stp x9,  x10, [sp, #160]
    bl trap_el1_irq
    ldp x9,  x10, [sp, #160]
    msr elr_el1, x9
    msr spsr_el1, x10
    ldp x18, x30, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp, #0]
    add sp, sp, #176
    eret

el0_sync_entry:
    save_el0_frame
    mov x0, sp
    bl trap_el0_sync
    b el0_trap_return

el0_irq_entry:
    save_el0_frame
    mov x0, sp
    bl trap_el0_irq
    b el0_trap_return

    // Shared EL0 return path (also jumped to by newly spawned/forked tasks).
    .global el0_trap_return
el0_trap_return:
    restore_el0_frame
    eret

    // enter_user_frame(frame_sp: u64) -> !
    .global enter_user_frame
enter_user_frame:
    mov sp, x0
    b el0_trap_return
    "#
);

extern "C" {
    static exception_vectors: u8;
    pub fn el0_trap_return() -> !;
    pub fn enter_user_frame(frame_sp: u64) -> !;
}

pub fn install() {
    unsafe {
        asm!(
            "msr vbar_el1, {}",
            "isb",
            in(reg) &raw const exception_vectors as u64,
            options(nostack)
        );
    }
}

#[inline]
fn read_esr_el1() -> u64 {
    let esr: u64;
    unsafe { asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack)) };
    esr
}

#[inline]
fn read_far_el1() -> u64 {
    let far: u64;
    unsafe { asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack)) };
    far
}

#[inline]
fn read_sysregs() -> (u64, u64, u64) {
    let (esr, elr, far): (u64, u64, u64);
    unsafe {
        asm!(
            "mrs {}, esr_el1",
            "mrs {}, elr_el1",
            "mrs {}, far_el1",
            out(reg) esr,
            out(reg) elr,
            out(reg) far,
            options(nomem, nostack)
        );
    }
    (esr, elr, far)
}

#[no_mangle]
extern "C" fn trap_fatal(vector: u64) -> ! {
    let (esr, elr, far) = read_sysregs();
    kprintln!(
        "kernel: FATAL exception vector={} esr={:#x} elr={:#x} far={:#x}",
        vector,
        esr,
        elr,
        far
    );
    psci::power_off()
}

#[no_mangle]
extern "C" fn trap_el1_irq() {
    gic::dispatch_irq();
}

#[no_mangle]
extern "C" fn trap_el0_irq(frame: &mut TrapFrame) {
    crate::proc::sched::check_current_canary();
    gic::dispatch_irq();
    crate::proc::sched::maybe_preempt();
    crate::proc::signal::deliver_pending(frame);
    crate::arch::mmu::sync_current_asid_if_rolled_over();
    crate::proc::sched::check_current_canary();
}

#[no_mangle]
extern "C" fn trap_el0_sync(frame: &mut TrapFrame) {
    crate::proc::sched::check_current_canary();
    let esr = read_esr_el1();
    let ec = esr >> 26;

    match ec {
        // SVC instruction from AArch64 EL0
        0x15 => {
            let nr = frame.x[8];
            let decision = if crate::proc::sched::current_has_seccomp() {
                let args = [
                    frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5],
                ];
                let task_arc = crate::proc::sched::current_task();
                let t = task_arc.lock();
                seccomp::eval(&t.sec, nr, &args, frame.elr_el1)
            } else {
                SeccompDecision::Allow
            };
            match decision {
                SeccompDecision::Allow => {
                    let ret = crate::syscall::dispatch(frame);
                    frame.x[0] = ret as u64;
                    if ret >= 0 {
                        if nr == crate::syscall::nr::SECCOMP || nr == crate::syscall::nr::PRCTL {
                            crate::proc::sched::sync_current_has_seccomp();
                        } else if nr == crate::syscall::nr::RT_SIGPROCMASK {
                            crate::proc::sched::sync_current_sig_pending();
                        }
                    }
                }
                SeccompDecision::Errno(e) => {
                    frame.x[0] = e.as_neg_i64() as u64;
                }
                SeccompDecision::Kill => {
                    crate::proc::sched::exit_current(128 + SIGSYS as i32);
                }
            }
        }
        // Data Abort (0x24) or Instruction Abort (0x20) from EL0
        0x24 | 0x20 => {
            let far = read_far_el1();
            let is_exec = ec == 0x20;
            let is_write = !is_exec && ((esr >> 6) & 1) != 0;
            if !crate::proc::sched::handle_user_fault(far, is_write, is_exec) {
                crate::proc::signal::force_signal_current(SIGSEGV);
            }
        }
        // Undefined instruction, trapped WFI/WFE, privileged MSR/MRS
        0x00 | 0x01 | 0x18 => {
            crate::proc::signal::force_signal_current(SIGILL);
        }
        // BRK breakpoint
        0x3C => {
            crate::proc::signal::force_signal_current(SIGTRAP);
        }
        // SP/PC alignment or anything unexpected
        _ => {
            crate::proc::signal::force_signal_current(SIGSEGV);
        }
    }

    crate::proc::sched::maybe_preempt();
    crate::proc::signal::deliver_pending(frame);
    crate::arch::mmu::sync_current_asid_if_rolled_over();
    crate::proc::sched::check_current_canary();
}
