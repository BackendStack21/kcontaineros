//! ARM64 boot trampoline (`.text.boot` at physical `0x4020_0000`).
//!
//! 1. Drops from EL2 -> EL1h if entered at EL2.
//! 2. Enables FP/SIMD for EL0 (`CPACR_EL1.FPEN = 0b11`) while kernel remains softfloat.
//! 3. Zeroes `.bss.boot` and high-half `.bss`.
//! 4. Installs temporary TTBR0 identity + TTBR1 high-half 1 GiB block tables.
//! 5. Enables MMU, jumps to high-half `boot_high_entry`, clears TTBR0, switches
//!    early UART to `MMIO_OFFSET + EARLY_UART_PA`, and calls `kmain(dtb_pa)`.

use core::arch::{asm, global_asm};
use crate::console::{set_uart_va, EARLY_UART_PA};
use crate::sync::MMIO_OFFSET;

global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    // Standard 64-byte ARM64 Linux Image boot header (Documentation/arch/arm64/booting.rst)
    b _boot_entry               // 0x00: code0 (jump over header)
    .word 0                     // 0x04: code1
    .quad 0x00200000            // 0x08: text_offset (2 MiB -> 0x4020_0000)
    .quad __image_size          // 0x10: image_size
    .quad 0x0000000a            // 0x18: flags (LE, 4K pages, anywhere)
    .quad 0                     // 0x20: res2
    .quad 0                     // 0x28: res3
    .quad 0                     // 0x30: res4
    .ascii "ARM\x64"            // 0x38: magic ("ARM\x64")
    .word 0                     // 0x3c: res5

_boot_entry:
    // Mask all interrupts (DAIF).
    msr daifset, #0xf
    // Preserve DTB physical address passed by QEMU in x0.
    mov x19, x0

    // Drop from EL2 to EL1h if needed.
    mrs x1, CurrentEL
    lsr x1, x1, #2
    cmp x1, #2
    b.ne 1f

    mov x1, #(1 << 31)          // HCR_EL2.RW = 1 (AArch64 EL1)
    msr hcr_el2, x1
    msr cptr_el2, xzr           // Do not trap FP/SIMD to EL2
    msr hstr_el2, xzr           // Do not trap CP15/sysregs to EL2
    mov x1, #3                  // CNTHCTL_EL2: EL1PCTEN | EL1PCEN
    msr cnthctl_el2, x1
    msr cntvoff_el2, xzr
    mov x1, #0x3c5              // SPSR_EL2: EL1h, DAIF masked
    msr spsr_el2, x1
    adr x1, 1f
    msr elr_el2, x1
    eret

1:
    // Explicitly deny EL0 direct access/reprogramming of timers.
    msr cntkctl_el1, xzr
    // Enable FP/SIMD for EL0 userspace (kernel uses softfloat target).
    mov x1, #(3 << 20)
    msr cpacr_el1, x1
    isb

    // Zero only the 8 KiB early page tables before MMU-on; main .bss is zeroed
    // with D-cache enabled in `boot_high_entry`.
    ldr x2, =0xffffff8000000000
    ldr x0, =__boot_ttbr0_l1
    ldr x1, =__boot_pts_end
    sub x0, x0, x2
    sub x1, x1, x2
2:
    cmp x0, x1
    b.hs 3f
    stp xzr, xzr, [x0], #16
    b 2b
3:

    // Build early TTBR0 and TTBR1 L1 tables (39-bit VA -> 1 GiB blocks).
    // __boot_ttbr0_l1 and __boot_ttbr1_l1 live in high-half .bss.boot; convert to PA.
    ldr x0, =__boot_ttbr0_l1
    ldr x1, =__boot_ttbr1_l1
    sub x0, x0, x2
    sub x1, x1, x2

    // Device 1 GiB block attrs: AF(1<<10) | AttrIdx=1(1<<2) | PXN(1<<53) | UXN(1<<54) | VALID(1)
    ldr x2, =0x0060000000000405
    // Normal RWX 1 GiB block (early boot only, before WXN fine-grained kernel PT):
    // AF(1<<10) | SH_INNER(3<<8) | AttrIdx=0 | VALID(1)
    ldr x3, =0x0000000000000701
    // Normal RW non-exec 1 GiB block: AF | SH_INNER | PXN | UXN | VALID
    ldr x4, =0x0060000000000701

    // TTBR0 L1[0] = 0x0000_0000 (Device), L1[1] = 0x4000_0000 (RAM identity)
    str x2, [x0, #0]
    mov x5, #0x40000000
    orr x6, x5, x3
    str x6, [x0, #8]

    // TTBR1 L1[1] = 0x4000_0000 (PHYS_OFFSET + 1 GiB RAM)
    str x6, [x1, #8]
    // TTBR1 L1[2] = 0x8000_0000 (PHYS_OFFSET + 2nd GiB RAM)
    mov x5, #0x80000000
    orr x6, x5, x4
    str x6, [x1, #16]
    // TTBR1 L1[256] = 0x0000_0000 (MMIO_OFFSET + 1 GiB devices)
    str x2, [x1, #(256 * 8)]

    // Configure MAIR_EL1: idx0=0xFF (Normal WBWA), idx1=0x00 (Device nGnRnE), idx2=0x44 (Normal NC)
    ldr x2, =0x00000000004400ff
    msr mair_el1, x2

    // Configure TCR_EL1: T0SZ=25, T1SZ=25, TG0=4K(0), TG1=4K(2), WBWA, ISH, AS=1 (16-bit ASID)
    // Clamp IPS to min(ID_AA64MMFR0_EL1.PARange, 5) (up to 48-bit PA).
    mrs x4, id_aa64mmfr0_el1
    and x4, x4, #0xf
    mov x5, #5
    cmp x4, x5
    csel x3, x4, x5, ls
    ldr x2, =0x00000010b5193519
    orr x2, x2, x3, lsl #32
    msr tcr_el1, x2

    msr ttbr0_el1, x0
    msr ttbr1_el1, x1
    isb
    tlbi vmalle1
    dsb sy
    isb

    // Enable MMU, caches, SP alignment checks (WXN enabled once fine-grained PT is built).
    // M(0) | C(2) | SA(3) | SA0(4) | EOS(11) | I(12) | TSCXT(20) | EIS(22) | SPAN(23) | nTLSMD(28) | LSMAOE(29)
    ldr x2, =0x30d0181d
    msr sctlr_el1, x2
    isb

    // Switch SP to high-half boot stack (__boot_stack_top already has high-half VMA)
    // and branch to high-half Rust entry.
    ldr  x3, =__boot_stack_top
    mov  sp, x3

    mov x0, x19
    ldr x9, =boot_high_entry
    br  x9
    .ltorg

    .section .bss.boot, "aw", %nobits
    .balign 4096
__boot_ttbr0_l1:
    .space 4096
    .balign 4096
__boot_ttbr1_l1:
    .space 4096
__boot_pts_end:
    .balign 16
__boot_stack_bottom:
    .space 32768
__boot_stack_top:
    "#
);

extern "C" {
    static mut __bss_start: u8;
    static mut __bss_end: u8;
    fn kmain(dtb_pa: u64) -> !;
}

#[no_mangle]
extern "C" fn boot_high_entry(dtb_pa: u64) -> ! {
    // Zero high-half .bss now that MMU + D-cache are enabled (before touching any static).
    unsafe {
        let start = &raw mut __bss_start as *mut u8;
        let end = &raw mut __bss_end as *mut u8;
        let len = (end as usize).saturating_sub(start as usize);
        core::ptr::write_bytes(start, 0, len);
    }

    // Switch early UART logging to high-half MMIO mapping before dropping TTBR0.
    set_uart_va((MMIO_OFFSET + EARLY_UART_PA as u64) as usize);

    // Drop temporary low identity map in TTBR0_EL1.
    unsafe {
        asm!(
            "msr ttbr0_el1, xzr",
            "isb",
            "tlbi vmalle1",
            "dsb sy",
            "isb",
            options(nostack)
        );
        kmain(dtb_pa)
    }
}
