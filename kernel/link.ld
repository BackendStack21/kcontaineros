/* Linker script for kcos-kernel on QEMU virt ARM64 (39-bit VA, 4 KiB pages).
 *
 * Boot trampoline (.text.boot) has VMA == LMA == 0x4020_0000 so QEMU `-kernel`
 * jumps directly to physical _start with MMU off. After enabling TTBR0+TTBR1
 * with SCTLR_EL1.WXN=1, boot jumps to high-half kmain at PHYS_OFFSET + pa.
 */

ENTRY(_start)

PHYS_OFFSET = 0xFFFFFF8000000000;
KERNEL_PHYS = 0x40200000;

SECTIONS {
    /* Low physical boot trampoline (VMA == LMA). */
    . = KERNEL_PHYS;
    __boot_start = .;
    .text.boot : ALIGN(4096) {
        KEEP(*(.text.boot))
        KEEP(*(.text.boot.*))
    }
    . = ALIGN(4096);
    __boot_end = .;

    /* High-half kernel sections (VMA = PHYS_OFFSET + LMA), contiguous after .text.boot. */
    . = PHYS_OFFSET + __boot_end;

    __kernel_va_start = .;
    __kernel_pa_start = KERNEL_PHYS;

    __text_start = .;
    .text : AT(ADDR(.text) - PHYS_OFFSET) ALIGN(4096) {
        *(.text .text.*)
    }
    . = ALIGN(4096);
    __text_end = .;

    __rodata_start = .;
    .rodata : AT(ADDR(.rodata) - PHYS_OFFSET) ALIGN(4096) {
        *(.rodata .rodata.*)
    }
    . = ALIGN(4096);
    __rodata_end = .;

    __data_start = .;
    .data : AT(ADDR(.data) - PHYS_OFFSET) ALIGN(4096) {
        *(.data .data.*)
    }
    . = ALIGN(4096);
    __data_end = .;

    /* Boot page tables & boot stack (NOLOAD, adjacent to .bss; accessed via VA - PHYS_OFFSET before MMU on). */
    .bss.boot (NOLOAD) : AT(ADDR(.bss.boot) - PHYS_OFFSET) ALIGN(4096) {
        __boot_bss_start = .;
        *(.bss.boot)
        *(.bss.boot.*)
        . = ALIGN(4096);
        __boot_bss_end = .;
    }

    __bss_start = .;
    .bss (NOLOAD) : AT(ADDR(.bss) - PHYS_OFFSET) ALIGN(4096) {
        *(.bss .bss.*)
        *(COMMON)
    }
    . = ALIGN(4096);
    __bss_end = .;

    __kernel_va_end = .;
    __kernel_pa_end = __bss_end - PHYS_OFFSET;
    __image_size = __kernel_pa_end - __boot_start;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
