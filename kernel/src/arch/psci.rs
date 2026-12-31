//! ARM PSCI (Power State Coordination Interface) shutdown and reboot for QEMU `virt`.

use core::arch::asm;

const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;

fn psci_call(func: u64) -> ! {
    let el: u64;
    unsafe {
        asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack));
        if (el >> 2) == 1 {
            asm!(
                "hvc #0",
                inout("x0") func => _,
                lateout("x1") _,
                lateout("x2") _,
                lateout("x3") _,
                options(nostack)
            );
        } else {
            asm!(
                "smc #0",
                inout("x0") func => _,
                lateout("x1") _,
                lateout("x2") _,
                lateout("x3") _,
                options(nostack)
            );
        }
    }
    loop {
        unsafe { asm!("wfi", options(nomem, nostack)) };
    }
}

pub fn power_off() -> ! {
    psci_call(PSCI_SYSTEM_OFF)
}

pub fn reset() -> ! {
    psci_call(PSCI_SYSTEM_RESET)
}
