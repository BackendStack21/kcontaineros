#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_WRITE: usize = 64;
const SYS_EXIT_GROUP: usize = 94;

unsafe fn sc(nr: usize, a0: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    asm!(
        "svc 0",
        in("x8") nr,
        inlateout("x0") a0 => ret,
        in("x1") a1,
        in("x2") a2,
        options(nostack)
    );
    ret
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let msg = b"hello-kernel: running as PID 1 on kcos-kernel (sealed initramfs)\n";
    unsafe {
        let _ = sc(SYS_WRITE, 1, msg.as_ptr() as usize, msg.len());
        let _ = sc(SYS_EXIT_GROUP, 0, 0, 0);
    }
    loop {}
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe {
        let _ = sc(SYS_EXIT_GROUP, 1, 0, 0);
    }
    loop {}
}
