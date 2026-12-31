//! secstatus — Alpine-inspired system, security, privacy, and driver status reporter.
#![no_std]
#![no_main]

use kcos_userland::*;

pie_entry!(main);

fn show_file(label: &str, path: &[u8]) {
    let mut buf = [0u8; 512];
    let n = read_file_to(path, &mut buf);
    puts(label);
    if n < 0 {
        puts("<unavailable>\n");
        return;
    }
    let slice = &buf[..n as usize];
    let _ = write(1, slice);
    if !slice.ends_with(b"\n") {
        puts("\n");
    }
}

fn main(_argc: usize, _argv: *const *const u8, _auxv: *const [usize; 2], _base: usize) -> i32 {
    puts("=== kcos-kernel Security, Privacy & Driver Status ===\n");
    show_file("Kernel:         ", b"/proc/version\0");
    show_file("Uptime:         ", b"/proc/uptime\0");
    puts("--- Security & Privacy (/sys/kernel/security) ---\n");
    show_file("  lsm:          ", b"/sys/kernel/security/lsm\0");
    show_file("  lockdown:     ", b"/sys/kernel/security/lockdown\0");
    show_file("  lsm_attr:     ", b"/proc/self/attr/current\0");
    show_file("  wxn:          ", b"/sys/kernel/security/wxn\0");
    show_file("  hidepid:      ", b"/sys/kernel/security/hidepid\0");
    show_file("  kptr_restrict:", b"/sys/kernel/security/kptr_restrict\0");
    show_file("  landlock_abi: ", b"/sys/kernel/security/landlock_abi\0");
    show_file("  rng_source:   ", b"/sys/kernel/security/rng_source\0");
    show_file("  entropy_avail:", b"/sys/kernel/security/entropy_avail\0");
    show_file("  net_default:  ", b"/sys/kernel/security/net_default\0");
    puts("--- Display & Input (/sys/class) ---\n");
    show_file("  fb0 name:     ", b"/sys/class/graphics/fb0/name\0");
    show_file("  fb0 size:     ", b"/sys/class/graphics/fb0/virtual_size\0");
    show_file("  fb0 bpp:      ", b"/sys/class/graphics/fb0/bits_per_pixel\0");
    show_file("  input0 name:  ", b"/sys/class/input/event0/name\0");
    puts("--- Memory (/proc/meminfo) ---\n");
    show_file("", b"/proc/meminfo\0");
    0
}
