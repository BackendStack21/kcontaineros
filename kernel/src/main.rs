//! kcos-kernel — Zero-dependency, security- and privacy-focused Linux-ABI ARM64 kernel
//! inspired by Alpine Linux.
//!
//! No external crates (`core` + `alloc` via internal slab/buddy `GlobalAlloc`).

#![no_std]
#![no_main]
#![allow(dead_code)]

extern crate alloc;

pub mod arch;
pub mod console;
pub mod drivers;
pub mod errno;
pub mod fs;
pub mod mm;
pub mod net;
pub mod proc;
pub mod sec;
pub mod sync;
pub mod syscall;
pub mod vfs;

use core::panic::PanicInfo;
use crate::arch::mmu::CacheAttr;
use crate::sync::{align_down, align_up, pa_to_va, va_to_pa, PAGE_SIZE};

const KERNEL_PA_START: u64 = 0x4020_0000;

extern "C" {
    static __kernel_va_end: u8;
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\n[kcos-kernel] PANIC: {}", info);
    arch::psci::power_off()
}

fn parse_init_path(bootargs: &str) -> &str {
    for tok in bootargs.split_ascii_whitespace() {
        if tok == "--" {
            break;
        }
        if let Some(p) = tok.strip_prefix("init=") {
            if p.starts_with('/') && !p.is_empty() {
                return p;
            }
        }
    }
    "/sbin/init"
}

fn parse_net_opt_in(bootargs: &str) -> bool {
    let mut enabled = false;
    for tok in bootargs.split_ascii_whitespace() {
        if tok == "--" {
            break;
        }
        if tok == "net=1" {
            enabled = true;
        } else if tok == "net=0" {
            enabled = false;
        }
    }
    enabled
}

enum GicConfig {
    V2 { gicd_pa: u64, gicc_pa: u64 },
    V3 { gicd_pa: u64, gicr_pa: u64 },
}

fn find_gic_config(nodes: &[drivers::traits::FdtNode]) -> GicConfig {
    for n in nodes {
        if n.has_compatible("arm,gic-v3") && n.regs_len >= 2 {
            return GicConfig::V3 {
                gicd_pa: n.regs[0].0,
                gicr_pa: n.regs[1].0,
            };
        }
        if n.has_compatible("arm,cortex-a15-gic")
            || n.has_compatible("arm,gic-400")
            || n.has_compatible("arm,gic-v2")
        {
            if n.regs_len >= 2 {
                return GicConfig::V2 {
                    gicd_pa: n.regs[0].0,
                    gicc_pa: n.regs[1].0,
                };
            }
        }
    }
    // QEMU virt default GICv2 MMIO bases.
    GicConfig::V2 {
        gicd_pa: 0x0800_0000,
        gicc_pa: 0x0801_0000,
    }
}

#[no_mangle]
pub extern "C" fn kmain(dtb_pa: u64) -> ! {
    kprintln!(
        "kcos-kernel {} (aarch64, zero-dep, Alpine-inspired, W^X+PAN+hidepid=2)",
        env!("CARGO_PKG_VERSION")
    );

    // 1. Install EL1/EL0 exception vectors before anything else.
    arch::trap::install();

    // 2. Early zero-alloc FDT parse for RAM bounds & initrd location.
    // QEMU `-M virt -kernel <ELF>` places the DTB at RAM base 0x4000_0000 with x0 = 0,
    // whereas Linux ARM64 Image boot passes the DTB PA in x0.
    let dtb_pa = if dtb_pa == 0 { 0x4000_0000 } else { dtb_pa };
    let dtb_va = pa_to_va(dtb_pa);
    let early = arch::fdt::parse_early(dtb_va);

    // 3. Initialize physical binary buddy frame allocator (reserving kernel, DTB, initrd).
    let k_start = KERNEL_PA_START;
    let k_end = align_up(va_to_pa(&raw const __kernel_va_end as u64), PAGE_SIZE as u64);
    let dtb_start = align_down(dtb_pa, PAGE_SIZE as u64);
    let dtb_end = align_up(dtb_pa + (early.dtb_size as u64).max(PAGE_SIZE as u64), PAGE_SIZE as u64);

    let mut reserved = [(0u64, 0u64); 3];
    let mut rlen = 0usize;
    reserved[rlen] = (k_start, k_end);
    rlen += 1;
    reserved[rlen] = (dtb_start, dtb_end);
    rlen += 1;
    let (initrd_start, initrd_end) = if early.initrd_end > early.initrd_start {
        let is = align_down(early.initrd_start, PAGE_SIZE as u64);
        let ie = align_up(early.initrd_end, PAGE_SIZE as u64);
        let overlaps_kernel = is < k_end && ie > k_start;
        let overlaps_dtb = is < dtb_end && ie > dtb_start;
        if !overlaps_kernel && !overlaps_dtb {
            reserved[rlen] = (is, ie);
            rlen += 1;
            (early.initrd_start, early.initrd_end)
        } else {
            kprintln!("kernel: WARNING ignoring initrd overlapping kernel/DTB");
            (0, 0)
        }
    } else {
        (0, 0)
    };

    mm::frame::init(early.ram_base, early.ram_size, &reserved[..rlen]);

    // 4. Switch to fine-grained W^X TTBR1 kernel page tables (SCTLR_EL1.WXN=1 + PAN).
    arch::mmu::init_kernel_pt(early.ram_base, early.ram_size);

    // 5. Initialize kernel slab/buddy heap (`alloc` now usable).
    mm::heap::init();

    // 6. Seed ChaCha20 CSPRNG early (CNTVCT_EL0 jitter + optional RNDR), initialize
    //    the stackable LSM registry, then full FDT parse (scrubbing `/chosen/rng-seed`).
    sec::rng::init_early();
    sec::lsm::init();
    let boot_info = arch::fdt::parse_dtb_with_early(dtb_va, &early);

    // 7. Map and initialize GICv2 or GICv3 + 100 Hz ARM Generic Timer.
    match find_gic_config(&boot_info.nodes) {
        GicConfig::V2 { gicd_pa, gicc_pa } => {
            let gicd_va = arch::mmu::map_mmio(gicd_pa, 0x1_0000, CacheAttr::Device)
                .expect("map GICD failed");
            let gicc_va = arch::mmu::map_mmio(gicc_pa, 0x1_0000, CacheAttr::Device)
                .expect("map GICC failed");
            arch::gic::init(gicd_va, gicc_va);
        }
        GicConfig::V3 { gicd_pa, gicr_pa } => {
            let gicd_va = arch::mmu::map_mmio(gicd_pa, 0x1_0000, CacheAttr::Device)
                .expect("map GICD failed");
            let gicr_va = arch::mmu::map_mmio(gicr_pa, 0x2_0000, CacheAttr::Device)
                .expect("map GICR failed");
            arch::gic::init_v3(gicd_va, gicr_va);
        }
    }
    arch::timer::init();

    // 8. Initialize Alpine-inspired VFS (unpacks initramfs.cpio into ephemeral tmpfs,
    //    scrubs & frees validated initrd pages, mounts /dev, /dev/shm, /tmp, /run, /proc, /sys).
    vfs::init(initrd_start, initrd_end);

    // 9. Opt-in network policy (`net=1` bootarg) BEFORE probing drivers.
    if parse_net_opt_in(&boot_info.bootargs) {
        sec::enable_net_opt_in();
        kprintln!("sec: opt-in networking enabled (net=1)");
    }

    // 10. Probe PlatformBus + VirtioMmioBus drivers (pl011, virtio-rng, ramfb, virtio-gpu,
    //     virtio-input, opt-in virtio-net) -> populates /dev/*, /sys/bus/*, /sys/class/*, and VT console.
    drivers::init(&boot_info.nodes);

    let (ram_total, ram_free) = mm::frame::stats();
    let init_path = parse_init_path(&boot_info.bootargs);
    kprintln!(
        "kernel: ram {} MiB ({} MiB free), rng={}, lsm={}, init={}",
        ram_total >> 20,
        ram_free >> 20,
        sec::rng::source_name(),
        sec::lsm::list_names_csv(),
        init_path
    );

    // 11. Launch PID 1 at EL0!
    proc::sched::spawn_init(init_path, &boot_info.bootargs)
}
