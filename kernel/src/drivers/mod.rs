//! Extensible Hardware Driver Bus & UI/UX Subsystem (`kernel/src/drivers/`).
//!
//! Adding a new hardware driver requires implementing `Driver` (plus one
//! device trait from `traits.rs`) and adding a single `register_driver(&DRV)`
//! call below—zero edits to syscall dispatch, VFS, `devtmpfs`, or `sysfs`.

pub mod bus;
pub mod evdev;
pub mod fbdev;
pub mod pl011;
pub mod ramfb;
pub mod registry;
pub mod traits;
pub mod virtio;
pub mod virtio_gpu;
pub mod virtio_input;
pub mod virtio_net;
pub mod virtio_rng;
pub mod vt;

use crate::drivers::traits::{Driver, FdtNode};
use crate::kprintln;

/// Register a hardware driver with the global extensible `DriverRegistry`.
pub fn register_driver(drv: &'static dyn Driver) {
    registry::register_driver(drv);
}

/// Register built-in QEMU `virt` ARM64 drivers and enumerate the Platform +
/// VirtIO-MMIO buses from the Device Tree nodes parsed by `arch::fdt`.
pub fn init(nodes: &[FdtNode]) {
    // Register all built-in Platform and VirtIO-MMIO drivers (VirtIO-Net matches only when net=1).
    for &drv in registry::BUILTIN_DRIVERS {
        register_driver(drv);
    }

    // Enumerate FDT -> PlatformBus -> VirtioMmioBus -> subsystem bridges.
    bus::probe_platform_bus(nodes);

    // Always ensure `/dev/console` & `/dev/ttyS0` exist even if FDT omitted PL011.
    pl011::register_console_nodes();

    kprintln!(
        "drivers: bus scan complete ({} drivers registered, {} devices bound)",
        registry::driver_count(),
        registry::device_count()
    );
}
