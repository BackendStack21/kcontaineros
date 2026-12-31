//! Extensible Driver Registry & Sysfs Bus Introspection (zero external crates).
//!
//! Adding a new hardware driver requires implementing `Driver` (plus one device
//! trait) and registering it via `register_driver()`. Bound devices are
//! automatically exposed under `/sys/bus/{platform,virtio}/devices/<name>/`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::drivers::traits::{BusKind, DeviceDesc, Driver};
use crate::fs::sysfs;
use crate::sync::IrqSpinLock;

/// Recorded hardware device discovered on a bus (for sysfs & diagnostics).
#[derive(Clone, Debug)]
pub struct BoundDevice {
    pub bus: BusKind,
    pub name: String,
    pub compatible: String,
    pub driver_name: &'static str,
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub irq: Option<u32>,
    pub virtio_device_id: u32,
}

struct RegistryInner {
    drivers: Vec<&'static dyn Driver>,
    devices: Vec<BoundDevice>,
}

static REGISTRY: IrqSpinLock<RegistryInner> = IrqSpinLock::new(RegistryInner {
    drivers: Vec::new(),
    devices: Vec::new(),
});

/// Built-in hardware drivers registered automatically during `drivers::init()`.
pub static BUILTIN_DRIVERS: &[&'static dyn Driver] = &[
    &crate::drivers::pl011::PL011_DRIVER,
    &crate::drivers::ramfb::RAMFB_DRIVER,
    &crate::drivers::bus::VIRTIO_MMIO_BUS,
    &crate::drivers::virtio_rng::VIRTIO_RNG_DRIVER,
    &crate::drivers::virtio_gpu::VIRTIO_GPU_DRIVER,
    &crate::drivers::virtio_input::VIRTIO_INPUT_DRIVER,
    &crate::drivers::virtio_net::VIRTIO_NET_DRIVER,
];

/// Register a driver descriptor dynamically (or from builtin boot table).
/// Duplicate registrations of the same driver name are ignored idempotently.
pub fn register_driver(drv: &'static dyn Driver) {
    let mut reg = REGISTRY.lock();
    if reg.drivers.iter().any(|d| d.name() == drv.name()) {
        return;
    }
    reg.drivers.push(drv);
}

/// Find the first registered driver matching `desc`.
pub fn find_matching_driver(desc: &DeviceDesc) -> Option<&'static dyn Driver> {
    let reg = REGISTRY.lock();
    for &drv in reg.drivers.iter() {
        if drv.bus() == desc.bus && drv.matches(desc) {
            return Some(drv);
        }
    }
    None
}

/// Find a `BusKind::Platform` driver matching `compat` without cloning `FdtNode` strings
/// when no driver matches.
pub fn find_matching_platform_driver(
    compat: &str,
    mmio_base: u64,
    mmio_size: u64,
    irq: Option<u32>,
    node_name: &str,
) -> Option<(&'static dyn Driver, DeviceDesc)> {
    let reg = REGISTRY.lock();
    for &drv in reg.drivers.iter() {
        if drv.bus() != BusKind::Platform {
            continue;
        }
        if let Some(matched) = drv.matches_platform_compat(compat) {
            if matched {
                let desc = DeviceDesc {
                    bus: BusKind::Platform,
                    name: String::from(node_name),
                    compatible: String::from(compat),
                    mmio_base,
                    mmio_size,
                    irq,
                    virtio_device_id: 0,
                };
                return Some((drv, desc));
            }
            continue;
        }
        let desc = DeviceDesc {
            bus: BusKind::Platform,
            name: String::from(node_name),
            compatible: String::from(compat),
            mmio_base,
            mmio_size,
            irq,
            virtio_device_id: 0,
        };
        if drv.matches(&desc) {
            return Some((drv, desc));
        }
    }
    None
}

/// Return a snapshot of all registered drivers for a specific bus.
pub fn drivers_for_bus(bus: BusKind) -> Vec<&'static dyn Driver> {
    let reg = REGISTRY.lock();
    reg.drivers
        .iter()
        .copied()
        .filter(|d| d.bus() == bus)
        .collect()
}

/// Record a successfully probed (or discovered) device and publish its
/// read-only metadata under `/sys/bus/{platform,virtio}/devices/<name>/`.
/// Note: never leaks raw kernel virtual addresses (privacy `kptr_restrict=2`).
pub fn record_device(desc: &DeviceDesc, driver_name: &'static str) {
    let bus_str = match desc.bus {
        BusKind::Platform => "platform",
        BusKind::VirtioMmio => "virtio",
        BusKind::Pseudo => "pseudo",
    };

    // Sanitize device node name for sysfs path component.
    let dev_name = sanitize_sysfs_name(&desc.name);

    {
        let mut reg = REGISTRY.lock();
        reg.devices.push(BoundDevice {
            bus: desc.bus,
            name: dev_name.clone(),
            compatible: desc.compatible.clone(),
            driver_name,
            mmio_base: desc.mmio_base,
            mmio_size: desc.mmio_size,
            irq: desc.irq,
            virtio_device_id: desc.virtio_device_id,
        });
    }

    let base_path = format!("bus/{}/devices/{}", bus_str, dev_name);

    let compat_val = format!("{}\n", desc.compatible);
    sysfs::register_node(
        &format!("{}/compatible", base_path),
        Box::new(move || compat_val.clone()),
    );

    let drv_val = format!("{}\n", driver_name);
    sysfs::register_node(
        &format!("{}/driver", base_path),
        Box::new(move || drv_val.clone()),
    );

    let irq_val = match desc.irq {
        Some(i) => format!("{}\n", i),
        None => String::from("none\n"),
    };
    sysfs::register_node(
        &format!("{}/irq", base_path),
        Box::new(move || irq_val.clone()),
    );

    if desc.bus == BusKind::VirtioMmio {
        let vid = format!("{}\n", desc.virtio_device_id);
        sysfs::register_node(
            &format!("{}/device_id", base_path),
            Box::new(move || vid.clone()),
        );
    }
}

/// Snapshot all recorded devices (useful for diagnostics or status applets).
pub fn bound_devices() -> Vec<BoundDevice> {
    REGISTRY.lock().devices.clone()
}

/// Return total number of recorded devices without cloning `BoundDevice` entries.
pub fn device_count() -> usize {
    REGISTRY.lock().devices.len()
}

/// Return total number of registered drivers.
pub fn driver_count() -> usize {
    REGISTRY.lock().drivers.len()
}

fn sanitize_sysfs_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        let c = match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'@' => b as char,
            _ => '_',
        };
        out.push(c);
    }
    if out.is_empty() {
        "device".to_string()
    } else {
        out
    }
}
