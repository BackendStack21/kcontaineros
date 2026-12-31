//! Two-Tier Bus Enumeration: Platform/MMIO Bus (FDT) + VirtIO-MMIO Transport Bus.
//!
//! `PlatformBus` enumerates `FdtNode`s from `arch::fdt` and probes matching
//! `BusKind::Platform` drivers. `VirtioMmioBus` is itself a `Platform` driver
//! matching `"virtio,mmio"` that discovers VirtIO devices by `DeviceID` and
//! dispatches them to `BusKind::VirtioMmio` drivers in `DriverRegistry`.

use alloc::format;
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::arch::mmu::{map_mmio, CacheAttr};
use crate::drivers::registry;
use crate::drivers::traits::{BusKind, DeviceDesc, Driver, FdtNode};
use crate::drivers::virtio::{VIRTIO_MMIO_DEVICE_ID, VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_VERSION, VIRTIO_MAGIC_VALUE};
use crate::errno::{KResult, ENODEV};
use crate::kprintln;

static VIRTIO_SLOT_IDX: AtomicUsize = AtomicUsize::new(0);

/// Enumerate all enabled FDT nodes on the Platform MMIO bus.
///
/// Two-pass ordering guarantees critical infrastructure (PL011 UART console,
/// fw_cfg / display) is probed cleanly before VirtIO slots if present.
pub fn probe_platform_bus(nodes: &[FdtNode]) {
    // Pass 1: non-virtio platform devices (e.g. PL011 UART, fw_cfg/ramfb).
    for node in nodes {
        if !node.status_ok || node.has_compatible("virtio,mmio") {
            continue;
        }
        probe_fdt_node(node);
    }

    // Pass 2: virtio,mmio transport slots (probes VirtIO devices).
    for node in nodes {
        if !node.status_ok || !node.has_compatible("virtio,mmio") {
            continue;
        }
        probe_fdt_node(node);
    }
}

fn probe_fdt_node(node: &FdtNode) {
    if node.compatible_len == 0 {
        return;
    }

    let (mmio_base, mmio_size) = if node.regs_len > 0 {
        node.regs[0]
    } else {
        (0, 0)
    };
    let irq = if node.irqs_len > 0 {
        Some(node.irqs[0].intid)
    } else {
        None
    };

    // Match compatible strings in FDT specificity order (most specific first)
    // without allocating `DeviceDesc` strings for unmatched FDT nodes.
    for i in 0..node.compatible_len {
        let Some(ref compat) = node.compatible[i] else {
            continue;
        };

        if let Some((drv, desc)) = registry::find_matching_platform_driver(
            compat,
            mmio_base,
            mmio_size,
            irq,
            &node.name,
        ) {
            match drv.probe(&desc) {
                Ok(()) => {
                    // `virtio-mmio-bus` records its own child virtio devices;
                    // record all concrete platform drivers directly.
                    if drv.name() != "virtio-mmio-bus" {
                        registry::record_device(&desc, drv.name());
                    }
                    return;
                }
                Err(e) => {
                    // ENODEV is normal for optional features (e.g. fw_cfg without ramfb).
                    if e != ENODEV {
                        kprintln!(
                            "drivers: probe failed for {} ({}): errno {}",
                            desc.name,
                            drv.name(),
                            e.0
                        );
                    }
                }
            }
        }
    }
}

/// Platform driver for `"virtio,mmio"` transport slots.
/// Discovers VirtIO device IDs and probes registered `BusKind::VirtioMmio` drivers.
pub struct VirtioMmioBusDriver;

pub static VIRTIO_MMIO_BUS: VirtioMmioBusDriver = VirtioMmioBusDriver;

impl Driver for VirtioMmioBusDriver {
    fn name(&self) -> &'static str {
        "virtio-mmio-bus"
    }

    fn bus(&self) -> BusKind {
        BusKind::Platform
    }

    fn matches(&self, desc: &DeviceDesc) -> bool {
        desc.compatible == "virtio,mmio"
    }

    fn matches_platform_compat(&self, compat: &str) -> Option<bool> {
        Some(compat == "virtio,mmio")
    }

    fn probe(&self, desc: &DeviceDesc) -> KResult<()> {
        if desc.mmio_base == 0 || desc.mmio_size == 0 {
            return Err(ENODEV);
        }

        let va = map_mmio(desc.mmio_base, desc.mmio_size as usize, CacheAttr::Device)?;
        let magic_val =
            unsafe { (((va as usize) + VIRTIO_MMIO_MAGIC) as *const u32).read_volatile() };
        if magic_val != VIRTIO_MAGIC_VALUE {
            return Err(ENODEV);
        }

        let version =
            unsafe { (((va as usize) + VIRTIO_MMIO_VERSION) as *const u32).read_volatile() };
        if version != 1 && version != 2 {
            return Err(ENODEV);
        }

        let device_id =
            unsafe { (((va as usize) + VIRTIO_MMIO_DEVICE_ID) as *const u32).read_volatile() };
        // DeviceID == 0 means an empty virtio-mmio slot on QEMU virt.
        if device_id == 0 {
            return Err(ENODEV);
        }

        let slot = VIRTIO_SLOT_IDX.fetch_add(1, Ordering::Relaxed);
        let child_name = format!("virtio{}", slot);
        let compat = format!("virtio,device-id-{}", device_id);

        let child = DeviceDesc {
            bus: BusKind::VirtioMmio,
            name: child_name,
            compatible: compat,
            mmio_base: desc.mmio_base,
            mmio_size: desc.mmio_size,
            irq: desc.irq,
            virtio_device_id: device_id,
        };

        if let Some(drv) = registry::find_matching_driver(&child) {
            match drv.probe(&child) {
                Ok(()) => {
                    registry::record_device(&child, drv.name());
                }
                Err(e) => {
                    if e != ENODEV {
                        kprintln!(
                            "drivers: virtio{} (id={}) probe {} failed: errno {}",
                            slot,
                            device_id,
                            drv.name(),
                            e.0
                        );
                    }
                    registry::record_device(&child, "unbound");
                }
            }
        } else {
            // Note: VirtIO Net (id=1) intentionally remains unbound/disabled by default
            // unless explicitly enabled, honoring zero-network privacy defaults.
            let label: &'static str = match device_id {
                1 => "disabled-by-policy(net)",
                _ => "unbound",
            };
            registry::record_device(&child, label);
        }

        Ok(())
    }
}
