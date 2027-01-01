//! VirtIO PCI bus scanner & device classifier (vendor `0x1AF4`, legacy & modern IDs).

use alloc::vec::Vec;
use crate::sync::Mutex;

use crate::driver::{self, DriverKind};
use crate::pci;

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioDeviceKind {
    Net,
    Block,
    Console,
    Balloon,
    Gpu,
    Input,
    Other(u16),
}

#[derive(Clone, Copy, Debug)]
pub struct VirtioDevice {
    pub kind: VirtioDeviceKind,
    pub bus: u8,
    pub slot: u8,
    pub device_id: u16,
    pub modern: bool,
}

static VIRTIO_DEVICES: Mutex<Vec<VirtioDevice>> = Mutex::new(Vec::new());

fn classify(device_id: u16) -> Option<(VirtioDeviceKind, &'static str, DriverKind, bool)> {
    match device_id {
        // Legacy transitional IDs (0x1000..=0x103F)
        0x1000 => Some((VirtioDeviceKind::Net, "virtio-net", DriverKind::Network, false)),
        0x1001 => Some((VirtioDeviceKind::Block, "virtio-blk", DriverKind::Storage, false)),
        0x1002 => Some((VirtioDeviceKind::Balloon, "virtio-balloon", DriverKind::Platform, false)),
        0x1003 => Some((VirtioDeviceKind::Console, "virtio-console", DriverKind::Input, false)),
        // Modern VirtIO 1.0+ IDs (0x1040 + device_type)
        0x1041 => Some((VirtioDeviceKind::Net, "virtio-net", DriverKind::Network, true)),
        0x1042 => Some((VirtioDeviceKind::Block, "virtio-blk", DriverKind::Storage, true)),
        0x1043 => Some((VirtioDeviceKind::Console, "virtio-console", DriverKind::Input, true)),
        0x1045 => Some((VirtioDeviceKind::Balloon, "virtio-balloon", DriverKind::Platform, true)),
        0x1050 => Some((VirtioDeviceKind::Gpu, "virtio-gpu", DriverKind::Display, true)),
        0x1052 => Some((VirtioDeviceKind::Input, "virtio-input", DriverKind::Input, true)),
        id if (0x1000..=0x107F).contains(&id) => {
            Some((VirtioDeviceKind::Other(id), "virtio-dev", DriverKind::Bus, id >= 0x1040))
        }
        _ => None,
    }
}

/// Scans all PCI buses for VirtIO devices and registers them in `DriverRegistry`.
pub fn init() -> usize {
    let mut count = 0usize;
    for dev in pci::list_all_devices() {
        if dev.vendor_id != VIRTIO_VENDOR_ID {
            continue;
        }
        let Some((kind, name, dkind, modern)) = classify(dev.device_id) else {
            continue;
        };
        VIRTIO_DEVICES.lock().push(VirtioDevice {
            kind,
            bus: dev.bus,
            slot: dev.slot,
            device_id: dev.device_id,
            modern,
        });
        driver::register(name, dkind, dev.bus, dev.slot, kind == VirtioDeviceKind::Net);
        count += 1;
    }
    count
}

#[allow(dead_code)]
pub fn devices() -> Vec<VirtioDevice> {
    VIRTIO_DEVICES.lock().clone()
}
