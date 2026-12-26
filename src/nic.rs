//! Unified auto-detecting network card manager.
//!
//! Scans all 256 PCI buses for network controllers (class 0x02) and automatically
//! initializes the first supported driver:
//!   1. Intel e1000 / e1000e (VirtualBox PRO/1000, VMware, QEMU, desktops)
//!   2. AMD PCnet-PCI II / PCnet-FAST III (VirtualBox default for Other/Unknown 64-bit)
//!   3. Realtek RTL8139 (QEMU, Bochs, classic Realtek hardware)
//!   4. VirtIO-Net Legacy PCI (KVM, Proxmox, QEMU)

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicU16, Ordering};

use crate::{e1000, pci, pcnet, rtl8139, serial, virtio_net};

const DRV_NONE: u8 = 0;
const DRV_E1000: u8 = 1;
const DRV_PCNET: u8 = 2;
const DRV_RTL8139: u8 = 3;
const DRV_VIRTIO: u8 = 4;

static ACTIVE_DRIVER: AtomicU8 = AtomicU8::new(DRV_NONE);
static UNKNOWN_VENDOR: AtomicU16 = AtomicU16::new(0);
static UNKNOWN_DEVICE: AtomicU16 = AtomicU16::new(0);

#[derive(Clone, Copy, Debug)]
pub struct NicInfo {
    pub present: bool,
    pub link_up: bool,
    pub pci_bus: u8,
    pub pci_slot: u8,
    pub device_id: u16,
    pub mac: [u8; 6],
    pub tx_packets: u64,
    pub rx_packets: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct NicStatus {
    pub present: bool,
    pub driver_name: &'static str,
    pub link_up: bool,
    pub pci_bus: u8,
    pub pci_slot: u8,
    pub device_id: u16,
    pub mac: [u8; 6],
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub unknown_pci: Option<(u16, u16)>,
}

pub fn init_auto(hhdm_offset: u64) -> NicStatus {
    let devs = pci::list_network_devices();
    serial::_print(format_args!(
        "[INFO] PCI network scan: {} controller(s) found\n",
        devs.len()
    ));

    for dev in &devs {
        serial::_print(format_args!(
            "       - PCI {:02x}:{:02x}.{}  {:04x}:{:04x} (class {:02x}:{:02x})\n",
            dev.bus, dev.slot, dev.func, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass
        ));
    }

    // Try supported drivers in priority order
    for &dev in &devs {
        if dev.vendor_id == e1000::INTEL_VENDOR_ID
            && e1000::E1000_DEVICE_IDS.contains(&dev.device_id)
            && e1000::init_device(dev, hhdm_offset).is_some()
        {
            ACTIVE_DRIVER.store(DRV_E1000, Ordering::Release);
            return info();
        }
        if dev.vendor_id == pcnet::AMD_VENDOR_ID
            && pcnet::PCNET_DEVICE_IDS.contains(&dev.device_id)
            && pcnet::init_device(dev, hhdm_offset).is_some()
        {
            ACTIVE_DRIVER.store(DRV_PCNET, Ordering::Release);
            return info();
        }
        if dev.vendor_id == rtl8139::REALTEK_VENDOR_ID
            && rtl8139::RTL8139_DEVICE_IDS.contains(&dev.device_id)
            && rtl8139::init_device(dev, hhdm_offset).is_some()
        {
            ACTIVE_DRIVER.store(DRV_RTL8139, Ordering::Release);
            return info();
        }
        if dev.vendor_id == virtio_net::VIRTIO_VENDOR_ID
            && virtio_net::VIRTIO_NET_DEVICE_IDS.contains(&dev.device_id)
            && virtio_net::init_device(dev, hhdm_offset).is_some()
        {
            ACTIVE_DRIVER.store(DRV_VIRTIO, Ordering::Release);
            return info();
        }
    }

    // Remember first unsupported network device so GUI can display exact PCI ID
    if let Some(first) = devs.first() {
        UNKNOWN_VENDOR.store(first.vendor_id, Ordering::Relaxed);
        UNKNOWN_DEVICE.store(first.device_id, Ordering::Relaxed);
    }

    ACTIVE_DRIVER.store(DRV_NONE, Ordering::Release);
    info()
}

pub fn info() -> NicStatus {
    let drv = ACTIVE_DRIVER.load(Ordering::Acquire);
    let (name, raw) = match drv {
        DRV_E1000 => ("Intel e1000", e1000::info()),
        DRV_PCNET => ("AMD PCnet", pcnet::info()),
        DRV_RTL8139 => ("Realtek RTL8139", rtl8139::info()),
        DRV_VIRTIO => ("VirtIO-Net", virtio_net::info()),
        _ => {
            let uv = UNKNOWN_VENDOR.load(Ordering::Relaxed);
            let ud = UNKNOWN_DEVICE.load(Ordering::Relaxed);
            return NicStatus {
                present: false,
                driver_name: "None",
                link_up: false,
                pci_bus: 0,
                pci_slot: 0,
                device_id: 0,
                mac: [0; 6],
                tx_packets: 0,
                rx_packets: 0,
                unknown_pci: if uv != 0 { Some((uv, ud)) } else { None },
            };
        }
    };

    NicStatus {
        present: raw.present,
        driver_name: name,
        link_up: raw.link_up,
        pci_bus: raw.pci_bus,
        pci_slot: raw.pci_slot,
        device_id: raw.device_id,
        mac: raw.mac,
        tx_packets: raw.tx_packets,
        rx_packets: raw.rx_packets,
        unknown_pci: None,
    }
}

pub fn mac_addr() -> [u8; 6] {
    info().mac
}

pub fn send_frame(frame: &[u8]) -> bool {
    match ACTIVE_DRIVER.load(Ordering::Acquire) {
        DRV_E1000 => e1000::send_frame(frame),
        DRV_PCNET => pcnet::send_frame(frame),
        DRV_RTL8139 => rtl8139::send_frame(frame),
        DRV_VIRTIO => virtio_net::send_frame(frame),
        _ => false,
    }
}

pub fn recv_frame() -> Option<Vec<u8>> {
    match ACTIVE_DRIVER.load(Ordering::Acquire) {
        DRV_E1000 => e1000::recv_frame(),
        DRV_PCNET => pcnet::recv_frame(),
        DRV_RTL8139 => rtl8139::recv_frame(),
        DRV_VIRTIO => virtio_net::recv_frame(),
        _ => None,
    }
}
