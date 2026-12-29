//! x86_64 PCI Configuration Space scanner (ports 0xCF8 / 0xCFC).
//! Scans all 256 buses and supports both MMIO and I/O-port BARs.

use alloc::vec::Vec;
use core::arch::asm;

const PCI_CONFIG_ADDR: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

#[derive(Clone, Copy, Debug)]
pub struct PciDevice {
    pub bus: u8,
    pub slot: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
}

#[inline]
unsafe fn outl(port: u16, val: u32) {
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let ret: u32;
    unsafe {
        asm!("in eax, dx", in("dx") port, out("eax") ret, options(nomem, nostack, preserves_flags));
    }
    ret
}

pub fn read_u32(bus: u8, slot: u8, func: u8, offset: u8) -> u32 {
    let addr: u32 = 0x8000_0000
        | ((bus as u32) << 16)
        | ((slot as u32) << 11)
        | ((func as u32) << 8)
        | ((offset as u32) & 0xFC);
    unsafe {
        outl(PCI_CONFIG_ADDR, addr);
        inl(PCI_CONFIG_DATA)
    }
}

pub fn write_u32(bus: u8, slot: u8, func: u8, offset: u8, val: u32) {
    let addr: u32 = 0x8000_0000
        | ((bus as u32) << 16)
        | ((slot as u32) << 11)
        | ((func as u32) << 8)
        | ((offset as u32) & 0xFC);
    unsafe {
        outl(PCI_CONFIG_ADDR, addr);
        outl(PCI_CONFIG_DATA, val);
    }
}

/// Enumerates all PCI devices matching a given class code across all 256 buses.
pub fn list_devices_by_class(target_class: u8) -> Vec<PciDevice> {
    let mut found = Vec::new();
    for bus in 0..=255u8 {
        for slot in 0..32u8 {
            let id = read_u32(bus, slot, 0, 0x00);
            if (id & 0xFFFF) as u16 == 0xFFFF {
                continue;
            }
            let header = (read_u32(bus, slot, 0, 0x0C) >> 16) as u8;
            let max_func = if (header & 0x80) != 0 { 8u8 } else { 1u8 };
            for func in 0..max_func {
                let fid = read_u32(bus, slot, func, 0x00);
                let vendor_id = (fid & 0xFFFF) as u16;
                if vendor_id == 0xFFFF {
                    continue;
                }
                let device_id = ((fid >> 16) & 0xFFFF) as u16;
                let class_reg = read_u32(bus, slot, func, 0x08);
                let class_code = ((class_reg >> 24) & 0xFF) as u8;
                let subclass = ((class_reg >> 16) & 0xFF) as u8;
                if class_code == target_class {
                    found.push(PciDevice {
                        bus,
                        slot,
                        func,
                        vendor_id,
                        device_id,
                        class_code,
                        subclass,
                    });
                }
            }
        }
    }
    found
}

/// Enumerates all PCI devices across all 256 buses.
pub fn list_all_devices() -> Vec<PciDevice> {
    let mut found = Vec::new();
    for bus in 0..=255u8 {
        for slot in 0..32u8 {
            let id = read_u32(bus, slot, 0, 0x00);
            if (id & 0xFFFF) as u16 == 0xFFFF {
                continue;
            }
            let header = (read_u32(bus, slot, 0, 0x0C) >> 16) as u8;
            let max_func = if (header & 0x80) != 0 { 8u8 } else { 1u8 };
            for func in 0..max_func {
                let fid = read_u32(bus, slot, func, 0x00);
                let vendor_id = (fid & 0xFFFF) as u16;
                if vendor_id == 0xFFFF {
                    continue;
                }
                let device_id = ((fid >> 16) & 0xFFFF) as u16;
                let class_reg = read_u32(bus, slot, func, 0x08);
                found.push(PciDevice {
                    bus,
                    slot,
                    func,
                    vendor_id,
                    device_id,
                    class_code: ((class_reg >> 24) & 0xFF) as u8,
                    subclass: ((class_reg >> 16) & 0xFF) as u8,
                });
            }
        }
    }
    found
}

/// Reads the PCI programming interface byte (class register offset 0x09).
pub fn read_prog_if(dev: PciDevice) -> u8 {
    ((read_u32(dev.bus, dev.slot, dev.func, 0x08) >> 8) & 0xFF) as u8
}

/// Enumerates all PCI network controllers (class code 0x02) across all 256 buses.
pub fn list_network_devices() -> Vec<PciDevice> {
    list_devices_by_class(0x02)
}

/// Enumerates all PCI mass storage controllers (class code 0x01) across all 256 buses.
pub fn list_storage_devices() -> Vec<PciDevice> {
    list_devices_by_class(0x01)
}

/// Reads a BAR (index 0..=5) physical MMIO base address (supports 32-bit and 64-bit BARs).
pub fn read_bar_mmio(dev: PciDevice, bar_idx: u8) -> Option<u64> {
    let offset = 0x10 + bar_idx * 4;
    let bar = read_u32(dev.bus, dev.slot, dev.func, offset);
    if (bar & 0x01) != 0 || bar == 0 {
        return None;
    }
    let bar_type = (bar >> 1) & 0x03;
    let base_low = (bar & 0xFFFF_FFF0) as u64;
    if bar_type == 0x02 && bar_idx < 5 {
        let bar_hi = read_u32(dev.bus, dev.slot, dev.func, offset + 4) as u64;
        Some((bar_hi << 32) | base_low)
    } else {
        Some(base_low)
    }
}

/// Reads a BAR (index 0..=5) I/O port base address.
pub fn read_bar_io(dev: PciDevice, bar_idx: u8) -> Option<u16> {
    let offset = 0x10 + bar_idx * 4;
    let bar = read_u32(dev.bus, dev.slot, dev.func, offset);
    if (bar & 0x01) == 0 {
        return None;
    }
    let port = (bar & 0xFFFC) as u16;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

/// Finds the first I/O-port BAR on a PCI device.
pub fn find_io_bar(dev: PciDevice) -> Option<u16> {
    for i in 0..6u8 {
        if let Some(p) = read_bar_io(dev, i) {
            return Some(p);
        }
    }
    None
}

/// Enables PCI I/O Space (bit 0), Memory Space (bit 1), and Bus Mastering / DMA (bit 2).
pub fn enable_bus_master(dev: PciDevice) {
    let cmd = read_u32(dev.bus, dev.slot, dev.func, 0x04);
    // Keep only the command register (low 16 bits); the status half contains W1C bits.
    write_u32(dev.bus, dev.slot, dev.func, 0x04, (cmd & 0xFFFF) | 0x07);
}
