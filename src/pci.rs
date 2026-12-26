//! Minimal x86_64 PCI Configuration Space scanner (ports 0xCF8 / 0xCFC).

use crate::io::{inb, outb};
use core::arch::asm;

const PCI_CONFIG_ADDR: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

#[derive(Clone, Copy, Debug)]
pub struct PciDevice {
    pub bus: u8,
    pub slot: u8,
    pub func: u8,
    #[allow(dead_code)]
    pub vendor_id: u16,
    pub device_id: u16,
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

/// Scans PCI buses for a matching vendor ID and any device ID from `device_ids`.
pub fn find_device(vendor: u16, device_ids: &[u16]) -> Option<PciDevice> {
    // Keep unused imports silent if future byte helpers aren't needed
    let _ = (inb, outb);
    for bus in 0..=8u8 {
        for slot in 0..32u8 {
            let id = read_u32(bus, slot, 0, 0x00);
            let v = (id & 0xFFFF) as u16;
            if v == 0xFFFF {
                continue;
            }
            let header = (read_u32(bus, slot, 0, 0x0C) >> 16) as u8;
            let max_func = if (header & 0x80) != 0 { 8u8 } else { 1u8 };
            for func in 0..max_func {
                let fid = read_u32(bus, slot, func, 0x00);
                let fv = (fid & 0xFFFF) as u16;
                let fd = ((fid >> 16) & 0xFFFF) as u16;
                if fv == vendor && device_ids.contains(&fd) {
                    return Some(PciDevice {
                        bus,
                        slot,
                        func,
                        vendor_id: fv,
                        device_id: fd,
                    });
                }
            }
        }
    }
    None
}

/// Reads the physical MMIO base address from BAR0 (handles 32-bit and 64-bit BARs).
pub fn read_bar0_mmio(dev: PciDevice) -> Option<u64> {
    let bar0 = read_u32(dev.bus, dev.slot, dev.func, 0x10);
    // Bit 0 == 1 means I/O space, not MMIO
    if (bar0 & 0x01) != 0 {
        return None;
    }
    let bar_type = (bar0 >> 1) & 0x03;
    let base_low = (bar0 & 0xFFFF_FFF0) as u64;
    if bar_type == 0x02 {
        let bar1 = read_u32(dev.bus, dev.slot, dev.func, 0x14) as u64;
        Some((bar1 << 32) | base_low)
    } else {
        Some(base_low)
    }
}

/// Enables PCI Memory Space Access (bit 1) and Bus Mastering / DMA (bit 2).
pub fn enable_mmio_and_bus_master(dev: PciDevice) {
    let cmd = read_u32(dev.bus, dev.slot, dev.func, 0x04);
    write_u32(dev.bus, dev.slot, dev.func, 0x04, cmd | 0x06);
}
