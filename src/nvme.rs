//! NVMe controller discovery and MMIO register probe (PCI class 0x01 / subclass 0x08).

use alloc::vec::Vec;
use core::ptr::read_volatile;

use crate::sync::Mutex;

use crate::driver::{self, DriverKind};
use crate::{memory, pci};

// NVMe register offsets (BAR0 MMIO, NVM Express Base Spec §3.1)
const NVME_REG_CAP: usize = 0x00; // 64-bit
const NVME_REG_VS: usize = 0x08; // 32-bit
const NVME_REG_CSTS: usize = 0x1C; // 32-bit

#[derive(Clone, Copy, Debug)]
pub struct NvmeInfo {
    pub bus: u8,
    pub slot: u8,
    pub bar0_phys: u64,
    pub version_major: u16,
    pub version_minor: u8,
    pub max_queue_entries: u16,
    pub doorbell_stride: u32,
    pub controller_ready: bool,
}

static CONTROLLERS: Mutex<Vec<NvmeInfo>> = Mutex::new(Vec::new());

/// Scans PCI storage devices for NVMe controllers and probes their BAR0 registers.
pub fn init(hhdm_offset: u64) -> usize {
    let mut found = 0usize;
    for dev in pci::list_storage_devices() {
        if dev.subclass != 0x08 || pci::read_prog_if(dev) != 0x02 {
            continue;
        }
        let Some(bar0) = pci::read_bar_mmio(dev, 0) else {
            continue;
        };
        pci::enable_bus_master(dev);
        let Some(virt) = memory::map_mmio(bar0, memory::PAGE_SIZE, hhdm_offset) else {
            continue;
        };
        let (cap, vs, csts) = unsafe {
            let cap_lo = read_volatile((virt + NVME_REG_CAP) as *const u32) as u64;
            let cap_hi = read_volatile((virt + NVME_REG_CAP + 4) as *const u32) as u64;
            let cap = (cap_hi << 32) | cap_lo;
            let vs = read_volatile((virt + NVME_REG_VS) as *const u32);
            let csts = read_volatile((virt + NVME_REG_CSTS) as *const u32);
            (cap, vs, csts)
        };
        let info = NvmeInfo {
            bus: dev.bus,
            slot: dev.slot,
            bar0_phys: bar0,
            version_major: (vs >> 16) as u16,
            version_minor: ((vs >> 8) & 0xFF) as u8,
            max_queue_entries: ((cap & 0xFFFF) as u16).saturating_add(1),
            doorbell_stride: 4u32 << (((cap >> 32) & 0x0F) as u32),
            controller_ready: (csts & 1) != 0,
        };
        CONTROLLERS.lock().push(info);
        driver::register("nvme", DriverKind::Storage, dev.bus, dev.slot, true);
        found += 1;
    }
    found
}

#[allow(dead_code)]
pub fn controllers() -> Vec<NvmeInfo> {
    CONTROLLERS.lock().clone()
}
