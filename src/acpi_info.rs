//! ACPI table discovery powered by `rust-osdev/acpi` (Phase 2).
//!
//! Uses Limine's RSDP response and HHDM mapping to parse ACPI tables cleanly in
//! stable `no_std` (zero nightly features), recording CPU/APIC counts from MADT
//! and ACPI revision for future SMP & power-management drivers.

use core::ptr::NonNull;

use acpi::madt::{Madt, MadtEntry};
use acpi::{AcpiHandler, AcpiTables, PhysicalMapping};
use spin::Once;

use crate::memory;

#[derive(Clone, Copy, Debug)]
pub struct AcpiSummary {
    pub revision: u8,
    pub cpu_count: usize,
    pub rsdp_phys: u64,
    pub has_apic: bool,
    pub lapic_addr: u64,
    pub ioapic_addr: Option<u64>,
    pub ioapic_gsi_base: u32,
    pub ap_lapic_ids: [u8; 16],
    pub ap_count: usize,
}

static ACPI_SUMMARY: Once<AcpiSummary> = Once::new();

#[derive(Clone, Copy)]
pub(crate) struct HhdmAcpiHandler {
    hhdm_offset: u64,
}

/// Re-opens the ACPI tables from a physical RSDP address (used by `power`).
pub(crate) fn tables(rsdp_phys: u64, hhdm_offset: u64) -> Option<AcpiTables<HhdmAcpiHandler>> {
    if rsdp_phys == 0 || hhdm_offset == 0 {
        return None;
    }
    let handler = HhdmAcpiHandler { hhdm_offset };
    unsafe { AcpiTables::from_rsdp(handler, rsdp_phys as usize) }.ok()
}

impl AcpiHandler for HhdmAcpiHandler {
    unsafe fn map_physical_region<T>(
        &self,
        physical_address: usize,
        size: usize,
    ) -> PhysicalMapping<Self, T> {
        let mapped_size = size.max(core::mem::size_of::<T>()).max(1);
        let virt_addr = memory::map_mmio(physical_address as u64, mapped_size, self.hhdm_offset)
            .unwrap_or((self.hhdm_offset + physical_address as u64) as usize);
        let virt = virt_addr as *mut T;
        unsafe {
            PhysicalMapping::new(
                physical_address,
                NonNull::new_unchecked(virt),
                mapped_size,
                mapped_size,
                *self,
            )
        }
    }

    fn unmap_physical_region<T>(_region: &PhysicalMapping<Self, T>) {
        // HHDM mappings stay permanently mapped for the lifetime of the kernel.
    }
}

/// Parses ACPI tables from Limine's RSDP address (virtual or physical).
pub fn init(rsdp_addr: u64, hhdm_offset: u64) -> Option<AcpiSummary> {
    if rsdp_addr == 0 || hhdm_offset == 0 {
        return None;
    }
    let rsdp_phys = if rsdp_addr >= hhdm_offset {
        rsdp_addr - hhdm_offset
    } else {
        rsdp_addr
    };
    let handler = HhdmAcpiHandler { hhdm_offset };
    let tables = unsafe { AcpiTables::from_rsdp(handler, rsdp_phys as usize) }.ok()?;

    let mut cpu_count = 0usize;
    let mut has_apic = false;
    let mut lapic_addr = 0xFEE0_0000u64;
    let mut ioapic_addr = None;
    let mut ioapic_gsi_base = 0u32;
    let mut ap_lapic_ids = [0u8; 16];
    let mut ap_count = 0usize;
    if let Ok(madt) = tables.find_table::<Madt>() {
        let m = madt.get();
        if m.local_apic_address != 0 {
            lapic_addr = m.local_apic_address as u64;
        }
        for entry in m.entries() {
            match entry {
                MadtEntry::LocalApic(apic) => {
                    has_apic = true;
                    if apic.flags & 1 != 0 {
                        cpu_count += 1;
                        if ap_count < ap_lapic_ids.len() {
                            ap_lapic_ids[ap_count] = apic.apic_id;
                            ap_count += 1;
                        }
                    }
                }
                MadtEntry::LocalX2Apic(x2) => {
                    has_apic = true;
                    if x2.flags & 1 != 0 {
                        cpu_count += 1;
                        if ap_count < ap_lapic_ids.len() && x2.x2apic_id <= u8::MAX as u32 {
                            ap_lapic_ids[ap_count] = x2.x2apic_id as u8;
                            ap_count += 1;
                        }
                    }
                }
                MadtEntry::IoApic(io) => {
                    has_apic = true;
                    if ioapic_addr.is_none() {
                        ioapic_addr = Some(io.io_apic_address as u64);
                        ioapic_gsi_base = io.global_system_interrupt_base;
                    }
                }
                _ => {}
            }
        }
    }

    let summary = AcpiSummary {
        revision: tables.revision(),
        cpu_count: cpu_count.max(1),
        rsdp_phys,
        has_apic,
        lapic_addr,
        ioapic_addr,
        ioapic_gsi_base,
        ap_lapic_ids,
        ap_count,
    };
    ACPI_SUMMARY.call_once(|| summary);
    Some(summary)
}

#[allow(dead_code)]
pub fn summary() -> Option<AcpiSummary> {
    ACPI_SUMMARY.get().copied()
}
