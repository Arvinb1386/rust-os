//! ACPI table discovery powered by `rust-osdev/acpi` (Phase 2).
//!
//! Uses Limine's RSDP response and HHDM mapping to parse ACPI tables cleanly in
//! `no_std`, recording CPU/APIC counts and firmware revision for future SMP &
//! power-management drivers.

use core::ptr::NonNull;

use acpi::{AcpiHandler, AcpiTables, PhysicalMapping};
use spin::Once;

#[derive(Clone, Copy, Debug)]
pub struct AcpiSummary {
    pub revision: u8,
    pub cpu_count: usize,
    pub rsdp_phys: u64,
    pub has_apic: bool,
}

static ACPI_SUMMARY: Once<AcpiSummary> = Once::new();

#[derive(Clone, Copy)]
struct HhdmAcpiHandler {
    hhdm_offset: u64,
}

impl AcpiHandler for HhdmAcpiHandler {
    unsafe fn map_physical_region<T>(
        &self,
        physical_address: usize,
        size: usize,
    ) -> PhysicalMapping<Self, T> {
        let virt = (self.hhdm_offset + physical_address as u64) as *mut T;
        unsafe {
            PhysicalMapping::new(
                physical_address,
                NonNull::new_unchecked(virt),
                size,
                size,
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

    let mut cpu_count = 1usize;
    let mut has_apic = false;
    if let Ok(platform) = tables.platform_info() {
        if let Some(proc_info) = platform.processor_info {
            // Count BSP (1) + all enabled APs.
            cpu_count = 1 + proc_info.application_processors.len();
        }
        if matches!(platform.interrupt_model, acpi::platform::InterruptModel::Apic(_)) {
            has_apic = true;
        }
    }

    let summary = AcpiSummary {
        revision: tables.revision(),
        cpu_count,
        rsdp_phys,
        has_apic,
    };
    ACPI_SUMMARY.call_once(|| summary);
    Some(summary)
}

#[allow(dead_code)]
pub fn summary() -> Option<AcpiSummary> {
    ACPI_SUMMARY.get().copied()
}
