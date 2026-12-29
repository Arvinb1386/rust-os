//! SMP (Symmetric Multi-Processing) discovery and Intel INIT/SIPI IPI helpers.
//!
//! Discovers the BSP and all enabled AP LAPIC IDs from ACPI MADT and exposes
//! safe `INIT` / `SIPI` delivery helpers via Local APIC ICR. AP startup remains
//! opt-in so single-CPU QEMU/VirtualBox boots remain deterministic.

use core::sync::atomic::{AtomicUsize, Ordering};

use spin::Once;

use crate::acpi_info::AcpiSummary;
use crate::apic;

// ICR delivery modes (Intel SDM Vol. 3A §10.6.1)
const ICR_LEVEL_ASSERT: u32 = 1 << 14;
const ICR_TRIGGER_LEVEL: u32 = 1 << 15;
const ICR_INIT: u32 = 0x500;
const ICR_STARTUP: u32 = 0x600;

#[derive(Clone, Copy, Debug)]
pub struct CpuTopology {
    pub bsp_lapic_id: u8,
    pub max_cpus: usize,
    pub ap_ids: [u8; 16],
    pub ap_count: usize,
}

static TOPOLOGY: Once<CpuTopology> = Once::new();
static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);

pub fn init(acpi: &AcpiSummary) {
    let bsp_id = apic::info().map(|a| a.lapic_id).unwrap_or(0);
    let topo = CpuTopology {
        bsp_lapic_id: bsp_id,
        max_cpus: acpi.cpu_count.max(1),
        ap_ids: acpi.ap_lapic_ids,
        ap_count: acpi.ap_count,
    };
    TOPOLOGY.call_once(|| topo);
    ONLINE_CPUS.store(1, Ordering::Release);
}

#[allow(dead_code)]
pub fn max_cpus() -> usize {
    TOPOLOGY.get().map(|t| t.max_cpus).unwrap_or(1)
}

#[allow(dead_code)]
pub fn online_cpus() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

#[allow(dead_code)]
pub fn current_cpu_id() -> u8 {
    apic::info().map(|a| a.lapic_id).unwrap_or(0)
}

#[allow(dead_code)]
pub fn topology() -> Option<CpuTopology> {
    TOPOLOGY.get().copied()
}

/// Sends an INIT IPI to reset an Application Processor (AP).
#[allow(dead_code)]
pub fn send_init_ipi(target_lapic_id: u8) -> bool {
    apic::send_ipi(target_lapic_id, ICR_INIT | ICR_LEVEL_ASSERT | ICR_TRIGGER_LEVEL)
}

/// Sends a Startup IPI (SIPI) pointing at real-mode page `start_page` (`phys = start_page << 12`).
#[allow(dead_code)]
pub fn send_sipi(target_lapic_id: u8, start_page: u8) -> bool {
    apic::send_ipi(target_lapic_id, ICR_STARTUP | (start_page as u32))
}
