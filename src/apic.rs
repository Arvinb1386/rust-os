//! Local APIC, IOAPIC, and APIC Timer driver (x86_64).
//!
//! Maps the Local APIC and IOAPIC MMIO pages uncacheable via `memory::map_mmio`,
//! enables the software-enable bit in `SVR`, probes IOAPIC version/redirection
//! entry count, and calibrates the Local APIC timer against the PIT.
//!
//! Legacy PIC/PIT remain active until IDT vector migration is enabled, so all
//! existing IRQs (timer, keyboard, mouse) continue working safely.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

use spin::Once;

use crate::acpi_info::AcpiSummary;
use crate::{interrupts, memory};

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_BSP: u64 = 1 << 8;

// Local APIC register offsets (MMIO, 16-byte aligned).
const LAPIC_ID: usize = 0x020;
const LAPIC_VER: usize = 0x030;
const LAPIC_TPR: usize = 0x080;
const LAPIC_EOI: usize = 0x0B0;
const LAPIC_SVR: usize = 0x0F0;
const LAPIC_ICR_LO: usize = 0x300;
const LAPIC_ICR_HI: usize = 0x310;
const LAPIC_LVT_TIMER: usize = 0x320;
const LAPIC_TIMER_INIT: usize = 0x380;
const LAPIC_TIMER_CUR: usize = 0x390;
const LAPIC_TIMER_DIV: usize = 0x3E0;

// SVR flags
const SVR_ENABLE: u32 = 1 << 8;
pub const SPURIOUS_VECTOR: u8 = 0xFF;

// LVT Timer flags
const LVT_MASKED: u32 = 1 << 16;
const LVT_PERIODIC: u32 = 1 << 17;

// IOAPIC MMIO register window
const IOAPIC_REGSEL: usize = 0x00;
const IOAPIC_WIN: usize = 0x10;
const IOAPIC_VER: u32 = 0x01;

#[derive(Clone, Copy, Debug)]
pub struct ApicInfo {
    pub lapic_phys: u64,
    pub lapic_virt: usize,
    pub lapic_id: u8,
    pub lapic_version: u8,
    pub is_bsp: bool,
    pub ioapic_virt: Option<usize>,
    pub ioapic_version: u8,
    pub ioapic_max_redirs: u8,
    pub ioapic_gsi_base: u32,
    pub timer_ticks_per_10ms: u32,
}

static APIC_INFO: Once<ApicInfo> = Once::new();

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
unsafe fn lapic_read(base: usize, reg: usize) -> u32 {
    unsafe { read_volatile((base + reg) as *const u32) }
}

#[inline]
unsafe fn lapic_write(base: usize, reg: usize, val: u32) {
    unsafe { write_volatile((base + reg) as *mut u32, val) }
}

#[inline]
pub unsafe fn ioapic_read(base: usize, reg: u32) -> u32 {
    unsafe {
        write_volatile((base + IOAPIC_REGSEL) as *mut u32, reg);
        read_volatile((base + IOAPIC_WIN) as *const u32)
    }
}

#[inline]
#[allow(dead_code)]
pub unsafe fn ioapic_write(base: usize, reg: u32, val: u32) {
    unsafe {
        write_volatile((base + IOAPIC_REGSEL) as *mut u32, reg);
        write_volatile((base + IOAPIC_WIN) as *mut u32, val);
    }
}

/// Initializes the Local APIC and probes the IOAPIC discovered from ACPI MADT.
pub fn init(acpi: AcpiSummary, hhdm_offset: u64) -> Option<ApicInfo> {
    if !acpi.has_apic || hhdm_offset == 0 {
        return None;
    }

    let msr = unsafe { rdmsr(IA32_APIC_BASE_MSR) };
    let is_bsp = (msr & APIC_BASE_BSP) != 0;
    let lapic_phys = if acpi.lapic_addr != 0 {
        acpi.lapic_addr
    } else {
        msr & 0x000F_FFFF_FFFF_F000
    };

    // Ensure hardware LAPIC enable bit is set in IA32_APIC_BASE.
    if (msr & APIC_BASE_ENABLE) == 0 {
        unsafe { wrmsr(IA32_APIC_BASE_MSR, msr | APIC_BASE_ENABLE) };
    }

    let lapic_virt = memory::map_mmio(lapic_phys, memory::PAGE_SIZE, hhdm_offset)?;

    let (lapic_id, lapic_version) = unsafe {
        // Accept all interrupt priorities and software-enable the LAPIC.
        lapic_write(lapic_virt, LAPIC_TPR, 0);
        lapic_write(lapic_virt, LAPIC_SVR, SVR_ENABLE | (SPURIOUS_VECTOR as u32));
        // Keep APIC timer masked while calibrating.
        lapic_write(lapic_virt, LAPIC_LVT_TIMER, LVT_MASKED);
        let id = (lapic_read(lapic_virt, LAPIC_ID) >> 24) as u8;
        let ver = (lapic_read(lapic_virt, LAPIC_VER) & 0xFF) as u8;
        (id, ver)
    };

    let mut ioapic_virt = None;
    let mut ioapic_version = 0u8;
    let mut ioapic_max_redirs = 0u8;
    if let Some(io_phys) = acpi.ioapic_addr {
        if let Some(virt) = memory::map_mmio(io_phys, memory::PAGE_SIZE, hhdm_offset) {
            let ver_reg = unsafe { ioapic_read(virt, IOAPIC_VER) };
            ioapic_virt = Some(virt);
            ioapic_version = (ver_reg & 0xFF) as u8;
            ioapic_max_redirs = (((ver_reg >> 16) & 0xFF) + 1) as u8;
        }
    }

    let info = ApicInfo {
        lapic_phys,
        lapic_virt,
        lapic_id,
        lapic_version,
        is_bsp,
        ioapic_virt,
        ioapic_version,
        ioapic_max_redirs,
        ioapic_gsi_base: acpi.ioapic_gsi_base,
        timer_ticks_per_10ms: 0,
    };
    APIC_INFO.call_once(|| info);
    Some(info)
}

/// Calibrates the Local APIC timer frequency against one PIT tick (`10ms` at 100 Hz).
/// Call only after `interrupts::enable()` so `interrupts::ticks()` advances.
pub fn calibrate_timer() -> Option<u32> {
    let base = APIC_INFO.get()?.lapic_virt;
    let start_tick = interrupts::ticks();
    unsafe {
        // Divide by 16.
        lapic_write(base, LAPIC_TIMER_DIV, 0x03);
        lapic_write(base, LAPIC_LVT_TIMER, LVT_MASKED);
        lapic_write(base, LAPIC_TIMER_INIT, u32::MAX);
    }

    // Bounded wait for 1 PIT tick (avoids hanging if timer IRQ is unavailable).
    let mut spins = 0u32;
    while interrupts::ticks() == start_tick && spins < 50_000_000 {
        core::hint::spin_loop();
        spins += 1;
    }

    let elapsed = unsafe {
        let cur = lapic_read(base, LAPIC_TIMER_CUR);
        lapic_write(base, LAPIC_TIMER_INIT, 0);
        u32::MAX.saturating_sub(cur)
    };
    Some(elapsed)
}

/// Arms the Local APIC timer in periodic mode on `vector` using a calibrated `initial_count`.
#[allow(dead_code)]
pub fn start_periodic_timer(vector: u8, initial_count: u32) {
    if let Some(info) = APIC_INFO.get() {
        unsafe {
            lapic_write(info.lapic_virt, LAPIC_TIMER_DIV, 0x03);
            lapic_write(info.lapic_virt, LAPIC_LVT_TIMER, LVT_PERIODIC | (vector as u32));
            lapic_write(info.lapic_virt, LAPIC_TIMER_INIT, initial_count.max(1));
        }
    }
}

/// Sends End-Of-Interrupt to the Local APIC.
#[inline]
#[allow(dead_code)]
pub fn eoi() {
    if let Some(info) = APIC_INFO.get() {
        unsafe { lapic_write(info.lapic_virt, LAPIC_EOI, 0) };
    }
}

/// Sends an Inter-Processor Interrupt (IPI) to `target_lapic_id` via ICR.
#[allow(dead_code)]
pub fn send_ipi(target_lapic_id: u8, icr_low: u32) -> bool {
    let Some(info) = APIC_INFO.get() else {
        return false;
    };
    let base = info.lapic_virt;
    unsafe {
        lapic_write(base, LAPIC_ICR_HI, (target_lapic_id as u32) << 24);
        lapic_write(base, LAPIC_ICR_LO, icr_low);
        // Bounded wait for delivery status bit (bit 12) to clear.
        for _ in 0..100_000 {
            if (lapic_read(base, LAPIC_ICR_LO) & (1 << 12)) == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
    }
    false
}

#[allow(dead_code)]
pub fn info() -> Option<ApicInfo> {
    APIC_INFO.get().copied()
}
