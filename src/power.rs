//! ACPI power management: S5 shutdown via the FADT PM1 control block,
//! reboot via the FADT reset register with legacy fallbacks, HLT-based idle,
//! and the fixed-feature ACPI power button.
//!
//! The FADT is read through the `acpi` crate from the RSDP that
//! [`crate::acpi_info`] already located. `\_S5` (and the announced sleep
//! states `\_S0`..`\_S5`) are decoded from the DSDT AML stream.

use alloc::string::String;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use acpi::address::{AddressSpace, GenericAddress};
use acpi::fadt::Fadt;
use spin::Once;

use crate::acpi_info;
use crate::driver;
use crate::io::{inw, outb, outw};
use crate::memory;
use crate::serial;

const SLP_EN: u16 = 1 << 13;
const PWRBTN_STS: u16 = 1 << 8;
const PWRBTN_EN: u16 = 1 << 8;

/// ACPI power-state summary + register locations resolved at boot.
#[derive(Clone, Copy, Debug)]
pub struct PowerInfo {
    pub pm1a_cnt: u64,
    pub pm1a_cnt_mmio: bool,
    pub pm1b_cnt: Option<u64>,
    pub pm1b_cnt_mmio: bool,
    pub pm1a_evt: u64,
    pub pm1a_evt_mmio: bool,
    pub pm1a_evt_len: u8,
    pub slp_typ_a: u8,
    pub slp_typ_b: Option<u8>,
    pub slp_typ_from_dsdt: bool,
    pub reset_addr: Option<u64>,
    pub reset_mmio: bool,
    pub reset_value: u8,
    pub power_button_fixed: bool,
    pub power_button_armed: bool,
    /// Which sleep states `S0..=S5` the firmware DSDT declares (`\_Sx` packages).
    pub states: [bool; 6],
    pub idle_policy: &'static str,
    hhdm_offset: u64,
}

static POWER_INFO: Once<PowerInfo> = Once::new();
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

pub fn info() -> Option<PowerInfo> {
    POWER_INFO.get().copied()
}

pub fn idle_policy() -> &'static str {
    POWER_INFO
        .get()
        .map(|i| i.idle_policy)
        .unwrap_or("hlt (interrupts enabled)")
}

/// Human-readable list of the firmware-declared sleep states, e.g. `S3 S4 S5`.
pub fn states_label() -> String {
    let mut s = String::new();
    if let Some(info) = POWER_INFO.get() {
        for (i, present) in info.states.iter().enumerate() {
            if *present {
                if !s.is_empty() {
                    s.push(' ');
                }
                let _ = write!(s, "S{}", i);
            }
        }
    }
    if s.is_empty() {
        s.push_str("S5(assumed)");
    }
    s
}

/// One-line summary used by the System app and boot log.
pub fn summary_line() -> String {
    match POWER_INFO.get() {
        Some(info) => {
            let mut s = String::new();
            let _ = write!(
                s,
                "S5: PM1a_CNT={:#x} SLP_TYP={} ({}), PM1b={}, reset={}, idle={}, states: {}",
                info.pm1a_cnt,
                info.slp_typ_a,
                if info.slp_typ_from_dsdt { "DSDT" } else { "default" },
                match info.pm1b_cnt {
                    Some(a) => alloc::format!("{:#x}", a),
                    None => String::from("none"),
                },
                match info.reset_addr {
                    Some(a) => alloc::format!("{:#x}/{:#x}", a, info.reset_value),
                    None => String::from("none"),
                },
                info.idle_policy,
                states_label()
            );
            s
        }
        None => String::from("ACPI power unavailable (QEMU port fallback only)"),
    }
}

pub fn init(rsdp_phys: u64, hhdm_offset: u64) {
    if hhdm_offset == 0 || rsdp_phys == 0 {
        serial::_print(format_args!("[WARN] ACPI power: no RSDP, using QEMU port fallbacks\n"));
        driver::register("acpi-power", driver::DriverKind::Platform, 0, 0, false);
        return;
    }
    let Some(tables) = acpi_info::tables(rsdp_phys, hhdm_offset) else {
        serial::_print(format_args!("[WARN] ACPI power: ACPI tables unavailable\n"));
        driver::register("acpi-power", driver::DriverKind::Platform, 0, 0, false);
        return;
    };
    let Ok(fadt_map) = tables.find_table::<Fadt>() else {
        serial::_print(format_args!("[WARN] ACPI power: FADT missing\n"));
        driver::register("acpi-power", driver::DriverKind::Platform, 0, 0, false);
        return;
    };
    let fadt = fadt_map.get();

    let (pm1a_cnt, pm1a_cnt_mmio) = match fadt.pm1a_control_block() {
        Ok(a) if a.address != 0 => (a.address, reg_is_mmio(&a)),
        _ => (0, false),
    };
    let (pm1b_cnt, pm1b_cnt_mmio) = match fadt.pm1b_control_block() {
        Ok(Some(a)) if a.address != 0 => (Some(a.address), reg_is_mmio(&a)),
        _ => (None, false),
    };
    let (pm1a_evt, pm1a_evt_mmio, pm1a_evt_len) = match fadt.pm1a_event_block() {
        Ok(a) if a.address != 0 => (a.address, reg_is_mmio(&a), (a.bit_width / 8).max(4)),
        _ => (0, false, 0),
    };

    let (reset_addr, reset_mmio, reset_value) = match fadt.reset_register() {
        Ok(a) if a.address != 0 && fadt.reset_value != 0 => (Some(a.address), reg_is_mmio(&a), fadt.reset_value),
        _ => (None, false, 0),
    };
    let fadt_flags = fadt.flags;
    let power_button_fixed = !fadt_flags.power_button_is_control_method();

    let mut states = [false; 6];
    let mut slp_typ_a = 0u8;
    let mut slp_typ_b = None;
    let mut slp_typ_from_dsdt = false;
    if let Ok(aml) = tables.dsdt()
        && aml.length > 0
    {
        let len = aml.length as usize;
        if let Some(virt) = memory::map_mmio(aml.address as u64, len, hhdm_offset) {
            let bytes = unsafe { core::slice::from_raw_parts(virt as *const u8, len) };
            for (i, present) in states.iter_mut().enumerate() {
                *present = find_named_object(bytes, b'0' + i as u8);
            }
            if let Some((a, b)) = find_sleep_package(bytes, *b"_S5_") {
                slp_typ_a = a;
                slp_typ_b = b;
                slp_typ_from_dsdt = true;
                states[5] = true;
            }
        }
    }
    if slp_typ_b.is_none() && pm1b_cnt.is_some() {
        slp_typ_b = Some(slp_typ_a);
    }

    let mut power_button_armed = false;
    if power_button_fixed && pm1a_evt != 0 && pm1a_evt_len >= 4 {
        arm_power_button(pm1a_evt, pm1a_evt_mmio, hhdm_offset);
        power_button_armed = true;
    }

    let idle = "hlt (C1) + power-button poll";
    let info = PowerInfo {
        pm1a_cnt,
        pm1a_cnt_mmio,
        pm1b_cnt,
        pm1b_cnt_mmio,
        pm1a_evt,
        pm1a_evt_mmio,
        pm1a_evt_len,
        slp_typ_a,
        slp_typ_b,
        slp_typ_from_dsdt,
        reset_addr,
        reset_mmio,
        reset_value,
        power_button_fixed,
        power_button_armed,
        states,
        idle_policy: idle,
        hhdm_offset,
    };
    POWER_INFO.call_once(|| info);
    driver::register("acpi-power", driver::DriverKind::Platform, 0, 0, pm1a_cnt != 0 || reset_addr.is_some());

    if pm1a_cnt != 0 {
        serial::_print(format_args!(
            "[ OK ] ACPI power: S5 ready (PM1a_CNT={:#x} SLP_TYP={} {}, PM1b={}, reset={}, power button={}, idle=hlt, states={})\n",
            pm1a_cnt,
            slp_typ_a,
            if slp_typ_from_dsdt { "DSDT" } else { "default" },
            match pm1b_cnt {
                Some(a) => alloc::format!("{:#x}", a),
                None => String::from("none"),
            },
            match reset_addr {
                Some(a) => alloc::format!("{:#x} value={:#x}", a, reset_value),
                None => String::from("none"),
            },
            if power_button_armed { "fixed-event armed" } else { "unavailable" },
            states_label()
        ));
    } else {
        serial::_print(format_args!(
            "[WARN] ACPI power: FADT has no PM1a control block, S5 falls back to QEMU ports (reset={})\n",
            match reset_addr {
                Some(a) => alloc::format!("{:#x} value={:#x}", a, reset_value),
                None => String::from("none"),
            }
        ));
    }
}

/// ACPI S5 soft-off. Never returns.
pub fn shutdown() -> ! {
    if SHUTTING_DOWN.swap(true, Ordering::SeqCst) {
        loop {
            unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) };
        }
    }
    serial::_print(format_args!("[SYS] Shutting down (ACPI S5)...\n"));
    if let Some(info) = POWER_INFO.get() {
        let hhdm = info.hhdm_offset;
        if info.pm1a_cnt != 0 {
            let value = (info.slp_typ_a as u16) << 10 | SLP_EN;
            serial::_print(format_args!(
                "[SYS] ACPI S5: writing {:#06x} to PM1a_CNT {:#x} (SLP_TYP={})\n",
                value, info.pm1a_cnt, info.slp_typ_a
            ));
            write_reg16(info.pm1a_cnt, value, info.pm1a_cnt_mmio, hhdm);
            if let Some(pm1b) = info.pm1b_cnt {
                let b = info.slp_typ_b.unwrap_or(info.slp_typ_a) as u16;
                write_reg16(pm1b, (b << 10) | SLP_EN, info.pm1b_cnt_mmio, hhdm);
            }
            spin_pause(2_000_000);
        }
    }
    // QEMU / Bochs / VirtualBox specific port fallbacks (kept from the old path).
    unsafe {
        outw(0x604, 0x2000); // QEMU PIIX4/Q35 ACPI
        outw(0xB004, 0x2000); // Bochs / older QEMU
        outw(0x4004, 0x3400); // VirtualBox
    }
    serial::_print(format_args!("[SYS] Power off via QEMU port fallback\n"));
    loop {
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) };
    }
}

/// ACPI reset-register reboot with 8042 / PCI reset-control / triple-fault fallbacks.
pub fn reboot() -> ! {
    serial::_print(format_args!("[SYS] Rebooting...\n"));
    if let Some(info) = POWER_INFO.get()
        && let Some(addr) = info.reset_addr
    {
        serial::_print(format_args!(
            "[SYS] ACPI reset: wrote {:#04x} to {:#x}\n",
            info.reset_value, addr
        ));
        write_reg8(addr, info.reset_value, info.reset_mmio, info.hhdm_offset);
        spin_pause(2_000_000);
    }
    unsafe {
        // Primary legacy: 8042 keyboard controller CPU reset pulse.
        outb(0x64, 0xFE);
        spin_pause(1_000_000);
        // PCI reset control register (cold/system reset) for modern chipsets.
        outb(0xCF9, 0x06);
        spin_pause(1_000_000);
        // Last resort: load a null IDT and raise an exception -> triple fault.
        serial::_print(format_args!("[SYS] Reboot fallback: triple fault\n"));
        let null_idt = [0u8; 10];
        core::arch::asm!("lidt [{0}]", in(reg) &null_idt, options(readonly, nostack, preserves_flags));
        core::arch::asm!("ud2", options(noreturn));
    }
}

/// Runs one idle iteration: services the power button and halts the CPU until an
/// interrupt arrives (or `pause` when interrupts are disabled).
pub fn idle_once() {
    poll_power_button();
    if x86_64::instructions::interrupts::are_enabled() {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) };
    } else {
        unsafe { core::arch::asm!("pause", options(nomem, nostack, preserves_flags)) };
    }
}

/// Idle loop for callers with nothing to schedule. Never returns.
pub fn idle_loop() -> ! {
    loop {
        idle_once();
    }
}

/// Checks the fixed-feature power-button status bit; triggers S5 when pressed.
pub fn poll_power_button() {
    let Some(info) = POWER_INFO.get() else {
        return;
    };
    if !info.power_button_armed || info.pm1a_evt == 0 {
        return;
    }
    let hhdm = info.hhdm_offset;
    let status = read_reg16(info.pm1a_evt, info.pm1a_evt_mmio, hhdm);
    if status & PWRBTN_STS != 0 {
        write_reg16(info.pm1a_evt, PWRBTN_STS, info.pm1a_evt_mmio, hhdm);
        serial::_print(format_args!("[SYS] Power button pressed\n"));
        shutdown();
    }
}

fn arm_power_button(evt: u64, mmio: bool, hhdm: u64) {
    // Clear any pending status bits first (write-1-to-clear), then unmask PWRBTN.
    write_reg16(evt, 0xFFFF, mmio, hhdm);
    let en = read_reg16(evt + 2, mmio, hhdm);
    write_reg16(evt + 2, en | PWRBTN_EN, mmio, hhdm);
}

fn reg_is_mmio(a: &GenericAddress) -> bool {
    a.address_space == AddressSpace::SystemMemory
}

fn mmio_ptr(phys: u64, size: usize, hhdm: u64) -> *mut u8 {
    let virt = memory::map_mmio(phys, size, hhdm).unwrap_or((hhdm + phys) as usize);
    virt as *mut u8
}

fn read_reg16(addr: u64, mmio: bool, hhdm: u64) -> u16 {
    if mmio {
        unsafe { core::ptr::read_volatile(mmio_ptr(addr, 2, hhdm) as *const u16) }
    } else {
        unsafe { inw(addr as u16) }
    }
}

fn write_reg16(addr: u64, val: u16, mmio: bool, hhdm: u64) {
    if mmio {
        unsafe { core::ptr::write_volatile(mmio_ptr(addr, 2, hhdm) as *mut u16, val) };
    } else {
        unsafe { outw(addr as u16, val) };
    }
}

fn write_reg8(addr: u64, val: u8, mmio: bool, hhdm: u64) {
    if mmio {
        unsafe { core::ptr::write_volatile(mmio_ptr(addr, 1, hhdm), val) };
    } else {
        unsafe { outb(addr as u16, val) };
    }
}

fn spin_pause(iters: u32) {
    for _ in 0..iters {
        unsafe { core::arch::asm!("pause", options(nomem, nostack, preserves_flags)) };
    }
}

/// True when the DSDT contains a `Name (_Sx_, Package ...)` object for `digit`.
fn find_named_object(aml: &[u8], digit: u8) -> bool {
    let mut i = 0;
    while i + 6 <= aml.len() {
        if aml[i] == 0x08
            && aml[i + 1] == b'_'
            && aml[i + 2] == b'S'
            && aml[i + 3] == digit
            && aml[i + 4] == b'_'
            && (aml[i + 5] == 0x12 || aml[i + 5] == 0x13)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Decodes the first two integer elements of `Name (name, Package (...))` from AML.
fn find_sleep_package(aml: &[u8], name: [u8; 4]) -> Option<(u8, Option<u8>)> {
    let mut i = 0;
    while i + 8 <= aml.len() {
        if aml[i] == 0x08
            && aml[i + 1] == name[0]
            && aml[i + 2] == name[1]
            && aml[i + 3] == name[2]
            && aml[i + 4] == name[3]
        {
            let mut p = i + 5;
            let pkg_op = aml[p];
            if pkg_op != 0x12 && pkg_op != 0x13 {
                i += 1;
                continue;
            }
            p += 1;
            if p >= aml.len() {
                break;
            }
            // PkgLength: leading byte's top 2 bits give the number of extra bytes.
            let lead = aml[p];
            let extra = (lead >> 6) as usize;
            p += 1 + extra;
            if pkg_op == 0x12 {
                p += 1; // NumElements (VarPackage has an explicit count term instead)
            }
            let mut vals = [0u8; 2];
            let mut count = 0usize;
            while count < 2 && p < aml.len() {
                let (v, used) = match aml[p] {
                    0x00 => (0u8, 1usize),
                    0x01 => (1u8, 1usize),
                    0x0A => (aml.get(p + 1).copied().unwrap_or(0), 2),
                    0x0B => (aml.get(p + 1).copied().unwrap_or(0), 3),
                    0x0C => (aml.get(p + 1).copied().unwrap_or(0), 5),
                    _ => break,
                };
                vals[count] = v;
                count += 1;
                p += used;
            }
            if count >= 1 {
                return Some((vals[0], if count >= 2 { Some(vals[1]) } else { None }));
            }
        }
        i += 1;
    }
    None
}
