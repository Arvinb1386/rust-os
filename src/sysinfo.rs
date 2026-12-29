//! Hardware info (CPUID) and VM power management helpers (Reboot / Shutdown).

use alloc::string::String;
use core::arch::asm;
use core::arch::x86_64::__cpuid;

use crate::io::{outb, outw};
use crate::serial;

pub fn cpu_brand_string() -> String {
    let max_ext = __cpuid(0x8000_0000).eax;
    if max_ext < 0x8000_0004 {
        return String::from("x86_64 Processor");
    }
    let mut brand = [0u8; 48];
    for (i, leaf) in [0x8000_0002u32, 0x8000_0003, 0x8000_0004]
        .iter()
        .enumerate()
    {
        let res = __cpuid(*leaf);
        let off = i * 16;
        brand[off..off + 4].copy_from_slice(&res.eax.to_le_bytes());
        brand[off + 4..off + 8].copy_from_slice(&res.ebx.to_le_bytes());
        brand[off + 8..off + 12].copy_from_slice(&res.ecx.to_le_bytes());
        brand[off + 12..off + 16].copy_from_slice(&res.edx.to_le_bytes());
    }
    let s = core::str::from_utf8(&brand)
        .unwrap_or("x86_64 Processor")
        .trim_matches('\0')
        .trim();
    String::from(s)
}

pub fn cpu_vendor_string() -> &'static str {
    let leaf0 = __cpuid(0);
    if leaf0.ebx == 0x756e_6547 && leaf0.edx == 0x4965_6e69 && leaf0.ecx == 0x6c65_746e {
        "GenuineIntel"
    } else if leaf0.ebx == 0x6874_7541 && leaf0.edx == 0x6974_6e65 && leaf0.ecx == 0x444d_4163 {
        "AuthenticAMD"
    } else {
        "x86_64 CPU"
    }
}

pub fn power_reboot() -> ! {
    serial::_print(format_args!("[SYS] Rebooting VM...\n"));
    unsafe {
        // Primary: 8042 keyboard controller CPU reset pulse.
        outb(0x64, 0xFE);
        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
        // Fallback: PCI reset control register (cold/system reset) for UEFI/modern chipsets.
        outb(0xCF9, 0x06);
        loop {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

pub fn power_shutdown() -> ! {
    serial::_print(format_args!("[SYS] Shutting down VM...\n"));
    unsafe {
        outw(0x604, 0x2000);  // QEMU ACPI
        outw(0xB004, 0x2000); // Bochs / older QEMU
        outw(0x4004, 0x3400); // VirtualBox
        loop {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
