//! Hardware info (CPUID) and VM power management entry points (Reboot / Shutdown).

use alloc::string::String;
use core::arch::x86_64::__cpuid;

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
    crate::power::reboot();
}

pub fn power_shutdown() -> ! {
    crate::power::shutdown();
}
