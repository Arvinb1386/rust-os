//! PE32+ (Windows x86_64 `.exe`) loader smoke checks.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use crate::memory;
use crate::pe::{self, PeError};
use crate::vmm::AddressSpace;

use super::{Tally, one_line};

pub(super) fn run_pe(t: &mut Tally) {
    match pe_checks() {
        Ok(detail) => t.pass("pe", &detail),
        Err(detail) => t.fail("pe", &one_line(&detail)),
    }
}

fn pe_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;
    let mut img = vec![0u8; 1024];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    img[0x40..0x44].copy_from_slice(b"PE\0\0");
    // COFF header at 0x44
    img[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    img[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    img[0x54..0x56].copy_from_slice(&240u16.to_le_bytes()); // optional header size
    // PE32+ Optional Header at 0x58
    img[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes());
    img[0x58 + 16..0x58 + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    img[0x58 + 24..0x58 + 32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // image base
    img[0x58 + 56..0x58 + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
    img[0x58 + 108..0x58 + 112].copy_from_slice(&16u32.to_le_bytes()); // num data dirs
    // Section table (.text) at 0x148
    img[0x148..0x14D].copy_from_slice(b".text");
    img[0x148 + 8..0x148 + 12].copy_from_slice(&16u32.to_le_bytes()); // virtual size
    img[0x148 + 12..0x148 + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual RVA
    img[0x148 + 16..0x148 + 20].copy_from_slice(&512u32.to_le_bytes()); // raw size
    img[0x148 + 20..0x148 + 24].copy_from_slice(&512u32.to_le_bytes()); // raw ptr
    img[0x148 + 36..0x148 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
    img[512] = 0xC3; // ret

    let space = AddressSpace::new().ok_or_else(|| String::from("reason=pe-space-alloc"))?;
    if pe::load(&[0u8; 64], &space).err() != Some(PeError::BadDosMagic) {
        return Err(String::from("reason=pe-bad-magic-accepted"));
    }
    let mut bad_arch = img.clone();
    bad_arch[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes()); // x86 32-bit
    if pe::load(&bad_arch, &space).err() != Some(PeError::UnsupportedMachine) {
        return Err(String::from("reason=pe-bad-arch-accepted"));
    }
    let info = pe::load(&img, &space).map_err(|e| format!("reason=pe-load error={}", e.as_str()))?;
    if info.entry != 0x0040_1000 || info.sections != 1 {
        return Err(format!("reason=pe-info entry={:#x} sections={}", info.entry, info.sections));
    }
    let tr = space.translate(info.entry).ok_or_else(|| String::from("reason=pe-entry-unmapped"))?;
    if !tr.is_user() || !tr.is_executable() {
        return Err(format!("reason=pe-entry-flags flags={:#x}", tr.flags));
    }
    space.unmap_all();
    drop(space);
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!("reason=pe-leak used={} expected={}", used_after, used_before));
    }
    Ok(format!("entry={:#x} sections={} pages={} leak=0", info.entry, info.sections, info.pages))
}
