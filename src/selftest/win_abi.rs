//! Phase 2 Windows x64 ABI (`TEB`/`PEB` + `IA32_GS_BASE`) smoke checks.

use alloc::format;
use alloc::string::String;
use core::ptr;

use crate::memory;
use crate::vmm::AddressSpace;
use crate::win_abi;

use super::{Tally, one_line};

pub(super) fn run_win_abi(t: &mut Tally) {
    match win_abi_checks() {
        Ok(detail) => t.pass("win_abi", &detail),
        Err(detail) => t.fail("win_abi", &one_line(&detail)),
    }
}

fn read_u64_phys(phys: u64, off: usize) -> u64 {
    let hhdm = memory::hhdm_offset();
    unsafe { ptr::read_volatile(((hhdm + phys) as *const u8).add(off) as *const u64) }
}

fn win_abi_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;
    let space = AddressSpace::new().ok_or_else(|| String::from("reason=winabi-space-alloc"))?;
    let teb = win_abi::setup_teb_peb(&space, 0x0040_0000, 77, 0x6FFF_0000, 0x7000_0000)
        .map_err(|e| format!("reason=winabi-setup error={}", e))?;
    if teb != win_abi::TEB_ADDR {
        return Err(format!("reason=winabi-teb-addr teb={:#x}", teb));
    }
    let teb_tr = space.translate(win_abi::TEB_ADDR).ok_or_else(|| String::from("reason=winabi-teb-unmapped"))?;
    let peb_tr = space.translate(win_abi::PEB_ADDR).ok_or_else(|| String::from("reason=winabi-peb-unmapped"))?;

    let self_ptr = read_u64_phys(teb_tr.phys, win_abi::TEB_OFF_SELF);
    let pid = read_u64_phys(teb_tr.phys, win_abi::TEB_OFF_UNIQUE_PROCESS);
    let peb_ptr = read_u64_phys(teb_tr.phys, win_abi::TEB_OFF_PEB);
    let image_base = read_u64_phys(peb_tr.phys, win_abi::PEB_OFF_IMAGE_BASE);

    if self_ptr != win_abi::TEB_ADDR || pid != 77 || peb_ptr != win_abi::PEB_ADDR || image_base != 0x0040_0000 {
        return Err(format!(
            "reason=winabi-mismatch self={:#x} pid={} peb={:#x} base={:#x}",
            self_ptr, pid, peb_ptr, image_base
        ));
    }

    // Verify GS_BASE roundtrip works cleanly on this CPU.
    let saved_gs = win_abi::read_gs_base();
    win_abi::write_gs_base(win_abi::TEB_ADDR);
    let seen_gs = win_abi::read_gs_base();
    win_abi::write_gs_base(saved_gs);
    if seen_gs != win_abi::TEB_ADDR {
        return Err(format!("reason=winabi-gs-mismatch seen={:#x}", seen_gs));
    }

    space.unmap_all();
    drop(space);
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!("reason=winabi-leak used={} expected={}", used_after, used_before));
    }
    Ok(format!("teb={:#x} peb={:#x} gs=ok leak=0", win_abi::TEB_ADDR, win_abi::PEB_ADDR))
}
