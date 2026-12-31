//! Phase 3 Win32 compatibility shim (`kernel32.dll` stubs + PE32+ IAT binding).
//!
//! Maps a single executable user page at `WIN32_STUB_BASE` containing compact
//! Microsoft-x64 -> Rust-OS-syscall trampolines, then walks each
//! `IMAGE_IMPORT_DESCRIPTOR` in the loaded PE32+ image and patches matching
//! `FirstThunk` (IAT) entries to point directly at those stubs.

pub mod api;
pub mod fs;
pub mod gui;
pub mod registry;
pub mod stubs;

use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;

use crate::memory;
use crate::vmm::{self, AddressSpace};

pub use stubs::WIN32_STUB_BASE;

/// Result of binding a PE32+ image's Import Address Table (IAT).
#[derive(Clone, Debug)]
pub struct BindReport {
    pub bound: u32,
    pub unresolved: Vec<String>,
}

fn read_u8(space: &AddressSpace, va: u64) -> Option<u8> {
    let tr = space.translate(va)?;
    let hhdm = memory::hhdm_offset();
    Some(unsafe { ptr::read_volatile((hhdm + tr.phys) as *const u8) })
}

fn read_u32(space: &AddressSpace, va: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = read_u8(space, va.checked_add(i as u64)?)?;
    }
    Some(u32::from_le_bytes(b))
}

fn read_u64(space: &AddressSpace, va: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = read_u8(space, va.checked_add(i as u64)?)?;
    }
    Some(u64::from_le_bytes(b))
}

fn write_u64(space: &AddressSpace, va: u64, val: u64) -> bool {
    let hhdm = memory::hhdm_offset();
    for (i, &byte) in val.to_le_bytes().iter().enumerate() {
        let Some(addr) = va.checked_add(i as u64) else {
            return false;
        };
        let Some(tr) = space.translate(addr) else {
            return false;
        };
        unsafe {
            ptr::write_volatile((hhdm + tr.phys) as *mut u8, byte);
        }
    }
    true
}

fn read_cstr(space: &AddressSpace, va: u64, max_len: usize) -> Option<String> {
    let mut out = String::new();
    for i in 0..max_len {
        let b = read_u8(space, va.checked_add(i as u64)?)?;
        if b == 0 {
            return Some(out);
        }
        if b.is_ascii() && !b.is_ascii_control() {
            out.push(b as char);
        } else {
            return None;
        }
    }
    Some(out)
}

/// Allocates and maps the read-execute trampoline pages starting at `base`
/// (64 stubs per 4 KiB page).
fn map_stub_table(space: &AddressSpace, base: u64, defs: &[stubs::StubDef]) -> Result<(), &'static str> {
    let hhdm = memory::hhdm_offset();
    for (page_idx, page_defs) in defs.chunks(stubs::STUB_SLOTS_PER_PAGE).enumerate() {
        let frame = memory::alloc_frame().ok_or("win32-stub-oom")?;
        unsafe {
            let dst = (hhdm + frame) as *mut u8;
            ptr::write_bytes(dst, 0xCC, vmm::PAGE as usize); // INT3 fill for safety
            for (i, stub) in page_defs.iter().enumerate() {
                let off = i * stubs::STUB_SLOT;
                let mut code = [0u8; stubs::TRAMPOLINE_LEN];
                let n = stubs::write_trampoline(stub.id, &mut code);
                if off + n <= vmm::PAGE as usize {
                    ptr::copy_nonoverlapping(code.as_ptr(), dst.add(off), n);
                }
            }
        }
        // User RX page (flags = 0 -> user, read-only, executable).
        let page_addr = base + (page_idx as u64) * vmm::PAGE;
        if space.map(page_addr, frame, 0).is_err() {
            memory::free_frame(frame);
            return Err("win32-stub-map-failed");
        }
    }
    Ok(())
}

pub fn map_stub_page(space: &AddressSpace) -> Result<u64, &'static str> {
    map_stub_table(space, WIN32_STUB_BASE, stubs::STUBS)?;
    map_stub_table(space, stubs::ADVAPI_STUB_BASE, registry::ADVAPI_STUBS)?;
    map_stub_table(space, stubs::USER32_STUB_BASE, gui::USER32_STUBS)?;
    map_stub_table(space, stubs::GDI32_STUB_BASE, gui::GDI32_STUBS)?;
    Ok(WIN32_STUB_BASE)
}

/// Walks `IMAGE_IMPORT_DESCRIPTOR` entries inside a mapped PE32+ image and patches
/// matching IAT (`FirstThunk`) slots to point at our `kernel32.dll` trampolines.
pub fn bind_imports(
    space: &AddressSpace,
    load_base: u64,
    import_rva: u32,
    import_size: u32,
) -> Result<BindReport, &'static str> {
    let mut report = BindReport {
        bound: 0,
        unresolved: Vec::new(),
    };
    if import_rva == 0 || import_size < 20 {
        return Ok(report);
    }

    if space.translate(WIN32_STUB_BASE).is_none() {
        map_stub_page(space)?;
    }

    let Some(mut desc) = load_base.checked_add(import_rva as u64) else {
        return Err("bad-import-rva");
    };
    let Some(end) = desc.checked_add(import_size as u64) else {
        return Err("bad-import-size");
    };

    while desc + 20 <= end {
        let orig_thunk = read_u32(space, desc).unwrap_or(0);
        let name_rva = read_u32(space, desc + 12).unwrap_or(0);
        let first_thunk = read_u32(space, desc + 16).unwrap_or(0);
        if orig_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        if name_rva == 0 || first_thunk == 0 {
            desc += 20;
            continue;
        }
        let Some(dll_name) = load_base
            .checked_add(name_rva as u64)
            .and_then(|va| read_cstr(space, va, 64))
        else {
            desc += 20;
            continue;
        };

        let ilt_rva = if orig_thunk != 0 { orig_thunk } else { first_thunk };
        let Some(mut ilt_va) = load_base.checked_add(ilt_rva as u64) else {
            desc += 20;
            continue;
        };
        let Some(mut iat_va) = load_base.checked_add(first_thunk as u64) else {
            desc += 20;
            continue;
        };

        for _ in 0..256 {
            let Some(entry) = read_u64(space, ilt_va) else {
                break;
            };
            if entry == 0 {
                break;
            }
            // Skip ordinal imports (high bit set on PE32+).
            if (entry & (1u64 << 63)) == 0 {
                let hint_name_rva = entry & 0xFFFF_FFFF;
                if let Some(name_va) = load_base.checked_add(hint_name_rva + 2) {
                    if let Some(fn_name) = read_cstr(space, name_va, 64) {
                        if let Some(stub_va) = stubs::lookup(&dll_name, &fn_name) {
                            if write_u64(space, iat_va, stub_va) {
                                report.bound += 1;
                            }
                        } else {
                            report.unresolved.push(fn_name);
                        }
                    }
                }
            }
            ilt_va += 8;
            iat_va += 8;
        }
        desc += 20;
    }

    Ok(report)
}
