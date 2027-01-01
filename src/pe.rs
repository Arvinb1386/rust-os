//! Minimal PE32+ (Windows x86_64 `.exe`) loader foundation.
//!
//! Phase 1 of Windows app support:
//! - Validates DOS header (`MZ`), PE signature (`PE\0\0`), COFF header (`AMD64`),
//!   and PE32+ optional header (`0x20B`).
//! - Maps each section page-by-page into a user `AddressSpace` with exact `R/W/X`
//!   permissions and zero-filled BSS tails.
//! - Applies `IMAGE_REL_BASED_DIR64` base relocations when loaded at a different base.
//! - Parses the Import Directory and returns imported DLL names (ready for the
//!   upcoming Phase 2/3 Win32 API compatibility shim).

use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;

use crate::memory;
use crate::vmm::{self, AddressSpace, VmmError};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_FILE_DLL: u16 = 0x2000;
const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
const IMAGE_REL_BASED_DIR64: u16 = 10;
const FALLBACK_LOAD_BASE: u64 = 0x0000_0000_0040_0000;
const DLL_SEARCH_BASE: u64 = 0x0000_0000_1000_0000;
const DLL_SEARCH_STEP: u64 = 0x0010_0000;
const DLL_SEARCH_SLOTS: u64 = 256;
const MAX_IMPORTS: usize = 32;
const MAX_EXPORTS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeError {
    TooSmall,
    BadDosMagic,
    BadPeSignature,
    UnsupportedMachine,
    NotPe32Plus,
    BadHeader,
    BadSection,
    /// A section requests both write and execute permission (W^X violation).
    WriteExecSection,
    AddressOutOfRange,
    EntryNotExecutable,
    OutOfMemory,
    Vmm(VmmError),
    NoSections,
    /// The image lacks the `IMAGE_FILE_DLL` characteristic.
    NotDll,
    /// The preferred base is occupied and the image has no base relocations.
    BaseInUse,
    /// No free user address range large enough for a relocated DLL image.
    NoFreeBase,
}

impl PeError {
    pub fn as_str(self) -> &'static str {
        match self {
            PeError::TooSmall => "pe-too-small",
            PeError::BadDosMagic => "pe-bad-dos-magic",
            PeError::BadPeSignature => "pe-bad-signature",
            PeError::UnsupportedMachine => "pe-unsupported-machine",
            PeError::NotPe32Plus => "pe-not-pe32-plus",
            PeError::BadHeader => "pe-bad-header",
            PeError::BadSection => "pe-bad-section",
            PeError::WriteExecSection => "pe-wx-section",
            PeError::AddressOutOfRange => "pe-address-out-of-range",
            PeError::EntryNotExecutable => "pe-entry-not-executable",
            PeError::OutOfMemory => "pe-out-of-memory",
            PeError::Vmm(e) => e.as_str(),
            PeError::NoSections => "pe-no-sections",
            PeError::NotDll => "pe-not-dll",
            PeError::BaseInUse => "pe-base-in-use",
            PeError::NoFreeBase => "pe-no-free-base",
        }
    }
}

/// One entry of a PE32+ DLL's export table.
#[derive(Clone, Debug)]
pub struct PeExport {
    pub name: Option<String>,
    pub ordinal: u32,
    pub rva: u32,
    /// Forwarder string (`OTHER.Func`) when the RVA points inside the export directory.
    pub forwarder: Option<String>,
}

/// Summary returned after loading a PE32+ executable into an address space.
#[derive(Clone, Debug)]
pub struct PeInfo {
    pub entry: u64,
    pub image_base: u64,
    pub sections: u32,
    pub pages: u64,
    pub relocs_applied: u32,
    pub import_rva: u32,
    pub import_size: u32,
    pub imports: Vec<String>,
    pub export_rva: u32,
    pub export_size: u32,
    /// `IMAGE_DIRECTORY_ENTRY_TLS` (0 when the image has no TLS directory).
    pub tls_rva: u32,
    pub tls_size: u32,
    pub is_dll: bool,
    /// Page-rounded `SizeOfImage` span mapped at `image_base`.
    pub image_size: u64,
}

#[inline]
fn rd16(d: &[u8], o: usize) -> Option<u16> {
    let end = o.checked_add(2)?;
    if end > d.len() {
        return None;
    }
    Some(u16::from_le_bytes([d[o], d[o + 1]]))
}

#[inline]
fn rd32(d: &[u8], o: usize) -> Option<u32> {
    let end = o.checked_add(4)?;
    if end > d.len() {
        return None;
    }
    Some(u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]))
}

#[inline]
fn rd64(d: &[u8], o: usize) -> Option<u64> {
    let end = o.checked_add(8)?;
    if end > d.len() {
        return None;
    }
    Some(u64::from_le_bytes([
        d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7],
    ]))
}

/// Quick magic check (`MZ`) for distinguishing PE executables from ELF64.
pub fn is_pe(image: &[u8]) -> bool {
    image.len() >= 64 && &image[0..2] == b"MZ"
}

/// Reads a single byte from mapped user memory via the HHDM.
fn read_user_byte(space: &AddressSpace, virt: u64) -> Option<u8> {
    let tr = space.translate(virt)?;
    let hhdm = memory::hhdm_offset();
    Some(unsafe { ptr::read_volatile((hhdm + tr.phys) as *const u8) })
}

/// Reads a null-terminated ASCII string from mapped user memory.
fn read_user_cstr(space: &AddressSpace, virt: u64, max_len: usize) -> Option<String> {
    let mut out = String::new();
    for i in 0..max_len {
        let addr = virt.checked_add(i as u64)?;
        let b = read_user_byte(space, addr)?;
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

/// Reads a little-endian u32 from mapped user memory via the HHDM.
fn read_user_u32(space: &AddressSpace, virt: u64) -> Option<u32> {
    let mut bytes = [0u8; 4];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = read_user_byte(space, virt.checked_add(i as u64)?)?;
    }
    Some(u32::from_le_bytes(bytes))
}

/// Reads a little-endian u16 from mapped user memory via the HHDM.
fn read_user_u16(space: &AddressSpace, virt: u64) -> Option<u16> {
    let b0 = read_user_byte(space, virt)?;
    let b1 = read_user_byte(space, virt.checked_add(1)?)?;
    Some(u16::from_le_bytes([b0, b1]))
}

/// Reads a little-endian u64 from mapped user memory via the HHDM.
fn read_user_u64(space: &AddressSpace, virt: u64) -> Option<u64> {
    let mut bytes = [0u8; 8];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = read_user_byte(space, virt.checked_add(i as u64)?)?;
    }
    Some(u64::from_le_bytes(bytes))
}

/// Writes a little-endian u64 into mapped user memory via the HHDM.
fn write_user_u64(space: &AddressSpace, virt: u64, value: u64) -> bool {
    let hhdm = memory::hhdm_offset();
    let bytes = value.to_le_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let Some(addr) = virt.checked_add(i as u64) else {
            return false;
        };
        let Some(tr) = space.translate(addr) else {
            return false;
        };
        unsafe {
            ptr::write_volatile((hhdm + tr.phys) as *mut u8, b);
        }
    }
    true
}

/// Applies `IMAGE_REL_BASED_DIR64` base relocations from the `.reloc` directory.
fn apply_relocations(space: &AddressSpace, load_base: u64, delta: i64, reloc_rva: u32, reloc_size: u32) -> u32 {
    if delta == 0 || reloc_rva == 0 || reloc_size < 8 {
        return 0;
    }
    let Some(mut cur) = load_base.checked_add(reloc_rva as u64) else {
        return 0;
    };
    let Some(end) = cur.checked_add(reloc_size as u64) else {
        return 0;
    };
    let mut count = 0u32;
    while cur + 8 <= end {
        let Some(page_rva) = read_user_u32(space, cur) else {
            break;
        };
        let Some(block_size) = read_user_u32(space, cur + 4) else {
            break;
        };
        if block_size < 8 || cur + block_size as u64 > end {
            break;
        }
        let entries = ((block_size - 8) / 2) as u64;
        for i in 0..entries {
            let Some(raw) = read_user_u16(space, cur + 8 + i * 2) else {
                break;
            };
            let rel_type = raw >> 12;
            let offset = (raw & 0x0FFF) as u64;
            if rel_type == IMAGE_REL_BASED_DIR64 {
                if let Some(target) = load_base.checked_add(page_rva as u64).and_then(|a| a.checked_add(offset)) {
                    if let Some(orig) = read_user_u64(space, target) {
                        let patched = orig.wrapping_add(delta as u64);
                        if write_user_u64(space, target, patched) {
                            count += 1;
                        }
                    }
                }
            }
        }
        cur += block_size as u64;
    }
    count
}

/// Parses imported DLL names from `IMAGE_DIRECTORY_ENTRY_IMPORT`.
fn parse_imports(space: &AddressSpace, load_base: u64, import_rva: u32, import_size: u32) -> Vec<String> {
    let mut out = Vec::new();
    if import_rva == 0 || import_size < 20 {
        return out;
    }
    let Some(mut cur) = load_base.checked_add(import_rva as u64) else {
        return out;
    };
    let Some(end) = cur.checked_add(import_size as u64) else {
        return out;
    };
    while cur + 20 <= end && out.len() < MAX_IMPORTS {
        let Some(name_rva) = read_user_u32(space, cur + 12) else {
            break;
        };
        let orig_thunk = read_user_u32(space, cur).unwrap_or(0);
        let first_thunk = read_user_u32(space, cur + 16).unwrap_or(0);
        if name_rva == 0 && orig_thunk == 0 && first_thunk == 0 {
            break;
        }
        if name_rva != 0 {
            if let Some(name_va) = load_base.checked_add(name_rva as u64) {
                if let Some(dll) = read_user_cstr(space, name_va, 64) {
                    if !dll.is_empty() {
                        out.push(dll);
                    }
                }
            }
        }
        cur += 20;
    }
    out
}

/// True when no page of `[base, base + len)` is mapped in `space`.
fn range_free(space: &AddressSpace, base: u64, len: u64) -> bool {
    let mut va = base;
    let Some(end) = base.checked_add(len) else {
        return false;
    };
    while va < end {
        if space.translate(va).is_some() {
            return false;
        }
        va += vmm::PAGE;
    }
    true
}

/// Scans a fixed list of 1 MiB-aligned user-half slots for a free image range.
fn find_free_base(space: &AddressSpace, len: u64) -> Option<u64> {
    for slot in 0..DLL_SEARCH_SLOTS {
        let Some(base) = DLL_SEARCH_BASE.checked_add(slot * DLL_SEARCH_STEP) else {
            break;
        };
        let Some(end) = base.checked_add(len) else {
            break;
        };
        if end > vmm::USER_LIMIT {
            break;
        }
        if range_free(space, base, len) {
            return Some(base);
        }
    }
    None
}

/// Loads a PE32+ (Windows x86_64) executable into `space` and returns its entry
/// point, load base, relocation count, and imported DLL names.
pub fn load(image: &[u8], space: &AddressSpace) -> Result<PeInfo, PeError> {
    load_image(image, space, false)
}

/// Loads a PE32+ (Windows x86_64) DLL image into `space`: prefers its own
/// `ImageBase`, relocates the image to a free user range when that base is
/// occupied (`.reloc` must be present), and reports its export directory.
pub fn load_dll(image: &[u8], space: &AddressSpace) -> Result<PeInfo, PeError> {
    load_image(image, space, true)
}

fn load_image(image: &[u8], space: &AddressSpace, want_dll: bool) -> Result<PeInfo, PeError> {
    if image.len() < 64 {
        return Err(PeError::TooSmall);
    }
    if &image[0..2] != b"MZ" {
        return Err(PeError::BadDosMagic);
    }
    let e_lfanew = rd32(image, 0x3C).ok_or(PeError::BadHeader)? as usize;
    let pe_end = e_lfanew.checked_add(24).ok_or(PeError::BadHeader)?;
    if pe_end > image.len() {
        return Err(PeError::BadHeader);
    }
    if &image[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(PeError::BadPeSignature);
    }

    let coff = e_lfanew + 4;
    let machine = rd16(image, coff).ok_or(PeError::BadHeader)?;
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(PeError::UnsupportedMachine);
    }
    let num_sections = rd16(image, coff + 2).ok_or(PeError::BadHeader)? as usize;
    let opt_size = rd16(image, coff + 16).ok_or(PeError::BadHeader)? as usize;
    let characteristics = rd16(image, coff + 18).ok_or(PeError::BadHeader)?;
    let is_dll = characteristics & IMAGE_FILE_DLL != 0;
    if want_dll && !is_dll {
        return Err(PeError::NotDll);
    }
    if num_sections == 0 || num_sections > 96 || opt_size < 112 {
        return Err(PeError::BadHeader);
    }

    let opt = coff + 20;
    let opt_end = opt.checked_add(opt_size).ok_or(PeError::BadHeader)?;
    if opt_end > image.len() {
        return Err(PeError::BadHeader);
    }
    let magic = rd16(image, opt).ok_or(PeError::BadHeader)?;
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return Err(PeError::NotPe32Plus);
    }

    let entry_rva = rd32(image, opt + 16).ok_or(PeError::BadHeader)? as u64;
    let preferred_base = rd64(image, opt + 24).ok_or(PeError::BadHeader)?;
    let size_of_image = rd32(image, opt + 56).ok_or(PeError::BadHeader)? as u64;
    let num_dirs = rd32(image, opt + 108).ok_or(PeError::BadHeader)? as usize;
    if size_of_image == 0 {
        return Err(PeError::BadHeader);
    }

    let dir_entry = |idx: usize| -> (u32, u32) {
        if idx >= num_dirs {
            return (0, 0);
        }
        let off = opt + 112 + idx * 8;
        if off + 8 > opt_end {
            return (0, 0);
        }
        (rd32(image, off).unwrap_or(0), rd32(image, off + 4).unwrap_or(0))
    };
    let (export_rva, export_size) = dir_entry(IMAGE_DIRECTORY_ENTRY_EXPORT);
    let (import_rva, import_size) = dir_entry(IMAGE_DIRECTORY_ENTRY_IMPORT);
    let (reloc_rva, reloc_size) = dir_entry(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    let (tls_rva, tls_size) = dir_entry(IMAGE_DIRECTORY_ENTRY_TLS);

    // Choose a page-aligned user-half load base.
    let image_span = size_of_image
        .checked_next_multiple_of(vmm::PAGE)
        .ok_or(PeError::BadHeader)?;
    let preferred_ok = preferred_base != 0
        && preferred_base & (vmm::PAGE - 1) == 0
        && preferred_base
            .checked_add(image_span)
            .is_some_and(|e| e <= vmm::USER_LIMIT);
    let load_base = if want_dll {
        if preferred_ok && range_free(space, preferred_base, image_span) {
            preferred_base
        } else {
            if reloc_rva == 0 || reloc_size == 0 {
                return Err(PeError::BaseInUse);
            }
            find_free_base(space, image_span).ok_or(PeError::NoFreeBase)?
        }
    } else if preferred_ok {
        preferred_base
    } else {
        FALLBACK_LOAD_BASE
    };
    let delta = load_base.wrapping_sub(preferred_base) as i64;

    let sec_table = opt_end;
    let sec_end = sec_table
        .checked_add(num_sections.checked_mul(40).ok_or(PeError::BadHeader)?)
        .ok_or(PeError::BadHeader)?;
    if sec_end > image.len() {
        return Err(PeError::BadHeader);
    }

    let hhdm = memory::hhdm_offset();
    let mut pages_mapped = 0u64;
    let mut sections_mapped = 0u32;
    let mut saw_exec = false;

    // Map the PE headers at the image base (as Windows does) so kernel code can
    // read the optional header / data directories (e.g. the `.pdata` exception
    // directory) from the image itself.
    let size_of_headers = rd32(image, opt + 60).unwrap_or(0) as usize;
    if size_of_headers > 0 {
        let len = size_of_headers.min(image.len()).min(vmm::PAGE as usize);
        let mut hdr_off = 0usize;
        while hdr_off < len {
            let frame = memory::alloc_frame().ok_or(PeError::OutOfMemory)?;
            unsafe {
                ptr::write_bytes((hhdm + frame) as *mut u8, 0, vmm::PAGE as usize);
            }
            let chunk = (len - hdr_off).min(vmm::PAGE as usize);
            unsafe {
                ptr::copy_nonoverlapping(
                    image.as_ptr().add(hdr_off),
                    (hhdm + frame) as *mut u8,
                    chunk,
                );
            }
            let va = load_base.checked_add(hdr_off as u64).ok_or(PeError::AddressOutOfRange)?;
            if space.translate(va).is_some() {
                memory::free_frame(frame);
                return Err(PeError::BadSection);
            }
            if let Err(e) = space.map(va, frame, vmm::NO_EXECUTE) {
                memory::free_frame(frame);
                return Err(PeError::Vmm(e));
            }
            hdr_off += vmm::PAGE as usize;
        }
    }

    for i in 0..num_sections {
        let sh = sec_table + i * 40;
        let virt_size = rd32(image, sh + 8).ok_or(PeError::BadSection)? as u64;
        let virt_rva = rd32(image, sh + 12).ok_or(PeError::BadSection)? as u64;
        let raw_size = rd32(image, sh + 16).ok_or(PeError::BadSection)? as u64;
        let raw_ptr = rd32(image, sh + 20).ok_or(PeError::BadSection)? as u64;
        let chars = rd32(image, sh + 36).ok_or(PeError::BadSection)?;

        let span = virt_size.max(raw_size);
        if span == 0 {
            continue;
        }
        if raw_size > 0 {
            let file_end = raw_ptr.checked_add(raw_size).ok_or(PeError::BadSection)?;
            if file_end > image.len() as u64 {
                return Err(PeError::BadSection);
            }
        }
        let sec_va = load_base.checked_add(virt_rva).ok_or(PeError::AddressOutOfRange)?;
        let sec_end_va = sec_va.checked_add(span).ok_or(PeError::AddressOutOfRange)?;
        let page_start = sec_va & !(vmm::PAGE - 1);
        let page_end = sec_end_va
            .checked_next_multiple_of(vmm::PAGE)
            .ok_or(PeError::AddressOutOfRange)?;
        if page_start == 0 || page_end > vmm::USER_LIMIT {
            return Err(PeError::AddressOutOfRange);
        }

        if chars & IMAGE_SCN_MEM_WRITE != 0 && chars & IMAGE_SCN_MEM_EXECUTE != 0 {
            return Err(PeError::WriteExecSection);
        }
        let mut flags = 0u64;
        if chars & IMAGE_SCN_MEM_WRITE != 0 {
            flags |= vmm::WRITABLE;
        }
        if chars & IMAGE_SCN_MEM_EXECUTE != 0 {
            saw_exec = true;
        } else {
            flags |= vmm::NO_EXECUTE;
        }

        let mut page = page_start;
        while page < page_end {
            if space.translate(page).is_some() {
                return Err(PeError::BadSection);
            }
            let frame = memory::alloc_frame().ok_or(PeError::OutOfMemory)?;
            unsafe {
                ptr::write_bytes((hhdm + frame) as *mut u8, 0, vmm::PAGE as usize);
            }
            if raw_size > 0 {
                let copy_start = page.max(sec_va);
                let copy_end = (page + vmm::PAGE).min(sec_va + raw_size);
                if copy_start < copy_end {
                    let len = (copy_end - copy_start) as usize;
                    let src = raw_ptr + (copy_start - sec_va);
                    let dst_off = (copy_start - page) as usize;
                    unsafe {
                        ptr::copy_nonoverlapping(
                            image.as_ptr().add(src as usize),
                            ((hhdm + frame) as *mut u8).add(dst_off),
                            len,
                        );
                    }
                }
            }
            if let Err(e) = space.map(page, frame, flags) {
                memory::free_frame(frame);
                return Err(PeError::Vmm(e));
            }
            pages_mapped += 1;
            page += vmm::PAGE;
        }
        sections_mapped += 1;
    }

    if sections_mapped == 0 {
        return Err(PeError::NoSections);
    }

    let relocs_applied = apply_relocations(space, load_base, delta, reloc_rva, reloc_size);
    let imports = parse_imports(space, load_base, import_rva, import_size);

    let entry = if is_dll && entry_rva == 0 {
        0
    } else {
        let entry = load_base.checked_add(entry_rva).ok_or(PeError::AddressOutOfRange)?;
        if !saw_exec {
            return Err(PeError::EntryNotExecutable);
        }
        match space.translate(entry) {
            Some(tr) if tr.is_user() && tr.is_executable() => {}
            _ => return Err(PeError::EntryNotExecutable),
        }
        entry
    };

    Ok(PeInfo {
        entry,
        image_base: load_base,
        sections: sections_mapped,
        pages: pages_mapped,
        relocs_applied,
        import_rva,
        import_size,
        imports,
        export_rva,
        export_size,
        tls_rva,
        tls_size,
        is_dll,
        image_size: image_span,
    })
}

/// Parses the PE32+ export directory of a mapped image into a flat list of
/// exports (named and ordinal-only), flagging forwarded entries.
pub fn parse_exports(space: &AddressSpace, load_base: u64, export_rva: u32, export_size: u32) -> Vec<PeExport> {
    let mut out = Vec::new();
    if export_rva == 0 || export_size < 40 {
        return out;
    }
    let Some(dir) = load_base.checked_add(export_rva as u64) else {
        return out;
    };
    let Some(base_ord) = read_user_u32(space, dir + 16) else {
        return out;
    };
    let Some(num_funcs) = read_user_u32(space, dir + 20) else {
        return out;
    };
    let Some(num_names) = read_user_u32(space, dir + 24) else {
        return out;
    };
    let Some(funcs_rva) = read_user_u32(space, dir + 28) else {
        return out;
    };
    let Some(names_rva) = read_user_u32(space, dir + 32) else {
        return out;
    };
    let Some(ords_rva) = read_user_u32(space, dir + 36) else {
        return out;
    };
    let export_end = export_rva.saturating_add(export_size);
    let nfuncs = (num_funcs as usize).min(MAX_EXPORTS);
    for idx in 0..nfuncs {
        let Some(frva) = load_base
            .checked_add(funcs_rva as u64)
            .and_then(|a| read_user_u32(space, a + (idx as u64) * 4))
        else {
            break;
        };
        if frva == 0 {
            continue;
        }
        let forwarder = if frva >= export_rva && frva < export_end {
            load_base
                .checked_add(frva as u64)
                .and_then(|a| read_user_cstr(space, a, 128))
        } else {
            None
        };
        out.push(PeExport {
            name: None,
            ordinal: base_ord.wrapping_add(idx as u32),
            rva: frva,
            forwarder,
        });
    }
    let nnames = (num_names as usize).min(MAX_EXPORTS);
    for i in 0..nnames {
        let Some(nrva) = load_base
            .checked_add(names_rva as u64)
            .and_then(|a| read_user_u32(space, a + (i as u64) * 4))
        else {
            break;
        };
        let Some(name) = load_base
            .checked_add(nrva as u64)
            .and_then(|a| read_user_cstr(space, a, 128))
        else {
            continue;
        };
        let Some(ord_idx) = load_base
            .checked_add(ords_rva as u64)
            .and_then(|a| read_user_u16(space, a + (i as u64) * 2))
        else {
            break;
        };
        let want = base_ord.wrapping_add(ord_idx as u32);
        if let Some(e) = out.iter_mut().find(|e| e.ordinal == want) {
            e.name = Some(name);
        }
    }
    out
}
