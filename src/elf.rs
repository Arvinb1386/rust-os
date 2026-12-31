//! Minimal ELF64 static-executable loader for ring-3 user tasks.
//!
//! Only what a user program needs: validate the ELF header, map every `PT_LOAD`
//! segment into a user `AddressSpace` page by page (allocating frames, zeroing the
//! BSS tail, copying file bytes), and return the entry point. Segments must live in
//! the user half (`< USER_LIMIT`) and must be page-aligned.
//!
//! Two image types are supported:
//! - `ET_EXEC`: mapped at its link-time addresses (the shipped userland binaries
//!   link at 0x400000). The load base is fixed; ASLR randomizes the stack and mmap.
//! - `ET_DYN` (PIE): mapped at a page-aligned random load bias in the low user half
//!   and `R_X86_64_RELATIVE` relocations from `PT_DYNAMIC` are applied.
//!
//! W^X: a segment that requests both `PF_W` and `PF_X` is rejected outright, and
//! writable segments are always mapped with `NO_EXECUTE` (enforced by the VMM too).

use core::ptr;

use crate::memory;
use crate::rng;
use crate::vmm::{self, AddressSpace, VmmError};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 0x3E;

const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_RELENT: u64 = 19;
const R_X86_64_RELATIVE: u32 = 8;

/// PIE load-bias window: [PIE_BASE_MIN, PIE_BASE_MIN + PIE_BASE_SPAN).
const PIE_BASE_MIN: u64 = 0x0000_0000_0040_0000;
const PIE_BASE_SPAN: u64 = 0x3000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    TooSmall,
    BadMagic,
    NotElf64,
    NotLittleEndian,
    NotX86_64,
    NotExecutable,
    BadHeader,
    BadSegment,
    /// A segment requests both write and execute permission (W^X violation).
    WriteExecSegment,
    /// A segment (or the entry point) lies in the kernel half or wraps around.
    AddressOutOfRange,
    EntryNotExecutable,
    OutOfMemory,
    Vmm(VmmError),
    NoSegments,
}

impl ElfError {
    pub fn as_str(self) -> &'static str {
        match self {
            ElfError::TooSmall => "elf-too-small",
            ElfError::BadMagic => "elf-bad-magic",
            ElfError::NotElf64 => "elf-not-64bit",
            ElfError::NotLittleEndian => "elf-not-le",
            ElfError::NotX86_64 => "elf-not-x86-64",
            ElfError::NotExecutable => "elf-not-exec",
            ElfError::BadHeader => "elf-bad-header",
            ElfError::BadSegment => "elf-bad-segment",
            ElfError::WriteExecSegment => "elf-wx-segment",
            ElfError::AddressOutOfRange => "elf-address-out-of-range",
            ElfError::EntryNotExecutable => "elf-entry-not-executable",
            ElfError::OutOfMemory => "elf-out-of-memory",
            ElfError::Vmm(e) => e.as_str(),
            ElfError::NoSegments => "elf-no-segments",
        }
    }
}

/// Result of loading an ELF image into an address space.
#[derive(Clone, Copy, Debug)]
pub struct ElfInfo {
    pub entry: u64,
    pub segments: u32,
    pub pages: u64,
    pub bytes_copied: u64,
    /// Load bias applied to the image (0 for ET_EXEC, random page offset for ET_DYN).
    pub load_bias: u64,
    pub relocs_applied: u32,
}

#[inline]
fn rd16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}

#[inline]
fn rd32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

#[inline]
fn rd64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7],
    ])
}

fn read_va_u64(space: &AddressSpace, va: u64) -> Option<u64> {
    let tr = space.translate(va)?;
    let hhdm = memory::hhdm_offset();
    Some(unsafe { ptr::read_unaligned((hhdm + tr.phys) as *const u64) })
}

fn write_va_u64(space: &AddressSpace, va: u64, value: u64) -> bool {
    let Some(tr) = space.translate(va) else {
        return false;
    };
    let hhdm = memory::hhdm_offset();
    unsafe {
        ptr::write_unaligned((hhdm + tr.phys) as *mut u64, value);
    }
    true
}

/// Applies `R_X86_64_RELATIVE` (and REL-form relative) relocations from the image's
/// `PT_DYNAMIC` segments after it has been mapped at `bias`.
fn apply_dynamic_relocations(
    image: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    bias: u64,
    space: &AddressSpace,
) -> Result<u32, ElfError> {
    let mut applied = 0u32;
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if rd32(image, base) != PT_DYNAMIC {
            continue;
        }
        let dyn_off = usize::try_from(rd64(image, base + 8)).map_err(|_| ElfError::BadSegment)?;
        let dyn_size = rd64(image, base + 32);
        let dyn_end = dyn_off
            .checked_add(usize::try_from(dyn_size).map_err(|_| ElfError::BadSegment)?)
            .ok_or(ElfError::BadSegment)?;
        if dyn_end > image.len() {
            return Err(ElfError::BadSegment);
        }
        let mut rela: u64 = 0;
        let mut rela_sz: u64 = 0;
        let mut rela_ent: u64 = 24;
        let mut rel: u64 = 0;
        let mut rel_sz: u64 = 0;
        let mut rel_ent: u64 = 16;
        let mut pos = dyn_off;
        while pos + 16 <= dyn_end {
            let tag = rd64(image, pos);
            let val = rd64(image, pos + 8);
            pos += 16;
            match tag {
                DT_NULL => break,
                DT_RELA => rela = val,
                DT_RELASZ => rela_sz = val,
                DT_RELAENT => rela_ent = val,
                DT_REL => rel = val,
                DT_RELSZ => rel_sz = val,
                DT_RELENT => rel_ent = val,
                _ => {}
            }
        }
        for (table, size, ent) in [(rela, rela_sz, rela_ent), (rel, rel_sz, rel_ent)] {
            if table == 0 || size == 0 {
                continue;
            }
            if ent < 16 {
                return Err(ElfError::BadSegment);
            }
            let is_rela = table == rela;
            let table_va = bias.checked_add(table).ok_or(ElfError::AddressOutOfRange)?;
            let mut off = 0u64;
            while off + ent <= size {
                let ent_va = table_va
                    .checked_add(off)
                    .ok_or(ElfError::AddressOutOfRange)?;
                let r_offset = read_va_u64(space, ent_va).ok_or(ElfError::BadSegment)?;
                let r_info = read_va_u64(space, ent_va + 8).ok_or(ElfError::BadSegment)?;
                let r_type = (r_info & 0xFFFF_FFFF) as u32;
                if r_type == R_X86_64_RELATIVE {
                    let addend = if is_rela {
                        read_va_u64(space, ent_va + 16).ok_or(ElfError::BadSegment)? as i64
                    } else {
                        0
                    };
                    let target = bias
                        .checked_add(r_offset)
                        .ok_or(ElfError::AddressOutOfRange)?;
                    let base_val = if is_rela {
                        0
                    } else {
                        read_va_u64(space, target).ok_or(ElfError::BadSegment)?
                    };
                    let value = base_val
                        .wrapping_add(bias)
                        .wrapping_add(addend as u64);
                    if !write_va_u64(space, target, value) {
                        return Err(ElfError::BadSegment);
                    }
                    applied += 1;
                }
                off += ent;
            }
        }
    }
    Ok(applied)
}

/// Loads a static ELF64 executable `image` into `space` (which should be a fresh
/// user address space) and returns its entry point and mapping statistics.
pub fn load(image: &[u8], space: &AddressSpace) -> Result<ElfInfo, ElfError> {
    if image.len() < 64 {
        return Err(ElfError::TooSmall);
    }
    if &image[0..4] != b"\x7fELF" {
        return Err(ElfError::BadMagic);
    }
    if image[4] != 2 {
        return Err(ElfError::NotElf64);
    }
    if image[5] != 1 {
        return Err(ElfError::NotLittleEndian);
    }
    let e_type = rd16(image, 16);
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(ElfError::NotExecutable);
    }
    if rd16(image, 18) != EM_X86_64 {
        return Err(ElfError::NotX86_64);
    }
    let entry = rd64(image, 24);
    let phoff = usize::try_from(rd64(image, 32)).map_err(|_| ElfError::BadHeader)?;
    let phentsize = rd16(image, 54) as usize;
    let phnum = rd16(image, 56) as usize;
    if phentsize < 56 || phnum == 0 || phnum > 64 {
        return Err(ElfError::BadHeader);
    }
    let ph_end = phoff
        .checked_add(phentsize.checked_mul(phnum).ok_or(ElfError::BadHeader)?)
        .ok_or(ElfError::BadHeader)?;
    if ph_end > image.len() {
        return Err(ElfError::BadHeader);
    }

    // Validate segments and compute the PIE load bias (0 for fixed ET_EXEC).
    let mut min_vaddr = u64::MAX;
    let mut max_end = 0u64;
    let mut load_segments = 0u32;
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if rd32(image, base) != PT_LOAD {
            continue;
        }
        let p_flags = rd32(image, base + 4);
        let p_vaddr = rd64(image, base + 16);
        let p_memsz = rd64(image, base + 40);
        if p_memsz == 0 {
            continue;
        }
        if p_flags & PF_W != 0 && p_flags & PF_X != 0 {
            return Err(ElfError::WriteExecSegment);
        }
        let seg_end = p_vaddr.checked_add(p_memsz).ok_or(ElfError::AddressOutOfRange)?;
        min_vaddr = min_vaddr.min(p_vaddr);
        max_end = max_end.max(seg_end);
        load_segments += 1;
    }
    if load_segments == 0 {
        return Err(ElfError::NoSegments);
    }

    let load_bias = if e_type == ET_DYN {
        let span_start = min_vaddr & !(vmm::PAGE - 1);
        let span_end = max_end
            .checked_next_multiple_of(vmm::PAGE)
            .ok_or(ElfError::AddressOutOfRange)?;
        let image_span = span_end - span_start;
        let low_base = PIE_BASE_MIN.max(span_start);
        let high_limit = PIE_BASE_MIN + PIE_BASE_SPAN;
        if image_span > high_limit - low_base {
            return Err(ElfError::AddressOutOfRange);
        }
        let slots = (high_limit - low_base - image_span) / vmm::PAGE + 1;
        let slot = rng::next_u64() % slots;
        (low_base + slot * vmm::PAGE) - span_start
    } else {
        0
    };

    let hhdm = memory::hhdm_offset();
    let mut info = ElfInfo {
        entry: entry.checked_add(load_bias).ok_or(ElfError::AddressOutOfRange)?,
        segments: 0,
        pages: 0,
        bytes_copied: 0,
        load_bias,
        relocs_applied: 0,
    };
    let mut saw_exec = false;

    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if rd32(image, base) != PT_LOAD {
            continue;
        }
        let p_flags = rd32(image, base + 4);
        let p_offset = u64::from_le_bytes([
            image[base + 8], image[base + 9], image[base + 10], image[base + 11],
            image[base + 12], image[base + 13], image[base + 14], image[base + 15],
        ]);
        let p_vaddr = rd64(image, base + 16);
        let p_filesz = rd64(image, base + 32);
        let p_memsz = rd64(image, base + 40);
        let p_align = rd64(image, base + 48);

        if p_memsz == 0 {
            continue;
        }
        if p_filesz > p_memsz || p_align > vmm::PAGE {
            return Err(ElfError::BadSegment);
        }
        // The segment must be page-aligned in virtual address and file offset.
        if p_vaddr & (vmm::PAGE - 1) != 0 || p_offset & (vmm::PAGE - 1) != 0 {
            return Err(ElfError::BadSegment);
        }
        let file_end = p_offset.checked_add(p_filesz).ok_or(ElfError::BadSegment)?;
        if file_end > image.len() as u64 {
            return Err(ElfError::BadSegment);
        }
        if p_flags & PF_W != 0 && p_flags & PF_X != 0 {
            return Err(ElfError::WriteExecSegment);
        }
        let seg_vaddr = p_vaddr
            .checked_add(load_bias)
            .ok_or(ElfError::AddressOutOfRange)?;
        let seg_end = seg_vaddr
            .checked_add(p_memsz)
            .ok_or(ElfError::AddressOutOfRange)?;
        if seg_vaddr == 0 || seg_end > vmm::USER_LIMIT {
            return Err(ElfError::AddressOutOfRange);
        }
        let page_end = seg_end
            .checked_next_multiple_of(vmm::PAGE)
            .ok_or(ElfError::AddressOutOfRange)?;
        if page_end > vmm::USER_LIMIT {
            return Err(ElfError::AddressOutOfRange);
        }

        let mut flags = 0u64;
        if p_flags & PF_W != 0 {
            flags |= vmm::WRITABLE;
        }
        if p_flags & PF_X != 0 {
            saw_exec = true;
        } else {
            flags |= vmm::NO_EXECUTE;
        }

        let mut page = seg_vaddr;
        while page < page_end {
            // Reject overlapping segments instead of silently sharing frames.
            if space.translate(page).is_some() {
                return Err(ElfError::BadSegment);
            }
            let frame = memory::alloc_frame().ok_or(ElfError::OutOfMemory)?;
            unsafe {
                ptr::write_bytes((hhdm + frame) as *mut u8, 0, vmm::PAGE as usize);
            }
            // Copy the file-backed part that falls inside this page; the rest stays
            // zero (BSS and the tail of a partially filled page).
            let copy_start = page.max(seg_vaddr);
            let copy_end = (page + vmm::PAGE).min(seg_vaddr + p_filesz);
            if copy_start < copy_end {
                let len = (copy_end - copy_start) as usize;
                let src = p_offset + (copy_start - seg_vaddr);
                let dst_off = (copy_start - page) as usize;
                unsafe {
                    ptr::copy_nonoverlapping(
                        image.as_ptr().add(src as usize),
                        ((hhdm + frame) as *mut u8).add(dst_off),
                        len,
                    );
                }
                info.bytes_copied += len as u64;
            }
            if let Err(e) = space.map(page, frame, flags) {
                memory::free_frame(frame);
                return Err(ElfError::Vmm(e));
            }
            info.pages += 1;
            page += vmm::PAGE;
        }
        info.segments += 1;
    }

    if info.segments == 0 {
        return Err(ElfError::NoSegments);
    }
    if !saw_exec {
        return Err(ElfError::EntryNotExecutable);
    }
    if e_type == ET_DYN {
        info.relocs_applied =
            apply_dynamic_relocations(image, phoff, phentsize, phnum, load_bias, space)?;
    }
    match space.translate(info.entry) {
        Some(tr) if tr.is_user() && tr.is_executable() => {}
        _ => return Err(ElfError::EntryNotExecutable),
    }
    Ok(info)
}
