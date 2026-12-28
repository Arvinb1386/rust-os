//! Minimal ELF64 static-executable loader for ring-3 user tasks.
//!
//! Only what a user program needs: validate the ELF header, map every `PT_LOAD`
//! segment into a user `AddressSpace` page by page (allocating frames, zeroing the
//! BSS tail, copying file bytes), and return the entry point. Segments must live in
//! the user half (`< USER_LIMIT`) and must be page-aligned.

use core::ptr;

use crate::memory;
use crate::vmm::{self, AddressSpace, VmmError};

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 0x3E;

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
    if rd16(image, 16) != ET_EXEC {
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

    let hhdm = memory::hhdm_offset();
    let mut info = ElfInfo {
        entry,
        segments: 0,
        pages: 0,
        bytes_copied: 0,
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
        let seg_end = p_vaddr.checked_add(p_memsz).ok_or(ElfError::AddressOutOfRange)?;
        if p_vaddr == 0 || seg_end > vmm::USER_LIMIT {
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

        let mut page = p_vaddr;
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
            let copy_start = page.max(p_vaddr);
            let copy_end = (page + vmm::PAGE).min(p_vaddr + p_filesz);
            if copy_start < copy_end {
                let len = (copy_end - copy_start) as usize;
                let src = p_offset + (copy_start - p_vaddr);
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
    match space.translate(entry) {
        Some(tr) if tr.is_user() && tr.is_executable() => {}
        _ => return Err(ElfError::EntryNotExecutable),
    }
    Ok(info)
}
