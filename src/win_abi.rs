//! Phase 2 Windows x64 ABI foundation: `IA32_GS_BASE` MSR plus minimal `TEB` & `PEB`.
//!
//! 64-bit Windows executables (MSVC / MinGW / Rust `pc-windows`) expect `GS` base to
//! point at the Thread Environment Block (`TEB`), with:
//!   - `TEB + 0x08`: StackBase (top of stack)
//!   - `TEB + 0x10`: StackLimit (bottom of stack)
//!   - `TEB + 0x30`: Self pointer (`TEB_ADDR`)
//!   - `TEB + 0x40`: ClientId.UniqueProcess (PID)
//!   - `TEB + 0x60`: ProcessEnvironmentBlock (`PEB_ADDR`)
//!   - `TEB + 0x68`: LastErrorValue
//! and the Process Environment Block (`PEB`) at `PEB_ADDR` with:
//!   - `PEB + 0x10`: ImageBaseAddress
//!   - `PEB + 0x30`: ProcessHeap (placeholder for Phase 3 HeapAlloc)

use core::arch::asm;
use core::ptr;

use crate::memory;
use crate::vmm::{self, AddressSpace};

pub const IA32_GS_BASE: u32 = 0xC000_0101;
pub const TEB_ADDR: u64 = 0x0000_0000_6F00_0000;
pub const PEB_ADDR: u64 = 0x0000_0000_6F00_1000;

pub const TEB_OFF_STACK_BASE: usize = 0x08;
pub const TEB_OFF_STACK_LIMIT: usize = 0x10;
pub const TEB_OFF_SELF: usize = 0x30;
pub const TEB_OFF_UNIQUE_PROCESS: usize = 0x40;
pub const TEB_OFF_PEB: usize = 0x60;
pub const TEB_OFF_LAST_ERROR: usize = 0x68;

pub const PEB_OFF_IMAGE_BASE: usize = 0x10;
pub const PEB_OFF_PROCESS_HEAP: usize = 0x30;
/// Pointers to the ANSI command line, wide command line and ANSI module path.
pub const PEB_OFF_CMDLINE_A: usize = 0xE0;
pub const PEB_OFF_CMDLINE_W: usize = 0xE8;
pub const PEB_OFF_MODULE_PATH_A: usize = 0xF0;
/// Fixed in-page buffers backing the strings above.
pub const PEB_OFF_CMDLINE_A_BUF: usize = 0x100;
const PEB_CMDLINE_A_CAP: usize = 256;
pub const PEB_OFF_CMDLINE_W_BUF: usize = 0x200;
const PEB_CMDLINE_W_CAP: usize = 512;
pub const PEB_OFF_MODULE_PATH_A_BUF: usize = 0x400;
const PEB_MODULE_PATH_A_CAP: usize = 256;

/// Writes the x86_64 `IA32_GS_BASE` MSR used by Windows x64 user code (`gs:[...]`).
#[inline]
pub fn write_gs_base(addr: u64) {
    let lo = addr as u32;
    let hi = (addr >> 32) as u32;
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") IA32_GS_BASE,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
}

/// Reads the current `IA32_GS_BASE` MSR value.
#[allow(dead_code)]
#[inline]
pub fn read_gs_base() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") IA32_GS_BASE,
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn write_u64(base: *mut u8, offset: usize, val: u64) {
    unsafe {
        ptr::write_volatile(base.add(offset) as *mut u64, val);
    }
}

#[inline]
unsafe fn write_u32(base: *mut u8, offset: usize, val: u32) {
    unsafe {
        ptr::write_volatile(base.add(offset) as *mut u32, val);
    }
}

/// Allocates and maps minimal zeroed `TEB` and `PEB` pages into a user `AddressSpace`.
/// Returns `TEB_ADDR` so the scheduler can program `IA32_GS_BASE` on task activation.
pub fn setup_teb_peb(
    space: &AddressSpace,
    image_base: u64,
    pid: u64,
    stack_bottom: u64,
    stack_top: u64,
) -> Result<u64, &'static str> {
    let hhdm = memory::hhdm_offset();
    let flags = vmm::WRITABLE | vmm::NO_EXECUTE;

    let teb_frame = memory::alloc_frame().ok_or("teb-oom")?;
    let peb_frame = match memory::alloc_frame() {
        Some(f) => f,
        None => {
            memory::free_frame(teb_frame);
            return Err("peb-oom");
        }
    };

    unsafe {
        let teb_ptr = (hhdm + teb_frame) as *mut u8;
        let peb_ptr = (hhdm + peb_frame) as *mut u8;
        ptr::write_bytes(teb_ptr, 0, vmm::PAGE as usize);
        ptr::write_bytes(peb_ptr, 0, vmm::PAGE as usize);

        write_u64(teb_ptr, TEB_OFF_STACK_BASE, stack_top);
        write_u64(teb_ptr, TEB_OFF_STACK_LIMIT, stack_bottom);
        write_u64(teb_ptr, TEB_OFF_SELF, TEB_ADDR);
        write_u64(teb_ptr, TEB_OFF_UNIQUE_PROCESS, pid);
        write_u64(teb_ptr, TEB_OFF_PEB, PEB_ADDR);
        write_u32(teb_ptr, TEB_OFF_LAST_ERROR, 0);

        write_u64(peb_ptr, PEB_OFF_IMAGE_BASE, image_base);
        write_u64(peb_ptr, PEB_OFF_PROCESS_HEAP, 0);
    }

    if space.map(TEB_ADDR, teb_frame, flags).is_err() {
        memory::free_frame(teb_frame);
        memory::free_frame(peb_frame);
        return Err("teb-map-failed");
    }
    if space.map(PEB_ADDR, peb_frame, flags).is_err() {
        let _ = space.unmap(TEB_ADDR);
        memory::free_frame(teb_frame);
        memory::free_frame(peb_frame);
        return Err("peb-map-failed");
    }

    Ok(TEB_ADDR)
}

/// Updates `TEB.ClientId.UniqueProcess` once the scheduler has assigned a PID.
pub fn set_teb_pid(space: &AddressSpace, pid: u64) {
    if let Some(tr) = space.translate(TEB_ADDR) {
        let hhdm = memory::hhdm_offset();
        unsafe {
            write_u64((hhdm + tr.phys) as *mut u8, TEB_OFF_UNIQUE_PROCESS, pid);
        }
    }
}

fn peb_write(space: &AddressSpace, offset: usize, bytes: &[u8]) -> bool {
    let Some(tr) = space.translate(PEB_ADDR + offset as u64) else {
        return false;
    };
    let hhdm = memory::hhdm_offset();
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), (hhdm + tr.phys) as *mut u8, bytes.len());
    }
    true
}

/// Stores the ANSI/wide command line and module path inside the PEB page so the
/// Win32 stubs (`GetCommandLineA/W`, `GetModuleFileNameA`) can hand them back.
pub fn write_peb_strings(
    space: &AddressSpace,
    cmdline: &str,
    module_path: &str,
) -> Result<(), &'static str> {
    let cmd: &[u8] = cmdline.as_bytes();
    let cmd = &cmd[..cmd.len().min(PEB_CMDLINE_A_CAP - 1)];
    let mut buf = [0u8; PEB_CMDLINE_A_CAP];
    buf[..cmd.len()].copy_from_slice(cmd);
    if !peb_write(space, PEB_OFF_CMDLINE_A_BUF, &buf[..cmd.len() + 1]) {
        return Err("peb-write-failed");
    }
    if !peb_write(space, PEB_OFF_CMDLINE_A, &((PEB_ADDR + PEB_OFF_CMDLINE_A_BUF as u64).to_le_bytes())) {
        return Err("peb-write-failed");
    }

    let wide_chars = (PEB_CMDLINE_W_CAP / 2) - 1;
    let mut wide = [0u8; PEB_CMDLINE_W_CAP];
    let n = cmd.len().min(wide_chars);
    for (i, &b) in cmd[..n].iter().enumerate() {
        wide[i * 2] = b;
        wide[i * 2 + 1] = 0;
    }
    if !peb_write(space, PEB_OFF_CMDLINE_W_BUF, &wide[..(n + 1) * 2]) {
        return Err("peb-write-failed");
    }
    if !peb_write(space, PEB_OFF_CMDLINE_W, &((PEB_ADDR + PEB_OFF_CMDLINE_W_BUF as u64).to_le_bytes())) {
        return Err("peb-write-failed");
    }

    let path: &[u8] = module_path.as_bytes();
    let path = &path[..path.len().min(PEB_MODULE_PATH_A_CAP - 1)];
    let mut pbuf = [0u8; PEB_MODULE_PATH_A_CAP];
    pbuf[..path.len()].copy_from_slice(path);
    if !peb_write(space, PEB_OFF_MODULE_PATH_A_BUF, &pbuf[..path.len() + 1]) {
        return Err("peb-write-failed");
    }
    if !peb_write(space, PEB_OFF_MODULE_PATH_A, &((PEB_ADDR + PEB_OFF_MODULE_PATH_A_BUF as u64).to_le_bytes())) {
        return Err("peb-write-failed");
    }
    Ok(())
}
