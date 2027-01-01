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

use alloc::format;
use alloc::string::String;
use core::arch::asm;
use core::ptr;

use crate::memory;
use crate::vmm::{self, AddressSpace};

pub const IA32_GS_BASE: u32 = 0xC000_0101;
pub const TEB_ADDR: u64 = 0x0000_0000_6F00_0000;
pub const PEB_ADDR: u64 = 0x0000_0000_6F00_2000;

pub const TEB_OFF_STACK_BASE: usize = 0x08;
pub const TEB_OFF_STACK_LIMIT: usize = 0x10;
pub const TEB_OFF_SELF: usize = 0x30;
pub const TEB_OFF_UNIQUE_PROCESS: usize = 0x40;
pub const TEB_OFF_UNIQUE_THREAD: usize = 0x48;
/// Pointer to this thread's TLS slot array (the TEB's own `TlsSlots` at +0x1480).
pub const TEB_OFF_TLS_POINTER: usize = 0x58;
pub const TEB_OFF_PEB: usize = 0x60;
pub const TEB_OFF_LAST_ERROR: usize = 0x68;
/// 64 TlsAlloc/static-TLS value slots (Windows x64 `TlsSlots`).
pub const TEB_OFF_TLS_SLOTS: usize = 0x1480;
pub const TEB_TLS_SLOTS: usize = 64;
/// 64 FLS value slots (Rust OS extension, kept in the unused TEB tail).
pub const TEB_OFF_FLS_SLOTS: usize = 0x1680;

pub const PEB_OFF_IMAGE_BASE: usize = 0x10;
pub const PEB_OFF_PROCESS_HEAP: usize = 0x30;
/// u64 bitmask of allocated TlsAlloc slots (bit i set = slot i in use).
pub const PEB_OFF_TLS_BITS: usize = 0x800;
/// u64 bitmask of allocated FlsAlloc slots.
pub const PEB_OFF_FLS_BITS: usize = 0x808;
/// Static PE TLS module descriptor: u32 slot (`0xFFFF_FFFF` = none), u64 raw size,
/// u64 zero fill, u64 template VA (inside the mapped image).
pub const PEB_OFF_TLS_MODULE: usize = 0x900;
pub const PEB_TLS_NONE: u32 = 0xFFFF_FFFF;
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
pub const PEB_OFF_MODULE_PATH_W: usize = 0xF8;
pub const PEB_OFF_MODULE_PATH_W_BUF: usize = 0x500;
const PEB_MODULE_PATH_W_CAP: usize = 512;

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
    // The TEB spans two contiguous pages: thread-local storage slots start at
    // offset 0x1480, which lies in the second page.
    let teb_frame2 = match memory::alloc_frame() {
        Some(f) => f,
        None => {
            memory::free_frame(teb_frame);
            return Err("teb-oom");
        }
    };
    let peb_frame = match memory::alloc_frame() {
        Some(f) => f,
        None => {
            memory::free_frame(teb_frame);
            memory::free_frame(teb_frame2);
            return Err("peb-oom");
        }
    };

    unsafe {
        let teb_ptr = (hhdm + teb_frame) as *mut u8;
        let peb_ptr = (hhdm + peb_frame) as *mut u8;
        ptr::write_bytes(teb_ptr, 0, vmm::PAGE as usize);
        ptr::write_bytes((hhdm + teb_frame2) as *mut u8, 0, vmm::PAGE as usize);
        ptr::write_bytes(peb_ptr, 0, vmm::PAGE as usize);

        write_u64(teb_ptr, TEB_OFF_STACK_BASE, stack_top);
        write_u64(teb_ptr, TEB_OFF_STACK_LIMIT, stack_bottom);
        write_u64(teb_ptr, TEB_OFF_SELF, TEB_ADDR);
        write_u64(teb_ptr, TEB_OFF_UNIQUE_PROCESS, pid);
        write_u64(teb_ptr, TEB_OFF_UNIQUE_THREAD, pid);
        write_u64(teb_ptr, TEB_OFF_TLS_POINTER, TEB_ADDR + TEB_OFF_TLS_SLOTS as u64);
        write_u64(teb_ptr, TEB_OFF_PEB, PEB_ADDR);
        write_u32(teb_ptr, TEB_OFF_LAST_ERROR, 0);

        write_u64(peb_ptr, PEB_OFF_IMAGE_BASE, image_base);
        write_u64(peb_ptr, PEB_OFF_PROCESS_HEAP, 0);
        write_u32(peb_ptr, PEB_OFF_TLS_MODULE, PEB_TLS_NONE);
    }

    if space.map(TEB_ADDR, teb_frame, flags).is_err() {
        memory::free_frame(teb_frame);
        memory::free_frame(teb_frame2);
        memory::free_frame(peb_frame);
        return Err("teb-map-failed");
    }
    if space.map(TEB_ADDR + vmm::PAGE, teb_frame2, flags).is_err() {
        let _ = space.unmap(TEB_ADDR);
        memory::free_frame(teb_frame);
        memory::free_frame(teb_frame2);
        memory::free_frame(peb_frame);
        return Err("teb-map-failed");
    }
    if space.map(PEB_ADDR, peb_frame, flags).is_err() {
        let _ = space.unmap(TEB_ADDR);
        let _ = space.unmap(TEB_ADDR + vmm::PAGE);
        memory::free_frame(teb_frame);
        memory::free_frame(teb_frame2);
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
fn to_windows_path(raw: &str) -> String {
    let mut out = String::new();
    if raw.starts_with('/') {
        out.push_str("C:");
    }
    for ch in raw.chars() {
        out.push(if ch == '/' { '\\' } else { ch });
    }
    out
}

pub fn write_peb_strings(
    space: &AddressSpace,
    cmdline: &str,
    module_path: &str,
) -> Result<(), &'static str> {
    // Win32 apps expect drive-letter paths: map the boot-volume path (/apps/...)
    // to C:pps\... for GetModuleFileName and GetCommandLine.
    // Only the leading executable token is a boot-volume path; arguments keep
    // their spelling (e.g. a WinHTTP path argument such as /net.txt).
    let cmd_win = match cmdline.find(' ') {
        Some(i) => format!("{} {}", to_windows_path(&cmdline[..i]), &cmdline[i + 1..]),
        None => to_windows_path(cmdline),
    };
    let module_win = to_windows_path(module_path);
    let cmdline: &str = &cmd_win;
    let module_path: &str = &module_win;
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
    let mut wbuf = [0u8; PEB_MODULE_PATH_W_CAP];
    let wcap = (PEB_MODULE_PATH_W_CAP / 2) - 1;
    let wn = path.len().min(wcap);
    for (i, &b) in path[..wn].iter().enumerate() {
        wbuf[i * 2] = b;
        wbuf[i * 2 + 1] = 0;
    }
    if !peb_write(space, PEB_OFF_MODULE_PATH_W_BUF, &wbuf[..(wn + 1) * 2]) {
        return Err("peb-write-failed");
    }
    if !peb_write(space, PEB_OFF_MODULE_PATH_W, &((PEB_ADDR + PEB_OFF_MODULE_PATH_W_BUF as u64).to_le_bytes())) {
        return Err("peb-write-failed");
    }
    Ok(())
}

// --- TEB / PEB helpers for Win32 threads and TLS -------------------------------

fn read_space_u8(space: &AddressSpace, va: u64) -> Option<u8> {
    let tr = space.translate(va)?;
    let hhdm = memory::hhdm_offset();
    Some(unsafe { ptr::read_volatile((hhdm + tr.phys) as *const u8) })
}

/// Reads a little-endian u32 from a mapped user address.
pub fn read_space_u32(space: &AddressSpace, va: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = read_space_u8(space, va.checked_add(i as u64)?)?;
    }
    Some(u32::from_le_bytes(b))
}

/// Reads a little-endian u64 from a mapped user address.
pub fn read_space_u64(space: &AddressSpace, va: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = read_space_u8(space, va.checked_add(i as u64)?)?;
    }
    Some(u64::from_le_bytes(b))
}

fn write_space_bytes(space: &AddressSpace, va: u64, bytes: &[u8]) -> bool {
    let hhdm = memory::hhdm_offset();
    for (i, &byte) in bytes.iter().enumerate() {
        let Some(addr) = va.checked_add(i as u64) else { return false };
        let Some(tr) = space.translate(addr) else { return false };
        if !tr.is_writable() {
            return false;
        }
        unsafe { ptr::write_volatile((hhdm + tr.phys) as *mut u8, byte); }
    }
    true
}

/// Writes a little-endian u32 into a mapped writable user address.
pub fn write_space_u32(space: &AddressSpace, va: u64, val: u32) -> bool {
    write_space_bytes(space, va, &val.to_le_bytes())
}

/// Writes a little-endian u64 into a mapped writable user address.
pub fn write_space_u64(space: &AddressSpace, va: u64, val: u64) -> bool {
    write_space_bytes(space, va, &val.to_le_bytes())
}

/// Writes one TLS value slot (`TlsSlots[slot]`) of a thread's TEB.
pub fn write_teb_slot(space: &AddressSpace, teb: u64, slot: u32, val: u64) -> bool {
    if slot as usize >= TEB_TLS_SLOTS {
        return false;
    }
    write_space_u64(space, teb + TEB_OFF_TLS_SLOTS as u64 + (slot as u64) * 8, val)
}

/// Reads one TLS value slot of a thread's TEB.
pub fn read_teb_slot(space: &AddressSpace, teb: u64, slot: u32) -> Option<u64> {
    if slot as usize >= TEB_TLS_SLOTS {
        return None;
    }
    read_space_u64(space, teb + TEB_OFF_TLS_SLOTS as u64 + (slot as u64) * 8)
}

/// Zeroes a freshly allocated TEB page and fills it for thread `tid` of process
/// `pid`: stack bounds, self pointer, client ids, PEB pointer and the TLS slot
/// array pointer.
pub fn fill_thread_teb(
    page: *mut u8,
    teb_addr: u64,
    pid: u64,
    tid: u64,
    stack_bottom: u64,
    stack_top: u64,
) {
    unsafe {
        ptr::write_bytes(page, 0, vmm::PAGE as usize);
        write_u64(page, TEB_OFF_STACK_BASE, stack_top);
        write_u64(page, TEB_OFF_STACK_LIMIT, stack_bottom);
        write_u64(page, TEB_OFF_SELF, teb_addr);
        write_u64(page, TEB_OFF_UNIQUE_PROCESS, pid);
        write_u64(page, TEB_OFF_UNIQUE_THREAD, tid);
        write_u64(page, TEB_OFF_TLS_POINTER, teb_addr + TEB_OFF_TLS_SLOTS as u64);
        write_u64(page, TEB_OFF_PEB, PEB_ADDR);
        write_u32(page, TEB_OFF_LAST_ERROR, 0);
    }
}

/// Static PE TLS module descriptor recorded in the PEB by [`setup_pe_tls`].
pub struct PebTlsModule {
    pub slot: u32,
    pub raw_size: u64,
    pub zero_fill: u64,
    pub raw_va: u64,
}

/// Reads the process's static PE TLS module descriptor from the PEB.
pub fn peb_tls_module(space: &AddressSpace) -> Option<PebTlsModule> {
    let base = PEB_ADDR + PEB_OFF_TLS_MODULE as u64;
    let slot = read_space_u32(space, base)?;
    if slot == PEB_TLS_NONE || slot as usize >= TEB_TLS_SLOTS {
        return None;
    }
    let raw_size = read_space_u64(space, base + 8)?;
    let zero_fill = read_space_u64(space, base + 16)?;
    let raw_va = read_space_u64(space, base + 24)?;
    Some(PebTlsModule { slot, raw_size, zero_fill, raw_va })
}

/// Copies a static TLS template into a freshly mapped block page (zero padded).
pub fn fill_tls_block(space: &AddressSpace, block_addr: u64, raw_va: u64, raw_size: u64, zero_fill: u64) {
    let Some(tr) = space.translate(block_addr) else { return };
    let hhdm = memory::hhdm_offset();
    let total = (raw_size + zero_fill).min(vmm::PAGE) as usize;
    unsafe { ptr::write_bytes((hhdm + tr.phys) as *mut u8, 0, total.max(vmm::PAGE as usize)) };
    let mut done = 0usize;
    while done < raw_size as usize && done < vmm::PAGE as usize {
        let Some(b) = read_space_u8(space, raw_va + done as u64) else { break };
        unsafe { ptr::write_volatile((hhdm + tr.phys + done as u64) as *mut u8, b) };
        done += 1;
    }
}

/// Maps the initial thread's static TLS block for a PE image that carries a TLS
/// directory (data directory 9): reserves a TLS slot, patches `AddressOfIndex`,
/// copies `StartAddressOfRawData..EndAddressOfRawData` plus `SizeOfZeroFill`
/// zeros, stores the block in the TEB slot array and records the template in the
/// PEB so later threads get their own copy. TLS callbacks are not invoked.
pub fn setup_pe_tls(space: &AddressSpace, image_base: u64, tls_rva: u32, tls_size: u32) -> bool {
    if tls_rva == 0 || tls_size < 40 {
        return false;
    }
    let dir = image_base.saturating_add(tls_rva as u64);
    let (Some(start), Some(end), Some(index_va)) = (
        read_space_u64(space, dir),
        read_space_u64(space, dir + 8),
        read_space_u64(space, dir + 16),
    ) else {
        return false;
    };
    // SizeOfZeroFill is a 4-byte field at offset 32 (Characteristics at 36).
    let zero_fill = read_space_u32(space, dir + 32).unwrap_or(0) as u64;
    let raw_size = end.saturating_sub(start);
    let total = raw_size.saturating_add(zero_fill);
    if index_va == 0 || total == 0 || total > vmm::PAGE {
        return false;
    }
    let bits = read_space_u64(space, PEB_ADDR + PEB_OFF_TLS_BITS as u64).unwrap_or(0);
    let Some(slot) = (0..TEB_TLS_SLOTS).find(|b| bits & (1u64 << b) == 0) else {
        return false;
    };
    if !write_space_u64(space, PEB_ADDR + PEB_OFF_TLS_BITS as u64, bits | (1u64 << slot)) {
        return false;
    }
    if !write_space_u32(space, index_va, slot as u32) {
        return false;
    }
    let block = crate::task::THREAD_ARENA_TOP - vmm::PAGE;
    let Some(frame) = memory::alloc_frame() else {
        return false;
    };
    if space.map(block, frame, vmm::WRITABLE | vmm::NO_EXECUTE).is_err() {
        memory::free_frame(frame);
        return false;
    }
    fill_tls_block(space, block, start, raw_size, zero_fill);
    if !write_teb_slot(space, TEB_ADDR, slot as u32, block) {
        return false;
    }
    let base = PEB_ADDR + PEB_OFF_TLS_MODULE as u64;
    let _ = write_space_u32(space, base, slot as u32);
    let _ = write_space_u64(space, base + 8, raw_size);
    let _ = write_space_u64(space, base + 16, zero_fill);
    let _ = write_space_u64(space, base + 24, start);
    true
}
