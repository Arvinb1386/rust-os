//! Kernel-side implementations of the `kernel32.dll` stubs.
//!
//! A stub trampoline (see `stubs.rs`) enters the kernel with the Microsoft x64
//! call's first argument in `r10` (moved there from `rcx` before `syscall`) and the
//! remaining register arguments in `rdx`, `r8` and `r9`. `dispatch` decodes the stub
//! id and performs the call against the current task: stdio through the console /
//! capture path, memory through the task's address space, errors through `TEB`.

use alloc::string::String;
use alloc::vec::Vec;
use core::arch::asm;

use crate::interrupts::{InterruptFrame, TIMER_HZ};
use crate::memory;
use crate::rtc;
use crate::serial;
use crate::task;
use crate::vmm;
use crate::win32::stubs::{self, id};

pub enum Win32Action {
    Value(u64),
    Exit(i64),
    /// Terminates only the calling Win32 thread (`ExitThread` / thread return).
    ExitThread(i64),
    /// Switch to another task's saved frame (blocking waits, `SwitchToThread`).
    Switch(*mut InterruptFrame),
    /// The handler rewrote the syscall's user return frame (a redirected
    /// `WndProc` call from `DispatchMessageA`/`SendMessageA`); return it as-is.
    Redirect,
}

const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const PSEUDO_PROCESS_HANDLE: u64 = u64::MAX;
const PSEUDO_THREAD_HANDLE: u64 = u64::MAX - 1;
const PROCESS_HEAP: u64 = 0x0000_0000_6000_0000;
pub(crate) const KERNEL32_BASE: u64 = 0x0000_7FFE_0000_0000;
pub(crate) const ADVAPI32_BASE: u64 = 0x0000_7FFE_0001_0000;
pub(crate) const USER32_BASE: u64 = 0x0000_7FFE_0002_0000;
pub(crate) const GDI32_BASE: u64 = 0x0000_7FFE_0003_0000;
pub(crate) const MSVCRT_BASE: u64 = 0x0000_7FFE_0004_0000;
pub(crate) const WS2_32_BASE: u64 = 0x0000_7FFE_0005_0000;
pub(crate) const OLE32_BASE: u64 = 0x0000_7FFE_0006_0000;
pub(crate) const OLEAUT32_BASE: u64 = 0x0000_7FFE_0007_0000;
pub(crate) const COMCTL32_BASE: u64 = 0x0000_7FFE_0008_0000;
pub(crate) const SHELL32_BASE: u64 = 0x0000_7FFE_0009_0000;
pub(crate) const BCRYPT_BASE: u64 = 0x0000_7FFE_000A_0000;
pub(crate) const BCRYPT_PRIMITIVES_BASE: u64 = 0x0000_7FFE_000B_0000;
pub(crate) const CRYPT32_BASE: u64 = 0x0000_7FFE_000C_0000;
pub(crate) const WINHTTP_BASE: u64 = 0x0000_7FFE_000D_0000;
pub(crate) const COMDLG32_BASE: u64 = 0x0000_7FFE_000E_0000;
pub(crate) const SHLWAPI_BASE: u64 = 0x0000_7FFE_000F_0000;
pub(crate) const UXTHEME_BASE: u64 = 0x0000_7FFE_0010_0000;
pub(crate) const VERSION_BASE: u64 = 0x0000_7FFE_0011_0000;
pub(crate) const DWMAPI_BASE: u64 = 0x0000_7FFE_0012_0000;
pub(crate) const IMM32_BASE: u64 = 0x0000_7FFE_0013_0000;
pub(crate) const DBGHELP_BASE: u64 = 0x0000_7FFE_0014_0000;
pub(crate) const MSIMG32_BASE: u64 = 0x0000_7FFE_0015_0000;
pub(crate) const SENSAPI_BASE: u64 = 0x0000_7FFE_0016_0000;
pub(crate) const WININET_BASE: u64 = 0x0000_7FFE_0017_0000;
pub(crate) const WINTRUST_BASE: u64 = 0x0000_7FFE_0018_0000;

const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // -10
const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // -11
const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4; // -12

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_INVALID_ADDRESS: u32 = 487;

const ENV: &[(&str, &str)] = &[
    ("SystemRoot", "C:\\RustOS"),
    ("SystemDrive", "C:"),
    ("PATH", "C:\\bin;C:\\RustOS\\bin"),
    ("OS", "Windows_NT"),
    ("COMPUTERNAME", "RUSTOS"),
];

#[derive(Clone, Copy)]
struct WinAlloc {
    pid: u32,
    addr: u64,
    size: u64,
}

const MAX_WIN_ALLOCS: usize = 64;
static WIN_ALLOCS: task::IrqLock<[Option<WinAlloc>; MAX_WIN_ALLOCS]> =
    task::IrqLock::new([None; MAX_WIN_ALLOCS]);

fn track_alloc(addr: u64, size: u64) {
    let pid = task::current_id();
    WIN_ALLOCS.with(|t| {
        for slot in t.iter_mut() {
            if slot.is_none() {
                *slot = Some(WinAlloc { pid, addr, size });
                return;
            }
        }
        // Table full: recycle the first entry belonging to a dead task, else slot 0.
        let cur = task::current_id();
        for slot in t.iter_mut() {
            if let Some(a) = slot
                && a.pid != cur
            {
                *slot = Some(WinAlloc { pid, addr, size });
                return;
            }
        }
        t[0] = Some(WinAlloc { pid, addr, size });
    });
}

fn untrack_alloc(addr: u64) -> Option<WinAlloc> {
    WIN_ALLOCS.with(|t| {
        for slot in t.iter_mut() {
            if let Some(a) = *slot
                && a.addr == addr
            {
                *slot = None;
                return Some(a);
            }
        }
        None
    })
}

fn lookup_alloc(addr: u64) -> Option<WinAlloc> {
    WIN_ALLOCS.with(|t| {
        t.iter()
            .flatten()
            .copied()
            .find(|a| a.addr == addr)
    })
}

/// Size tracked for a Win32 heap/VirtualAlloc block (`_msize`).
pub(super) fn heap_alloc_size(addr: u64) -> Option<u64> {
    lookup_alloc(addr).map(|a| a.size)
}

pub(super) fn rd_bytes(addr: u64, buf: &mut [u8]) -> bool {
    if addr == 0 {
        return false;
    }
    task::copy_from_current(addr, buf)
}

pub(super) fn wr_bytes(addr: u64, data: &[u8]) -> bool {
    if addr == 0 && !data.is_empty() {
        return false;
    }
    task::copy_to_current(addr, data)
}

pub(super) fn rd_u32(addr: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    if rd_bytes(addr, &mut b) {
        Some(u32::from_le_bytes(b))
    } else {
        None
    }
}

pub(super) fn rd_u64(addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    if rd_bytes(addr, &mut b) {
        Some(u64::from_le_bytes(b))
    } else {
        None
    }
}

pub(super) fn wr_u32(addr: u64, v: u32) -> bool {
    if addr == 0 {
        return false;
    }
    wr_bytes(addr, &v.to_le_bytes())
}

pub(super) fn wr_u64(addr: u64, v: u64) -> bool {
    if addr == 0 {
        return false;
    }
    wr_bytes(addr, &v.to_le_bytes())
}

pub(super) fn rd_cstr(addr: u64, max: usize) -> Option<Vec<u8>> {
    if addr == 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut page_buf = [0u8; 64];
    let mut offset = 0u64;
    while out.len() < max {
        let chunk = (max - out.len()).min(page_buf.len());
        if !rd_bytes(addr + offset, &mut page_buf[..chunk]) {
            return None;
        }
        for &b in &page_buf[..chunk] {
            if b == 0 {
                return Some(out);
            }
            out.push(b);
        }
        offset += chunk as u64;
    }
    Some(out)
}

/// Reads a NUL-terminated UTF-16LE string and converts it to UTF-8, decoding
/// surrogate pairs (`0xD800..0xDC00` + `0xDC00..0xE000`).
pub(super) fn rd_wide(addr: u64, max_chars: usize) -> Option<String> {
    if addr == 0 {
        return None;
    }
    let mut out = String::new();
    let mut tmp = [0u8; 2];
    let mut i = 0usize;
    while i < max_chars {
        if !rd_bytes(addr + (i as u64) * 2, &mut tmp) {
            return None;
        }
        let ch = u16::from_le_bytes(tmp);
        if ch == 0 {
            return Some(out);
        }
        i += 1;
        if (0xD800..0xDC00).contains(&ch) && i < max_chars {
            let mut lo_b = [0u8; 2];
            if rd_bytes(addr + (i as u64) * 2, &mut lo_b) {
                let lo = u16::from_le_bytes(lo_b);
                if (0xDC00..0xE000).contains(&lo) {
                    i += 1;
                    let cp = 0x1_0000 + (((ch as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00);
                    out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                    continue;
                }
            }
        }
        out.push(char::from_u32(ch as u32).unwrap_or('\u{FFFD}'));
    }
    Some(out)
}

/// UTF-16 code-unit length of a UTF-8 string.
pub(super) fn wide_units(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Writes `s` as a NUL-terminated UTF-16LE string, storing at most `max_chars`
/// code units including the terminator. Returns false on a bad address.
pub(super) fn wr_wide(addr: u64, max_chars: usize, s: &str) -> bool {
    if addr == 0 || max_chars == 0 {
        return false;
    }
    let mut i = 0usize;
    for u in s.encode_utf16() {
        if i + 1 >= max_chars {
            break;
        }
        if !wr_bytes(addr + (i as u64) * 2, &u.to_le_bytes()) {
            return false;
        }
        i += 1;
    }
    wr_bytes(addr + (i as u64) * 2, &[0, 0])
}

/// Writes `s` as a NUL-terminated ANSI string, at most `max_chars` bytes
/// including the terminator.
pub(super) fn wr_cstr(addr: u64, max_chars: usize, s: &str) -> bool {
    if addr == 0 || max_chars == 0 {
        return false;
    }
    let bytes = s.as_bytes();
    let n = bytes.len().min(max_chars.saturating_sub(1));
    if n > 0 && !wr_bytes(addr, &bytes[..n]) {
        return false;
    }
    wr_bytes(addr + n as u64, &[0])
}

/// Code-unit lexicographic comparison of two UTF-16 strings (`lstrcmpW`).
pub(super) fn cmp_wide(a: &str, b: &str) -> i32 {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return 0,
            (None, Some(_)) => return -1,
            (Some(_), None) => return 1,
            (Some(x), Some(y)) if x != y => return if x < y { -1 } else { 1 },
            _ => {}
        }
    }
}

fn current_teb_addr() -> u64 {
    let teb = task::current_teb();
    if teb != 0 { teb } else { crate::win_abi::TEB_ADDR }
}

pub(super) fn last_error() -> u32 {
    let mut b = [0u8; 4];
    if rd_bytes(current_teb_addr() + crate::win_abi::TEB_OFF_LAST_ERROR as u64, &mut b) {
        u32::from_le_bytes(b)
    } else {
        0
    }
}

pub(super) fn set_last_error(e: u32) {
    let _ = wr_bytes(
        current_teb_addr() + crate::win_abi::TEB_OFF_LAST_ERROR as u64,
        &e.to_le_bytes(),
    );
}

fn peb_u64(off: usize) -> u64 {
    let mut b = [0u8; 8];
    if rd_bytes(crate::win_abi::PEB_ADDR + off as u64, &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    }
}

pub(super) fn image_base() -> u64 {
    peb_u64(crate::win_abi::PEB_OFF_IMAGE_BASE)
}

pub(super) fn write_console_bytes(data: &[u8]) -> usize {
    for chunk in data.chunks(128) {
        for &b in chunk {
            serial::write_byte(b);
        }
        serial::push_output(chunk);
        task::capture_output(chunk);
    }
    data.len()
}

/// Writes a user buffer to the console path (fd 1/2). Returns bytes written or None.
pub(super) fn write_user_console(buf: u64, len: u64) -> Option<u64> {
    let mut tmp = [0u8; 128];
    let mut done = 0u64;
    while done < len {
        let n = ((len - done) as usize).min(tmp.len());
        if !rd_bytes(buf + done, &mut tmp[..n]) {
            return None;
        }
        write_console_bytes(&tmp[..n]);
        done += n as u64;
    }
    Some(done)
}

fn win_prot_to_mmap(protect: u32) -> u64 {
    let base = protect & 0xFF;
    let mut bits = 0u64;
    if matches!(base, 0x04 | 0x08 | 0x40 | 0x80) {
        bits |= task::PROT_WRITE;
    }
    if (protect & 0xF0) != 0 {
        bits |= task::PROT_EXEC;
    }
    bits
}

fn mmap_to_win_prot(bits: u64) -> u32 {
    let exec = (bits & 4) != 0;
    let write = (bits & 2) != 0;
    match (exec, write) {
        (false, false) => 0x02, // PAGE_READONLY
        (false, true) => 0x04,  // PAGE_READWRITE
        (true, false) => 0x20,  // PAGE_EXECUTE_READ
        (true, true) => 0x40,   // PAGE_EXECUTE_READWRITE
    }
}

fn is_kernel32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("kernel32.dll") || n.eq_ignore_ascii_case("kernel32")
}

fn is_advapi32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("advapi32.dll") || n.eq_ignore_ascii_case("advapi32")
}

fn is_user32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("user32.dll") || n.eq_ignore_ascii_case("user32")
}

fn is_gdi32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("gdi32.dll") || n.eq_ignore_ascii_case("gdi32")
}

fn is_msvcrt(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("msvcrt.dll") || n.eq_ignore_ascii_case("msvcrt")
}

fn is_ws2_32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("ws2_32.dll") || n.eq_ignore_ascii_case("ws2_32")
}

fn is_ole32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("ole32.dll") || n.eq_ignore_ascii_case("ole32")
}

fn is_oleaut32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("oleaut32.dll") || n.eq_ignore_ascii_case("oleaut32")
}

fn is_comctl32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("comctl32.dll") || n.eq_ignore_ascii_case("comctl32")
}

fn is_shell32(name: &str) -> bool {
    let n = name.trim_end_matches('\0');
    n.eq_ignore_ascii_case("shell32.dll") || n.eq_ignore_ascii_case("shell32")
}

fn load_library_name(name: &str) -> u64 {
    match crate::win32::dll::load_library(task::current_id(), name) {
        Ok(base) => base,
        Err(e) => {
            set_last_error(e.code());
            0
        }
    }
}

fn module_handle_for(name: &str) -> u64 {
    if name.is_empty() {
        return image_base();
    }
    if let Some(base) = crate::win32::dll::builtin_base(name) {
        return base;
    }
    if is_kernel32(name) {
        return KERNEL32_BASE;
    }
    if is_advapi32(name) {
        return ADVAPI32_BASE;
    }
    if is_user32(name) {
        return USER32_BASE;
    }
    if is_gdi32(name) {
        return GDI32_BASE;
    }
    if is_msvcrt(name) {
        return MSVCRT_BASE;
    }
    if is_ws2_32(name) {
        return WS2_32_BASE;
    }
    if is_ole32(name) {
        return OLE32_BASE;
    }
    if is_oleaut32(name) {
        return OLEAUT32_BASE;
    }
    if is_comctl32(name) {
        return COMCTL32_BASE;
    }
    if is_shell32(name) {
        return SHELL32_BASE;
    }
    if name.eq_ignore_ascii_case("bcrypt.dll") || name.eq_ignore_ascii_case("bcrypt") {
        return BCRYPT_BASE;
    }
    if name.eq_ignore_ascii_case("bcryptprimitives.dll")
        || name.eq_ignore_ascii_case("bcryptprimitives")
    {
        return BCRYPT_PRIMITIVES_BASE;
    }
    if name.eq_ignore_ascii_case("crypt32.dll") || name.eq_ignore_ascii_case("crypt32") {
        return CRYPT32_BASE;
    }
    if name.eq_ignore_ascii_case("winhttp.dll") || name.eq_ignore_ascii_case("winhttp") {
        return WINHTTP_BASE;
    }
    if let Some(path) = rd_cstr(peb_u64(crate::win_abi::PEB_OFF_MODULE_PATH_A), 512) {
        if let Ok(path) = core::str::from_utf8(&path) {
            if path.eq_ignore_ascii_case(name) {
                return image_base();
            }
            if let Some(base) = path.rsplit(['/', '\\']).next()
                && base.eq_ignore_ascii_case(name)
            {
                return image_base();
            }
        }
    }
    crate::win32::dll::find_module(task::current_id(), name).unwrap_or(0)
}

fn dispatch_get_std_handle(n: u32) -> u64 {
    match n {
        STD_INPUT_HANDLE => 0,
        STD_OUTPUT_HANDLE => 1,
        STD_ERROR_HANDLE => 2,
        _ => {
            set_last_error(ERROR_INVALID_HANDLE);
            INVALID_HANDLE_VALUE
        }
    }
}

pub(super) fn heap_alloc(size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    let addr = task::mmap_current(0, size, task::PROT_WRITE);
    if addr == u64::MAX {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    track_alloc(addr, size);
    addr
}

pub(super) fn heap_free(ptr: u64) -> u64 {
    if ptr == 0 {
        return 1;
    }
    if let Some(a) = untrack_alloc(ptr) {
        let _ = task::munmap_current(a.addr, a.size);
    }
    1
}

fn copy_within_task(dst: u64, src: u64, len: u64) -> bool {
    let mut tmp = [0u8; 512];
    let mut done = 0u64;
    while done < len {
        let n = ((len - done) as usize).min(tmp.len());
        if !rd_bytes(src + done, &mut tmp[..n]) {
            return false;
        }
        if !wr_bytes(dst + done, &tmp[..n]) {
            return false;
        }
        done += n as u64;
    }
    true
}

fn dispatch_virtual_alloc(addr: u64, size: u64, alloc_type: u32, protect: u32) -> u64 {
    if size == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let prot = win_prot_to_mmap(protect);
    if addr != 0 && (alloc_type & 0x1000) != 0 && task::is_current_mapped(addr) {
        return addr;
    }
    let got = task::mmap_current(addr, size, prot);
    if got == u64::MAX {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    track_alloc(got, size);
    got
}

fn dispatch_virtual_free(addr: u64, size: u64, free_type: u32) -> u64 {
    if addr == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let release = (free_type & 0x8000) != 0;
    let tracked = lookup_alloc(addr);
    let size = if size != 0 {
        size
    } else if let Some(a) = tracked {
        a.size
    } else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if task::munmap_current(addr, size) == u64::MAX {
        set_last_error(ERROR_INVALID_ADDRESS);
        return 0;
    }
    if release {
        untrack_alloc(addr);
    }
    1
}

fn dispatch_virtual_protect(addr: u64, size: u64, new_prot: u32, old_ptr: u64) -> u64 {
    let old = task::protect_current(addr, size, win_prot_to_mmap(new_prot));
    if old == u64::MAX {
        set_last_error(ERROR_INVALID_ADDRESS);
        return 0;
    }
    let _ = wr_u32(old_ptr, mmap_to_win_prot(old));
    1
}

fn dispatch_system_info(ptr: u64) -> u64 {
    let mut b = [0u8; 48];
    b[0..2].copy_from_slice(&9u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
    b[4..8].copy_from_slice(&(vmm::PAGE as u32).to_le_bytes());
    b[8..16].copy_from_slice(&0x1_0000u64.to_le_bytes());
    b[16..24].copy_from_slice(&0x0000_0000_7FFF_FFFFu64.to_le_bytes());
    b[24..32].copy_from_slice(&1u64.to_le_bytes());
    b[32..36].copy_from_slice(&1u32.to_le_bytes());
    b[36..40].copy_from_slice(&8664u32.to_le_bytes());
    b[40..44].copy_from_slice(&0x1_0000u32.to_le_bytes());
    b[44..46].copy_from_slice(&6u16.to_le_bytes());
    b[46..48].copy_from_slice(&0x3A09u16.to_le_bytes());
    if wr_bytes(ptr, &b) { 1 } else { 0 }
}

fn dispatch_memory_status(ptr: u64) -> u64 {
    let Some(len) = rd_u32(ptr) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if (len as usize) < 64 {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let st = memory::stats();
    let page = vmm::PAGE;
    let total = st.total_frames as u64 * page;
    let avail = st.free_frames as u64 * page;
    let load = if total > 0 { ((total - avail) * 100 / total) as u32 } else { 0 };
    let mut b = [0u8; 64];
    b[0..4].copy_from_slice(&64u32.to_le_bytes());
    b[4..8].copy_from_slice(&load.to_le_bytes());
    b[8..16].copy_from_slice(&total.to_le_bytes());
    b[16..24].copy_from_slice(&avail.to_le_bytes());
    b[24..32].copy_from_slice(&total.to_le_bytes());
    b[32..40].copy_from_slice(&avail.to_le_bytes());
    b[40..48].copy_from_slice(&vmm::USER_LIMIT.to_le_bytes());
    b[48..56].copy_from_slice(&vmm::USER_LIMIT.to_le_bytes());
    if wr_bytes(ptr, &b) { 1 } else { 0 }
}

fn dispatch_get_env_var(name_ptr: u64, buf: u64, buf_size: u64) -> u64 {
    let Some(raw) = rd_cstr(name_ptr, 256) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let name = String::from_utf8_lossy(&raw);
    let name: &str = name.as_ref();
    let Some((_, val)) = ENV.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) else {
        set_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    };
    let bytes = val.as_bytes();
    if buf == 0 || buf_size <= bytes.len() as u64 {
        return bytes.len() as u64 + 1;
    }
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.extend_from_slice(bytes);
    out.push(0);
    if !wr_bytes(buf, &out) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    bytes.len() as u64
}

pub(super) fn dispatch_sleep_pub(ms: u64) {
    dispatch_sleep(ms);
}

pub(super) fn env_value(name: &str) -> Option<&'static str> {
    ENV.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

pub(super) fn env_list() -> &'static [(&'static str, &'static str)] {
    ENV
}

fn dispatch_sleep(ms: u64) {
    if ms == 0 {
        return;
    }
    let wait_ticks = (ms.saturating_mul(TIMER_HZ) + 999) / 1000;
    let target = crate::interrupts::ticks().saturating_add(wait_ticks.max(1));
    while crate::interrupts::ticks() < target {
        unsafe {
            asm!("sti; hlt; cli", options(nomem, nostack));
        }
    }
}

/// Implements one `kernel32.dll` call. Arguments arrive in Microsoft x64 order:
/// `rcx` (saved in `r10`), `rdx`, `r8`, `r9`.
pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    crate::win32::stubs::trace_call(stub_id);
    if stub_id >= crate::win32::extras::EXTRA_ID_BASE {
        return crate::win32::extras::dispatch(stub_id, frame);
    }
    if stub_id >= crate::win32::winhttp::WINHTTP_ID_BASE {
        return crate::win32::winhttp::dispatch(stub_id, frame);
    }
    if stub_id >= crate::win32::crypto::CRYPTO_ID_BASE {
        return crate::win32::crypto::dispatch(stub_id, frame);
    }
    if stub_id >= crate::win32::com::COM_ID_BASE {
        return crate::win32::com::dispatch(stub_id, frame);
    }
    if stub_id >= crate::win32::winsock::WINSOCK_ID_BASE {
        return crate::win32::winsock::dispatch(stub_id, frame);
    }
    if stub_id >= crate::win32::crt::CRT_ID_BASE {
        if let Some(action) = crate::win32::crt::dispatch(stub_id, frame) {
            return action;
        }
    }
    if stub_id >= crate::win32::gui::GDI32_ID_BASE {
        return crate::win32::gui::dispatch_gdi(stub_id, frame);
    }
    if stub_id >= crate::win32::gui::USER32_ID_BASE {
        return crate::win32::gui::dispatch_user(stub_id, frame);
    }
    if stub_id >= crate::win32::registry::ADVAPI_ID_BASE {
        return crate::win32::registry::dispatch(stub_id, frame);
    }
    if let Some(action) = crate::win32::fs::dispatch(stub_id, frame) {
        return action;
    }
    if let Some(action) = crate::win32::seh::dispatch(stub_id, frame) {
        return action;
    }
    if let Some(action) = crate::win32::thread::dispatch(stub_id, frame) {
        return action;
    }
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let ret: u64 = match stub_id {
        id::EXIT_PROCESS => return Win32Action::Exit(a0 as u32 as i32 as i64),
        id::TERMINATE_PROCESS => return Win32Action::Exit(a1 as u32 as i32 as i64),
        id::GET_STD_HANDLE => dispatch_get_std_handle(a0 as u32),
        id::GET_LAST_ERROR => last_error() as u64,
        id::SET_LAST_ERROR => {
            set_last_error(a0 as u32);
            0
        }
        id::GET_CURRENT_PROCESS_ID => task::current_tgid() as u64,
        id::GET_CURRENT_THREAD_ID => task::current_id() as u64,
        id::GET_CURRENT_PROCESS => PSEUDO_PROCESS_HANDLE,
        id::GET_CURRENT_THREAD => PSEUDO_THREAD_HANDLE,
        id::GET_MODULE_HANDLE_A => {
            if a0 == 0 {
                image_base()
            } else if let Some(raw) = rd_cstr(a0, 256) {
                module_handle_for(core::str::from_utf8(&raw).unwrap_or(""))
            } else {
                0
            }
        }
        id::GET_MODULE_HANDLE_W => {
            if a0 == 0 {
                image_base()
            } else if let Some(name) = rd_wide(a0, 256) {
                module_handle_for(&name)
            } else {
                0
            }
        }
        id::GET_TICK_COUNT => crate::interrupts::ticks() * 10,
        id::GET_TICK_COUNT64 => crate::interrupts::ticks() * 10,
        id::QUERY_PERFORMANCE_COUNTER => {
            let _ = wr_u64(a0, crate::interrupts::ticks() * 100_000);
            1
        }
        id::QUERY_PERFORMANCE_FREQUENCY => {
            let _ = wr_u64(a0, 10_000_000);
            1
        }
        id::SET_HANDLE_COUNT => a0 as u32 as u64,
        id::WRITE_CONSOLE_A => crate::win32::fs::write_file_handle(a0, a1, a2, a3),
        id::GET_CONSOLE_MODE => {
            if wr_u32(a1, 0x0003) { 1 } else { 0 }
        }
        id::SET_CONSOLE_MODE => 1,
        id::GET_COMMAND_LINE_A => peb_u64(crate::win_abi::PEB_OFF_CMDLINE_A),
        id::GET_COMMAND_LINE_W => peb_u64(crate::win_abi::PEB_OFF_CMDLINE_W),
        id::GET_MODULE_FILE_NAME_A => {
            let max = a2 as u32 as usize;
            let Some(path) = rd_cstr(peb_u64(crate::win_abi::PEB_OFF_MODULE_PATH_A), 512) else {
                set_last_error(ERROR_MOD_NOT_FOUND);
                return Win32Action::Value(0);
            };
            if max == 0 || a1 == 0 {
                set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return Win32Action::Value(0);
            }
            let n = path.len().min(max - 1);
            let mut out = path[..n].to_vec();
            out.push(0);
            if !wr_bytes(a1, &out) {
                set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            n as u64
        }
        id::GET_STARTUP_INFO_A => {
            let mut si = [0u8; 104];
            si[0..4].copy_from_slice(&104u32.to_le_bytes());
            let _ = wr_bytes(a0, &si);
            0
        }
        id::GET_ENVIRONMENT_VARIABLE_A => dispatch_get_env_var(a0, a1, a2),
        id::GET_PROCESS_HEAP => {
            let _ = wr_bytes(
                crate::win_abi::PEB_ADDR + crate::win_abi::PEB_OFF_PROCESS_HEAP as u64,
                &PROCESS_HEAP.to_le_bytes(),
            );
            PROCESS_HEAP
        }
        id::HEAP_ALLOC => heap_alloc(a2),
        id::HEAP_FREE => heap_free(a2),
        id::HEAP_REALLOC => {
            if a2 == 0 {
                heap_alloc(a3)
            } else if a3 == 0 {
                heap_free(a2)
            } else {
                let new_ptr = heap_alloc(a3);
                if new_ptr == 0 {
                    return Win32Action::Value(0);
                }
                let old_size = lookup_alloc(a2).map(|a| a.size).unwrap_or(0);
                let copy = old_size.min(a3);
                if copy > 0 && !copy_within_task(new_ptr, a2, copy) {
                    heap_free(new_ptr);
                    set_last_error(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                }
                heap_free(a2);
                new_ptr
            }
        }
        id::VIRTUAL_ALLOC => dispatch_virtual_alloc(a0, a1, a2 as u32, a3 as u32),
        id::VIRTUAL_FREE => dispatch_virtual_free(a0, a1, a2 as u32),
        id::VIRTUAL_PROTECT => dispatch_virtual_protect(a0, a1, a2 as u32, a3),
        id::GET_SYSTEM_TIME_AS_FILE_TIME => {
            let unix = rtc::unix_timestamp();
            let ft = unix.saturating_add(11_644_473_600).saturating_mul(10_000_000);
            let _ = wr_u64(a0, ft);
            0
        }
        id::SLEEP => {
            dispatch_sleep(a0 as u32 as u64);
            0
        }
        id::LSTR_LEN_A => rd_cstr(a0, 65536).map(|s| s.len() as u64).unwrap_or(0),
        id::LSTR_CPY_A => {
            let Some(mut s) = rd_cstr(a1, 65536) else {
                return Win32Action::Value(0);
            };
            s.push(0);
            if wr_bytes(a0, &s) { a0 } else { 0 }
        }
        id::LSTR_CAT_A => {
            let (Some(mut dst), Some(src)) = (rd_cstr(a0, 65536), rd_cstr(a1, 65536)) else {
                return Win32Action::Value(0);
            };
            let base_len = dst.len();
            dst.extend_from_slice(&src);
            dst.push(0);
            if wr_bytes(a0 + base_len as u64, &dst[base_len..]) { a0 } else { 0 }
        }
        id::LSTR_LEN_W => rd_wide(a0, 65536).map(|s| wide_units(&s) as u64).unwrap_or(0),
        id::LSTR_CPY_W => {
            let Some(s) = rd_wide(a1, 32768) else {
                return Win32Action::Value(0);
            };
            if wr_wide(a0, 32768, &s) { a0 } else { 0 }
        }
        id::LSTR_CAT_W => {
            let (Some(mut dst), Some(src)) = (rd_wide(a0, 16384), rd_wide(a1, 16384)) else {
                return Win32Action::Value(0);
            };
            dst.push_str(&src);
            if wr_wide(a0, 32768, &dst) { a0 } else { 0 }
        }
        id::LSTR_CMP_W => {
            let (Some(x), Some(y)) = (rd_wide(a0, 32768), rd_wide(a1, 32768)) else {
                return Win32Action::Value(0);
            };
            cmp_wide(&x, &y) as i64 as u64
        }
        id::GET_ACP => 1252,
        id::GET_VERSION => 0x4A65_000A,
        id::IS_PROCESSOR_FEATURE_PRESENT => {
            if (a0 as u32) <= 1 { 0 } else { 1 }
        }
        id::GET_SYSTEM_INFO => dispatch_system_info(a0),
        id::GLOBAL_MEMORY_STATUS_EX => dispatch_memory_status(a0),
        id::UNHANDLED_EXCEPTION_FILTER => 0,
        id::SET_UNHANDLED_EXCEPTION_FILTER => 0,
        id::CREATE_THREAD => {
            set_last_error(ERROR_NOT_SUPPORTED);
            0
        }
        id::LOAD_LIBRARY_A => {
            if a0 == 0 {
                image_base()
            } else if let Some(raw) = rd_cstr(a0, 256) {
                load_library_name(core::str::from_utf8(&raw).unwrap_or(""))
            } else {
                set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
        id::LOAD_LIBRARY_W => {
            if a0 == 0 {
                image_base()
            } else if let Some(name) = rd_wide(a0, 256) {
                load_library_name(&name)
            } else {
                set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
        id::LOAD_LIBRARY_EX_A => {
            if a0 == 0 {
                set_last_error(ERROR_INVALID_PARAMETER);
                0
            } else if let Some(raw) = rd_cstr(a0, 256) {
                load_library_name(core::str::from_utf8(&raw).unwrap_or(""))
            } else {
                set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
        id::FREE_LIBRARY => match crate::win32::dll::free_library(task::current_id(), a0) {
            Ok(()) => 1,
            Err(code) => {
                set_last_error(code);
                0
            }
        },
        id::LOCAL_FREE => {
            heap_free(a0);
            0
        }
        id::GET_PROC_ADDRESS => {
            let pid = task::current_id();
            let (name, ordinal) = if a1 != 0 && (a1 >> 16) == 0 {
                (None, Some(a1 as u32))
            } else {
                let Some(raw) = rd_cstr(a1, 128) else {
                    set_last_error(ERROR_PROC_NOT_FOUND);
                    return Win32Action::Value(0);
                };
                (Some(String::from_utf8_lossy(&raw).into_owned()), None)
            };
            match crate::win32::dll::get_proc_address(pid, a0, name.as_deref(), ordinal) {
                Some(va) => va,
                None => {
                    set_last_error(ERROR_PROC_NOT_FOUND);
                    0
                }
            }
        }
        _ => {
            set_last_error(ERROR_NOT_SUPPORTED);
            u64::MAX
        }
    };
    Win32Action::Value(ret)
}
