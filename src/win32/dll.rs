//! Real PE32+ DLL loader: `LoadLibraryA/W/ExA`, `GetProcAddress`, `FreeLibrary`.
//!
//! Search path convention (FAT32 boot volume, case-insensitive):
//!   1. the exact path when the caller passes one (drive/backslash normalized),
//!   2. `/system32/<name>.dll`,
//!   3. `/bin/<name>.dll`.
//!
//! A DLL found on disk is verified (Ed25519 trailer), mapped into the calling
//! task's address space at its preferred `ImageBase` (relocated through its
//! `.reloc` table when that range is occupied), its export directory is parsed
//! into a per-process DLL list with a refcount, and its own static imports are
//! bound recursively (static stub table first, then other loaded DLLs and
//! forwarded exports). Known built-in DLL names (`kernel32.dll`, `advapi32.dll`,
//! `user32.dll`, `gdi32.dll`) and any DLL missing from disk keep the original
//! static-stub pseudo-handle behaviour so existing executables keep working.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::memory;
use crate::pe::{self, PeExport};
use crate::task::{self, IrqLock};
use crate::vmm;
use crate::win32::{self, stubs};

pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub const ERROR_MOD_NOT_FOUND: u32 = 126;
pub const ERROR_PROC_NOT_FOUND: u32 = 127;
pub const ERROR_BAD_EXE_FORMAT: u32 = 193;

/// Maximum loaded DLLs per process.
pub const MAX_DLLS_PER_TASK: usize = 16;
/// Maximum loaded DLLs across all processes.
pub const MAX_LOADED_DLLS: usize = 64;
const MAX_FORWARD_DEPTH: u8 = 8;

use super::api::{
    ADVAPI32_BASE, BCRYPT_BASE, BCRYPT_PRIMITIVES_BASE, COMCTL32_BASE, COMDLG32_BASE, CRYPT32_BASE,
    DBGHELP_BASE, DWMAPI_BASE, GDI32_BASE, IMM32_BASE, KERNEL32_BASE, MSIMG32_BASE, MSVCRT_BASE,
    OLE32_BASE, OLEAUT32_BASE, SENSAPI_BASE, SHELL32_BASE, SHLWAPI_BASE, USER32_BASE, UXTHEME_BASE,
    VERSION_BASE, WINHTTP_BASE, WININET_BASE, WINTRUST_BASE, WS2_32_BASE,
};

#[derive(Clone, Debug)]
pub struct LoadedDll {
    pub pid: u32,
    /// Lowercase file name, e.g. `hello.dll`.
    pub name: String,
    /// Boot-volume path the image was read from.
    pub path: String,
    pub base: u64,
    /// Page-rounded mapped span used for cleanup/unmapping.
    pub size: u64,
    pub refcount: u32,
    pub exports: Vec<PeExport>,
}

static DLLS: IrqLock<Vec<LoadedDll>> = IrqLock::new(Vec::new());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    NotFound,
    BadFormat,
    UnresolvedImport,
    TooManyDlls,
    OutOfMemory,
}

impl LoadError {
    pub fn code(self) -> u32 {
        match self {
            LoadError::NotFound => ERROR_MOD_NOT_FOUND,
            LoadError::BadFormat => ERROR_BAD_EXE_FORMAT,
            LoadError::UnresolvedImport => ERROR_PROC_NOT_FOUND,
            LoadError::TooManyDlls => ERROR_NOT_ENOUGH_MEMORY,
            LoadError::OutOfMemory => ERROR_NOT_ENOUGH_MEMORY,
        }
    }
}

/// Maps a built-in stub DLL name to its pseudo-image-base handle.
pub fn builtin_base(name: &str) -> Option<u64> {
    let norm = normalize_dll_name(name);
    match norm.as_str() {
        "kernel32.dll" => Some(KERNEL32_BASE),
        "advapi32.dll" => Some(ADVAPI32_BASE),
        "user32.dll" => Some(USER32_BASE),
        "gdi32.dll" => Some(GDI32_BASE),
        "msvcrt.dll" => Some(MSVCRT_BASE),
        "ws2_32.dll" => Some(WS2_32_BASE),
        "ole32.dll" => Some(OLE32_BASE),
        "oleaut32.dll" => Some(OLEAUT32_BASE),
        "comctl32.dll" => Some(COMCTL32_BASE),
        "shell32.dll" => Some(SHELL32_BASE),
        "bcrypt.dll" => Some(BCRYPT_BASE),
        "bcryptprimitives.dll" => Some(BCRYPT_PRIMITIVES_BASE),
        "crypt32.dll" => Some(CRYPT32_BASE),
        "winhttp.dll" => Some(WINHTTP_BASE),
        "comdlg32.dll" => Some(COMDLG32_BASE),
        "shlwapi.dll" => Some(SHLWAPI_BASE),
        "uxtheme.dll" => Some(UXTHEME_BASE),
        "version.dll" => Some(VERSION_BASE),
        "dwmapi.dll" => Some(DWMAPI_BASE),
        "imm32.dll" => Some(IMM32_BASE),
        "dbghelp.dll" => Some(DBGHELP_BASE),
        "msimg32.dll" => Some(MSIMG32_BASE),
        "sensapi.dll" => Some(SENSAPI_BASE),
        "wininet.dll" => Some(WININET_BASE),
        "wintrust.dll" => Some(WINTRUST_BASE),
        "gdiplus.dll" => Some(UXTHEME_BASE),
        _ => None,
    }
}

/// Maps a built-in pseudo-handle back to its stub table name.
pub fn builtin_name(base: u64) -> Option<&'static str> {
    match base {
        KERNEL32_BASE => Some("kernel32.dll"),
        ADVAPI32_BASE => Some("advapi32.dll"),
        USER32_BASE => Some("user32.dll"),
        GDI32_BASE => Some("gdi32.dll"),
        MSVCRT_BASE => Some("msvcrt.dll"),
        WS2_32_BASE => Some("ws2_32.dll"),
        OLE32_BASE => Some("ole32.dll"),
        OLEAUT32_BASE => Some("oleaut32.dll"),
        COMCTL32_BASE => Some("comctl32.dll"),
        SHELL32_BASE => Some("shell32.dll"),
        BCRYPT_BASE => Some("bcrypt.dll"),
        BCRYPT_PRIMITIVES_BASE => Some("bcryptprimitives.dll"),
        CRYPT32_BASE => Some("crypt32.dll"),
        WINHTTP_BASE => Some("winhttp.dll"),
        COMDLG32_BASE => Some("comdlg32.dll"),
        SHLWAPI_BASE => Some("shlwapi.dll"),
        UXTHEME_BASE => Some("uxtheme.dll"),
        VERSION_BASE => Some("version.dll"),
        DWMAPI_BASE => Some("dwmapi.dll"),
        IMM32_BASE => Some("imm32.dll"),
        DBGHELP_BASE => Some("dbghelp.dll"),
        MSIMG32_BASE => Some("msimg32.dll"),
        SENSAPI_BASE => Some("sensapi.dll"),
        WININET_BASE => Some("wininet.dll"),
        WINTRUST_BASE => Some("wintrust.dll"),
        _ => None,
    }
}

/// Lowercase basename with a `.dll` suffix (path separators stripped).
pub fn normalize_dll_name(name: &str) -> String {
    let trimmed = name.trim_end_matches('\0').trim();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let lower = base.to_ascii_lowercase();
    if lower.contains('.') {
        lower
    } else {
        format!("{}.dll", lower)
    }
}

fn candidate_paths(requested: &str, norm: &str) -> Vec<String> {
    let mut out = Vec::new();
    let raw = requested.trim_end_matches('\0').trim();
    if raw.contains('/') || raw.contains('\\') || raw.contains(':') {
        let p = raw.replace('\\', "/");
        let p = if p.len() >= 2 && p.as_bytes()[1] == b':' {
            &p[2..]
        } else {
            &p[..]
        };
        if p.starts_with('/') {
            out.push(String::from(p));
        } else {
            out.push(format!("/{}", p));
        }
    }
    out.push(format!("/system32/{}", norm));
    out.push(format!("/bin/{}", norm));
    out
}

fn read_dll_image(requested: &str, norm: &str) -> Option<(String, Vec<u8>)> {
    for path in candidate_paths(requested, norm) {
        if let Ok(bytes) = crate::program::read_file(&path) {
            if !bytes.is_empty() {
                return Some((path, bytes));
            }
        }
    }
    None
}

fn unmap_image(space: &crate::vmm::AddressSpace, base: u64, size: u64) {
    let mut va = base;
    let end = base.saturating_add(size);
    while va < end {
        if let Ok(phys) = space.unmap(va) {
            memory::free_frame(phys);
        }
        va += vmm::PAGE;
    }
}

fn rollback_dll(pid: u32, base: u64, size: u64) {
    DLLS.with(|t| {
        if let Some(idx) = t.iter().position(|d| d.pid == pid && d.base == base) {
            t.remove(idx);
        }
    });
    let _ = task::with_current_space(|space| unmap_image(space, base, size));
}

/// Loads (or bumps the refcount of) DLL `requested` in process `pid`.
/// Returns the module handle (load base) or a Win32 error.
pub fn load_library(pid: u32, requested: &str) -> Result<u64, LoadError> {
    let raw = requested.trim_end_matches('\0').trim();
    if raw.is_empty() {
        return Err(LoadError::NotFound);
    }
    if let Some(base) = builtin_base(raw) {
        return Ok(base);
    }
    let norm = normalize_dll_name(raw);

    let existing = DLLS.with(|t| {
        if let Some(d) = t.iter_mut().find(|d| d.pid == pid && d.name == norm) {
            d.refcount = d.refcount.saturating_add(1);
            Some(d.base)
        } else {
            None
        }
    });
    if let Some(base) = existing {
        return Ok(base);
    }

    let Some((path, image)) = read_dll_image(raw, &norm) else {
        return Err(LoadError::NotFound);
    };
    if crate::verify::verify_image(&image).is_err() || !pe::is_pe(&image) {
        return Err(LoadError::BadFormat);
    }

    let mapped = task::with_current_space(|space| {
        let info = pe::load_dll(&image, space)?;
        let exports = pe::parse_exports(space, info.image_base, info.export_rva, info.export_size);
        Ok::<_, pe::PeError>((info, exports))
    });
    let (info, exports) = match mapped {
        Some(Ok(v)) => v,
        Some(Err(pe::PeError::OutOfMemory)) => return Err(LoadError::OutOfMemory),
        Some(Err(pe::PeError::Vmm(vmm::VmmError::OutOfMemory))) => return Err(LoadError::OutOfMemory),
        _ => return Err(LoadError::BadFormat),
    };
    let base = info.image_base;
    let size = info.image_size;

    let inserted = DLLS.with(|t| {
        if t.len() >= MAX_LOADED_DLLS {
            return false;
        }
        let mine = t.iter().filter(|d| d.pid == pid).count();
        if mine >= MAX_DLLS_PER_TASK {
            return false;
        }
        t.push(LoadedDll {
            pid,
            name: norm.clone(),
            path,
            base,
            size,
            refcount: 1,
            exports,
        });
        true
    });
    if !inserted {
        let _ = task::with_current_space(|space| unmap_image(space, base, size));
        return Err(LoadError::TooManyDlls);
    }

    if let Err(e) = bind_dll_imports(pid, base, info.import_rva, info.import_size) {
        rollback_dll(pid, base, size);
        return Err(e);
    }
    Ok(base)
}

/// Collects a mapped image's import slots, resolves each one (stub table first,
/// then recursive DLL/export lookup) and patches the IAT in one pass so the
/// scheduler lock is never held across a recursive DLL load.
fn bind_dll_imports(pid: u32, load_base: u64, import_rva: u32, import_size: u32) -> Result<(), LoadError> {
    if import_rva == 0 || import_size < 20 {
        return Ok(());
    }
    let slots = task::with_current_space(|space| {
        win32::collect_import_slots(space, load_base, import_rva, import_size)
    })
    .unwrap_or_default();
    if slots.is_empty() {
        return Ok(());
    }
    let mut patches: Vec<(u64, u64)> = Vec::with_capacity(slots.len());
    for slot in &slots {
        let resolved = match &slot.target {
            win32::ImportTarget::Name(name) => stubs::lookup(&slot.dll, name).or_else(|| {
                resolve_dependency(pid, &slot.dll, Some(name), None, 0)
            }),
            win32::ImportTarget::Ordinal(ord) => {
                resolve_dependency(pid, &slot.dll, None, Some(*ord as u32), 0)
            }
        };
        match resolved {
            Some(va) => patches.push((slot.iat_va, va)),
            None => return Err(LoadError::UnresolvedImport),
        }
    }
    let ok = task::with_current_space(|space| {
        if space.translate(stubs::WIN32_STUB_BASE).is_none() {
            if win32::map_stub_page(space).is_err() {
                return false;
            }
        }
        patches
            .iter()
            .all(|&(va, value)| win32::patch_iat(space, va, value))
    })
    .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err(LoadError::BadFormat)
    }
}

fn resolve_dependency(
    pid: u32,
    dll: &str,
    name: Option<&str>,
    ordinal: Option<u32>,
    depth: u8,
) -> Option<u64> {
    if depth > MAX_FORWARD_DEPTH {
        return None;
    }
    let target = load_library(pid, dll).ok()?;
    resolve_export_depth(pid, target, name, ordinal, depth)
}

fn find_export(pid: u32, base: u64, name: Option<&str>, ordinal: Option<u32>) -> Option<PeExport> {
    DLLS.with(|t| {
        let d = t.iter().find(|d| d.pid == pid && d.base == base)?;
        match (name, ordinal) {
            (Some(n), _) => d.exports.iter().find(|e| e.name.as_deref() == Some(n)).cloned(),
            (None, Some(o)) => d.exports.iter().find(|e| e.ordinal == o).cloned(),
            _ => None,
        }
    })
}

/// Resolves an export from a DLL that is already in the process DLL list
/// (no recursive loading, no forwarders). Used by the static IAT binder.
pub fn resolve_loaded(pid: u32, dll: &str, name: Option<&str>, ordinal: Option<u32>) -> Option<u64> {
    let norm = normalize_dll_name(dll);
    let base = DLLS.with(|t| {
        t.iter()
            .find(|d| d.pid == pid && d.name == norm)
            .map(|d| d.base)
    })?;
    let export = find_export(pid, base, name, ordinal)?;
    if export.forwarder.is_some() || export.rva == 0 {
        return None;
    }
    base.checked_add(export.rva as u64)
}

fn resolve_export_depth(
    pid: u32,
    hmodule: u64,
    name: Option<&str>,
    ordinal: Option<u32>,
    depth: u8,
) -> Option<u64> {
    if depth > MAX_FORWARD_DEPTH {
        return None;
    }
    if let Some(dll) = builtin_name(hmodule) {
        if let Some(n) = name {
            return stubs::lookup(dll, n);
        }
        return ordinal.and_then(|o| stubs::ordinal_lookup(dll, o));
    }
    let export = find_export(pid, hmodule, name, ordinal)?;
    if let Some(fwd) = export.forwarder {
        return resolve_forwarder(pid, &fwd, depth + 1);
    }
    if export.rva == 0 {
        return None;
    }
    hmodule.checked_add(export.rva as u64)
}

fn resolve_forwarder(pid: u32, fwd: &str, depth: u8) -> Option<u64> {
    if depth > MAX_FORWARD_DEPTH {
        return None;
    }
    let dot = fwd.rfind('.')?;
    let dll = &fwd[..dot];
    let func = &fwd[dot + 1..];
    if dll.is_empty() || func.is_empty() {
        return None;
    }
    let target = load_library(pid, dll).ok()?;
    if let Some(ord) = func.strip_prefix('#').and_then(|s| s.parse::<u32>().ok()) {
        resolve_export_depth(pid, target, None, Some(ord), depth)
    } else {
        resolve_export_depth(pid, target, Some(func), None, depth)
    }
}

/// `GetProcAddress(HMODULE, name-or-ordinal)`.
pub fn get_proc_address(pid: u32, hmodule: u64, name: Option<&str>, ordinal: Option<u32>) -> Option<u64> {
    if hmodule == 0 {
        return None;
    }
    resolve_export_depth(pid, hmodule, name, ordinal, 0)
}

/// `FreeLibrary(HMODULE)`: decrements the refcount and unmaps the image pages
/// when it reaches zero. Built-in stub handles are accepted as no-ops.
pub fn free_library(pid: u32, hmodule: u64) -> Result<(), u32> {
    if hmodule == 0 {
        return Err(ERROR_INVALID_HANDLE);
    }
    if builtin_name(hmodule).is_some() {
        return Ok(());
    }
    enum Action {
        Decremented,
        Unmapped { base: u64, size: u64 },
    }
    let action = DLLS.with(|t| -> Option<Action> {
        let idx = t.iter().position(|d| d.pid == pid && d.base == hmodule)?;
        if t[idx].refcount > 1 {
            t[idx].refcount -= 1;
            Some(Action::Decremented)
        } else {
            let d = t.remove(idx);
            Some(Action::Unmapped { base: d.base, size: d.size })
        }
    });
    match action {
        Some(Action::Decremented) => Ok(()),
        Some(Action::Unmapped { base, size }) => {
            let _ = task::with_current_space(|space| unmap_image(space, base, size));
            Ok(())
        }
        None => Err(ERROR_INVALID_HANDLE),
    }
}

/// Returns the module handle of an already loaded DLL in process `pid`.
pub fn find_module(pid: u32, name: &str) -> Option<u64> {
    let norm = normalize_dll_name(name);
    DLLS.with(|t| {
        t.iter()
            .find(|d| d.pid == pid && d.name == norm)
            .map(|d| d.base)
    })
}

/// Drops every DLL record owned by `pid` (called when a task is destroyed or
/// exec'd; its address space teardown frees the mapped image frames).
pub fn cleanup_task(pid: u32) {
    DLLS.with(|t| t.retain(|d| d.pid != pid));
}

/// Number of DLL records held for `pid` (selftest diagnostics).
pub fn loaded_count(pid: u32) -> usize {
    DLLS.with(|t| t.iter().filter(|d| d.pid == pid).count())
}

/// Total DLL records across all processes (selftest leak check).
pub fn total_loaded() -> usize {
    DLLS.with(|t| t.len())
}
