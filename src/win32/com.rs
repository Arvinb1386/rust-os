//! `ole32.dll`, `oleaut32.dll`, `comctl32.dll` and `shell32.dll` stubs.
//!
//! A small COM/OLE surface: apartment init (`CoInitialize[Ex]` /
//! `CoUninitialize`), class activation (`CoCreateInstance` with one built-in
//! trivial class object exposing an `IMalloc`-shaped vtable), GUID parse/format
//! (`CLSIDFromString` / `IIDFromString` / `StringFromCLSID` /
//! `StringFromGUID2`), the COM task allocator (`CoTaskMem*`, `CoGetMalloc`)
//! and real BSTRs in `oleaut32`. `comctl32` is an accept/no-op shim and
//! `shell32` provides the folder/execute/command-line helpers.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::interrupts::InterruptFrame;
use crate::rtc;
use crate::task;
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::{self, StubDef};

/// First stub id owned by this module.
pub const COM_ID_BASE: u32 = 6000;

pub mod id {
    // --- ole32.dll ---
    pub const COINITIALIZE: u32 = 6000;
    pub const COINITIALIZEEX: u32 = 6001;
    pub const COUNINITIALIZE: u32 = 6002;
    pub const COCREATEINSTANCE: u32 = 6003;
    pub const COTASKMEMALLOC: u32 = 6004;
    pub const COTASKMEMREALLOC: u32 = 6005;
    pub const COTASKMEMFREE: u32 = 6006;
    pub const CLSIDFROMSTRING: u32 = 6007;
    pub const IIDFROMSTRING: u32 = 6008;
    pub const STRINGFROMCLSID: u32 = 6009;
    pub const STRINGFROMIID: u32 = 6010;
    pub const STRINGFROMGUID2: u32 = 6011;
    pub const COGETMALLOC: u32 = 6012;
    pub const COFILETIMENOW: u32 = 6013;
    pub const IMALLOC_QI: u32 = 6014;
    pub const IMALLOC_ADDREF: u32 = 6015;
    pub const IMALLOC_RELEASE: u32 = 6016;
    pub const IMALLOC_ALLOC: u32 = 6017;
    pub const IMALLOC_REALLOC: u32 = 6018;
    pub const IMALLOC_FREE: u32 = 6019;
    pub const IMALLOC_GETSIZE: u32 = 6020;
    // --- oleaut32.dll ---
    pub const SYSALLOCSTRING: u32 = 6100;
    pub const SYSALLOCSTRINGLEN: u32 = 6101;
    pub const SYSREALLOCSTRING: u32 = 6102;
    pub const SYSFREESTRING: u32 = 6103;
    pub const SYSSTRINGLEN: u32 = 6104;
    pub const SYSSTRINGBYTELEN: u32 = 6105;
    pub const VARIANTINIT: u32 = 6106;
    pub const VARIANTCLEAR: u32 = 6107;
    pub const VARIANTCOPY: u32 = 6108;
    // --- comctl32.dll ---
    pub const INITCOMMONCONTROLS: u32 = 6200;
    pub const INITCOMMONCONTROLSEX: u32 = 6201;
    // --- shell32.dll ---
    pub const SHELLEXECUTEA: u32 = 6300;
    pub const SHELLEXECUTEW: u32 = 6301;
    pub const SHELLEXECUTEEXA: u32 = 6302;
    pub const SHELLEXECUTEEXW: u32 = 6303;
    pub const SHGETFOLDERPATHA: u32 = 6304;
    pub const SHGETFOLDERPATHW: u32 = 6305;
    pub const SHGETSPECIALFOLDERPATHA: u32 = 6306;
    pub const SHGETSPECIALFOLDERPATHW: u32 = 6307;
    pub const SHGETKNOWNFOLDERPATH: u32 = 6308;
    pub const COMMANDLINETOARGVW: u32 = 6309;
    pub const ISUSERANADMIN: u32 = 6310;
    pub const SHFILEOPERATIONA: u32 = 6311;
    pub const SHFILEOPERATIONW: u32 = 6312;
}

pub const OLE32_STUBS: &[StubDef] = &[
    StubDef { dll: "ole32.dll", name: "CoInitialize", id: id::COINITIALIZE },
    StubDef { dll: "ole32.dll", name: "CoInitializeEx", id: id::COINITIALIZEEX },
    StubDef { dll: "ole32.dll", name: "CoUninitialize", id: id::COUNINITIALIZE },
    StubDef { dll: "ole32.dll", name: "CoCreateInstance", id: id::COCREATEINSTANCE },
    StubDef { dll: "ole32.dll", name: "CoTaskMemAlloc", id: id::COTASKMEMALLOC },
    StubDef { dll: "ole32.dll", name: "CoTaskMemRealloc", id: id::COTASKMEMREALLOC },
    StubDef { dll: "ole32.dll", name: "CoTaskMemFree", id: id::COTASKMEMFREE },
    StubDef { dll: "ole32.dll", name: "CLSIDFromString", id: id::CLSIDFROMSTRING },
    StubDef { dll: "ole32.dll", name: "IIDFromString", id: id::IIDFROMSTRING },
    StubDef { dll: "ole32.dll", name: "StringFromCLSID", id: id::STRINGFROMCLSID },
    StubDef { dll: "ole32.dll", name: "StringFromIID", id: id::STRINGFROMIID },
    StubDef { dll: "ole32.dll", name: "StringFromGUID2", id: id::STRINGFROMGUID2 },
    StubDef { dll: "ole32.dll", name: "CoGetMalloc", id: id::COGETMALLOC },
    StubDef { dll: "ole32.dll", name: "CoFileTimeNow", id: id::COFILETIMENOW },
    // Internal IMalloc vtable entries (not exported names in Windows).
    StubDef { dll: "ole32.dll", name: "__imalloc_qi", id: id::IMALLOC_QI },
    StubDef { dll: "ole32.dll", name: "__imalloc_addref", id: id::IMALLOC_ADDREF },
    StubDef { dll: "ole32.dll", name: "__imalloc_release", id: id::IMALLOC_RELEASE },
    StubDef { dll: "ole32.dll", name: "__imalloc_alloc", id: id::IMALLOC_ALLOC },
    StubDef { dll: "ole32.dll", name: "__imalloc_realloc", id: id::IMALLOC_REALLOC },
    StubDef { dll: "ole32.dll", name: "__imalloc_free", id: id::IMALLOC_FREE },
    StubDef { dll: "ole32.dll", name: "__imalloc_getsize", id: id::IMALLOC_GETSIZE },
];

pub const OLEAUT32_STUBS: &[StubDef] = &[
    StubDef { dll: "oleaut32.dll", name: "SysAllocString", id: id::SYSALLOCSTRING },
    StubDef { dll: "oleaut32.dll", name: "SysAllocStringLen", id: id::SYSALLOCSTRINGLEN },
    StubDef { dll: "oleaut32.dll", name: "SysReAllocString", id: id::SYSREALLOCSTRING },
    StubDef { dll: "oleaut32.dll", name: "SysFreeString", id: id::SYSFREESTRING },
    StubDef { dll: "oleaut32.dll", name: "SysStringLen", id: id::SYSSTRINGLEN },
    StubDef { dll: "oleaut32.dll", name: "SysStringByteLen", id: id::SYSSTRINGBYTELEN },
    StubDef { dll: "oleaut32.dll", name: "VariantInit", id: id::VARIANTINIT },
    StubDef { dll: "oleaut32.dll", name: "VariantClear", id: id::VARIANTCLEAR },
    StubDef { dll: "oleaut32.dll", name: "VariantCopy", id: id::VARIANTCOPY },
];

pub const COMCTL32_STUBS: &[StubDef] = &[
    StubDef { dll: "comctl32.dll", name: "InitCommonControls", id: id::INITCOMMONCONTROLS },
    StubDef { dll: "comctl32.dll", name: "InitCommonControlsEx", id: id::INITCOMMONCONTROLSEX },
];

pub const SHELL32_STUBS: &[StubDef] = &[
    StubDef { dll: "shell32.dll", name: "ShellExecuteA", id: id::SHELLEXECUTEA },
    StubDef { dll: "shell32.dll", name: "ShellExecuteW", id: id::SHELLEXECUTEW },
    StubDef { dll: "shell32.dll", name: "ShellExecuteExA", id: id::SHELLEXECUTEEXA },
    StubDef { dll: "shell32.dll", name: "ShellExecuteExW", id: id::SHELLEXECUTEEXW },
    StubDef { dll: "shell32.dll", name: "SHGetFolderPathA", id: id::SHGETFOLDERPATHA },
    StubDef { dll: "shell32.dll", name: "SHGetFolderPathW", id: id::SHGETFOLDERPATHW },
    StubDef { dll: "shell32.dll", name: "SHGetSpecialFolderPathA", id: id::SHGETSPECIALFOLDERPATHA },
    StubDef { dll: "shell32.dll", name: "SHGetSpecialFolderPathW", id: id::SHGETSPECIALFOLDERPATHW },
    StubDef { dll: "shell32.dll", name: "SHGetKnownFolderPath", id: id::SHGETKNOWNFOLDERPATH },
    StubDef { dll: "shell32.dll", name: "CommandLineToArgvW", id: id::COMMANDLINETOARGVW },
    StubDef { dll: "shell32.dll", name: "IsUserAnAdmin", id: id::ISUSERANADMIN },
    StubDef { dll: "shell32.dll", name: "SHFileOperationA", id: id::SHFILEOPERATIONA },
    StubDef { dll: "shell32.dll", name: "SHFileOperationW", id: id::SHFILEOPERATIONW },
];

// --- HRESULT / Win32 error codes ---------------------------------------------

const S_OK: u32 = 0x0000_0000;
const S_FALSE: u32 = 0x0000_0001;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_OUTOFMEMORY: u32 = 0x8007_000E;
const CLASS_E_NOAGGREGATION: u32 = 0x8004_0110;
const REGDB_E_CLASSNOTREG: u32 = 0x8004_0154;
const CO_E_NOTINITIALIZED: u32 = 0x8004_01F0;
const CO_E_CLASSSTRING: u32 = 0x8004_01F3;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

const VT_EMPTY: u16 = 0;
const VT_BSTR: u16 = 8;

/// The one built-in class object `CoCreateInstance` can activate (an `IMalloc`
/// instance, identical to what `CoGetMalloc` returns).
const BUILTIN_CLSID: &str = "{B5A1E2C4-3D6F-4A7B-9C80-2E5F6A7B8C90}";
const IID_IUNKNOWN: &str = "{00000000-0000-0000-C000-000000000046}";
const IID_IMALLOC: &str = "{00000002-0000-0000-C000-000000000046}";

/// Number of outstanding `CoInitialize[Ex]` calls (process-global).
static OLE_INIT_COUNT: task::IrqLock<u32> = task::IrqLock::new(0);

fn ole_is_initialized() -> bool {
    OLE_INIT_COUNT.with(|c| *c > 0)
}

// --- small user-memory helpers ------------------------------------------------

fn stack_arg(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    api::rd_u64(frame.rsp + off as u64).unwrap_or(0)
}

fn read_utf16(addr: u64, max_units: usize) -> Option<Vec<u16>> {
    if addr == 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 2];
    for i in 0..max_units {
        if !api::rd_bytes(addr + (i as u64) * 2, &mut buf) {
            return None;
        }
        let unit = u16::from_le_bytes(buf);
        if unit == 0 {
            return Some(out);
        }
        out.push(unit);
    }
    Some(out)
}

fn units_to_bytes(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for &u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn write_wide_cstr(addr: u64, s: &str) -> bool {
    if addr == 0 {
        return false;
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut bytes = units_to_bytes(&units);
    bytes.extend_from_slice(&[0, 0]);
    api::wr_bytes(addr, &bytes)
}

fn copy_user(dst: u64, src: u64, len: u64) -> bool {
    let mut tmp = [0u8; 512];
    let mut done = 0u64;
    while done < len {
        let n = ((len - done) as usize).min(tmp.len());
        if !api::rd_bytes(src + done, &mut tmp[..n]) {
            return false;
        }
        if !api::wr_bytes(dst + done, &tmp[..n]) {
            return false;
        }
        done += n as u64;
    }
    true
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

// --- GUIDs --------------------------------------------------------------------

fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let t = s.trim();
    let body = if let Some(rest) = t.strip_prefix('{') {
        rest.strip_suffix('}')?
    } else {
        t.strip_suffix('}').unwrap_or(t)
    };
    let parts: Vec<&str> = body.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let lens = [8usize, 4, 4, 4, 12];
    for (part, &len) in parts.iter().zip(lens.iter()) {
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    let d1 = u32::from_str_radix(parts[0], 16).ok()?;
    let d2 = u16::from_str_radix(parts[1], 16).ok()?;
    let d3 = u16::from_str_radix(parts[2], 16).ok()?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..2 {
        out[8 + i] = u8::from_str_radix(&parts[3][i * 2..i * 2 + 2], 16).ok()?;
    }
    for i in 0..6 {
        out[10 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn format_guid(b: &[u8; 16]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        le_u32(&b[0..4]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn read_guid(addr: u64) -> Option<[u8; 16]> {
    if addr == 0 {
        return None;
    }
    let mut b = [0u8; 16];
    if api::rd_bytes(addr, &mut b) {
        Some(b)
    } else {
        None
    }
}

fn guid_equals(addr: u64, text: &str) -> bool {
    match (read_guid(addr), parse_guid(text)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn clsid_from_string(lpsz: u64, pclsid: u64) -> u64 {
    if lpsz == 0 || pclsid == 0 {
        return E_INVALIDARG as u64;
    }
    let Some(units) = read_utf16(lpsz, 256) else {
        return CO_E_CLASSSTRING as u64;
    };
    let text = String::from_utf16_lossy(&units);
    let Some(guid) = parse_guid(&text) else {
        return CO_E_CLASSSTRING as u64;
    };
    if api::wr_bytes(pclsid, &guid) {
        S_OK as u64
    } else {
        E_INVALIDARG as u64
    }
}

fn string_from_guid(rguid: u64, lpsz: u64, cch: i32) -> u64 {
    let Some(guid) = read_guid(rguid) else {
        return 0;
    };
    let text = format_guid(&guid);
    let units: Vec<u16> = text.encode_utf16().collect();
    let needed = units.len() + 1;
    if cch < needed as i32 || lpsz == 0 {
        return 0;
    }
    let mut bytes = units_to_bytes(&units);
    bytes.extend_from_slice(&[0, 0]);
    if api::wr_bytes(lpsz, &bytes) {
        needed as u64
    } else {
        0
    }
}

fn string_from_clsid(rclsid: u64, lplpsz: u64) -> u64 {
    if rclsid == 0 || lplpsz == 0 {
        return E_INVALIDARG as u64;
    }
    let Some(guid) = read_guid(rclsid) else {
        return E_INVALIDARG as u64;
    };
    let text = format_guid(&guid);
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut bytes = units_to_bytes(&units);
    bytes.extend_from_slice(&[0, 0]);
    let base = api::heap_alloc(bytes.len() as u64);
    if base == 0 {
        return E_OUTOFMEMORY as u64;
    }
    if !api::wr_bytes(base, &bytes) {
        api::heap_free(base);
        return E_INVALIDARG as u64;
    }
    if !api::wr_u64(lplpsz, base) {
        api::heap_free(base);
        return E_INVALIDARG as u64;
    }
    S_OK as u64
}

// --- COM task allocator & IMalloc object --------------------------------------

fn task_realloc(ptr: u64, cb: u64) -> u64 {
    if ptr == 0 {
        return api::heap_alloc(cb);
    }
    if cb == 0 {
        api::heap_free(ptr);
        return 0;
    }
    let new_ptr = api::heap_alloc(cb);
    if new_ptr == 0 {
        return 0;
    }
    let old_size = api::heap_alloc_size(ptr).unwrap_or(0);
    let copy = old_size.min(cb);
    if copy > 0 && !copy_user(new_ptr, ptr, copy) {
        api::heap_free(new_ptr);
        return 0;
    }
    api::heap_free(ptr);
    new_ptr
}

const IMALLOC_METHODS: [&str; 7] = [
    "__imalloc_qi",
    "__imalloc_addref",
    "__imalloc_release",
    "__imalloc_alloc",
    "__imalloc_realloc",
    "__imalloc_free",
    "__imalloc_getsize",
];

/// Creates a fresh `IMalloc`-shaped COM object: a user page holding the seven
/// method pointers plus a 16-byte object `{ vtable, refcount }`.
fn create_imalloc_object() -> u64 {
    let vtable = api::heap_alloc((IMALLOC_METHODS.len() * 8) as u64);
    if vtable == 0 {
        return 0;
    }
    for (i, name) in IMALLOC_METHODS.iter().enumerate() {
        let Some(va) = stubs::lookup("ole32.dll", name) else {
            api::heap_free(vtable);
            return 0;
        };
        if !api::wr_u64(vtable + (i as u64) * 8, va) {
            api::heap_free(vtable);
            return 0;
        }
    }
    let obj = api::heap_alloc(16);
    if obj == 0 {
        api::heap_free(vtable);
        return 0;
    }
    if !api::wr_u64(obj, vtable) || !api::wr_u64(obj + 8, 1) {
        api::heap_free(obj);
        api::heap_free(vtable);
        return 0;
    }
    obj
}

fn co_create_instance(frame: &InterruptFrame) -> u64 {
    let rclsid = frame.r10;
    let punk_outer = frame.rdx;
    let _cls_context = frame.r8;
    let riid = frame.r9;
    let ppv = stack_arg(frame, 5);
    if ppv == 0 || rclsid == 0 || riid == 0 {
        return E_INVALIDARG as u64;
    }
    if punk_outer != 0 {
        return CLASS_E_NOAGGREGATION as u64;
    }
    if !ole_is_initialized() {
        return CO_E_NOTINITIALIZED as u64;
    }
    let builtin = guid_equals(rclsid, BUILTIN_CLSID);
    if !builtin {
        let _ = api::wr_u64(ppv, 0);
        return REGDB_E_CLASSNOTREG as u64;
    }
    let supported = guid_equals(riid, IID_IUNKNOWN) || guid_equals(riid, IID_IMALLOC);
    if !supported {
        let _ = api::wr_u64(ppv, 0);
        return E_NOINTERFACE as u64;
    }
    let obj = create_imalloc_object();
    if obj == 0 {
        let _ = api::wr_u64(ppv, 0);
        return E_OUTOFMEMORY as u64;
    }
    let _ = api::wr_u64(ppv, obj);
    S_OK as u64
}

// --- BSTRs --------------------------------------------------------------------

fn bstr_byte_len(bstr: u64) -> Option<u32> {
    if bstr < 4 {
        return None;
    }
    let mut b = [0u8; 4];
    if api::rd_bytes(bstr - 4, &mut b) {
        Some(le_u32(&b))
    } else {
        None
    }
}

fn alloc_bstr_units(units: &[u16]) -> u64 {
    let n = units.len() as u64;
    if n > 0x3FFF_FFFE {
        return 0;
    }
    let total = 4 + (n + 1) * 2;
    let base = api::heap_alloc(total);
    if base == 0 {
        return 0;
    }
    let byte_len = (n * 2) as u32;
    if !api::wr_bytes(base, &byte_len.to_le_bytes()) {
        api::heap_free(base);
        return 0;
    }
    if n > 0 && !api::wr_bytes(base + 4, &units_to_bytes(units)) {
        api::heap_free(base);
        return 0;
    }
    if !api::wr_bytes(base + 4 + n * 2, &[0, 0]) {
        api::heap_free(base);
        return 0;
    }
    base + 4
}

fn sys_alloc_string(psz: u64) -> u64 {
    if psz == 0 {
        return 0;
    }
    let Some(units) = read_utf16(psz, 0x8000) else {
        return 0;
    };
    alloc_bstr_units(&units)
}

fn sys_alloc_string_len(psz: u64, ui: u32) -> u64 {
    let n = ui as usize;
    if n > 0x3FFF_FFFE {
        return 0;
    }
    let mut units = alloc::vec![0u16; n];
    if psz != 0 && n > 0 {
        let mut bytes = alloc::vec![0u8; n * 2];
        if !api::rd_bytes(psz, &mut bytes) {
            return 0;
        }
        for i in 0..n {
            units[i] = u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
        }
    }
    alloc_bstr_units(&units)
}

fn sys_free_string(bstr: u64) {
    if bstr >= 4 {
        api::heap_free(bstr - 4);
    }
}

fn sys_realloc_string(pbstr: u64, psz: u64) -> u64 {
    if pbstr == 0 {
        return 0;
    }
    if psz == 0 {
        let old = api::rd_u64(pbstr).unwrap_or(0);
        if old != 0 {
            sys_free_string(old);
            let _ = api::wr_u64(pbstr, 0);
        }
        return 1;
    }
    let Some(units) = read_utf16(psz, 0x8000) else {
        return 0;
    };
    let new_bstr = alloc_bstr_units(&units);
    if new_bstr == 0 {
        return 0;
    }
    let old = api::rd_u64(pbstr).unwrap_or(0);
    if old != 0 {
        sys_free_string(old);
    }
    if api::wr_u64(pbstr, new_bstr) { 1 } else { 0 }
}

fn bstr_clone(bstr: u64) -> u64 {
    let Some(byte_len) = bstr_byte_len(bstr) else {
        return 0;
    };
    let total = 4 + byte_len as u64 + 2;
    let base = api::heap_alloc(total);
    if base == 0 {
        return 0;
    }
    if !api::wr_bytes(base, &byte_len.to_le_bytes()) {
        api::heap_free(base);
        return 0;
    }
    if byte_len > 0 && !copy_user(base + 4, bstr, byte_len as u64) {
        api::heap_free(base);
        return 0;
    }
    if !api::wr_bytes(base + 4 + byte_len as u64, &[0, 0]) {
        api::heap_free(base);
        return 0;
    }
    base + 4
}

// --- VARIANT ------------------------------------------------------------------

fn read_variant(addr: u64) -> Option<[u8; 24]> {
    let mut b = [0u8; 24];
    if api::rd_bytes(addr, &mut b) {
        Some(b)
    } else {
        None
    }
}

fn variant_clear(addr: u64) -> u32 {
    if addr == 0 {
        return E_INVALIDARG;
    }
    let Some(v) = read_variant(addr) else {
        return E_INVALIDARG;
    };
    let vt = u16::from_le_bytes([v[0], v[1]]);
    if vt == VT_BSTR {
        let ptr = le_u64(&v[8..16]);
        if ptr != 0 {
            sys_free_string(ptr);
        }
    }
    if !api::wr_bytes(addr, &[0u8; 24]) {
        return E_INVALIDARG;
    }
    S_OK
}

fn variant_copy(dst: u64, src: u64) -> u32 {
    if dst == 0 || src == 0 {
        return E_INVALIDARG;
    }
    let Some(v) = read_variant(src) else {
        return E_INVALIDARG;
    };
    let _ = variant_clear(dst);
    let vt = u16::from_le_bytes([v[0], v[1]]);
    let mut out = v;
    if vt == VT_BSTR {
        let ptr = le_u64(&v[8..16]);
        if ptr != 0 {
            let cloned = bstr_clone(ptr);
            if cloned == 0 {
                return E_OUTOFMEMORY;
            }
            out[8..16].copy_from_slice(&cloned.to_le_bytes());
        }
    }
    if !api::wr_bytes(dst, &out) {
        if vt == VT_BSTR {
            let cloned = le_u64(&out[8..16]);
            if cloned != 0 {
                sys_free_string(cloned);
            }
        }
        return E_INVALIDARG;
    }
    S_OK
}

// --- shell32 ------------------------------------------------------------------

fn folder_path(csidl: u32) -> &'static str {
    match csidl & 0xFF {
        0x00 => "C:\\Users\\RustOS\\Desktop",
        0x05 => "C:\\Users\\RustOS\\Documents",
        0x10 => "C:\\Users\\RustOS\\Desktop",
        0x1a => "C:\\Users\\RustOS\\AppData\\Roaming",
        0x1c => "C:\\Users\\RustOS\\AppData\\Local",
        0x23 => "C:\\ProgramData",
        0x24 => "C:\\RustOS",
        0x26 => "C:\\Program Files",
        0x27 => "C:\\Program Files\\Common Files",
        0x28 => "C:\\Users\\RustOS",
        _ => "C:\\Users\\RustOS",
    }
}

fn write_path_wide(addr: u64, path: &str) -> bool {
    write_wide_cstr(addr, path)
}

fn write_path_ansi(addr: u64, path: &str) -> bool {
    if addr == 0 {
        return false;
    }
    let mut bytes = path.as_bytes().to_vec();
    bytes.push(0);
    api::wr_bytes(addr, &bytes)
}

fn shell_execute(addr: u64, wide: bool) -> u64 {
    let ok = if wide {
        read_utf16(addr, 512).map(|u| !u.is_empty()).unwrap_or(false)
    } else {
        api::rd_cstr(addr, 512).map(|s| !s.is_empty()).unwrap_or(false)
    };
    if ok { 42 } else { ERROR_FILE_NOT_FOUND as u64 }
}

fn shell_execute_ex(info: u64, wide: bool) -> u64 {
    if info == 0 {
        api::set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    let file = api::rd_u64(info + 0x18).unwrap_or(0);
    let ok = if wide {
        read_utf16(file, 512).map(|u| !u.is_empty()).unwrap_or(false)
    } else {
        file != 0 && api::rd_cstr(file, 512).map(|s| !s.is_empty()).unwrap_or(false)
    };
    if !ok {
        let _ = api::wr_u64(info + 0x38, 0);
        api::set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    let _ = api::wr_u64(info + 0x38, 1);
    1
}

fn sh_get_folder_path(frame: &InterruptFrame, wide: bool) -> u64 {
    let csidl = frame.rdx as u32;
    let path_ptr = stack_arg(frame, 5);
    if path_ptr == 0 {
        return E_INVALIDARG as u64;
    }
    let path = folder_path(csidl);
    let ok = if wide {
        write_path_wide(path_ptr, path)
    } else {
        write_path_ansi(path_ptr, path)
    };
    if ok { S_OK as u64 } else { E_INVALIDARG as u64 }
}

fn sh_get_special_folder_path(frame: &InterruptFrame, wide: bool) -> u64 {
    let path_ptr = frame.rdx;
    let csidl = frame.r8 as u32;
    if path_ptr == 0 {
        return 0;
    }
    let path = folder_path(csidl);
    let ok = if wide {
        write_path_wide(path_ptr, path)
    } else {
        write_path_ansi(path_ptr, path)
    };
    if ok { 1 } else { 0 }
}

fn sh_get_known_folder_path(ppsz: u64) -> u64 {
    if ppsz == 0 {
        return E_INVALIDARG as u64;
    }
    let path = "C:\\Users\\RustOS";
    let units: Vec<u16> = path.encode_utf16().collect();
    let mut bytes = units_to_bytes(&units);
    bytes.extend_from_slice(&[0, 0]);
    let base = api::heap_alloc(bytes.len() as u64);
    if base == 0 {
        return E_OUTOFMEMORY as u64;
    }
    if !api::wr_bytes(base, &bytes) || !api::wr_u64(ppsz, base) {
        api::heap_free(base);
        return E_INVALIDARG as u64;
    }
    S_OK as u64
}

/// Standard Windows `CommandLineToArgvW` tokenization (quotes toggle quoting;
/// `2n` backslashes before a quote produce `n` backslashes and toggle, `2n+1`
/// produce `n` backslashes plus a literal quote).
fn split_command_line(cmd: &[u16]) -> Vec<Vec<u16>> {
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;

    let mut args = Vec::new();
    let n = cmd.len();
    let mut i = 0usize;
    loop {
        while i < n && (cmd[i] == SPACE || cmd[i] == TAB) {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut cur: Vec<u16> = Vec::new();
        let mut in_quotes = false;
        while i < n {
            let c = cmd[i];
            if c == QUOTE {
                in_quotes = !in_quotes;
                i += 1;
            } else if c == SLASH {
                let mut bs = 0usize;
                while i < n && cmd[i] == SLASH {
                    bs += 1;
                    i += 1;
                }
                if i < n && cmd[i] == QUOTE {
                    for _ in 0..(bs / 2) {
                        cur.push(SLASH);
                    }
                    if bs % 2 == 1 {
                        cur.push(QUOTE);
                        i += 1;
                    }
                } else {
                    for _ in 0..bs {
                        cur.push(SLASH);
                    }
                }
            } else if (c == SPACE || c == TAB) && !in_quotes {
                break;
            } else {
                cur.push(c);
                i += 1;
            }
        }
        args.push(cur);
    }
    args
}

fn command_line_to_argv(frame: &InterruptFrame) -> u64 {
    let lp_cmd_line = frame.r10;
    let p_num_args = frame.rdx;
    if p_num_args == 0 {
        api::set_last_error(87);
        return 0;
    }
    let units: Vec<u16> = if lp_cmd_line != 0 {
        match read_utf16(lp_cmd_line, 4096) {
            Some(u) => u,
            None => {
                api::set_last_error(87);
                return 0;
            }
        }
    } else {
        let ptr = api::rd_u64(crate::win_abi::PEB_ADDR + crate::win_abi::PEB_OFF_CMDLINE_W as u64)
            .unwrap_or(0);
        read_utf16(ptr, 4096).unwrap_or_default()
    };

    let args = split_command_line(&units);
    let argc = args.len();
    let header = (argc + 1) * 8;
    let mut strings: Vec<Vec<u8>> = Vec::with_capacity(argc);
    let mut total = header;
    for a in &args {
        let mut b = units_to_bytes(a);
        b.extend_from_slice(&[0, 0]);
        total += b.len();
        strings.push(b);
    }
    let base = api::heap_alloc(total as u64);
    if base == 0 {
        api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    let mut cursor = base + header as u64;
    for (i, s) in strings.iter().enumerate() {
        if !api::wr_u64(base + (i as u64) * 8, cursor) || !api::wr_bytes(cursor, s) {
            api::heap_free(base);
            api::set_last_error(87);
            return 0;
        }
        cursor += s.len() as u64;
    }
    let _ = api::wr_u64(base + (argc as u64) * 8, 0);
    let _ = api::wr_u32(p_num_args, argc as u32);
    base
}

// --- dispatch -----------------------------------------------------------------

struct OleArgs {
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
}

impl OleArgs {
    fn new(frame: &InterruptFrame) -> Self {
        Self {
            a0: frame.r10,
            a1: frame.rdx,
            a2: frame.r8,
            a3: frame.r9,
        }
    }
}

/// Implements one `ole32`/`oleaut32`/`comctl32`/`shell32` stub call.
pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a = OleArgs::new(frame);
    let ret: u64 = match stub_id {
        // --- ole32 ---
        id::COINITIALIZE | id::COINITIALIZEEX => {
            let already = OLE_INIT_COUNT.with(|c| {
                *c = c.saturating_add(1);
                *c > 1
            });
            if already { S_FALSE as u64 } else { S_OK as u64 }
        }
        id::COUNINITIALIZE => {
            OLE_INIT_COUNT.with(|c| {
                if *c > 0 {
                    *c -= 1;
                }
            });
            0
        }
        id::COCREATEINSTANCE => co_create_instance(frame),
        id::COTASKMEMALLOC => api::heap_alloc(a.a0),
        id::COTASKMEMREALLOC => task_realloc(a.a0, a.a1),
        id::COTASKMEMFREE => {
            if a.a0 != 0 {
                api::heap_free(a.a0);
            }
            0
        }
        id::CLSIDFROMSTRING | id::IIDFROMSTRING => clsid_from_string(a.a0, a.a1),
        id::STRINGFROMCLSID | id::STRINGFROMIID => string_from_clsid(a.a0, a.a1),
        id::STRINGFROMGUID2 => string_from_guid(a.a0, a.a1, a.a2 as u32 as i32),
        id::COGETMALLOC => {
            if a.a1 == 0 {
                E_INVALIDARG as u64
            } else {
                let obj = create_imalloc_object();
                if obj == 0 {
                    E_OUTOFMEMORY as u64
                } else {
                    let _ = api::wr_u64(a.a1, obj);
                    S_OK as u64
                }
            }
        }
        id::COFILETIMENOW => {
            if a.a0 == 0 {
                E_INVALIDARG as u64
            } else {
                let unix = rtc::unix_timestamp();
                let ft = unix.saturating_add(11_644_473_600).saturating_mul(10_000_000);
                let _ = api::wr_u64(a.a0, ft);
                S_OK as u64
            }
        }
        id::IMALLOC_QI => {
            if a.a2 == 0 {
                E_INVALIDARG as u64
            } else if guid_equals(a.a1, IID_IUNKNOWN) || guid_equals(a.a1, IID_IMALLOC) {
                let _ = api::wr_u64(a.a2, a.a0);
                S_OK as u64
            } else {
                let _ = api::wr_u64(a.a2, 0);
                E_NOINTERFACE as u64
            }
        }
        id::IMALLOC_ADDREF => {
            let cur = api::rd_u64(a.a0 + 8).unwrap_or(1);
            let next = cur.wrapping_add(1);
            let _ = api::wr_u64(a.a0 + 8, next);
            next
        }
        id::IMALLOC_RELEASE => {
            let cur = api::rd_u64(a.a0 + 8).unwrap_or(1);
            let next = cur.saturating_sub(1);
            if next == 0 {
                let vtable = api::rd_u64(a.a0).unwrap_or(0);
                api::heap_free(a.a0);
                if vtable != 0 {
                    api::heap_free(vtable);
                }
                0
            } else {
                let _ = api::wr_u64(a.a0 + 8, next);
                next
            }
        }
        id::IMALLOC_ALLOC => api::heap_alloc(a.a1),
        id::IMALLOC_REALLOC => task_realloc(a.a1, a.a2),
        id::IMALLOC_FREE => {
            if a.a1 != 0 {
                api::heap_free(a.a1);
            }
            0
        }
        id::IMALLOC_GETSIZE => api::heap_alloc_size(a.a1).unwrap_or(0),
        // --- oleaut32 ---
        id::SYSALLOCSTRING => sys_alloc_string(a.a0),
        id::SYSALLOCSTRINGLEN => sys_alloc_string_len(a.a0, a.a1 as u32),
        id::SYSREALLOCSTRING => sys_realloc_string(a.a0, a.a1),
        id::SYSFREESTRING => {
            sys_free_string(a.a0);
            0
        }
        id::SYSSTRINGLEN => bstr_byte_len(a.a0).map(|n| (n / 2) as u64).unwrap_or(0),
        id::SYSSTRINGBYTELEN => bstr_byte_len(a.a0).map(|n| n as u64).unwrap_or(0),
        id::VARIANTINIT => {
            if a.a0 != 0 {
                let _ = api::wr_bytes(a.a0, &[0u8; 24]);
            }
            0
        }
        id::VARIANTCLEAR => variant_clear(a.a0) as u64,
        id::VARIANTCOPY => variant_copy(a.a0, a.a1) as u64,
        // --- comctl32 ---
        id::INITCOMMONCONTROLS => 0,
        id::INITCOMMONCONTROLSEX => {
            if a.a0 == 0 {
                0
            } else {
                let size = api::rd_u32(a.a0).unwrap_or(0);
                if size == 8 || size == 4 { 1 } else { 0 }
            }
        }
        // --- shell32 ---
        id::SHELLEXECUTEA => shell_execute(a.a2, false),
        id::SHELLEXECUTEW => shell_execute(a.a2, true),
        id::SHELLEXECUTEEXA => shell_execute_ex(a.a0, false),
        id::SHELLEXECUTEEXW => shell_execute_ex(a.a0, true),
        id::SHGETFOLDERPATHA => sh_get_folder_path(frame, false),
        id::SHGETFOLDERPATHW => sh_get_folder_path(frame, true),
        id::SHGETSPECIALFOLDERPATHA => sh_get_special_folder_path(frame, false),
        id::SHGETSPECIALFOLDERPATHW => sh_get_special_folder_path(frame, true),
        id::SHGETKNOWNFOLDERPATH => sh_get_known_folder_path(a.a3),
        id::COMMANDLINETOARGVW => command_line_to_argv(frame),
        id::ISUSERANADMIN => 1,
        id::SHFILEOPERATIONA | id::SHFILEOPERATIONW => 0,
        _ => E_NOTIMPL as u64,
    };
    Win32Action::Value(ret)
}
