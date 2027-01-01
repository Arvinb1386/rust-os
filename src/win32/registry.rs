//! `advapi32.dll` registry stubs (`Reg*`) backed by `crate::registry`.
//!
//! The stubs share the trampoline mechanism of `kernel32.dll` (see `stubs.rs`): each
//! entry in [`ADVAPI_STUBS`] gets its own 64-byte slot on the second stub page at
//! `stubs::ADVAPI_STUB_BASE`. Handle values are either the predefined root constants
//! (`HKEY_LOCAL_MACHINE`, `HKEY_CURRENT_USER`, `HKEY_CLASSES_ROOT`) or handles from
//! the kernel registry handle table. Return values are Win32 `ERROR_*` codes.

use alloc::string::String;
use alloc::vec::Vec;

use crate::interrupts::InterruptFrame;
use crate::registry::{
    self, Value, ERROR_INVALID_HANDLE, ERROR_INVALID_NAME,
    ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, REG_BINARY,
    REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::StubDef;

/// First stub id owned by this module (`dispatch` receives `stub_id >= this`).
pub const ADVAPI_ID_BASE: u32 = 1000;

pub mod id {
    pub const REG_OPEN_KEY_EX_A: u32 = 1000;
    pub const REG_OPEN_KEY_EX_W: u32 = 1001;
    pub const REG_CREATE_KEY_EX_A: u32 = 1002;
    pub const REG_CREATE_KEY_EX_W: u32 = 1003;
    pub const REG_QUERY_VALUE_EX_A: u32 = 1004;
    pub const REG_QUERY_VALUE_EX_W: u32 = 1005;
    pub const REG_SET_VALUE_EX_A: u32 = 1006;
    pub const REG_SET_VALUE_EX_W: u32 = 1007;
    pub const REG_DELETE_VALUE_A: u32 = 1008;
    pub const REG_DELETE_VALUE_W: u32 = 1009;
    pub const REG_DELETE_KEY_A: u32 = 1010;
    pub const REG_DELETE_KEY_W: u32 = 1011;
    pub const REG_ENUM_KEY_EX_A: u32 = 1012;
    pub const REG_ENUM_KEY_EX_W: u32 = 1013;
    pub const REG_ENUM_VALUE_A: u32 = 1014;
    pub const REG_ENUM_VALUE_W: u32 = 1015;
    pub const REG_CLOSE_KEY: u32 = 1016;
    pub const REG_QUERY_INFO_KEY_A: u32 = 1017;
    pub const REG_QUERY_INFO_KEY_W: u32 = 1018;
}

pub const ADVAPI_STUBS: &[StubDef] = &[
    StubDef { dll: "advapi32.dll", name: "RegOpenKeyExA", id: id::REG_OPEN_KEY_EX_A },
    StubDef { dll: "advapi32.dll", name: "RegOpenKeyExW", id: id::REG_OPEN_KEY_EX_W },
    StubDef { dll: "advapi32.dll", name: "RegCreateKeyExA", id: id::REG_CREATE_KEY_EX_A },
    StubDef { dll: "advapi32.dll", name: "RegCreateKeyExW", id: id::REG_CREATE_KEY_EX_W },
    StubDef { dll: "advapi32.dll", name: "RegQueryValueExA", id: id::REG_QUERY_VALUE_EX_A },
    StubDef { dll: "advapi32.dll", name: "RegQueryValueExW", id: id::REG_QUERY_VALUE_EX_W },
    StubDef { dll: "advapi32.dll", name: "RegSetValueExA", id: id::REG_SET_VALUE_EX_A },
    StubDef { dll: "advapi32.dll", name: "RegSetValueExW", id: id::REG_SET_VALUE_EX_W },
    StubDef { dll: "advapi32.dll", name: "RegDeleteValueA", id: id::REG_DELETE_VALUE_A },
    StubDef { dll: "advapi32.dll", name: "RegDeleteValueW", id: id::REG_DELETE_VALUE_W },
    StubDef { dll: "advapi32.dll", name: "RegDeleteKeyA", id: id::REG_DELETE_KEY_A },
    StubDef { dll: "advapi32.dll", name: "RegDeleteKeyW", id: id::REG_DELETE_KEY_W },
    StubDef { dll: "advapi32.dll", name: "RegEnumKeyExA", id: id::REG_ENUM_KEY_EX_A },
    StubDef { dll: "advapi32.dll", name: "RegEnumKeyExW", id: id::REG_ENUM_KEY_EX_W },
    StubDef { dll: "advapi32.dll", name: "RegEnumValueA", id: id::REG_ENUM_VALUE_A },
    StubDef { dll: "advapi32.dll", name: "RegEnumValueW", id: id::REG_ENUM_VALUE_W },
    StubDef { dll: "advapi32.dll", name: "RegCloseKey", id: id::REG_CLOSE_KEY },
    StubDef { dll: "advapi32.dll", name: "RegQueryInfoKeyA", id: id::REG_QUERY_INFO_KEY_A },
    StubDef { dll: "advapi32.dll", name: "RegQueryInfoKeyW", id: id::REG_QUERY_INFO_KEY_W },
    StubDef { dll: "kernel32.dll", name: "RaiseFailFastException", id: crate::win32::stubs::id::RAISE_FAIL_FAST_EXCEPTION },
    StubDef { dll: "internal", name: "__seh_ret", id: crate::win32::stubs::id::SEH_RET_TRAMPOLINE },
];

const HKEY_CLASSES_ROOT: u32 = 0x8000_0000;
const HKEY_CURRENT_USER: u32 = 0x8000_0001;
const HKEY_LOCAL_MACHINE: u32 = 0x8000_0002;

const REG_CREATED_NEW_KEY: u32 = 1;
const REG_OPENED_EXISTING_KEY: u32 = 2;

const MAX_WIN_STRING: usize = 512;
const MAX_WIN_DATA: usize = 64 * 1024;

fn ok() -> u64 {
    api::set_last_error(ERROR_SUCCESS);
    ERROR_SUCCESS as u64
}

fn fail(code: u32) -> u64 {
    api::set_last_error(code);
    code as u64
}

fn handle_path(h: u64) -> Option<String> {
    let low = h as u32;
    let high = (h >> 32) as u32;
    if (high == 0 || high == 0xFFFF_FFFF) && (low & 0x8000_0000) != 0 {
        return match low {
            HKEY_CLASSES_ROOT => Some(String::from(registry::HKCR)),
            HKEY_CURRENT_USER => Some(String::from(registry::HKCU)),
            HKEY_LOCAL_MACHINE => Some(String::from(registry::HKLM)),
            _ => None,
        };
    }
    registry::handle_path(h)
}

/// Reads a Win32 5th-or-later argument from the caller's stack (Microsoft x64:
/// `[rsp]` return address, `[rsp+8..0x28)` shadow space, then arg5 at `[rsp+0x28]`).
fn stack_arg(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    let mut b = [0u8; 8];
    if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    }
}

fn read_ansi(addr: u64) -> Option<String> {
    if addr == 0 {
        return Some(String::new());
    }
    let raw = api::rd_cstr(addr, MAX_WIN_STRING)?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

fn read_wide(addr: u64) -> Option<String> {
    if addr == 0 {
        return Some(String::new());
    }
    api::rd_wide(addr, MAX_WIN_STRING)
}

fn encode_ansi(s: &str) -> Vec<u8> {
    let mut out: Vec<u8> = s
        .chars()
        .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
        .collect();
    out.push(0);
    out
}

fn encode_wide(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn decode_wide(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn decode_ansi(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn value_bytes(value: &Value, wide: bool) -> Vec<u8> {
    match value {
        Value::Sz(s) => {
            if wide {
                encode_wide(s)
            } else {
                encode_ansi(s)
            }
        }
        Value::Dword(n) => n.to_le_bytes().to_vec(),
        Value::Binary(b) => b.clone(),
    }
}

fn resolve(base: u64, sub: &str) -> Result<String, u32> {
    let Some(base_path) = handle_path(base) else {
        return Err(ERROR_INVALID_HANDLE);
    };
    registry::join_path(&base_path, sub).ok_or(ERROR_INVALID_NAME)
}

fn reg_open_key_ex(base: u64, sub: &str, result_ptr: u64) -> u64 {
    let path = match resolve(base, sub) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let handle = match registry::open_key(&path) {
        Ok(h) => h,
        Err(e) => return fail(e),
    };
    if result_ptr == 0 || !api::wr_u64(result_ptr, handle) {
        let _ = registry::close_key(handle);
        return fail(ERROR_INVALID_PARAMETER);
    }
    ok()
}

fn reg_create_key_ex(base: u64, sub: &str, result_ptr: u64, disposition_ptr: u64) -> u64 {
    let path = match resolve(base, sub) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let existed = registry::key_exists(&path);
    if let Err(e) = registry::create_key(&path) {
        return fail(e);
    }
    let handle = match registry::open_key(&path) {
        Ok(h) => h,
        Err(e) => return fail(e),
    };
    if result_ptr == 0 || !api::wr_u64(result_ptr, handle) {
        let _ = registry::close_key(handle);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if disposition_ptr != 0 {
        let disp = if existed {
            REG_OPENED_EXISTING_KEY
        } else {
            REG_CREATED_NEW_KEY
        };
        let _ = api::wr_u32(disposition_ptr, disp);
    }
    ok()
}

fn reg_query_value_ex(
    base: u64,
    name: &str,
    type_ptr: u64,
    data_ptr: u64,
    cb_ptr: u64,
    wide: bool,
) -> u64 {
    let Some(path) = handle_path(base) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    let value = match registry::get_value(&path, name) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    if type_ptr != 0 {
        let _ = api::wr_u32(type_ptr, value.type_code());
    }
    if cb_ptr == 0 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let Some(cap) = api::rd_u32(cb_ptr) else {
        return fail(ERROR_INVALID_PARAMETER);
    };
    let data = value_bytes(&value, wide);
    if data_ptr == 0 {
        let _ = api::wr_u32(cb_ptr, data.len() as u32);
        return ok();
    }
    if (cap as usize) < data.len() {
        let _ = api::wr_u32(cb_ptr, data.len() as u32);
        return fail(ERROR_MORE_DATA);
    }
    if !api::wr_bytes(data_ptr, &data) {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let _ = api::wr_u32(cb_ptr, data.len() as u32);
    ok()
}

fn reg_set_value_ex(base: u64, name: &str, ty: u32, data_ptr: u64, cb: u32, wide: bool) -> u64 {
    let Some(path) = handle_path(base) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    if cb as usize > MAX_WIN_DATA {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let mut raw = alloc::vec![0u8; cb as usize];
    if cb > 0 && !api::rd_bytes(data_ptr, &mut raw) {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let value = match ty {
        REG_SZ | REG_EXPAND_SZ => {
            if wide {
                Value::Sz(decode_wide(&raw))
            } else {
                Value::Sz(decode_ansi(&raw))
            }
        }
        REG_DWORD => {
            if raw.len() < 4 {
                return fail(ERROR_INVALID_PARAMETER);
            }
            Value::Dword(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        }
        REG_BINARY => Value::Binary(raw),
        _ => return fail(ERROR_INVALID_PARAMETER),
    };
    match registry::set_value(&path, name, value) {
        Ok(()) => ok(),
        Err(e) => fail(e),
    }
}

fn reg_delete_value(base: u64, name: &str) -> u64 {
    let Some(path) = handle_path(base) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    match registry::delete_value(&path, name) {
        Ok(()) => ok(),
        Err(e) => fail(e),
    }
}

fn reg_delete_key(base: u64, sub: &str) -> u64 {
    let path = match resolve(base, sub) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    match registry::delete_key(&path) {
        Ok(()) => ok(),
        Err(e) => fail(e),
    }
}

fn write_name(out_ptr: u64, out_len_ptr: u64, name: &str, wide: bool) -> u64 {
    if out_len_ptr == 0 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let Some(cap) = api::rd_u32(out_len_ptr) else {
        return fail(ERROR_INVALID_PARAMETER);
    };
    let count = if wide {
        name.encode_utf16().count()
    } else {
        name.len()
    };
    let required = count + 1;
    if out_ptr == 0 || (cap as usize) < required {
        let _ = api::wr_u32(out_len_ptr, required as u32);
        return fail(ERROR_MORE_DATA);
    }
    let bytes = if wide {
        encode_wide(name)
    } else {
        encode_ansi(name)
    };
    if !api::wr_bytes(out_ptr, &bytes) {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let _ = api::wr_u32(out_len_ptr, count as u32);
    ok()
}

fn reg_enum_key_ex(base: u64, index: u32, name_ptr: u64, len_ptr: u64, wide: bool) -> u64 {
    let Some(path) = handle_path(base) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    let subkeys = match registry::enum_subkeys(&path) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let Some(name) = subkeys.get(index as usize) else {
        return fail(ERROR_NO_MORE_ITEMS);
    };
    write_name(name_ptr, len_ptr, name, wide)
}

fn reg_enum_value_ex(
    base: u64,
    index: u32,
    name_ptr: u64,
    name_len_ptr: u64,
    type_ptr: u64,
    data_ptr: u64,
    cb_ptr: u64,
    wide: bool,
) -> u64 {
    let Some(path) = handle_path(base) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    let values = match registry::enum_values(&path) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let Some((name, value)) = values.get(index as usize) else {
        return fail(ERROR_NO_MORE_ITEMS);
    };
    let res = write_name(name_ptr, name_len_ptr, name, wide);
    if res != ERROR_SUCCESS as u64 {
        return res;
    }
    if type_ptr != 0 {
        let _ = api::wr_u32(type_ptr, value.type_code());
    }
    if cb_ptr != 0 {
        let Some(cap) = api::rd_u32(cb_ptr) else {
            return fail(ERROR_INVALID_PARAMETER);
        };
        let data = value_bytes(value, wide);
        if data_ptr == 0 || (cap as usize) < data.len() {
            let _ = api::wr_u32(cb_ptr, data.len() as u32);
            if data_ptr != 0 {
                return fail(ERROR_MORE_DATA);
            }
        } else {
            if !api::wr_bytes(data_ptr, &data) {
                return fail(ERROR_INVALID_PARAMETER);
            }
            let _ = api::wr_u32(cb_ptr, data.len() as u32);
        }
    }
    ok()
}

fn reg_close_key(base: u64) -> u64 {
    let low = base as u32;
    let high = (base >> 32) as u32;
    if (high == 0 || high == 0xFFFF_FFFF) && (low & 0x8000_0000) != 0 {
        return match low {
            HKEY_CLASSES_ROOT | HKEY_CURRENT_USER | HKEY_LOCAL_MACHINE => ok(),
            _ => fail(ERROR_INVALID_HANDLE),
        };
    }
    match registry::close_key(base) {
        Ok(()) => ok(),
        Err(e) => fail(e),
    }
}

fn write_info_u32(ptr: u64, value: u32) {
    if ptr != 0 {
        let _ = api::wr_u32(ptr, value);
    }
}

fn reg_query_info_key(base: u64, frame: &InterruptFrame) -> u64 {
    let Some(path) = handle_path(base) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    let info = match registry::key_info(&path) {
        Ok(i) => i,
        Err(e) => return fail(e),
    };
    write_info_u32(stack_arg(frame, 5), info.subkeys);
    write_info_u32(stack_arg(frame, 6), info.max_subkey_len);
    write_info_u32(stack_arg(frame, 7), 0); // max class length
    write_info_u32(stack_arg(frame, 8), info.values);
    write_info_u32(stack_arg(frame, 9), info.max_value_name_len);
    write_info_u32(stack_arg(frame, 10), info.max_value_len);
    write_info_u32(stack_arg(frame, 11), 0); // security descriptor
    let last_write = stack_arg(frame, 12);
    if last_write != 0 {
        let _ = api::wr_bytes(last_write, &[0u8; 8]);
    }
    ok()
}

/// Dispatches one `advapi32.dll` registry stub. Arguments arrive in Microsoft x64
/// order: `rcx` (moved to `r10`), `rdx`, `r8`, `r9`, then the stack.
pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let ret: u64 = match stub_id {
        id::REG_OPEN_KEY_EX_A => match read_ansi(a1) {
            Some(sub) => reg_open_key_ex(a0, &sub, stack_arg(frame, 5)),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_OPEN_KEY_EX_W => match read_wide(a1) {
            Some(sub) => reg_open_key_ex(a0, &sub, stack_arg(frame, 5)),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_CREATE_KEY_EX_A => match read_ansi(a1) {
            Some(sub) => reg_create_key_ex(a0, &sub, stack_arg(frame, 8), stack_arg(frame, 9)),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_CREATE_KEY_EX_W => match read_wide(a1) {
            Some(sub) => reg_create_key_ex(a0, &sub, stack_arg(frame, 8), stack_arg(frame, 9)),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_QUERY_VALUE_EX_A => match read_ansi(a1) {
            Some(name) => reg_query_value_ex(a0, &name, a3, stack_arg(frame, 5), stack_arg(frame, 6), false),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_QUERY_VALUE_EX_W => match read_wide(a1) {
            Some(name) => reg_query_value_ex(a0, &name, a3, stack_arg(frame, 5), stack_arg(frame, 6), true),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_SET_VALUE_EX_A => match read_ansi(a1) {
            Some(name) => reg_set_value_ex(
                a0,
                &name,
                a3 as u32,
                stack_arg(frame, 5),
                stack_arg(frame, 6) as u32,
                false,
            ),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_SET_VALUE_EX_W => match read_wide(a1) {
            Some(name) => reg_set_value_ex(
                a0,
                &name,
                a3 as u32,
                stack_arg(frame, 5),
                stack_arg(frame, 6) as u32,
                true,
            ),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_DELETE_VALUE_A => match read_ansi(a1) {
            Some(name) => reg_delete_value(a0, &name),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_DELETE_VALUE_W => match read_wide(a1) {
            Some(name) => reg_delete_value(a0, &name),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_DELETE_KEY_A => match read_ansi(a1) {
            Some(sub) => reg_delete_key(a0, &sub),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_DELETE_KEY_W => match read_wide(a1) {
            Some(sub) => reg_delete_key(a0, &sub),
            None => fail(ERROR_INVALID_PARAMETER),
        },
        id::REG_ENUM_KEY_EX_A => reg_enum_key_ex(a0, a1 as u32, a2, a3, false),
        id::REG_ENUM_KEY_EX_W => reg_enum_key_ex(a0, a1 as u32, a2, a3, true),
        id::REG_ENUM_VALUE_A => reg_enum_value_ex(
            a0,
            a1 as u32,
            a2,
            a3,
            stack_arg(frame, 6),
            stack_arg(frame, 7),
            stack_arg(frame, 8),
            false,
        ),
        id::REG_ENUM_VALUE_W => reg_enum_value_ex(
            a0,
            a1 as u32,
            a2,
            a3,
            stack_arg(frame, 6),
            stack_arg(frame, 7),
            stack_arg(frame, 8),
            true,
        ),
        id::REG_CLOSE_KEY => reg_close_key(a0),
        id::REG_QUERY_INFO_KEY_A | id::REG_QUERY_INFO_KEY_W => reg_query_info_key(a0, frame),
        _ => fail(ERROR_INVALID_HANDLE),
    };
    Win32Action::Value(ret)
}
