//! Win32 file API (`kernel32.dll`) backed by the boot FAT32 volume.
//!
//! Open files live in a per-task Win32 handle table (separate from the POSIX-style
//! fd table). Handles are small multiples of 4 starting at `0x1000`; std handles
//! `0/1/2` and the POSIX fds `3..` keep their old behaviour in `ReadFile`/`WriteFile`.
//! File contents are buffered in memory and flushed to FAT32 on
//! `FlushFileBuffers`/`CloseHandle` (and when the task exits).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fat32::FatEntry;
use crate::interrupts::InterruptFrame;
use crate::program;
use crate::serial;
use crate::task;
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::id;

pub const MAX_WIN_HANDLES: usize = 16;
const HANDLE_BASE: u64 = 0x1000;
const HANDLE_STRIDE: u64 = 4;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const PSEUDO_PROCESS_HANDLE: u64 = u64::MAX;
const PSEUDO_THREAD_HANDLE: u64 = u64::MAX - 1;
const PROCESS_HEAP: u64 = 0x0000_0000_6000_0000;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const INVALID_FILE_SIZE: u32 = 0xFFFF_FFFF;
const INVALID_SET_FILE_POINTER: u32 = 0xFFFF_FFFF;

const MAX_WIN_FILE_SIZE: usize = 16 * 1024 * 1024;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;

const GENERIC_WRITE: u32 = 0x4000_0000;

const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const TRUNCATE_EXISTING: u32 = 5;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_WRITE_FAULT: u32 = 29;
const ERROR_FILE_EXISTS: u32 = 80;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_NAME: u32 = 123;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NEGATIVE_SEEK: u32 = 131;
const ERROR_DIR_NOT_EMPTY: u32 = 145;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_DIRECTORY: u32 = 267;

pub struct WinFile {
    pub path: String,
    pub data: Vec<u8>,
    pub pos: usize,
    pub writable: bool,
    pub dirty: bool,
}

pub struct FindState {
    entries: Vec<FatEntry>,
    index: usize,
}

pub struct WinSocket {
    /// Per-task socket fd returned by the kernel socket syscalls.
    pub fd: u64,
    pub kind: u64,
    pub nonblocking: bool,
    pub nodelay: bool,
    pub reuseaddr: bool,
    pub rcvtimeo_ms: u32,
}

pub enum WinHandle {
    File(WinFile),
    Find(FindState),
    /// Thread handle created by `CreateThread`; payload is the kernel thread id.
    Thread(u32),
    /// Event object created by `CreateEventA/W`; payload is the kernel event id.
    Event(u32),
    /// WinSock `SOCKET` handle backed by a ring-3 socket fd.
    Socket(WinSocket),
}

pub(crate) fn handle_slot(h: u64) -> Option<usize> {
    if h < HANDLE_BASE || (h - HANDLE_BASE) % HANDLE_STRIDE != 0 {
        return None;
    }
    let idx = ((h - HANDLE_BASE) / HANDLE_STRIDE) as usize;
    if idx >= MAX_WIN_HANDLES {
        None
    } else {
        Some(idx)
    }
}

pub(crate) fn insert_handle(entry: WinHandle) -> Option<u64> {
    task::with_current_win_handles(move |t| {
        let slot = t.iter().position(|x| x.is_none())?;
        t[slot] = Some(entry);
        Some(HANDLE_BASE + (slot as u64) * HANDLE_STRIDE)
    })
    .flatten()
}

/// Runs `f` over the handle table entry `h` (if present).
pub(crate) fn with_handle<R>(h: u64, f: impl FnOnce(&WinHandle) -> R) -> Option<R> {
    let slot = handle_slot(h)?;
    task::with_current_win_handles(|t| t[slot].as_ref().map(f)).flatten()
}

fn take_handle(h: u64) -> Option<WinHandle> {
    let slot = handle_slot(h)?;
    task::with_current_win_handles(|t| t[slot].take()).flatten()
}

fn put_handle(h: u64, entry: WinHandle) {
    if let Some(slot) = handle_slot(h) {
        let _ = task::with_current_win_handles(|t| {
            t[slot] = Some(entry);
        });
    }
}

fn handle_exists(h: u64) -> bool {
    let Some(slot) = handle_slot(h) else {
        return false;
    };
    task::with_current_win_handles(|t| t[slot].is_some()).unwrap_or(false)
}

fn map_fs_error(e: &str) -> u32 {
    match e {
        "File not found" => ERROR_FILE_NOT_FOUND,
        "Directory not found" | "Parent directory not found" => ERROR_PATH_NOT_FOUND,
        "already exists" => ERROR_ALREADY_EXISTS,
        "Directory not empty" => ERROR_DIR_NOT_EMPTY,
        "Not a directory" => ERROR_DIRECTORY,
        "bad-path" => ERROR_INVALID_NAME,
        _ => ERROR_ACCESS_DENIED,
    }
}

fn stack_arg(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    let mut b = [0u8; 8];
    if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    }
}

fn read_path_a(addr: u64) -> Result<String, u32> {
    let raw = api::rd_cstr(addr, 512).ok_or(ERROR_INVALID_PARAMETER)?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn read_path_w(addr: u64) -> Result<String, u32> {
    api::rd_wide(addr, 512).ok_or(ERROR_INVALID_PARAMETER)
}

/// Translates a Windows-style path (`C:\dir\file`, `/dir/file`, or relative) to the
/// boot volume's `/dir/file` form.
fn to_fs_path(raw: &str, cwd: &str) -> Result<String, u32> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ERROR_INVALID_NAME);
    }
    let norm = raw.replace('/', "\\");
    let mut parts: Vec<String> = Vec::new();
    let mut rest: &str = norm.as_str();
    let mut relative = false;
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        if bytes[0].to_ascii_uppercase() != b'C' {
            return Err(ERROR_FILE_NOT_FOUND);
        }
        rest = &norm[2..];
        if !rest.starts_with('\\') {
            relative = true;
        }
    } else if !rest.starts_with('\\') {
        relative = true;
    }
    if relative {
        let c = cwd.replace('/', "\\");
        let c = c.strip_prefix("C:").or_else(|| c.strip_prefix("c:")).unwrap_or(&c);
        parts = c
            .split('\\')
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect();
    }
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        if seg.len() > 255 || seg.contains(':') {
            return Err(ERROR_INVALID_NAME);
        }
        parts.push(String::from(seg));
    }
    let mut out = String::new();
    for p in &parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    if out.len() > 255 {
        return Err(ERROR_INVALID_NAME);
    }
    Ok(out)
}

fn fs_to_win(fs_path: &str) -> String {
    if fs_path == "/" {
        return String::from("C:\\");
    }
    let mut out = String::from("C:");
    for seg in fs_path.split('/').filter(|s| !s.is_empty()) {
        out.push('\\');
        out.push_str(seg);
    }
    out
}

fn resolve_a(addr: u64) -> Result<String, u32> {
    let raw = read_path_a(addr)?;
    let cwd = task::win_cwd_current();
    to_fs_path(&raw, &cwd)
}

fn resolve_w(addr: u64) -> Result<String, u32> {
    let raw = read_path_w(addr)?;
    let cwd = task::win_cwd_current();
    to_fs_path(&raw, &cwd)
}

fn flush_file(f: &mut WinFile) -> Result<(), &'static str> {
    if f.writable && f.dirty {
        program::write_file(&f.path, &f.data)?;
        f.dirty = false;
    }
    Ok(())
}

fn create_file(path_str: &str, desired: u32, disposition: u32) -> u64 {
    let cwd = task::win_cwd_current();
    let fs_path = match to_fs_path(path_str, &cwd) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return INVALID_HANDLE_VALUE;
        }
    };
    if fs_path == "/" {
        api::set_last_error(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    let writable = (desired & GENERIC_WRITE) != 0;
    let exists = match program::metadata(&fs_path) {
        Ok(e) => {
            if e.is_dir {
                api::set_last_error(ERROR_ACCESS_DENIED);
                return INVALID_HANDLE_VALUE;
            }
            true
        }
        Err("File not found") => false,
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            return INVALID_HANDLE_VALUE;
        }
    };
    let (data, create_now, dirty) = match disposition {
        CREATE_NEW => {
            if exists {
                api::set_last_error(ERROR_FILE_EXISTS);
                return INVALID_HANDLE_VALUE;
            }
            (Vec::new(), true, false)
        }
        CREATE_ALWAYS => (Vec::new(), true, false),
        OPEN_EXISTING => {
            if !exists {
                api::set_last_error(ERROR_FILE_NOT_FOUND);
                return INVALID_HANDLE_VALUE;
            }
            match program::read_file(&fs_path) {
                Ok(d) => (d, false, false),
                Err(e) => {
                    api::set_last_error(map_fs_error(e));
                    return INVALID_HANDLE_VALUE;
                }
            }
        }
        OPEN_ALWAYS => {
            if exists {
                match program::read_file(&fs_path) {
                    Ok(d) => (d, false, false),
                    Err(e) => {
                        api::set_last_error(map_fs_error(e));
                        return INVALID_HANDLE_VALUE;
                    }
                }
            } else {
                (Vec::new(), true, false)
            }
        }
        TRUNCATE_EXISTING => {
            if !exists {
                api::set_last_error(ERROR_FILE_NOT_FOUND);
                return INVALID_HANDLE_VALUE;
            }
            (Vec::new(), true, false)
        }
        _ => {
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE_VALUE;
        }
    };
    if create_now
        && let Err(e) = program::write_file(&fs_path, &data)
    {
        api::set_last_error(map_fs_error(e));
        return INVALID_HANDLE_VALUE;
    }
    let file = WinFile {
        path: fs_path,
        data,
        pos: 0,
        writable,
        dirty,
    };
    match insert_handle(WinHandle::File(file)) {
        Some(h) => {
            api::set_last_error(0);
            h
        }
        None => {
            api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            INVALID_HANDLE_VALUE
        }
    }
}

fn read_file_handle(h: u64, buf: u64, len: u64, read_ptr: u64) -> u64 {
    if h == 0 {
        let want = (len as usize).min(256);
        if want == 0 {
            let _ = api::wr_u32(read_ptr, 0);
            return 1;
        }
        let mut tmp = [0u8; 256];
        let n = serial::read_input(&mut tmp[..want]);
        if n > 0 && !api::wr_bytes(buf, &tmp[..n]) {
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let _ = api::wr_u32(read_ptr, n as u32);
        return 1;
    }
    if h >= task::FIRST_FILE_FD && h < task::FIRST_SOCKET_FD {
        let r = task::read_current(h, buf, len);
        if r == u64::MAX {
            api::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let _ = api::wr_u32(read_ptr, r as u32);
        return 1;
    }
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let want = (len as usize).min(f.data.len().saturating_sub(f.pos));
    let ok = if want == 0 {
        true
    } else {
        api::wr_bytes(buf, &f.data[f.pos..f.pos + want])
    };
    if ok {
        f.pos += want;
    }
    put_handle(h, WinHandle::File(f));
    if !ok {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let _ = api::wr_u32(read_ptr, want as u32);
    1
}

pub(super) fn write_file_handle(h: u64, buf: u64, len: u64, written_ptr: u64) -> u64 {
    if h == 1 || h == 2 {
        match api::write_user_console(buf, len) {
            Some(n) => {
                let _ = api::wr_u32(written_ptr, n as u32);
                return 1;
            }
            None => {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
    }
    if h >= task::FIRST_FILE_FD && h < task::FIRST_SOCKET_FD {
        let r = task::write_file_current(h, buf, len);
        if r == u64::MAX {
            api::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let _ = api::wr_u32(written_ptr, r as u32);
        return 1;
    }
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if !f.writable {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    let want = len as usize;
    let end = match f.pos.checked_add(want) {
        Some(e) if e <= MAX_WIN_FILE_SIZE => e,
        _ => {
            put_handle(h, WinHandle::File(f));
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    let mut tmp = alloc::vec![0u8; want];
    if want > 0 && !api::rd_bytes(buf, &mut tmp) {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if end > f.data.len() {
        f.data.resize(end, 0);
    }
    if want > 0 {
        f.data[f.pos..end].copy_from_slice(&tmp);
    }
    f.pos = end;
    f.dirty = true;
    put_handle(h, WinHandle::File(f));
    let _ = api::wr_u32(written_ptr, want as u32);
    1
}

fn set_file_pointer(h: u64, low: u32, high_ptr: u64, method: u32) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return INVALID_SET_FILE_POINTER as u64;
    };
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return INVALID_SET_FILE_POINTER as u64;
    };
    let mut off = low as i32 as i64;
    if high_ptr != 0 {
        match api::rd_u32(high_ptr) {
            Some(hi) => off |= (hi as i32 as i64) << 32,
            None => {
                put_handle(h, WinHandle::File(f));
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return INVALID_SET_FILE_POINTER as u64;
            }
        }
    }
    let base = match method {
        0 => 0i64,
        1 => f.pos as i64,
        2 => f.data.len() as i64,
        _ => {
            put_handle(h, WinHandle::File(f));
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_SET_FILE_POINTER as u64;
        }
    };
    let Some(target) = base.checked_add(off) else {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_SET_FILE_POINTER as u64;
    };
    if target < 0 {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_NEGATIVE_SEEK);
        return INVALID_SET_FILE_POINTER as u64;
    }
    if target as usize > MAX_WIN_FILE_SIZE {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_SET_FILE_POINTER as u64;
    }
    f.pos = target as usize;
    put_handle(h, WinHandle::File(f));
    if high_ptr != 0 {
        let _ = api::wr_u32(high_ptr, (target >> 32) as u32);
    }
    api::set_last_error(0);
    (target as u32) as u64
}

fn get_file_size(h: u64, high_ptr: u64) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return INVALID_FILE_SIZE as u64;
    };
    let WinHandle::File(f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return INVALID_FILE_SIZE as u64;
    };
    let size = f.data.len() as u64;
    put_handle(h, WinHandle::File(f));
    if high_ptr != 0 {
        let _ = api::wr_u32(high_ptr, (size >> 32) as u32);
    }
    api::set_last_error(0);
    (size & 0xFFFF_FFFF) as u64
}

fn set_end_of_file(h: u64) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if !f.writable {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    f.data.resize(f.pos, 0);
    f.dirty = true;
    put_handle(h, WinHandle::File(f));
    1
}

fn flush_file_buffers(h: u64) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let res = flush_file(&mut f);
    put_handle(h, WinHandle::File(f));
    match res {
        Ok(()) => 1,
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

fn close_handle(h: u64) -> u64 {
    if let Some(handle) = take_handle(h) {
        match handle {
            WinHandle::File(mut f) => {
                if flush_file(&mut f).is_err() {
                    api::set_last_error(ERROR_WRITE_FAULT);
                    return 0;
                }
                return 1;
            }
            WinHandle::Find(_) => return 1,
            WinHandle::Thread(_) => return 1,
            WinHandle::Event(id) => {
                task::event_destroy(id);
                return 1;
            }
            WinHandle::Socket(s) => {
                if task::close_current(s.fd) == u64::MAX {
                    api::set_last_error(ERROR_INVALID_HANDLE);
                    return 0;
                }
                return 1;
            }
        }
    }
    match h {
        0..=2 | PSEUDO_PROCESS_HANDLE | PSEUDO_THREAD_HANDLE | PROCESS_HEAP => 1,
        h if h >= task::FIRST_FILE_FD && h < task::FIRST_SOCKET_FD => {
            if task::close_current(h) == u64::MAX {
                api::set_last_error(ERROR_INVALID_HANDLE);
                0
            } else {
                1
            }
        }
        _ => {
            api::set_last_error(ERROR_INVALID_HANDLE);
            0
        }
    }
}

fn delete_file_a(path_addr: u64) -> u64 {
    let fs_path = match resolve_a(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    if fs_path == "/" {
        api::set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    if let Ok(e) = program::metadata(&fs_path)
        && e.is_dir
    {
        api::set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    match program::delete_file(&fs_path) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

fn create_directory_a(path_addr: u64) -> u64 {
    let fs_path = match resolve_a(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    match program::mkdir(&fs_path) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(if e == "already exists" {
                ERROR_ALREADY_EXISTS
            } else {
                map_fs_error(e)
            });
            0
        }
    }
}

fn remove_directory_a(path_addr: u64) -> u64 {
    let fs_path = match resolve_a(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    match program::rmdir(&fs_path) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

fn move_file_a(from_addr: u64, to_addr: u64) -> u64 {
    let from = match resolve_a(from_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let to = match resolve_a(to_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    match program::rename(&from, &to) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

fn get_file_attributes_a(path_addr: u64) -> u64 {
    let fs_path = match resolve_a(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return INVALID_FILE_ATTRIBUTES as u64;
        }
    };
    match program::metadata(&fs_path) {
        Ok(e) => {
            api::set_last_error(0);
            if e.is_dir {
                FILE_ATTRIBUTE_DIRECTORY as u64
            } else {
                FILE_ATTRIBUTE_ARCHIVE as u64
            }
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            INVALID_FILE_ATTRIBUTES as u64
        }
    }
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let n: Vec<char> = name.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ni;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn write_find_data(addr: u64, e: &FatEntry) -> bool {
    if addr == 0 {
        return false;
    }
    let ft = e
        .mtime
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000);
    let mut b = [0u8; 320];
    let attrs = if e.is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    };
    b[0..4].copy_from_slice(&attrs.to_le_bytes());
    b[4..12].copy_from_slice(&ft.to_le_bytes());
    b[12..20].copy_from_slice(&ft.to_le_bytes());
    b[20..28].copy_from_slice(&ft.to_le_bytes());
    let size = if e.is_dir { 0u64 } else { e.size as u64 };
    b[28..32].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
    b[32..36].copy_from_slice(&((size & 0xFFFF_FFFF) as u32).to_le_bytes());
    let name_bytes = e.name.as_bytes();
    let n = name_bytes.len().min(259);
    b[44..44 + n].copy_from_slice(&name_bytes[..n]);
    api::wr_bytes(addr, &b)
}

fn resolve_find(fs_path: &str) -> (String, String) {
    if fs_path == "/" {
        return (String::from("/"), String::from("*"));
    }
    let seg = fs_path.rsplit('/').next().unwrap_or("");
    let parent = match fs_path.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(i) => String::from(&fs_path[..i]),
    };
    if seg.contains('*') || seg.contains('?') {
        (parent, String::from(seg))
    } else if program::metadata(fs_path).map(|e| e.is_dir).unwrap_or(false) {
        (String::from(fs_path), String::from("*"))
    } else {
        (parent, String::from(seg))
    }
}

fn find_first_file_a(path_addr: u64, out_addr: u64) -> u64 {
    let raw = match read_path_a(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return INVALID_HANDLE_VALUE;
        }
    };
    let cwd = task::win_cwd_current();
    let fs_path = match to_fs_path(&raw, &cwd) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return INVALID_HANDLE_VALUE;
        }
    };
    let (dir, pattern) = resolve_find(&fs_path);
    let entries = match program::list_dir(&dir) {
        Ok(e) => e,
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            return INVALID_HANDLE_VALUE;
        }
    };
    let matches: Vec<FatEntry> = entries
        .into_iter()
        .filter(|e| wildcard_match(&pattern, &e.name))
        .collect();
    if matches.is_empty() {
        api::set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    if !write_find_data(out_addr, &matches[0]) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    match insert_handle(WinHandle::Find(FindState {
        entries: matches,
        index: 1,
    })) {
        Some(h) => {
            api::set_last_error(0);
            h
        }
        None => {
            api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            INVALID_HANDLE_VALUE
        }
    }
}

pub(super) fn find_next_file_a(h: u64, out_addr: u64) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let WinHandle::Find(mut st) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if st.index >= st.entries.len() {
        put_handle(h, WinHandle::Find(st));
        api::set_last_error(ERROR_NO_MORE_FILES);
        return 0;
    }
    let ok = write_find_data(out_addr, &st.entries[st.index]);
    st.index += 1;
    put_handle(h, WinHandle::Find(st));
    if !ok {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    api::set_last_error(0);
    1
}

fn find_close(h: u64) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    match handle {
        WinHandle::Find(_) => {
            api::set_last_error(0);
            1
        }
        other => {
            put_handle(h, other);
            api::set_last_error(ERROR_INVALID_HANDLE);
            0
        }
    }
}

fn get_current_directory_a(len: u64, buf: u64) -> u64 {
    let cwd = task::win_cwd_current();
    let need = cwd.len() + 1;
    if buf == 0 || (len as usize) < need {
        api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return need as u64;
    }
    let mut bytes = cwd.into_bytes();
    bytes.push(0);
    if !api::wr_bytes(buf, &bytes) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    api::set_last_error(0);
    (bytes.len() - 1) as u64
}

fn set_current_directory_a(path_addr: u64) -> u64 {
    let fs_path = match resolve_a(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    match program::metadata(&fs_path) {
        Ok(e) if e.is_dir => {
            let cwd = fs_to_win(&fs_path);
            task::set_win_cwd_current(&cwd);
            api::set_last_error(0);
            1
        }
        Ok(_) => {
            api::set_last_error(ERROR_DIRECTORY);
            0
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

/// Handles the `kernel32.dll` file APIs. Returns `None` for stub ids owned by other
/// modules.
pub fn dispatch(stub_id: u32, frame: &InterruptFrame) -> Option<Win32Action> {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let ret: u64 = match stub_id {
        id::READ_FILE => read_file_handle(a0, a1, a2, a3),
        id::WRITE_FILE => write_file_handle(a0, a1, a2, a3),
        id::CREATE_FILE_A => {
            let disposition = stack_arg(frame, 5) as u32;
            match read_path_a(a0) {
                Ok(p) => create_file(&p, a1 as u32, disposition),
                Err(e) => {
                    api::set_last_error(e);
                    INVALID_HANDLE_VALUE
                }
            }
        }
        id::CREATE_FILE_W => {
            let disposition = stack_arg(frame, 5) as u32;
            match read_path_w(a0) {
                Ok(p) => create_file(&p, a1 as u32, disposition),
                Err(e) => {
                    api::set_last_error(e);
                    INVALID_HANDLE_VALUE
                }
            }
        }
        id::SET_FILE_POINTER => set_file_pointer(a0, a1 as u32, a2, a3 as u32),
        id::GET_FILE_SIZE => get_file_size(a0, a1),
        id::SET_END_OF_FILE => set_end_of_file(a0),
        id::FLUSH_FILE_BUFFERS => flush_file_buffers(a0),
        id::CLOSE_HANDLE => close_handle(a0),
        id::GET_FILE_TYPE => {
            if a0 <= 2 {
                2
            } else if (a0 >= task::FIRST_FILE_FD && a0 < task::FIRST_SOCKET_FD)
                || handle_exists(a0)
            {
                1
            } else {
                0
            }
        }
        id::DELETE_FILE_A => delete_file_a(a0),
        id::CREATE_DIRECTORY_A => create_directory_a(a0),
        id::REMOVE_DIRECTORY_A => remove_directory_a(a0),
        id::MOVE_FILE_A => move_file_a(a0, a1),
        id::GET_FILE_ATTRIBUTES_A => get_file_attributes_a(a0),
        id::FIND_FIRST_FILE_A => find_first_file_a(a0, a1),
        id::FIND_NEXT_FILE_A => find_next_file_a(a0, a1),
        id::FIND_CLOSE => find_close(a0),
        id::GET_CURRENT_DIRECTORY_A => get_current_directory_a(a0, a1),
        id::SET_CURRENT_DIRECTORY_A => set_current_directory_a(a0),
        _ => return None,
    };
    Some(Win32Action::Value(ret))
}

// --- CRT (`msvcrt.dll`) helpers -------------------------------------------------
// These wrap the Win32 handle table so the kernel-side C runtime can read, write,
// seek and flush opened files without round-tripping through user buffers.

/// Opens `path` for the C runtime: `disposition` uses the `CREATE_*` constants.
pub(crate) fn crt_open(path: &str, writable: bool, disposition: u32) -> u64 {
    let desired = if writable { GENERIC_WRITE } else { 0 };
    create_file(path, desired, disposition)
}

/// Reads up to `max` bytes from a CRT stream handle (`0` = stdin, else a file).
pub(crate) fn crt_read(h: u64, max: usize) -> Option<Vec<u8>> {
    if h == 0 {
        if max == 0 {
            return Some(Vec::new());
        }
        let want = max.min(256);
        let mut tmp = alloc::vec![0u8; want];
        let n = serial::read_input(&mut tmp[..want]);
        tmp.truncate(n);
        return Some(tmp);
    }
    let handle = take_handle(h)?;
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        return None;
    };
    let want = max.min(f.data.len().saturating_sub(f.pos));
    let out = f.data[f.pos..f.pos + want].to_vec();
    f.pos += want;
    put_handle(h, WinHandle::File(f));
    Some(out)
}

/// Writes `data` to a CRT stream handle (`1`/`2` = console).
pub(crate) fn crt_write(h: u64, data: &[u8]) -> Option<usize> {
    if h == 1 || h == 2 {
        return Some(api::write_console_bytes(data));
    }
    let handle = take_handle(h)?;
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        return None;
    };
    if !f.writable {
        put_handle(h, WinHandle::File(f));
        return None;
    }
    let Some(end) = f.pos.checked_add(data.len()) else {
        put_handle(h, WinHandle::File(f));
        return None;
    };
    if end > MAX_WIN_FILE_SIZE {
        put_handle(h, WinHandle::File(f));
        return None;
    }
    if end > f.data.len() {
        f.data.resize(end, 0);
    }
    if !data.is_empty() {
        f.data[f.pos..end].copy_from_slice(data);
    }
    f.pos = end;
    f.dirty = true;
    put_handle(h, WinHandle::File(f));
    Some(data.len())
}

/// `fseek`: `whence` 0 = SET, 1 = CUR, 2 = END. Returns the new position.
pub(crate) fn crt_seek(h: u64, off: i64, whence: u32) -> Option<u64> {
    let handle = take_handle(h)?;
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        return None;
    };
    let base = match whence {
        0 => 0i64,
        1 => f.pos as i64,
        2 => f.data.len() as i64,
        _ => {
            put_handle(h, WinHandle::File(f));
            return None;
        }
    };
    let Some(target) = base.checked_add(off) else {
        put_handle(h, WinHandle::File(f));
        return None;
    };
    if target < 0 || target as usize > MAX_WIN_FILE_SIZE {
        put_handle(h, WinHandle::File(f));
        return None;
    }
    f.pos = target as usize;
    put_handle(h, WinHandle::File(f));
    Some(target as u64)
}

/// `ftell`: current stream position.
pub(crate) fn crt_tell(h: u64) -> Option<u64> {
    if h <= 2 {
        return Some(0);
    }
    with_handle(h, |w| match w {
        WinHandle::File(f) => Some(f.pos as u64),
        _ => None,
    })
    .flatten()
}

/// `fflush`: persists a dirty file back to FAT32.
pub(crate) fn crt_flush(h: u64) -> bool {
    if h <= 2 {
        return true;
    }
    let Some(handle) = take_handle(h) else {
        return false;
    };
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        return false;
    };
    let ok = flush_file(&mut f).is_ok();
    put_handle(h, WinHandle::File(f));
    ok
}

/// `fclose`: flushes and releases the handle.
pub(crate) fn crt_close(h: u64) -> bool {
    close_handle(h) != 0
}

// --- wide-string file API helpers used by `src/win32/extras.rs` -----------------

pub(super) fn to_fs_path_pub(raw: &str, cwd: &str) -> Result<String, u32> {
    to_fs_path(raw, cwd)
}

pub(super) fn path_w(addr: u64) -> Result<String, u32> {
    resolve_w(addr)
}

pub(super) fn get_file_attributes_w(path_addr: u64) -> u64 {
    let fs_path = match resolve_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return INVALID_FILE_ATTRIBUTES as u64;
        }
    };
    match program::metadata(&fs_path) {
        Ok(e) => {
            api::set_last_error(0);
            if e.is_dir {
                FILE_ATTRIBUTE_DIRECTORY as u64
            } else {
                FILE_ATTRIBUTE_ARCHIVE as u64
            }
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            INVALID_FILE_ATTRIBUTES as u64
        }
    }
}

pub(super) fn get_file_attributes_ex_w(path_addr: u64, level: u32, out: u64) -> u64 {
    let fs_path = match resolve_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let meta = match program::metadata(&fs_path) {
        Ok(e) => e,
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            return 0;
        }
    };
    let attrs = if meta.is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE };
    let ft = meta
        .mtime
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000);
    if level == 1 {
        // GetFileAttributesExW -> WIN32_FILE_ATTRIBUTE_DATA (36 bytes)
        let mut b = [0u8; 36];
        b[0..4].copy_from_slice(&attrs.to_le_bytes());
        b[4..12].copy_from_slice(&ft.to_le_bytes());
        b[12..20].copy_from_slice(&ft.to_le_bytes());
        b[20..28].copy_from_slice(&ft.to_le_bytes());
        let size = if meta.is_dir { 0u64 } else { meta.size as u64 };
        b[28..32].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
        b[32..36].copy_from_slice(&((size & 0xFFFF_FFFF) as u32).to_le_bytes());
        if !api::wr_bytes(out, &b) {
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    } else {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&attrs.to_le_bytes());
        let size = if meta.is_dir { 0u64 } else { meta.size as u64 };
        b[4..8].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
        b[8..12].copy_from_slice(&((size & 0xFFFF_FFFF) as u32).to_le_bytes());
        b[12..20].copy_from_slice(&ft.to_le_bytes());
        b[20..28].copy_from_slice(&ft.to_le_bytes());
        b[28..36.min(32)].copy_from_slice(&ft.to_le_bytes()[..4.min(4)]);
        if !api::wr_bytes(out, &b) {
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    api::set_last_error(0);
    1
}

pub(super) fn delete_file_w(path_addr: u64) -> u64 {
    let fs_path = match resolve_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    if fs_path == "/" || program::metadata(&fs_path).map(|e| e.is_dir).unwrap_or(false) {
        api::set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    match program::delete_file(&fs_path) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

pub(super) fn create_directory_w(path_addr: u64) -> u64 {
    let fs_path = match resolve_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    match program::mkdir(&fs_path) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(if e == "already exists" {
                ERROR_ALREADY_EXISTS
            } else {
                map_fs_error(e)
            });
            0
        }
    }
}

pub(super) fn remove_directory_w(path_addr: u64) -> u64 {
    let fs_path = match resolve_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    match program::rmdir(&fs_path) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

pub(super) fn move_file_ex_w(from_addr: u64, to_addr: u64, flags: u32) -> u64 {
    let from = match resolve_w(from_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let to = match resolve_w(to_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    if flags & 1 != 0 && program::metadata(&to).is_ok() {
        api::set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    match program::rename(&from, &to) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

pub(super) fn copy_file_w(from_addr: u64, to_addr: u64) -> u64 {
    let from = match resolve_w(from_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let to = match resolve_w(to_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let data = match program::read_file(&from) {
        Ok(d) => d,
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            return 0;
        }
    };
    match program::write_file(&to, &data) {
        Ok(()) => {
            api::set_last_error(0);
            1
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

pub(super) fn find_first_file_w(path_addr: u64, out_addr: u64) -> u64 {
    let raw = match read_path_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return INVALID_HANDLE_VALUE;
        }
    };
    let cwd = task::win_cwd_current();
    let fs_path = match to_fs_path(&raw, &cwd) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return INVALID_HANDLE_VALUE;
        }
    };
    find_first_common(&fs_path, out_addr)
}

fn find_first_common(fs_path: &str, out_addr: u64) -> u64 {
    let (dir, pattern) = resolve_find(fs_path);
    let entries = match program::list_dir(&dir) {
        Ok(e) => e,
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            return INVALID_HANDLE_VALUE;
        }
    };
    let matches: Vec<FatEntry> = entries
        .into_iter()
        .filter(|e| wildcard_match(&pattern, &e.name))
        .collect();
    if matches.is_empty() {
        api::set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    if !write_find_data(out_addr, &matches[0]) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    match insert_handle(WinHandle::Find(FindState { entries: matches, index: 1 })) {
        Some(h) => {
            api::set_last_error(0);
            h
        }
        None => {
            api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            INVALID_HANDLE_VALUE
        }
    }
}

pub(super) fn get_current_directory_w(len: u64, buf: u64) -> u64 {
    let cwd = task::win_cwd_current();
    let need = cwd.chars().count() + 1;
    if buf == 0 || (len as usize) < need {
        api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return need as u64;
    }
    if !api::wr_wide(buf, len as usize, &cwd) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    api::set_last_error(0);
    (need - 1) as u64
}

pub(super) fn set_current_directory_w(path_addr: u64) -> u64 {
    let fs_path = match resolve_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    match program::metadata(&fs_path) {
        Ok(e) if e.is_dir => {
            let cwd = fs_to_win(&fs_path);
            task::set_win_cwd_current(&cwd);
            api::set_last_error(0);
            1
        }
        Ok(_) => {
            api::set_last_error(ERROR_DIRECTORY);
            0
        }
        Err(e) => {
            api::set_last_error(map_fs_error(e));
            0
        }
    }
}

pub(super) fn get_full_path_name_w(path_addr: u64, len: u64, out: u64, file_part_out: u64) -> u64 {
    let raw = match read_path_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let cwd = task::win_cwd_current();
    let fs_path = match to_fs_path(&raw, &cwd) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let win = fs_to_win(&fs_path);
    let need = win.chars().count() + 1;
    if out == 0 || (len as usize) < need {
        return need as u64;
    }
    if !api::wr_wide(out, len as usize, &win) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if file_part_out != 0 {
        let chars: Vec<char> = win.chars().collect();
        let mut idx = 0;
        for (i, c) in chars.iter().enumerate() {
            if *c == '\\' || *c == '/' {
                idx = i + 1;
            }
        }
        let _ = api::wr_u32(file_part_out, 0);
        // lpFilePart receives a pointer into lpBuffer
        let units: usize = chars[..idx].iter().map(|c| c.len_utf16()).sum();
        let ptr = out + (units as u64) * 2;
        let mut b = [0u8; 8];
        b.copy_from_slice(&ptr.to_le_bytes());
        api::wr_bytes(file_part_out, &b[..8.min(4)]);
        api::wr_bytes(file_part_out, &b[..4]);
    }
    api::set_last_error(0);
    (need - 1) as u64
}

pub(super) fn get_long_path_name_w(path_addr: u64, out: u64, len: u64) -> u64 {
    let raw = match read_path_w(path_addr) {
        Ok(p) => p,
        Err(e) => {
            api::set_last_error(e);
            return 0;
        }
    };
    let need = raw.chars().count() + 1;
    if out == 0 || (len as usize) < need {
        return need as u64;
    }
    api::wr_wide(out, len as usize, &raw);
    api::set_last_error(0);
    (need - 1) as u64
}

pub(super) fn get_final_path_name_by_handle_w(h: u64, out: u64, len: u64) -> u64 {
    let path = with_handle(h, |e| match e {
        WinHandle::File(f) => Some(f.path.clone()),
        _ => None,
    })
    .flatten();
    let Some(fs_path) = path else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let win = format!("\\\\?\\{}", fs_to_win(&fs_path));
    let need = win.chars().count() + 1;
    if out == 0 || (len as usize) < need {
        return need as u64;
    }
    api::wr_wide(out, len as usize, &win);
    (need - 1) as u64
}

pub(super) fn get_temp_path_w(len: u64, buf: u64) -> u64 {
    let tmp = String::from("C:\\TEMP\\");
    let need = tmp.chars().count() + 1;
    if buf == 0 || (len as usize) < need {
        return need as u64;
    }
    api::wr_wide(buf, len as usize, &tmp);
    (need - 1) as u64
}

pub(super) fn get_file_size_ex(h: u64, out: u64) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let WinHandle::File(f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let size = f.data.len() as u64;
    put_handle(h, WinHandle::File(f));
    if out != 0 && !api::wr_bytes(out, &size.to_le_bytes()) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    api::set_last_error(0);
    1
}

pub(super) fn set_file_pointer_ex(h: u64, dist: i64, out: u64, method: u32) -> u64 {
    let Some(handle) = take_handle(h) else {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let WinHandle::File(mut f) = handle else {
        put_handle(h, handle);
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let base = match method {
        0 => 0i64,
        1 => f.pos as i64,
        2 => f.data.len() as i64,
        _ => {
            put_handle(h, WinHandle::File(f));
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    let target = base.saturating_add(dist);
    if target < 0 {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_NEGATIVE_SEEK);
        return 0;
    }
    if target as usize > MAX_WIN_FILE_SIZE {
        put_handle(h, WinHandle::File(f));
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    f.pos = target as usize;
    put_handle(h, WinHandle::File(f));
    if out != 0 {
        api::wr_bytes(out, &(target as u64).to_le_bytes());
    }
    api::set_last_error(0);
    1
}

pub(super) fn set_file_time_handle(h: u64, _creation: i64, _access: i64, _write: i64) -> u64 {
    if !handle_exists(h) {
        api::set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    api::set_last_error(0);
    1
}

pub(super) fn disk_free_space_ex_w(dir_addr: u64, avail: u64, total: u64, free: u64) -> u64 {
    if dir_addr != 0 && resolve_w(dir_addr).is_err() {
        api::set_last_error(ERROR_PATH_NOT_FOUND);
        return 0;
    }
    let total_bytes: u64 = 64 * 1024 * 1024;
    let free_bytes: u64 = 48 * 1024 * 1024;
    if avail != 0 {
        api::wr_bytes(avail, &free_bytes.to_le_bytes());
    }
    if total != 0 {
        api::wr_bytes(total, &total_bytes.to_le_bytes());
    }
    if free != 0 {
        api::wr_bytes(free, &free_bytes.to_le_bytes());
    }
    api::set_last_error(0);
    1
}

pub(super) fn read_file_handle_pub(h: u64, buf: u64, len: u64, got: u64) -> u64 {
    read_file_handle(h, buf, len, got)
}

pub(super) fn write_file_handle_pub(h: u64, buf: u64, len: u64, wrote: u64) -> u64 {
    write_file_handle(h, buf, len, wrote)
}

pub(super) fn close_handle_pub(h: u64) -> u64 {
    close_handle(h)
}
