//! `kernel32.dll` stub table.
//!
//! Every stub is a tiny x86_64 trampoline inside one shared RX page:
//!
//! ```text
//! mov r10, rcx            ; Windows arg0 -> syscall arg slot (rcx is clobbered)
//! mov eax, SYS_WIN32_BASE + <id>
//! syscall
//! ret
//! ```
//!
//! The kernel syscall layer decodes the id and reads the remaining Microsoft x64
//! argument registers (`rdx`, `r8`, `r9`) straight from the saved frame, implements
//! the call against the current task and writes the result back into `rax`.
//!
//! Each stub lives in its own 64-byte slot at `WIN32_STUB_BASE + index * STUB_SLOT`.

pub const WIN32_STUB_BASE: u64 = 0x0000_0000_6E00_0000;
pub const STUB_SLOT: usize = 64;
pub const TRAMPOLINE_LEN: usize = 11;
/// Stubs per 4 KiB RX page.
pub const STUB_SLOTS_PER_PAGE: usize = 64;

/// Stable ids matching `crate::win32::api::dispatch`.
pub mod id {
    pub const EXIT_PROCESS: u32 = 0;
    pub const GET_STD_HANDLE: u32 = 1;
    pub const GET_LAST_ERROR: u32 = 2;
    pub const SET_LAST_ERROR: u32 = 3;
    pub const GET_CURRENT_PROCESS_ID: u32 = 4;
    pub const GET_CURRENT_PROCESS: u32 = 5;
    pub const GET_CURRENT_THREAD_ID: u32 = 6;
    pub const GET_CURRENT_THREAD: u32 = 7;
    pub const GET_MODULE_HANDLE_A: u32 = 8;
    pub const GET_MODULE_HANDLE_W: u32 = 9;
    pub const GET_TICK_COUNT: u32 = 10;
    pub const GET_TICK_COUNT64: u32 = 11;
    pub const QUERY_PERFORMANCE_COUNTER: u32 = 12;
    pub const QUERY_PERFORMANCE_FREQUENCY: u32 = 13;
    pub const WRITE_FILE: u32 = 14;
    pub const READ_FILE: u32 = 15;
    pub const GET_FILE_TYPE: u32 = 16;
    pub const SET_HANDLE_COUNT: u32 = 17;
    pub const WRITE_CONSOLE_A: u32 = 18;
    pub const GET_CONSOLE_MODE: u32 = 19;
    pub const SET_CONSOLE_MODE: u32 = 20;
    pub const GET_COMMAND_LINE_A: u32 = 21;
    pub const GET_COMMAND_LINE_W: u32 = 22;
    pub const GET_MODULE_FILE_NAME_A: u32 = 23;
    pub const GET_STARTUP_INFO_A: u32 = 24;
    pub const GET_ENVIRONMENT_VARIABLE_A: u32 = 25;
    pub const GET_PROCESS_HEAP: u32 = 26;
    pub const HEAP_ALLOC: u32 = 27;
    pub const HEAP_FREE: u32 = 28;
    pub const HEAP_REALLOC: u32 = 29;
    pub const VIRTUAL_ALLOC: u32 = 30;
    pub const VIRTUAL_FREE: u32 = 31;
    pub const VIRTUAL_PROTECT: u32 = 32;
    pub const GET_SYSTEM_TIME_AS_FILE_TIME: u32 = 33;
    pub const SLEEP: u32 = 34;
    pub const LSTR_LEN_A: u32 = 35;
    pub const LSTR_CPY_A: u32 = 36;
    pub const LSTR_CAT_A: u32 = 37;
    pub const GET_ACP: u32 = 38;
    pub const GET_VERSION: u32 = 39;
    pub const IS_PROCESSOR_FEATURE_PRESENT: u32 = 40;
    pub const GET_SYSTEM_INFO: u32 = 41;
    pub const GLOBAL_MEMORY_STATUS_EX: u32 = 42;
    pub const UNHANDLED_EXCEPTION_FILTER: u32 = 43;
    pub const SET_UNHANDLED_EXCEPTION_FILTER: u32 = 44;
    pub const TERMINATE_PROCESS: u32 = 45;
    pub const CLOSE_HANDLE: u32 = 46;
    pub const CREATE_THREAD: u32 = 47;
    pub const LOAD_LIBRARY_A: u32 = 48;
    pub const GET_PROC_ADDRESS: u32 = 49;
    pub const CREATE_FILE_A: u32 = 50;
    pub const CREATE_FILE_W: u32 = 51;
    pub const SET_FILE_POINTER: u32 = 52;
    pub const GET_FILE_SIZE: u32 = 53;
    pub const SET_END_OF_FILE: u32 = 54;
    pub const FLUSH_FILE_BUFFERS: u32 = 55;
    pub const DELETE_FILE_A: u32 = 56;
    pub const CREATE_DIRECTORY_A: u32 = 57;
    pub const REMOVE_DIRECTORY_A: u32 = 58;
    pub const MOVE_FILE_A: u32 = 59;
    pub const GET_FILE_ATTRIBUTES_A: u32 = 60;
    pub const FIND_FIRST_FILE_A: u32 = 61;
    pub const FIND_NEXT_FILE_A: u32 = 62;
    pub const FIND_CLOSE: u32 = 63;
    pub const GET_CURRENT_DIRECTORY_A: u32 = 64;
    pub const SET_CURRENT_DIRECTORY_A: u32 = 65;
    pub const LOAD_LIBRARY_W: u32 = 66;
    pub const LOAD_LIBRARY_EX_A: u32 = 67;
    pub const FREE_LIBRARY: u32 = 68;
    /// Sentinel id for the `ret`-style gadget used to call window procedures
    /// from `DispatchMessageA`/`SendMessageA` (see `src/win32/gui.rs`).
    pub const DISPATCH_RET_GADGET: u32 = 0xFFFF_FFFE;
}

pub struct StubDef {
    pub dll: &'static str,
    pub name: &'static str,
    pub id: u32,
}

pub const STUBS: &[StubDef] = &[
    StubDef { dll: "kernel32.dll", name: "ExitProcess", id: id::EXIT_PROCESS },
    StubDef { dll: "kernel32.dll", name: "GetStdHandle", id: id::GET_STD_HANDLE },
    StubDef { dll: "kernel32.dll", name: "GetLastError", id: id::GET_LAST_ERROR },
    StubDef { dll: "kernel32.dll", name: "SetLastError", id: id::SET_LAST_ERROR },
    StubDef { dll: "kernel32.dll", name: "GetCurrentProcessId", id: id::GET_CURRENT_PROCESS_ID },
    StubDef { dll: "kernel32.dll", name: "GetCurrentProcess", id: id::GET_CURRENT_PROCESS },
    StubDef { dll: "kernel32.dll", name: "GetCurrentThreadId", id: id::GET_CURRENT_THREAD_ID },
    StubDef { dll: "kernel32.dll", name: "GetCurrentThread", id: id::GET_CURRENT_THREAD },
    StubDef { dll: "kernel32.dll", name: "GetModuleHandleA", id: id::GET_MODULE_HANDLE_A },
    StubDef { dll: "kernel32.dll", name: "GetModuleHandleW", id: id::GET_MODULE_HANDLE_W },
    StubDef { dll: "kernel32.dll", name: "GetTickCount", id: id::GET_TICK_COUNT },
    StubDef { dll: "kernel32.dll", name: "GetTickCount64", id: id::GET_TICK_COUNT64 },
    StubDef { dll: "kernel32.dll", name: "QueryPerformanceCounter", id: id::QUERY_PERFORMANCE_COUNTER },
    StubDef { dll: "kernel32.dll", name: "QueryPerformanceFrequency", id: id::QUERY_PERFORMANCE_FREQUENCY },
    StubDef { dll: "kernel32.dll", name: "WriteFile", id: id::WRITE_FILE },
    StubDef { dll: "kernel32.dll", name: "ReadFile", id: id::READ_FILE },
    StubDef { dll: "kernel32.dll", name: "GetFileType", id: id::GET_FILE_TYPE },
    StubDef { dll: "kernel32.dll", name: "SetHandleCount", id: id::SET_HANDLE_COUNT },
    StubDef { dll: "kernel32.dll", name: "WriteConsoleA", id: id::WRITE_CONSOLE_A },
    StubDef { dll: "kernel32.dll", name: "GetConsoleMode", id: id::GET_CONSOLE_MODE },
    StubDef { dll: "kernel32.dll", name: "SetConsoleMode", id: id::SET_CONSOLE_MODE },
    StubDef { dll: "kernel32.dll", name: "GetCommandLineA", id: id::GET_COMMAND_LINE_A },
    StubDef { dll: "kernel32.dll", name: "GetCommandLineW", id: id::GET_COMMAND_LINE_W },
    StubDef { dll: "kernel32.dll", name: "GetModuleFileNameA", id: id::GET_MODULE_FILE_NAME_A },
    StubDef { dll: "kernel32.dll", name: "GetStartupInfoA", id: id::GET_STARTUP_INFO_A },
    StubDef { dll: "kernel32.dll", name: "GetEnvironmentVariableA", id: id::GET_ENVIRONMENT_VARIABLE_A },
    StubDef { dll: "kernel32.dll", name: "GetProcessHeap", id: id::GET_PROCESS_HEAP },
    StubDef { dll: "kernel32.dll", name: "HeapAlloc", id: id::HEAP_ALLOC },
    StubDef { dll: "kernel32.dll", name: "HeapFree", id: id::HEAP_FREE },
    StubDef { dll: "kernel32.dll", name: "HeapReAlloc", id: id::HEAP_REALLOC },
    StubDef { dll: "kernel32.dll", name: "VirtualAlloc", id: id::VIRTUAL_ALLOC },
    StubDef { dll: "kernel32.dll", name: "VirtualFree", id: id::VIRTUAL_FREE },
    StubDef { dll: "kernel32.dll", name: "VirtualProtect", id: id::VIRTUAL_PROTECT },
    StubDef { dll: "kernel32.dll", name: "GetSystemTimeAsFileTime", id: id::GET_SYSTEM_TIME_AS_FILE_TIME },
    StubDef { dll: "kernel32.dll", name: "Sleep", id: id::SLEEP },
    StubDef { dll: "kernel32.dll", name: "lstrlenA", id: id::LSTR_LEN_A },
    StubDef { dll: "kernel32.dll", name: "lstrcpyA", id: id::LSTR_CPY_A },
    StubDef { dll: "kernel32.dll", name: "lstrcatA", id: id::LSTR_CAT_A },
    StubDef { dll: "kernel32.dll", name: "GetACP", id: id::GET_ACP },
    StubDef { dll: "kernel32.dll", name: "GetVersion", id: id::GET_VERSION },
    StubDef { dll: "kernel32.dll", name: "IsProcessorFeaturePresent", id: id::IS_PROCESSOR_FEATURE_PRESENT },
    StubDef { dll: "kernel32.dll", name: "GetSystemInfo", id: id::GET_SYSTEM_INFO },
    StubDef { dll: "kernel32.dll", name: "GlobalMemoryStatusEx", id: id::GLOBAL_MEMORY_STATUS_EX },
    StubDef { dll: "kernel32.dll", name: "UnhandledExceptionFilter", id: id::UNHANDLED_EXCEPTION_FILTER },
    StubDef { dll: "kernel32.dll", name: "SetUnhandledExceptionFilter", id: id::SET_UNHANDLED_EXCEPTION_FILTER },
    StubDef { dll: "kernel32.dll", name: "TerminateProcess", id: id::TERMINATE_PROCESS },
    StubDef { dll: "kernel32.dll", name: "CloseHandle", id: id::CLOSE_HANDLE },
    StubDef { dll: "kernel32.dll", name: "CreateThread", id: id::CREATE_THREAD },
    StubDef { dll: "kernel32.dll", name: "LoadLibraryA", id: id::LOAD_LIBRARY_A },
    StubDef { dll: "kernel32.dll", name: "LoadLibraryW", id: id::LOAD_LIBRARY_W },
    StubDef { dll: "kernel32.dll", name: "LoadLibraryExA", id: id::LOAD_LIBRARY_EX_A },
    StubDef { dll: "kernel32.dll", name: "FreeLibrary", id: id::FREE_LIBRARY },
    StubDef { dll: "kernel32.dll", name: "GetProcAddress", id: id::GET_PROC_ADDRESS },
    StubDef { dll: "kernel32.dll", name: "CreateFileA", id: id::CREATE_FILE_A },
    StubDef { dll: "kernel32.dll", name: "CreateFileW", id: id::CREATE_FILE_W },
    StubDef { dll: "kernel32.dll", name: "SetFilePointer", id: id::SET_FILE_POINTER },
    StubDef { dll: "kernel32.dll", name: "GetFileSize", id: id::GET_FILE_SIZE },
    StubDef { dll: "kernel32.dll", name: "SetEndOfFile", id: id::SET_END_OF_FILE },
    StubDef { dll: "kernel32.dll", name: "FlushFileBuffers", id: id::FLUSH_FILE_BUFFERS },
    StubDef { dll: "kernel32.dll", name: "DeleteFileA", id: id::DELETE_FILE_A },
    StubDef { dll: "kernel32.dll", name: "CreateDirectoryA", id: id::CREATE_DIRECTORY_A },
    StubDef { dll: "kernel32.dll", name: "RemoveDirectoryA", id: id::REMOVE_DIRECTORY_A },
    StubDef { dll: "kernel32.dll", name: "MoveFileA", id: id::MOVE_FILE_A },
    StubDef { dll: "kernel32.dll", name: "GetFileAttributesA", id: id::GET_FILE_ATTRIBUTES_A },
    StubDef { dll: "kernel32.dll", name: "FindFirstFileA", id: id::FIND_FIRST_FILE_A },
    StubDef { dll: "kernel32.dll", name: "FindNextFileA", id: id::FIND_NEXT_FILE_A },
    StubDef { dll: "kernel32.dll", name: "FindClose", id: id::FIND_CLOSE },
    StubDef { dll: "kernel32.dll", name: "GetCurrentDirectoryA", id: id::GET_CURRENT_DIRECTORY_A },
    StubDef { dll: "kernel32.dll", name: "SetCurrentDirectoryA", id: id::SET_CURRENT_DIRECTORY_A },
];

/// Writes the trampoline for stub `id` into `out` and returns its length.
pub fn write_trampoline(id: u32, out: &mut [u8]) -> usize {
    let mut code = [0u8; TRAMPOLINE_LEN];
    if id == id::DISPATCH_RET_GADGET {
        // add rsp, 0x28; ret — restores the caller frame after a redirected
        // window-procedure call returns to user mode.
        code[..5].copy_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let n = 5.min(out.len());
        out[..n].copy_from_slice(&code[..n]);
        return n;
    }
    // mov r10, rcx
    code[0] = 0x4C;
    code[1] = 0x8B;
    code[2] = 0xD1;
    // mov eax, SYS_WIN32_BASE + id
    code[3] = 0xB8;
    code[4..8].copy_from_slice(&(crate::syscall::SYS_WIN32_BASE + id as u64).to_le_bytes()[..4]);
    // syscall; ret
    code[8] = 0x0F;
    code[9] = 0x05;
    code[10] = 0xC3;
    let n = TRAMPOLINE_LEN.min(out.len());
    out[..n].copy_from_slice(&code[..n]);
    n
}

/// Base of the `advapi32.dll` registry stub pages (after the two kernel32 pages).
pub const ADVAPI_STUB_BASE: u64 = WIN32_STUB_BASE + 0x2000;
/// Base of the `user32.dll` GUI stub page.
pub const USER32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x3000;
/// Base of the `gdi32.dll` drawing stub page.
pub const GDI32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x4000;

/// User-mode address of the `add rsp, 0x28; ret` gadget (last user32 stub slot).
pub const DISPATCH_RET_GADGET: u64 = USER32_STUB_BASE
    + ((crate::win32::gui::USER32_STUBS.len() - 1) / STUB_SLOTS_PER_PAGE) as u64 * 0x1000
    + ((crate::win32::gui::USER32_STUBS.len() - 1) % STUB_SLOTS_PER_PAGE) as u64 * STUB_SLOT as u64;

fn lookup_in(defs: &[StubDef], base: u64, dll: &str, name: &str) -> Option<u64> {
    defs.iter().enumerate().find_map(|(i, s)| {
        if s.dll.eq_ignore_ascii_case(dll) && s.name == name {
            let page = (i / STUB_SLOTS_PER_PAGE) as u64;
            let slot = (i % STUB_SLOTS_PER_PAGE) as u64;
            Some(base + page * 0x1000 + slot * STUB_SLOT as u64)
        } else {
            None
        }
    })
}

/// Returns the virtual address for stub `name` inside `dll` (case-insensitive DLL
/// match). `kernel32.dll` stubs live on the first stub page, `advapi32.dll` stubs on
/// the second.
pub fn lookup(dll: &str, name: &str) -> Option<u64> {
    lookup_in(STUBS, WIN32_STUB_BASE, dll, name)
        .or_else(|| lookup_in(crate::win32::registry::ADVAPI_STUBS, ADVAPI_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::gui::USER32_STUBS, USER32_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::gui::GDI32_STUBS, GDI32_STUB_BASE, dll, name))
}

/// Looks up a function by name across every stub table (`GetProcAddress` fallback).
pub fn lookup_name(name: &str) -> Option<u64> {
    ["kernel32.dll", "advapi32.dll", "user32.dll", "gdi32.dll"]
        .into_iter()
        .find_map(|dll| lookup(dll, name))
}
