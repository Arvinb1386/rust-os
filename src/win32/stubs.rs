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
    pub const LSTR_LEN_W: u32 = 121;
    pub const LSTR_CPY_W: u32 = 122;
    pub const LSTR_CMP_W: u32 = 123;
    pub const LSTR_CAT_W: u32 = 124;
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
    // --- threads ---
    pub const RESUME_THREAD: u32 = 69;
    pub const SUSPEND_THREAD: u32 = 70;
    pub const EXIT_THREAD: u32 = 71;
    pub const GET_EXIT_CODE_THREAD: u32 = 72;
    pub const TERMINATE_THREAD: u32 = 73;
    pub const WAIT_FOR_SINGLE_OBJECT: u32 = 74;
    pub const WAIT_FOR_MULTIPLE_OBJECTS: u32 = 75;
    pub const SWITCH_TO_THREAD: u32 = 76;
    pub const GET_THREAD_CONTEXT: u32 = 77;
    // --- TLS / FLS ---
    pub const TLS_ALLOC: u32 = 78;
    pub const TLS_FREE: u32 = 79;
    pub const TLS_GET_VALUE: u32 = 80;
    pub const TLS_SET_VALUE: u32 = 81;
    pub const FLS_ALLOC: u32 = 82;
    pub const FLS_FREE: u32 = 83;
    pub const FLS_GET_VALUE: u32 = 84;
    pub const FLS_SET_VALUE: u32 = 85;
    // --- synchronization ---
    pub const INITIALIZE_CRITICAL_SECTION: u32 = 86;
    pub const INITIALIZE_CRITICAL_SECTION_AND_SPIN_COUNT: u32 = 87;
    pub const INITIALIZE_CRITICAL_SECTION_EX: u32 = 88;
    pub const ENTER_CRITICAL_SECTION: u32 = 89;
    pub const TRY_ENTER_CRITICAL_SECTION: u32 = 90;
    pub const LEAVE_CRITICAL_SECTION: u32 = 91;
    pub const DELETE_CRITICAL_SECTION: u32 = 92;
    pub const CREATE_EVENT_A: u32 = 93;
    pub const CREATE_EVENT_W: u32 = 94;
    pub const SET_EVENT: u32 = 95;
    pub const RESET_EVENT: u32 = 96;
    pub const INITIALIZE_CONDITION_VARIABLE: u32 = 97;
    pub const SLEEP_CONDITION_VARIABLE_CS: u32 = 98;
    pub const WAKE_CONDITION_VARIABLE: u32 = 99;
    pub const WAKE_ALL_CONDITION_VARIABLE: u32 = 100;
    pub const INTERLOCKED_INCREMENT: u32 = 101;
    pub const INTERLOCKED_DECREMENT: u32 = 102;
    pub const INTERLOCKED_EXCHANGE: u32 = 103;
    pub const INTERLOCKED_COMPARE_EXCHANGE: u32 = 104;
    pub const INTERLOCKED_EXCHANGE_ADD: u32 = 105;
    pub const INTERLOCKED_INCREMENT64: u32 = 106;
    pub const INTERLOCKED_DECREMENT64: u32 = 107;
    pub const INTERLOCKED_EXCHANGE64: u32 = 108;
    pub const INTERLOCKED_COMPARE_EXCHANGE64: u32 = 109;
    // --- SEH / unwind ---
    pub const RTL_CAPTURE_CONTEXT: u32 = 110;
    pub const RTL_LOOKUP_FUNCTION_ENTRY: u32 = 111;
    pub const RTL_VIRTUAL_UNWIND: u32 = 112;
    pub const RTL_ADD_FUNCTION_TABLE: u32 = 113;
    pub const RTL_DELETE_FUNCTION_TABLE: u32 = 114;
    pub const RTL_UNWIND_EX: u32 = 115;
    pub const RTL_PC_TO_FILE_HEADER: u32 = 116;
    pub const ADD_VECTORED_EXCEPTION_HANDLER: u32 = 117;
    pub const REMOVE_VECTORED_EXCEPTION_HANDLER: u32 = 118;
    pub const GET_EXIT_CODE_PROCESS: u32 = 119;
    pub const LOCAL_FREE: u32 = 120;
    pub const RAISE_EXCEPTION: u32 = 130;
    pub const C_SPECIFIC_HANDLER: u32 = 131;
    pub const RAISE_FAIL_FAST_EXCEPTION: u32 = 132;
    /// Internal: resumes the SEH dispatcher with the handler result in `r10`.
    pub const SEH_STEP: u32 = 133;
    /// Sentinel id for the `ret`-style gadget used to call window procedures
    /// from `DispatchMessageA`/`SendMessageA` (see `src/win32/gui.rs`).
    pub const DISPATCH_RET_GADGET: u32 = 0xFFFF_FFFE;
    /// Sentinel id for the thread return trampoline (`mov r10, rax; mov eax,
    /// EXIT_THREAD; syscall; ret`): a thread routine returning into it exits the
    /// thread with its `eax` result. Must be the last kernel32 stub entry.
    pub const THREAD_RETURN_TRAMPOLINE: u32 = 0xFFFF_FFFD;
    /// Sentinel id for the CRT callback-return trampoline (`mov r10, rax; mov
    /// eax, CALLBACK_STEP; syscall; ret`): user comparators called from qsort /
    /// bsearch return into it with their result in `eax`.
    pub const CALLBACK_RET_TRAMPOLINE: u32 = 0xFFFF_FFFC;
    /// Sentinel id for the SEH handler-return trampoline (`mov r10, rax; mov
    /// eax, SEH_STEP; syscall; ret`): exception handlers / filters / vectored
    /// handlers invoked by the kernel dispatcher return into it.
    pub const SEH_RET_TRAMPOLINE: u32 = 0xFFFF_FFFB;
    /// Sentinel id for the `CreateWindowEx` message-return trampoline (`mov r10,
    /// rax; mov eax, CREATE_STEP; syscall; ret`): the created window's procedure
    /// returns into it while the kernel feeds WM_NCCREATE then WM_CREATE.
    pub const CREATE_RET_TRAMPOLINE: u32 = 0xFFFF_FFFA;
}

use alloc::vec::Vec;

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
    StubDef { dll: "kernel32.dll", name: "lstrlenW", id: id::LSTR_LEN_W },
    StubDef { dll: "kernel32.dll", name: "lstrcpyW", id: id::LSTR_CPY_W },
    StubDef { dll: "kernel32.dll", name: "lstrcmpW", id: id::LSTR_CMP_W },
    StubDef { dll: "kernel32.dll", name: "lstrcatW", id: id::LSTR_CAT_W },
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
    // --- threads ---
    StubDef { dll: "kernel32.dll", name: "ResumeThread", id: id::RESUME_THREAD },
    StubDef { dll: "kernel32.dll", name: "SuspendThread", id: id::SUSPEND_THREAD },
    StubDef { dll: "kernel32.dll", name: "ExitThread", id: id::EXIT_THREAD },
    StubDef { dll: "kernel32.dll", name: "GetExitCodeThread", id: id::GET_EXIT_CODE_THREAD },
    StubDef { dll: "kernel32.dll", name: "TerminateThread", id: id::TERMINATE_THREAD },
    StubDef { dll: "kernel32.dll", name: "WaitForSingleObject", id: id::WAIT_FOR_SINGLE_OBJECT },
    StubDef { dll: "kernel32.dll", name: "WaitForMultipleObjects", id: id::WAIT_FOR_MULTIPLE_OBJECTS },
    StubDef { dll: "kernel32.dll", name: "SwitchToThread", id: id::SWITCH_TO_THREAD },
    StubDef { dll: "kernel32.dll", name: "GetThreadContext", id: id::GET_THREAD_CONTEXT },
    // --- TLS / FLS ---
    StubDef { dll: "kernel32.dll", name: "TlsAlloc", id: id::TLS_ALLOC },
    StubDef { dll: "kernel32.dll", name: "TlsFree", id: id::TLS_FREE },
    StubDef { dll: "kernel32.dll", name: "TlsGetValue", id: id::TLS_GET_VALUE },
    StubDef { dll: "kernel32.dll", name: "TlsSetValue", id: id::TLS_SET_VALUE },
    StubDef { dll: "kernel32.dll", name: "FlsAlloc", id: id::FLS_ALLOC },
    StubDef { dll: "kernel32.dll", name: "FlsFree", id: id::FLS_FREE },
    StubDef { dll: "kernel32.dll", name: "FlsGetValue", id: id::FLS_GET_VALUE },
    StubDef { dll: "kernel32.dll", name: "FlsSetValue", id: id::FLS_SET_VALUE },
    // --- synchronization ---
    StubDef { dll: "kernel32.dll", name: "InitializeCriticalSection", id: id::INITIALIZE_CRITICAL_SECTION },
    StubDef { dll: "kernel32.dll", name: "InitializeCriticalSectionAndSpinCount", id: id::INITIALIZE_CRITICAL_SECTION_AND_SPIN_COUNT },
    StubDef { dll: "kernel32.dll", name: "InitializeCriticalSectionEx", id: id::INITIALIZE_CRITICAL_SECTION_EX },
    StubDef { dll: "kernel32.dll", name: "EnterCriticalSection", id: id::ENTER_CRITICAL_SECTION },
    StubDef { dll: "kernel32.dll", name: "TryEnterCriticalSection", id: id::TRY_ENTER_CRITICAL_SECTION },
    StubDef { dll: "kernel32.dll", name: "LeaveCriticalSection", id: id::LEAVE_CRITICAL_SECTION },
    StubDef { dll: "kernel32.dll", name: "DeleteCriticalSection", id: id::DELETE_CRITICAL_SECTION },
    StubDef { dll: "kernel32.dll", name: "CreateEventA", id: id::CREATE_EVENT_A },
    StubDef { dll: "kernel32.dll", name: "CreateEventW", id: id::CREATE_EVENT_W },
    StubDef { dll: "kernel32.dll", name: "SetEvent", id: id::SET_EVENT },
    StubDef { dll: "kernel32.dll", name: "ResetEvent", id: id::RESET_EVENT },
    StubDef { dll: "kernel32.dll", name: "InitializeConditionVariable", id: id::INITIALIZE_CONDITION_VARIABLE },
    StubDef { dll: "kernel32.dll", name: "SleepConditionVariableCS", id: id::SLEEP_CONDITION_VARIABLE_CS },
    StubDef { dll: "kernel32.dll", name: "WakeConditionVariable", id: id::WAKE_CONDITION_VARIABLE },
    StubDef { dll: "kernel32.dll", name: "WakeAllConditionVariable", id: id::WAKE_ALL_CONDITION_VARIABLE },
    StubDef { dll: "kernel32.dll", name: "InterlockedIncrement", id: id::INTERLOCKED_INCREMENT },
    StubDef { dll: "kernel32.dll", name: "InterlockedDecrement", id: id::INTERLOCKED_DECREMENT },
    StubDef { dll: "kernel32.dll", name: "InterlockedExchange", id: id::INTERLOCKED_EXCHANGE },
    StubDef { dll: "kernel32.dll", name: "InterlockedCompareExchange", id: id::INTERLOCKED_COMPARE_EXCHANGE },
    StubDef { dll: "kernel32.dll", name: "InterlockedExchangeAdd", id: id::INTERLOCKED_EXCHANGE_ADD },
    StubDef { dll: "kernel32.dll", name: "InterlockedIncrement64", id: id::INTERLOCKED_INCREMENT64 },
    StubDef { dll: "kernel32.dll", name: "InterlockedDecrement64", id: id::INTERLOCKED_DECREMENT64 },
    StubDef { dll: "kernel32.dll", name: "InterlockedExchange64", id: id::INTERLOCKED_EXCHANGE64 },
    StubDef { dll: "kernel32.dll", name: "InterlockedCompareExchange64", id: id::INTERLOCKED_COMPARE_EXCHANGE64 },
    // --- SEH / unwind ---
    StubDef { dll: "kernel32.dll", name: "RtlCaptureContext", id: id::RTL_CAPTURE_CONTEXT },
    StubDef { dll: "kernel32.dll", name: "RtlLookupFunctionEntry", id: id::RTL_LOOKUP_FUNCTION_ENTRY },
    StubDef { dll: "kernel32.dll", name: "RtlVirtualUnwind", id: id::RTL_VIRTUAL_UNWIND },
    StubDef { dll: "kernel32.dll", name: "RtlAddFunctionTable", id: id::RTL_ADD_FUNCTION_TABLE },
    StubDef { dll: "kernel32.dll", name: "RtlDeleteFunctionTable", id: id::RTL_DELETE_FUNCTION_TABLE },
    StubDef { dll: "kernel32.dll", name: "RtlUnwindEx", id: id::RTL_UNWIND_EX },
    StubDef { dll: "kernel32.dll", name: "RtlPcToFileHeader", id: id::RTL_PC_TO_FILE_HEADER },
    StubDef { dll: "kernel32.dll", name: "AddVectoredExceptionHandler", id: id::ADD_VECTORED_EXCEPTION_HANDLER },
    StubDef { dll: "kernel32.dll", name: "RemoveVectoredExceptionHandler", id: id::REMOVE_VECTORED_EXCEPTION_HANDLER },
    StubDef { dll: "kernel32.dll", name: "GetExitCodeProcess", id: id::GET_EXIT_CODE_PROCESS },
    StubDef { dll: "kernel32.dll", name: "LocalFree", id: id::LOCAL_FREE },
    StubDef { dll: "kernel32.dll", name: "RaiseException", id: id::RAISE_EXCEPTION },
    StubDef { dll: "kernel32.dll", name: "__C_specific_handler", id: id::C_SPECIFIC_HANDLER },
    // Internal: thread return trampoline (consumes a slot, never looked up by name).
    StubDef { dll: "internal", name: "__thread_return", id: id::THREAD_RETURN_TRAMPOLINE },
    StubDef { dll: "internal", name: "__create_return", id: id::CREATE_RET_TRAMPOLINE },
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
    if id == id::THREAD_RETURN_TRAMPOLINE
        || id == id::CALLBACK_RET_TRAMPOLINE
        || id == id::SEH_RET_TRAMPOLINE
        || id == id::CREATE_RET_TRAMPOLINE
    {
        // mov r10, rax (the callee's return value becomes the first syscall arg)
        code[0] = 0x49;
        code[1] = 0x89;
        code[2] = 0xC2;
    } else {
        // mov r10, rcx
        code[0] = 0x4C;
        code[1] = 0x8B;
        code[2] = 0xD1;
    }
    let syscall_id = if id == id::THREAD_RETURN_TRAMPOLINE {
        id::EXIT_THREAD
    } else if id == id::CALLBACK_RET_TRAMPOLINE {
        crate::win32::crt::id::CALLBACK_STEP
    } else if id == id::SEH_RET_TRAMPOLINE {
        id::SEH_STEP
    } else if id == id::CREATE_RET_TRAMPOLINE {
        crate::win32::gui::uid::CREATE_STEP
    } else {
        id
    };
    // mov eax, SYS_WIN32_BASE + id
    code[3] = 0xB8;
    code[4..8].copy_from_slice(&(crate::syscall::SYS_WIN32_BASE + syscall_id as u64).to_le_bytes()[..4]);
    // syscall; ret
    code[8] = 0x0F;
    code[9] = 0x05;
    code[10] = 0xC3;
    let n = TRAMPOLINE_LEN.min(out.len());
    out[..n].copy_from_slice(&code[..n]);
    n
}

/// Compile-time guard: every stub table stays inside its 64 KiB (16-page) block.
const STUB_BLOCK_SLOTS: usize = 16 * STUB_SLOTS_PER_PAGE;
const _: () = assert!(STUBS.len() <= STUB_BLOCK_SLOTS);
const _: () = assert!(crate::win32::extras::EXTRA_STUBS.len() <= 8 * STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::extras::EXTRA_STUBS_2.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::registry::ADVAPI_STUBS.len() <= STUB_BLOCK_SLOTS);
const _: () = assert!(crate::win32::gui::USER32_STUBS.len() <= STUB_BLOCK_SLOTS);
const _: () = assert!(crate::win32::gui::GDI32_STUBS.len() <= STUB_BLOCK_SLOTS);
const _: () = assert!(crate::win32::crt::CRT_STUBS.len() <= 2 * STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::winsock::WINSOCK_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::com::OLE32_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::com::OLEAUT32_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::com::COMCTL32_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::com::SHELL32_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::crypto::BCRYPT_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::crypto::BCRYPT_PRIMITIVES_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::crypto::CRYPT32_STUBS.len() <= STUB_SLOTS_PER_PAGE);
const _: () = assert!(crate::win32::winhttp::WINHTTP_STUBS.len() <= STUB_SLOTS_PER_PAGE);

/// User address of the SEH handler-return trampoline (`SEH_RET_TRAMPOLINE`),
/// hosted in the advapi32 stub page as an internal entry.
pub fn seh_ret_trampoline() -> u64 {
    crate::win32::registry::ADVAPI_STUBS
        .iter()
        .enumerate()
        .find(|(_, s)| s.id == id::SEH_RET_TRAMPOLINE)
        .map(|(i, _)| {
            ADVAPI_STUB_BASE
                + (i / STUB_SLOTS_PER_PAGE) as u64 * 0x1000
                + (i % STUB_SLOTS_PER_PAGE) as u64 * STUB_SLOT as u64
        })
        .unwrap_or(0)
}

/// User address of the thread-return trampoline (see `THREAD_RETURN_TRAMPOLINE`).
pub fn thread_return_trampoline() -> u64 {
    STUBS
        .iter()
        .enumerate()
        .find(|(_, s)| s.id == id::THREAD_RETURN_TRAMPOLINE)
        .map(|(i, _)| {
            WIN32_STUB_BASE
                + (i / STUB_SLOTS_PER_PAGE) as u64 * 0x1000
                + (i % STUB_SLOTS_PER_PAGE) as u64 * STUB_SLOT as u64
        })
        .unwrap_or(0)
}

/// User address of the CreateWindowEx message-return trampoline (see
/// `CREATE_RET_TRAMPOLINE`).
pub fn create_ret_trampoline() -> u64 {
    STUBS
        .iter()
        .enumerate()
        .find(|(_, s)| s.id == id::CREATE_RET_TRAMPOLINE)
        .map(|(i, _)| {
            WIN32_STUB_BASE
                + (i / STUB_SLOTS_PER_PAGE) as u64 * 0x1000
                + (i % STUB_SLOTS_PER_PAGE) as u64 * STUB_SLOT as u64
        })
        .unwrap_or(0)
}

/// Base of the `advapi32.dll` registry stub pages (after the two kernel32 pages).
pub const ADVAPI_STUB_BASE: u64 = WIN32_STUB_BASE + 0x1_0000;
/// Base of the `user32.dll` GUI stub page.
pub const USER32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x2_0000;
/// Base of the `gdi32.dll` drawing stub page.
pub const GDI32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x3_0000;
/// Base of the `msvcrt.dll` C runtime stub pages (two pages).
pub const CRT_STUB_BASE: u64 = WIN32_STUB_BASE + 0x4_0000;
/// Base of the `ws2_32.dll` WinSock stub page (after the two CRT pages).
pub const WINSOCK_STUB_BASE: u64 = WIN32_STUB_BASE + 0x5_0000;
/// Base of the `ole32.dll` COM stub page.
pub const OLE32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x6_0000;
/// Base of the `oleaut32.dll` BSTR/VARIANT stub page.
pub const OLEAUT32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x7_0000;
/// Base of the `comctl32.dll` common-controls stub page.
pub const COMCTL32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x8_0000;
/// Base of the `shell32.dll` shell stub page.
pub const SHELL32_STUB_BASE: u64 = WIN32_STUB_BASE + 0x9_0000;
/// Base of the `bcrypt.dll` CNG stub page.
pub const BCRYPT_STUB_BASE: u64 = WIN32_STUB_BASE + 0xA_0000;
/// Base of the `bcryptprimitives.dll` stub page.
pub const BCRYPT_PRIMITIVES_STUB_BASE: u64 = WIN32_STUB_BASE + 0xB_0000;
/// Base of the `crypt32.dll` stub page.
pub const CRYPT32_STUB_BASE: u64 = WIN32_STUB_BASE + 0xC_0000;
/// Base of the `winhttp.dll` stub page.
pub const WINHTTP_STUB_BASE: u64 = WIN32_STUB_BASE + 0xD_0000;
/// Base of the extra Win32 DLL stub pages (`comdlg32`, `shlwapi`, `uxtheme`,
/// `version`, `dwmapi`, `imm32`, `dbghelp`, `msimg32`, `sensapi`, `wininet`,
/// `wintrust` and the additional entry points of the existing DLLs).
pub const EXTRA_STUB_BASE: u64 = WIN32_STUB_BASE + 0xE_0000;

/// User address of the CRT callback-return trampoline (see `CALLBACK_RET_TRAMPOLINE`).
pub fn callback_ret_trampoline() -> u64 {
    crate::win32::crt::CRT_STUBS
        .iter()
        .enumerate()
        .find(|(_, s)| s.id == id::CALLBACK_RET_TRAMPOLINE)
        .map(|(i, _)| {
            CRT_STUB_BASE
                + (i / STUB_SLOTS_PER_PAGE) as u64 * 0x1000
                + (i % STUB_SLOTS_PER_PAGE) as u64 * STUB_SLOT as u64
        })
        .unwrap_or(0)
}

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
        .or_else(|| lookup_in(crate::win32::crt::CRT_STUBS, CRT_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::winsock::WINSOCK_STUBS, WINSOCK_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::com::OLE32_STUBS, OLE32_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::com::OLEAUT32_STUBS, OLEAUT32_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::com::COMCTL32_STUBS, COMCTL32_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::com::SHELL32_STUBS, SHELL32_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::crypto::BCRYPT_STUBS, BCRYPT_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::crypto::BCRYPT_PRIMITIVES_STUBS, BCRYPT_PRIMITIVES_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::crypto::CRYPT32_STUBS, CRYPT32_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::winhttp::WINHTTP_STUBS, WINHTTP_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::extras::EXTRA_STUBS, EXTRA_STUB_BASE, dll, name))
        .or_else(|| lookup_in(crate::win32::extras::EXTRA_STUBS_2, EXTRA_STUB_BASE + 0x8000, dll, name))
}

/// Resolves a by-ordinal import against a built-in DLL's stub table. Windows
/// system DLLs export a handful of entry points only by ordinal; the table maps
/// the ordinals Notepad++ (and the like) imports onto their documented names.
pub fn ordinal_lookup(dll: &str, ordinal: u32) -> Option<u64> {
    let name = match (dll.to_ascii_lowercase().as_str(), ordinal) {
        ("comctl32.dll", 17) => "InitCommonControls",
        ("comctl32.dll", 345) => "#345",
        ("comctl32.dll", 381) => "#381",
        ("comctl32.dll", 410) => "SetWindowSubclass",
        ("comctl32.dll", 411) => "GetWindowSubclass",
        ("comctl32.dll", 412) => "RemoveWindowSubclass",
        ("comctl32.dll", 413) => "DefSubclassProc",
        ("oleaut32.dll", 4) => "SysAllocStringLen",
        ("oleaut32.dll", 6) => "SysFreeString",
        ("shell32.dll", 165) => "SHAddFromPropSheetExtArray",
        _ => return None,
    };
    lookup(dll, name)
}

/// Looks up a function by name across every stub table (`GetProcAddress` fallback).
pub fn lookup_name(name: &str) -> Option<u64> {
    [
        "kernel32.dll",
        "advapi32.dll",
        "user32.dll",
        "gdi32.dll",
        "msvcrt.dll",
        "ws2_32.dll",
        "ole32.dll",
        "oleaut32.dll",
        "comctl32.dll",
        "shell32.dll",
        "bcrypt.dll",
        "bcryptprimitives.dll",
        "crypt32.dll",
        "winhttp.dll",
        "comdlg32.dll",
        "shlwapi.dll",
        "uxtheme.dll",
        "version.dll",
        "dwmapi.dll",
        "imm32.dll",
        "dbghelp.dll",
        "msimg32.dll",
        "sensapi.dll",
        "wininet.dll",
        "wintrust.dll",
    ]
    .into_iter()
    .find_map(|dll| lookup(dll, name))
}

/// Returns `(dll, name)` for a stub id across every table (diagnostics only).
pub fn describe(id: u32) -> Option<(&'static str, &'static str)> {
    fn find(defs: &[StubDef], id: u32) -> Option<(&'static str, &'static str)> {
        defs.iter()
            .find(|s| s.id == id)
            .map(|s| (s.dll, s.name))
    }
    find(STUBS, id)
        .or_else(|| find(crate::win32::registry::ADVAPI_STUBS, id))
        .or_else(|| find(crate::win32::gui::USER32_STUBS, id))
        .or_else(|| find(crate::win32::gui::GDI32_STUBS, id))
        .or_else(|| find(crate::win32::crt::CRT_STUBS, id))
        .or_else(|| find(crate::win32::winsock::WINSOCK_STUBS, id))
        .or_else(|| find(crate::win32::com::OLE32_STUBS, id))
        .or_else(|| find(crate::win32::com::OLEAUT32_STUBS, id))
        .or_else(|| find(crate::win32::com::COMCTL32_STUBS, id))
        .or_else(|| find(crate::win32::com::SHELL32_STUBS, id))
        .or_else(|| find(crate::win32::crypto::BCRYPT_STUBS, id))
        .or_else(|| find(crate::win32::crypto::BCRYPT_PRIMITIVES_STUBS, id))
        .or_else(|| find(crate::win32::crypto::CRYPT32_STUBS, id))
        .or_else(|| find(crate::win32::winhttp::WINHTTP_STUBS, id))
        .or_else(|| find(crate::win32::extras::EXTRA_STUBS, id))
        .or_else(|| find(crate::win32::extras::EXTRA_STUBS_2, id))
}

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Diagnostics: when enabled, records the last Win32 calls of task `TRACE_PID`
/// in a ring buffer (dumped to COM1 with `trace_dump`).
pub static TRACE_ON: AtomicBool = AtomicBool::new(false);
pub static TRACE_PID: AtomicU32 = AtomicU32::new(0);
static TRACE_COUNT: AtomicU32 = AtomicU32::new(0);
static TRACE_RING: crate::task::IrqLock<Vec<(&'static str, &'static str, u32)>> =
    crate::task::IrqLock::new(Vec::new());
const TRACE_RING_LEN: usize = 200;

pub fn trace_call(stub_id: u32) {
    if !TRACE_ON.load(Ordering::Relaxed) {
        return;
    }
    let trace_tgid = TRACE_PID.load(Ordering::Relaxed);
    if crate::task::current_tgid() != trace_tgid && crate::task::current_id() != trace_tgid {
        return;
    }
    let n = TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
    if n % 1000 == 0 {
        crate::serial::_print(format_args!("[W32P] calls={} tick={}
", n, crate::interrupts::ticks()));
    }
    let (dll, name) = describe(stub_id).unwrap_or(("?", "?"));
    if matches!(name, "GetDC" | "ReleaseDC" | "GetDeviceCaps") {
        return;
    }
    let tid = crate::task::current_id();
    TRACE_RING.with(|r| {
        if r.len() >= TRACE_RING_LEN {
            r.remove(0);
        }
        r.push((dll, name, tid));
    });
}

pub fn trace_begin(pid: u32) {
    TRACE_COUNT.store(0, Ordering::Relaxed);
    TRACE_RING.with(|r| r.clear());
    TRACE_PID.store(pid, Ordering::Relaxed);
    TRACE_ON.store(true, Ordering::Relaxed);
}

/// Whether call tracing is armed (used to gate expensive diagnostics).
pub fn trace_enabled() -> bool {
    TRACE_ON.load(Ordering::Relaxed)
}

/// Total Win32 calls recorded for the traced task (diagnostics).
pub fn trace_total() -> u32 {
    TRACE_COUNT.load(Ordering::Relaxed)
}

pub fn trace_end() {
    TRACE_ON.store(false, Ordering::Relaxed);
    TRACE_PID.store(0, Ordering::Relaxed);
}

pub fn trace_dump() {
    let total = TRACE_COUNT.load(Ordering::Relaxed);
    crate::serial::_print(format_args!("[W32] total={} last={}:\n", total, TRACE_RING_LEN));
    TRACE_RING.with(|r| {
        for (dll, name, tid) in r.iter() {
            crate::serial::_print(format_args!("  t{} {}!{}\n", tid, dll, name));
        }
    });
}
