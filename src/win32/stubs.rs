//! Tiny x86_64 machine-code trampolines translating Microsoft x64 ABI (`kernel32.dll`)
//! calls into Rust OS syscalls or direct `TEB`/`PEB` reads via `gs:[...]`.
//!
//! Each stub lives in its own 32-byte slot at `WIN32_STUB_BASE + index * STUB_SLOT`.

pub const WIN32_STUB_BASE: u64 = 0x0000_0000_6E00_0000;
pub const STUB_SLOT: usize = 64;

pub struct StubDef {
    pub dll: &'static str,
    pub name: &'static str,
    pub code: &'static [u8],
}

// ExitProcess(uExitCode: ecx) -> SYS_EXIT(2)
const STUB_EXIT_PROCESS: &[u8] = &[
    0x89, 0xCF,                         // mov edi, ecx
    0xB8, 0x02, 0x00, 0x00, 0x00,       // mov eax, 2 (SYS_EXIT)
    0x0F, 0x05,                         // syscall
    0xF4,                               // hlt
];

// GetStdHandle(nStdHandle: ecx) -> -10=>0, -11=>1, -12=>2, else -1
const STUB_GET_STD_HANDLE: &[u8] = &[
    0x83, 0xF9, 0xF6,                   // cmp ecx, -10 (STD_INPUT_HANDLE)
    0x75, 0x03,                         // jne +3
    0x31, 0xC0, 0xC3,                   // xor eax, eax; ret
    0x83, 0xF9, 0xF5,                   // cmp ecx, -11 (STD_OUTPUT_HANDLE)
    0x75, 0x06,                         // jne +6
    0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, // mov eax, 1; ret
    0x83, 0xF9, 0xF4,                   // cmp ecx, -12 (STD_ERROR_HANDLE)
    0x75, 0x06,                         // jne +6
    0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3, // mov eax, 2; ret
    0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, // mov rax, -1 (INVALID_HANDLE_VALUE)
    0xC3,                               // ret
];

// GetLastError() -> mov eax, dword ptr gs:[0x68]; ret
const STUB_GET_LAST_ERROR: &[u8] = &[
    0x65, 0x8B, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00,
    0xC3,
];

// SetLastError(err: ecx) -> mov dword ptr gs:[0x68], ecx; ret
const STUB_SET_LAST_ERROR: &[u8] = &[
    0x65, 0x89, 0x0C, 0x25, 0x68, 0x00, 0x00, 0x00,
    0xC3,
];

// GetCurrentProcessId() -> mov rax, qword ptr gs:[0x40]; ret
const STUB_GET_CURRENT_PID: &[u8] = &[
    0x65, 0x48, 0x8B, 0x04, 0x25, 0x40, 0x00, 0x00, 0x00,
    0xC3,
];

// GetModuleHandleA(lpModuleName: rcx) -> PEB.ImageBaseAddress
const STUB_GET_MODULE_HANDLE_A: &[u8] = &[
    0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, // mov rax, gs:[0x60] (PEB)
    0x48, 0x8B, 0x40, 0x10,                               // mov rax, [rax+0x10] (ImageBase)
    0xC3,
];

// GetTickCount64() -> SYS_GETTICKS(5) * 10 (100 Hz -> ms)
const STUB_GET_TICK_COUNT64: &[u8] = &[
    0xB8, 0x05, 0x00, 0x00, 0x00,       // mov eax, 5 (SYS_GETTICKS)
    0x0F, 0x05,                         // syscall
    0x48, 0x6B, 0xC0, 0x0A,             // imul rax, rax, 10
    0xC3,                               // ret
];

// WriteFile(handle: rcx, buf: rdx, len: r8d, written: r9, overlapped) -> BOOL
const STUB_WRITE_FILE: &[u8] = &[
    0x49, 0x89, 0xCA,                   // mov r10, r9 (save written ptr)
    0x48, 0x89, 0xCF,                   // mov rdi, rcx
    0x48, 0x89, 0xD6,                   // mov rsi, rdx
    0x44, 0x89, 0xC2,                   // mov edx, r8d
    0xB8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1 (SYS_WRITE)
    0x0F, 0x05,                         // syscall
    0x4D, 0x85, 0xD2,                   // test r10, r10
    0x74, 0x03,                         // jz +3
    0x41, 0x89, 0x02,                   // mov [r10], eax
    0xB8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1 (TRUE) - Wait: needs ret!
];

// Compact WriteFile (fits inside 32 bytes including ret):
// Save written ptr in r12? No, preserve callee-saved. Use r10? syscall clobbers rcx/r11 only!
// Wait: Rust OS syscall handler preserves r8/r9/r10? Actually syscall frame saves/restores r9!
const STUB_WRITE_FILE_OK: &[u8] = &[
    0x48, 0x89, 0xCF,                   // mov rdi, rcx (fd)
    0x48, 0x89, 0xD6,                   // mov rsi, rdx (buf)
    0x44, 0x89, 0xC2,                   // mov edx, r8d (len)
    0xB8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1 (SYS_WRITE)
    0x0F, 0x05,                         // syscall
    0x4D, 0x85, 0xC9,                   // test r9, r9
    0x74, 0x03,                         // jz +3
    0x41, 0x89, 0x01,                   // mov [r9], eax
    0xB8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1 (TRUE)
    0xC3,                               // ret
];

// VirtualAlloc(addr: rcx, size: rdx, type: r8d, prot: r9d) -> SYS_MMAP(14) RW
const STUB_VIRTUAL_ALLOC: &[u8] = &[
    0x48, 0x89, 0xCF,                   // mov rdi, rcx
    0x48, 0x89, 0xD6,                   // mov rsi, rdx
    0xBA, 0x03, 0x00, 0x00, 0x00,       // mov edx, 3 (PROT_READ|PROT_WRITE)
    0xB8, 0x0E, 0x00, 0x00, 0x00,       // mov eax, 14 (SYS_MMAP)
    0x0F, 0x05,                         // syscall
    0xC3,                               // ret
];

// VirtualFree(addr: rcx, size: rdx, type: r8d) -> SYS_MUNMAP(15)
const STUB_VIRTUAL_FREE: &[u8] = &[
    0x48, 0x89, 0xCF,                   // mov rdi, rcx
    0x48, 0x89, 0xD6,                   // mov rsi, rdx
    0xB8, 0x0F, 0x00, 0x00, 0x00,       // mov eax, 15 (SYS_MUNMAP)
    0x0F, 0x05,                         // syscall
    0xB8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1 (TRUE)
    0xC3,                               // ret
];

// CloseHandle(handle: rcx) -> SYS_CLOSE(11)
const STUB_CLOSE_HANDLE: &[u8] = &[
    0x48, 0x89, 0xCF,                   // mov rdi, rcx
    0xB8, 0x0B, 0x00, 0x00, 0x00,       // mov eax, 11 (SYS_CLOSE)
    0x0F, 0x05,                         // syscall
    0x48, 0x85, 0xC0,                   // test rax, rax
    0x0F, 0x94, 0xC0,                   // sete al
    0x0F, 0xB6, 0xC0,                   // movzx eax, al
    0xC3,                               // ret
];

// Sleep(ms: ecx) -> SYS_YIELD(3)
const STUB_SLEEP: &[u8] = &[
    0xB8, 0x03, 0x00, 0x00, 0x00,       // mov eax, 3 (SYS_YIELD)
    0x0F, 0x05,                         // syscall
    0xC3,                               // ret
];

pub const STUBS: &[StubDef] = &[
    StubDef { dll: "kernel32.dll", name: "ExitProcess", code: STUB_EXIT_PROCESS },
    StubDef { dll: "kernel32.dll", name: "GetStdHandle", code: STUB_GET_STD_HANDLE },
    StubDef { dll: "kernel32.dll", name: "GetLastError", code: STUB_GET_LAST_ERROR },
    StubDef { dll: "kernel32.dll", name: "SetLastError", code: STUB_SET_LAST_ERROR },
    StubDef { dll: "kernel32.dll", name: "GetCurrentProcessId", code: STUB_GET_CURRENT_PID },
    StubDef { dll: "kernel32.dll", name: "GetModuleHandleA", code: STUB_GET_MODULE_HANDLE_A },
    StubDef { dll: "kernel32.dll", name: "GetTickCount64", code: STUB_GET_TICK_COUNT64 },
    StubDef { dll: "kernel32.dll", name: "WriteFile", code: STUB_WRITE_FILE_OK },
    StubDef { dll: "kernel32.dll", name: "VirtualAlloc", code: STUB_VIRTUAL_ALLOC },
    StubDef { dll: "kernel32.dll", name: "VirtualFree", code: STUB_VIRTUAL_FREE },
    StubDef { dll: "kernel32.dll", name: "CloseHandle", code: STUB_CLOSE_HANDLE },
    StubDef { dll: "kernel32.dll", name: "Sleep", code: STUB_SLEEP },
];

/// Returns the virtual address for stub `name` inside `dll` (case-insensitive DLL match).
pub fn lookup(dll: &str, name: &str) -> Option<u64> {
    STUBS.iter().enumerate().find_map(|(i, s)| {
        if s.dll.eq_ignore_ascii_case(dll) && s.name == name {
            Some(WIN32_STUB_BASE + (i * STUB_SLOT) as u64)
        } else {
            None
        }
    })
}

/// Ensures `STUB_WRITE_FILE` isn't flagged dead_code while keeping the compact variant.
#[allow(dead_code)]
const _UNUSED_CHECK: &[u8] = STUB_WRITE_FILE;
