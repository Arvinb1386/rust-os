//! Rust OS userland system library (`user`) — the OS's ntdll/kernel32 equivalent.
//!
//! Provides:
//! * the raw syscall surface (write/exit/yield/getpid/getticks/exec/spawn/wait/
//!   open/read/close/readdir/unlink/mmap/munmap/socket/bind/connect/listen/accept/
//!   send/recv/sendto/recvfrom/shutdown) and its typed wrappers,
//! * a [`GlobalAlloc`] heap laid over `mmap`, so `no_std` programs can use
//!   `alloc` (`Vec`, `String`, `format!`),
//! * file helpers (read whole file, write/create/truncate, delete, directory
//!   listing), string/number helpers and formatted output,
//! * `_start` (reads argc/argv from the initial register state and calls the
//!   binary's `user_main`), a panic handler and the `mem*` intrinsics normally
//!   supplied by a C library.
//!
//! Error convention: the kernel returns `u64::MAX` ([`ERR`]) for a failed
//! syscall. The low-level wrappers mirror that as `-1` (for functions that
//! return an `i64`) or `u64::MAX` (for raw calls); the `Result`-based wrappers
//! convert it into [`SysError`], the single error type of this library.
//!
//! A program is a `#![no_std] #![no_main]` binary that defines
//! `#[unsafe(no_mangle)] pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64`.

#![no_std]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::string::String;
use alloc::vec::Vec;
use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

// --- Syscall numbers ---------------------------------------------------------

pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_GETPID: u64 = 4;
pub const SYS_GETTICKS: u64 = 5;
pub const SYS_EXEC: u64 = 6;
pub const SYS_SPAWN: u64 = 7;
pub const SYS_WAIT: u64 = 8;
pub const SYS_OPEN: u64 = 9;
pub const SYS_READ: u64 = 10;
pub const SYS_CLOSE: u64 = 11;
pub const SYS_READDIR: u64 = 12;
pub const SYS_UNLINK: u64 = 13;
pub const SYS_MMAP: u64 = 14;
pub const SYS_MUNMAP: u64 = 15;
pub const SYS_SERVICE_REGISTER: u64 = 16;
pub const SYS_SERVICE_UPDATE: u64 = 17;
pub const SYS_SERVICE_LIST: u64 = 18;
pub const SYS_SERVICE_CONTROL: u64 = 19;
pub const SYS_SERVICE_POLL: u64 = 20;
pub const SYS_KILL: u64 = 21;
pub const SYS_TRYWAIT: u64 = 22;
pub const SYS_SOCKET: u64 = 23;
pub const SYS_BIND: u64 = 24;
pub const SYS_CONNECT: u64 = 25;
pub const SYS_LISTEN: u64 = 26;
pub const SYS_ACCEPT: u64 = 27;
pub const SYS_SEND: u64 = 28;
pub const SYS_RECV: u64 = 29;
pub const SYS_SENDTO: u64 = 30;
pub const SYS_RECVFROM: u64 = 31;
pub const SYS_SHUTDOWN: u64 = 32;
pub const SYS_AUDIO_TONE: u64 = 33;
pub const SYS_AUDIO_PCM: u64 = 34;
pub const SYS_REG_GET: u64 = 35;
pub const SYS_REG_SET: u64 = 36;
pub const SYS_REG_LIST: u64 = 37;
pub const SYS_REG_DELETE: u64 = 38;
pub const SYS_SPAWN_CAPS: u64 = 39;
pub const SYS_EXEC_CAPS: u64 = 40;
pub const SYS_CAPS_GET: u64 = 41;
pub const SYS_CAPS_DROP: u64 = 42;
pub const SYS_TASKS: u64 = 43;
pub const SYS_VAULT_CREATE: u64 = 44;
pub const SYS_VAULT_UNLOCK: u64 = 45;
pub const SYS_VAULT_READ: u64 = 46;
pub const SYS_VAULT_WRITE: u64 = 47;
pub const SYS_VAULT_LIST: u64 = 48;
pub const SYS_VAULT_LOCK: u64 = 49;
pub const SYS_VAULT_DELETE: u64 = 50;
pub const SYS_WIN_CREATE: u64 = 51;
pub const SYS_WIN_SURFACE: u64 = 52;
pub const SYS_WIN_PRESENT: u64 = 53;
pub const SYS_WIN_CLOSE: u64 = 54;
pub const SYS_WIN_TITLE: u64 = 55;
pub const SYS_WIN_POLL: u64 = 56;
pub const SYS_LSEEK: u64 = 57;
pub const SYS_MKDIR: u64 = 58;
pub const SYS_RMDIR: u64 = 59;
pub const SYS_RENAME: u64 = 60;
pub const SYS_STAT: u64 = 61;

/// Capability bits enforced by the kernel syscall dispatcher (`src/sandbox.rs`).
pub const CAP_FS_READ: u32 = 1 << 0;
pub const CAP_FS_WRITE: u32 = 1 << 1;
pub const CAP_FS_DELETE: u32 = 1 << 2;
pub const CAP_NET: u32 = 1 << 3;
pub const CAP_SPAWN_EXEC: u32 = 1 << 4;
pub const CAP_REGISTRY: u32 = 1 << 5;
pub const CAP_AUDIO: u32 = 1 << 6;
pub const CAP_PROCESS_KILL: u32 = 1 << 7;
pub const CAP_WIN32: u32 = 1 << 8;
pub const CAP_SYSINFO: u32 = 1 << 9;
pub const CAP_VAULT: u32 = 1 << 10;
pub const CAP_GUI: u32 = 1 << 11;
pub const CAP_ALL: u32 = (1 << 12) - 1;

pub const CAP_NAMES: [(u32, &str); 12] = [
    (CAP_FS_READ, "fs-read"),
    (CAP_FS_WRITE, "fs-write"),
    (CAP_FS_DELETE, "fs-delete"),
    (CAP_NET, "net"),
    (CAP_SPAWN_EXEC, "spawn"),
    (CAP_REGISTRY, "registry"),
    (CAP_AUDIO, "audio"),
    (CAP_PROCESS_KILL, "kill"),
    (CAP_WIN32, "win32"),
    (CAP_SYSINFO, "sysinfo"),
    (CAP_VAULT, "vault"),
    (CAP_GUI, "gui"),
];

/// Registry value types (Windows `REG_*` codes).
pub const REG_SZ: u64 = 1;
pub const REG_BINARY: u64 = 3;
pub const REG_DWORD: u64 = 4;

/// Socket address families and types understood by the `socket` syscall.
pub const AF_INET: u64 = 2;
pub const SOCK_STREAM: u64 = 1;
pub const SOCK_DGRAM: u64 = 2;
/// `shutdown` directions.
pub const SHUT_RD: u64 = 0;
pub const SHUT_WR: u64 = 1;
pub const SHUT_RDWR: u64 = 2;

/// Service states reported to the kernel service registry.
pub const SVC_STATE_RUNNING: u64 = 0;
pub const SVC_STATE_RESTARTING: u64 = 1;
pub const SVC_STATE_STOPPED: u64 = 2;
pub const SVC_STATE_FAILED: u64 = 3;

/// Control requests queued for init (`svc start/stop/restart`).
pub const SVC_CTRL_START: u64 = 1;
pub const SVC_CTRL_STOP: u64 = 2;
pub const SVC_CTRL_RESTART: u64 = 3;

/// `try_wait` return value: the child is still running.
pub const WAIT_STILL_RUNNING: u64 = u64::MAX - 1;

/// Plays a sine tone of `freq_hz` for `duration_ms` on the system audio device
/// (AC'97). Blocks until playback finishes; returns `Err` when no audio device is
/// available.
pub fn play_tone(freq_hz: u32, duration_ms: u32) -> Result<()> {
    let r = unsafe { syscall4(SYS_AUDIO_TONE, freq_hz as u64, duration_ms as u64, 0, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Plays mono 16-bit PCM samples at 48 kHz (duplicated to both stereo channels).
pub fn play_pcm(samples: &[i16]) -> Result<()> {
    let r = unsafe {
        syscall4(SYS_AUDIO_PCM, samples.as_ptr() as u64, samples.len() as u64, 0, 0)
    };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

// --- Open and mapping flags --------------------------------------------------

/// Open a file for writing.
pub const OPEN_WRITE: u64 = 1;
/// Create the file when it does not exist yet.
pub const OPEN_CREATE: u64 = 2;
/// Truncate the file to zero length on open.
pub const OPEN_TRUNC: u64 = 4;

/// Mapping is readable (the kernel always maps user pages readable).
pub const PROT_READ: u64 = 1;
/// Mapping is writable.
pub const PROT_WRITE: u64 = 2;
/// Mapping is executable.
pub const PROT_EXEC: u64 = 4;

/// Page size used for `mmap`/`munmap`.
pub const PAGE_SIZE: usize = 4096;

/// Return value of the kernel for failed syscalls.
pub const ERR: u64 = u64::MAX;
/// True for either failure sentinel returned by the kernel (`ERR` or
/// `ERR_CAP_DENIED`).
pub fn failed(r: u64) -> bool {
    r == ERR || r == ERR_CAP_DENIED
}
/// Return value of a syscall denied by the task's capability mask (`u64::MAX - 2`,
/// i.e. `-3` / `-EPERM`).
pub const ERR_CAP_DENIED: u64 = u64::MAX - 2;
/// Vault errors returned by the vault syscalls: wrong passphrase or tampered
/// ciphertext, invalid state (locked/exists), destination buffer too small.
pub const ERR_VAULT_AUTH: u64 = u64::MAX - 20;
pub const ERR_VAULT_STATE: u64 = u64::MAX - 21;
pub const ERR_VAULT_TOO_SMALL: u64 = u64::MAX - 22;
/// Default PBKDF2 iteration count used by the vault when none is given.
pub const VAULT_DEFAULT_ITERATIONS: u32 = 100_000;
/// High bit of a wait status: the child died from a fault; low bits hold the vector.
pub const WAIT_FAULT_BIT: u64 = 1 << 63;

pub const MAX_ARGS: usize = 16;

/// The single error type of the result-returning wrappers: a syscall failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysError;

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("syscall failed")
    }
}

/// Convenience alias used by every fallible library helper.
pub type Result<T> = core::result::Result<T, SysError>;

// --- Raw syscall entry -------------------------------------------------------

/// Issues a syscall with up to four arguments. `rcx` and `r11` are clobbered by the
/// `syscall` instruction (and the kernel's iretq return path).
#[inline]
pub unsafe fn syscall4(number: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    let ret: u64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    ret
}

/// Syscall with a fifth argument passed in `r8` (used by `spawn_caps`/`exec_caps`).
#[inline]
pub unsafe fn syscall5(number: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let ret: u64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    ret
}

#[inline]
pub unsafe fn syscall3(number: u64, a0: u64, a1: u64, a2: u64) -> u64 {
    unsafe { syscall4(number, a0, a1, a2, 0) }
}

#[inline]
pub unsafe fn syscall0(number: u64) -> u64 {
    unsafe { syscall3(number, 0, 0, 0) }
}

// --- Typed wrappers ----------------------------------------------------------

/// Low-level `write`: writes `buf` to `fd` and returns the number of bytes the
/// kernel accepted, or -1. `write_all` loops until everything is written.
pub fn write(fd: u64, buf: &[u8]) -> i64 {
    let r = unsafe { syscall3(SYS_WRITE, fd, buf.as_ptr() as u64, buf.len() as u64) };
    if failed(r) { -1 } else { r as i64 }
}

/// Writes `buf` to `fd` (1 = stdout, 2 = stderr, or a writable file fd). Loops
/// until everything is written or the kernel rejects the write.
pub fn write_all(fd: u64, mut buf: &[u8]) {
    while !buf.is_empty() {
        let n = write(fd, buf);
        if n <= 0 {
            break;
        }
        buf = &buf[(n as usize).min(buf.len())..];
    }
}

/// Writes the whole of `buf` to a file descriptor, reporting failure.
pub fn write_all_fd(fd: u64, mut buf: &[u8]) -> Result<()> {
    while !buf.is_empty() {
        let n = write(fd, buf);
        if n <= 0 {
            return Err(SysError);
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

pub fn print(s: &str) {
    write_all(1, s.as_bytes());
}

pub fn eprint(s: &str) {
    write_all(2, s.as_bytes());
}

/// Terminates the calling task with exit `code`.
pub fn exit(code: i64) -> ! {
    unsafe {
        syscall3(SYS_EXIT, code as u64, 0, 0);
    }
    loop {
        unsafe { asm!("ud2", options(noreturn)) }
    }
}

/// Gives the rest of the time slice to the next ready task.
pub fn yield_now() {
    unsafe {
        syscall0(SYS_YIELD);
    }
}

pub fn getpid() -> u64 {
    unsafe { syscall0(SYS_GETPID) }
}

pub fn getticks() -> u64 {
    unsafe { syscall0(SYS_GETTICKS) }
}

/// One argv entry as the kernel expects it in the user-space argv array.
#[repr(C)]
#[derive(Clone, Copy)]
struct ArgRef {
    ptr: u64,
    len: u64,
}

fn args_call(number: u64, path: &str, args: &[&str]) -> u64 {
    let mut refs = [ArgRef { ptr: 0, len: 0 }; MAX_ARGS];
    let n = args.len().min(MAX_ARGS);
    let mut i = 0;
    while i < n {
        refs[i] = ArgRef {
            ptr: args[i].as_ptr() as u64,
            len: args[i].len() as u64,
        };
        i += 1;
    }
    let argv_ptr = if n == 0 { 0 } else { refs.as_ptr() as u64 };
    let r = unsafe {
        syscall4(
            number,
            path.as_ptr() as u64,
            path.len() as u64,
            argv_ptr,
            n as u64,
        )
    };
    if failed(r) { ERR } else { r }
}

/// Replaces the current program image with `path` from the boot volume. On success
/// this never returns (the kernel returns straight into the new entry point). Returns
/// `ERR` on failure and leaves the caller running.
pub fn exec(path: &str, args: &[&str]) -> u64 {
    args_call(SYS_EXEC, path, args)
}

/// Spawns `path` as a child of the caller. Returns the child pid, or `ERR`.
pub fn spawn(path: &str, args: &[&str]) -> u64 {
    args_call(SYS_SPAWN, path, args)
}

/// Like [`spawn`], but the child starts with `mask` (intersected with the
/// caller's capabilities). Returns the child pid or `ERR`.
pub fn spawn_caps(path: &str, args: &[&str], mask: u32) -> u64 {
    let mut refs = [ArgRef { ptr: 0, len: 0 }; MAX_ARGS];
    let n = args.len().min(MAX_ARGS);
    for i in 0..n {
        refs[i] = ArgRef {
            ptr: args[i].as_ptr() as u64,
            len: args[i].len() as u64,
        };
    }
    let argv_ptr = if n == 0 { 0 } else { refs.as_ptr() as u64 };
    let r = unsafe {
        syscall5(
            SYS_SPAWN_CAPS,
            path.as_ptr() as u64,
            path.len() as u64,
            argv_ptr,
            n as u64,
            mask as u64,
        )
    };
    if failed(r) { ERR } else { r }
}

/// Like [`exec`], but the new image's capabilities are the current mask
/// intersected with `mask` (never gains bits). Returns `ERR` on failure.
pub fn exec_caps(path: &str, args: &[&str], mask: u32) -> u64 {
    let mut refs = [ArgRef { ptr: 0, len: 0 }; MAX_ARGS];
    let n = args.len().min(MAX_ARGS);
    for i in 0..n {
        refs[i] = ArgRef {
            ptr: args[i].as_ptr() as u64,
            len: args[i].len() as u64,
        };
    }
    let argv_ptr = if n == 0 { 0 } else { refs.as_ptr() as u64 };
    let r = unsafe {
        syscall5(
            SYS_EXEC_CAPS,
            path.as_ptr() as u64,
            path.len() as u64,
            argv_ptr,
            n as u64,
            mask as u64,
        )
    };
    if failed(r) { ERR } else { r }
}

/// Current capability mask of the calling task.
pub fn caps_get() -> u32 {
    unsafe { syscall0(SYS_CAPS_GET) as u32 }
}

/// Irreversibly drops the capabilities in `mask`; returns the remaining mask.
pub fn caps_drop(mask: u32) -> u32 {
    unsafe { syscall3(SYS_CAPS_DROP, mask as u64, 0, 0) as u32 }
}

/// Parses a capability list such as `fs-read,net` (`all`, `none` supported).
/// Returns `Err(())` on an unknown name. `-` and `_` are interchangeable.
pub fn parse_caps(text: &str) -> core::result::Result<u32, ()> {
    let t = text.trim();
    if t == "all" {
        return Ok(CAP_ALL);
    }
    if t == "none" || t.is_empty() {
        return Ok(0);
    }
    let mut mask = 0u32;
    for raw in t.split(',') {
        let mut tok = [0u8; 24];
        let bytes = raw.trim().as_bytes();
        if bytes.is_empty() || bytes.len() > tok.len() {
            return Err(());
        }
        let mut len = 0usize;
        for &b in bytes {
            tok[len] = if b == b'_' { b'-' } else { b.to_ascii_lowercase() };
            len += 1;
        }
        let Ok(name) = core::str::from_utf8(&tok[..len]) else {
            return Err(());
        };
        let bit = match name {
            "fs-read" | "files" | "read" => CAP_FS_READ,
            "fs-write" | "write" => CAP_FS_WRITE,
            "fs-delete" | "delete" => CAP_FS_DELETE,
            "net" | "network" => CAP_NET,
            "spawn" | "spawn-exec" | "exec" => CAP_SPAWN_EXEC,
            "registry" | "reg" => CAP_REGISTRY,
            "audio" => CAP_AUDIO,
            "kill" | "process-kill" => CAP_PROCESS_KILL,
            "win32" => CAP_WIN32,
            "sysinfo" => CAP_SYSINFO,
            "vault" => CAP_VAULT,
            "gui" | "window" | "windows" | "display" => CAP_GUI,
            _ => return Err(()),
        };
        mask |= bit;
    }
    Ok(mask)
}

/// Formats a capability mask as a comma-separated list (`none` when empty).
pub fn format_caps(mask: u32) -> String {
    if mask & CAP_ALL == CAP_ALL {
        return String::from("all");
    }
    let mut out = String::new();
    for (bit, name) in CAP_NAMES {
        if mask & bit != 0 {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(name);
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

/// Reads the kernel task list with capability masks. Returns the byte count or -1.
pub fn tasks_list(buf: &mut [u8]) -> i64 {
    let r = unsafe { syscall3(SYS_TASKS, buf.as_mut_ptr() as u64, buf.len() as u64, 0) };
    if failed(r) { -1 } else { r as i64 }
}

/// Waits for a child (`pid` = 0 waits for any child) and returns its wait status:
/// the exit code, or `WAIT_FAULT_BIT | vector` on a fault; `ERR` if no child matches.
pub fn wait(pid: u64) -> u64 {
    unsafe { syscall3(SYS_WAIT, pid, 0, 0) }
}

/// Non-blocking wait: returns the wait status, [`WAIT_STILL_RUNNING`] when the child
/// is alive, or `ERR` when the caller has no such child.
pub fn try_wait(pid: u64) -> u64 {
    unsafe { syscall3(SYS_TRYWAIT, pid, 0, 0) }
}

/// Kills one of the calling task's live children. Returns 0 or -1.
pub fn kill(pid: u64) -> i64 {
    let r = unsafe { syscall3(SYS_KILL, pid, 0, 0) };
    if failed(r) { -1 } else { 0 }
}

/// `svc_register` argument block read by the kernel.
#[repr(C)]
struct SvcReg {
    name_ptr: u64,
    name_len: u64,
    path_ptr: u64,
    path_len: u64,
    pid: u64,
}

/// Registers a service (name, path, pid) with the kernel service registry. Returns
/// its id, or `ERR`.
pub fn svc_register(name: &str, path: &str, pid: u64) -> u64 {
    let reg = SvcReg {
        name_ptr: name.as_ptr() as u64,
        name_len: name.len() as u64,
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        pid,
    };
    unsafe { syscall3(SYS_SERVICE_REGISTER, &reg as *const SvcReg as u64, 0, 0) }
}

/// Updates the registry state of the service last started as `pid`. Returns 0 or -1.
pub fn svc_update(pid: u64, state: u64, status: u64) -> i64 {
    let r = unsafe { syscall3(SYS_SERVICE_UPDATE, pid, state, status) };
    if failed(r) { -1 } else { 0 }
}

/// Reads the service list text (`id name state=... pid=... restarts=... path=...`).
/// Returns the byte count or -1.
pub fn svc_list(buf: &mut [u8]) -> i64 {
    let r = unsafe { syscall3(SYS_SERVICE_LIST, buf.as_mut_ptr() as u64, buf.len() as u64, 0) };
    if failed(r) { -1 } else { r as i64 }
}

/// Queues a start/stop/restart request for init. Returns 0 or -1.
pub fn svc_control(op: u64, name: &str) -> i64 {
    let r = unsafe {
        syscall3(
            SYS_SERVICE_CONTROL,
            name.as_ptr() as u64,
            name.len() as u64,
            op,
        )
    };
    if failed(r) { -1 } else { 0 }
}

/// Pops one queued control request as `"<op> <name>\n"`. Returns the byte count,
/// 0 when the queue is empty, or -1.
pub fn svc_poll(buf: &mut [u8]) -> i64 {
    let r = unsafe { syscall3(SYS_SERVICE_POLL, buf.as_mut_ptr() as u64, buf.len() as u64, 0) };
    if failed(r) { -1 } else { r as i64 }
}

/// Opens a file from the boot volume read-only; returns a file descriptor (>= 3)
/// or -1.
pub fn open(path: &str) -> i64 {
    let r = unsafe { syscall3(SYS_OPEN, path.as_ptr() as u64, path.len() as u64, 0) };
    if failed(r) { -1 } else { r as i64 }
}

/// Opens a file with `flags` (`OPEN_WRITE`, `OPEN_CREATE`, `OPEN_TRUNC`); returns a
/// file descriptor (>= 3) or -1.
pub fn open_flags(path: &str, flags: u64) -> i64 {
    let r = unsafe { syscall3(SYS_OPEN, path.as_ptr() as u64, path.len() as u64, flags) };
    if failed(r) { -1 } else { r as i64 }
}

/// Opens `path` with `flags`, reporting failure as a `Result`.
pub fn open_file(path: &str, flags: u64) -> Result<u64> {
    let fd = open_flags(path, flags);
    if fd < 0 { Err(SysError) } else { Ok(fd as u64) }
}

/// Opens `path` read-only.
pub fn open_read(path: &str) -> Result<u64> {
    open_file(path, 0)
}

/// Opens `path` for writing, creating or truncating it.
pub fn create_file(path: &str) -> Result<u64> {
    open_file(path, OPEN_WRITE | OPEN_CREATE | OPEN_TRUNC)
}

/// Reads up to `buf.len()` bytes from `fd` (0 = COM1 input). Returns the byte count
/// (0 at end of file / no input yet) or -1 on error.
pub fn read(fd: u64, buf: &mut [u8]) -> i64 {
    let r = unsafe { syscall3(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) };
    if failed(r) { -1 } else { r as i64 }
}

/// Closes a file descriptor. Returns 0 or -1.
pub fn close(fd: u64) -> i64 {
    let r = unsafe { syscall3(SYS_CLOSE, fd, 0, 0) };
    if failed(r) { -1 } else { 0 }
}

// --- Socket API --------------------------------------------------------------

/// Wire format of the 8-byte `sockaddr_in` used by the socket syscalls:
/// `family: u16 LE | port: u16 LE | ipv4: [u8; 4]`.
fn encode_sockaddr(ip: [u8; 4], port: u16) -> [u8; 8] {
    let mut raw = [0u8; 8];
    raw[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_le_bytes());
    raw[4..8].copy_from_slice(&ip);
    raw
}

fn decode_sockaddr(raw: &[u8; 8]) -> ([u8; 4], u16) {
    let port = u16::from_le_bytes([raw[2], raw[3]]);
    ([raw[4], raw[5], raw[6], raw[7]], port)
}

/// Creates an AF_INET socket (`SOCK_STREAM` or `SOCK_DGRAM`), returning its fd.
pub fn socket(domain: u64, ty: u64, protocol: u64) -> Result<u64> {
    let r = unsafe { syscall3(SYS_SOCKET, domain, ty, protocol) };
    if failed(r) { Err(SysError) } else { Ok(r) }
}

/// Binds a socket to a local IPv4 address/port (port 0 picks an ephemeral port).
pub fn bind(fd: u64, ip: [u8; 4], port: u16) -> Result<()> {
    let raw = encode_sockaddr(ip, port);
    let r = unsafe { syscall3(SYS_BIND, fd, raw.as_ptr() as u64, raw.len() as u64) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Connects a socket to a remote IPv4 address/port (blocks until established).
pub fn connect(fd: u64, ip: [u8; 4], port: u16) -> Result<()> {
    let raw = encode_sockaddr(ip, port);
    let r = unsafe { syscall3(SYS_CONNECT, fd, raw.as_ptr() as u64, raw.len() as u64) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Marks a TCP socket as listening for incoming connections.
pub fn listen(fd: u64, backlog: u64) -> Result<()> {
    let r = unsafe { syscall3(SYS_LISTEN, fd, backlog, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Accepts an incoming TCP connection; returns `(new_fd, peer_ip, peer_port)`.
pub fn accept(fd: u64) -> Result<(u64, [u8; 4], u16)> {
    let mut raw = [0u8; 8];
    let r = unsafe { syscall3(SYS_ACCEPT, fd, raw.as_mut_ptr() as u64, raw.len() as u64) };
    if failed(r) {
        return Err(SysError);
    }
    let (ip, port) = decode_sockaddr(&raw);
    Ok((r, ip, port))
}

/// Sends `data` on a connected socket; blocks until all bytes are queued.
pub fn send(fd: u64, data: &[u8]) -> Result<usize> {
    let r = unsafe { syscall3(SYS_SEND, fd, data.as_ptr() as u64, data.len() as u64) };
    if failed(r) { Err(SysError) } else { Ok(r as usize) }
}

/// Receives up to `buf.len()` bytes; returns 0 on EOF.
pub fn recv(fd: u64, buf: &mut [u8]) -> Result<usize> {
    let r = unsafe { syscall3(SYS_RECV, fd, buf.as_mut_ptr() as u64, buf.len() as u64) };
    if failed(r) { Err(SysError) } else { Ok(r as usize) }
}

/// Sends one datagram to `ip:port` (UDP).
pub fn sendto(fd: u64, data: &[u8], ip: [u8; 4], port: u16) -> Result<usize> {
    let raw = encode_sockaddr(ip, port);
    let r = unsafe {
        syscall4(
            SYS_SENDTO,
            fd,
            data.as_ptr() as u64,
            data.len() as u64,
            raw.as_ptr() as u64,
        )
    };
    if failed(r) { Err(SysError) } else { Ok(r as usize) }
}

/// Receives one datagram and its sender address.
pub fn recvfrom(fd: u64, buf: &mut [u8]) -> Result<(usize, [u8; 4], u16)> {
    let mut raw = [0u8; 8];
    let r = unsafe {
        syscall4(
            SYS_RECVFROM,
            fd,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            raw.as_mut_ptr() as u64,
        )
    };
    if failed(r) {
        return Err(SysError);
    }
    let (ip, port) = decode_sockaddr(&raw);
    Ok((r as usize, ip, port))
}

/// Shuts down a socket direction (`SHUT_RD`, `SHUT_WR` or `SHUT_RDWR`).
pub fn shutdown(fd: u64, how: u64) -> Result<()> {
    let r = unsafe { syscall3(SYS_SHUTDOWN, fd, how, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Lists a directory of the boot volume into `buf`. Returns the number of bytes
/// written (newline-separated entries, directories end with `/`), or -1 on error.
pub fn readdir(path: &str, buf: &mut [u8]) -> i64 {
    let r = unsafe {
        syscall4(
            SYS_READDIR,
            path.as_ptr() as u64,
            path.len() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    };
    if failed(r) { -1 } else { r as i64 }
}

/// Deletes a file from the boot volume. Returns 0 or -1.
pub fn unlink(path: &str) -> i64 {
    let r = unsafe { syscall3(SYS_UNLINK, path.as_ptr() as u64, path.len() as u64, 0) };
    if failed(r) { -1 } else { 0 }
}

/// Repositions a file descriptor's offset (`whence`: 0=SET, 1=CUR, 2=END).
/// Returns the new offset or -1.
pub fn lseek(fd: u64, offset: i64, whence: u64) -> i64 {
    let r = unsafe { syscall3(SYS_LSEEK, fd, offset as u64, whence) };
    if failed(r) { -1 } else { r as i64 }
}

/// Creates a directory on the boot volume. Returns 0 or -1.
pub fn mkdir(path: &str) -> i64 {
    let r = unsafe { syscall3(SYS_MKDIR, path.as_ptr() as u64, path.len() as u64, 0) };
    if failed(r) { -1 } else { 0 }
}

/// Removes an empty directory from the boot volume. Returns 0 or -1.
pub fn rmdir(path: &str) -> i64 {
    let r = unsafe { syscall3(SYS_RMDIR, path.as_ptr() as u64, path.len() as u64, 0) };
    if failed(r) { -1 } else { 0 }
}

/// Renames or moves a file/directory on the boot volume. Returns 0 or -1.
pub fn rename(old: &str, new: &str) -> i64 {
    let r = unsafe {
        syscall4(
            SYS_RENAME,
            old.as_ptr() as u64,
            old.len() as u64,
            new.as_ptr() as u64,
            new.len() as u64,
        )
    };
    if failed(r) { -1 } else { 0 }
}

/// Reads metadata text for a path (`dir <name>` or `file <size> <name>`).
/// Returns the byte count or -1.
pub fn stat(path: &str, buf: &mut [u8]) -> i64 {
    let r = unsafe {
        syscall4(
            SYS_STAT,
            path.as_ptr() as u64,
            path.len() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    };
    if failed(r) { -1 } else { r as i64 }
}

/// Maps anonymous zeroed user pages (`len` is rounded up to a page by the kernel).
/// Returns a pointer to the mapping or `SysError`.
pub fn mmap(addr_hint: u64, len: usize, prot: u64) -> Result<*mut u8> {
    if len == 0 {
        return Err(SysError);
    }
    let r = unsafe { syscall3(SYS_MMAP, addr_hint, len as u64, prot) };
    if failed(r) { Err(SysError) } else { Ok(r as *mut u8) }
}

/// Unmaps pages previously returned by [`mmap`].
pub fn munmap(addr: *mut u8, len: usize) -> Result<()> {
    if len == 0 {
        return Err(SysError);
    }
    let r = unsafe { syscall3(SYS_MUNMAP, addr as u64, len as u64, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

// --- Registry ----------------------------------------------------------------

/// Reads a value from the kernel registry. Returns the wire text of the value
/// (`sz:<text>`, `dword:<n>` or `bin:<hex>`).
pub fn reg_get(key: &str, value: &str) -> Result<String> {
    let mut out = alloc::vec![0u8; 4096];
    let req: [u64; 6] = [
        key.as_ptr() as u64,
        key.len() as u64,
        value.as_ptr() as u64,
        value.len() as u64,
        out.as_ptr() as u64,
        out.len() as u64,
    ];
    let r = unsafe { syscall3(SYS_REG_GET, req.as_ptr() as u64, 0, 0) };
    if failed(r) {
        return Err(SysError);
    }
    let n = (r as usize).min(out.len());
    Ok(String::from_utf8_lossy(&out[..n]).into_owned())
}

/// Creates `key` (if needed) and stores `data` as a value of type `ty` (`REG_SZ`,
/// `REG_DWORD` with 4 little-endian bytes, or `REG_BINARY`).
pub fn reg_set(key: &str, value: &str, ty: u64, data: &[u8]) -> Result<()> {
    let req: [u64; 7] = [
        key.as_ptr() as u64,
        key.len() as u64,
        value.as_ptr() as u64,
        value.len() as u64,
        data.as_ptr() as u64,
        data.len() as u64,
        ty,
    ];
    let r = unsafe { syscall3(SYS_REG_SET, req.as_ptr() as u64, 0, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Lists a key: one `key <name>` line per subkey and one `value <name> = <data>`
/// line per value.
pub fn reg_list(key: &str) -> Result<String> {
    let mut out = alloc::vec![0u8; 4096];
    let req: [u64; 4] = [
        key.as_ptr() as u64,
        key.len() as u64,
        out.as_ptr() as u64,
        out.len() as u64,
    ];
    let r = unsafe { syscall3(SYS_REG_LIST, req.as_ptr() as u64, 0, 0) };
    if failed(r) {
        return Err(SysError);
    }
    let n = (r as usize).min(out.len());
    Ok(String::from_utf8_lossy(&out[..n]).into_owned())
}

/// Deletes one value from a key.
pub fn reg_delete_value(key: &str, value: &str) -> Result<()> {
    let req: [u64; 4] = [
        key.as_ptr() as u64,
        key.len() as u64,
        value.as_ptr() as u64,
        value.len() as u64,
    ];
    let r = unsafe { syscall3(SYS_REG_DELETE, req.as_ptr() as u64, 0, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Deletes an empty key (a key that still has subkeys cannot be deleted).
pub fn reg_delete_key(key: &str) -> Result<()> {
    let req: [u64; 4] = [key.as_ptr() as u64, key.len() as u64, 0, 0];
    let r = unsafe { syscall3(SYS_REG_DELETE, req.as_ptr() as u64, 0, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

// --- Encrypted vault ---------------------------------------------------------

/// Result type of the vault wrappers: on failure the kernel error code is kept
/// (`ERR`, `ERR_CAP_DENIED`, `ERR_VAULT_AUTH`, ...).
pub type VaultResult<T> = core::result::Result<T, u64>;

/// Creates `/vault.dat` protected by `pass` (fails if it already exists).
pub fn vault_create(pass: &str, iterations: u32) -> VaultResult<()> {
    if pass.is_empty() {
        return Err(ERR);
    }
    let r = unsafe {
        syscall3(
            SYS_VAULT_CREATE,
            pass.as_ptr() as u64,
            pass.len() as u64,
            iterations as u64,
        )
    };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// Unlocks the vault with `pass`. `Err(ERR_VAULT_AUTH)` means wrong passphrase or
/// tampered data.
pub fn vault_unlock(pass: &str) -> VaultResult<()> {
    let r = unsafe { syscall3(SYS_VAULT_UNLOCK, pass.as_ptr() as u64, pass.len() as u64, 0) };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// Locks the vault, wiping the key and cached plaintext.
pub fn vault_lock() -> VaultResult<()> {
    let r = unsafe { syscall0(SYS_VAULT_LOCK) };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// Writes (creates or replaces) an entry in the unlocked vault.
pub fn vault_write(name: &str, data: &[u8]) -> VaultResult<()> {
    let r = unsafe {
        syscall4(
            SYS_VAULT_WRITE,
            name.as_ptr() as u64,
            name.len() as u64,
            data.as_ptr() as u64,
            data.len() as u64,
        )
    };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// Reads an entry from the unlocked vault.
pub fn vault_read(name: &str) -> VaultResult<Vec<u8>> {
    let mut buf = alloc::vec![0u8; 96 * 1024];
    let r = unsafe {
        syscall4(
            SYS_VAULT_READ,
            name.as_ptr() as u64,
            name.len() as u64,
            buf.as_ptr() as u64,
            buf.len() as u64,
        )
    };
    if failed(r) || r == ERR_VAULT_TOO_SMALL {
        return Err(r);
    }
    buf.truncate(r as usize);
    Ok(buf)
}

/// Lists entries as `name<TAB>size` lines.
pub fn vault_list() -> VaultResult<String> {
    let mut buf = alloc::vec![0u8; 8192];
    let r = unsafe { syscall3(SYS_VAULT_LIST, buf.as_ptr() as u64, buf.len() as u64, 0) };
    if failed(r) {
        return Err(r);
    }
    let n = (r as usize).min(buf.len());
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// Deletes an entry from the unlocked vault.
pub fn vault_delete(name: &str) -> VaultResult<()> {
    let r = unsafe { syscall3(SYS_VAULT_DELETE, name.as_ptr() as u64, name.len() as u64, 0) };
    if r == 0 { Ok(()) } else { Err(r) }
}

// --- High-level file helpers -------------------------------------------------

/// Reads a whole file into memory.
pub fn read_file(path: &str) -> Result<Vec<u8>> {
    let fd = open_read(path)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    let res = loop {
        let n = read(fd, &mut buf);
        if n < 0 {
            break Err(SysError);
        }
        if n == 0 {
            break Ok(());
        }
        out.extend_from_slice(&buf[..n as usize]);
    };
    let closed = close(fd);
    res?;
    if closed < 0 {
        return Err(SysError);
    }
    Ok(out)
}

/// Reads a whole file and checks that it is valid UTF-8.
pub fn read_to_string(path: &str) -> Result<String> {
    let bytes = read_file(path)?;
    String::from_utf8(bytes).map_err(|_| SysError)
}

/// Creates or replaces `path` with `data` and flushes it to disk.
pub fn write_file(path: &str, data: &[u8]) -> Result<()> {
    let fd = create_file(path)?;
    let res = write_all_fd(fd, data);
    let closed = close(fd);
    res?;
    if closed < 0 {
        return Err(SysError);
    }
    Ok(())
}

/// Deletes `path` from the boot volume.
pub fn delete_file(path: &str) -> Result<()> {
    if unlink(path) < 0 { Err(SysError) } else { Ok(()) }
}

/// Returns true when `path` can be opened.
pub fn exists(path: &str) -> bool {
    let fd = open(path);
    if fd < 0 {
        return false;
    }
    close(fd as u64);
    true
}

/// One directory entry from [`list_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
}

/// Lists a directory of the boot volume, parsing the newline-separated listing.
pub fn list_dir(path: &str) -> Result<Vec<DirEntry>> {
    let mut buf = alloc::vec![0u8; 4096];
    let n = readdir(path, &mut buf);
    if n < 0 {
        return Err(SysError);
    }
    let text = core::str::from_utf8(&buf[..n as usize]).map_err(|_| SysError)?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (name, is_dir) = match line.strip_suffix('/') {
            Some(name) => (name, true),
            None => (line, false),
        };
        out.push(DirEntry {
            name: String::from(name),
            is_dir,
        });
    }
    Ok(out)
}

// --- Strings, argv and output helpers ---------------------------------------

/// Converts a C string pointer from argv into a `&str` (empty on invalid UTF-8).
///
/// # Safety
/// `ptr` must be a valid NUL-terminated string in user memory.
pub unsafe fn cstr(ptr: *const u8) -> &'static str {
    if ptr.is_null() {
        return "";
    }
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    core::str::from_utf8(bytes).unwrap_or("")
}

/// Returns the `index`-th argument as a `&str` (empty string when out of range).
///
/// # Safety
/// `argv` must point at `argc` valid string pointers (with a NULL terminator).
pub unsafe fn arg(argc: i64, argv: *const *const u8, index: i64) -> &'static str {
    if index < 0 || index >= argc || argv.is_null() {
        return "";
    }
    let p = unsafe { *argv.offset(index as isize) };
    unsafe { cstr(p) }
}

/// Copies `src` into a fixed buffer and returns the used prefix as `&str`.
pub fn copy_into<'a>(buf: &'a mut [u8], src: &str) -> &'a str {
    let n = src.len().min(buf.len());
    buf[..n].copy_from_slice(&src.as_bytes()[..n]);
    // Only used with ASCII paths; be defensive about UTF-8 boundaries.
    match core::str::from_utf8(&buf[..n]) {
        Ok(s) => s,
        Err(e) => unsafe { core::str::from_utf8_unchecked(&buf[..e.valid_up_to()]) },
    }
}

/// Parses a signed decimal integer (surrounding whitespace allowed).
pub fn parse_i64(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok()
}

/// Parses a decimal integer (surrounding whitespace allowed).
pub fn parse_u64(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok()
}

/// Formats `value` in decimal into `buf` and returns the used suffix.
pub fn fmt_u64<'a>(buf: &'a mut [u8; 20], mut value: u64) -> &'a str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    unsafe { core::str::from_utf8_unchecked(&buf[i..]) }
}

/// Formats a signed decimal integer into `buf` and returns the used suffix.
pub fn fmt_i64<'a>(buf: &'a mut [u8; 24], value: i64) -> &'a str {
    if value >= 0 {
        let mut inner = [0u8; 20];
        let s = fmt_u64(&mut inner, value as u64);
        let n = s.len();
        buf[..n].copy_from_slice(s.as_bytes());
        unsafe { core::str::from_utf8_unchecked(&buf[..n]) }
    } else {
        let mut inner = [0u8; 20];
        let s = fmt_u64(&mut inner, value.unsigned_abs());
        let n = s.len();
        buf[0] = b'-';
        buf[1..1 + n].copy_from_slice(s.as_bytes());
        unsafe { core::str::from_utf8_unchecked(&buf[..1 + n]) }
    }
}

/// Last path component of `path` (`"/a/b"` -> `"b"`, `"/"` -> `"/"`).
pub fn basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    match trimmed.rfind('/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    }
}

/// Parent directory of `path` (`"/a/b"` -> `"/a"`, `"/a"` -> `"/"`).
pub fn dirname(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/",
        Some(pos) => &trimmed[..pos],
    }
}

/// Joins `dir` and `name` into `buf`, returning the joined path.
pub fn join_path<'a>(dir: &str, name: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    let dir = dir.trim_end_matches('/');
    let total = if dir.is_empty() { 1 } else { dir.len() + 1 } + name.len();
    if total > buf.len() || name.is_empty() {
        return None;
    }
    let mut n;
    if dir.is_empty() {
        buf[0] = b'/';
        n = 1;
    } else {
        buf[..dir.len()].copy_from_slice(dir.as_bytes());
        n = dir.len();
        buf[n] = b'/';
        n += 1;
    }
    buf[n..n + name.len()].copy_from_slice(name.as_bytes());
    core::str::from_utf8(&buf[..n + name.len()]).ok()
}

/// Writes a decimal integer to stdout.
pub fn print_num(mut value: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let s = unsafe { core::str::from_utf8_unchecked(&buf[i..]) };
    print(s);
}

/// `core::fmt::Write` adapter that sends formatted output to stdout/stderr.
pub struct Out {
    pub fd: u64,
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_all(self.fd, s.as_bytes());
        Ok(())
    }
}

/// Formats `args` to stdout (fd 1) or stderr (fd 2).
pub fn fprint(fd: u64, args: fmt::Arguments<'_>) {
    let _ = Out { fd }.write_fmt(args);
}

/// Formats into a freshly allocated `String`.
pub fn format_args_to_string(args: fmt::Arguments<'_>) -> String {
    let mut s = String::new();
    let _ = s.write_fmt(args);
    s
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::fprint(1, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! eprint {
    ($($arg:tt)*) => { $crate::fprint(2, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { $crate::fprint(1, format_args!("{}\n", format_args!($($arg)*))) };
}

#[macro_export]
macro_rules! eprintln {
    ($($arg:tt)*) => { $crate::fprint(2, format_args!("{}\n", format_args!($($arg)*))) };
}

// --- Heap over mmap ----------------------------------------------------------

const BLOCK_HDR: usize = 16;
const MIN_BLOCK: usize = 16;
const CHUNK_SIZE: usize = 64 * 1024;

#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

struct Heap;

static HEAP_LOCK: AtomicBool = AtomicBool::new(false);
static mut HEAP_FREE: *mut FreeBlock = ptr::null_mut();

#[global_allocator]
static ALLOCATOR: Heap = Heap;

fn heap_lock() {
    while HEAP_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn heap_unlock() {
    HEAP_LOCK.store(false, Ordering::Release);
}

fn align_up(value: usize, align: usize) -> usize {
    (value + (align - 1)) & !(align - 1)
}

unsafe fn push_free(addr: usize, size: usize) {
    if size < MIN_BLOCK {
        return;
    }
    let block = addr as *mut FreeBlock;
    unsafe {
        *block = FreeBlock {
            size,
            next: HEAP_FREE,
        };
        HEAP_FREE = block;
    }
}

/// First-fit carve of a `size`-byte (already 8-byte-rounded) allocation with `align`
/// alignment out of the free list. Must be called with the heap lock held.
unsafe fn alloc_from_free(size: usize, align: usize) -> *mut u8 {
    let mut prev: *mut FreeBlock = ptr::null_mut();
    let mut cur = unsafe { HEAP_FREE };
    while !cur.is_null() {
        let cur_addr = cur as usize;
        let block_size = unsafe { (*cur).size };
        let block_next = unsafe { (*cur).next };
        let block_end = cur_addr + block_size;
        let user_start = align_up(cur_addr + BLOCK_HDR, align);
        let Some(user_end) = user_start.checked_add(size) else {
            return ptr::null_mut();
        };
        if user_start >= cur_addr + BLOCK_HDR && user_end <= block_end {
            // Unlink the block.
            unsafe {
                if prev.is_null() {
                    HEAP_FREE = block_next;
                } else {
                    (*prev).next = block_next;
                }
            }
            let hdr_addr = user_start - BLOCK_HDR;
            let lead = hdr_addr - cur_addr;
            let trailing = block_end - user_end;
            if lead >= MIN_BLOCK {
                unsafe { push_free(cur_addr, lead) };
            }
            if trailing >= MIN_BLOCK {
                unsafe { push_free(user_end, trailing) };
            }
            return user_start as *mut u8;
        }
        prev = cur;
        cur = block_next;
    }
    ptr::null_mut()
}

/// Maps a new zeroed heap chunk with `mmap` and pushes it onto the free list.
unsafe fn grow_heap(min_size: usize, align: usize) -> bool {
    let want = align_up(
        (min_size + align + BLOCK_HDR).max(CHUNK_SIZE),
        PAGE_SIZE,
    );
    match mmap(0, want, PROT_READ | PROT_WRITE) {
        Ok(base) => {
            unsafe { push_free(base as usize, want) };
            true
        }
        Err(_) => false,
    }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        let size = align_up(layout.size(), 8);
        let align = layout.align().max(8);
        heap_lock();
        let mut out = unsafe { alloc_from_free(size, align) };
        if out.is_null() && unsafe { grow_heap(size, align) } {
            out = unsafe { alloc_from_free(size, align) };
        }
        heap_unlock();
        out
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        let size = BLOCK_HDR + align_up(layout.size(), 8);
        heap_lock();
        unsafe { push_free(ptr as usize - BLOCK_HDR, size) };
        heap_unlock();
    }
}

// --- Entry point -------------------------------------------------------------

global_asm!(
    ".text",
    ".global _start",
    "_start:",
    // The kernel's initial frame already passes argc in rdi and argv in rsi;
    // rsp is the 16-byte-aligned top of the mapped user stack below the argv block.
    "    xor ebp, ebp",
    "    and rsp, -16",
    "    call __user_start",
    "    ud2",
);

unsafe extern "C" {
    fn user_main(argc: i64, argv: *const *const u8) -> i64;
}

#[unsafe(no_mangle)]
pub extern "C" fn __user_start(argc: i64, argv: *const *const u8) -> ! {
    let code = unsafe { user_main(argc, argv) };
    exit(code);
}

// --- Freestanding runtime support ---------------------------------------------

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    eprint("userland: panic\n");
    exit(101);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut core::ffi::c_void, src: *const core::ffi::c_void, n: usize) -> *mut core::ffi::c_void {
    let d = dst as *mut u8;
    let s = src as *const u8;
    let mut i = 0;
    while i < n {
        unsafe { *d.add(i) = *s.add(i) };
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut core::ffi::c_void, src: *const core::ffi::c_void, n: usize) -> *mut core::ffi::c_void {
    let d = dst as *mut u8;
    let s = src as *const u8;
    if (d as usize) < (s as usize) {
        let mut i = 0;
        while i < n {
            unsafe { *d.add(i) = *s.add(i) };
            i += 1;
        }
    } else {
        let mut i = n;
        while i > 0 {
            i -= 1;
            unsafe { *d.add(i) = *s.add(i) };
        }
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut core::ffi::c_void, c: i32, n: usize) -> *mut core::ffi::c_void {
    let d = dst as *mut u8;
    let mut i = 0;
    while i < n {
        unsafe { *d.add(i) = c as u8 };
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(a: *const core::ffi::c_void, b: *const core::ffi::c_void, n: usize) -> i32 {
    let x = a as *const u8;
    let y = b as *const u8;
    let mut i = 0;
    while i < n {
        let xa = unsafe { *x.add(i) };
        let yb = unsafe { *y.add(i) };
        if xa != yb {
            return xa as i32 - yb as i32;
        }
        i += 1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(a: *const core::ffi::c_void, b: *const core::ffi::c_void, n: usize) -> i32 {
    unsafe { memcmp(a, b, n) }
}


// --- Ring-3 window API -------------------------------------------------------

/// Event kinds delivered by `win_poll` (see `WinEvent`).
pub const WIN_EV_NONE: u32 = 0;
pub const WIN_EV_MOUSE_MOVE: u32 = 1;
pub const WIN_EV_MOUSE_DOWN: u32 = 2;
pub const WIN_EV_MOUSE_UP: u32 = 3;
pub const WIN_EV_KEY_DOWN: u32 = 4;
pub const WIN_EV_KEY_UP: u32 = 5;
pub const WIN_EV_CLOSE: u32 = 6;
/// The window was resized (edge drag, maximize or restore): `x`/`y` hold the
/// new content width/height and `key` is 1 when the window is maximized.
pub const WIN_EV_RESIZE: u32 = 7;

/// Mouse button bits in `WinEvent::buttons`.
pub const WIN_BTN_LEFT: u32 = 1;

/// Input event from a window's queue (24 bytes, little-endian).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WinEvent {
    pub kind: u32,
    pub buttons: u32,
    pub x: i32,
    pub y: i32,
    pub key: u32,
    pub pad: u32,
}

impl WinEvent {
    /// True when a `WIN_EV_RESIZE` event reports a maximized window.
    pub fn maximized(&self) -> bool {
        (self.key & 1) != 0
    }
}

/// The shared pixel surface of a window: `width * height` `0x00RRGGBB` pixels
/// mapped writable into the calling task. It is the task's single back buffer:
/// draw into it, then call [`win_present`] to publish the frame atomically.
/// After a `WIN_EV_RESIZE` event the surface has moved (new pointer and size),
/// so call `win_surface(wid)` again before painting.
#[derive(Clone, Copy)]
pub struct WinSurface {
    pub ptr: *mut u32,
    pub len: usize,
    pub width: i32,
    pub height: i32,
}

/// Creates a window `width x height` (content pixels) titled `title`. Returns
/// the window id on success.
pub fn win_create(title: &str, width: i32, height: i32) -> Result<u64> {
    let r = unsafe {
        syscall4(
            SYS_WIN_CREATE,
            title.as_ptr() as u64,
            title.len() as u64,
            width as u64,
            height as u64,
        )
    };
    if failed(r) { Err(SysError) } else { Ok(r) }
}

/// Looks up the shared pixel buffer mapped for `wid`.
pub fn win_surface(wid: u64) -> Result<WinSurface> {
    let mut info = [0u64; 4];
    let r = unsafe {
        syscall3(SYS_WIN_SURFACE, wid, info.as_mut_ptr() as u64, 0)
    };
    if failed(r) {
        return Err(SysError);
    }
    Ok(WinSurface {
        ptr: info[0] as *mut u32,
        len: info[1] as usize,
        width: info[2] as i32,
        height: info[3] as i32,
    })
}

/// Presents the window: atomically copies the shared surface into the kernel's
/// front buffer and marks the window dirty so the compositor repaints it.
pub fn win_present(wid: u64) -> Result<()> {
    let r = unsafe { syscall3(SYS_WIN_PRESENT, wid, 0, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Destroys `wid` and releases its surface.
pub fn win_close(wid: u64) -> Result<()> {
    let r = unsafe { syscall3(SYS_WIN_CLOSE, wid, 0, 0) };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Changes the window title shown in the title bar.
pub fn win_title(wid: u64, title: &str) -> Result<()> {
    let r = unsafe {
        syscall3(SYS_WIN_TITLE, wid, title.as_ptr() as u64, title.len() as u64)
    };
    if failed(r) { Err(SysError) } else { Ok(()) }
}

/// Drains queued input events for `wid` into `events`; returns the count (0
/// when the queue is empty).
pub fn win_poll(wid: u64, events: &mut [WinEvent]) -> Result<usize> {
    let r = unsafe {
        syscall3(
            SYS_WIN_POLL,
            wid,
            events.as_mut_ptr() as u64,
            events.len() as u64,
        )
    };
    if failed(r) { Err(SysError) } else { Ok(r as usize) }
}
