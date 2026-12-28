//! Minimal Rust userland runtime for Rust OS ring-3 programs.
//!
//! Provides the syscall wrappers (write/exit/yield/getpid/getticks/exec/spawn/wait/
//! open/read/close/readdir), `_start` (reads argc/argv from the initial stack and
//! calls the binary's `user_main`), string/argv helpers, a panic handler and the
//! mem* intrinsics normally supplied by a C library.
//!
//! A program is a \`#![no_std] #![no_main]\` binary that defines
//! `#[unsafe(no_mangle)] pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64`.

#![no_std]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::panic::PanicInfo;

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

/// Return value of the kernel for failed syscalls.
pub const ERR: u64 = u64::MAX;
/// High bit of a wait status: the child died from a fault; low bits hold the vector.
pub const WAIT_FAULT_BIT: u64 = 1 << 63;

pub const MAX_ARGS: usize = 16;

// --- Raw syscall entry -------------------------------------------------------

/// Issues a syscall with up to four arguments. \`rcx\` and \`r11\` are clobbered by the
/// \`syscall\` instruction (and the kernel's iretq return path).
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

#[inline]
pub unsafe fn syscall3(number: u64, a0: u64, a1: u64, a2: u64) -> u64 {
    unsafe { syscall4(number, a0, a1, a2, 0) }
}

// --- Typed wrappers ----------------------------------------------------------

/// Writes \`buf\` to \`fd\` (1 = stdout, 2 = stderr). Loops until everything is written.
pub fn write_all(fd: u64, mut buf: &[u8]) {
    while !buf.is_empty() {
        let n = unsafe { syscall3(SYS_WRITE, fd, buf.as_ptr() as u64, buf.len() as u64) };
        if n == ERR || n == 0 {
            break;
        }
        buf = &buf[(n as usize).min(buf.len())..];
    }
}

pub fn print(s: &str) {
    write_all(1, s.as_bytes());
}

pub fn eprint(s: &str) {
    write_all(2, s.as_bytes());
}

/// Terminates the calling task with exit \`code\`.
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
        syscall3(SYS_YIELD, 0, 0, 0);
    }
}

pub fn getpid() -> u64 {
    unsafe { syscall3(SYS_GETPID, 0, 0, 0) }
}

pub fn getticks() -> u64 {
    unsafe { syscall3(SYS_GETTICKS, 0, 0, 0) }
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
    unsafe {
        syscall4(
            number,
            path.as_ptr() as u64,
            path.len() as u64,
            argv_ptr,
            n as u64,
        )
    }
}

/// Replaces the current program image with \`path\` from the boot volume. On success
/// this never returns (the kernel returns straight into the new entry point). Returns
/// \`ERR\` on failure and leaves the caller running.
pub fn exec(path: &str, args: &[&str]) -> u64 {
    args_call(SYS_EXEC, path, args)
}

/// Spawns \`path\` as a child of the caller. Returns the child pid, or \`ERR\`.
pub fn spawn(path: &str, args: &[&str]) -> u64 {
    args_call(SYS_SPAWN, path, args)
}

/// Waits for a child (\`pid\` = 0 waits for any child) and returns its wait status:
/// the exit code, or \`WAIT_FAULT_BIT | vector\` on a fault; \`ERR\` if no child matches.
pub fn wait(pid: u64) -> u64 {
    unsafe { syscall3(SYS_WAIT, pid, 0, 0) }
}

/// Opens a file from the boot volume; returns a file descriptor (>= 3) or -1.
pub fn open(path: &str) -> i64 {
    let r = unsafe { syscall3(SYS_OPEN, path.as_ptr() as u64, path.len() as u64, 0) };
    if r == ERR { -1 } else { r as i64 }
}

/// Reads up to \`buf.len()\` bytes from \`fd\` (0 = COM1 input). Returns the byte count
/// (0 at end of file / no input yet) or -1 on error.
pub fn read(fd: u64, buf: &mut [u8]) -> i64 {
    let r = unsafe { syscall3(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) };
    if r == ERR { -1 } else { r as i64 }
}

/// Closes a file descriptor. Returns 0 or -1.
pub fn close(fd: u64) -> i64 {
    let r = unsafe { syscall3(SYS_CLOSE, fd, 0, 0) };
    if r == ERR { -1 } else { 0 }
}

/// Lists a directory of the boot volume into \`buf\`. Returns the number of bytes
/// written (newline-separated entries, directories end with \`/\`), or -1 on error.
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
    if r == ERR { -1 } else { r as i64 }
}

// --- Strings, argv and output helpers ---------------------------------------

/// Converts a C string pointer from argv into a \`&str\` (empty on invalid UTF-8).
///
/// # Safety
/// \`ptr\` must be a valid NUL-terminated string in user memory.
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

/// Returns the \`index\`-th argument as a \`&str\` (empty string when out of range).
///
/// # Safety
/// \`argv\` must point at \`argc\` valid string pointers (with a NULL terminator).
pub unsafe fn arg(argc: i64, argv: *const *const u8, index: i64) -> &'static str {
    if index < 0 || index >= argc || argv.is_null() {
        return "";
    }
    let p = unsafe { *argv.offset(index as isize) };
    unsafe { cstr(p) }
}

/// Copies \`src\` into a fixed buffer and returns the used prefix as \`&str\`.
pub fn copy_into<'a>(buf: &'a mut [u8], src: &str) -> &'a str {
    let n = src.len().min(buf.len());
    buf[..n].copy_from_slice(&src.as_bytes()[..n]);
    // Only used with ASCII paths; be defensive about UTF-8 boundaries.
    match core::str::from_utf8(&buf[..n]) {
        Ok(s) => s,
        Err(e) => unsafe { core::str::from_utf8_unchecked(&buf[..e.valid_up_to()]) },
    }
}

/// Writes a decimal integer to stdout/stderr (and returns it as a formatted value via
/// the \`fmt::Write\` adapter below).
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

/// \`core::fmt::Write\` adapter that sends formatted output to stdout/stderr.
pub struct Out {
    pub fd: u64,
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_all(self.fd, s.as_bytes());
        Ok(())
    }
}

/// Formats \`args\` to stdout (fd 1) or stderr (fd 2).
pub fn fprint(fd: u64, args: fmt::Arguments<'_>) {
    let _ = Out { fd }.write_fmt(args);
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
