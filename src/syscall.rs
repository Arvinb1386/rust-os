//! System call layer: the `syscall` instruction entry trampoline and kernel handlers.
//!
//! ABI (registers, modelled after Linux x86_64):
//!   rax = syscall number; rdi, rsi, rdx, r10 = arguments; return value in rax.
//!   rcx and r11 are clobbered by `syscall` (they carry user RIP/RFLAGS).
//!
//! Syscalls:
//!   1  write(fd, buf, len)                 -> bytes written (fd 1/2 -> COM1 + capture)
//!   2  exit(code)                          -> terminates the calling task
//!   3  yield()                             -> gives the rest of the slice to the next task
//!   4  getpid()                            -> task id
//!   5  getticks()                          -> timer ticks since boot
//!   6  exec(path, len, argv, argc)         -> replaces the caller with `path` (no return on success)
//!   7  spawn(path, len, argv, argc)        -> child pid, or u64::MAX on error
//!   8  wait(pid)                           -> exit status (pid 0 = any child), u64::MAX if none
//!   9  open(path, len, flags)              -> fd (>= 3), or u64::MAX
//!   10 read(fd, buf, len)                  -> bytes read (fd 0 = COM1 input)
//!   11 close(fd)                           -> 0 or u64::MAX
//!   12 readdir(path, len, buf, cap)        -> newline-separated listing bytes, u64::MAX on error
//!   13 unlink(path, len)                   -> 0 or u64::MAX
//!   14 mmap(addr_hint, len, prot)          -> mapped user address or u64::MAX
//!   15 munmap(addr, len)                   -> 0 or u64::MAX
//!   16 svc_register(&SvcReg)               -> service id or u64::MAX
//!   17 svc_update(pid, state, status)      -> 0 or u64::MAX
//!   18 svc_list(buf, cap)                  -> bytes written or u64::MAX
//!   19 svc_control(name, len, op)          -> 0 or u64::MAX
//!   20 svc_poll(buf, cap)                  -> bytes written (0 = queue empty)
//!   21 kill(pid)                           -> 0 or u64::MAX (caller's children only)
//!   22 try_wait(pid)                       -> wait status, WAIT_STILL_RUNNING or u64::MAX
//!   23 socket(domain, type, protocol)      -> fd or u64::MAX (AF_INET=2, SOCK_STREAM=1, SOCK_DGRAM=2)
//!   24 bind(fd, addr_ptr)                  -> 0 or u64::MAX
//!   25 connect(fd, addr_ptr)               -> 0 or u64::MAX
//!   26 listen(fd, backlog)                 -> 0 or u64::MAX
//!   27 accept(fd, addr_ptr)                -> new fd or u64::MAX (peer sockaddr written to addr_ptr)
//!   28 send(fd, buf, len)                  -> bytes sent or u64::MAX
//!   29 recv(fd, buf, len)                  -> bytes read (0 = EOF) or u64::MAX
//!   30 sendto(fd, buf, len, addr_ptr)      -> bytes sent or u64::MAX
//!   31 recvfrom(fd, buf, len, addr_ptr)    -> bytes read (0 = EOF) or u64::MAX
//!   32 shutdown(fd, how)                   -> 0 or u64::MAX (0=read, 1=write, 2=both)
//!   33 audio_tone(freq_hz, duration_ms)   -> 0 or u64::MAX (blocking AC'97 tone playback)
//!   34 audio_pcm(ptr, count)              -> 0 or u64::MAX (mono i16 samples at 48 kHz from user memory)
//!   35 reg_get(&req)                      -> bytes written or u64::MAX (req: 6 u64s)
//!   36 reg_set(&req)                      -> 0 or u64::MAX (req: 7 u64s)
//!   37 reg_list(&req)                     -> bytes written or u64::MAX (req: 4 u64s)
//!   38 reg_delete(&req)                   -> 0 or u64::MAX (req: 4 u64s)
//!   39 spawn_caps(path,len,argv,argc)     -> child pid, or u64::MAX; mask in r8 (u32)
//!   40 exec_caps(path,len,argv,argc)      -> like exec, drops to mask in r8 (u32)
//!   41 caps_get()                         -> current capability mask (u32)
//!   42 caps_drop(mask)                    -> remaining mask (bits in `mask` removed)
//!   43 tasks(buf, cap)                    -> task listing with caps (bytes)
//!   57 lseek(fd, offset, whence)          -> new offset or u64::MAX (0=SET,1=CUR,2=END)
//!   58 mkdir(path, len)                   -> 0 or u64::MAX
//!   59 rmdir(path, len)                   -> 0 or u64::MAX
//!   60 rename(old, old_len, new, new_len) -> 0 or u64::MAX
//!   61 stat(path, len, buf, cap)          -> "dir <name>" / "file <size> <name>" bytes
//!
//! Sandbox: every task holds a u32 capability mask (`crate::sandbox`). A syscall
//! that needs a capability the task does not hold returns [`crate::sandbox::ERR_CAP_DENIED`]
//! (`u64::MAX - 2`, `-3`/`-EPERM`) and logs `[SANDBOX] denied ...` to COM1.
//! `spawn_caps`/`exec_caps` can only remove bits relative to the caller.
//!
//! Registry requests are arrays of little-endian u64 fields in user memory:
//!   reg_get    [key_ptr, key_len, val_ptr, val_len, out_ptr, out_cap]
//!   reg_set    [key_ptr, key_len, val_ptr, val_len, data_ptr, data_len, type]
//!   reg_list   [key_ptr, key_len, out_ptr, out_cap]
//!   reg_delete [key_ptr, key_len, val_ptr, val_len]  (val_len == 0 deletes the key)
//! `type` is REG_SZ=1, REG_BINARY=3 or REG_DWORD=4; DWORD data is 4 little-endian bytes.
//!
//! A socket address is 8 bytes: family u16 LE (AF_INET=2), port u16 LE, IPv4 [u8; 4].
//!
//! `argv` is an array of `{ ptr: u64, len: u64 }` entries in user memory. Wait status is
//! the exit code, or `WAIT_FAULT_BIT | vector` when the child was killed by a fault.

use core::arch::global_asm;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::gdt::{USER_CODE_SELECTOR, USER_DATA_SELECTOR};
use crate::interrupts::ticks;
use crate::program;
use crate::serial;
use crate::service;
use crate::task;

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

/// Wrong passphrase or tampered vault header/ciphertext (AEAD tag mismatch).
pub const ERR_VAULT_AUTH: u64 = u64::MAX - 20;
/// Vault state error: locked, already unlocked, or vault already exists.
pub const ERR_VAULT_STATE: u64 = u64::MAX - 21;
/// Destination buffer too small for the decrypted entry.
pub const ERR_VAULT_TOO_SMALL: u64 = u64::MAX - 22;
/// `SYS_WIN32_BASE + stub id` dispatches a `kernel32.dll` call (see `src/win32`).
pub const SYS_WIN32_BASE: u64 = 0x1000;

/// User RSP captured at `syscall` entry (single CPU, interrupts are off until it is saved).
#[unsafe(no_mangle)]
static mut SYSCALL_USER_RSP: u64 = 0;
/// Kernel stack top of the running task, loaded immediately after the entry.
#[unsafe(no_mangle)]
static mut SYSCALL_KERNEL_RSP: u64 = 0;

/// Points the next `syscall` entry at `top` (top of the current task's kernel stack).
pub fn set_kernel_rsp(top: u64) {
    unsafe {
        SYSCALL_KERNEL_RSP = top;
    }
}

// Builds a full InterruptFrame on the kernel stack so the syscall goes through the
// same dispatcher / task-switch path as hardware interrupts, then returns with iretq.
global_asm!(
    ".text",
    ".global syscall_entry",
    "syscall_entry:",
    // rcx = user RIP, r11 = user RFLAGS, rsp = user RSP, IF = 0 (SFMASK).
    "    mov qword ptr [rip + SYSCALL_USER_RSP], rsp",
    "    mov rsp, qword ptr [rip + SYSCALL_KERNEL_RSP]",
    // ss, rsp, rflags, cs, rip, error_code, vector
    "    push {ss}",
    "    push qword ptr [rip + SYSCALL_USER_RSP]",
    "    push r11",
    "    push {cs}",
    "    push rcx",
    "    push 0",
    "    push {vector}",
    // rax, rcx, rdx, rbx, rbp, rsi, rdi, r8..r15 (same layout as isr_common_stub)
    "    push rax",
    "    push rcx",
    "    push rdx",
    "    push rbx",
    "    push rbp",
    "    push rsi",
    "    push rdi",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    mov rdi, rsp",
    "    and rsp, -16",
    "    call interrupt_dispatch",
    "    mov rsp, rax",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop r11",
    "    pop r10",
    "    pop r9",
    "    pop r8",
    "    pop rdi",
    "    pop rsi",
    "    pop rbp",
    "    pop rbx",
    "    pop rdx",
    "    pop rcx",
    "    pop rax",
    "    add rsp, 16",
    "    iretq",
    ss = const USER_DATA_SELECTOR as u64,
    cs = const USER_CODE_SELECTOR as u64,
    vector = const crate::interrupts::SYSCALL_VECTOR as u64,
);

/// Dispatches a syscall frame (vector 0x80) and returns the frame to resume.
///
/// Usually the same frame (the syscall returns to its caller); `exit`, `wait`, `yield`
/// and `exec` hand back a different frame (or a rewritten one).
pub fn handle(frame: &mut crate::interrupts::InterruptFrame) -> *mut crate::interrupts::InterruptFrame {
    let me = frame as *mut crate::interrupts::InterruptFrame;
    let number = frame.rax;
    let a0 = frame.rdi;
    let a1 = frame.rsi;
    let a2 = frame.rdx;
    let a3 = frame.r10;

    // Capability check: denied syscalls return ERR_CAP_DENIED and log an audit line.
    if let Some(needed) = crate::sandbox::required_cap(number, a0, a2) {
        let have = task::current_caps();
        if have & needed == 0 {
            crate::sandbox::audit_deny(
                task::current_id(),
                task::current_name(),
                number,
                needed,
                have,
            );
            frame.rax = crate::sandbox::ERR_CAP_DENIED;
            frame.rcx = 0;
            return me;
        }
    }

    let ret: u64 = match number {
        SYS_WRITE => sys_write(a0, a1, a2),
        SYS_EXIT => {
            // Switches to the next task (or back to the kernel); never returns here.
            return task::exit_current(a0 as i64, frame);
        }
        SYS_YIELD => {
            return task::yield_current(frame);
        }
        SYS_GETPID => task::current_id() as u64,
        SYS_GETTICKS => ticks(),
        SYS_EXEC => {
            let Ok((path, args)) = read_call_args(a0, a1, a2, a3) else {
                frame.rax = u64::MAX;
                frame.rcx = 0;
                return me;
            };
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            match program::exec_path(&path, &refs, frame) {
                Ok(next) => return next,
                Err(_) => {
                    frame.rax = u64::MAX;
                    frame.rcx = 0;
                    return me;
                }
            }
        }
        SYS_SPAWN | SYS_SPAWN_CAPS => {
            let requested = if number == SYS_SPAWN_CAPS {
                frame.r8 as u32
            } else {
                crate::sandbox::CAP_ALL
            };
            match read_call_args(a0, a1, a2, a3) {
                Ok((path, args)) => {
                    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                    let name = if requested == crate::sandbox::CAP_ALL {
                        "program"
                    } else {
                        "sandboxed"
                    };
                    match program::spawn_path_caps(
                        name,
                        &path,
                        &refs,
                        Some(task::current_id()),
                        requested,
                    ) {
                        Ok(pid) => pid as u64,
                        Err(_) => u64::MAX,
                    }
                }
                Err(_) => u64::MAX,
            }
        }
        SYS_EXEC_CAPS => {
            let Ok((path, args)) = read_call_args(a0, a1, a2, a3) else {
                frame.rax = u64::MAX;
                frame.rcx = 0;
                return me;
            };
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            match program::exec_path_caps(&path, &refs, frame, Some(frame.r8 as u32)) {
                Ok(next) => return next,
                Err(_) => {
                    frame.rax = u64::MAX;
                    frame.rcx = 0;
                    return me;
                }
            }
        }
        SYS_CAPS_GET => task::current_caps() as u64,
        SYS_CAPS_DROP => task::drop_current_caps(a0 as u32) as u64,
        SYS_TASKS => {
            let text = task::tasks_caps_text();
            sys_copy_text(a0, a1, &text)
        }
        SYS_WAIT => {
            return task::wait_current(a0, frame);
        }
        SYS_OPEN => match read_user_path(a0, a1) {
            Ok(path) => task::open_current(&path, a2),
            Err(_) => u64::MAX,
        },
        SYS_READ => sys_read(a0, a1, a2),
        SYS_CLOSE => task::close_current(a0),
        SYS_READDIR => sys_readdir(a0, a1, a2, a3),
        SYS_UNLINK => match read_user_path(a0, a1) {
            Ok(path) => {
                if program::delete_file(&path).is_ok() {
                    0
                } else {
                    u64::MAX
                }
            }
            Err(_) => u64::MAX,
        },
        SYS_MMAP => task::mmap_current(a0, a1, a2),
        SYS_MUNMAP => task::munmap_current(a0, a1),
        SYS_SERVICE_REGISTER => sys_service_register(a0),
        SYS_SERVICE_UPDATE => {
            if service::update(a0 as u32, a1, a2) {
                0
            } else {
                u64::MAX
            }
        }
        SYS_SERVICE_LIST => {
            let text = service::list_text();
            sys_copy_text(a0, a1, &text)
        }
        SYS_SERVICE_CONTROL => match read_user_str(a0, a1, service::MAX_NAME + 16) {
            Ok(name) => match service::request_control(a2, &name) {
                Ok(()) => 0,
                Err(_) => u64::MAX,
            },
            Err(_) => u64::MAX,
        },
        SYS_SERVICE_POLL => match service::next_control() {
            Some((op, name)) => {
                let text = format!("{} {}\n", op, name);
                sys_copy_text(a0, a1, &text)
            }
            None => 0,
        },
        SYS_KILL => {
            if task::kill_child(a0 as u32) {
                0
            } else {
                u64::MAX
            }
        }
        SYS_TRYWAIT => {
            return task::try_wait_current(a0, frame);
        }
        SYS_SOCKET => sys_socket(a0, a1),
        SYS_BIND => sys_bind(a0, a1),
        SYS_CONNECT => sys_connect(a0, a1),
        SYS_LISTEN => sys_listen(a0, a1),
        SYS_ACCEPT => sys_accept(a0, a1),
        SYS_SEND => sys_send(a0, a1, a2, None),
        SYS_RECV => sys_recv(a0, a1, a2, 0, false),
        SYS_SENDTO => sys_sendto(a0, a1, a2, a3),
        SYS_RECVFROM => sys_recv(a0, a1, a2, a3, true),
        SYS_SHUTDOWN => sys_shutdown(a0, a1),
        SYS_AUDIO_TONE => sys_audio_tone(a0, a1),
        SYS_AUDIO_PCM => sys_audio_pcm(a0, a1),
        SYS_REG_GET => sys_reg_get(a0),
        SYS_REG_SET => sys_reg_set(a0),
        SYS_REG_LIST => sys_reg_list(a0),
        SYS_REG_DELETE => sys_reg_delete(a0),
        SYS_VAULT_CREATE => sys_vault_create(a0, a1, a2),
        SYS_VAULT_UNLOCK => sys_vault_unlock(a0, a1),
        SYS_VAULT_READ => sys_vault_read(a0, a1, a2, a3),
        SYS_VAULT_WRITE => sys_vault_write(a0, a1, a2, a3),
        SYS_VAULT_LIST => sys_vault_list(a0, a1),
        SYS_VAULT_LOCK => vault_error(crate::disk_crypto::lock()),
        SYS_VAULT_DELETE => sys_vault_delete(a0, a1),
        SYS_WIN_CREATE => match read_user_str(a0, a1, crate::window::MAX_TITLE_LEN) {
            Ok(title) => crate::window::create_current(&title, a2 as u32, a3 as u32),
            Err(_) => u64::MAX,
        },
        SYS_WIN_SURFACE => sys_win_surface(a0, a1),
        SYS_WIN_PRESENT => bool_u64(crate::window::present(a0, task::current_id())),
        SYS_WIN_CLOSE => bool_u64(crate::window::close_owned(a0, task::current_id())),
        SYS_WIN_TITLE => match read_user_str(a1, a2, crate::window::MAX_TITLE_LEN) {
            Ok(title) => bool_u64(crate::window::set_title(a0, task::current_id(), &title)),
            Err(_) => u64::MAX,
        },
        SYS_WIN_POLL => crate::window::poll_current(a0, task::current_id(), a1, a2),
        SYS_LSEEK => task::seek_current(a0, a1 as i64, a2 as u32),
        SYS_MKDIR => match read_user_path(a0, a1) {
            Ok(path) => {
                if program::mkdir(&path).is_ok() {
                    0
                } else {
                    u64::MAX
                }
            }
            Err(_) => u64::MAX,
        },
        SYS_RMDIR => match read_user_path(a0, a1) {
            Ok(path) => {
                if program::rmdir(&path).is_ok() {
                    0
                } else {
                    u64::MAX
                }
            }
            Err(_) => u64::MAX,
        },
        SYS_RENAME => match (read_user_path(a0, a1), read_user_path(a2, a3)) {
            (Ok(from), Ok(to)) => {
                if program::rename(&from, &to).is_ok() {
                    0
                } else {
                    u64::MAX
                }
            }
            _ => u64::MAX,
        },
        SYS_STAT => match read_user_path(a0, a1) {
            Ok(path) => match program::item_text(&path) {
                Ok(text) => sys_copy_text(a2, a3, &text),
                Err(_) => u64::MAX,
            },
            Err(_) => u64::MAX,
        },
        n if n >= SYS_WIN32_BASE => {
            match crate::win32::api::dispatch((n - SYS_WIN32_BASE) as u32, frame) {
                crate::win32::api::Win32Action::Exit(code) => {
                    return task::exit_current(code, frame);
                }
                crate::win32::api::Win32Action::ExitThread(code) => {
                    return task::exit_thread_current(code, frame);
                }
                crate::win32::api::Win32Action::Switch(next) => {
                    return next;
                }
                crate::win32::api::Win32Action::Redirect => {
                    return me;
                }
                crate::win32::api::Win32Action::Value(v) => v,
            }
        }
        _ => u64::MAX, // ENOSYS
    };

    frame.rax = ret;
    frame.rcx = 0; // rcx/r11 are clobbered by the syscall instruction anyway
    me
}

/// Copies a bounded user-space string (pointer + length) into a kernel `String`.
fn read_user_str(ptr: u64, len: u64, max: usize) -> Result<String, &'static str> {
    let len = len as usize;
    if len == 0 || len > max || len > 128 {
        return Err("bad-str-len");
    }
    let mut raw = [0u8; 128];
    if !task::copy_from_current(ptr, &mut raw[..len]) {
        return Err("bad-str-ptr");
    }
    let s = core::str::from_utf8(&raw[..len]).map_err(|_| "bad-str-utf8")?;
    if s.contains('\0') {
        return Err("bad-str");
    }
    Ok(String::from(s))
}

/// `svc_register`: reads `{ name_ptr, name_len, path_ptr, path_len, pid }` from user memory.
fn sys_service_register(ptr: u64) -> u64 {
    let mut raw = [0u8; 40];
    if !task::copy_from_current(ptr, &mut raw) {
        return u64::MAX;
    }
    let field = |i: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[i * 8..i * 8 + 8]);
        u64::from_le_bytes(b)
    };
    let (name_ptr, name_len, path_ptr, path_len, pid) =
        (field(0), field(1), field(2), field(3), field(4));
    let Ok(name) = read_user_str(name_ptr, name_len, service::MAX_NAME) else {
        return u64::MAX;
    };
    let Ok(path) = read_user_str(path_ptr, path_len, service::MAX_PATH) else {
        return u64::MAX;
    };
    match service::register(&name, &path, pid as u32) {
        Ok(id) => id as u64,
        Err(_) => u64::MAX,
    }
}

/// Copies a text payload into the caller's user buffer, truncating at a UTF-8 boundary.
fn sys_copy_text(buf: u64, cap: u64, text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut n = bytes.len().min(cap.min(4096) as usize);
    while n > 0 && !text.is_char_boundary(n) {
        n -= 1;
    }
    if !task::copy_to_current(buf, &bytes[..n]) {
        return u64::MAX;
    }
    n as u64
}

/// Copies a user-space path (pointer + length) into a kernel `String`.
fn read_user_path(ptr: u64, len: u64) -> Result<String, &'static str> {
    let len = len as usize;
    if len == 0 || len > 255 {
        return Err("bad-path-len");
    }
    let mut raw = [0u8; 255];
    if !task::copy_from_current(ptr, &mut raw[..len]) {
        return Err("bad-path-ptr");
    }
    let s = core::str::from_utf8(&raw[..len]).map_err(|_| "bad-path-utf8")?;
    if !s.starts_with('/') || s.contains('\0') {
        return Err("bad-path");
    }
    Ok(String::from(s))
}

/// Copies a user-space argv array (`argc` entries of `{ ptr: u64, len: u64 }`).
fn read_user_argv(argv_ptr: u64, argc: u64) -> Result<Vec<String>, &'static str> {
    let argc = argc as usize;
    if argc == 0 {
        return Ok(Vec::new());
    }
    if argc > task::MAX_ARGS || argv_ptr == 0 {
        return Err("bad-argc");
    }
    let mut out = Vec::with_capacity(argc);
    for i in 0..argc {
        let addr = argv_ptr
            .checked_add((i * 16) as u64)
            .ok_or("bad-argv-ptr")?;
        let mut ent = [0u8; 16];
        if !task::copy_from_current(addr, &mut ent) {
            return Err("bad-argv-ptr");
        }
        let p_bytes: [u8; 8] = ent[0..8].try_into().map_err(|_| "bad-argv-ent")?;
        let l_bytes: [u8; 8] = ent[8..16].try_into().map_err(|_| "bad-argv-ent")?;
        let p = u64::from_le_bytes(p_bytes);
        let l = u64::from_le_bytes(l_bytes) as usize;
        if l > task::MAX_ARG_LEN {
            return Err("arg-too-long");
        }
        let mut raw = [0u8; task::MAX_ARG_LEN];
        if !task::copy_from_current(p, &mut raw[..l]) {
            return Err("bad-arg-ptr");
        }
        let s = core::str::from_utf8(&raw[..l]).map_err(|_| "bad-arg-utf8")?;
        out.push(String::from(s));
    }
    Ok(out)
}

fn read_call_args(path_ptr: u64, path_len: u64, argv_ptr: u64, argc: u64) -> Result<(String, Vec<String>), &'static str> {
    let path = read_user_path(path_ptr, path_len)?;
    let args = read_user_argv(argv_ptr, argc)?;
    Ok((path, args))
}

/// `read` syscall: fd 0 drains COM1 input, fds >= 3 read from files opened with `open`.
fn sys_read(fd: u64, buf: u64, len: u64) -> u64 {
    if fd == 0 {
        if len == 0 {
            return 0;
        }
        let want = (len as usize).min(256);
        let mut tmp = [0u8; 256];
        let n = serial::read_input(&mut tmp[..want]);
        if n == 0 {
            return 0;
        }
        return if task::copy_to_current(buf, &tmp[..n]) {
            n as u64
        } else {
            u64::MAX
        };
    }
    if fd == 1 || fd == 2 {
        return u64::MAX;
    }
    task::read_current(fd, buf, len)
}

/// `readdir` syscall: copies a newline-separated directory listing into the user buffer.
fn sys_readdir(path_ptr: u64, path_len: u64, buf: u64, cap: u64) -> u64 {
    let Ok(path) = read_user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let Ok(text) = program::list_dir_text(&path) else {
        return u64::MAX;
    };
    let bytes = text.as_bytes();
    let mut n = bytes.len().min(cap.min(4096) as usize);
    while n > 0 && !text.is_char_boundary(n) {
        n -= 1;
    }
    if !task::copy_to_current(buf, &bytes[..n]) {
        return u64::MAX;
    }
    n as u64
}

/// `write(fd, buf, len)`: writes up to 128 bytes to COM1 + console ring + capture
/// buffer for stdout/stderr (fd 1/2), or writes to a writable file fd (>= 3).
fn sys_write(fd: u64, buf: u64, len: u64) -> u64 {
    if fd >= task::FIRST_FILE_FD {
        return task::write_file_current(fd, buf, len);
    }
    if fd != 1 && fd != 2 {
        return u64::MAX;
    }
    let len = len.min(128) as usize;
    if len == 0 {
        return 0;
    }
    let mut tmp = [0u8; 128];
    if !task::copy_from_current(buf, &mut tmp[..len]) {
        return u64::MAX;
    }
    for &b in &tmp[..len] {
        serial::write_byte(b);
    }
    serial::push_output(&tmp[..len]);
    task::capture_output(&tmp[..len]);
    len as u64
}

// --- Vault syscalls ----------------------------------------------------------

fn vault_error(r: Result<(), &'static str>) -> u64 {
    match r {
        Ok(()) => 0,
        Err("bad-passphrase") => ERR_VAULT_AUTH,
        Err("exists") | Err("already-unlocked") | Err("locked") => ERR_VAULT_STATE,
        Err(_) => u64::MAX,
    }
}

/// Copies `len` bytes from user memory, refusing lengths above `max`.
fn read_user_bytes(ptr: u64, len: u64, max: usize) -> Result<Vec<u8>, &'static str> {
    if len > max as u64 {
        return Err("too-large");
    }
    let mut buf = alloc::vec![0u8; len as usize];
    if !task::copy_from_current(ptr, &mut buf) {
        return Err("bad-ptr");
    }
    Ok(buf)
}

fn sys_vault_create(pass_ptr: u64, pass_len: u64, iterations: u64) -> u64 {
    let Ok(pass) = read_user_str(pass_ptr, pass_len, 128) else {
        return u64::MAX;
    };
    let iters = if iterations == 0 {
        crate::disk_crypto::DEFAULT_ITERATIONS
    } else {
        iterations as u32
    };
    vault_error(crate::disk_crypto::create(&pass, iters))
}

fn sys_vault_unlock(pass_ptr: u64, pass_len: u64) -> u64 {
    let Ok(pass) = read_user_str(pass_ptr, pass_len, 128) else {
        return ERR_VAULT_AUTH;
    };
    vault_error(crate::disk_crypto::unlock(&pass))
}

fn sys_vault_read(name_ptr: u64, name_len: u64, buf: u64, cap: u64) -> u64 {
    let Ok(name) = read_user_str(name_ptr, name_len, crate::disk_crypto::MAX_NAME_LEN) else {
        return u64::MAX;
    };
    let Ok(data) = crate::disk_crypto::read_entry(&name) else {
        return u64::MAX;
    };
    if data.len() as u64 > cap {
        return ERR_VAULT_TOO_SMALL;
    }
    if !task::copy_to_current(buf, &data) {
        return u64::MAX;
    }
    data.len() as u64
}

fn sys_vault_write(name_ptr: u64, name_len: u64, data_ptr: u64, data_len: u64) -> u64 {
    let Ok(name) = read_user_str(name_ptr, name_len, crate::disk_crypto::MAX_NAME_LEN) else {
        return u64::MAX;
    };
    let Ok(data) = read_user_bytes(data_ptr, data_len, crate::disk_crypto::MAX_DATA_LEN) else {
        return u64::MAX;
    };
    vault_error(crate::disk_crypto::write_entry(&name, &data))
}

fn sys_vault_list(buf: u64, cap: u64) -> u64 {
    let Ok(text) = crate::disk_crypto::list_entries() else {
        return u64::MAX;
    };
    let bytes = text.as_bytes();
    let mut n = bytes.len().min(cap.min(8192) as usize);
    while n > 0 && !text.is_char_boundary(n) {
        n -= 1;
    }
    if !task::copy_to_current(buf, &bytes[..n]) {
        return u64::MAX;
    }
    n as u64
}

fn bool_u64(ok: bool) -> u64 {
    if ok { 0 } else { u64::MAX }
}

/// `win_surface`: copies `[ptr, byte_len, width, height]` into the user buffer.
fn sys_win_surface(wid: u64, info_ptr: u64) -> u64 {
    let Some((ptr, len, w, h)) = crate::window::surface_info(wid, task::current_id()) else {
        return u64::MAX;
    };
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&ptr.to_le_bytes());
    raw[8..16].copy_from_slice(&len.to_le_bytes());
    raw[16..24].copy_from_slice(&(w as u64).to_le_bytes());
    raw[24..32].copy_from_slice(&(h as u64).to_le_bytes());
    if task::copy_to_current(info_ptr, &raw) { 0 } else { u64::MAX }
}

fn sys_vault_delete(name_ptr: u64, name_len: u64) -> u64 {
    let Ok(name) = read_user_str(name_ptr, name_len, crate::disk_crypto::MAX_NAME_LEN) else {
        return u64::MAX;
    };
    vault_error(crate::disk_crypto::delete_entry(&name))
}

// --- Registry syscalls -------------------------------------------------------

fn read_reg_fields(ptr: u64, count: usize) -> Option<Vec<u64>> {
    if ptr == 0 || count > 8 {
        return None;
    }
    let mut raw = [0u8; 64];
    if !task::copy_from_current(ptr, &mut raw[..count * 8]) {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[i * 8..i * 8 + 8]);
        out.push(u64::from_le_bytes(b));
    }
    Some(out)
}

/// Reads a key/value name; a zero-length field yields an empty name (default value).
fn read_reg_name(ptr: u64, len: u64) -> Option<String> {
    if len == 0 {
        return Some(String::new());
    }
    read_user_str(ptr, len, 128).ok()
}

fn sys_reg_get(req_ptr: u64) -> u64 {
    let Some(f) = read_reg_fields(req_ptr, 6) else {
        return u64::MAX;
    };
    let (Some(key), Some(name)) = (
        read_reg_name(f[0], f[1]),
        read_reg_name(f[2], f[3]),
    ) else {
        return u64::MAX;
    };
    match crate::registry::get_value(&key, &name) {
        Ok(v) => sys_copy_text(f[4], f[5], &v.wire_text()),
        Err(_) => u64::MAX,
    }
}

fn sys_reg_set(req_ptr: u64) -> u64 {
    let Some(f) = read_reg_fields(req_ptr, 7) else {
        return u64::MAX;
    };
    let (Some(key), Some(name)) = (
        read_reg_name(f[0], f[1]),
        read_reg_name(f[2], f[3]),
    ) else {
        return u64::MAX;
    };
    let len = f[5] as usize;
    if len > 2048 {
        return u64::MAX;
    }
    let mut data = alloc::vec![0u8; len];
    if len > 0 && (f[4] == 0 || !task::copy_from_current(f[4], &mut data)) {
        return u64::MAX;
    }
    let value = match f[6] as u32 {
        crate::registry::REG_SZ | crate::registry::REG_EXPAND_SZ => {
            let text = String::from_utf8_lossy(&data);
            crate::registry::Value::Sz(text.trim_end_matches('\0').into())
        }
        crate::registry::REG_DWORD => {
            if data.len() < 4 {
                return u64::MAX;
            }
            crate::registry::Value::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        }
        crate::registry::REG_BINARY => crate::registry::Value::Binary(data),
        _ => return u64::MAX,
    };
    if crate::registry::create_key(&key).is_err() {
        return u64::MAX;
    }
    if crate::registry::set_value(&key, &name, value).is_ok() {
        0
    } else {
        u64::MAX
    }
}

fn sys_reg_list(req_ptr: u64) -> u64 {
    let Some(f) = read_reg_fields(req_ptr, 4) else {
        return u64::MAX;
    };
    let Some(key) = read_reg_name(f[0], f[1]) else {
        return u64::MAX;
    };
    match crate::registry::list_text(&key) {
        Ok(text) => sys_copy_text(f[2], f[3], &text),
        Err(_) => u64::MAX,
    }
}

fn sys_reg_delete(req_ptr: u64) -> u64 {
    let Some(f) = read_reg_fields(req_ptr, 4) else {
        return u64::MAX;
    };
    let Some(key) = read_reg_name(f[0], f[1]) else {
        return u64::MAX;
    };
    let result = if f[3] == 0 {
        crate::registry::delete_key(&key)
    } else {
        let Some(name) = read_reg_name(f[2], f[3]) else {
            return u64::MAX;
        };
        crate::registry::delete_value(&key, &name)
    };
    if result.is_ok() { 0 } else { u64::MAX }
}

// --- Socket syscalls ---------------------------------------------------------

const AF_INET: u16 = 2;

fn net_wait_tick() {
    // Let the timer IRQ advance ticks and the scheduler run other tasks while
    // a socket call waits for the network.
    unsafe {
        core::arch::asm!("sti; hlt; cli", options(nomem, nostack));
    }
}

fn sock_deadline() -> u64 {
    ticks().saturating_add(crate::interrupts::TIMER_HZ * 15)
}

fn read_sockaddr(ptr: u64) -> Option<(smoltcp::wire::Ipv4Address, u16)> {
    let mut raw = [0u8; 8];
    if ptr == 0 || !task::copy_from_current(ptr, &mut raw) {
        return None;
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family != AF_INET {
        return None;
    }
    let port = u16::from_le_bytes([raw[2], raw[3]]);
    Some((smoltcp::wire::Ipv4Address::new(raw[4], raw[5], raw[6], raw[7]), port))
}

fn write_sockaddr(ptr: u64, ip: smoltcp::wire::Ipv4Address, port: u16) {
    if ptr == 0 {
        return;
    }
    let mut raw = [0u8; 8];
    raw[0..2].copy_from_slice(&AF_INET.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_le_bytes());
    raw[4..8].copy_from_slice(&ip.octets());
    let _ = task::copy_to_current(ptr, &raw);
}

pub(crate) fn sys_socket(domain: u64, ty: u64) -> u64 {
    if domain != crate::net::AF_INET as u64 {
        return u64::MAX;
    }
    if ty != crate::net::SOCK_STREAM && ty != crate::net::SOCK_DGRAM {
        return u64::MAX;
    }
    task::socket_fd_current(ty)
}

pub(crate) fn sys_bind(fd: u64, addr_ptr: u64) -> u64 {
    let Some(idx) = task::socket_index_current(fd) else {
        return u64::MAX;
    };
    let Some((ip, port)) = read_sockaddr(addr_ptr) else {
        return u64::MAX;
    };
    let ip_opt = if ip.is_unspecified() { None } else { Some(ip) };
    if crate::net::sock_bind(idx, ip_opt, port) == 0 {
        0
    } else {
        u64::MAX
    }
}

pub(crate) fn sys_connect(fd: u64, addr_ptr: u64) -> u64 {
    let Some(idx) = task::socket_index_current(fd) else {
        return u64::MAX;
    };
    let Some((ip, port)) = read_sockaddr(addr_ptr) else {
        return u64::MAX;
    };
    let mut r = crate::net::sock_connect(idx, ip, port);
    if r == crate::net::SOCK_PENDING {
        let deadline = sock_deadline();
        loop {
            crate::net::poll();
            r = crate::net::sock_connect_poll(idx);
            if r != crate::net::SOCK_PENDING {
                break;
            }
            if ticks() >= deadline {
                r = crate::net::SOCK_ERR;
                break;
            }
            net_wait_tick();
        }
    }
    if r == crate::net::SOCK_OK { 0 } else { u64::MAX }
}

pub(crate) fn sys_listen(fd: u64, _backlog: u64) -> u64 {
    let Some(idx) = task::socket_index_current(fd) else {
        return u64::MAX;
    };
    if crate::net::sock_listen(idx) == 0 {
        0
    } else {
        u64::MAX
    }
}

pub(crate) fn sys_accept(fd: u64, addr_ptr: u64) -> u64 {
    let Some(idx) = task::socket_index_current(fd) else {
        return u64::MAX;
    };
    let deadline = sock_deadline();
    loop {
        let r = crate::net::sock_accept_poll(idx);
        if r >= 0 {
            let new_idx = r as u32;
            let new_fd = task::socket_fd_from_index(new_idx);
            if new_fd == u64::MAX {
                crate::net::sock_close(new_idx);
                return u64::MAX;
            }
            if addr_ptr != 0 {
                if let Some((ip, port)) = crate::net::sock_peer(new_idx) {
                    write_sockaddr(addr_ptr, ip, port);
                }
            }
            return new_fd;
        }
        if r == crate::net::SOCK_ERR {
            return u64::MAX;
        }
        if ticks() >= deadline {
            return u64::MAX;
        }
        net_wait_tick();
    }
}

pub(crate) fn sys_send(fd: u64, buf: u64, len: u64, dest: Option<(smoltcp::wire::Ipv4Address, u16)>) -> u64 {
    let Some(idx) = task::socket_index_current(fd) else {
        return u64::MAX;
    };
    if len == 0 {
        return 0;
    }
    let deadline = sock_deadline();
    let mut sent = 0usize;
    let total = len as usize;
    let mut tmp = [0u8; 4096];
    while sent < total {
        let chunk = (total - sent).min(tmp.len());
        if !task::copy_from_current(buf + sent as u64, &mut tmp[..chunk]) {
            return u64::MAX;
        }
        let mut off = 0usize;
        while off < chunk {
            crate::net::poll();
            let n = match dest {
                Some((ip, port)) => crate::net::sock_send_to(idx, &tmp[off..chunk], ip, port),
                None => crate::net::sock_send(idx, &tmp[off..chunk]),
            };
            if n > 0 {
                off += n as usize;
                continue;
            }
            if n < 0 {
                return if sent > 0 { sent as u64 } else { u64::MAX };
            }
            if ticks() >= deadline {
                return if sent > 0 { sent as u64 } else { u64::MAX };
            }
            net_wait_tick();
        }
        sent += chunk;
    }
    sent as u64
}

pub(crate) fn sys_sendto(fd: u64, buf: u64, len: u64, addr_ptr: u64) -> u64 {
    let dest = if addr_ptr != 0 {
        let Some(a) = read_sockaddr(addr_ptr) else {
            return u64::MAX;
        };
        Some(a)
    } else {
        None
    };
    sys_send(fd, buf, len, dest)
}

pub(crate) fn sys_recv(fd: u64, buf: u64, len: u64, addr_ptr: u64, with_addr: bool) -> u64 {
    let Some(idx) = task::socket_index_current(fd) else {
        return u64::MAX;
    };
    if len == 0 {
        return 0;
    }
    let deadline = sock_deadline();
    let want = (len as usize).min(4096);
    let mut tmp = [0u8; 4096];
    loop {
        crate::net::poll();
        match crate::net::sock_recv(idx, &mut tmp[..want]) {
            crate::net::RecvOutcome::Data(n, peer) => {
                if !task::copy_to_current(buf, &tmp[..n]) {
                    return u64::MAX;
                }
                if with_addr && addr_ptr != 0 {
                    if let Some((ip, port)) = peer {
                        write_sockaddr(addr_ptr, ip, port);
                    }
                }
                return n as u64;
            }
            crate::net::RecvOutcome::Eof => return 0,
            crate::net::RecvOutcome::Error => return u64::MAX,
            crate::net::RecvOutcome::Pending => {
                if ticks() >= deadline {
                    return u64::MAX;
                }
                net_wait_tick();
            }
        }
    }
}

pub(crate) fn sys_shutdown(fd: u64, how: u64) -> u64 {
    let Some(idx) = task::socket_index_current(fd) else {
        return u64::MAX;
    };
    if crate::net::sock_shutdown(idx, how) == 0 {
        0
    } else {
        u64::MAX
    }
}

/// `audio_tone`: plays a sine tone for `duration_ms` (blocking on the AC'97 channel).
fn sys_audio_tone(freq_hz: u64, duration_ms: u64) -> u64 {
    if duration_ms == 0 || duration_ms > 10_000 {
        return u64::MAX;
    }
    if crate::audio::play_tone(freq_hz as u32, duration_ms as u32) { 0 } else { u64::MAX }
}

/// `audio_pcm`: copies mono 16-bit samples from user memory in 1024-sample chunks and
/// plays them at 48 kHz.
fn sys_audio_pcm(ptr: u64, count: u64) -> u64 {
    if count == 0 || count > 480_000 {
        return u64::MAX;
    }
    let mut buf = [0i16; 1024];
    let mut addr = ptr;
    let mut remaining = count as usize;
    while remaining > 0 {
        let n = remaining.min(buf.len());
        let bytes = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, n * 2) };
        if !task::copy_from_current(addr, bytes) {
            return u64::MAX;
        }
        if !crate::audio::play_pcm(&buf[..n]) {
            return u64::MAX;
        }
        addr += (n * 2) as u64;
        remaining -= n;
    }
    0
}
