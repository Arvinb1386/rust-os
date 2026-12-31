//! Capability-based sandbox for ring-3 programs.
//!
//! Every task carries a `u32` capability mask. The syscall dispatcher maps each
//! syscall to the capability it needs and refuses it when the calling task does
//! not hold that bit, returning [`ERR_CAP_DENIED`] (`u64::MAX - 2`, i.e. `-3` /
//! `-EPERM`) and logging an audit line to COM1 (first [`AUDIT_LIMIT`] denials).
//!
//! Capabilities:
//!
//! | bit | name         | syscalls                                                        |
//! |-----|--------------|-----------------------------------------------------------------|
//! | 0   | `fs-read`    | open(read), read(dir/fd>=3), readdir                            |
//! | 1   | `fs-write`   | open with write/create/truncate                                 |
//! | 2   | `fs-delete`  | unlink                                                          |
//! | 3   | `net`        | socket, bind, connect, listen, accept, send, recv, sendto, ... |
//! | 4   | `spawn`      | spawn, exec (and their `*_caps` variants)                       |
//! | 5   | `registry`   | reg_get, reg_set, reg_list, reg_delete                          |
//! | 6   | `audio`      | audio_tone, audio_pcm                                           |
//! | 7   | `kill`       | kill                                                            |
//! | 8   | `win32`      | win32 syscalls (`0x1000+`)                                      |
//! | 9   | `sysinfo`    | getticks, svc_register/update/list/control/poll                 |
//! | 10  | `vault`      | vault_create/unlock/read/write/list/lock/delete                 |
//! | 11  | `gui`        | win_create/win_surface/win_present/win_close/win_title/win_poll |
//!
//! Process-lifecycle syscalls (write to console, exit, yield, getpid, wait,
//! try_wait, close, mmap, munmap, cap queries) are never filtered. Normal
//! processes start with [`CAP_ALL`]; tasks spawned by a task inherit the
//! intersection of the parent's mask and the requested mask (`spawn_caps` /
//! `exec_caps`, or `/bin/sandbox -c ...`). `caps_drop` removes bits
//! irreversibly.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::serial;
use crate::syscall::*;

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

/// Returned by a filtered syscall: `u64::MAX - 2` (`-3`, `-EPERM`).
pub const ERR_CAP_DENIED: u64 = u64::MAX - 2;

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

const AUDIT_LIMIT: u32 = 16;
static DENIALS: AtomicU64 = AtomicU64::new(0);
static AUDIT_LOGGED: AtomicU32 = AtomicU32::new(0);

/// Capability required for syscall `number` with arguments `a0`/`a2`, or `None`
/// when the syscall is always permitted. `a0` is the first argument (fd for
/// read) and `a2` the third (flags for open).
pub fn required_cap(number: u64, a0: u64, a2: u64) -> Option<u32> {
    match number {
        SYS_OPEN => {
            if a2 & (crate::task::OPEN_WRITE | crate::task::OPEN_CREATE | crate::task::OPEN_TRUNC) != 0 {
                Some(CAP_FS_WRITE)
            } else {
                Some(CAP_FS_READ)
            }
        }
        SYS_READ => {
            if a0 >= crate::task::FIRST_FILE_FD {
                Some(CAP_FS_READ)
            } else {
                None
            }
        }
        SYS_READDIR | SYS_STAT => Some(CAP_FS_READ),
        SYS_LSEEK => Some(CAP_FS_READ),
        SYS_MKDIR | SYS_RENAME => Some(CAP_FS_WRITE),
        SYS_UNLINK | SYS_RMDIR => Some(CAP_FS_DELETE),
        SYS_SOCKET | SYS_BIND | SYS_CONNECT | SYS_LISTEN | SYS_ACCEPT | SYS_SEND | SYS_RECV
        | SYS_SENDTO | SYS_RECVFROM | SYS_SHUTDOWN => Some(CAP_NET),
        SYS_SPAWN | SYS_EXEC | SYS_SPAWN_CAPS | SYS_EXEC_CAPS => Some(CAP_SPAWN_EXEC),
        SYS_REG_GET | SYS_REG_SET | SYS_REG_LIST | SYS_REG_DELETE => Some(CAP_REGISTRY),
        SYS_AUDIO_TONE | SYS_AUDIO_PCM => Some(CAP_AUDIO),
        SYS_KILL => Some(CAP_PROCESS_KILL),
        SYS_GETTICKS | SYS_SERVICE_REGISTER | SYS_SERVICE_UPDATE | SYS_SERVICE_LIST
        | SYS_SERVICE_CONTROL | SYS_SERVICE_POLL => Some(CAP_SYSINFO),
        SYS_VAULT_CREATE | SYS_VAULT_UNLOCK | SYS_VAULT_READ | SYS_VAULT_WRITE | SYS_VAULT_LIST
        | SYS_VAULT_LOCK | SYS_VAULT_DELETE => Some(CAP_VAULT),
        SYS_WIN_CREATE | SYS_WIN_SURFACE | SYS_WIN_PRESENT | SYS_WIN_CLOSE | SYS_WIN_TITLE
        | SYS_WIN_POLL => Some(CAP_GUI),
        n if n >= SYS_WIN32_BASE => Some(CAP_WIN32),
        _ => None,
    }
}

pub fn cap_name(bit: u32) -> &'static str {
    CAP_NAMES
        .iter()
        .find(|(b, _)| *b == bit)
        .map(|(_, n)| *n)
        .unwrap_or("?")
}

/// Formats a mask as `fs-read,net` (`none` when empty, `all` when complete).
pub fn caps_text(mask: u32) -> String {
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

/// Records a denied syscall: bumps the counter and prints an audit line for the
/// first few denials.
pub fn audit_deny(task_id: u32, task_name: &str, number: u64, needed: u32, have: u32) {
    DENIALS.fetch_add(1, Ordering::Relaxed);
    let n = AUDIT_LOGGED.fetch_add(1, Ordering::Relaxed);
    if n < AUDIT_LIMIT {
        serial::_print(format_args!(
            "[SANDBOX] denied task={} name={} syscall={} need={} caps={:#x}\n",
            task_id,
            task_name,
            number,
            cap_name(needed),
            have
        ));
    }
}

pub fn denial_count() -> u64 {
    DENIALS.load(Ordering::Relaxed)
}

pub fn boot_summary() -> String {
    let list: Vec<&str> = CAP_NAMES.iter().map(|(_, n)| *n).collect();
    format!(
        "caps={} default=all inherit=intersection denied={:#x}(-EPERM) list=[{}]",
        CAP_NAMES.len(),
        ERR_CAP_DENIED,
        list.join(",")
    )
}
