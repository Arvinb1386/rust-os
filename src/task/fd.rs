//! Per-task file descriptor table operations (`open`/`read`/`write`/`close`).

use alloc::string::String;
use alloc::vec::Vec;

use super::{
    FIRST_FILE_FD, FIRST_SOCKET_FD, MAX_FILES, MAX_SOCKET_FDS, MAX_WRITE_FILE_SIZE, OPEN_CREATE,
    OPEN_TRUNC, OPEN_WRITE, OpenFile, SCHED, copy_from_current, copy_to_current,
};

/// `open` syscall: loads `path` from the boot FAT32 volume into a new file descriptor.
/// Supports `OPEN_WRITE` (1), `OPEN_CREATE` (2), and `OPEN_TRUNC` (4).
pub fn open_current(path: &str, flags: u64) -> u64 {
    let writable = (flags & OPEN_WRITE) != 0;
    let create = (flags & OPEN_CREATE) != 0;
    let trunc = (flags & OPEN_TRUNC) != 0;
    let data = if trunc {
        Vec::new()
    } else {
        match crate::program::read_file(path) {
            Ok(d) => d,
            Err(_) if create => Vec::new(),
            Err(_) => return u64::MAX,
        }
    };
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_mut()) else {
            return u64::MAX;
        };
        let Some(slot) = t.files.iter().position(|f| f.is_none()) else {
            return u64::MAX;
        };
        t.files[slot] = Some(OpenFile {
            path: String::from(path),
            data,
            pos: 0,
            writable,
            dirty: trunc && writable,
        });
        FIRST_FILE_FD + slot as u64
    })
}

/// `write` syscall for writable file descriptors: appends/overwrites bytes in memory
/// and flushes the buffer to FAT32 on `close`.
pub fn write_file_current(fd: u64, buf: u64, len: u64) -> u64 {
    if fd < FIRST_FILE_FD || len == 0 {
        return if fd < FIRST_FILE_FD { u64::MAX } else { 0 };
    }
    let idx = (fd - FIRST_FILE_FD) as usize;
    if idx >= MAX_FILES {
        return u64::MAX;
    }
    let want = (len as usize).min(1024);
    let mut tmp = [0u8; 1024];
    if !copy_from_current(buf, &mut tmp[..want]) {
        return u64::MAX;
    }
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_mut()) else {
            return u64::MAX;
        };
        let Some(f) = t.files[idx].as_mut() else {
            return u64::MAX;
        };
        if !f.writable {
            return u64::MAX;
        }
        let end = match f.pos.checked_add(want) {
            Some(e) if e <= MAX_WRITE_FILE_SIZE => e,
            _ => return u64::MAX,
        };
        if end > f.data.len() {
            f.data.resize(end, 0);
        }
        f.data[f.pos..end].copy_from_slice(&tmp[..want]);
        f.pos = end;
        f.dirty = true;
        want as u64
    })
}

/// `read` syscall for file descriptors: copies up to 1024 bytes from `fd` into the
/// calling task's buffer. Returns 0 at end of file and `u64::MAX` on a bad descriptor.
pub fn read_current(fd: u64, buf: u64, len: u64) -> u64 {
    if fd < FIRST_FILE_FD || len == 0 {
        return if fd < FIRST_FILE_FD { u64::MAX } else { 0 };
    }
    let idx = (fd - FIRST_FILE_FD) as usize;
    if idx >= MAX_FILES {
        return u64::MAX;
    }
    let want = (len as usize).min(1024);
    let chunk = SCHED.with(|s| {
        let t = s.current.and_then(|i| s.tasks[i].as_mut())?;
        let f = t.files[idx].as_mut()?;
        if f.pos >= f.data.len() {
            return Some(Vec::new());
        }
        let n = want.min(f.data.len() - f.pos);
        let v = f.data[f.pos..f.pos + n].to_vec();
        f.pos += n;
        Some(v)
    });
    match chunk {
        None => u64::MAX,
        Some(v) => {
            if copy_to_current(buf, &v) {
                v.len() as u64
            } else {
                u64::MAX
            }
        }
    }
}

/// `lseek` syscall for file descriptors: repositions the file offset.
/// `whence` is 0 (SEEK_SET), 1 (SEEK_CUR) or 2 (SEEK_END).
pub fn seek_current(fd: u64, offset: i64, whence: u32) -> u64 {
    if fd < FIRST_FILE_FD || fd >= FIRST_SOCKET_FD {
        return u64::MAX;
    }
    let idx = (fd - FIRST_FILE_FD) as usize;
    if idx >= MAX_FILES {
        return u64::MAX;
    }
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_mut()) else {
            return u64::MAX;
        };
        let Some(f) = t.files[idx].as_mut() else {
            return u64::MAX;
        };
        let base = match whence {
            0 => 0i64,
            1 => f.pos as i64,
            2 => f.data.len() as i64,
            _ => return u64::MAX,
        };
        let Some(target) = base.checked_add(offset) else {
            return u64::MAX;
        };
        if target < 0 || target as usize > MAX_WRITE_FILE_SIZE {
            return u64::MAX;
        }
        f.pos = target as usize;
        f.pos as u64
    })
}

/// `close` syscall for file descriptors. Dirty writable files are flushed to FAT32.
pub fn close_current(fd: u64) -> u64 {
    if fd >= FIRST_SOCKET_FD {
        let sidx = (fd - FIRST_SOCKET_FD) as usize;
        if sidx >= MAX_SOCKET_FDS {
            return u64::MAX;
        }
        let removed = SCHED.with(|s| {
            let t = s.current.and_then(|i| s.tasks[i].as_mut())?;
            t.sockets[sidx].take()
        });
        return match removed {
            Some(idx) => {
                crate::net::sock_close(idx);
                0
            }
            None => u64::MAX,
        };
    }
    if fd < FIRST_FILE_FD {
        return u64::MAX;
    }
    let idx = (fd - FIRST_FILE_FD) as usize;
    if idx >= MAX_FILES {
        return u64::MAX;
    }
    let removed = SCHED.with(|s| {
        let t = s.current.and_then(|i| s.tasks[i].as_mut())?;
        t.files[idx].take()
    });
    match removed {
        Some(f) => {
            if f.writable && f.dirty {
                if crate::program::write_file(&f.path, &f.data).is_err() {
                    return u64::MAX;
                }
            }
            0
        }
        None => u64::MAX,
    }
}

/// `socket` syscall: creates a smoltcp-backed socket and binds it to a new per-task fd.
pub fn socket_fd_current(ty: u64) -> u64 {
    let pid = super::current_id();
    let Some(idx) = crate::net::sock_create(pid, ty) else {
        return u64::MAX;
    };
    let fd = SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_mut()) else {
            return u64::MAX;
        };
        let Some(slot) = t.sockets.iter().position(|x| x.is_none()) else {
            return u64::MAX;
        };
        t.sockets[slot] = Some(idx);
        FIRST_SOCKET_FD + slot as u64
    });
    if fd == u64::MAX {
        crate::net::sock_close(idx);
    }
    fd
}

/// Maps a task socket fd back to the global socket table index.
pub fn socket_index_current(fd: u64) -> Option<u32> {
    if fd < FIRST_SOCKET_FD {
        return None;
    }
    let idx = (fd - FIRST_SOCKET_FD) as usize;
    if idx >= MAX_SOCKET_FDS {
        return None;
    }
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .and_then(|t| t.sockets[idx])
    })
}

/// Installs an already-created socket table index into a fresh task fd (accept).
pub fn socket_fd_from_index(sock_idx: u32) -> u64 {
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_mut()) else {
            return u64::MAX;
        };
        let Some(slot) = t.sockets.iter().position(|x| x.is_none()) else {
            return u64::MAX;
        };
        t.sockets[slot] = Some(sock_idx);
        FIRST_SOCKET_FD + slot as u64
    })
}
