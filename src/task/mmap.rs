//! Per-task anonymous virtual memory mapping (`mmap` / `munmap`).

use core::ptr;

use crate::memory;
use crate::vmm;

use super::{MMAP_LIMIT, PROT_EXEC, PROT_WRITE, SCHED};

/// `mmap` syscall: maps anonymous zeroed user pages in the caller's address space.
/// `prot` bits: 1 = read (always on), 2 = write, 4 = exec.
pub fn mmap_current(addr_hint: u64, len: u64, prot: u64) -> u64 {
    if len == 0 || ((prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0) {
        return u64::MAX;
    }
    let Some(aligned_len) = len.checked_next_multiple_of(vmm::PAGE) else {
        return u64::MAX;
    };
    let pages = aligned_len / vmm::PAGE;
    if pages > 1024 {
        return u64::MAX;
    }
    let mut flags = 0u64;
    if (prot & PROT_WRITE) != 0 {
        flags |= vmm::WRITABLE;
    }
    if (prot & PROT_EXEC) == 0 {
        flags |= vmm::NO_EXECUTE;
    }
    let hhdm = memory::hhdm_offset();
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_mut()) else {
            return u64::MAX;
        };
        let base = if addr_hint != 0
            && addr_hint & (vmm::PAGE - 1) == 0
            && addr_hint.checked_add(aligned_len).is_some_and(|e| e <= vmm::USER_LIMIT)
        {
            addr_hint
        } else {
            let next = match t.mmap_cursor.checked_add(aligned_len) {
                Some(e) if e <= MMAP_LIMIT => e,
                _ => return u64::MAX,
            };
            let b = t.mmap_cursor;
            t.mmap_cursor = next;
            b
        };
        for p in 0..pages {
            let va = base + p * vmm::PAGE;
            if t.space.translate(va).is_some() {
                return u64::MAX;
            }
            let Some(frame) = memory::alloc_frame() else {
                return u64::MAX;
            };
            unsafe {
                ptr::write_bytes((hhdm + frame) as *mut u8, 0, vmm::PAGE as usize);
            }
            if t.space.map(va, frame, flags).is_err() {
                memory::free_frame(frame);
                return u64::MAX;
            }
        }
        base
    })
}

/// `munmap` syscall: unmaps and frees user pages in `[addr, addr + len)`.
pub fn munmap_current(addr: u64, len: u64) -> u64 {
    if len == 0 || addr & (vmm::PAGE - 1) != 0 {
        return u64::MAX;
    }
    let Some(aligned_len) = len.checked_next_multiple_of(vmm::PAGE) else {
        return u64::MAX;
    };
    let Some(end) = addr.checked_add(aligned_len) else {
        return u64::MAX;
    };
    if end > vmm::USER_LIMIT {
        return u64::MAX;
    }
    // Match `mmap`'s per-call limit: an unbounded range would spin over every
    // page in [addr, end), letting a ring-3 task hang the kernel.
    if aligned_len / vmm::PAGE > 1024 {
        return u64::MAX;
    }
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_ref()) else {
            return u64::MAX;
        };
        let mut va = addr;
        while va < end {
            if let Ok(frame) = t.space.unmap(va) {
                memory::free_frame(frame);
            }
            va += vmm::PAGE;
        }
        0
    })
}

/// Changes the access flags of `[addr, addr + len)` pages for the current task.
/// `prot` uses the mmap bits (2 = write, 4 = exec; read is implicit). Returns the
/// previous protection bitmask (1 = read-only, 2 = read/write, 4 = read/exec,
/// 6 = read/write/exec) or `u64::MAX` when a page is not mapped.
pub fn protect_current(addr: u64, len: u64, prot: u64) -> u64 {
    if len == 0 || addr & (vmm::PAGE - 1) != 0 {
        return u64::MAX;
    }
    if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
        return u64::MAX;
    }
    let Some(aligned_len) = len.checked_next_multiple_of(vmm::PAGE) else {
        return u64::MAX;
    };
    let Some(end) = addr.checked_add(aligned_len) else {
        return u64::MAX;
    };
    if end > vmm::USER_LIMIT {
        return u64::MAX;
    }
    let mut flags = 0u64;
    if (prot & PROT_WRITE) != 0 {
        flags |= vmm::WRITABLE;
    }
    if (prot & PROT_EXEC) == 0 {
        flags |= vmm::NO_EXECUTE;
    }
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_ref()) else {
            return u64::MAX;
        };
        let mut old = u64::MAX;
        let mut va = addr;
        while va < end {
            let Some(tr) = t.space.translate(va) else {
                return u64::MAX;
            };
            let prev = (if tr.is_writable() { 2 } else { 0 })
                | (if tr.is_executable() { 4 } else { 0 })
                | 1;
            if old == u64::MAX {
                old = prev;
            }
            if t.space.protect(va, flags).is_err() {
                return u64::MAX;
            }
            va += vmm::PAGE;
        }
        old
    })
}

/// Returns true when `addr` is mapped in the current task's user address space.
pub fn is_current_mapped(addr: u64) -> bool {
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.space.translate(addr).is_some())
            .unwrap_or(false)
    })
}

/// Maps kernel-owned surface frames into the calling task's user address space
/// at its next mmap address (writable, non-executable) and returns the base VA.
/// The frames stay owned by the caller (the window manager); this only wires
/// them into the task's page tables.
pub fn map_frames_current(frames: &[u64]) -> Option<u64> {
    if frames.is_empty() {
        return None;
    }
    let len = (frames.len() as u64).checked_mul(vmm::PAGE)?;
    SCHED.with(|s| {
        let t = s.current.and_then(|i| s.tasks[i].as_mut())?;
        let base = t.mmap_cursor;
        let end = base.checked_add(len)?;
        if end > MMAP_LIMIT {
            return None;
        }
        let flags = vmm::WRITABLE | vmm::NO_EXECUTE;
        for (p, &frame) in frames.iter().enumerate() {
            let va = base + (p as u64) * vmm::PAGE;
            if t.space.translate(va).is_some() || t.space.map(va, frame, flags).is_err() {
                for q in 0..p {
                    let _ = t.space.unmap(base + (q as u64) * vmm::PAGE);
                }
                return None;
            }
        }
        t.mmap_cursor = end;
        Some(base)
    })
}

/// Maps kernel-owned surface frames into task `pid`'s user address space at its
/// next mmap address (writable, non-executable) and returns the base VA. Used by
/// the window manager to hand a resized surface to a task other than the calling
/// one.
pub fn map_frames_for(pid: u32, frames: &[u64]) -> Option<u64> {
    if frames.is_empty() || pid == 0 {
        return None;
    }
    let len = (frames.len() as u64).checked_mul(vmm::PAGE)?;
    SCHED.with(|s| {
        let t = s.tasks.iter_mut().flatten().find(|t| t.id == pid)?;
        let base = t.mmap_cursor;
        let end = base.checked_add(len)?;
        if end > MMAP_LIMIT {
            return None;
        }
        let flags = vmm::WRITABLE | vmm::NO_EXECUTE;
        for (p, &frame) in frames.iter().enumerate() {
            let va = base + (p as u64) * vmm::PAGE;
            if t.space.translate(va).is_some() || t.space.map(va, frame, flags).is_err() {
                for q in 0..p {
                    let _ = t.space.unmap(base + (q as u64) * vmm::PAGE);
                }
                return None;
            }
        }
        t.mmap_cursor = end;
        Some(base)
    })
}

/// Unmaps `count` pages starting at `va` from task `pid` and frees the frames.
/// Returns how many frames were released.
pub fn unmap_frames_for(pid: u32, va: u64, count: usize) -> usize {
    if pid == 0 {
        return 0;
    }
    SCHED.with(|s| {
        let Some(t) = s.tasks.iter().flatten().find(|t| t.id == pid) else {
            return 0;
        };
        let mut freed = 0usize;
        for p in 0..count {
            if let Ok(phys) = t.space.unmap(va + (p as u64) * vmm::PAGE) {
                memory::free_frame(phys);
                freed += 1;
            }
        }
        freed
    })
}

/// Unmaps `count` pages starting at `va` from the calling task and frees the
/// frames. Returns how many frames were released.
pub fn unmap_frames_current(va: u64, count: usize) -> usize {
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_ref()) else {
            return 0;
        };
        let mut freed = 0usize;
        for p in 0..count {
            if let Ok(phys) = t.space.unmap(va + (p as u64) * vmm::PAGE) {
                memory::free_frame(phys);
                freed += 1;
            }
        }
        freed
    })
}
