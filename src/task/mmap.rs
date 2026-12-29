//! Per-task anonymous virtual memory mapping (`mmap` / `munmap`).

use core::ptr;

use crate::memory;
use crate::vmm;

use super::{MMAP_LIMIT, PROT_EXEC, PROT_WRITE, SCHED};

/// `mmap` syscall: maps anonymous zeroed user pages in the caller's address space.
/// `prot` bits: 1 = read (always on), 2 = write, 4 = exec.
pub fn mmap_current(addr_hint: u64, len: u64, prot: u64) -> u64 {
    if len == 0 {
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
