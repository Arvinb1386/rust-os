//! Memory stress test: PMM frame churn, heap fragmentation/coalescing, and leak checks.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::memory;

use super::Tally;

const FRAME_BATCH: usize = 256; // 1 MiB of physical frames
const HEAP_ROUNDS: usize = 80;
const LARGE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB contiguous heap check

fn test_pmm_stress() -> Result<usize, alloc::string::String> {
    let hhdm = memory::hhdm_offset();
    let used_before = memory::stats().used_frames;

    let mut frames: Vec<u64> = Vec::with_capacity(FRAME_BATCH);
    for i in 0..FRAME_BATCH {
        let Some(phys) = memory::alloc_frame() else {
            for f in frames {
                memory::free_frame(f);
            }
            return Err(format!("reason=pmm-oom idx={}", i));
        };
        let pattern = ((i as u64) << 32) ^ phys ^ 0xA5A5_5A5A_1234_5678;
        unsafe {
            let p = (hhdm + phys) as *mut u64;
            p.write_volatile(pattern);
            p.add(1).write_volatile(!pattern);
        }
        frames.push(phys);
    }

    // Verify no aliasing or corruption across all live frames.
    for (i, &phys) in frames.iter().enumerate() {
        let expected = ((i as u64) << 32) ^ phys ^ 0xA5A5_5A5A_1234_5678;
        let (a, b) = unsafe {
            let p = (hhdm + phys) as *const u64;
            (p.read_volatile(), p.add(1).read_volatile())
        };
        if a != expected || b != !expected {
            for f in frames {
                memory::free_frame(f);
            }
            return Err(format!("reason=pmm-alias idx={} phys={:#x}", i, phys));
        }
    }

    // Checkerboard free: even indices first, then odd indices reversed.
    for i in (0..frames.len()).step_by(2) {
        memory::free_frame(frames[i]);
    }
    for i in (1..frames.len()).step_by(2).rev() {
        memory::free_frame(frames[i]);
    }

    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=pmm-leak before={} after={}",
            used_before, used_after
        ));
    }
    Ok(FRAME_BATCH)
}

fn test_heap_stress() -> Result<usize, alloc::string::String> {
    let heap_before = memory::stats().heap_used;

    // 1. Mixed-size checkerboard alloc/free/realloc to test coalescing.
    let mut slots: Vec<Option<Vec<u64>>> = (0..HEAP_ROUNDS).map(|_| None).collect();
    for i in 0..HEAP_ROUNDS {
        let len = 16 + (i * 37) % 1024;
        let tag = 0xCAFE_0000_0000_0000u64 | (i as u64);
        let mut v = Vec::with_capacity(len);
        for j in 0..len {
            v.push(tag ^ (j as u64).wrapping_mul(0x9E37_79B9));
        }
        slots[i] = Some(v);
    }
    // Free odd slots to create fragmentation holes.
    for i in (1..HEAP_ROUNDS).step_by(2) {
        slots[i] = None;
    }
    // Reallocate into fragmented holes with boxed buffers.
    let mut boxes: Vec<Box<[u8]>> = Vec::new();
    for i in 0..(HEAP_ROUNDS / 2) {
        let sz = 128 + (i * 97) % 4096;
        let b = vec![(i & 0xFF) as u8; sz].into_boxed_slice();
        if b.first() != Some(&((i & 0xFF) as u8)) || b.last() != Some(&((i & 0xFF) as u8)) {
            return Err(format!("reason=box-corrupt idx={}", i));
        }
        boxes.push(b);
    }
    // Verify surviving even Vec slots were not clobbered.
    for i in (0..HEAP_ROUNDS).step_by(2) {
        let v = slots[i]
            .as_ref()
            .ok_or_else(|| format!("reason=missing-slot idx={}", i))?;
        let tag = 0xCAFE_0000_0000_0000u64 | (i as u64);
        for (j, &val) in v.iter().enumerate() {
            if val != (tag ^ (j as u64).wrapping_mul(0x9E37_79B9)) {
                return Err(format!("reason=heap-corrupt slot={} off={}", i, j));
            }
        }
    }
    drop(boxes);
    drop(slots);

    // 2. Large contiguous 4 MiB allocation check (page-stride verification).
    let mut big = vec![0u8; LARGE_BYTES];
    let pages = LARGE_BYTES / memory::PAGE_SIZE;
    for p in 0..pages {
        big[p * memory::PAGE_SIZE] = (p & 0xFF) as u8;
    }
    for p in 0..pages {
        if big[p * memory::PAGE_SIZE] != (p & 0xFF) as u8 {
            return Err(format!("reason=large-corrupt page={}", p));
        }
    }
    drop(big);

    let heap_after = memory::stats().heap_used;
    if heap_after != heap_before {
        return Err(format!(
            "reason=heap-leak before={} after={}",
            heap_before, heap_after
        ));
    }
    Ok(HEAP_ROUNDS)
}

pub(super) fn run_mem_stress(t: &mut Tally) {
    match test_pmm_stress().and_then(|f| test_heap_stress().map(|r| (f, r))) {
        Ok((frames, rounds)) => t.pass(
            "mem_stress",
            &format!("frames={} heap_rounds={} large=4MiB leak=0", frames, rounds),
        ),
        Err(msg) => t.fail("mem_stress", &msg),
    }
}
