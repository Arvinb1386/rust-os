//! Physical Memory Manager (PMM bitmap allocator) and Dynamic Kernel Heap (`GlobalAlloc`, up to 64 MiB).
//!
//! Uses Limine's Higher-Half Direct Map (HHDM) to access physical frames safely.

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::limine::{MEMMAP_USABLE, MemmapEntry};
use crate::vmm::{ensure_table, split_1g_page, split_2m_page};

pub const PAGE_SIZE: usize = 4096;
const HEAP_LARGE: usize = 64 * 1024 * 1024; // 64 MiB when >= 256 MiB RAM
const HEAP_MEDIUM: usize = 32 * 1024 * 1024; // 32 MiB when >= 96 MiB RAM
const HEAP_SMALL: usize = 16 * 1024 * 1024; // 16 MiB fallback
const MIN_USABLE_ADDR: u64 = 0x10_0000; // Keep low 1 MiB reserved

#[derive(Clone, Copy, Debug)]
pub struct MemStats {
    pub total_frames: usize,
    pub used_frames: usize,
    pub free_frames: usize,
    #[allow(dead_code)]
    pub usable_bytes: u64,
    pub heap_total: usize,
    pub heap_used: usize,
    #[allow(dead_code)]
    pub heap_free: usize,
    pub alloc_count: usize,
}

// --- Interrupt-safe spinlock for PMM & Heap ---
struct IrqLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqLock<T> {}

impl<T> IrqLock<T> {
    const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let rflags: u64;
        unsafe {
            asm!("pushfq; pop {}", out(reg) rflags, options(nomem, preserves_flags));
            asm!("cli", options(nomem, nostack));
        }

        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }

        let res = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);

        if (rflags & (1 << 9)) != 0 {
            unsafe {
                asm!("sti", options(nomem, nostack));
            }
        }
        res
    }
}

// --- Physical Memory Manager (Bitmap Frame Allocator) ---
struct Pmm {
    bitmap: *mut u8,
    bitmap_bytes: usize,
    total_frames: usize,
    usable_frames: usize,
    used_usable_frames: usize,
    usable_bytes: u64,
    last_search: usize,
    initialized: bool,
}

unsafe impl Send for Pmm {}

impl Pmm {
    const fn empty() -> Self {
        Self {
            bitmap: null_mut(),
            bitmap_bytes: 0,
            total_frames: 0,
            usable_frames: 0,
            used_usable_frames: 0,
            usable_bytes: 0,
            last_search: 0,
            initialized: false,
        }
    }

    #[inline]
    fn get_bit(&self, frame: usize) -> bool {
        let byte = unsafe { *self.bitmap.add(frame / 8) };
        (byte & (1 << (frame % 8))) != 0
    }

    #[inline]
    fn set_bit(&mut self, frame: usize, used: bool) {
        let ptr = unsafe { self.bitmap.add(frame / 8) };
        let mask = 1u8 << (frame % 8);
        unsafe {
            if used {
                *ptr |= mask;
            } else {
                *ptr &= !mask;
            }
        }
    }

    fn init(&mut self, memmap: &[&MemmapEntry], hhdm_offset: u64) -> Option<(u64, usize)> {
        let mut max_addr: u64 = 0;
        let mut total_usable: u64 = 0;
        for entry in memmap {
            if entry.entry_type == MEMMAP_USABLE {
                let end = entry.base.saturating_add(entry.length);
                if end > max_addr {
                    max_addr = end;
                }
                total_usable = total_usable.saturating_add(entry.length);
            }
        }

        let total_frames = (max_addr as usize).div_ceil(PAGE_SIZE);
        let bitmap_bytes = total_frames.div_ceil(8);
        let bitmap_pages = bitmap_bytes.div_ceil(PAGE_SIZE);
        let bitmap_alloc_size = (bitmap_pages * PAGE_SIZE) as u64;

        // Place bitmap in the first usable region >= 1 MiB that fits it.
        let mut bitmap_phys: Option<u64> = None;
        for entry in memmap {
            if entry.entry_type == MEMMAP_USABLE {
                let start = entry.base.max(MIN_USABLE_ADDR).next_multiple_of(PAGE_SIZE as u64);
                let end = entry.base.saturating_add(entry.length);
                if end > start && (end - start) >= bitmap_alloc_size {
                    bitmap_phys = Some(start);
                    break;
                }
            }
        }

        let bitmap_phys = bitmap_phys?;
        self.bitmap = (hhdm_offset + bitmap_phys) as *mut u8;
        self.bitmap_bytes = bitmap_bytes;
        self.total_frames = total_frames;
        self.usable_bytes = total_usable;

        // Start with all frames marked used (0xFF)
        unsafe {
            ptr::write_bytes(self.bitmap, 0xFF, bitmap_bytes);
        }

        // Mark usable frames >= 1 MiB as free
        let mut usable_count = 0usize;
        for entry in memmap {
            if entry.entry_type == MEMMAP_USABLE {
                let start = entry.base.max(MIN_USABLE_ADDR).next_multiple_of(PAGE_SIZE as u64);
                let end = entry.base.saturating_add(entry.length) & !(PAGE_SIZE as u64 - 1);
                if end <= start {
                    continue;
                }
                let first_frame = (start as usize) / PAGE_SIZE;
                let last_frame = (end as usize) / PAGE_SIZE;
                for frame in first_frame..last_frame {
                    if frame < self.total_frames {
                        self.set_bit(frame, false);
                        usable_count += 1;
                    }
                }
            }
        }

        self.usable_frames = usable_count;
        self.used_usable_frames = 0;

        // Reserve bitmap frames
        let bmp_first = (bitmap_phys as usize) / PAGE_SIZE;
        for frame in bmp_first..(bmp_first + bitmap_pages) {
            if !self.get_bit(frame) {
                self.set_bit(frame, true);
                self.used_usable_frames += 1;
            }
        }

        let desired_heap = if self.usable_bytes >= 256 * 1024 * 1024 {
            HEAP_LARGE
        } else if self.usable_bytes >= 96 * 1024 * 1024 {
            HEAP_MEDIUM
        } else {
            HEAP_SMALL
        };
        // Carve out a contiguous block for the kernel heap. Every window inside a
        // long-enough free run is a candidate; pick one with the kernel RNG so the
        // heap's physical (and HHDM-virtual) base varies from boot to boot.
        let heap_pages = desired_heap / PAGE_SIZE;
        let mut total_candidates: u64 = 0;
        let mut run_len = 0usize;
        for frame in 0..self.total_frames {
            if !self.get_bit(frame) {
                run_len += 1;
            } else {
                if run_len >= heap_pages {
                    total_candidates += (run_len - heap_pages + 1) as u64;
                }
                run_len = 0;
            }
        }
        if run_len >= heap_pages {
            total_candidates += (run_len - heap_pages + 1) as u64;
        }
        if total_candidates == 0 {
            return None;
        }
        let mut remaining = crate::rng::next_u64() % total_candidates;
        let mut heap_phys: Option<u64> = None;
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for frame in 0..=self.total_frames {
            let free = frame < self.total_frames && !self.get_bit(frame);
            if free {
                if run_len == 0 {
                    run_start = frame;
                }
                run_len += 1;
                continue;
            }
            if run_len >= heap_pages {
                let count = (run_len - heap_pages + 1) as u64;
                if remaining < count {
                    let start = run_start + remaining as usize;
                    heap_phys = Some((start * PAGE_SIZE) as u64);
                    for f in start..(start + heap_pages) {
                        self.set_bit(f, true);
                    }
                    self.used_usable_frames += heap_pages;
                    break;
                }
                remaining -= count;
            }
            run_len = 0;
        }

        let heap_phys = heap_phys?;
        // Start frame allocations at a random frame too (KASLR-adjacent fallout:
        // physical frame reuse does not march deterministically from the heap end).
        self.last_search = (crate::rng::next_u64() % self.total_frames as u64) as usize;
        self.initialized = true;
        Some((hhdm_offset + heap_phys, desired_heap))
    }

    fn alloc_frame(&mut self) -> Option<u64> {
        if !self.initialized {
            return None;
        }
        for offset in 0..self.total_frames {
            let frame = (self.last_search + offset) % self.total_frames;
            if !self.get_bit(frame) {
                self.set_bit(frame, true);
                self.used_usable_frames += 1;
                self.last_search = (frame + 1) % self.total_frames;
                return Some((frame * PAGE_SIZE) as u64);
            }
        }
        None
    }

    fn free_frame(&mut self, phys: u64) {
        if !self.initialized {
            return;
        }
        let frame = (phys as usize) / PAGE_SIZE;
        if frame < self.total_frames && self.get_bit(frame) {
            self.set_bit(frame, false);
            self.used_usable_frames = self.used_usable_frames.saturating_sub(1);
            if frame < self.last_search {
                self.last_search = frame;
            }
        }
    }
}

// --- Kernel Heap (Coalescing First-Fit Free-List Allocator) ---
#[repr(C)]
struct FreeBlock {
    size: usize, // Total block size including this header
    next: *mut FreeBlock,
}

const BLOCK_ALIGN: usize = 16;
const HEADER_SIZE: usize = core::mem::size_of::<FreeBlock>();

struct HeapState {
    start: usize,
    total: usize,
    used: usize,
    head: *mut FreeBlock,
    initialized: bool,
}

unsafe impl Send for HeapState {}

impl HeapState {
    const fn empty() -> Self {
        Self {
            start: 0,
            total: 0,
            used: 0,
            head: null_mut(),
            initialized: false,
        }
    }

    fn init(&mut self, start: usize, size: usize) {
        let aligned_start = (start + BLOCK_ALIGN - 1) & !(BLOCK_ALIGN - 1);
        let lost = aligned_start - start;
        let usable = size.saturating_sub(lost) & !(BLOCK_ALIGN - 1);
        if usable < HEADER_SIZE * 2 {
            return;
        }
        self.start = aligned_start;
        self.total = usable;
        self.used = 0;
        let first = aligned_start as *mut FreeBlock;
        unsafe {
            first.write(FreeBlock {
                size: usable,
                next: null_mut(),
            });
        }
        self.head = first;
        self.initialized = true;
    }

    fn alloc(&mut self, layout: Layout) -> *mut u8 {
        if !self.initialized {
            return null_mut();
        }
        let align = layout.align().max(BLOCK_ALIGN);
        let req_size = layout.size().max(1);
        // Every allocation is preceded by a HEADER_SIZE-byte header that records the
        // real total size of the block (including any folded tail), so dealloc never
        // has to guess and never leaks the folded remainder.
        let payload_need = (req_size + BLOCK_ALIGN - 1) & !(BLOCK_ALIGN - 1);
        let need_size = HEADER_SIZE + payload_need;

        let mut prev: *mut FreeBlock = null_mut();
        let mut curr = self.head;

        while !curr.is_null() {
            let block_addr = curr as usize;
            let block_size = unsafe { (*curr).size };
            let next_block = unsafe { (*curr).next };

            // Place the payload on an `align` boundary with the header directly below it.
            let payload_addr = (block_addr + HEADER_SIZE + align - 1) & !(align - 1);
            let front = payload_addr - HEADER_SIZE - block_addr;
            let hdr_addr = payload_addr - HEADER_SIZE;

            if block_size >= front + need_size {
                let remaining = block_size - (front + need_size);
                let mut total = need_size;

                // Keep the trailing free block if it can hold a header; otherwise fold
                // the tiny remainder into this allocation (recorded in the header).
                let tail_block = if remaining >= HEADER_SIZE {
                    let tail_ptr = (hdr_addr + need_size) as *mut FreeBlock;
                    unsafe {
                        tail_ptr.write(FreeBlock {
                            size: remaining,
                            next: next_block,
                        });
                    }
                    tail_ptr
                } else {
                    total += remaining;
                    next_block
                };

                // Allocation header: real total size of this block.
                unsafe {
                    *(hdr_addr as *mut usize) = total;
                }

                // `front` is always 0 or a multiple of 16 (>= HEADER_SIZE) because the
                // heap is 16-byte aligned and align is a power of two >= 16.
                if front >= HEADER_SIZE {
                    unsafe {
                        (*curr).size = front;
                        (*curr).next = tail_block;
                    }
                } else if prev.is_null() {
                    self.head = tail_block;
                } else {
                    unsafe {
                        (*prev).next = tail_block;
                    }
                }

                self.used += total;
                return payload_addr as *mut u8;
            }

            prev = curr;
            curr = next_block;
        }

        null_mut()
    }

    fn dealloc(&mut self, ptr: *mut u8, _layout: Layout) {
        if !self.initialized || ptr.is_null() {
            return;
        }
        let addr = ptr as usize;
        // The header directly below the payload stores the block's real total size.
        let hdr_addr = addr - HEADER_SIZE;
        let size = unsafe { *(hdr_addr as *const usize) };
        if size < HEADER_SIZE || size % BLOCK_ALIGN != 0 {
            return;
        }

        let new_block = hdr_addr as *mut FreeBlock;
        unsafe {
            new_block.write(FreeBlock { size, next: null_mut() });
        }
        self.used = self.used.saturating_sub(size);

        // Insert into address-sorted free list (keyed by the block header address)
        let mut prev: *mut FreeBlock = null_mut();
        let mut curr = self.head;
        while !curr.is_null() && (curr as usize) < hdr_addr {
            prev = curr;
            curr = unsafe { (*curr).next };
        }

        unsafe {
            (*new_block).next = curr;
            if prev.is_null() {
                self.head = new_block;
            } else {
                (*prev).next = new_block;
            }

            // Coalesce with next block if adjacent
            if !curr.is_null() && hdr_addr + (*new_block).size == curr as usize {
                (*new_block).size += (*curr).size;
                (*new_block).next = (*curr).next;
            }

            // Coalesce with previous block if adjacent
            if !prev.is_null() && (prev as usize) + (*prev).size == hdr_addr {
                (*prev).size += (*new_block).size;
                (*prev).next = (*new_block).next;
            }
        }
    }
}

static PMM: IrqLock<Pmm> = IrqLock::new(Pmm::empty());
static HEAP: IrqLock<HeapState> = IrqLock::new(HeapState::empty());
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);
static KERNEL_HEAP_BASE: AtomicU64 = AtomicU64::new(0);
static KERNEL_HEAP_SIZE: AtomicU64 = AtomicU64::new(0);

pub struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = HEAP.with(|heap| heap.alloc(layout));
        if !ptr.is_null() {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        HEAP.with(|heap| heap.dealloc(ptr, layout));
    }
}

#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator;

/// Initializes both the physical frame allocator (PMM) and the kernel heap.
pub fn init(memmap: &[&MemmapEntry], hhdm_offset: u64) -> Option<(usize, usize)> {
    HHDM_OFFSET.store(hhdm_offset, Ordering::Relaxed);
    let (heap_virt, heap_size) = PMM.with(|pmm| pmm.init(memmap, hhdm_offset))?;
    KERNEL_HEAP_BASE.store(heap_virt, Ordering::Relaxed);
    KERNEL_HEAP_SIZE.store(heap_size as u64, Ordering::Relaxed);
    HEAP.with(|heap| heap.init(heap_virt as usize, heap_size));
    let total_frames = PMM.with(|pmm| pmm.usable_frames);
    Some((total_frames, heap_size))
}

/// Higher-Half Direct Map base recorded by [`init`]: `hhdm_offset() + phys` is the
/// kernel virtual address of any physical address.
pub fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Relaxed)
}

/// Randomized kernel heap base (HHDM virtual address).
pub fn heap_base() -> u64 {
    KERNEL_HEAP_BASE.load(Ordering::Relaxed)
}

/// Size in bytes of the kernel heap chosen at boot.
#[allow(dead_code)]
pub fn heap_size() -> u64 {
    KERNEL_HEAP_SIZE.load(Ordering::Relaxed)
}

/// Frame index where the PMM search starts (randomized per boot).
pub fn pmm_start_frame() -> u64 {
    PMM.with(|pmm| pmm.last_search as u64)
}

#[allow(dead_code)]
pub fn alloc_frame() -> Option<u64> {
    PMM.with(|pmm| pmm.alloc_frame())
}

#[allow(dead_code)]
pub fn free_frame(phys: u64) {
    PMM.with(|pmm| pmm.free_frame(phys));
}

/// Maps a physical MMIO region into the HHDM virtual address space (uncacheable 4 KiB pages).
pub fn map_mmio(phys_base: u64, size: usize, hhdm_offset: u64) -> Option<usize> {
    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const WRITE_THROUGH: u64 = 1 << 3;
    const CACHE_DISABLE: u64 = 1 << 4;
    const HUGE_PAGE: u64 = 1 << 7;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    let cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    let pml4_phys = cr3 & ADDR_MASK;

    let start = phys_base & !(PAGE_SIZE as u64 - 1);
    let end = (phys_base + size as u64).next_multiple_of(PAGE_SIZE as u64);

    let mut phys = start;
    while phys < end {
        let virt = hhdm_offset + phys;
        let i4 = ((virt >> 39) & 0x1FF) as usize;
        let i3 = ((virt >> 30) & 0x1FF) as usize;
        let i2 = ((virt >> 21) & 0x1FF) as usize;
        let i1 = ((virt >> 12) & 0x1FF) as usize;

        let mapped = unsafe {
            let pml4 = (hhdm_offset + pml4_phys) as *mut u64;
            let Some(pdpt_phys) = ensure_table(pml4.add(i4), hhdm_offset, PRESENT | WRITABLE) else {
                return None;
            };
            let pdpt = (hhdm_offset + pdpt_phys) as *mut u64;

            // Limine may map the HHDM with 1 GiB / 2 MiB huge pages. A huge page cannot
            // carry per-4K cache attributes, so split it first; otherwise the MMIO mapping
            // would silently stay cacheable (write-back) and reads could be stale.
            if (*pdpt.add(i3) & (PRESENT | HUGE_PAGE)) == (PRESENT | HUGE_PAGE) {
                if !split_1g_page(pdpt.add(i3), hhdm_offset) {
                    return None;
                }
                asm!("invlpg [{}]", in(reg) virt, options(nostack, preserves_flags));
            }

            let Some(pd_phys) = ensure_table(pdpt.add(i3), hhdm_offset, PRESENT | WRITABLE) else {
                return None;
            };
            let pd = (hhdm_offset + pd_phys) as *mut u64;
            if (*pd.add(i2) & (PRESENT | HUGE_PAGE)) == (PRESENT | HUGE_PAGE) {
                if !split_2m_page(pd.add(i2), hhdm_offset) {
                    return None;
                }
                asm!("invlpg [{}]", in(reg) virt, options(nostack, preserves_flags));
            }

            let Some(pt_phys) = ensure_table(pd.add(i2), hhdm_offset, PRESENT | WRITABLE) else {
                return None;
            };
            let pt = (hhdm_offset + pt_phys) as *mut u64;
            let entry = pt.add(i1);
            *entry = (phys & ADDR_MASK) | PRESENT | WRITABLE | WRITE_THROUGH | CACHE_DISABLE;
            asm!("invlpg [{}]", in(reg) virt, options(nostack, preserves_flags));
            true
        };
        if !mapped {
            return None;
        }
        phys += PAGE_SIZE as u64;
    }

    Some((hhdm_offset + phys_base) as usize)
}

pub fn stats() -> MemStats {
    let (total_frames, used_frames, usable_bytes) =
        PMM.with(|pmm| (pmm.usable_frames, pmm.used_usable_frames, pmm.usable_bytes));
    let (heap_total, heap_used) = HEAP.with(|heap| (heap.total, heap.used));
    MemStats {
        total_frames,
        used_frames,
        free_frames: total_frames.saturating_sub(used_frames),
        usable_bytes,
        heap_total,
        heap_used,
        heap_free: heap_total.saturating_sub(heap_used),
        alloc_count: ALLOC_COUNT.load(Ordering::Relaxed),
    }
}
