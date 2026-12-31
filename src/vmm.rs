//! Virtual Memory Manager (VMM): 4-level x86_64 paging, per-address-space page tables
//! and a small set of high-level operations (map / unmap / translate / protect / split).
//!
//! Two layers:
//! - `Mapper`: low-level walk of one 4-level page-table tree identified by its PML4
//!   physical address (the kernel's own tree, or an `AddressSpace`'s tree).
//! - `AddressSpace`: owns a private PML4 (and all page tables in the lower/user half)
//!   and shares the upper/kernel half by copying the kernel PML4 entries, so kernel
//!   text, the HHDM, the heap and MMIO mappings stay visible after `switch_to()`.
//!
//! Ownership: an `AddressSpace` owns its page tables only. Leaf mappings are not
//! reference-counted; `unmap` returns the mapped frame so the caller can free it.

use core::arch::asm;
use core::fmt;
use core::ptr;

use crate::memory::{self, PAGE_SIZE};

pub const PRESENT: u64 = 1 << 0;
pub const WRITABLE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
// Complete entry-flag set; some bits are only needed by callers/drivers of the VMM.
#[allow(dead_code)]
pub const WRITE_THROUGH: u64 = 1 << 3;
#[allow(dead_code)]
pub const CACHE_DISABLE: u64 = 1 << 4;
#[allow(dead_code)]
pub const ACCESSED: u64 = 1 << 5;
#[allow(dead_code)]
pub const DIRTY: u64 = 1 << 6;
pub const HUGE_PAGE: u64 = 1 << 7;
#[allow(dead_code)]
pub const GLOBAL: u64 = 1 << 8;
pub const NO_EXECUTE: u64 = 1 << 63;

/// Physical address bits [51:12] of a page-table entry.
pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// Flag bits of a page-table entry (address bits and reserved bits [62:52] stripped).
pub const FLAG_MASK: u64 = !ADDR_MASK & !(0x7FF << 52);

pub const PAGE: u64 = PAGE_SIZE as u64;
pub const SIZE_2M: u64 = 2 << 20;
pub const SIZE_1G: u64 = 1 << 30;

/// Virtual addresses at or above this boundary belong to the shared kernel half.
pub const USER_LIMIT: u64 = 0x0000_8000_0000_0000;
const KERNEL_PML4_START: usize = (USER_LIMIT >> 39) as usize; // 256

/// Flags used for freshly created intermediate (non-leaf) tables. The leaf entry
/// decides whether user mode may touch the page, so tables are always permissive
/// here; a supervisor-only table entry would silently block user mappings beneath it.
pub(crate) const TABLE_FLAGS: u64 = PRESENT | WRITABLE | USER;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmError {
    Unaligned,
    AlreadyMapped,
    NotMapped,
    /// A huge-page mapping covers the address; split it first or use the huge-page API.
    HugePage,
    /// The operation is only allowed on the private (user) half of an address space.
    KernelAddress,
    OutOfMemory,
    /// A mapping was requested with both WRITABLE and executable (no NO_EXECUTE).
    WriteExec,
}

impl VmmError {
    pub fn as_str(self) -> &'static str {
        match self {
            VmmError::Unaligned => "unaligned",
            VmmError::AlreadyMapped => "already-mapped",
            VmmError::NotMapped => "not-mapped",
            VmmError::HugePage => "huge-page",
            VmmError::KernelAddress => "kernel-address",
            VmmError::OutOfMemory => "out-of-memory",
            VmmError::WriteExec => "write-exec",
        }
    }
}

impl fmt::Display for VmmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of a page-table walk for one virtual address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    /// Physical address backing `virt` (including the in-page offset).
    pub phys: u64,
    /// Flag bits of the leaf entry that resolved the address.
    pub flags: u64,
    /// Size of the mapping in bytes: 4 KiB, 2 MiB or 1 GiB.
    pub page_size: u64,
}

impl Translation {
    pub fn is_writable(self) -> bool {
        self.flags & WRITABLE != 0
    }

    pub fn is_user(self) -> bool {
        self.flags & USER != 0
    }

    pub fn is_executable(self) -> bool {
        self.flags & NO_EXECUTE == 0
    }
}

#[inline]
pub fn read_cr3() -> u64 {
    let cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3
}

/// Loads a PML4 physical address into CR3, making that page-table tree active.
///
/// # Safety
/// `pml4_phys` must point to a valid, page-aligned PML4 that maps the currently
/// executing code, stack and data (kernel text, HHDM) at the same virtual addresses.
#[inline]
pub unsafe fn write_cr3(pml4_phys: u64) {
    unsafe {
        asm!("mov cr3, {}", in(reg) (pml4_phys & ADDR_MASK), options(nostack, preserves_flags));
    }
}

#[inline]
pub fn invlpg(virt: u64) {
    unsafe {
        asm!("invlpg [{}]", in(reg) virt, options(nostack, preserves_flags));
    }
}

#[inline]
fn indices(virt: u64) -> (usize, usize, usize, usize) {
    (
        ((virt >> 39) & 0x1FF) as usize,
        ((virt >> 30) & 0x1FF) as usize,
        ((virt >> 21) & 0x1FF) as usize,
        ((virt >> 12) & 0x1FF) as usize,
    )
}

#[inline]
fn leaf(entry: u64) -> bool {
    entry & (PRESENT | HUGE_PAGE) == (PRESENT | HUGE_PAGE)
}

/// Low-level operations on a single 4-level page-table tree.
#[derive(Clone, Copy)]
pub struct Mapper {
    pml4_phys: u64,
    hhdm: u64,
}

impl Mapper {
    pub const fn new(pml4_phys: u64, hhdm: u64) -> Self {
        Self {
            pml4_phys: pml4_phys & ADDR_MASK,
            hhdm,
        }
    }

    /// The mapper for the currently active address space (CR3).
    pub fn kernel(hhdm: u64) -> Self {
        Self::new(read_cr3(), hhdm)
    }

    pub fn pml4_phys(self) -> u64 {
        self.pml4_phys
    }

    #[allow(dead_code)]
    pub fn hhdm(self) -> u64 {
        self.hhdm
    }

    /// Virtual address (via the HHDM) of a page-table frame.
    #[inline]
    fn table(self, phys: u64) -> *mut u64 {
        (self.hhdm + phys) as *mut u64
    }

    /// Walks the tables for `virt` without touching memory through the mapping.
    /// Handles 4 KiB, 2 MiB and 1 GiB leaves; `virt` need not be page-aligned.
    pub fn translate(self, virt: u64) -> Option<Translation> {
        let (i4, i3, i2, i1) = indices(virt);
        unsafe {
            let e4 = *self.table(self.pml4_phys).add(i4);
            if e4 & PRESENT == 0 {
                return None;
            }
            let e3 = *self.table(e4 & ADDR_MASK).add(i3);
            if e3 & PRESENT == 0 {
                return None;
            }
            if e3 & HUGE_PAGE != 0 {
                let base = e3 & ADDR_MASK & !(SIZE_1G - 1);
                return Some(Translation {
                    phys: base + (virt & (SIZE_1G - 1)),
                    flags: e3 & FLAG_MASK,
                    page_size: SIZE_1G,
                });
            }
            let e2 = *self.table(e3 & ADDR_MASK).add(i2);
            if e2 & PRESENT == 0 {
                return None;
            }
            if e2 & HUGE_PAGE != 0 {
                let base = e2 & ADDR_MASK & !(SIZE_2M - 1);
                return Some(Translation {
                    phys: base + (virt & (SIZE_2M - 1)),
                    flags: e2 & FLAG_MASK,
                    page_size: SIZE_2M,
                });
            }
            let e1 = *self.table(e2 & ADDR_MASK).add(i1);
            if e1 & PRESENT == 0 {
                return None;
            }
            Some(Translation {
                phys: (e1 & ADDR_MASK) + (virt & (PAGE - 1)),
                flags: e1 & FLAG_MASK,
                page_size: PAGE,
            })
        }
    }

    /// Maps one 4 KiB page `virt -> phys` with `flags` (PRESENT is added).
    ///
    /// Missing intermediate tables are allocated. If a 1 GiB / 2 MiB huge page covers
    /// `virt`, it is split automatically and the new 4 KiB mapping replaces the mapping
    /// inherited from the huge page for that single sub-page. Fails with
    /// `AlreadyMapped` if an explicit 4 KiB leaf already exists at `virt`.
    ///
    /// # Safety
    /// The caller must ensure the mapping does not alias memory that is live under a
    /// different cache policy or privilege, and must not map a frame that the PMM
    /// still hands out to someone else.
    pub unsafe fn map_page(self, virt: u64, phys: u64, flags: u64) -> Result<(), VmmError> {
        if virt & (PAGE - 1) != 0 || phys & (PAGE - 1) != 0 {
            return Err(VmmError::Unaligned);
        }
        if flags & WRITABLE != 0 && flags & NO_EXECUTE == 0 {
            return Err(VmmError::WriteExec);
        }
        let (i4, i3, i2, i1) = indices(virt);
        unsafe {
            let e4 = self.table(self.pml4_phys).add(i4);
            let pdpt_phys = ensure_table(e4, self.hhdm, flags).ok_or(VmmError::OutOfMemory)?;
            let e3 = self.table(pdpt_phys).add(i3);
            if leaf(*e3) {
                if !split_1g_page(e3, self.hhdm) {
                    return Err(VmmError::OutOfMemory);
                }
                invlpg(virt);
            }
            let pd_phys = ensure_table(e3, self.hhdm, flags).ok_or(VmmError::OutOfMemory)?;
            let e2 = self.table(pd_phys).add(i2);
            // A 2 MiB leaf here (including one just produced by splitting a 1 GiB page)
            // means the 4 KiB entry we are about to write is inherited from a huge page,
            // so replacing it is the intended override rather than a conflict.
            let from_huge = leaf(*e2);
            if from_huge {
                if !split_2m_page(e2, self.hhdm) {
                    return Err(VmmError::OutOfMemory);
                }
                invlpg(virt);
            }
            let pt_phys = ensure_table(e2, self.hhdm, flags).ok_or(VmmError::OutOfMemory)?;
            let e1 = self.table(pt_phys).add(i1);
            if *e1 & PRESENT != 0 && !from_huge {
                return Err(VmmError::AlreadyMapped);
            }
            *e1 = (phys & ADDR_MASK) | (flags & FLAG_MASK) | PRESENT;
        }
        invlpg(virt);
        Ok(())
    }

    /// Maps a 2 MiB huge page. `virt` and `phys` must both be 2 MiB aligned and the
    /// page directory entry must not be present yet.
    ///
    /// # Safety
    /// Same requirements as [`Mapper::map_page`]; additionally the 2 MiB physical
    /// range must be reserved (contiguous, owned) for this mapping.
    pub unsafe fn map_huge_2m(self, virt: u64, phys: u64, flags: u64) -> Result<(), VmmError> {
        if virt & (SIZE_2M - 1) != 0 || phys & (SIZE_2M - 1) != 0 {
            return Err(VmmError::Unaligned);
        }
        if flags & WRITABLE != 0 && flags & NO_EXECUTE == 0 {
            return Err(VmmError::WriteExec);
        }
        let (i4, i3, i2, _) = indices(virt);
        unsafe {
            let e4 = self.table(self.pml4_phys).add(i4);
            let pdpt_phys = ensure_table(e4, self.hhdm, flags).ok_or(VmmError::OutOfMemory)?;
            let e3 = self.table(pdpt_phys).add(i3);
            if leaf(*e3) {
                if !split_1g_page(e3, self.hhdm) {
                    return Err(VmmError::OutOfMemory);
                }
                invlpg(virt);
            }
            let pd_phys = ensure_table(e3, self.hhdm, flags).ok_or(VmmError::OutOfMemory)?;
            let e2 = self.table(pd_phys).add(i2);
            if *e2 & PRESENT != 0 {
                return Err(VmmError::AlreadyMapped);
            }
            *e2 = (phys & ADDR_MASK) | (flags & FLAG_MASK) | PRESENT | HUGE_PAGE;
        }
        invlpg(virt);
        Ok(())
    }

    /// Clears the 4 KiB leaf mapping at `virt` and returns the physical frame that
    /// was mapped. Page tables that became empty are freed back to the PMM.
    /// Huge-page mappings are not removed (use [`Mapper::translate`] to inspect them).
    pub fn unmap_page(self, virt: u64) -> Result<u64, VmmError> {
        if virt & (PAGE - 1) != 0 {
            return Err(VmmError::Unaligned);
        }
        let (i4, i3, i2, i1) = indices(virt);
        unsafe {
            let pml4 = self.table(self.pml4_phys);
            let e4 = pml4.add(i4);
            if *e4 & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            let pdpt = self.table(*e4 & ADDR_MASK);
            let e3 = pdpt.add(i3);
            if *e3 & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            if *e3 & HUGE_PAGE != 0 {
                return Err(VmmError::HugePage);
            }
            let pd = self.table(*e3 & ADDR_MASK);
            let e2 = pd.add(i2);
            if *e2 & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            if *e2 & HUGE_PAGE != 0 {
                return Err(VmmError::HugePage);
            }
            let pt = self.table(*e2 & ADDR_MASK);
            let e1 = pt.add(i1);
            if *e1 & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            let phys = *e1 & ADDR_MASK;
            *e1 = 0;
            invlpg(virt);

            // Reclaim empty tables bottom-up. A table with no present entries maps
            // nothing, so freeing it is always safe for the tree it belongs to.
            if table_is_empty(pt) {
                let pt_phys = *e2 & ADDR_MASK;
                *e2 = 0;
                memory::free_frame(pt_phys);
                if table_is_empty(pd) {
                    let pd_phys = *e3 & ADDR_MASK;
                    *e3 = 0;
                    memory::free_frame(pd_phys);
                    if table_is_empty(pdpt) {
                        let pdpt_phys = *e4 & ADDR_MASK;
                        *e4 = 0;
                        memory::free_frame(pdpt_phys);
                    }
                }
            }
            Ok(phys)
        }
    }

    /// Replaces the flags of an existing 4 KiB leaf mapping (PRESENT is kept, the
    /// previous flag bits including software-maintained ACCESSED/DIRTY are replaced).
    /// TLB entries covering `virt`'s page are invalidated.
    pub fn protect_page(self, virt: u64, flags: u64) -> Result<(), VmmError> {
        if virt & (PAGE - 1) != 0 {
            return Err(VmmError::Unaligned);
        }
        if flags & WRITABLE != 0 && flags & NO_EXECUTE == 0 {
            return Err(VmmError::WriteExec);
        }
        let (i4, i3, i2, i1) = indices(virt);
        unsafe {
            let e4 = *self.table(self.pml4_phys).add(i4);
            if e4 & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            let e3 = *self.table(e4 & ADDR_MASK).add(i3);
            if e3 & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            if e3 & HUGE_PAGE != 0 {
                return Err(VmmError::HugePage);
            }
            let e2 = *self.table(e3 & ADDR_MASK).add(i2);
            if e2 & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            if e2 & HUGE_PAGE != 0 {
                return Err(VmmError::HugePage);
            }
            let e1 = self.table(e2 & ADDR_MASK).add(i1);
            let val = *e1;
            if val & PRESENT == 0 {
                return Err(VmmError::NotMapped);
            }
            *e1 = (val & ADDR_MASK) | (flags & FLAG_MASK) | PRESENT;
        }
        invlpg(virt);
        Ok(())
    }
}

/// Returns true for a present leaf that allows both writing and execution.
#[inline]
fn is_wx(entry: u64) -> bool {
    entry & PRESENT != 0 && entry & WRITABLE != 0 && entry & NO_EXECUTE == 0
}

/// Returns true when none of the 512 entries in a table is present.
fn table_is_empty(table: *const u64) -> bool {
    (0..512).all(|i| unsafe { *table.add(i) } & PRESENT == 0)
}

/// Returns the physical address of the next-level table referenced by `entry`,
/// allocating and zeroing a fresh table frame when the entry is empty.
///
/// If the entry already exists and the caller needs the `USER` bit (requested through
/// `flags`) but the table entry lacks it, the bit is promoted on the existing entry:
/// intermediate tables never restrict more than the leaf entry does.
pub(crate) unsafe fn ensure_table(entry: *mut u64, hhdm_offset: u64, flags: u64) -> Option<u64> {
    let val = unsafe { *entry };
    if val & PRESENT != 0 {
        if flags & USER != 0 && val & USER == 0 {
            unsafe {
                *entry = val | USER;
            }
        }
        return Some(val & ADDR_MASK);
    }
    let frame_phys = memory::alloc_frame()?;
    unsafe {
        ptr::write_bytes((hhdm_offset + frame_phys) as *mut u8, 0, PAGE_SIZE);
        *entry = (frame_phys & ADDR_MASK) | TABLE_FLAGS;
    }
    Some(frame_phys)
}

/// Replaces a 1 GiB PDPT huge-page entry with a fresh page directory of 512 2 MiB
/// entries that keep the original page flags. Returns false if no frame is available.
pub(crate) unsafe fn split_1g_page(entry: *mut u64, hhdm_offset: u64) -> bool {
    let val = unsafe { *entry };
    let base = val & ADDR_MASK;
    let leaf_flags = (val & FLAG_MASK) & !HUGE_PAGE;
    let Some(pd_phys) = memory::alloc_frame() else {
        return false;
    };
    let pd = (hhdm_offset + pd_phys) as *mut u64;
    unsafe {
        for j in 0..512u64 {
            let child = base + j * SIZE_2M;
            *pd.add(j as usize) = (child & ADDR_MASK) | leaf_flags | HUGE_PAGE;
        }
        *entry = (pd_phys & ADDR_MASK) | TABLE_FLAGS;
    }
    true
}

/// Replaces a 2 MiB PD huge-page entry with a fresh page table of 512 4 KiB entries
/// that keep the original page flags. Returns false if no frame is available.
pub(crate) unsafe fn split_2m_page(entry: *mut u64, hhdm_offset: u64) -> bool {
    let val = unsafe { *entry };
    let base = val & ADDR_MASK;
    let leaf_flags = (val & FLAG_MASK) & !HUGE_PAGE;
    let Some(pt_phys) = memory::alloc_frame() else {
        return false;
    };
    let pt = (hhdm_offset + pt_phys) as *mut u64;
    unsafe {
        for j in 0..512u64 {
            let child = base + j * PAGE;
            *pt.add(j as usize) = (child & ADDR_MASK) | leaf_flags;
        }
        *entry = (pt_phys & ADDR_MASK) | TABLE_FLAGS;
    }
    true
}

/// A per-process address space: a private PML4 whose lower half (user addresses) is
/// owned by this object and whose upper half (kernel text, HHDM, heap, MMIO) is
/// shared with the kernel address space by copying the kernel PML4 entries.
///
/// `AddressSpace` owns its page tables; dropping it returns every table frame of the
/// lower half to the PMM. Leaf frames mapped into the space are not freed here —
/// `unmap` hands them back so ownership stays with the caller.
pub struct AddressSpace {
    pml4_phys: u64,
    hhdm: u64,
}

impl AddressSpace {
    /// Creates a new address space with an empty user half and the kernel half
    /// shared from the currently active address space.
    pub fn new() -> Option<Self> {
        let hhdm = memory::hhdm_offset();
        let pml4_phys = memory::alloc_frame()?;
        let kernel = Mapper::kernel(hhdm);
        let pml4 = (hhdm + pml4_phys) as *mut u64;
        let kpml4 = (hhdm + kernel.pml4_phys()) as *const u64;
        unsafe {
            ptr::write_bytes(pml4 as *mut u8, 0, PAGE_SIZE);
            // Share only the kernel half. The user half starts empty so processes
            // cannot see each other's (or the boot loader's) low mappings.
            for i in KERNEL_PML4_START..512 {
                *pml4.add(i) = *kpml4.add(i);
            }
        }
        Some(Self { pml4_phys, hhdm })
    }

    #[allow(dead_code)]
    pub fn pml4_phys(&self) -> u64 {
        self.pml4_phys
    }

    fn mapper(&self) -> Mapper {
        Mapper::new(self.pml4_phys, self.hhdm)
    }

    /// Counts present user-half leaves (4 KiB, 2 MiB or 1 GiB) that are both
    /// writable and executable. W^X requires this to be zero.
    pub fn write_exec_pages(&self) -> usize {
        let mut count = 0usize;
        unsafe {
            let pml4 = (self.hhdm + self.pml4_phys) as *const u64;
            for i4 in 0..KERNEL_PML4_START {
                let e4 = *pml4.add(i4);
                if e4 & PRESENT == 0 || e4 & HUGE_PAGE != 0 {
                    continue;
                }
                let pdpt = (self.hhdm + (e4 & ADDR_MASK)) as *const u64;
                for i3 in 0..512 {
                    let e3 = *pdpt.add(i3);
                    if e3 & PRESENT == 0 {
                        continue;
                    }
                    if e3 & HUGE_PAGE != 0 {
                        if is_wx(e3) {
                            count += 1;
                        }
                        continue;
                    }
                    let pd = (self.hhdm + (e3 & ADDR_MASK)) as *const u64;
                    for i2 in 0..512 {
                        let e2 = *pd.add(i2);
                        if e2 & PRESENT == 0 {
                            continue;
                        }
                        if e2 & HUGE_PAGE != 0 {
                            if is_wx(e2) {
                                count += 1;
                            }
                            continue;
                        }
                        let pt = (self.hhdm + (e2 & ADDR_MASK)) as *const u64;
                        for i1 in 0..512 {
                            let e1 = *pt.add(i1);
                            if e1 & PRESENT != 0 && is_wx(e1) {
                                count += 1;
                            }
                        }
                    }
                }
            }
        }
        count
    }

    /// Maps a 4 KiB user page (the `USER` flag is always set on the leaf).
    pub fn map(&self, virt: u64, phys: u64, flags: u64) -> Result<(), VmmError> {
        self.check_user(virt)?;
        unsafe { self.mapper().map_page(virt, phys, flags | USER) }
    }

    /// Maps a 2 MiB user huge page (2 MiB aligned addresses; `USER` is always set).
    pub fn map_huge_2m(&self, virt: u64, phys: u64, flags: u64) -> Result<(), VmmError> {
        self.check_user(virt)?;
        unsafe { self.mapper().map_huge_2m(virt, phys, flags | USER) }
    }

    /// Removes a 4 KiB user mapping and returns the physical frame it pointed to.
    /// Empty page tables are freed immediately.
    pub fn unmap(&self, virt: u64) -> Result<u64, VmmError> {
        self.check_user(virt)?;
        self.mapper().unmap_page(virt)
    }

    /// Replaces the leaf flags of a 4 KiB user mapping (keeps `USER` set).
    pub fn protect(&self, virt: u64, flags: u64) -> Result<(), VmmError> {
        self.check_user(virt)?;
        self.mapper().protect_page(virt, flags | USER)
    }

    /// Translates a user-half virtual address; returns `None` for the shared kernel
    /// half and for unmapped addresses.
    pub fn translate(&self, virt: u64) -> Option<Translation> {
        if virt >= USER_LIMIT {
            return None;
        }
        self.mapper().translate(virt)
    }

    /// Frees every 4 KiB leaf frame mapped in the private (user) half and clears all
    /// user-half mappings, returning the number of frames released. The page-table
    /// frames themselves stay until the `AddressSpace` is dropped. Huge-page leaves
    /// are left untouched (tasks never create them).
    pub fn unmap_all(&self) -> usize {
        let mut freed = 0usize;
        unsafe {
            let pml4 = (self.hhdm + self.pml4_phys) as *mut u64;
            for i4 in 0..KERNEL_PML4_START {
                let e4 = *pml4.add(i4);
                if e4 & PRESENT == 0 || e4 & HUGE_PAGE != 0 {
                    continue;
                }
                let pdpt = (self.hhdm + (e4 & ADDR_MASK)) as *mut u64;
                for i3 in 0..512 {
                    let e3 = *pdpt.add(i3);
                    if e3 & PRESENT == 0 || e3 & HUGE_PAGE != 0 {
                        continue;
                    }
                    let pd = (self.hhdm + (e3 & ADDR_MASK)) as *mut u64;
                    for i2 in 0..512 {
                        let e2 = *pd.add(i2);
                        if e2 & PRESENT == 0 || e2 & HUGE_PAGE != 0 {
                            continue;
                        }
                        let pt = (self.hhdm + (e2 & ADDR_MASK)) as *mut u64;
                        for i1 in 0..512 {
                            let e1 = *pt.add(i1);
                            if e1 & PRESENT == 0 {
                                continue;
                            }
                            memory::free_frame(e1 & ADDR_MASK);
                            *pt.add(i1) = 0;
                            freed += 1;
                        }
                    }
                }
            }
        }
        freed
    }

    /// Makes this address space current (loads its PML4 into CR3).
    ///
    /// # Safety
    /// The kernel half must map the code and stack that keep executing after the
    /// switch. This holds for spaces created by [`AddressSpace::new`] as long as the
    /// kernel PML4 entries have not been rearranged since.
    pub unsafe fn switch_to(&self) {
        unsafe { write_cr3(self.pml4_phys) };
    }

    fn check_user(&self, virt: u64) -> Result<(), VmmError> {
        if virt >= USER_LIMIT {
            return Err(VmmError::KernelAddress);
        }
        Ok(())
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        unsafe {
            let pml4 = (self.hhdm + self.pml4_phys) as *mut u64;
            // Only the private user half is ours to free; the kernel half is shared.
            for i4 in 0..KERNEL_PML4_START {
                let e4 = *pml4.add(i4);
                if e4 & PRESENT == 0 {
                    continue;
                }
                let pdpt = (self.hhdm + (e4 & ADDR_MASK)) as *const u64;
                for i3 in 0..512 {
                    let e3 = *pdpt.add(i3);
                    if e3 & PRESENT == 0 || e3 & HUGE_PAGE != 0 {
                        continue;
                    }
                    let pd = (self.hhdm + (e3 & ADDR_MASK)) as *const u64;
                    for i2 in 0..512 {
                        let e2 = *pd.add(i2);
                        if e2 & PRESENT == 0 || e2 & HUGE_PAGE != 0 {
                            continue;
                        }
                        memory::free_frame(e2 & ADDR_MASK);
                    }
                    memory::free_frame(e3 & ADDR_MASK);
                }
                memory::free_frame(e4 & ADDR_MASK);
            }
        }
        memory::free_frame(self.pml4_phys);
    }
}
