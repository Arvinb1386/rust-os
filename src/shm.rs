//! Reference-counted Shared Memory (SHM) regions backed by physical PMM frames.

use alloc::string::String;
use alloc::vec::Vec;

use crate::memory;

pub const MAX_SHM_PAGES: usize = 16; // 64 KiB max per shared region

pub struct ShmRegion {
    pub name: String,
    frames: Vec<u64>,
    refcount: usize,
}

impl ShmRegion {
    pub fn create(name: &str, pages: usize) -> Option<Self> {
        let count = pages.clamp(1, MAX_SHM_PAGES);
        let mut frames = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(phys) = memory::alloc_frame() else {
                for f in frames {
                    memory::free_frame(f);
                }
                return None;
            };
            // Zero the new shared frame via HHDM.
            let hhdm = memory::hhdm_offset();
            unsafe {
                core::ptr::write_bytes((hhdm + phys) as *mut u8, 0, memory::PAGE_SIZE);
            }
            frames.push(phys);
        }
        Some(Self {
            name: String::from(name),
            frames,
            refcount: 1,
        })
    }

    pub fn size(&self) -> usize {
        self.frames.len() * memory::PAGE_SIZE
    }

    pub fn attach(&mut self) {
        self.refcount += 1;
    }

    /// Detaches one handle. Returns `true` when the last reference is dropped and
    /// all backing physical frames have been returned to the PMM.
    pub fn detach(&mut self) -> bool {
        if self.refcount > 0 {
            self.refcount -= 1;
        }
        if self.refcount == 0 {
            for f in self.frames.drain(..) {
                memory::free_frame(f);
            }
            true
        } else {
            false
        }
    }

    pub fn write_at(&self, offset: usize, data: &[u8]) -> usize {
        let total = self.size();
        if offset >= total {
            return 0;
        }
        let hhdm = memory::hhdm_offset();
        let mut written = 0usize;
        while written < data.len() && offset + written < total {
            let pos = offset + written;
            let page = pos / memory::PAGE_SIZE;
            let in_page = pos % memory::PAGE_SIZE;
            let chunk = (memory::PAGE_SIZE - in_page).min(data.len() - written);
            unsafe {
                let dst = (hhdm + self.frames[page] + in_page as u64) as *mut u8;
                core::ptr::copy_nonoverlapping(data[written..].as_ptr(), dst, chunk);
            }
            written += chunk;
        }
        written
    }

    pub fn read_at(&self, offset: usize, out: &mut [u8]) -> usize {
        let total = self.size();
        if offset >= total {
            return 0;
        }
        let hhdm = memory::hhdm_offset();
        let mut read = 0usize;
        while read < out.len() && offset + read < total {
            let pos = offset + read;
            let page = pos / memory::PAGE_SIZE;
            let in_page = pos % memory::PAGE_SIZE;
            let chunk = (memory::PAGE_SIZE - in_page).min(out.len() - read);
            unsafe {
                let src = (hhdm + self.frames[page] + in_page as u64) as *const u8;
                core::ptr::copy_nonoverlapping(src, out[read..].as_mut_ptr(), chunk);
            }
            read += chunk;
        }
        read
    }
}

impl Drop for ShmRegion {
    fn drop(&mut self) {
        for f in self.frames.drain(..) {
            memory::free_frame(f);
        }
    }
}
