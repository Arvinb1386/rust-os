//! LRU-style 512-byte sector block cache with dirty write-back tracking.

use alloc::vec;
use alloc::vec::Vec;

pub const SECTOR_SIZE: usize = 512;
pub const CACHE_SLOTS: usize = 64; // 32 KiB cache

#[derive(Clone, Copy)]
struct CacheSlot {
    valid: bool,
    dirty: bool,
    disk_id: usize,
    lba: u64,
    last_use: u64,
    data: [u8; SECTOR_SIZE],
}

impl CacheSlot {
    const fn empty() -> Self {
        Self {
            valid: false,
            dirty: false,
            disk_id: 0,
            lba: 0,
            last_use: 0,
            data: [0; SECTOR_SIZE],
        }
    }
}

pub struct BlockCache {
    slots: Vec<CacheSlot>,
    clock: u64,
    pub hits: u64,
    pub misses: u64,
}

impl BlockCache {
    pub fn new() -> Self {
        Self {
            slots: vec![CacheSlot::empty(); CACHE_SLOTS],
            clock: 0,
            hits: 0,
            misses: 0,
        }
    }

    fn find_slot(&self, disk_id: usize, lba: u64) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.valid && s.disk_id == disk_id && s.lba == lba)
    }

    fn pick_victim(&self) -> usize {
        if let Some(i) = self.slots.iter().position(|s| !s.valid) {
            return i;
        }
        let mut best_idx = 0usize;
        let mut best_tick = self.slots[0].last_use;
        for (i, s) in self.slots.iter().enumerate().skip(1) {
            if s.last_use < best_tick {
                best_tick = s.last_use;
                best_idx = i;
            }
        }
        best_idx
    }

    /// Reads a cached sector if present, otherwise returns `None` (cache miss).
    pub fn get(&mut self, disk_id: usize, lba: u64, out: &mut [u8; SECTOR_SIZE]) -> bool {
        self.clock += 1;
        if let Some(idx) = self.find_slot(disk_id, lba) {
            self.hits += 1;
            self.slots[idx].last_use = self.clock;
            out.copy_from_slice(&self.slots[idx].data);
            true
        } else {
            self.misses += 1;
            false
        }
    }

    /// Inserts or updates a sector in the cache, marking it dirty when `dirty == true`.
    pub fn put(&mut self, disk_id: usize, lba: u64, data: &[u8; SECTOR_SIZE], dirty: bool) {
        self.clock += 1;
        let idx = self
            .find_slot(disk_id, lba)
            .unwrap_or_else(|| self.pick_victim());
        let slot = &mut self.slots[idx];
        slot.valid = true;
        slot.dirty = dirty || (slot.valid && slot.disk_id == disk_id && slot.lba == lba && slot.dirty);
        slot.disk_id = disk_id;
        slot.lba = lba;
        slot.last_use = self.clock;
        slot.data.copy_from_slice(data);
    }

    /// Counts how many cached sectors currently have unflushed writes.
    pub fn dirty_count(&self) -> usize {
        self.slots.iter().filter(|s| s.valid && s.dirty).count()
    }

    /// Marks all dirty sectors for `disk_id` clean after flushing to hardware.
    pub fn mark_flushed(&mut self, disk_id: usize) -> usize {
        let mut flushed = 0usize;
        for s in &mut self.slots {
            if s.valid && s.dirty && s.disk_id == disk_id {
                s.dirty = false;
                flushed += 1;
            }
        }
        flushed
    }
}
