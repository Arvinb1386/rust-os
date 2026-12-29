//! Self-test for VFS mount routing, AllinFS, BlockCache, and write-ahead Journal.

use crate::allinfs::{ALLINFS_MAGIC, AllinFs};
use crate::block_cache::{BlockCache, SECTOR_SIZE};
use crate::journal::{Journal, TxState};
use crate::vfs::{FileSystem, VfsError, resolve_mount};

use super::Tally;

pub(super) fn run_storage(t: &mut Tally) {
    // 1. VFS longest-prefix mount routing.
    let mounts = [("/", 0usize), ("/disk", 1usize), ("/ram", 2usize)];
    if resolve_mount(&mounts, "/ram/hello.txt") != Some((2, "/hello.txt"))
        || resolve_mount(&mounts, "/disk/a") != Some((1, "/a"))
        || resolve_mount(&mounts, "/etc") != Some((0, "/etc"))
    {
        t.fail("storage", "reason=vfs-mount");
        return;
    }

    // 2. AllinFS inode CRUD via VFS trait.
    let mut fs = AllinFs::new();
    if fs.magic != ALLINFS_MAGIC || fs.write_file("/notes.txt", b"allinfs-ok").is_err() {
        t.fail("storage", "reason=allinfs-write");
        return;
    }
    if fs.read_file("/notes.txt").as_deref() != Ok(b"allinfs-ok".as_slice()) {
        t.fail("storage", "reason=allinfs-read");
        return;
    }
    if fs.list_dir("/").map(|v| v.len()) != Ok(1)
        || fs.remove("/notes.txt").is_err()
        || fs.read_file("/notes.txt") != Err(VfsError::NotFound)
    {
        t.fail("storage", "reason=allinfs-rm");
        return;
    }

    // 3. BlockCache hit/miss & dirty flush tracking.
    let mut cache = BlockCache::new();
    let mut buf = [0u8; SECTOR_SIZE];
    if cache.get(0, 10, &mut buf) || cache.misses != 1 {
        t.fail("storage", "reason=cache-miss");
        return;
    }
    let sector = [0xABu8; SECTOR_SIZE];
    cache.put(0, 10, &sector, true);
    if !cache.get(0, 10, &mut buf) || buf[0] != 0xAB || cache.hits != 1 || cache.dirty_count() != 1 {
        t.fail("storage", "reason=cache-hit-dirty");
        return;
    }
    if cache.mark_flushed(0) != 1 || cache.dirty_count() != 0 {
        t.fail("storage", "reason=cache-flush");
        return;
    }

    // 4. Write-ahead Journal begin / commit / abort / replay.
    let mut j = Journal::new();
    let tx_ok = j.begin("/a.txt", 12);
    let tx_crash = j.begin("/b.txt", 34);
    if !j.commit(tx_ok) || j.replay() != 1 {
        t.fail("storage", "reason=journal-replay");
        return;
    }
    if j.entry_state(tx_ok) != Some(TxState::Replayed)
        || j.entry_state(tx_crash) != Some(TxState::Aborted)
    {
        t.fail("storage", "reason=journal-state");
        return;
    }

    t.pass("storage", "vfs=ok allinfs=ok cache=ok journal=ok");
}
