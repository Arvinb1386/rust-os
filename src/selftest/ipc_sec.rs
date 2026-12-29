//! Self-test for Object/Handle Manager, Pipe/Channel IPC, Shared Memory, and Security.

use alloc::format;

use crate::ipc::{Channel, Pipe};
use crate::memory;
use crate::objects::{HandleError, HandleTable, ObjectKind, Rights};
use crate::security::{Credentials, GUEST_GID, GUEST_UID, Mode, UserManager};
use crate::shm::ShmRegion;

use super::Tally;

pub(super) fn run_ipc_sec(t: &mut Tally) {
    // 1. Object & Handle table with rights enforcement.
    let mut ht = HandleTable::new();
    let Ok(h) = ht.insert(ObjectKind::PipeRead(1), Rights::READ) else {
        t.fail("ipc_sec", "reason=handle-insert");
        return;
    };
    if ht.get(h, Rights::READ) != Ok(ObjectKind::PipeRead(1)) {
        t.fail("ipc_sec", "reason=handle-get");
        return;
    }
    if ht.get(h, Rights::WRITE) != Err(HandleError::AccessDenied) {
        t.fail("ipc_sec", "reason=handle-rights");
        return;
    }
    if ht.close(h).is_err() || ht.get(h, Rights::READ) != Err(HandleError::InvalidHandle) {
        t.fail("ipc_sec", "reason=handle-close");
        return;
    }

    // 2. Pipe byte-stream + EOF & Channel message queue.
    let mut pipe = Pipe::new();
    if pipe.write(b"allin-ipc") != 9 {
        t.fail("ipc_sec", "reason=pipe-write");
        return;
    }
    pipe.close_writer();
    let mut buf = [0u8; 16];
    let n = pipe.read(&mut buf);
    if &buf[..n] != b"allin-ipc" || !pipe.is_eof() {
        t.fail("ipc_sec", "reason=pipe-read-eof");
        return;
    }
    let mut ch = Channel::new();
    if !ch.send(b"hello") || ch.recv().as_deref() != Some(b"hello".as_slice()) {
        t.fail("ipc_sec", "reason=channel-msg");
        return;
    }

    // 3. Shared memory region + refcount + zero PMM leak check.
    let used_before = memory::stats().used_frames;
    {
        let Some(mut shm) = ShmRegion::create("test_shm", 2) else {
            t.fail("ipc_sec", "reason=shm-create");
            return;
        };
        shm.attach();
        let w = shm.write_at(100, b"shared-ok");
        let mut rbuf = [0u8; 9];
        let r = shm.read_at(100, &mut rbuf);
        if w != 9 || r != 9 || &rbuf != b"shared-ok" {
            t.fail("ipc_sec", "reason=shm-rw");
            return;
        }
        if shm.detach() {
            t.fail("ipc_sec", "reason=shm-early-free");
            return;
        }
        if !shm.detach() {
            t.fail("ipc_sec", "reason=shm-late-free");
            return;
        }
    }
    if memory::stats().used_frames != used_before {
        t.fail("ipc_sec", "reason=shm-frame-leak");
        return;
    }

    // 4. Users & permissions.
    let mut um = UserManager::new();
    let alice_uid = um.add_user("alice");
    if um.find_by_name("root").is_none() || um.find_by_name("alice").map(|u| u.uid) != Some(alice_uid) {
        t.fail("ipc_sec", "reason=user-mgr");
        return;
    }
    let mode = Mode::new(0o640); // rw- r-- ---
    let other = Credentials {
        uid: alice_uid,
        gid: alice_uid,
    };
    if !mode.allows(Credentials::ROOT, GUEST_UID, GUEST_GID, 0o6)
        || !mode.allows(Credentials::GUEST, GUEST_UID, GUEST_GID, 0o6)
        || mode.allows(other, GUEST_UID, GUEST_GID, 0o4)
    {
        t.fail("ipc_sec", "reason=perm-check");
        return;
    }

    t.pass(
        "ipc_sec",
        &format!("handles=ok pipe=ok shm=ok users=ok alice_uid={}", alice_uid),
    );
}
