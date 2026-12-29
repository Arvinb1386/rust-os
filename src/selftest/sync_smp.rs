//! Self-test for Phase 4 primitives: Mutex, Semaphore, SMP topology.

use alloc::format;

use crate::smp;
use crate::sync::{Mutex, Semaphore};

use super::Tally;

pub(super) fn run_sync_smp(t: &mut Tally) {
    // 1. Mutex: lock, contention rejection, mutate, drop/unlock.
    let m = Mutex::new(10u32);
    {
        let Some(mut g) = m.try_lock() else {
            t.fail("sync_smp", "reason=mutex-initial-lock");
            return;
        };
        if m.try_lock().is_some() {
            t.fail("sync_smp", "reason=mutex-double-lock");
            return;
        }
        *g = 42;
    }
    if m.is_locked() {
        t.fail("sync_smp", "reason=mutex-not-released");
        return;
    }
    let val = *m.lock();
    if val != 42 {
        t.fail("sync_smp", &format!("reason=mutex-value val={}", val));
        return;
    }

    // 2. Semaphore: acquire to zero, reject, release.
    let sem = Semaphore::new(2);
    if !sem.try_acquire() || !sem.try_acquire() || sem.try_acquire() {
        t.fail("sync_smp", "reason=semaphore-acquire");
        return;
    }
    sem.release();
    if sem.available() != 1 || !sem.try_acquire() {
        t.fail("sync_smp", "reason=semaphore-release");
        return;
    }

    // 3. SMP topology sanity check.
    let max_c = smp::max_cpus();
    let on_c = smp::online_cpus();
    if max_c < 1 || on_c < 1 || on_c > max_c {
        t.fail("sync_smp", &format!("reason=smp-topo max={} online={}", max_c, on_c));
        return;
    }

    t.pass(
        "sync_smp",
        &format!("mutex=ok sem=ok max_cpus={} online_cpus={}", max_c, on_c),
    );
}
