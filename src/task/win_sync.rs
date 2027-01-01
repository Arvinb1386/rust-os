//! Win32 thread lifecycle, synchronization objects and wait queues.
//!
//! Threads are tasks that share their process leader's address space (same `Arc`),
//! handle table and PEB, with their own kernel stack, user stack and TEB:
//! `CreateThread` allocates a stack + TEB page inside the shared address space and
//! installs a synchronous entry frame (`rcx` = parameter, return address = the
//! `ExitThread` trampoline). Exit codes live in a small kernel record table keyed
//! by thread id, so a thread's task slot can be reclaimed the moment it exits
//! while `WaitForSingleObject`/`GetExitCodeThread` still see its result.
//!
//! Synchronization objects (events, critical sections, condition variables) live
//! in fixed kernel tables; blocked tasks keep a [`WinWait`] describing what they
//! wait for and are re-evaluated by [`wake_waiters`] whenever state changes or by
//! [`check_timeouts`] from the timer interrupt.

use alloc::string::String;
use core::ptr;

use crate::interrupts::InterruptFrame;
use crate::vmm;

use super::{
    KSTACK_SIZE, MAX_TASKS, MAX_THREAD_RECORDS, SCHED, Sched, THREAD_ARENA_FLOOR,
    THREAD_ARENA_TOP, THREAD_TEB_BASE, Task, TaskState, IrqLock, alloc_kstack,
    USER_CODE_SELECTOR, USER_DATA_SELECTOR, USER_RFLAGS,
};

pub const WAIT_OBJECT_0: u64 = 0;
pub const WAIT_TIMEOUT: u64 = 0x102;
pub const WAIT_FAILED: u64 = 0xFFFF_FFFF;
pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const STILL_ACTIVE: u32 = 259;

const MAX_EVENTS: usize = 64;
const MAX_CS: usize = 256;

/// One thing a Win32 wait can block on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitTarget {
    Thread(u32),
    Process(u32),
    Event(u32),
    Cs { tgid: u32, addr: u64 },
    Cv { tgid: u32, addr: u64 },
}

/// A pending Win32 wait stored on a blocked task.
#[derive(Clone, Copy)]
pub struct WinWait {
    pub targets: [WaitTarget; 4],
    pub count: u8,
    pub all: bool,
    /// Absolute tick deadline (`None` = INFINITE).
    pub deadline: Option<u64>,
    /// Critical section to reacquire when a condition-variable wait ends.
    pub cv_cs: u64,
}

/// Result of a Win32 call that may block the calling task.
pub enum WaitOutcome {
    Value(u64),
    Frame(*mut InterruptFrame),
}

#[derive(Clone, Copy)]
struct ThreadRecord {
    id: u32,
    tgid: u32,
    alive: bool,
    exit_code: u32,
}

static THREADS: IrqLock<[Option<ThreadRecord>; MAX_THREAD_RECORDS]> =
    IrqLock::new([None; MAX_THREAD_RECORDS]);

#[derive(Clone, Copy)]
struct EventObj {
    id: u32,
    tgid: u32,
    manual: bool,
    signaled: bool,
}

static EVENTS: IrqLock<[Option<EventObj>; MAX_EVENTS]> = IrqLock::new([None; MAX_EVENTS]);

#[derive(Clone, Copy)]
struct CsObj {
    tgid: u32,
    addr: u64,
    owner: u32,
    recursion: u32,
}

static CS_TABLE: IrqLock<[Option<CsObj>; MAX_CS]> = IrqLock::new([None; MAX_CS]);

// --- thread records ---------------------------------------------------------

fn record_create(id: u32, tgid: u32) -> bool {
    THREADS.with(|t| {
        let slot = t.iter().position(|r| r.is_none()).or_else(|| {
            t.iter()
                .position(|r| matches!(r, Some(r) if !r.alive && r.tgid == tgid))
        });
        match slot {
            Some(slot) => {
                t[slot] = Some(ThreadRecord { id, tgid, alive: true, exit_code: 0 });
                true
            }
            None => false,
        }
    })
}

/// Records that thread `id` exited with `code`.
pub fn mark_thread_exited(id: u32, code: u32) {
    THREADS.with(|t| {
        for r in t.iter_mut().flatten() {
            if r.id == id {
                r.alive = false;
                r.exit_code = code;
            }
        }
    });
}

/// Records that thread `id` died on an exception.
pub fn mark_thread_faulted(id: u32) {
    mark_thread_exited(id, 0xFFFF_FFFF);
}

/// Exit code of thread `id`: [`STILL_ACTIVE`] while it runs, `None` if unknown.
pub fn thread_exit_code(id: u32) -> Option<u32> {
    THREADS.with(|t| {
        t.iter()
            .flatten()
            .find(|r| r.id == id)
            .map(|r| if r.alive { STILL_ACTIVE } else { r.exit_code })
    })
}

/// Number of live thread records (used by the smoke test to check cleanup).
pub fn thread_record_count() -> usize {
    THREADS.with(|t| t.iter().flatten().count())
}

fn thread_alive(id: u32) -> Option<bool> {
    THREADS.with(|t| t.iter().flatten().find(|r| r.id == id).map(|r| r.alive))
}

// --- events -----------------------------------------------------------------

fn new_event_id() -> u32 {
    EVENTS.with(|t| {
        t.iter()
            .flatten()
            .map(|e| e.id)
            .max()
            .unwrap_or(0)
            .wrapping_add(1)
    })
}

/// Creates a kernel event object (`manual` reset vs auto reset).
pub fn event_create(manual: bool, initial: bool) -> Option<u32> {
    let tgid = super::current_tgid();
    if tgid == 0 {
        return None;
    }
    let id = new_event_id();
    let ok = EVENTS.with(|t| {
        let Some(slot) = t.iter().position(|e| e.is_none()) else {
            return false;
        };
        t[slot] = Some(EventObj { id, tgid, manual, signaled: initial });
        true
    });
    if ok { Some(id) } else { None }
}

/// Sets or resets an event and wakes any satisfied waiters.
pub fn event_set(id: u32, signaled: bool) {
    EVENTS.with(|t| {
        for e in t.iter_mut().flatten() {
            if e.id == id {
                e.signaled = signaled;
            }
        }
    });
    wake_win_waiters();
}

fn event_signaled(id: u32) -> bool {
    EVENTS.with(|t| {
        t.iter()
            .flatten()
            .find(|e| e.id == id)
            .map(|e| e.signaled)
            .unwrap_or(false)
    })
}

/// Auto-reset consumption: clears a signaled auto-reset event after a waiter took it.
fn event_consume(id: u32) {
    EVENTS.with(|t| {
        for e in t.iter_mut().flatten() {
            if e.id == id && !e.manual {
                e.signaled = false;
            }
        }
    });
}

/// Frees an event object (handle closed).
pub fn event_destroy(id: u32) {
    EVENTS.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(e) if e.id == id) {
                *slot = None;
            }
        }
    });
}

// --- critical sections ------------------------------------------------------

fn cs_find_or_create(tgid: u32, addr: u64) -> Option<usize> {
    CS_TABLE.with(|t| {
        if let Some(slot) = t
            .iter()
            .position(|o| matches!(o, Some(o) if o.tgid == tgid && o.addr == addr))
        {
            return Some(slot);
        }
        let slot = t.iter().position(|o| o.is_none())?;
        t[slot] = Some(CsObj { tgid, addr, owner: 0, recursion: 0 });
        Some(slot)
    })
}

/// Registers/clears a critical section object.
pub fn cs_init(addr: u64) -> bool {
    let tgid = super::current_tgid();
    if tgid == 0 || addr == 0 {
        return false;
    }
    CS_TABLE.with(|t| {
        for o in t.iter_mut().flatten() {
            if o.tgid == tgid && o.addr == addr {
                o.owner = 0;
                o.recursion = 0;
                return true;
            }
        }
        let Some(slot) = t.iter().position(|o| o.is_none()) else {
            return false;
        };
        t[slot] = Some(CsObj { tgid, addr, owner: 0, recursion: 0 });
        true
    })
}

/// Removes a critical section object.
pub fn cs_delete(addr: u64) {
    let tgid = super::current_tgid();
    CS_TABLE.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(o) if o.tgid == tgid && o.addr == addr) {
                *slot = None;
            }
        }
    });
}

fn cs_lookup(tgid: u32, addr: u64) -> Option<CsObj> {
    CS_TABLE.with(|t| {
        t.iter()
            .flatten()
            .copied()
            .find(|o| o.tgid == tgid && o.addr == addr)
    })
}

/// Tries to take a critical section for `tid` without blocking.
fn cs_try_acquire(tgid: u32, addr: u64, tid: u32) -> bool {
    let Some(slot) = cs_find_or_create(tgid, addr) else {
        // Table exhausted: fall back to an untracked acquire so callers never
        // block forever on a lock the scheduler cannot see.
        return true;
    };
    CS_TABLE.with(|t| {
        let Some(o) = t[slot].as_mut() else {
            return false;
        };
        if o.owner == 0 || o.owner == tid {
            o.owner = tid;
            o.recursion = o.recursion.saturating_add(1);
            true
        } else {
            false
        }
    })
}

/// Hands a critical section to `tid` (used when waking a blocked waiter).
fn cs_handoff(tgid: u32, addr: u64, tid: u32) {
    let Some(slot) = cs_find_or_create(tgid, addr) else {
        return;
    };
    CS_TABLE.with(|t| {
        if let Some(o) = t[slot].as_mut() {
            o.owner = tid;
            o.recursion = 1;
        }
    });
}

/// Drops one recursion level; releases ownership and wakes a waiter at zero.
pub fn cs_leave(addr: u64) -> bool {
    let tid = super::current_id();
    let tgid = super::current_tgid();
    let released = CS_TABLE.with(|t| {
        let Some(o) = t
            .iter_mut()
            .flatten()
            .find(|o| o.tgid == tgid && o.addr == addr && o.owner == tid)
        else {
            return false;
        };
        if o.recursion > 0 {
            o.recursion -= 1;
        }
        if o.recursion == 0 {
            o.owner = 0;
            true
        } else {
            false
        }
    });
    if released {
        wake_win_waiters();
    }
    true
}

/// Drops every recursion level held by `tid` on `addr` (condition-variable sleep).
fn cs_release_all(tgid: u32, tid: u32, addr: u64) {
    CS_TABLE.with(|t| {
        if let Some(o) = t
            .iter_mut()
            .flatten()
            .find(|o| o.tgid == tgid && o.addr == addr && o.owner == tid)
        {
            o.owner = 0;
            o.recursion = 0;
        }
    });
}

fn release_cs_owned_by(tgid: u32, tid: u32) {
    CS_TABLE.with(|t| {
        for o in t.iter_mut().flatten() {
            if o.tgid == tgid && o.owner == tid {
                o.owner = 0;
                o.recursion = 0;
            }
        }
    });
}

/// Blocks until the critical section at `addr` can be taken.
pub fn cs_enter(addr: u64, frame: &mut InterruptFrame) -> WaitOutcome {
    let fp = frame as *mut InterruptFrame as u64;
    let tid = super::current_id();
    let tgid = super::current_tgid();
    if tid == 0 {
        return WaitOutcome::Value(0);
    }
    if cs_try_acquire(tgid, addr, tid) {
        return WaitOutcome::Value(0);
    }
    SCHED.with(|s| {
        let Some(i) = s.current else {
            return WaitOutcome::Value(0);
        };
        let w = WinWait {
            targets: [WaitTarget::Cs { tgid, addr }, WaitTarget::Process(0), WaitTarget::Process(0), WaitTarget::Process(0)],
            count: 1,
            all: false,
            deadline: None,
            cv_cs: 0,
        };
        block_with_wait(s, i, w, fp)
    })
}

/// Non-blocking try-enter for the current thread.
pub fn cs_try_enter(addr: u64) -> bool {
    let tid = super::current_id();
    let tgid = super::current_tgid();
    if tid == 0 {
        return false;
    }
    cs_try_acquire(tgid, addr, tid)
}

// --- condition variables ----------------------------------------------------

/// `SleepConditionVariableCS`: releases `cs_addr`, waits on `cv_addr` until a wake
/// or timeout, then reacquires the critical section.
pub fn cv_sleep(cv_addr: u64, cs_addr: u64, timeout_ms: u32, frame: &mut InterruptFrame) -> WaitOutcome {
    let fp = frame as *mut InterruptFrame as u64;
    let tid = super::current_id();
    let tgid = super::current_tgid();
    if tid == 0 {
        return WaitOutcome::Value(0);
    }
    cs_release_all(tgid, tid, cs_addr);
    wake_win_waiters();
    let now = crate::interrupts::ticks();
    let deadline = if timeout_ms == INFINITE {
        None
    } else {
        Some(now + ((timeout_ms as u64 + 9) / 10).max(1))
    };
    if timeout_ms == 0 {
        cs_handoff(tgid, cs_addr, tid);
        return WaitOutcome::Value(0);
    }
    SCHED.with(|s| {
        let Some(i) = s.current else {
            cs_handoff(tgid, cs_addr, tid);
            return WaitOutcome::Value(0);
        };
        let w = WinWait {
            targets: [WaitTarget::Cv { tgid, addr: cv_addr }, WaitTarget::Process(0), WaitTarget::Process(0), WaitTarget::Process(0)],
            count: 1,
            all: false,
            deadline,
            cv_cs: cs_addr,
        };
        block_with_wait(s, i, w, fp)
    })
}

/// `WakeConditionVariable` / `WakeAllConditionVariable`: wakes one (or all) tasks
/// sleeping on `cv_addr`, reacquiring their critical section and returning TRUE.
pub fn cv_wake(cv_addr: u64, all: bool) -> u64 {
    let tgid = super::current_tgid();
    SCHED.with(|s| {
        let mut woken = 0u64;
        for i in 0..MAX_TASKS {
            let matches = match s.tasks[i].as_ref() {
                Some(t) if t.state == TaskState::Blocked => t
                    .win_wait
                    .map(|w| {
                        matches!(w.targets[0], WaitTarget::Cv { tgid: g, addr } if g == tgid && addr == cv_addr)
                    })
                    .unwrap_or(false),
                _ => false,
            };
            if !matches {
                continue;
            }
            let t = s.tasks[i].as_mut().expect("checked above");
            let Some(w) = t.win_wait.take() else { continue };
            let tid = t.id;
            t.state = TaskState::Ready;
            if w.cv_cs != 0 {
                cs_handoff(tgid, w.cv_cs, tid);
            }
            write_wait_result(t, 1);
            woken += 1;
            if !all {
                break;
            }
        }
        woken
    })
}

// --- wait evaluation and wakeup --------------------------------------------

fn target_satisfied(_s: &Sched, target: WaitTarget) -> bool {
    match target {
        WaitTarget::Thread(id) => !thread_alive(id).unwrap_or(false),
        // The current process never signals its own process handle.
        WaitTarget::Process(_) => false,
        WaitTarget::Event(id) => event_signaled(id),
        WaitTarget::Cs { tgid, addr } => cs_lookup(tgid, addr).map(|o| o.owner == 0).unwrap_or(true),
        WaitTarget::Cv { .. } => false,
    }
}

/// Returns `(WAIT_OBJECT_0 + index, index)` when the wait is satisfied.
fn eval_wait(s: &Sched, w: &WinWait) -> Option<(u64, usize)> {
    let count = (w.count as usize).min(4);
    if count == 0 {
        return None;
    }
    if w.all {
        for k in 0..count {
            if !target_satisfied(s, w.targets[k]) {
                return None;
            }
        }
        Some((WAIT_OBJECT_0, 0))
    } else {
        for k in 0..count {
            if target_satisfied(s, w.targets[k]) {
                return Some((WAIT_OBJECT_0 + k as u64, k));
            }
        }
        None
    }
}

fn write_wait_result(t: &mut Task, value: u64) {
    if t.saved_rsp != 0 {
        unsafe {
            let f = &mut *(t.saved_rsp as *mut InterruptFrame);
            f.rax = value;
            f.rcx = 0;
        }
    }
}

fn block_with_wait(s: &mut Sched, i: usize, w: WinWait, fp: u64) -> WaitOutcome {
    if let Some(t) = s.tasks[i].as_mut() {
        t.saved_rsp = fp;
        t.win_wait = Some(w);
        t.state = TaskState::Blocked;
    }
    s.current = None;
    if let Some(next) = s.pick_next(Some(i)) {
        s.switches += 1;
        return WaitOutcome::Frame(s.activate(next));
    }
    WaitOutcome::Frame(s.resume_kernel())
}

/// Re-evaluates every blocked Win32 wait and readies the tasks whose wait is
/// satisfied (handing off critical sections and consuming auto-reset events).
pub fn wake_waiters(s: &mut Sched) {
    for i in 0..MAX_TASKS {
        let w = match s.tasks[i].as_ref() {
            Some(t) if t.state == TaskState::Blocked => match t.win_wait {
                Some(w) => w,
                None => continue,
            },
            _ => continue,
        };
        let tid = s.tasks[i].as_ref().map(|t| t.id).unwrap_or(0);
        let Some((result, idx)) = eval_wait(s, &w) else {
            continue;
        };
        let target = w.targets[idx];
        match target {
            WaitTarget::Cs { tgid, addr } => cs_handoff(tgid, addr, tid),
            WaitTarget::Event(id) => event_consume(id),
            _ => {}
        }
        if let Some(t) = s.tasks[i].as_mut() {
            t.win_wait = None;
            t.state = TaskState::Ready;
            write_wait_result(t, result);
        }
    }
}

/// Wakes the current task's waiters from a syscall context.
pub fn wake_win_waiters() {
    SCHED.with(|s| wake_waiters(s));
}

/// Timer hook: readies blocked Win32 waits whose deadline passed.
pub fn check_timeouts(s: &mut Sched) {
    let now = crate::interrupts::ticks();
    for i in 0..MAX_TASKS {
        let expired = match s.tasks[i].as_ref() {
            Some(t) if t.state == TaskState::Blocked => t
                .win_wait
                .and_then(|w| w.deadline)
                .is_some_and(|d| now >= d),
            _ => false,
        };
        if !expired {
            continue;
        }
        let Some(t) = s.tasks[i].as_mut() else { continue };
        let Some(w) = t.win_wait.take() else { continue };
        let tid = t.id;
        let tgid = t.tgid;
        let is_cv = matches!(w.targets[0], WaitTarget::Cv { .. });
        if is_cv && w.cv_cs != 0 {
            cs_handoff(tgid, w.cv_cs, tid);
        }
        t.state = TaskState::Ready;
        write_wait_result(t, if is_cv { 0 } else { WAIT_TIMEOUT });
    }
}

/// Blocks the calling task on `targets` with an optional timeout. All Win32 waits
/// go through here (`WaitForSingleObject`, `WaitForMultipleObjects`).
pub fn win_wait_current(
    targets: &[WaitTarget],
    all: bool,
    timeout_ms: u32,
    frame: &mut InterruptFrame,
) -> WaitOutcome {
    let fp = frame as *mut InterruptFrame as u64;
    let count = targets.len().min(4);
    let mut arr = [WaitTarget::Process(0); 4];
    arr[..count].copy_from_slice(&targets[..count]);
    let now = crate::interrupts::ticks();
    let deadline = if timeout_ms == INFINITE {
        None
    } else {
        Some(now + ((timeout_ms as u64 + 9) / 10).max(1))
    };
    SCHED.with(|s| {
        s.reap_collected();
        let Some(i) = s.current else {
            return WaitOutcome::Value(WAIT_FAILED);
        };
        let w = WinWait { targets: arr, count: count as u8, all, deadline, cv_cs: 0 };
        if let Some((result, idx)) = eval_wait(s, &w) {
            if let WaitTarget::Event(id) = w.targets[idx] {
                event_consume(id);
            }
            return WaitOutcome::Value(result);
        }
        if timeout_ms == 0 {
            return WaitOutcome::Value(WAIT_TIMEOUT);
        }
        block_with_wait(s, i, w, fp)
    })
}

// --- thread lifecycle -------------------------------------------------------

/// Creates a Win32 thread in the calling task's address space. Returns its id.
pub fn spawn_thread(
    start: u64,
    arg: u64,
    stack_size: u64,
    create_suspended: bool,
) -> Result<u32, &'static str> {
    if start == 0 || start >= vmm::USER_LIMIT {
        return Err("bad-entry");
    }
    let trampoline = crate::win32::stubs::thread_return_trampoline();
    if trampoline == 0 {
        return Err("no-trampoline");
    }
    SCHED.with(|s| {
        s.reap_collected();
        let cur = s.current.ok_or("no-current")?;
        let (tgid, caps, priority) = {
            let t = s.tasks[cur].as_ref().ok_or("no-current")?;
            (t.tgid, t.caps, t.priority)
        };
        let leader_slot = s
            .tasks
            .iter()
            .position(|t| matches!(t, Some(t) if t.id == tgid && !t.is_thread))
            .ok_or("no-process")?;
        let slot = s.tasks.iter().position(|t| t.is_none()).ok_or("no-task-slot")?;
        let id = s.next_id;
        if !record_create(id, tgid) {
            return Err("no-thread-record");
        }
        let space = s.tasks[leader_slot].as_ref().expect("leader").space.clone();
        let arena = s.tasks[leader_slot].as_ref().expect("leader").thread_arena;
        let teb = s.tasks[leader_slot].as_ref().expect("leader").thread_teb_cursor;
        if space.translate(teb).is_some() {
            return Err("teb-collision");
        }

        let pages = if stack_size == 0 {
            super::USER_STACK_PAGES as u64
        } else {
            stack_size.div_ceil(vmm::PAGE).clamp(4, 32)
        };
        let tls_module = crate::win_abi::peb_tls_module(&space);
        let tls_pages = if tls_module.is_some() { 1u64 } else { 0 };
        let total_pages = pages + tls_pages;
        if arena < THREAD_ARENA_FLOOR + total_pages * vmm::PAGE {
            return Err("thread-arena-full");
        }
        let new_arena = arena - total_pages * vmm::PAGE;
        let tls_block = if tls_module.is_some() { Some(arena - vmm::PAGE) } else { None };
        let stack_top = arena - tls_pages * vmm::PAGE;
        let stack_bottom = stack_top - pages * vmm::PAGE;

        // Map the thread's user stack.
        let mut virt = stack_bottom;
        while virt < stack_top {
            let Some(frame) = crate::memory::alloc_frame() else {
                // Roll back the pages mapped so far.
                let mut back = stack_bottom;
                while back < virt {
                    if let Ok(f) = space.unmap(back) {
                        crate::memory::free_frame(f);
                    }
                    back += vmm::PAGE;
                }
                return Err("out-of-memory");
            };
            if let Err(_) = space.map(virt, frame, vmm::WRITABLE | vmm::NO_EXECUTE) {
                crate::memory::free_frame(frame);
                let mut back = stack_bottom;
                while back < virt {
                    if let Ok(f) = space.unmap(back) {
                        crate::memory::free_frame(f);
                    }
                    back += vmm::PAGE;
                }
                return Err("stack-map-failed");
            }
            virt += vmm::PAGE;
        }

        // Optional static TLS block for this thread.
        if let (Some(block), Some(m)) = (tls_block, tls_module.as_ref()) {
            let Some(frame) = crate::memory::alloc_frame() else {
                let mut back = stack_bottom;
                while back < stack_top {
                    if let Ok(f) = space.unmap(back) {
                        crate::memory::free_frame(f);
                    }
                    back += vmm::PAGE;
                }
                return Err("out-of-memory");
            };
            if space.map(block, frame, vmm::WRITABLE | vmm::NO_EXECUTE).is_err() {
                crate::memory::free_frame(frame);
                return Err("tls-map-failed");
            }
            crate::win_abi::fill_tls_block(&space, block, m.raw_va, m.raw_size, m.zero_fill);
        }

        // Allocate and fill the thread's two-page TEB (TLS slots live in page 2).
        let Some(teb_frame) = crate::memory::alloc_frame() else {
            return Err("out-of-memory");
        };
        let Some(teb_frame2) = crate::memory::alloc_frame() else {
            crate::memory::free_frame(teb_frame);
            return Err("out-of-memory");
        };
        {
            let hhdm = crate::memory::hhdm_offset();
            let page = (hhdm + teb_frame) as *mut u8;
            crate::win_abi::fill_thread_teb(page, teb, tgid as u64, id as u64, stack_bottom, stack_top);
            unsafe { ptr::write_bytes((hhdm + teb_frame2) as *mut u8, 0, vmm::PAGE as usize) };
        }
        if space.map(teb, teb_frame, vmm::WRITABLE | vmm::NO_EXECUTE).is_err() {
            crate::memory::free_frame(teb_frame);
            crate::memory::free_frame(teb_frame2);
            return Err("teb-map-failed");
        }
        if space
            .map(teb + vmm::PAGE, teb_frame2, vmm::WRITABLE | vmm::NO_EXECUTE)
            .is_err()
        {
            let _ = space.unmap(teb);
            crate::memory::free_frame(teb_frame);
            crate::memory::free_frame(teb_frame2);
            return Err("teb-map-failed");
        }
        if let (Some(block), Some(m)) = (tls_block, tls_module.as_ref()) {
            crate::win_abi::write_teb_slot(&space, teb, m.slot, block);
        }

        // Initial return address on the user stack: the thread-exit trampoline.
        let ret_slot = stack_top - 8;
        if let Some(tr) = space.translate(ret_slot) {
            let hhdm = crate::memory::hhdm_offset();
            unsafe {
                ptr::write_volatile((hhdm + tr.phys) as *mut u64, trampoline);
            }
        }

        let Some((kstack, kstack_top)) = alloc_kstack() else {
            return Err("out-of-memory");
        };
        let mut f = InterruptFrame::zeroed();
        f.rip = start;
        f.cs = USER_CODE_SELECTOR as u64;
        f.rflags = USER_RFLAGS;
        f.rsp = ret_slot;
        f.ss = USER_DATA_SELECTOR as u64;
        f.rcx = arg;
        let frame_addr = (kstack_top - core::mem::size_of::<InterruptFrame>() as u64) & !0xF;
        unsafe {
            ptr::write(frame_addr as *mut InterruptFrame, f);
        }

        s.tasks[slot] = Some(Task {
            id,
            name: "thread",
            state: TaskState::Ready,
            parent: None,
            space,
            kstack,
            kstack_top,
            saved_rsp: frame_addr,
            exit_code: 0,
            fault: None,
            waiting_for: None,
            collected: false,
            mmap_cursor: 0,
            mmap_base: 0,
            stack_top,
            teb_addr: teb,
            priority,
            caps,
            tgid,
            is_thread: true,
            thread_arena: 0,
            thread_teb_cursor: 0,
            suspended: create_suspended,
            win_wait: None,
            files: [const { None }; super::MAX_FILES],
            sockets: [None; super::MAX_SOCKET_FDS],
            win_handles: [const { None }; crate::win32::fs::MAX_WIN_HANDLES],
            win_cwd: String::from("C:\\"),
            wsa: crate::win32::winsock::WsaState::new(),
            crypto: crate::win32::crypto::CryptoState::new(),
            winhttp: crate::win32::winhttp::WinHttpState::new(),
        });
        if let Some(l) = s.tasks[leader_slot].as_mut() {
            l.thread_arena = new_arena;
            l.thread_teb_cursor = teb + 2 * vmm::PAGE;
        }
        s.next_id += 1;
        s.active = true;
        Ok(id)
    })
}

/// Common thread-exit path (used by ExitThread, thread return and TerminateThread
/// when the target is the caller). Marks the thread's record, releases any held
/// critical section, wakes waiters and schedules the next task.
pub fn exit_thread_locked(s: &mut Sched, i: usize, code: i64) -> *mut InterruptFrame {
    let (id, tgid) = match s.tasks[i].as_ref() {
        Some(t) => (t.id, t.tgid),
        None => return s.leave_finished(i),
    };
    if let Some(t) = s.tasks[i].as_mut() {
        t.exit_code = code;
        t.fault = None;
        t.parent = None;
        t.state = TaskState::Exited;
        t.collected = true;
        t.win_wait = None;
    }
    mark_thread_exited(id, code as u32);
    release_cs_owned_by(tgid, id);
    wake_waiters(s);
    s.leave_finished(i)
}

/// Suspends a thread of the calling process (`SuspendThread`).
pub fn suspend_thread(tid: u32) -> bool {
    let tgid = super::current_tgid();
    SCHED.with(|s| {
        for t in s.tasks.iter_mut().flatten() {
            if t.id == tid && t.tgid == tgid && t.state != TaskState::Exited {
                t.suspended = true;
                return true;
            }
        }
        false
    })
}

/// Resumes a suspended thread (`ResumeThread`); returns the previous suspend flag.
pub fn resume_thread(tid: u32) -> Option<bool> {
    let tgid = super::current_tgid();
    SCHED.with(|s| {
        for t in s.tasks.iter_mut().flatten() {
            if t.id == tid && t.tgid == tgid && t.state != TaskState::Exited {
                let prev = t.suspended;
                t.suspended = false;
                return Some(prev);
            }
        }
        None
    })
}

/// Terminates another thread of the calling process (`TerminateThread`).
/// Returns `true` when the target was found and marked exited. If the target is
/// the caller, the caller must exit through [`exit_thread_locked`] instead.
pub fn terminate_thread(tid: u32, code: i64) -> bool {
    let tgid = super::current_tgid();
    let cur = super::current_id();
    if tid == cur {
        return false;
    }
    let did = SCHED.with(|s| {
        let mut found = false;
        for t in s.tasks.iter_mut().flatten() {
            if t.id == tid && t.tgid == tgid && t.state != TaskState::Exited {
                t.exit_code = code;
                t.fault = None;
                t.parent = None;
                t.state = TaskState::Exited;
                t.collected = true;
                t.win_wait = None;
                found = true;
                break;
            }
        }
        if found {
            mark_thread_exited(tid, code as u32);
            release_cs_owned_by(tgid, tid);
            wake_waiters(s);
        }
        found
    });
    did
}

/// Drops every per-process object (thread records, events, critical sections)
/// when the process leader is destroyed.
pub fn purge_process(tgid: u32) {
    THREADS.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(r) if r.tgid == tgid) {
                *slot = None;
            }
        }
    });
    EVENTS.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(e) if e.tgid == tgid) {
                *slot = None;
            }
        }
    });
    CS_TABLE.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(o) if o.tgid == tgid) {
                *slot = None;
            }
        }
    });
    crate::win32::seh::purge_process(tgid);
}
