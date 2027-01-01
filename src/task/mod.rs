//! Preemptive round-robin scheduler, ring-3 tasks, process lifecycle and per-task
//! file descriptors.
//!
//! A task is a saved `InterruptFrame` on its private kernel stack plus an
//! `AddressSpace` (private user half, shared kernel half). Context switches happen by
//! returning a different frame pointer from `interrupt_dispatch`: the assembly stub
//! loads `rsp` from it, pops the frame and `iretq`s into the chosen task.
//!
//! The kernel's own context (the boot thread) is not a task: when the timer interrupt
//! finds a runnable task while the kernel is running, its frame is parked in
//! `kernel_frame` and restored once no user task is runnable any more.
//!
//! Tasks form a simple parent/child tree: `spawn` records the caller as parent, a
//! parent can block in `wait` until a child exits (or faults), and finished children
//! stay as zombies until their status is collected. Root tasks (and orphans) are
//! reaped by the kernel through `reap_finished`.

use core::alloc::Layout;
use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use alloc::alloc::{alloc_zeroed, dealloc};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::gdt::{self, USER_CODE_SELECTOR, USER_DATA_SELECTOR};
use crate::interrupts::{InterruptFrame, exception_name};
use crate::memory;
use crate::serial;
use crate::syscall;
mod fd;
mod mmap;
mod win_sync;

pub use fd::*;
pub use mmap::*;
pub use win_sync::*;

use crate::vmm::{self, AddressSpace, VmmError};

/// Kernel stack per task. 64 KiB (rather than 16) leaves room for the rustls
/// handshake + webpki certificate validation that runs inside the syscall path
/// when a Win32 process does an HTTPS request through `winhttp.dll`.
pub const KSTACK_SIZE: usize = 64 * 1024;
pub const MAX_TASKS: usize = 16;
pub const USER_STACK_PAGES: usize = 16;
/// Top of the per-process thread stack arena (grows downward); sits between the
/// mmap window and the TEB/PEB pages.
pub const THREAD_ARENA_TOP: u64 = 0x0000_0000_6E00_0000;
/// Lower bound of the thread stack arena (16 MiB of thread stacks).
pub const THREAD_ARENA_FLOOR: u64 = 0x0000_0000_6D00_0000;
/// First per-thread TEB address (thread 0 uses `TEB_ADDR`, the PEB is at +0x1000).
pub const THREAD_TEB_BASE: u64 = crate::win_abi::TEB_ADDR + 0x4000;
/// Maximum number of Win32 threads (live + joinable records) per system.
pub const MAX_THREAD_RECORDS: usize = 32;
/// Nominal user stack top (the randomized stack top lies strictly below this).
pub const USER_STACK_TOP: u64 = 0x0000_0000_7000_0000;
/// ASLR window for the user stack top: 1..=65536 pages (up to 256 MiB) below the top.
pub const ASLR_STACK_SPAN_PAGES: u64 = 0x1_0000;
/// ASLR window for the per-process mmap start: up to 128 MiB above `MMAP_BASE`.
pub const ASLR_MMAP_SPAN_PAGES: u64 = 0x8000;
/// User RFLAGS: IF = 1 plus the always-set reserved bit 1.
const USER_RFLAGS: u64 = 0x202;
/// Size of the kernel-side capture buffer for `write` syscalls.
pub const OUTPUT_CAPTURE_CAP: usize = 2048;
/// Wait status bit marking an abnormal end (fault); the low bits hold the vector.
pub const WAIT_FAULT_BIT: u64 = 1 << 63;
/// `try_wait` return value when the child exists but is still alive.
pub const WAIT_STILL_RUNNING: u64 = u64::MAX - 1;
/// Open file descriptors per task (fds 3..=6; 0/1/2 are stdin/stdout/stderr).
pub const MAX_FILES: usize = 4;
pub const FIRST_FILE_FD: u64 = 3;
/// Socket descriptors per task, starting right after the file descriptor range.
pub const MAX_SOCKET_FDS: usize = 4;
pub const FIRST_SOCKET_FD: u64 = FIRST_FILE_FD + MAX_FILES as u64;
pub const MAX_ARGS: usize = 16;
pub const MAX_ARG_LEN: usize = 256;
pub const MMAP_BASE: u64 = 0x0000_0000_5000_0000;
pub const MMAP_LIMIT: u64 = 0x0000_0000_6800_0000;
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
pub const OPEN_WRITE: u64 = 1;
pub const OPEN_CREATE: u64 = 2;
pub const OPEN_TRUNC: u64 = 4;
pub(super) const MAX_WRITE_FILE_SIZE: usize = 256 * 1024;

// --- IRQ-safe spinlock (interrupts are restored to their previous state on unlock) ---
pub(crate) struct IrqLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqLock<T> {}

impl<T> IrqLock<T> {
    pub(crate) const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum TaskState {
    /// Runnable; `saved_rsp` points at its saved frame.
    Ready,
    /// Currently executing.
    Running,
    /// Blocked in `wait` for a child; `saved_rsp` points at its saved frame.
    Blocked,
    /// Finished (exit syscall, fault, or killed); waiting to be reaped or collected.
    Exited,
}

pub(super) struct OpenFile {
    pub(super) path: String,
    pub(super) data: Vec<u8>,
    pub(super) pos: usize,
    pub(super) writable: bool,
    pub(super) dirty: bool,
}

struct Task {
    id: u32,
    name: &'static str,
    state: TaskState,
    parent: Option<u32>,
    /// Address space shared by every thread of the process; the page tables and
    /// user frames are freed when the last reference is dropped by `destroy_task`.
    space: Arc<AddressSpace>,
    /// Heap block backing the kernel stack (freed on reap).
    kstack: *mut u8,
    kstack_top: u64,
    /// Pointer to the saved `InterruptFrame` on the kernel stack while not running.
    saved_rsp: u64,
    exit_code: i64,
    fault: Option<u64>,
    /// `Some(pid)` while blocked in `wait`; pid 0 means "any child".
    waiting_for: Option<u64>,
    /// A finished child whose status was already delivered to its waiting parent.
    /// It is freed by `reap_collected` once the CPU is no longer on its kernel stack.
    collected: bool,
    mmap_cursor: u64,
    /// Initial mmap base (randomized per process).
    mmap_base: u64,
    /// Randomized user stack top.
    stack_top: u64,
    teb_addr: u64,
    priority: u8,
    /// Capability mask enforced by the syscall dispatcher (see `crate::sandbox`).
    caps: u32,
    /// Process id (thread group id); equals `id` for the process leader.
    tgid: u32,
    is_thread: bool,
    /// Next free address at the top of the process thread-stack arena (leader only).
    thread_arena: u64,
    /// Next free per-thread TEB address (leader only).
    thread_teb_cursor: u64,
    /// Suspended by `SuspendThread` / `CREATE_SUSPENDED`; never scheduled.
    suspended: bool,
    /// Pending WaitForSingleObject/WaitForMultipleObjects (Win32 only).
    win_wait: Option<win_sync::WinWait>,
    files: [Option<OpenFile>; MAX_FILES],
    sockets: [Option<u32>; MAX_SOCKET_FDS],
    /// Per-process Win32 handle table (leader slot is authoritative; see
    /// `with_current_win_handles`).
    pub(crate) win_handles: [Option<crate::win32::fs::WinHandle>; crate::win32::fs::MAX_WIN_HANDLES],
    /// Win32 process current directory (`C:\\` by default).
    pub(crate) win_cwd: String,
    /// WinSock state (last error, WSAStartup refcount, scratch page VA).
    pub(crate) wsa: crate::win32::winsock::WsaState,
    /// CNG / crypt32 object tables and scratch page.
    pub(crate) crypto: crate::win32::crypto::CryptoState,
    /// WinHTTP sessions, connections and requests.
    pub(crate) winhttp: crate::win32::winhttp::WinHttpState,
}

unsafe impl Send for Task {}

/// Summary of a finished task, returned by `reap_finished`.
pub struct TaskSummary {
    pub id: u32,
    pub name: &'static str,
    pub exit_code: i64,
    pub fault: Option<u64>,
}

/// A fully prepared ring-3 image: loaded address space, mapped stack and argument
/// block. Built by `program::prepare` and installed by `spawn_image` / `exec_current`.
pub struct UserImage {
    pub space: AddressSpace,
    pub entry: u64,
    pub user_rsp: u64,
    pub argc: u64,
    pub argv: u64,
    pub teb_addr: u64,
    /// Randomized stack top used for this image.
    pub stack_top: u64,
}

/// Per-process ASLR layout, as observed by tests.
#[derive(Clone, Copy, Debug)]
pub struct ProcessLayout {
    pub stack_top: u64,
    pub stack_bottom: u64,
    pub mmap_base: u64,
}

struct Sched {
    tasks: [Option<Task>; MAX_TASKS],
    current: Option<usize>,
    /// Saved frame of the interrupted kernel context (while user tasks run).
    kernel_frame: Option<u64>,
    kernel_cr3: u64,
    active: bool,
    next_id: u32,
    /// Slot most recently made current (round-robin cursor for kernel-side picks).
    last: Option<usize>,
    switches: u64,
    output: [u8; OUTPUT_CAPTURE_CAP],
    output_len: usize,
}

impl Sched {
    const fn new() -> Self {
        Self {
            tasks: [const { None }; MAX_TASKS],
            current: None,
            kernel_frame: None,
            kernel_cr3: 0,
            active: false,
            next_id: 1,
            last: None,
            switches: 0,
            output: [0; OUTPUT_CAPTURE_CAP],
            output_len: 0,
        }
    }

    /// Priority-aware round-robin choice: picks the highest-priority `Ready` task
    /// (ties broken round-robin starting after `after`). Keeps a `Running` task if
    /// no `Ready` task has equal or higher priority.
    fn pick_next(&self, after: Option<usize>) -> Option<usize> {
        let start = after.map(|i| i + 1).unwrap_or(0);
        let mut best: Option<(usize, u8)> = None;
        for k in 0..MAX_TASKS {
            let i = (start + k) % MAX_TASKS;
            if let Some(t) = &self.tasks[i]
                && t.state == TaskState::Ready
                && !t.suspended
            {
                if best.is_none_or(|(_, bp)| t.priority > bp) {
                    best = Some((i, t.priority));
                }
            }
        }
        if let Some(cur) = after
            && let Some(ct) = &self.tasks[cur]
            && ct.state == TaskState::Running
        {
            if let Some((bi, bp)) = best {
                if ct.priority > bp {
                    return Some(cur);
                }
                return Some(bi);
            }
            return Some(cur);
        }
        best.map(|(bi, _)| bi)
    }

    /// Makes task `i` current: switches CR3, the ring-0 stack and the syscall stack.
    /// Returns the frame pointer the assembly stub should resume.
    fn activate(&mut self, i: usize) -> *mut InterruptFrame {
        self.current = Some(i);
        self.last = Some(i);
        let t = self.tasks[i].as_mut().expect("activate: empty slot");
        t.state = TaskState::Running;
        unsafe {
            vmm::write_cr3(t.space.pml4_phys());
        }
        gdt::set_kernel_stack(t.kstack_top);
        syscall::set_kernel_rsp(t.kstack_top);
        crate::win_abi::write_gs_base(t.teb_addr);
        t.saved_rsp as *mut InterruptFrame
    }

    /// Resumes the parked kernel context, or halts if there is none.
    fn resume_kernel(&mut self) -> *mut InterruptFrame {
        self.current = None;
        crate::win_abi::write_gs_base(0);
        if let Some(kf) = self.kernel_frame.take() {
            unsafe {
                vmm::write_cr3(self.kernel_cr3);
            }
            self.switches += 1;
            return kf as *mut InterruptFrame;
        }
        unsafe {
            vmm::write_cr3(self.kernel_cr3);
            loop {
                asm!("cli; hlt", options(nomem, nostack));
            }
        }
    }

    /// Called when the current task at `from` has finished (exit or fault). Picks the
    /// next runnable task, or resumes the parked kernel context.
    fn leave_finished(&mut self, from: usize) -> *mut InterruptFrame {
        if let Some(next) = self.pick_next(Some(from)) {
            self.switches += 1;
            return self.activate(next);
        }
        self.resume_kernel()
    }

    /// Frees finished children whose exit status was already delivered to their
    /// waiting parent. Safe to call whenever the calling context is not one of those
    /// children (their kernel stacks are no longer in use).
    fn reap_collected(&mut self) {
        for slot in self.tasks.iter_mut() {
            if matches!(slot, Some(t) if t.collected) {
                let t = slot.take().expect("checked above");
                let _ = destroy_task(t);
            }
        }
    }
}

static SCHED: IrqLock<Sched> = IrqLock::new(Sched::new());

/// Records the kernel CR3. Called once after the VMM/memory is ready.
#[allow(dead_code)]
pub fn set_priority(id: u32, prio: u8) -> bool {
    SCHED.with(|s| {
        for slot in s.tasks.iter_mut().flatten() {
            if slot.id == id {
                slot.priority = prio.min(3);
                return true;
            }
        }
        false
    })
}

#[allow(dead_code)]
pub fn priority(id: u32) -> Option<u8> {
    SCHED.with(|s| {
        s.tasks
            .iter()
            .flatten()
            .find(|t| t.id == id)
            .map(|t| t.priority)
    })
}

pub fn init() {
    SCHED.with(|s| {
        s.kernel_cr3 = vmm::read_cr3();
    });
}

fn alloc_kstack() -> Option<(*mut u8, u64)> {
    let layout = Layout::from_size_align(KSTACK_SIZE, 16).ok()?;
    let ptr = unsafe { alloc_zeroed(layout) };
    if ptr.is_null() {
        return None;
    }
    Some((ptr, ptr as u64 + KSTACK_SIZE as u64))
}

/// Frees every user leaf frame and then the page tables of `space`.
pub fn cleanup_space(space: AddressSpace) {
    space.unmap_all();
    drop(space);
}

/// Draws a randomized `(stack_bottom, stack_top)` pair from the kernel RNG: the top
/// is 1..=ASLR_STACK_SPAN_PAGES pages below `USER_STACK_TOP`, so the nominal top page
/// is never mapped and consecutive processes get independent stack locations.
pub fn random_stack_bounds() -> (u64, u64) {
    let gap_pages = (crate::rng::next_u64() % ASLR_STACK_SPAN_PAGES) + 1;
    let top = USER_STACK_TOP - gap_pages * vmm::PAGE;
    let bottom = top - (USER_STACK_PAGES as u64) * vmm::PAGE;
    (bottom, top)
}

/// Draws the per-process mmap start address from the kernel RNG.
pub fn random_mmap_base() -> u64 {
    MMAP_BASE + (crate::rng::next_u64() % ASLR_MMAP_SPAN_PAGES) * vmm::PAGE
}

/// Maps the user stack (16 pages, writable, non-executable) into `space`.
pub fn map_user_stack(space: &AddressSpace, stack_bottom: u64, stack_top: u64) -> Result<(), VmmError> {
    let mut virt = stack_bottom;
    while virt < stack_top {
        let frame = memory::alloc_frame().ok_or(VmmError::OutOfMemory)?;
        if let Err(e) = space.map(virt, frame, vmm::WRITABLE | vmm::NO_EXECUTE) {
            memory::free_frame(frame);
            // Roll back the pages mapped so far.
            let mut back = stack_bottom;
            while back < virt {
                if let Ok(f) = space.unmap(back) {
                    memory::free_frame(f);
                }
                back += vmm::PAGE;
            }
            return Err(e);
        }
        virt += vmm::PAGE;
    }
    Ok(())
}

/// ASLR layout of a task by pid (used by the smoke test while the task is alive).
pub fn layout_of(pid: u32) -> Option<ProcessLayout> {
    SCHED.with(|s| {
        s.tasks
            .iter()
            .flatten()
            .find(|t| t.id == pid)
            .map(|t| ProcessLayout {
                stack_top: t.stack_top,
                stack_bottom: t.stack_top - (USER_STACK_PAGES as u64) * vmm::PAGE,
                mmap_base: t.mmap_base,
            })
    })
}

/// Translates a user virtual address in task `pid`'s address space.
pub fn translate_of(pid: u32, va: u64) -> Option<vmm::Translation> {
    SCHED.with(|s| {
        s.tasks
            .iter()
            .flatten()
            .find(|t| t.id == pid)
            .and_then(|t| t.space.translate(va))
    })
}

/// Counts writable+executable user pages in task `pid`'s address space.
pub fn write_exec_pages_of(pid: u32) -> Option<usize> {
    SCHED.with(|s| {
        s.tasks
            .iter()
            .flatten()
            .find(|t| t.id == pid)
            .map(|t| t.space.write_exec_pages())
    })
}

/// Builds the first `InterruptFrame` of a user task: entry point, user stack pointer,
/// and the two argument registers (`rdi` = argc, `rsi` = argv).
fn make_user_frame(entry: u64, user_rsp: u64, argc: u64, argv: u64) -> InterruptFrame {
    let mut f = InterruptFrame::zeroed();
    f.rip = entry;
    f.cs = USER_CODE_SELECTOR as u64;
    f.rflags = USER_RFLAGS;
    f.rsp = user_rsp;
    f.ss = USER_DATA_SELECTOR as u64;
    f.rdi = argc;
    f.rsi = argv;
    f
}

/// Writes the initial frame at the top of the kernel stack and returns its address.
fn init_user_frame(kstack_top: u64, entry: u64, user_rsp: u64, argc: u64, argv: u64) -> u64 {
    let frame_addr = (kstack_top - size_of::<InterruptFrame>() as u64) & !0xF;
    let f = make_user_frame(entry, user_rsp, argc, argv);
    unsafe {
        ptr::write(frame_addr as *mut InterruptFrame, f);
    }
    frame_addr
}

/// Creates a ring-3 task from a prepared image. The stack must already be mapped and
/// arguments placed by the caller (`program::prepare`).
pub fn spawn_image(name: &'static str, image: UserImage, parent: Option<u32>) -> Result<u32, &'static str> {
    spawn_image_caps(name, image, parent, crate::sandbox::CAP_ALL)
}

/// Like [`spawn_image`], but the new task starts with `requested` capabilities
/// intersected with its parent's mask (plain `CAP_ALL` for root tasks).
pub fn spawn_image_caps(
    name: &'static str,
    image: UserImage,
    parent: Option<u32>,
    requested: u32,
) -> Result<u32, &'static str> {
    let UserImage { space, entry, user_rsp, argc, argv, teb_addr, stack_top } = image;
    if entry >= vmm::USER_LIMIT || entry == 0 {
        cleanup_space(space);
        return Err("bad-entry");
    }
    // Reject early (before allocating anything) when there is no free slot; collected
    // zombies from earlier `wait` calls are freed first so their slots can be reused.
    if !SCHED.with(|s| {
        s.reap_collected();
        s.tasks.iter().any(|t| t.is_none())
    }) {
        cleanup_space(space);
        return Err("no-task-slot");
    }
    let Some((kstack, kstack_top)) = alloc_kstack() else {
        cleanup_space(space);
        return Err("out-of-memory");
    };

    // Keep the address space in an Option so it is only moved into the task once a
    // slot is actually reserved; otherwise the cleanup below can still use it.
    let mut space = Some(space);
    let result = SCHED.with(|s| {
        let Some(slot) = s.tasks.iter().position(|t| t.is_none()) else {
            return Err("no-task-slot");
        };
        let id = s.next_id;
        s.next_id += 1;
        let saved_rsp = init_user_frame(kstack_top, entry, user_rsp, argc, argv);
        let sp = Arc::new(space.take().expect("checked above"));
        if teb_addr != 0 {
            crate::win_abi::set_teb_pid(&sp, id as u64);
        }
        let mmap_base = random_mmap_base();
        let caps = match parent {
            Some(pid) => match s.tasks.iter().flatten().find(|t| t.id == pid) {
                Some(p) => requested & p.caps,
                None => requested,
            },
            None => requested,
        };
        s.tasks[slot] = Some(Task {
            id,
            name,
            state: TaskState::Ready,
            parent,
            space: sp,
            kstack,
            kstack_top,
            saved_rsp,
            exit_code: 0,
            fault: None,
            waiting_for: None,
            collected: false,
            mmap_cursor: mmap_base,
            mmap_base,
            stack_top,
            teb_addr,
            priority: 1, // Normal priority (0 = low, 1 = normal, 2 = high, 3 = realtime)
            caps,
            tgid: id,
            is_thread: false,
            // The top page of the arena holds the leader's static TLS block.
            thread_arena: THREAD_ARENA_TOP - vmm::PAGE,
            thread_teb_cursor: THREAD_TEB_BASE,
            suspended: false,
            win_wait: None,
            files: [const { None }; MAX_FILES],
            sockets: [None; MAX_SOCKET_FDS],
            win_handles: [const { None }; crate::win32::fs::MAX_WIN_HANDLES],
            win_cwd: String::from("C:\\"),
            wsa: crate::win32::winsock::WsaState::new(),
            crypto: crate::win32::crypto::CryptoState::new(),
            winhttp: crate::win32::winhttp::WinHttpState::new(),
        });
        s.active = true;
        Ok(id)
    });
    if result.is_err() {
        // No slot was available after all: give the frames back rather than leaking them.
        if let Some(sp) = space {
            cleanup_space(sp);
        }
        unsafe {
            let layout = Layout::from_size_align(KSTACK_SIZE, 16).expect("kstack layout");
            dealloc(kstack, layout);
        }
    }
    result
}

/// Creates a ring-3 task that starts executing at `entry` in `space` (no arguments,
/// root task). The user stack is mapped automatically.
pub fn spawn_user(name: &'static str, entry: u64, space: AddressSpace) -> Result<u32, &'static str> {
    if entry >= vmm::USER_LIMIT || entry == 0 {
        cleanup_space(space);
        return Err("bad-entry");
    }
    let (stack_bottom, stack_top) = random_stack_bounds();
    if map_user_stack(&space, stack_bottom, stack_top).is_err() {
        cleanup_space(space);
        return Err("stack-map-failed");
    }
    spawn_image(
        name,
        UserImage {
            space,
            entry,
            user_rsp: stack_top,
            argc: 0,
            argv: 0,
            teb_addr: 0,
            stack_top,
        },
        None,
    )
}

/// Replaces the calling task's image with a freshly prepared one (`exec` syscall).
/// The kernel stack stays the same; a new user frame is written in place and CR3 is
/// switched to the new address space before the old one is torn down.
pub fn exec_current(image: UserImage, frame: &mut InterruptFrame) -> *mut InterruptFrame {
    exec_current_caps(image, frame, None)
}

/// Like [`exec_current`]; `requested` (when given) can only remove capability
/// bits (the new image keeps `current_caps & requested`).
pub fn exec_current_caps(
    image: UserImage,
    frame: &mut InterruptFrame,
    requested: Option<u32>,
) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    let UserImage { space, entry, user_rsp, argc, argv, teb_addr, stack_top } = image;
    let new_cr3 = space.pml4_phys();
    let new_frame = make_user_frame(entry, user_rsp, argc, argv);

    let has_current = SCHED.with(|s| s.current.is_some());
    if !has_current {
        cleanup_space(space);
        return fp;
    }

    SCHED.with(|s| {
        let i = s.current.expect("checked above");
        let old = {
            let t = s.tasks[i].as_mut().expect("current task missing");
            // A new image starts with no windows; the old space teardown below frees
            // the surface frames.
            crate::window::close_all_for_task(t.id);
            crate::win32::gui::cleanup_task(t.id);
            crate::win32::dll::cleanup_task(t.id);
            crate::win32::crt::cleanup_task(t.id);
            // Close every file descriptor except stdin/stdout/stderr.
            for f in t.files.iter_mut() {
                *f = None;
            }
            for s in t.sockets.iter_mut() {
                if let Some(idx) = s.take() {
                    crate::net::sock_close(idx);
                }
            }
            for h in t.win_handles.iter_mut() {
                *h = None;
            }
            t.win_cwd = String::from("C:\\");
            t.wsa = crate::win32::winsock::WsaState::new();
            t.crypto = crate::win32::crypto::CryptoState::new();
            t.winhttp = crate::win32::winhttp::WinHttpState::new();
            if teb_addr != 0 {
                crate::win_abi::set_teb_pid(&space, t.id as u64);
            }
            t.teb_addr = teb_addr;
            t.stack_top = stack_top;
            let mmap_base = random_mmap_base();
            t.mmap_cursor = mmap_base;
            t.mmap_base = mmap_base;
            if let Some(mask) = requested {
                t.caps &= mask;
            }
            core::mem::replace(&mut t.space, Arc::new(space))
        };
        // Switch to the new address space first: its kernel half is shared, and the
        // old space can then be torn down safely through the HHDM.
        unsafe {
            vmm::write_cr3(new_cr3);
        }
        crate::win_abi::write_gs_base(teb_addr);
        if let Ok(old) = Arc::try_unwrap(old) {
            cleanup_space(old);
        }
        unsafe {
            ptr::write(fp, new_frame);
        }
    });
    fp
}

/// Number of tasks that have not finished yet (zombies are counted as finished).
pub fn alive() -> usize {
    SCHED.with(|s| {
        s.tasks
            .iter()
            .filter(|t| matches!(t, Some(t) if t.state != TaskState::Exited))
            .count()
    })
}

/// Every `KERNEL_SLICE_TICKS` timer ticks the scheduler briefly hands the CPU back to
/// the kernel context (so the kernel can check timeouts while user tasks run).
const KERNEL_SLICE_TICKS: u64 = 8;

/// Timer interrupt hook (IRQ0). Preempts the running task (or the kernel context) and
/// returns the frame to resume.
pub fn on_timer_tick(frame: &mut InterruptFrame) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    let due_for_kernel = crate::interrupts::ticks() % KERNEL_SLICE_TICKS == 0;
    SCHED.with(|s| {
        s.reap_collected();
        if !s.active {
            return fp;
        }
        match s.current {
            None => {
                // Kernel context: switch to the next ready task (round-robin from the
                // last one that ran), parking this frame.
                if let Some(next) = s.pick_next(s.last) {
                    s.kernel_frame = Some(fp as u64);
                    s.switches += 1;
                    s.activate(next)
                } else {
                    fp
                }
            }
            Some(i) => {
                // Running task: save its frame.
                if let Some(t) = s.tasks[i].as_mut() {
                    t.saved_rsp = fp as u64;
                }
                win_sync::check_timeouts(s);
                // Suspended tasks yield the CPU to the next runnable task.
                let suspended = s.tasks[i].as_ref().map(|t| t.suspended).unwrap_or(false);
                if suspended {
                    if let Some(t) = s.tasks[i].as_mut() {
                        t.state = TaskState::Ready;
                    }
                    match s.pick_next(Some(i)) {
                        Some(next) if next != i => {
                            s.switches += 1;
                            return s.activate(next);
                        }
                        _ => return fp,
                    }
                }
                // Periodically give the kernel a slice so it can notice timeouts.
                if due_for_kernel
                    && let Some(kf) = s.kernel_frame.take()
                {
                    if let Some(t) = s.tasks[i].as_mut() {
                        t.state = TaskState::Ready;
                    }
                    s.current = None;
                    unsafe {
                        vmm::write_cr3(s.kernel_cr3);
                    }
                    s.switches += 1;
                    return kf as *mut InterruptFrame;
                }
                // Round-robin among user tasks.
                match s.pick_next(Some(i)) {
                    Some(next) if next != i => {
                        if let Some(t) = s.tasks[i].as_mut() {
                            t.state = TaskState::Ready;
                        }
                        s.switches += 1;
                        s.activate(next)
                    }
                    _ => fp,
                }
            }
        }
    })
}

/// Terminates every task that has not finished yet (used on a test timeout). Finished
/// tasks stay in the list until `reap_finished`.
pub fn kill_all() {
    SCHED.with(|s| {
        for t in s.tasks.iter_mut().flatten() {
            if t.state != TaskState::Exited {
                t.state = TaskState::Exited;
                t.fault = Some(u64::MAX);
                crate::window::close_all_for_task(t.id);
                crate::win32::gui::cleanup_task(t.id);
            }
        }
    });
}

/// Wait status of a finished task: normal exit code, or `WAIT_FAULT_BIT | vector`.
fn status_of(t: &Task) -> u64 {
    match t.fault {
        Some(v) => WAIT_FAULT_BIT | v,
        None => t.exit_code as u64,
    }
}

/// Wakes `parent_pid` if it is blocked waiting for `child_id` (or for any child) and
/// stores `status` as the return value in the parent's saved syscall frame. Returns
/// true when the parent was woken, i.e. the child's status has been collected.
fn wake_blocked_parent(s: &mut Sched, parent_pid: u32, child_id: u32, status: u64) -> bool {
    let mut woke = false;
    if let Some(p) = s.tasks.iter_mut().flatten().find(|t| t.id == parent_pid) {
        if p.state == TaskState::Blocked {
            let matches = match p.waiting_for {
                Some(0) => true,
                Some(w) => w == child_id as u64,
                None => false,
            };
            if matches {
                p.waiting_for = None;
                p.state = TaskState::Ready;
                if p.saved_rsp != 0 {
                    unsafe {
                        (*(p.saved_rsp as *mut InterruptFrame)).rax = status;
                    }
                }
                woke = true;
            }
        }
    }
    woke
}

/// Marks every other thread of the process led by `leader_id` as exited (and
/// collectable) when the process terminates.
fn kill_process_threads(s: &mut Sched, leader_id: u32, keep_slot: usize, code: i64) {
    for j in 0..MAX_TASKS {
        if j == keep_slot {
            continue;
        }
        let same_process = matches!(&s.tasks[j], Some(t) if t.tgid == leader_id && t.is_thread);
        if !same_process {
            continue;
        }
        if let Some(t) = s.tasks[j].as_mut() {
            if t.state != TaskState::Exited {
                t.state = TaskState::Exited;
            }
            t.exit_code = code;
            t.fault = None;
            t.parent = None;
            t.collected = true;
        }
    }
}

/// Exception in ring 3: hand it to the Win32 SEH dispatcher (vectored handlers,
/// then `__except`/scope-table handlers); when nothing catches it the faulting
/// task is killed.
pub fn on_user_exception(frame: &mut InterruptFrame, vector: u64) -> *mut InterruptFrame {
    if let Some(next) = crate::win32::seh::dispatch_fault(frame, vector) {
        return next;
    }
    terminate_user_exception(frame, vector)
}

/// Unhandled ring-3 exception: kill the faulting task (and its whole process when
/// it is a Win32 thread) and schedule the next one.
pub fn terminate_user_exception(frame: &mut InterruptFrame, vector: u64) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    let cr2: u64 = if vector == 14 {
        let v: u64;
        unsafe {
            asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        v
    } else {
        0
    };
    SCHED.with(|s| {
        s.reap_collected();
        let Some(i) = s.current else {
            return fp;
        };
        let (is_thread, tgid) = match s.tasks[i].as_ref() {
            Some(t) => (t.is_thread, t.tgid),
            None => return fp,
        };
        if is_thread {
            // A fault in any thread terminates the whole process, reported under
            // the leader's pid.
            let leader_slot = s
                .tasks
                .iter()
                .position(|t| matches!(t, Some(t) if t.id == tgid && !t.is_thread))
                .unwrap_or(i);
            serial::_print(core::format_args!(
                "[USER] thread {} of process {} faulted: {} vector={} rip={:#x} cr2={:#x}\n",
                s.tasks[i].as_ref().map(|t| t.id).unwrap_or(0),
                tgid,
                exception_name(vector),
                vector,
                frame.rip,
                cr2
            ));
            if let Some(t) = s.tasks[i].as_mut() {
                t.exit_code = -1;
                t.fault = Some(vector);
                t.state = TaskState::Exited;
                t.parent = None;
                t.collected = true;
            }
            win_sync::mark_thread_faulted(
                s.tasks[i].as_ref().map(|t| t.id).unwrap_or(0),
            );
            let mut leader_id = 0u32;
            let mut parent = None;
            if let Some(l) = s.tasks[leader_slot].as_mut() {
                l.exit_code = -1;
                l.fault = Some(vector);
                if l.state != TaskState::Exited {
                    l.state = TaskState::Exited;
                }
                if leader_slot == i {
                    l.collected = true;
                }
                leader_id = l.id;
                parent = l.parent;
            }
            kill_process_threads(s, tgid, leader_slot, -1);
            win_sync::wake_waiters(s);
            if let Some(pid) = parent
                && leader_id != 0
                && wake_blocked_parent(s, pid, leader_id, WAIT_FAULT_BIT | vector)
                && leader_slot != i
                && let Some(l) = s.tasks[leader_slot].as_mut()
            {
                // Parent collected the leader's status: free it on the next reap.
                l.collected = true;
            }
            return s.leave_finished(i);
        }
        let mut child_id = 0u32;
        let mut parent = None;
        if let Some(t) = s.tasks[i].as_mut() {
            t.fault = Some(vector);
            t.exit_code = -1;
            t.state = TaskState::Exited;
            child_id = t.id;
            parent = t.parent;
            serial::_print(core::format_args!(
                "[USER] task {} ({}) killed: {} vector={} rip={:#x} cr2={:#x}\n",
                t.id, t.name, exception_name(vector), vector, frame.rip, cr2
            ));
        }
        if child_id != 0 {
            crate::window::close_all_for_task(child_id);
            crate::win32::gui::cleanup_task(child_id);
            kill_process_threads(s, tgid, i, -1);
            win_sync::wake_waiters(s);
        }
        if let Some(pid) = parent
            && wake_blocked_parent(s, pid, child_id, WAIT_FAULT_BIT | vector)
            && let Some(t) = s.tasks[i].as_mut()
        {
            // The blocked parent got the fault status: this zombie is collected and
            // will be freed by the next `reap_collected` (never from here, since this
            // task is still running on its own kernel stack).
            t.collected = true;
        }
        s.leave_finished(i)
    })
}

/// `exit` syscall: terminates the calling task and returns the frame to resume.
/// A Win32 worker thread exits on its own; the process leader tears down every
/// thread of its process.
pub fn exit_current(code: i64, frame: &mut InterruptFrame) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    SCHED.with(|s| {
        s.reap_collected();
        let Some(i) = s.current else {
            return fp;
        };
        let is_thread = matches!(s.tasks[i].as_ref(), Some(t) if t.is_thread);
        if is_thread {
            return win_sync::exit_thread_locked(s, i, code);
        }
        let mut child_id = 0u32;
        let mut parent = None;
        let mut tgid = 0u32;
        if let Some(t) = s.tasks[i].as_mut() {
            t.exit_code = code;
            t.fault = None;
            t.state = TaskState::Exited;
            child_id = t.id;
            parent = t.parent;
            tgid = t.tgid;
        }
        if child_id != 0 {
            // Whatever the task still had open disappears with it (its address
            // space teardown frees the surface frames).
            crate::window::close_all_for_task(child_id);
            crate::win32::gui::cleanup_task(child_id);
            kill_process_threads(s, tgid, i, code);
            win_sync::wake_waiters(s);
        }
        if let Some(pid) = parent
            && wake_blocked_parent(s, pid, child_id, code as u64)
            && let Some(t) = s.tasks[i].as_mut()
        {
            t.collected = true;
        }
        s.leave_finished(i)
    })
}

/// `ExitThread` for Win32 threads: ends only the calling worker thread. Called
/// on the process leader it ends the whole process.
pub fn exit_thread_current(code: i64, frame: &mut InterruptFrame) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    let is_thread = SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.is_thread)
            .unwrap_or(false)
    });
    if !is_thread {
        return exit_current(code, frame);
    }
    SCHED.with(|s| {
        s.reap_collected();
        match s.current {
            Some(i) => win_sync::exit_thread_locked(s, i, code),
            None => fp,
        }
    })
}

/// `yield` syscall: gives the rest of the time slice to the next ready task.
pub fn yield_current(frame: &mut InterruptFrame) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    SCHED.with(|s| {
        s.reap_collected();
        let Some(i) = s.current else {
            return fp;
        };
        if let Some(t) = s.tasks[i].as_mut() {
            t.saved_rsp = fp as u64;
        }
        match s.pick_next(Some(i)) {
            Some(next) if next != i => {
                if let Some(t) = s.tasks[i].as_mut() {
                    t.state = TaskState::Ready;
                }
                s.switches += 1;
                s.activate(next)
            }
            _ => fp,
        }
    })
}

/// Frees a finished task's kernel stack and, when it is the last thread of its
/// process, the user frames and page tables of the shared address space.
fn destroy_task(mut t: Task) -> TaskSummary {
    if !t.is_thread {
        crate::window::close_all_for_task(t.id);
        crate::win32::gui::cleanup_task(t.id);
        crate::win32::dll::cleanup_task(t.id);
            crate::win32::crt::cleanup_task(t.id);
        crate::net::sock_close_owner(t.id);
        win_sync::purge_process(t.id);
        // Flush dirty Win32 file handles owned by the exiting task.
        for h in t.win_handles.iter_mut() {
            if let Some(crate::win32::fs::WinHandle::File(f)) = h.take()
                && f.writable
                && f.dirty
            {
                let _ = crate::program::write_file(&f.path, &f.data);
            }
        }
    }
    let summary = TaskSummary {
        id: t.id,
        name: t.name,
        exit_code: t.exit_code,
        fault: t.fault,
    };
    if Arc::strong_count(&t.space) == 1 {
        t.space.unmap_all();
    }
    let kstack = t.kstack;
    drop(t);
    unsafe {
        let layout = Layout::from_size_align(KSTACK_SIZE, 16).expect("kstack layout");
        dealloc(kstack, layout);
    }
    summary
}

/// `wait` syscall: collects a finished child (`pid` = 0 waits for any child). If the
/// child is still running the caller blocks and is woken with the status in `rax`.
/// Returns `u64::MAX` when there is no matching child.
pub fn wait_current(pid: u64, frame: &mut InterruptFrame) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    SCHED.with(|s| {
        s.reap_collected();
        let Some(i) = s.current else {
            frame.rax = u64::MAX;
            frame.rcx = 0;
            return fp;
        };
        let Some(parent_id) = s.tasks[i].as_ref().map(|t| t.id) else {
            frame.rax = u64::MAX;
            frame.rcx = 0;
            return fp;
        };
        if pid == u64::MAX {
            frame.rax = u64::MAX;
            frame.rcx = 0;
            return fp;
        }
        let found = (0..MAX_TASKS).find(|&j| {
            s.tasks[j]
                .as_ref()
                .map(|t| t.parent == Some(parent_id) && (pid == 0 || t.id as u64 == pid))
                .unwrap_or(false)
        });
        let Some(j) = found else {
            frame.rax = u64::MAX;
            frame.rcx = 0;
            return fp;
        };
        if s.tasks[j].as_ref().map(|t| t.state) == Some(TaskState::Exited) {
            // The child is a zombie: collect its status and release its resources.
            let child = s.tasks[j].take().expect("checked above");
            let status = status_of(&child);
            let _ = destroy_task(child);
            frame.rax = status;
            frame.rcx = 0;
            return fp;
        }
        // Still running (or blocked): park the parent until the child finishes.
        if let Some(t) = s.tasks[i].as_mut() {
            t.saved_rsp = fp as u64;
            t.waiting_for = Some(pid);
            t.state = TaskState::Blocked;
        }
        s.current = None;
        if let Some(next) = s.pick_next(Some(i)) {
            s.switches += 1;
            return s.activate(next);
        }
        s.resume_kernel()
    })
}

/// Non-blocking variant of [`wait_current`]: collects a finished child without
/// blocking. Returns the wait status, [`WAIT_STILL_RUNNING`] when the matching child
/// is alive, or `u64::MAX` when the caller has no such child.
pub fn try_wait_current(pid: u64, frame: &mut InterruptFrame) -> *mut InterruptFrame {
    let fp = frame as *mut InterruptFrame;
    SCHED.with(|s| {
        s.reap_collected();
        let Some(i) = s.current else {
            frame.rax = u64::MAX;
            frame.rcx = 0;
            return fp;
        };
        let Some(parent_id) = s.tasks[i].as_ref().map(|t| t.id) else {
            frame.rax = u64::MAX;
            frame.rcx = 0;
            return fp;
        };
        let mut exited_slot: Option<usize> = None;
        let mut matched = false;
        for j in 0..MAX_TASKS {
            if let Some(t) = s.tasks[j].as_ref()
                && t.parent == Some(parent_id)
                && (pid == 0 || t.id as u64 == pid)
            {
                matched = true;
                if t.state == TaskState::Exited {
                    exited_slot = Some(j);
                    break;
                }
            }
        }
        if let Some(j) = exited_slot {
            let child = s.tasks[j].take().expect("checked above");
            let status = status_of(&child);
            let _ = destroy_task(child);
            frame.rax = status;
        } else if matched {
            frame.rax = WAIT_STILL_RUNNING;
        } else {
            frame.rax = u64::MAX;
        }
        frame.rcx = 0;
        fp
    })
}

/// Kills one of the calling task's live children (used by init to stop a service).
pub fn kill_child(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let me = current_id();
    if me == 0 {
        return false;
    }
    SCHED.with(|s| {
        for slot in s.tasks.iter_mut() {
            if let Some(t) = slot
                && t.id == pid
                && t.parent == Some(me)
                && t.state != TaskState::Exited
            {
                t.state = TaskState::Exited;
                t.exit_code = -9;
                t.fault = None;
                crate::window::close_all_for_task(pid);
                crate::win32::gui::cleanup_task(pid);
                return true;
            }
        }
        false
    })
}

/// Terminates any task by id (kernel-side cleanup for self-tests).
pub fn kill_task(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    SCHED.with(|s| {
        for slot in s.tasks.iter_mut() {
            if let Some(t) = slot
                && t.id == pid
                && t.state != TaskState::Exited
            {
                t.state = TaskState::Exited;
                t.exit_code = -9;
                t.fault = None;
                crate::window::close_all_for_task(pid);
                crate::win32::gui::cleanup_task(pid);
                return true;
            }
        }
        false
    })
}

/// Reaps finished root tasks and orphans (frees their user frames, page tables and
/// kernel stacks) and returns their summaries. Zombies that still have a live parent
/// stay until the parent collects them with `wait`. Must be called from the kernel
/// context.
pub fn reap_finished() -> Vec<TaskSummary> {
    SCHED.with(|s| {
        // Children whose status was already delivered to a waiting parent are freed
        // silently; only root tasks and orphans are reported in the returned list.
        s.reap_collected();
        // Any finished task releases its children to the kernel (they become orphans).
        for i in 0..MAX_TASKS {
            let exited = matches!(s.tasks[i].as_ref(), Some(t) if t.state == TaskState::Exited);
            if !exited {
                continue;
            }
            let pid = s.tasks[i].as_ref().expect("checked above").id;
            for c in s.tasks.iter_mut().flatten() {
                if c.parent == Some(pid) {
                    c.parent = None;
                }
            }
        }
        let mut out = Vec::new();
        for slot in s.tasks.iter_mut() {
            let reapable = matches!(slot, Some(t) if t.state == TaskState::Exited && t.parent.is_none());
            if !reapable {
                continue;
            }
            let t = slot.take().expect("checked above");
            let is_thread = t.is_thread;
            let summary = destroy_task(t);
            if !is_thread {
                out.push(summary);
            }
        }
        if s.tasks.iter().all(|t| t.is_none()) {
            s.current = None;
        }
        out
    })
}

/// Total number of context switches performed by the scheduler so far.
pub fn switches() -> u64 {
    SCHED.with(|s| s.switches)
}

/// Task id of the currently running task.
/// Runs `f` over the calling process's Win32 handle table. Win32 threads share
/// the handle table of their process leader.
pub(crate) fn with_current_win_handles<R>(
    f: impl FnOnce(&mut [Option<crate::win32::fs::WinHandle>]) -> R,
) -> Option<R> {
    SCHED.with(|s| {
        let i = s.current?;
        let tgid = s.tasks[i].as_ref()?.tgid;
        let slot = s
            .tasks
            .iter()
            .position(|t| matches!(t, Some(t) if t.id == tgid && !t.is_thread))
            .unwrap_or(i);
        let t = s.tasks[slot].as_mut()?;
        Some(f(&mut t.win_handles))
    })
}

/// Runs `f` over the calling process's CNG / crypt32 state (stored on the leader).
pub(crate) fn with_current_crypto<R>(
    f: impl FnOnce(&mut crate::win32::crypto::CryptoState) -> R,
) -> Option<R> {
    SCHED.with(|s| {
        let i = s.current?;
        let tgid = s.tasks[i].as_ref()?.tgid;
        let slot = s
            .tasks
            .iter()
            .position(|t| matches!(t, Some(t) if t.id == tgid && !t.is_thread))
            .unwrap_or(i);
        let t = s.tasks[slot].as_mut()?;
        Some(f(&mut t.crypto))
    })
}

/// Runs `f` over the calling process's WinHTTP state (stored on the leader).
pub(crate) fn with_current_winhttp<R>(
    f: impl FnOnce(&mut crate::win32::winhttp::WinHttpState) -> R,
) -> Option<R> {
    SCHED.with(|s| {
        let i = s.current?;
        let tgid = s.tasks[i].as_ref()?.tgid;
        let slot = s
            .tasks
            .iter()
            .position(|t| matches!(t, Some(t) if t.id == tgid && !t.is_thread))
            .unwrap_or(i);
        let t = s.tasks[slot].as_mut()?;
        Some(f(&mut t.winhttp))
    })
}

/// Runs `f` over the calling process's WinSock state (stored on the leader).
pub(crate) fn with_current_wsa<R>(
    f: impl FnOnce(&mut crate::win32::winsock::WsaState) -> R,
) -> Option<R> {
    SCHED.with(|s| {
        let i = s.current?;
        let tgid = s.tasks[i].as_ref()?.tgid;
        let slot = s
            .tasks
            .iter()
            .position(|t| matches!(t, Some(t) if t.id == tgid && !t.is_thread))
            .unwrap_or(i);
        let t = s.tasks[slot].as_mut()?;
        Some(f(&mut t.wsa))
    })
}

/// Process id (thread group id) of the calling task (`0` for the kernel context).
pub fn current_tgid() -> u32 {
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.tgid)
            .unwrap_or(0)
    })
}

/// TEB address of the calling task (`0` when it is not a Win32 task).
pub fn current_teb() -> u64 {
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.teb_addr)
            .unwrap_or(0)
    })
}

/// True when the calling task is a Win32 worker thread (not the process leader).
pub fn current_is_thread() -> bool {
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.is_thread)
            .unwrap_or(false)
    })
}

/// Looks up the process leader's slot for `tgid` (or `fallback`).
fn leader_slot_for(s: &Sched, tgid: u32, fallback: usize) -> usize {
    s.tasks
        .iter()
        .position(|t| matches!(t, Some(t) if t.id == tgid && !t.is_thread))
        .unwrap_or(fallback)
}

/// Runs `f` over the current task's user address space (used by the Win32 DLL
/// loader to map and patch images). Keep `f` free of calls back into `task`.
pub(crate) fn with_current_space<R>(f: impl FnOnce(&AddressSpace) -> R) -> Option<R> {
    SCHED.with(|s| {
        let i = s.current?;
        let t = s.tasks[i].as_ref()?;
        Some(f(&t.space))
    })
}

/// Returns the current process's Win32 current directory (`C:\\` by default).
pub fn win_cwd_current() -> String {
    SCHED.with(|s| {
        let Some(i) = s.current else {
            return String::from("C:\\");
        };
        let tgid = s.tasks[i].as_ref().map(|t| t.tgid).unwrap_or(0);
        let slot = leader_slot_for(s, tgid, i);
        s.tasks[slot]
            .as_ref()
            .map(|t| t.win_cwd.clone())
            .unwrap_or_else(|| String::from("C:\\"))
    })
}

/// Sets the current process's Win32 current directory.
pub fn set_win_cwd_current(cwd: &str) -> bool {
    SCHED.with(|s| {
        let Some(i) = s.current else { return false };
        let tgid = s.tasks[i].as_ref().map(|t| t.tgid).unwrap_or(0);
        let slot = leader_slot_for(s, tgid, i);
        let Some(t) = s.tasks[slot].as_mut() else { return false };
        t.win_cwd = String::from(cwd);
        true
    })
}

pub fn current_id() -> u32 {
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.id)
            .unwrap_or(0)
    })
}

/// Copies `dst.len()` bytes from the calling task's user-space `src` into `dst`.
/// Returns false if any part of the range is not mapped, not user-accessible or
/// crosses into the kernel half.
pub fn copy_from_current(src: u64, dst: &mut [u8]) -> bool {
    if dst.is_empty() {
        return true;
    }
    let Some(end) = src.checked_add(dst.len() as u64) else {
        return false;
    };
    if end > vmm::USER_LIMIT {
        return false;
    }
    let hhdm = memory::hhdm_offset();
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_ref()) else {
            return false;
        };
        let mut done = 0usize;
        let mut addr = src;
        while done < dst.len() {
            let Some(tr) = t.space.translate(addr) else {
                return false;
            };
            if !tr.is_user() {
                return false;
            }
            let page_off = (addr & (vmm::PAGE - 1)) as usize;
            let chunk = (vmm::PAGE as usize - page_off).min(dst.len() - done);
            unsafe {
                ptr::copy_nonoverlapping((hhdm + tr.phys) as *const u8, dst.as_mut_ptr().add(done), chunk);
            }
            done += chunk;
            addr += chunk as u64;
        }
        true
    })
}

/// Copies `src` into the calling task's user-space `dst`. The target must be mapped,
/// user-accessible and writable in every page spanned by the range.
pub fn copy_to_current(dst: u64, src: &[u8]) -> bool {
    if src.is_empty() {
        return true;
    }
    let Some(end) = dst.checked_add(src.len() as u64) else {
        return false;
    };
    if end > vmm::USER_LIMIT {
        return false;
    }
    let hhdm = memory::hhdm_offset();
    SCHED.with(|s| {
        let Some(t) = s.current.and_then(|i| s.tasks[i].as_ref()) else {
            return false;
        };
        let mut done = 0usize;
        let mut addr = dst;
        while done < src.len() {
            let Some(tr) = t.space.translate(addr) else {
                return false;
            };
            if !tr.is_user() || !tr.is_writable() {
                return false;
            }
            let page_off = (addr & (vmm::PAGE - 1)) as usize;
            let chunk = (vmm::PAGE as usize - page_off).min(src.len() - done);
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr().add(done), (hhdm + tr.phys) as *mut u8, chunk);
            }
            done += chunk;
            addr += chunk as u64;
        }
        true
    })
}

/// Capability mask of the calling task (`0` for the kernel context or unknown).
pub fn current_caps() -> u32 {
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.caps)
            .unwrap_or(0)
    })
}

/// Name of the calling task.
pub fn current_name() -> &'static str {
    SCHED.with(|s| {
        s.current
            .and_then(|i| s.tasks[i].as_ref())
            .map(|t| t.name)
            .unwrap_or("kernel")
    })
}

/// Irreversibly removes the bits in `mask` from the calling task's capabilities.
/// Returns the remaining mask.
pub fn drop_current_caps(mask: u32) -> u32 {
    SCHED.with(|s| {
        if let Some(t) = s.current.and_then(|i| s.tasks[i].as_mut()) {
            t.caps &= !mask;
            t.caps
        } else {
            0
        }
    })
}

pub fn caps_of(pid: u32) -> Option<u32> {
    SCHED.with(|s| s.tasks.iter().flatten().find(|t| t.id == pid).map(|t| t.caps))
}

/// One line per live task with its capability mask (for syscalls and the GUI).
pub fn tasks_caps_text() -> String {
    SCHED.with(|s| {
        let mut out = String::new();
        for t in s.tasks.iter().flatten() {
            if t.state == TaskState::Exited {
                continue;
            }
            out.push_str(&alloc::format!(
                "pid={} name={} state={} caps={:#x} [{}]\n",
                t.id,
                t.name,
                match t.state {
                    TaskState::Ready => "ready",
                    TaskState::Running => "running",
                    TaskState::Blocked => "blocked",
                    TaskState::Exited => "exited",
                },
                t.caps,
                crate::sandbox::caps_text(t.caps)
            ));
        }
        out
    })
}

/// Compact task summary for the System Monitor (`2 sh:all sandbox:fs-read`).
pub fn caps_summary_line() -> String {
    SCHED.with(|s| {
        let mut n = 0usize;
        let mut out = String::new();
        for t in s.tasks.iter().flatten() {
            if t.state == TaskState::Exited {
                continue;
            }
            n += 1;
            if n <= 4 {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&alloc::format!("{}:{}", t.name, crate::sandbox::caps_text(t.caps)));
            }
        }
        if n == 0 {
            return String::from("none");
        }
        alloc::format!("{} ({})", n, out)
    })
}

// --- Per-task file descriptors (fds 3..=6; 0/1/2 are handled by the syscall layer) ---



/// Appends syscall `write` output to the kernel capture buffer.
pub fn capture_output(bytes: &[u8]) {
    SCHED.with(|s| {
        let room = OUTPUT_CAPTURE_CAP.saturating_sub(s.output_len);
        let n = room.min(bytes.len());
        s.output[s.output_len..s.output_len + n].copy_from_slice(&bytes[..n]);
        s.output_len += n;
    });
}

/// Returns a copy of the captured syscall output.
pub fn output_copy() -> Vec<u8> {
    SCHED.with(|s| s.output[..s.output_len].to_vec())
}

/// Clears the capture buffer (called by tests before spawning tasks).
pub fn clear_output() {
    SCHED.with(|s| {
        s.output_len = 0;
    });
}
