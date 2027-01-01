//! Structured exception handling (SEH) for Win32 processes.
//!
//! * `RtlLookupFunctionEntry` / `RtlVirtualUnwind` / `RtlUnwindEx` /
//!   `RtlAddFunctionTable` / `RtlDeleteFunctionTable` / `RtlCaptureContext`
//!   (see [`crate::win32::unwind`] for the x64 unwind decoder).
//! * A kernel-side exception dispatcher: when a ring-3 task faults (or calls
//!   `RaiseException` / `RaiseFailFastException`) an `EXCEPTION_RECORD` and a
//!   `CONTEXT` are built in the task's SEH scratch page, vectored handlers are
//!   called first, then the stack is walked frame by frame: each function's
//!   `UNWIND_INFO` exception handler is invoked with the Windows x64 calling
//!   convention `(ExceptionRecord, EstablisherFrame, ContextRecord,
//!   DispatcherContext)`.
//! * `__C_specific_handler` is implemented by the kernel: it walks the
//!   `C_SCOPE_TABLE` in `HandlerData`, calls the matching scope filters in user
//!   mode and transfers to the `__except` block (`JumpTarget`) when a filter
//!   returns `EXCEPTION_EXECUTE_HANDLER`.
//!
//! Handlers run in ring 3 on a dispatcher stack inside the scratch block; the
//! return address is a stub trampoline whose `syscall` re-enters the dispatcher
//! (`SEH_STEP`) with the handler's return value in `r10`. A handler returning
//! `ExceptionContinueExecution` resumes the delivered `CONTEXT` (as the handler
//! left it); `ExceptionContinueSearch` unwinds the frame and keeps walking.
//! Unhandled exceptions fall back to killing the faulting task.

use alloc::vec::Vec;

use crate::interrupts::InterruptFrame;
use crate::task::{self, IrqLock};
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::id;
use crate::win32::unwind::{self, Ctx};

const MAX_FN_TABLES: usize = 16;
const MAX_VECTORED: usize = 32;
const MAX_FRAMES: u32 = 256;
const MAX_STATES: usize = 8;

// ---- per task scratch block ---------------------------------------------------

/// User VA of the SEH scratch blocks: one block per active dispatch slot.
const SCRATCH_BASE: u64 = 0x0000_0000_6E80_0000;
const SCRATCH_STRIDE: u64 = 0x2000;
/// Top of the dispatcher call stack (second page of the block).
const SCRATCH_STACK_TOP: u64 = 0x2000;
const OFF_RECORD: u64 = 0x000;
const OFF_CONTEXT: u64 = 0x0A0;
const OFF_DISPATCHER: u64 = 0x580;
const OFF_EXC_PTRS: u64 = 0x5E0;

const EXCEPTION_RECORD_SIZE: usize = 0x98;
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;

// ---- registries ---------------------------------------------------------------

#[derive(Clone, Copy)]
struct FnTable {
    tgid: u32,
    table: u64,
    count: u32,
    base: u64,
}

static FN_TABLES: IrqLock<[Option<FnTable>; MAX_FN_TABLES]> = IrqLock::new([None; MAX_FN_TABLES]);

#[derive(Clone, Copy)]
struct Vectored {
    tgid: u32,
    handle: u64,
    handler: u64,
}

static VECTORED: IrqLock<Vec<Vectored>> = IrqLock::new(Vec::new());
static NEXT_VEH_HANDLE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0x100);

/// Drops all SEH registrations of a process when its leader is destroyed.
pub fn purge_process(tgid: u32) {
    FN_TABLES.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(f) if f.tgid == tgid) {
                *slot = None;
            }
        }
    });
    VECTORED.with(|v| v.retain(|e| e.tgid != tgid));
    STATES.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(s) if s.tgid == tgid) {
                *slot = None;
            }
        }
    });
}

/// Counts registered function tables (for the smoke test).
pub fn function_table_count() -> usize {
    FN_TABLES.with(|t| t.iter().flatten().count())
}

/// Active dispatcher states (for the smoke test).
pub fn active_state_count() -> usize {
    STATES.with(|t| t.iter().flatten().count())
}

/// Iterates the `RtlAddFunctionTable` tables of `tgid`.
pub fn for_each_function_table(mut f: impl FnMut(u64, u32, u64)) {
    let tgid = task::current_tgid();
    FN_TABLES.with(|t| {
        for table in t.iter().flatten() {
            if table.tgid == tgid {
                f(table.table, table.count, table.base);
            }
        }
    });
}

// ---- dispatcher state ---------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    None,
    Vectored,
    Walk,
    Handler,
    Filter,
}

#[derive(Clone, Copy)]
struct SehState {
    task: u32,
    tgid: u32,
    stage: Stage,
    vector: u32,
    image_base: u64,
    image_end: u64,
    scratch: u64,
    walking: bool,
    veh_next: usize,
    frames: u32,
    walk_pc: u64,
    establisher: u64,
    handler: u64,
    handler_data: u64,
    fe_va: u64,
    scope_va: u64,
    scope_count: u32,
    scope_idx: u32,
    jump_target: u64,
    walk_ctx: Ctx,
}

impl SehState {
    fn record_va(&self) -> u64 {
        self.scratch + OFF_RECORD
    }
    fn ctx_va(&self) -> u64 {
        self.scratch + OFF_CONTEXT
    }
    fn disp_va(&self) -> u64 {
        self.scratch + OFF_DISPATCHER
    }
    fn ep_va(&self) -> u64 {
        self.scratch + OFF_EXC_PTRS
    }
}

static STATES: IrqLock<[Option<SehState>; MAX_STATES]> = IrqLock::new([None; MAX_STATES]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    /// The interrupt frame was rewritten to run user code (handler/filter).
    Redirect,
    /// The interrupt frame was rewritten to resume the (modified) context.
    Resume,
    /// Nothing caught the exception.
    Unhandled,
}

// ---- context helpers -----------------------------------------------------------

fn ctx_from_frame(frame: &InterruptFrame) -> Ctx {
    let mut c = Ctx::zero();
    c.set32(unwind::CTX_CONTEXT_FLAGS, 0x0010_000B);
    c.set16(unwind::CTX_SEG_CS, frame.cs as u16);
    c.set16(0x3A, 0x2B);
    c.set16(0x3C, 0x2B);
    c.set16(0x3E, 0x53);
    c.set16(0x40, 0x2B);
    c.set16(unwind::CTX_SEG_SS, frame.ss as u16);
    c.set32(unwind::CTX_EFLAGS, frame.rflags as u32);
    c.set64(unwind::CTX_RAX, frame.rax);
    c.set64(0x80, frame.rcx);
    c.set64(0x88, frame.rdx);
    c.set64(0x90, frame.rbx);
    c.set64(0x98, frame.rsp);
    c.set64(0xA0, frame.rbp);
    c.set64(0xA8, frame.rsi);
    c.set64(0xB0, frame.rdi);
    c.set64(0xB8, frame.r8);
    c.set64(0xC0, frame.r9);
    c.set64(0xC8, frame.r10);
    c.set64(0xD0, frame.r11);
    c.set64(0xD8, frame.r12);
    c.set64(0xE0, frame.r13);
    c.set64(0xE8, frame.r14);
    c.set64(0xF0, frame.r15);
    c.set64(unwind::CTX_RIP, frame.rip);
    c
}

fn apply_ctx(frame: &mut InterruptFrame, c: &Ctx) {
    frame.rax = c.get64(unwind::CTX_RAX);
    frame.rcx = c.get64(0x80);
    frame.rdx = c.get64(0x88);
    frame.rbx = c.get64(0x90);
    frame.rsp = c.get64(0x98);
    frame.rbp = c.get64(0xA0);
    frame.rsi = c.get64(0xA8);
    frame.rdi = c.get64(0xB0);
    frame.r8 = c.get64(0xB8);
    frame.r9 = c.get64(0xC0);
    frame.r10 = c.get64(0xC8);
    frame.r11 = c.get64(0xD0);
    frame.r12 = c.get64(0xD8);
    frame.r13 = c.get64(0xE0);
    frame.r14 = c.get64(0xE8);
    frame.r15 = c.get64(0xF0);
    frame.rip = c.get64(unwind::CTX_RIP);
    frame.rflags = (c.get32(unwind::CTX_EFLAGS) as u64) | 0x202;
}

fn read_user_u64(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    unwind::rd_u64(frame.rsp.wrapping_add(off as u64)).unwrap_or(0)
}

// ---- scratch page --------------------------------------------------------------

fn ensure_scratch(va: u64) -> bool {
    let mapped = task::with_current_space(|sp| sp.translate(va).is_some()).unwrap_or(false);
    if mapped {
        return true;
    }
    task::mmap_current(va, SCRATCH_STRIDE, task::PROT_WRITE) == va
}

/// Copies `walk_ctx` into the delivered CONTEXT and fills `EXCEPTION_POINTERS`.
fn write_delivery(st: &SehState) -> bool {
    st.walk_ctx.write(st.ctx_va())
        && api::wr_u64(st.ep_va(), st.record_va())
        && api::wr_u64(st.ep_va() + 8, st.ctx_va())
}

/// Fills `DISPATCHER_CONTEXT` for the handler call.
fn write_dispatcher(st: &SehState) -> bool {
    let d = st.disp_va();
    api::wr_u64(d, st.walk_pc)
        && api::wr_u64(d + 0x08, st.image_base)
        && api::wr_u64(d + 0x10, st.fe_va)
        && api::wr_u64(d + 0x18, st.establisher)
        && api::wr_u64(d + 0x20, 0)
        && api::wr_u64(d + 0x28, st.ctx_va())
        && api::wr_u64(d + 0x30, st.handler)
        && api::wr_u64(d + 0x38, st.handler_data)
        && api::wr_u64(d + 0x40, 0)
        && api::wr_u32(d + 0x48, 0)
        && api::wr_u32(d + 0x4C, 0)
}

/// Redirects the interrupt frame into a user-mode call (Microsoft x64):
/// `target(rcx, rdx, r8, r9)` on the dispatcher stack, returning into the SEH
/// trampoline stub.
fn deliver_call(
    st: &SehState,
    frame: &mut InterruptFrame,
    target: u64,
    rcx: u64,
    rdx: u64,
    r8: u64,
    r9: u64,
) -> bool {
    let tramp = crate::win32::stubs::seh_ret_trampoline();
    if tramp == 0 || target == 0 {
        return false;
    }
    let entry = st.scratch.wrapping_add(SCRATCH_STACK_TOP).wrapping_sub(0x88);
    if !api::wr_u64(entry, tramp) {
        return false;
    }
    frame.rip = target;
    frame.rsp = entry;
    frame.rcx = rcx;
    frame.rdx = rdx;
    frame.r8 = r8;
    frame.r9 = r9;
    frame.rax = 0;
    true
}

// ---- frame walk ----------------------------------------------------------------

struct Candidate {
    handler: u64,
    handler_data: u64,
    establisher: u64,
    fe_va: u64,
}

/// Walks the stack from `walk_pc` until a frame with an exception handler is
/// found; `walk_ctx` is left pointing at that frame's caller.
fn find_next_handler(st: &mut SehState) -> Option<Candidate> {
    loop {
        if st.frames > MAX_FRAMES {
            return None;
        }
        let in_image = st.walk_pc >= st.image_base && st.walk_pc < st.image_end;
        match unwind::lookup_function_entry(st.walk_pc, st.image_base) {
            Some((fe, base)) => {
                let out = unwind::virtual_unwind(base, st.walk_pc, fe, 1, &mut st.walk_ctx);
                if out.handler != 0 {
                    return Some(Candidate {
                        handler: out.handler,
                        handler_data: out.handler_data,
                        establisher: out.establisher,
                        fe_va: fe.va,
                    });
                }
                st.frames += 1;
                st.walk_pc = st.walk_ctx.rip();
            }
            None => {
                if !in_image {
                    return None;
                }
                unwind::virtual_unwind_leaf(&mut st.walk_ctx);
                st.frames += 1;
                st.walk_pc = st.walk_ctx.rip();
            }
        }
    }
}

/// Calls the scope filters of a `C_SCOPE_TABLE` starting at `scope_idx` until one
/// is delivered (returns true) or the table is exhausted.
fn scope_deliver(st: &mut SehState, frame: &mut InterruptFrame) -> bool {
    while st.scope_idx < st.scope_count {
        let s_va = st.scope_va.wrapping_add(4 + (st.scope_idx as u64) * 16);
        let begin = unwind::rd_u32(s_va).unwrap_or(0);
        let end = unwind::rd_u32(s_va + 4).unwrap_or(0);
        let filter_rva = unwind::rd_u32(s_va + 8).unwrap_or(0);
        let target_rva = unwind::rd_u32(s_va + 12).unwrap_or(0);
        let rva = st.walk_pc.wrapping_sub(st.image_base) as u32;
        if begin <= rva && rva < end && filter_rva != 0 {
            st.jump_target = st.image_base.wrapping_add(target_rva as u64);
            st.stage = Stage::Filter;
            let filter = st.image_base.wrapping_add(filter_rva as u64);
            if write_delivery(st) && deliver_call(st, frame, filter, st.ep_va(), 0, 0, 0) {
                return true;
            }
        }
        st.scope_idx += 1;
    }
    false
}

fn next_vectored(tgid: u32, from: usize) -> Option<(u64, usize)> {
    VECTORED.with(|v| {
        v.iter()
            .enumerate()
            .skip(from)
            .find(|(_, h)| h.tgid == tgid)
            .map(|(i, h)| (h.handler, i))
    })
}

// ---- state machine -------------------------------------------------------------

fn advance(st: &mut SehState, frame: &mut InterruptFrame) -> Next {
    match st.stage {
        Stage::None | Stage::Walk => {}
        Stage::Vectored => {
            let res = frame.r10 as u32 as i32;
            if res == -1 {
                // EXCEPTION_CONTINUE_EXECUTION
                st.walk_ctx = Ctx::read(st.ctx_va()).unwrap_or(st.walk_ctx);
                apply_ctx(frame, &st.walk_ctx);
                return Next::Resume;
            }
            // EXCEPTION_CONTINUE_SEARCH: try the next vectored handler.
        }
        Stage::Handler => {
            let disposition = frame.r10 as u32;
            if crate::win32::stubs::trace_enabled() {
                crate::serial::_print(core::format_args!(
                    "[W32]   handler {:#x} (frame {:#x}) -> disposition {}
",
                    st.handler, st.establisher, disposition
                ));
            }
            if disposition == 0 {
                // ExceptionContinueExecution: resume the delivered context.
                st.walk_ctx = Ctx::read(st.ctx_va()).unwrap_or(st.walk_ctx);
                apply_ctx(frame, &st.walk_ctx);
                return Next::Resume;
            }
            // ExceptionContinueSearch: keep walking from this frame's caller.
            st.frames += 1;
            st.walk_pc = st.walk_ctx.rip();
        }
        Stage::Filter => {
            let res = frame.r10 as u32 as i32;
            if res == 1 {
                // EXCEPTION_EXECUTE_HANDLER: RtlUnwindEx(TargetFrame, JumpTarget).
                st.walk_ctx.set_rsp(st.establisher);
                st.walk_ctx.set_rip(st.jump_target);
                st.walk_ctx.set64(unwind::CTX_RAX, 0);
                apply_ctx(frame, &st.walk_ctx);
                return Next::Resume;
            }
            if res == -1 {
                // EXCEPTION_CONTINUE_EXECUTION from a filter.
                st.walk_ctx = Ctx::read(st.ctx_va()).unwrap_or(st.walk_ctx);
                apply_ctx(frame, &st.walk_ctx);
                return Next::Resume;
            }
            // EXCEPTION_CONTINUE_SEARCH: next scope of this function.
            st.scope_idx += 1;
            if scope_deliver(st, frame) {
                return Next::Redirect;
            }
            st.frames += 1;
            st.walk_pc = st.walk_ctx.rip();
        }
    }

    loop {
        if !st.walking {
            match next_vectored(st.tgid, st.veh_next) {
                Some((handler, idx)) => {
                    st.veh_next = idx + 1;
                    st.stage = Stage::Vectored;
                    if write_delivery(st) && deliver_call(st, frame, handler, st.ep_va(), 0, 0, 0) {
                        return Next::Redirect;
                    }
                    continue;
                }
                None => st.walking = true,
            }
        }
        st.stage = Stage::Walk;
        match find_next_handler(st) {
            None => return Next::Unhandled,
            Some(c) => {
                st.establisher = c.establisher;
                st.handler = c.handler;
                st.handler_data = c.handler_data;
                st.fe_va = c.fe_va;
                st.stage = Stage::Handler;
                if write_delivery(st)
                    && write_dispatcher(st)
                    && deliver_call(
                        st,
                        frame,
                        c.handler,
                        st.record_va(),
                        c.establisher,
                        st.ctx_va(),
                        st.disp_va(),
                    )
                {
                    return Next::Redirect;
                }
                st.frames += 1;
                st.walk_pc = st.walk_ctx.rip();
            }
        }
    }
}

/// Advances the dispatch state of the calling task with the return value of the
/// user-mode routine that just returned.
fn step_task(frame: &mut InterruptFrame) -> Next {
    let tid = task::current_id();
    STATES.with(|t| {
        let Some(i) = t.iter().position(|s| matches!(s, Some(s) if s.task == tid)) else {
            return Next::Unhandled;
        };
        let mut st = t[i].take().unwrap();
        let n = advance(&mut st, frame);
        match n {
            Next::Redirect => {
                t[i] = Some(st);
                Next::Redirect
            }
            other => other,
        }
    })
}

fn active_vector(tid: u32) -> u32 {
    STATES.with(|t| {
        t.iter()
            .flatten()
            .find(|s| s.task == tid)
            .map(|s| s.vector)
            .unwrap_or(0xFFFF_FFFF)
    })
}

/// Prints the caller chain of the current Win32 call (diagnostics).
pub(crate) fn trace_callers(frame: &InterruptFrame, n: usize) {
    let mut b = [0u8; 8];
    if !api::rd_bytes(frame.rsp, &mut b) {
        return;
    }
    let ret = u64::from_le_bytes(b);
    let mut wc = ctx_from_frame(frame);
    wc.set_rip(ret);
    wc.set_rsp(frame.rsp.wrapping_add(8));
    crate::serial::_print(core::format_args!("[W32]   callers from {:#x}:
", ret));
    trace_frames(ret, &mut wc, n);
}

/// Prints up to `n` caller frames (diagnostics while tracing a task).
fn trace_frames(mut pc: u64, ctx: &mut Ctx, n: usize) {
    let base = api::image_base();
    for _ in 0..n {
        let next = match unwind::lookup_function_entry(pc, base) {
            Some((fe, b)) => {
                let out = unwind::virtual_unwind(b, pc, fe, 1, ctx);
                let _ = out;
                ctx.rip()
            }
            None => {
                unwind::virtual_unwind_leaf(ctx);
                ctx.rip()
            }
        };
        crate::serial::_print(core::format_args!("[W32]   frame {:#x} -> {:#x}
", pc, next));
        if next == 0 || next == pc {
            break;
        }
        pc = next;
    }
}

// ---- entry points --------------------------------------------------------------

/// Maps a CPU vector to an NTSTATUS exception code and parameters.
fn exception_from_vector(vector: u64, error_code: u64, cr2: u64) -> (u32, u32, [u64; 15]) {
    let mut info = [0u64; 15];
    match vector {
        0 => (0xC000_0094, 0, info), // STATUS_INTEGER_DIVIDE_BY_ZERO
        1 => (0x8000_0004, 0, info), // STATUS_SINGLE_STEP
        3 => (0x8000_0003, 0, info), // STATUS_BREAKPOINT
        4 => (0xC000_0095, 0, info), // STATUS_INTEGER_OVERFLOW
        5 => (0xC000_008C, 0, info), // STATUS_ARRAY_BOUNDS_EXCEEDED
        6 => (0xC000_001D, 0, info), // STATUS_ILLEGAL_INSTRUCTION
        7 => (0xC000_0092, 0, info), // STATUS_FLOAT_STACK_CHECK (no x87 device)
        13 => {
            info[0] = 0;
            info[1] = 0;
            (STATUS_ACCESS_VIOLATION, 2, info)
        }
        14 => {
            info[0] = if error_code & 2 != 0 {
                1
            } else if error_code & 0x10 != 0 {
                8
            } else {
                0
            };
            info[1] = cr2;
            (STATUS_ACCESS_VIOLATION, 2, info)
        }
        16 => (0xC000_0086, 0, info), // STATUS_FLOAT_INEXACT_RESULT
        17 => (0x8000_0004, 0, info), // STATUS_SINGLE_STEP (#DB alignment)
        19 => (0xC000_0090, 0, info), // STATUS_FLOAT_INVALID_OPERATION
        _ => (STATUS_ACCESS_VIOLATION, 0, info),
    }
}

fn start_dispatch(
    frame: &mut InterruptFrame,
    vector: u32,
    code: u32,
    flags: u32,
    nparams: u32,
    info: &[u64; 15],
    address: u64,
    ctx: Ctx,
) -> Option<*mut InterruptFrame> {
    let tid = task::current_id();
    let tgid = task::current_tgid();
    let image_base = api::image_base();
    if tid == 0 || image_base == 0 {
        return None;
    }
    let pdata = unwind::image_pdata(image_base)?;
    // A nested exception (a handler we called faulted) is not unwound.
    let busy = STATES.with(|t| t.iter().any(|s| matches!(s, Some(s) if s.task == tid)));
    if busy {
        return None;
    }
    let slot = STATES.with(|t| t.iter().position(|s| s.is_none()))?;
    let scratch = SCRATCH_BASE + (slot as u64) * SCRATCH_STRIDE;
    if !ensure_scratch(scratch) {
        return None;
    }

    let mut rec = [0u8; EXCEPTION_RECORD_SIZE];
    rec[0..4].copy_from_slice(&code.to_le_bytes());
    rec[4..8].copy_from_slice(&flags.to_le_bytes());
    rec[0x10..0x18].copy_from_slice(&address.to_le_bytes());
    rec[0x18..0x1C].copy_from_slice(&(nparams.min(15)).to_le_bytes());
    for (i, v) in info.iter().enumerate() {
        rec[0x20 + i * 8..0x28 + i * 8].copy_from_slice(&v.to_le_bytes());
    }
    if !api::wr_bytes(scratch + OFF_RECORD, &rec) || !ctx.write(scratch + OFF_CONTEXT) {
        return None;
    }

    let st = SehState {
        task: tid,
        tgid,
        stage: Stage::None,
        vector,
        image_base,
        image_end: pdata.image_end,
        scratch,
        walking: false,
        veh_next: 0,
        frames: 0,
        walk_pc: ctx.rip(),
        establisher: 0,
        handler: 0,
        handler_data: 0,
        fe_va: 0,
        scope_va: 0,
        scope_count: 0,
        scope_idx: 0,
        jump_target: 0,
        walk_ctx: ctx,
    };
    STATES.with(|t| t[slot] = Some(st));

    match step_task(frame) {
        Next::Redirect | Next::Resume => Some(frame as *mut InterruptFrame),
        Next::Unhandled => None,
    }
}

/// Entry from `task::on_user_exception`: dispatches a ring-3 fault. Returns the
/// frame to resume when a handler caught it, `None` when it is unhandled.
pub fn dispatch_fault(frame: &mut InterruptFrame, vector: u64) -> Option<*mut InterruptFrame> {
    let cr2: u64 = if vector == 14 {
        let v: u64;
        unsafe {
            core::arch::asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        v
    } else {
        0
    };
    let (code, nparams, info) = exception_from_vector(vector, frame.error_code, cr2);
    let ctx = ctx_from_frame(frame);
    start_dispatch(
        frame,
        vector as u32,
        code,
        0,
        nparams,
        &info,
        frame.rip,
        ctx,
    )
}

/// Dispatches a software exception raised by `RaiseException`.
fn raise_exception(
    frame: &mut InterruptFrame,
    code: u32,
    flags: u32,
    nargs: u32,
    args_ptr: u64,
) -> Option<*mut InterruptFrame> {
    // The caller context: the return address of the `RaiseException` call sits at
    // the top of the syscall frame's stack.
    let ret = unwind::rd_u64(frame.rsp)?;
    crate::serial::_print(core::format_args!(
        "[W32] RaiseException code={:#x} flags={:#x} nargs={} ret={:#x} args0={:#x} args1={:#x}\n",
        code,
        flags,
        nargs,
        ret,
        if args_ptr != 0 { unwind::rd_u64(args_ptr).unwrap_or(0) } else { 0 },
        if args_ptr != 0 { unwind::rd_u64(args_ptr + 8).unwrap_or(0) } else { 0 },
    ));
    if crate::win32::stubs::trace_enabled() {
        let mut wc = ctx_from_frame(frame);
        wc.set_rip(ret);
        wc.set_rsp(frame.rsp.wrapping_add(8));
        trace_frames(ret, &mut wc, 8);
    }
    let mut ctx = ctx_from_frame(frame);
    ctx.set_rip(ret);
    ctx.set_rsp(frame.rsp.wrapping_add(8));
    let mut info = [0u64; 15];
    let n = nargs.min(15);
    for i in 0..n as usize {
        info[i] = unwind::rd_u64(args_ptr.wrapping_add((i * 8) as u64)).unwrap_or(0);
    }
    start_dispatch(frame, 0xFFFF_FFFF, code, flags, n, &info, ret, ctx)
}

// ---- stubs ---------------------------------------------------------------------

/// `RtlCaptureContext(pcontext)`: fills an AMD64 `CONTEXT` (1232 bytes) from the
/// syscall frame. Caller-saved registers clobbered by the syscall gate are zero.
fn capture_context(frame: &InterruptFrame) -> u64 {
    let ctx = frame.r10;
    if ctx == 0 {
        return 0;
    }
    let mut buf = [0u8; 0x4D0];
    let put64 = |buf: &mut [u8], off: usize, v: u64| {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };
    let put32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let put16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    put32(&mut buf, 0x30, 0x0010_000B); // ContextFlags = CONTEXT_FULL
    put16(&mut buf, 0x38, 0x33); // SegCs
    put16(&mut buf, 0x3A, 0x2B); // SegDs
    put16(&mut buf, 0x3C, 0x2B); // SegEs
    put16(&mut buf, 0x3E, 0x53); // SegFs
    put16(&mut buf, 0x40, 0x2B); // SegGs
    put16(&mut buf, 0x42, 0x2B); // SegSs
    put32(&mut buf, 0x44, frame.rflags as u32);
    // The return address of the RtlCaptureContext call sits at the top of the
    // caller's stack; the captured RIP/RSP point just after the call.
    let rip = unwind::rd_u64(frame.rsp).unwrap_or(0);
    put64(&mut buf, 0x78, frame.rax);
    put64(&mut buf, 0x80, 0);
    put64(&mut buf, 0x88, frame.rdx);
    put64(&mut buf, 0x90, frame.rbx);
    put64(&mut buf, 0x98, frame.rsp.wrapping_add(8));
    put64(&mut buf, 0xA0, frame.rbp);
    put64(&mut buf, 0xA8, frame.rsi);
    put64(&mut buf, 0xB0, frame.rdi);
    put64(&mut buf, 0xB8, frame.r8);
    put64(&mut buf, 0xC0, frame.r9);
    put64(&mut buf, 0xC8, 0);
    put64(&mut buf, 0xD0, 0);
    put64(&mut buf, 0xD8, frame.r12);
    put64(&mut buf, 0xE0, frame.r13);
    put64(&mut buf, 0xE8, frame.r14);
    put64(&mut buf, 0xF0, frame.r15);
    put64(&mut buf, 0xF8, rip);
    let _ = api::wr_bytes(ctx, &buf);
    0
}

fn stub_lookup_function_entry(frame: &mut InterruptFrame) -> u64 {
    let control_pc = frame.r10;
    let image_base_out = frame.rdx;
    match unwind::lookup_function_entry(control_pc, api::image_base()) {
        Some((fe, base)) => {
            if image_base_out != 0 {
                let _ = api::wr_u64(image_base_out, base);
            }
            fe.va
        }
        None => {
            if image_base_out != 0 {
                let _ = api::wr_u64(image_base_out, 0);
            }
            0
        }
    }
}

fn stub_virtual_unwind(frame: &mut InterruptFrame) -> u64 {
    let handler_type = frame.r10 as u32;
    let image_base = frame.rdx;
    let control_pc = frame.r8;
    let function_entry = frame.r9;
    let ctx_va = read_user_u64(frame, 5);
    let handler_data_out = read_user_u64(frame, 6);
    let establisher_out = read_user_u64(frame, 7);
    if ctx_va == 0 {
        return 0;
    }
    let Some(mut ctx) = Ctx::read(ctx_va) else {
        return 0;
    };
    if function_entry == 0 {
        unwind::virtual_unwind_leaf(&mut ctx);
        ctx.write(ctx_va);
        return 0;
    }
    let Some(fe) = unwind::read_fn_entry(function_entry) else {
        return 0;
    };
    let out = unwind::virtual_unwind(image_base, control_pc, fe, handler_type, &mut ctx);
    let _ = ctx.write(ctx_va);
    if handler_data_out != 0 {
        let _ = api::wr_u64(handler_data_out, out.handler_data);
    }
    if establisher_out != 0 {
        let _ = api::wr_u64(establisher_out, out.establisher);
    }
    out.handler
}

fn stub_unwind_ex(frame: &mut InterruptFrame) -> Option<Win32Action> {
    let target_frame = frame.r10;
    let target_ip = frame.rdx;
    let return_value = frame.r9;
    let ctx_va = read_user_u64(frame, 5);
    if crate::win32::stubs::trace_enabled() {
        crate::serial::_print(core::format_args!(
            "[W32]   RtlUnwindEx target_frame={:#x} target_ip={:#x} r9={:#x} ctx={:#x}
",
            target_frame, target_ip, return_value, ctx_va
        ));
    }
    let tid = task::current_id();
    let saved_ctx = STATES.with(|t| {
        let pos = t.iter().position(|s| matches!(s, Some(s) if s.task == tid));
        match pos {
            Some(i) => {
                let c = t[i].as_ref().map(|s| s.walk_ctx);
                t[i] = None;
                c
            }
            None => None,
        }
    });
    if target_frame == 0 || target_ip == 0 {
        return None;
    }
    let mut ctx = if ctx_va != 0 {
        Ctx::read(ctx_va).unwrap_or_else(|| ctx_from_frame(frame))
    } else {
        saved_ctx.unwrap_or_else(|| ctx_from_frame(frame))
    };
    ctx.set_rip(target_ip);
    ctx.set_rsp(target_frame);
    ctx.set64(unwind::CTX_RAX, return_value);
    apply_ctx(frame, &ctx);
    Some(Win32Action::Redirect)
}

/// `__C_specific_handler` (kernel implementation): walks the `C_SCOPE_TABLE` in
/// `DispatcherContext->HandlerData`, matching the frame's control PC against
/// each scope's `[BeginAddress, EndAddress)` range, and calls the scope filter.
fn c_specific_handler(frame: &mut InterruptFrame) -> Win32Action {
    let establisher = frame.rdx;
    let dispatcher = frame.r9;
    if dispatcher == 0 {
        return Win32Action::Value(1);
    }
    let handler_data = unwind::rd_u64(dispatcher + 0x38).unwrap_or(0);
    let scope_index = unwind::rd_u32(dispatcher + 0x48).unwrap_or(0);
    if handler_data == 0 {
        return Win32Action::Value(1);
    }
    let count = unwind::rd_u32(handler_data).unwrap_or(0);
    let tid = task::current_id();
    let mut redirect = false;
    STATES.with(|t| {
        let Some(st) = t.iter_mut().flatten().find(|s| s.task == tid) else {
            return;
        };
        st.scope_va = handler_data;
        st.scope_count = count;
        st.scope_idx = scope_index;
        st.establisher = establisher;
        redirect = scope_deliver(st, frame);
    });
    if redirect {
        Win32Action::Redirect
    } else {
        Win32Action::Value(1)
    }
}

pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Option<Win32Action> {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let ret: u64 = match stub_id {
        id::RTL_CAPTURE_CONTEXT => capture_context(frame),
        id::RTL_LOOKUP_FUNCTION_ENTRY => stub_lookup_function_entry(frame),
        id::RTL_VIRTUAL_UNWIND => stub_virtual_unwind(frame),
        id::RTL_ADD_FUNCTION_TABLE => {
            let tgid = task::current_tgid();
            let count = a1 as u32;
            let base = a2;
            let ok = FN_TABLES.with(|t| {
                if let Some(slot) =
                    t.iter_mut().find(|s| matches!(s, Some(f) if f.tgid == tgid && f.table == a0))
                {
                    *slot = Some(FnTable { tgid, table: a0, count, base });
                    return true;
                }
                match t.iter().position(|s| s.is_none()) {
                    Some(slot) => {
                        t[slot] = Some(FnTable { tgid, table: a0, count, base });
                        true
                    }
                    None => false,
                }
            });
            ok as u64
        }
        id::RTL_DELETE_FUNCTION_TABLE => {
            let tgid = task::current_tgid();
            let ok = FN_TABLES.with(|t| {
                let mut found = false;
                for slot in t.iter_mut() {
                    if matches!(slot, Some(f) if f.tgid == tgid && f.table == a0) {
                        *slot = None;
                        found = true;
                    }
                }
                found
            });
            ok as u64
        }
        id::RTL_UNWIND_EX => return stub_unwind_ex(frame),
        id::RTL_PC_TO_FILE_HEADER => {
            let base = api::image_base();
            if a1 != 0 {
                let _ = api::wr_u64(a1, base);
            }
            base
        }
        id::ADD_VECTORED_EXCEPTION_HANDLER => {
            let tgid = task::current_tgid();
            let handler = a1;
            if handler == 0 {
                return Some(Win32Action::Value(0));
            }
            let handle = NEXT_VEH_HANDLE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let item = Vectored { tgid, handle, handler };
            let added = VECTORED.with(|v| {
                if v.len() >= MAX_VECTORED {
                    return false;
                }
                if a0 != 0 {
                    let pos = v.iter().position(|e| e.tgid == tgid).unwrap_or(v.len());
                    v.insert(pos, item);
                } else {
                    v.push(item);
                }
                true
            });
            if added { handle } else { 0 }
        }
        id::REMOVE_VECTORED_EXCEPTION_HANDLER => {
            let tgid = task::current_tgid();
            VECTORED.with(|v| {
                let found = v
                    .iter()
                    .position(|e| e.tgid == tgid && e.handle == a0);
                match found {
                    Some(i) => {
                        v.remove(i);
                        true
                    }
                    None => false,
                }
            }) as u64
        }
        id::RAISE_EXCEPTION => {
            let code = a0 as u32;
            let flags = a1 as u32;
            let nargs = a2 as u32;
            match raise_exception(frame, code, flags, nargs, a3) {
                Some(_) => return Some(Win32Action::Redirect),
                None => {
                    let next = task::terminate_user_exception(frame, 0xFFFF_FFFF);
                    return Some(Win32Action::Switch(next));
                }
            }
        }
        id::RAISE_FAIL_FAST_EXCEPTION => {
            let (code, flags) = if a0 != 0 {
                (
                    unwind::rd_u32(a0).unwrap_or(0xC000_0409),
                    unwind::rd_u32(a0.wrapping_add(4)).unwrap_or(2),
                )
            } else {
                (0xC000_0409, 2)
            };
            match raise_exception(frame, code, flags, 0, 0) {
                Some(_) => return Some(Win32Action::Redirect),
                None => {
                    let next = task::terminate_user_exception(frame, 0xFFFF_FFFF);
                    return Some(Win32Action::Switch(next));
                }
            }
        }
        id::C_SPECIFIC_HANDLER => return Some(c_specific_handler(frame)),
        id::SEH_STEP => {
            let tid = task::current_id();
            let vector = active_vector(tid);
            return Some(match step_task(frame) {
                Next::Redirect | Next::Resume => Win32Action::Redirect,
                Next::Unhandled => {
                    Win32Action::Switch(task::terminate_user_exception(frame, vector as u64))
                }
            });
        }
        _ => return None,
    };
    Some(Win32Action::Value(ret))
}
