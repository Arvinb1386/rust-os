//! Structured exception handling (SEH) shims: the x64 ABI entry points a modern
//! Windows exe imports and touches at startup.
//!
//! This is a minimal, non-unwinding implementation: `RtlLookupFunctionEntry`
//! reports no runtime function (leaf frame), `RtlVirtualUnwind`/`RtlUnwindEx`
//! return without rewriting the context, `RtlAddFunctionTable` /
//! `RtlDeleteFunctionTable` register ranges in a small kernel table, and
//! vectored exception handlers are remembered per process. Real exceptions are
//! still fatal: the ring-3 fault path terminates the whole process (never hangs
//! the kernel).

use crate::interrupts::InterruptFrame;
use crate::task::{self, IrqLock};
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::id;

const MAX_FN_TABLES: usize = 16;
const MAX_VECTORED: usize = 8;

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
    first: bool,
}

static VECTORED: IrqLock<[Option<Vectored>; MAX_VECTORED]> = IrqLock::new([None; MAX_VECTORED]);

/// Drops all SEH registrations of a process when its leader is destroyed.
pub fn purge_process(tgid: u32) {
    FN_TABLES.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(f) if f.tgid == tgid) {
                *slot = None;
            }
        }
    });
    VECTORED.with(|t| {
        for slot in t.iter_mut() {
            if matches!(slot, Some(v) if v.tgid == tgid) {
                *slot = None;
            }
        }
    });
}

/// Counts registered function tables (for the smoke test).
pub fn function_table_count() -> usize {
    FN_TABLES.with(|t| t.iter().flatten().count())
}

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
    let mut ret = [0u8; 8];
    let rip = if api::rd_bytes(frame.rsp, &mut ret) {
        u64::from_le_bytes(ret)
    } else {
        0
    };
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
    if api::wr_bytes(ctx, &buf) { 0 } else { 0 }
}

pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Option<Win32Action> {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let ret: u64 = match stub_id {
        id::RTL_CAPTURE_CONTEXT => capture_context(frame),
        id::RTL_LOOKUP_FUNCTION_ENTRY => {
            // No RUNTIME_FUNCTION table for user images: report a leaf frame.
            if a1 != 0 {
                let _ = api::wr_u64(a1, 0);
            }
            0
        }
        id::RTL_VIRTUAL_UNWIND => {
            // handlerType, imageBase, controlPc, functionEntry, contextRecord,
            // handlerData, establisherFrame, contextPointers -> no handler.
            let _ = (a0, a1, a2, a3);
            0
        }
        id::RTL_ADD_FUNCTION_TABLE => {
            let tgid = task::current_tgid();
            let count = a1 as u32;
            let base = a2;
            let ok = FN_TABLES.with(|t| {
                if let Some(slot) = t.iter_mut().find(|s| matches!(s, Some(f) if f.tgid == tgid && f.table == a0)) {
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
        id::RTL_UNWIND_EX => 0,
        id::RTL_PC_TO_FILE_HEADER => {
            let base = task::with_current_space(|sp| {
                crate::win_abi::read_space_u64(
                    sp,
                    crate::win_abi::PEB_ADDR + crate::win_abi::PEB_OFF_IMAGE_BASE as u64,
                )
            })
            .flatten()
            .unwrap_or(0);
            if a1 != 0 {
                let _ = api::wr_u64(a1, base);
            }
            base
        }
        id::ADD_VECTORED_EXCEPTION_HANDLER => {
            let tgid = task::current_tgid();
            VECTORED.with(|t| {
                match t.iter().position(|s| s.is_none()) {
                    Some(slot) => {
                        let handle = 0x100 + slot as u64;
                        t[slot] = Some(Vectored { tgid, handle, handler: a1, first: a0 != 0 });
                        handle
                    }
                    None => 0,
                }
            })
        }
        id::REMOVE_VECTORED_EXCEPTION_HANDLER => {
            let tgid = task::current_tgid();
            VECTORED.with(|t| {
                let mut found = false;
                for slot in t.iter_mut() {
                    if matches!(slot, Some(v) if v.tgid == tgid && v.handle == a0) {
                        *slot = None;
                        found = true;
                    }
                }
                found as u64
            })
        }
        _ => return None,
    };
    Some(Win32Action::Value(ret))
}
