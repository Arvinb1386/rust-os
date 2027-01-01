//! `kernel32.dll` thread, TLS/FLS and synchronization APIs.
//!
//! Threads run as ring-3 tasks sharing the creating process's address space
//! (`task::spawn_thread`); handles of type `Thread`/`Event` live in the process
//! handle table (`crate::win32::fs`). Waits, critical sections and condition
//! variables block the calling task through `task::wait_current` / `task::cs_enter`
//! / `task::cv_sleep`, which park the task until a waiter re-evaluation wakes it.

use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use crate::interrupts::InterruptFrame;
use crate::task::{self, WaitOutcome, WaitTarget};
use crate::win32::api::{self, Win32Action};
use crate::win32::fs::{self, WinHandle};
use crate::win32::stubs::id;

const PSEUDO_PROCESS_HANDLE: u64 = u64::MAX;
const PSEUDO_THREAD_HANDLE: u64 = u64::MAX - 1;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_PARAMETER: u32 = 87;
const CREATE_SUSPENDED: u32 = 0x4;
const WAIT_FAILED: u64 = 0xFFFF_FFFF;
const TLS_OUT_OF_INDEXES: u64 = 0xFFFF_FFFF;

fn finish(outcome: WaitOutcome) -> Win32Action {
    match outcome {
        WaitOutcome::Value(v) => Win32Action::Value(v),
        WaitOutcome::Frame(f) => Win32Action::Switch(f),
    }
}

fn stack_arg(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    let mut b = [0u8; 8];
    if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    }
}

fn rd_u64(addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    if api::rd_bytes(addr, &mut b) {
        Some(u64::from_le_bytes(b))
    } else {
        None
    }
}

/// Resolves a thread handle (real or pseudo) to a thread id of the calling process.
fn thread_id_for_handle(h: u64) -> Option<u32> {
    if h == PSEUDO_THREAD_HANDLE {
        let cur = task::current_id();
        return if cur != 0 { Some(cur) } else { None };
    }
    fs::with_handle(h, |w| match w {
        WinHandle::Thread(tid) => Some(*tid),
        _ => None,
    })
    .flatten()
}

/// Maps a waitable handle to a kernel wait target.
fn wait_target_for_handle(h: u64) -> Option<WaitTarget> {
    if h == PSEUDO_PROCESS_HANDLE {
        return Some(WaitTarget::Process(task::current_tgid()));
    }
    if h == PSEUDO_THREAD_HANDLE {
        // The calling thread never signals itself while it waits.
        return Some(WaitTarget::Process(u32::MAX - 1));
    }
    fs::with_handle(h, |w| match w {
        WinHandle::Thread(tid) => Some(WaitTarget::Thread(*tid)),
        WinHandle::Event(id) => Some(WaitTarget::Event(*id)),
        _ => None,
    })
    .flatten()
}

// --- TLS helpers ------------------------------------------------------------

fn peb_get_bits(off: usize) -> u64 {
    task::with_current_space(|sp| {
        crate::win_abi::read_space_u64(sp, crate::win_abi::PEB_ADDR + off as u64)
    })
    .flatten()
    .unwrap_or(0)
}

fn peb_set_bits(off: usize, bits: u64) -> bool {
    task::with_current_space(|sp| {
        crate::win_abi::write_space_u64(sp, crate::win_abi::PEB_ADDR + off as u64, bits)
    })
    .unwrap_or(false)
}

fn teb_read_slot(off: usize, index: u64) -> Option<u64> {
    if index >= 64 {
        return None;
    }
    let teb = task::current_teb();
    if teb == 0 {
        return None;
    }
    task::with_current_space(|sp| {
        crate::win_abi::read_space_u64(sp, teb + off as u64 + index * 8)
    })
    .flatten()
}

fn teb_write_slot(off: usize, index: u64, value: u64) -> bool {
    if index >= 64 {
        return false;
    }
    let teb = task::current_teb();
    if teb == 0 {
        return false;
    }
    task::with_current_space(|sp| {
        crate::win_abi::write_space_u64(sp, teb + off as u64 + index * 8, value)
    })
    .unwrap_or(false)
}

fn index_alloc(bits_off: usize) -> u64 {
    let bits = peb_get_bits(bits_off);
    let Some(slot) = (0..64u64).find(|b| bits & (1u64 << b) == 0) else {
        return TLS_OUT_OF_INDEXES;
    };
    if peb_set_bits(bits_off, bits | (1u64 << slot)) {
        slot
    } else {
        TLS_OUT_OF_INDEXES
    }
}

fn index_free(bits_off: usize, index: u64) -> bool {
    if index >= 64 {
        return false;
    }
    let bits = peb_get_bits(bits_off);
    if bits & (1u64 << index) == 0 {
        return false;
    }
    peb_set_bits(bits_off, bits & !(1u64 << index))
}

// --- atomic helpers (real locked ops on the user page via the HHDM) ----------

fn with_atomic32<R>(addr: u64, f: impl FnOnce(&AtomicU32) -> R) -> Option<R> {
    let phys = task::with_current_space(|sp| sp.translate(addr).map(|t| t.phys)).flatten()?;
    let hhdm = crate::memory::hhdm_offset();
    let p = (hhdm + phys) as *const AtomicU32;
    Some(f(unsafe { &*p }))
}

fn with_atomic64<R>(addr: u64, f: impl FnOnce(&AtomicI64) -> R) -> Option<R> {
    let phys = task::with_current_space(|sp| sp.translate(addr).map(|t| t.phys)).flatten()?;
    let hhdm = crate::memory::hhdm_offset();
    let p = (hhdm + phys) as *const AtomicI64;
    Some(f(unsafe { &*p }))
}

/// Handles the thread/TLS/sync/SEH stub ids. Returns `None` for ids owned by
/// other modules.
pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Option<Win32Action> {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let action = match stub_id {
        id::CREATE_THREAD => {
            // CreateThread(lpThreadAttributes, dwStackSize, lpStartAddress,
            // lpParameter, dwCreationFlags, lpThreadId): args 3/4 are r8/r9.
            let start = a2;
            let param = a3;
            let flags = stack_arg(frame, 5) as u32;
            let tid_ptr = stack_arg(frame, 6);
            match task::spawn_thread(start, param, a2, flags & CREATE_SUSPENDED != 0) {
                Ok(tid) => {
                    if tid_ptr != 0 {
                        let _ = api::wr_u32(tid_ptr, tid);
                    }
                    match fs::insert_handle(WinHandle::Thread(tid)) {
                        Some(h) => Win32Action::Value(h),
                        None => {
                            api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                            Win32Action::Value(0)
                        }
                    }
                }
                Err(_) => {
                    api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    Win32Action::Value(0)
                }
            }
        }
        id::EXIT_THREAD => Win32Action::ExitThread(a0 as u32 as i32 as i64),
        id::GET_EXIT_CODE_THREAD => {
            let Some(tid) = thread_id_for_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(0));
            };
            match task::thread_exit_code(tid) {
                Some(code) => {
                    if api::wr_u32(a1, code) { Win32Action::Value(1) } else {
                        api::set_last_error(ERROR_INVALID_PARAMETER);
                        Win32Action::Value(0)
                    }
                }
                None => {
                    api::set_last_error(ERROR_INVALID_HANDLE);
                    Win32Action::Value(0)
                }
            }
        }
        id::TERMINATE_THREAD => {
            let Some(tid) = thread_id_for_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(0));
            };
            if tid == task::current_id() {
                Win32Action::ExitThread(a1 as u32 as i32 as i64)
            } else if task::terminate_thread(tid, a1 as u32 as i32 as i64) {
                Win32Action::Value(1)
            } else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                Win32Action::Value(0)
            }
        }
        id::SUSPEND_THREAD => {
            let Some(tid) = thread_id_for_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(0xFFFF_FFFF));
            };
            if task::suspend_thread(tid) {
                Win32Action::Value(0)
            } else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                Win32Action::Value(0xFFFF_FFFF)
            }
        }
        id::RESUME_THREAD => {
            let Some(tid) = thread_id_for_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(0xFFFF_FFFF));
            };
            match task::resume_thread(tid) {
                Some(prev) => Win32Action::Value(prev as u64),
                None => {
                    api::set_last_error(ERROR_INVALID_HANDLE);
                    Win32Action::Value(0xFFFF_FFFF)
                }
            }
        }
        id::WAIT_FOR_SINGLE_OBJECT => {
            let Some(target) = wait_target_for_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(WAIT_FAILED));
            };
            finish(task::win_wait_current(&[target], false, a1 as u32, frame))
        }
        id::WAIT_FOR_MULTIPLE_OBJECTS => {
            let count = (a0 as u32).min(4) as usize;
            if count == 0 {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Some(Win32Action::Value(WAIT_FAILED));
            }
            let mut targets = [WaitTarget::Process(0); 4];
            for (i, slot) in targets.iter_mut().enumerate().take(count) {
                let Some(h) = rd_u64(a1 + (i as u64) * 8) else {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    return Some(Win32Action::Value(WAIT_FAILED));
                };
                let Some(t) = wait_target_for_handle(h) else {
                    api::set_last_error(ERROR_INVALID_HANDLE);
                    return Some(Win32Action::Value(WAIT_FAILED));
                };
                *slot = t;
            }
            finish(task::win_wait_current(&targets[..count], a2 != 0, a3 as u32, frame))
        }
        id::SWITCH_TO_THREAD => {
            let next = task::yield_current(frame);
            Win32Action::Switch(next)
        }
        id::GET_THREAD_CONTEXT => {
            let Some(_tid) = thread_id_for_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(0));
            };
            // Minimal CONTEXT: zero the record and set ContextFlags = CONTEXT_FULL.
            let mut zero = [0u8; 64];
            let ok = api::wr_bytes(a1, &zero) && api::wr_bytes(a1 + 64, &zero);
            let _ = &mut zero;
            if ok {
                let _ = api::wr_u32(a1 + 0x30, 0x0010_000B);
                Win32Action::Value(1)
            } else {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                Win32Action::Value(0)
            }
        }
        // --- TLS / FLS ---
        id::TLS_ALLOC => Win32Action::Value(index_alloc(crate::win_abi::PEB_OFF_TLS_BITS)),
        id::TLS_FREE => Win32Action::Value(index_free(crate::win_abi::PEB_OFF_TLS_BITS, a0) as u64),
        id::TLS_GET_VALUE => {
            if a0 >= 64 {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Some(Win32Action::Value(0));
            }
            Win32Action::Value(teb_read_slot(crate::win_abi::TEB_OFF_TLS_SLOTS, a0).unwrap_or(0))
        }
        id::TLS_SET_VALUE => {
            if a0 >= 64 {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Some(Win32Action::Value(0));
            }
            Win32Action::Value(teb_write_slot(crate::win_abi::TEB_OFF_TLS_SLOTS, a0, a1) as u64)
        }
        id::FLS_ALLOC => Win32Action::Value(index_alloc(crate::win_abi::PEB_OFF_FLS_BITS)),
        id::FLS_FREE => Win32Action::Value(index_free(crate::win_abi::PEB_OFF_FLS_BITS, a0) as u64),
        id::FLS_GET_VALUE => {
            if a0 >= 64 {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Some(Win32Action::Value(0));
            }
            Win32Action::Value(teb_read_slot(crate::win_abi::TEB_OFF_FLS_SLOTS, a0).unwrap_or(0))
        }
        id::FLS_SET_VALUE => {
            if a0 >= 64 {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Some(Win32Action::Value(0));
            }
            Win32Action::Value(teb_write_slot(crate::win_abi::TEB_OFF_FLS_SLOTS, a0, a1) as u64)
        }
        // --- critical sections / events / condition variables ---
        id::INITIALIZE_CRITICAL_SECTION => {
            task::cs_init(a0);
            Win32Action::Value(0)
        }
        id::INITIALIZE_CRITICAL_SECTION_AND_SPIN_COUNT
        | id::INITIALIZE_CRITICAL_SECTION_EX => {
            Win32Action::Value(task::cs_init(a0) as u64)
        }
        id::ENTER_CRITICAL_SECTION => finish(task::cs_enter(a0, frame)),
        id::TRY_ENTER_CRITICAL_SECTION => Win32Action::Value(task::cs_try_enter(a0) as u64),
        id::LEAVE_CRITICAL_SECTION => Win32Action::Value(task::cs_leave(a0) as u64),
        id::DELETE_CRITICAL_SECTION => {
            task::cs_delete(a0);
            Win32Action::Value(0)
        }
        id::CREATE_EVENT_A | id::CREATE_EVENT_W => {
            match task::event_create(a1 != 0, a2 != 0) {
                Some(eid) => match fs::insert_handle(WinHandle::Event(eid)) {
                    Some(h) => Win32Action::Value(h),
                    None => {
                        task::event_destroy(eid);
                        api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        Win32Action::Value(0)
                    }
                },
                None => {
                    api::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    Win32Action::Value(0)
                }
            }
        }
        id::SET_EVENT | id::RESET_EVENT => {
            let signaled = stub_id == id::SET_EVENT;
            let Some(eid) = fs::with_handle(a0, |w| match w {
                WinHandle::Event(id) => Some(*id),
                _ => None,
            })
            .flatten() else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(0));
            };
            task::event_set(eid, signaled);
            Win32Action::Value(1)
        }
        id::INITIALIZE_CONDITION_VARIABLE => {
            let _ = api::wr_bytes(a0, &[0u8; 8]);
            Win32Action::Value(0)
        }
        id::SLEEP_CONDITION_VARIABLE_CS => {
            finish(task::cv_sleep(a0, a1, a2 as u32, frame))
        }
        id::WAKE_CONDITION_VARIABLE => {
            task::cv_wake(a0, false);
            Win32Action::Value(0)
        }
        id::WAKE_ALL_CONDITION_VARIABLE => {
            task::cv_wake(a0, true);
            Win32Action::Value(0)
        }
        // --- interlocked ---
        id::INTERLOCKED_INCREMENT => Win32Action::Value(
            with_atomic32(a0, |a| a.fetch_add(1, Ordering::SeqCst).wrapping_add(1) as i32 as i64 as u64)
                .unwrap_or(0),
        ),
        id::INTERLOCKED_DECREMENT => Win32Action::Value(
            with_atomic32(a0, |a| a.fetch_sub(1, Ordering::SeqCst).wrapping_sub(1) as i32 as i64 as u64)
                .unwrap_or(0),
        ),
        id::INTERLOCKED_EXCHANGE => {
            Win32Action::Value(with_atomic32(a0, |a| a.swap(a1 as u32, Ordering::SeqCst) as u64).unwrap_or(0))
        }
        id::INTERLOCKED_COMPARE_EXCHANGE => Win32Action::Value(
            with_atomic32(a0, |a| {
                a.compare_exchange(a2 as u32, a1 as u32, Ordering::SeqCst, Ordering::SeqCst)
                    .unwrap_or_else(|e| e) as u64
            })
            .unwrap_or(0),
        ),
        id::INTERLOCKED_EXCHANGE_ADD => {
            Win32Action::Value(with_atomic32(a0, |a| a.fetch_add(a1 as u32, Ordering::SeqCst) as i32 as i64 as u64).unwrap_or(0))
        }
        id::INTERLOCKED_INCREMENT64 => Win32Action::Value(
            with_atomic64(a0, |a| a.fetch_add(1, Ordering::SeqCst).wrapping_add(1) as u64).unwrap_or(0),
        ),
        id::INTERLOCKED_DECREMENT64 => Win32Action::Value(
            with_atomic64(a0, |a| a.fetch_sub(1, Ordering::SeqCst).wrapping_sub(1) as u64).unwrap_or(0),
        ),
        id::INTERLOCKED_EXCHANGE64 => {
            Win32Action::Value(with_atomic64(a0, |a| a.swap(a1 as i64, Ordering::SeqCst) as u64).unwrap_or(0))
        }
        id::INTERLOCKED_COMPARE_EXCHANGE64 => Win32Action::Value(
            with_atomic64(a0, |a| {
                a.compare_exchange(a2 as i64, a1 as i64, Ordering::SeqCst, Ordering::SeqCst)
                    .unwrap_or_else(|e| e) as u64
            })
            .unwrap_or(0),
        ),
        id::GET_EXIT_CODE_PROCESS => {
            if a0 != PSEUDO_PROCESS_HANDLE {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Some(Win32Action::Value(0));
            }
            if api::wr_u32(a1, task::STILL_ACTIVE) { Win32Action::Value(1) } else {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                Win32Action::Value(0)
            }
        }
        _ => return None,
    };
    Some(action)
}
