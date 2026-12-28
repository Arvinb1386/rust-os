//! System call layer: the `syscall` instruction entry trampoline and kernel handlers.
//!
//! ABI (registers, modelled after Linux x86_64):
//!   rax = syscall number; rdi, rsi, rdx = arguments; return value in rax.
//!   rcx and r11 are clobbered by `syscall` (they carry user RIP/RFLAGS).
//!
//! Syscalls:
//!   1  write(fd, buf, len)  -> bytes written (fd 1/2 -> COM1 serial + capture buffer)
//!   2  exit(code)           -> terminates the calling task (does not return)
//!   3  yield()              -> gives the rest of the time slice to the next task
//!   4  getpid()             -> task id
//!   5  getticks()           -> timer ticks since boot

use core::arch::global_asm;

use crate::gdt::{USER_CODE_SELECTOR, USER_DATA_SELECTOR};
use crate::interrupts::ticks;
use crate::serial;
use crate::task;

pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_GETPID: u64 = 4;
pub const SYS_GETTICKS: u64 = 5;

/// User RSP captured at `syscall` entry (single CPU, interrupts are off until it is saved).
#[unsafe(no_mangle)]
static mut SYSCALL_USER_RSP: u64 = 0;
/// Kernel stack top of the running task, loaded immediately after the entry.
#[unsafe(no_mangle)]
static mut SYSCALL_KERNEL_RSP: u64 = 0;

/// Points the next `syscall` entry at `top` (top of the current task's kernel stack).
pub fn set_kernel_rsp(top: u64) {
    unsafe {
        SYSCALL_KERNEL_RSP = top;
    }
}

// Builds a full InterruptFrame on the kernel stack so the syscall goes through the
// same dispatcher / task-switch path as hardware interrupts, then returns with iretq.
global_asm!(
    ".text",
    ".global syscall_entry",
    "syscall_entry:",
    // rcx = user RIP, r11 = user RFLAGS, rsp = user RSP, IF = 0 (SFMASK).
    "    mov qword ptr [rip + SYSCALL_USER_RSP], rsp",
    "    mov rsp, qword ptr [rip + SYSCALL_KERNEL_RSP]",
    // ss, rsp, rflags, cs, rip, error_code, vector
    "    push {ss}",
    "    push qword ptr [rip + SYSCALL_USER_RSP]",
    "    push r11",
    "    push {cs}",
    "    push rcx",
    "    push 0",
    "    push {vector}",
    // rax, rcx, rdx, rbx, rbp, rsi, rdi, r8..r15 (same layout as isr_common_stub)
    "    push rax",
    "    push rcx",
    "    push rdx",
    "    push rbx",
    "    push rbp",
    "    push rsi",
    "    push rdi",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    mov rdi, rsp",
    "    and rsp, -16",
    "    call interrupt_dispatch",
    "    mov rsp, rax",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop r11",
    "    pop r10",
    "    pop r9",
    "    pop r8",
    "    pop rdi",
    "    pop rsi",
    "    pop rbp",
    "    pop rbx",
    "    pop rdx",
    "    pop rcx",
    "    pop rax",
    "    add rsp, 16",
    "    iretq",
    ss = const USER_DATA_SELECTOR as u64,
    cs = const USER_CODE_SELECTOR as u64,
    vector = const crate::interrupts::SYSCALL_VECTOR as u64,
);

/// Dispatches a syscall frame (vector 0x80) and returns the frame to resume.
///
/// Usually the same frame (the syscall returns to its caller); `exit` and `yield`
/// hand back the frame of another task.
pub fn handle(frame: &mut crate::interrupts::InterruptFrame) -> *mut crate::interrupts::InterruptFrame {
    let me = frame as *mut crate::interrupts::InterruptFrame;
    let number = frame.rax;
    let a0 = frame.rdi;
    let a1 = frame.rsi;
    let a2 = frame.rdx;

    let ret: u64 = match number {
        SYS_WRITE => sys_write(a0, a1, a2),
        SYS_EXIT => {
            // Switches to the next task (or back to the kernel); never returns here.
            return task::exit_current(a0 as i64, frame);
        }
        SYS_YIELD => {
            return task::yield_current(frame);
        }
        SYS_GETPID => task::current_id() as u64,
        SYS_GETTICKS => ticks(),
        _ => u64::MAX, // ENOSYS
    };

    frame.rax = ret;
    frame.rcx = 0; // rcx/r11 are clobbered by the syscall instruction anyway
    me
}

/// `write(fd, buf, len)`: copies up to 128 bytes from the calling task's buffer to COM1
/// and into the kernel capture buffer used by the smoke tests.
fn sys_write(fd: u64, buf: u64, len: u64) -> u64 {
    if fd != 1 && fd != 2 {
        return u64::MAX;
    }
    let len = len.min(128) as usize;
    if len == 0 {
        return 0;
    }
    let mut tmp = [0u8; 128];
    if !task::copy_from_current(buf, &mut tmp[..len]) {
        return u64::MAX;
    }
    for &b in &tmp[..len] {
        serial::write_byte(b);
    }
    task::capture_output(&tmp[..len]);
    len as u64
}
