//! Syscall fuzzing self-test: drives the dispatcher with a seeded PCG32 over
//! boundary arguments from the kernel context (capability-gated syscalls are
//! denied before any side effect), then spawns the ring-3 `/bin/sysfuzz` tool
//! for raw `syscall`-instruction fuzzing where a fault only kills the child.

use alloc::format;
use alloc::string::String;

use crate::interrupts::{InterruptFrame, SYSCALL_VECTOR, TIMER_HZ};
use crate::memory;
use crate::program;
use crate::rng::Pcg32;
use crate::sandbox::{self, ERR_CAP_DENIED};
use crate::syscall::{self, *};
use crate::task;

use super::{Tally, one_line};

pub const KERNEL_ITERATIONS: u64 = 6_000;
pub const USERLAND_ITERATIONS: u64 = 2_000;

const BOUNDARY: [u64; 20] = [
    0,
    1,
    2,
    3,
    0x1000,
    0x1001,
    0xdead_beef,
    0x0000_0000_7fff_f001,
    0x0000_7fff_ffff_f000,
    0x0000_7fff_ffff_ffff,
    0x0040_0000_0000_0000,
    0x7fff_ffff_ffff_f000,
    0x8000_0000_0000_0000,
    0xffff_8000_0000_0000,
    0xffff_ffff_8000_0000,
    0xffff_ffff_ffff_e001,
    0xffff_ffff_ffff_f000,
    0xffff_ffff_ffff_fffd,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
];

/// Syscalls that swap the scheduler/frame and must not be driven from the
/// kernel context (they are fuzzed from the ring-3 child instead).
fn switches_frame(number: u64) -> bool {
    matches!(
        number,
        SYS_EXIT | SYS_YIELD | SYS_WAIT | SYS_TRYWAIT
    )
}

/// Every defined ring-3 syscall number (`SYS_*` in `src/syscall.rs`). Numbers
/// outside this table at or above `SYS_WIN32_BASE` are unknown and must
/// return `u64::MAX` (ENOSYS).
const ALL_SYSCALLS: [u64; 61] = [
    SYS_WRITE, SYS_EXIT, SYS_YIELD, SYS_GETPID, SYS_GETTICKS, SYS_EXEC, SYS_SPAWN,
    SYS_WAIT, SYS_OPEN, SYS_READ, SYS_CLOSE, SYS_READDIR, SYS_UNLINK, SYS_MMAP,
    SYS_MUNMAP, SYS_SERVICE_REGISTER, SYS_SERVICE_UPDATE, SYS_SERVICE_LIST,
    SYS_SERVICE_CONTROL, SYS_SERVICE_POLL, SYS_KILL, SYS_TRYWAIT, SYS_SOCKET,
    SYS_BIND, SYS_CONNECT, SYS_LISTEN, SYS_ACCEPT, SYS_SEND, SYS_RECV, SYS_SENDTO,
    SYS_RECVFROM, SYS_SHUTDOWN, SYS_AUDIO_TONE, SYS_AUDIO_PCM, SYS_REG_GET,
    SYS_REG_SET, SYS_REG_LIST, SYS_REG_DELETE, SYS_SPAWN_CAPS, SYS_EXEC_CAPS,
    SYS_CAPS_GET, SYS_CAPS_DROP, SYS_TASKS, SYS_VAULT_CREATE, SYS_VAULT_UNLOCK,
    SYS_VAULT_READ, SYS_VAULT_WRITE, SYS_VAULT_LIST, SYS_VAULT_LOCK,
    SYS_VAULT_DELETE, SYS_WIN_CREATE, SYS_WIN_SURFACE, SYS_WIN_PRESENT,
    SYS_WIN_CLOSE, SYS_WIN_TITLE, SYS_WIN_POLL, SYS_LSEEK, SYS_MKDIR, SYS_RMDIR,
    SYS_RENAME, SYS_STAT,
];

fn is_defined_syscall(number: u64) -> bool {
    ALL_SYSCALLS.contains(&number)
}

/// All syscalls in the ABI range except the four that switch tasks, plus the
/// win32 base to exercise the capability gate.
const NUMBERS: [u64; 47] = [
    1, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25,
    26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44,
    45, 46, 47, 48, 49, 50, SYS_WIN32_BASE,
];

/// Picks a random syscall number in `51..SYS_WIN32_BASE` that is not a defined
/// `SYS_*` entry (so it must return ENOSYS regardless of the seed).
fn random_unknown(rng: &mut Pcg32) -> u64 {
    for _ in 0..64 {
        let n = 51 + rng.below(SYS_WIN32_BASE - 51);
        if !is_defined_syscall(n) {
            return n;
        }
    }
    51 + SYS_WIN32_BASE
}

fn next_arg(rng: &mut Pcg32) -> u64 {
    if rng.below(10) < 6 {
        BOUNDARY[rng.below(BOUNDARY.len() as u64) as usize]
    } else {
        rng.next_u64()
    }
}

fn kernel_fuzz(seed: u64) -> Result<String, String> {
    let frames_before = memory::stats().used_frames;
    let mut rng = Pcg32::new(seed ^ 0x4B45_524E_454C_465A);
    let (mut denied, mut enosys, mut ungated) = (0u64, 0u64, 0u64);

    for i in 0..KERNEL_ITERATIONS {
        // Mix: ABI syscalls, unknown numbers (ENOSYS), and numbers >= win32 base.
        let number = match rng.below(4) {
            0 => 0,
            1 => random_unknown(&mut rng),
            2 => SYS_WIN32_BASE + rng.below(0x1000),
            _ => NUMBERS[rng.below(NUMBERS.len() as u64) as usize],
        };
        if switches_frame(number) {
            continue;
        }
        let a0 = next_arg(&mut rng);
        let a1 = next_arg(&mut rng);
        let a2 = next_arg(&mut rng);
        let a3 = next_arg(&mut rng);
        let r8 = next_arg(&mut rng);

        let mut frame = InterruptFrame::zeroed();
        frame.vector = SYSCALL_VECTOR as u64;
        frame.rax = number;
        frame.rdi = a0;
        frame.rsi = a1;
        frame.rdx = a2;
        frame.r10 = a3;
        frame.r8 = r8;
        let frame_ptr = &mut frame as *mut InterruptFrame;

        let returned = syscall::handle(&mut frame);
        if returned != frame_ptr {
            return Err(format!(
                "reason=kernel-frame-switch i={} syscall={:#x}",
                i, number
            ));
        }
        let rax = frame.rax;
        if frame.rcx != 0 {
            return Err(format!(
                "reason=kernel-rcx-nonzero i={} syscall={:#x} rcx={:#x}",
                i, number, frame.rcx
            ));
        }

        if let Some(_needed) = sandbox::required_cap(number, a0, a2) {
            if rax != ERR_CAP_DENIED {
                return Err(format!(
                    "reason=kernel-cap-not-denied i={} syscall={:#x} a0={:#x} a2={:#x} ret={:#x}",
                    i, number, a0, a2, rax
                ));
            }
            denied += 1;
        } else if number == 0
            || (number < SYS_WIN32_BASE && number > 50 && !is_defined_syscall(number))
        {
            if rax != u64::MAX {
                return Err(format!(
                    "reason=kernel-enosys-mismatch i={} syscall={:#x} ret={:#x}",
                    i, number, rax
                ));
            }
            enosys += 1;
        } else if matches!(number, SYS_GETPID | SYS_CAPS_GET | SYS_CAPS_DROP) {
            if rax != 0 {
                return Err(format!(
                    "reason=kernel-kernel-context-id i={} syscall={} ret={:#x}",
                    i, number, rax
                ));
            }
            ungated += 1;
        } else if rax == u64::MAX || rax == 0 || rax == ERR_CAP_DENIED {
            ungated += 1;
        } else {
            return Err(format!(
                "reason=kernel-insane-return i={} syscall={} a0={:#x} a1={:#x} a2={:#x} ret={:#x}",
                i, number, a0, a1, a2, rax
            ));
        }
    }

    let frames_after = memory::stats().used_frames;
    if frames_after != frames_before {
        return Err(format!(
            "reason=kernel-frame-leak before={} after={}",
            frames_before, frames_after
        ));
    }
    Ok(format!(
        "denied={} enosys={} ungated={} mem_leak=none",
        denied, enosys, ungated
    ))
}

fn userland_fuzz(seed: u64) -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let seed_s = format!("{}", seed);
    let iters_s = format!("{}", USERLAND_ITERATIONS);
    task::clear_output();
    program::spawn_path_named("sysfuzz", "/bin/sysfuzz", &["sysfuzz", &seed_s, &iters_s], None)
        .map_err(|e| format!("reason=spawn-sysfuzz error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 30)?;
    let out = String::from_utf8_lossy(&task::output_copy()).into_owned();
    let Some(s) = summaries.iter().find(|s| s.name == "sysfuzz") else {
        return Err(format!(
            "reason=sysfuzz-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&out)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=sysfuzz-fault vector={} output={}",
            v,
            one_line(&out)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=sysfuzz-exit code={} output={}",
            s.exit_code,
            one_line(&out)
        ));
    }
    let expected = format!("sysfuzz: PASS seed={} iterations={}", seed, USERLAND_ITERATIONS);
    if !out.contains(&expected) {
        return Err(format!(
            "reason=sysfuzz-marker-missing expected={} output={}",
            expected,
            one_line(&out)
        ));
    }
    let summary = out
        .lines()
        .find(|l| l.starts_with("sysfuzz: PASS"))
        .unwrap_or("sysfuzz: PASS")
        .trim();
    Ok(format!("tool_output={}", one_line(summary)))
}

fn fuzz_checks(seed: u64) -> Result<String, String> {
    let kernel_detail = kernel_fuzz(seed)?;
    let user_detail = userland_fuzz(seed)?;
    Ok(format!(
        "iterations={} seed={} kernel_direct={} userland={} {} {}",
        KERNEL_ITERATIONS + USERLAND_ITERATIONS,
        seed,
        KERNEL_ITERATIONS,
        USERLAND_ITERATIONS,
        kernel_detail,
        user_detail
    ))
}

pub(super) fn run_fuzz(t: &mut Tally, seed: u64) {
    match fuzz_checks(seed) {
        Ok(detail) => t.pass("fuzz", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("fuzz", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("fuzz", &one_line(&detail));
        }
    }
}
