#![no_std]
#![no_main]

use user::*;

/// Syscall fuzzer for Rust OS (ring 3).
///
/// Usage:
///   sysfuzz [seed] [iterations]
///
/// Calls the kernel syscall dispatcher with a deterministic PCG32 stream of
/// random syscall numbers and boundary arguments (0, 1, u64::MAX, kernel
/// addresses, unaligned and unmapped pointers, huge lengths) across the safe
/// syscalls, then prints a summary line. Task-terminating / side-effect-heavy
/// syscalls (exit, kill, spawn/exec, wait, audio, network connect, vault
/// unlock/create, win32) are excluded so a bug only faults this child task.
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

/// Safe syscalls exercised with random boundary arguments.
const SAFE_CALLS: [u64; 18] = [
    SYS_WRITE,
    SYS_YIELD,
    SYS_GETPID,
    SYS_GETTICKS,
    SYS_OPEN,
    SYS_READ,
    SYS_CLOSE,
    SYS_READDIR,
    SYS_UNLINK,
    SYS_MMAP,
    SYS_MUNMAP,
    SYS_SEND,
    SYS_RECV,
    SYS_SHUTDOWN,
    SYS_REG_GET,
    SYS_REG_LIST,
    SYS_CAPS_GET,
    SYS_TASKS,
];

/// Every defined ring-3 syscall number (`SYS_*` in `userland/src/lib.rs`).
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

const MAX_ITERATIONS: u64 = 1_000_000;
const DEFAULT_ITERATIONS: u64 = 2_000;

struct Pcg32 {
    state: u64,
    inc: u64,
}

impl Pcg32 {
    fn new(seed: u64) -> Self {
        let mut g = Self {
            state: 0,
            inc: (seed ^ 0xDA3E_39CB_94B9_5BDB) | 1,
        };
        g.next_u32();
        g.state = g.state.wrapping_add(seed);
        g.next_u32();
        g
    }

    fn next_u32(&mut self) -> u32 {
        let old = self.state;
        self.state = old
            .wrapping_mul(6364136223846793005)
            .wrapping_add(self.inc);
        let xorshifted = (((old >> 18) ^ old) >> 27) as u32;
        let rot = (old >> 59) as u32;
        xorshifted.rotate_right(rot)
    }

    fn next_u64(&mut self) -> u64 {
        ((self.next_u32() as u64) << 32) | self.next_u32() as u64
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        ((self.next_u64() as u128 * bound as u128) >> 64) as u64
    }
}

fn boundary_arg(rng: &mut Pcg32) -> u64 {
    if rng.below(10) < 6 {
        BOUNDARY[rng.below(BOUNDARY.len() as u64) as usize]
    } else {
        rng.next_u64()
    }
}

fn usage() {
    eprint("usage: sysfuzz [seed] [iterations]\n");
}

#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let a = |i: i64| -> &'static str { if i < argc { unsafe { arg(argc, argv, i) } } else { "" } };
    if a(1) == "-h" || a(1) == "--help" {
        usage();
        return 0;
    }
    let seed = if argc > 1 {
        match parse_u64(a(1)) {
            Some(v) => v,
            None => {
                eprint("sysfuzz: seed must be an unsigned integer\n");
                usage();
                return 2;
            }
        }
    } else {
        1
    };
    let iterations = if argc > 2 {
        match parse_u64(a(2)) {
            Some(v) if v <= MAX_ITERATIONS => v,
            _ => {
                fprint(2, format_args!("sysfuzz: iterations must be 0..={}\n", MAX_ITERATIONS));
                return 2;
            }
        }
    } else {
        DEFAULT_ITERATIONS
    };

    let mut rng = Pcg32::new(seed);
    let mut scratch = [0u8; 256];
    let (mut calls, mut ok, mut err, mut denied, mut enosys, mut unknown_calls) =
        (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);

    for i in 0..iterations {
        // Mix known-safe syscalls with out-of-range numbers (must return ENOSYS).
        let unknown = rng.below(4) == 0;
        let number = if unknown {
            if rng.below(2) == 0 {
                0
            } else {
                let mut n = 51 + rng.below(0x1000 - 51);
                for _ in 0..64 {
                    if !ALL_SYSCALLS.contains(&n) {
                        break;
                    }
                    n = 51 + rng.below(0x1000 - 51);
                }
                if ALL_SYSCALLS.contains(&n) {
                    n = 0;
                }
                n
            }
        } else {
            SAFE_CALLS[rng.below(SAFE_CALLS.len() as u64) as usize]
        };
        let mut a0 = boundary_arg(&mut rng);
        let mut a1 = boundary_arg(&mut rng);
        let a2 = boundary_arg(&mut rng);
        let a3 = boundary_arg(&mut rng);

        // Occasionally hand SYS_TASKS a real buffer to exercise the copy-out path.
        if number == SYS_TASKS && rng.below(2) == 0 {
            a0 = scratch.as_mut_ptr() as u64;
            a1 = 64;
        }

        let r = unsafe { syscall4(number, a0, a1, a2, a3) };
        calls += 1;

        if unknown {
            unknown_calls += 1;
            if r != ERR {
                fprint(
                    2,
                    format_args!(
                        "sysfuzz: FAIL reason=unknown-syscall-accepted i={} number={} ret={:#x}\n",
                        i, number, r
                    ),
                );
                return 1;
            }
            enosys += 1;
            err += 1;
            continue;
        }
        if r == ERR_CAP_DENIED {
            fprint(
                2,
                format_args!(
                    "sysfuzz: FAIL reason=unexpected-cap-denied i={} number={} ret={:#x}\n",
                    i, number, r
                ),
            );
            return 1;
        }
        if matches!(number, SYS_GETPID | SYS_GETTICKS | SYS_CAPS_GET) && (r == ERR || r == 0 && number == SYS_GETPID) {
            fprint(
                2,
                format_args!(
                    "sysfuzz: FAIL reason=core-syscall-failed i={} number={} ret={:#x}\n",
                    i, number, r
                ),
            );
            return 1;
        }
        if r == ERR {
            err += 1;
        } else {
            ok += 1;
        }
    }

    if caps_get() != CAP_ALL {
        fprint(2, format_args!("sysfuzz: FAIL reason=caps-changed caps={:#x}\n", caps_get()));
        return 1;
    }

    fprint(
        1,
        format_args!(
            "sysfuzz: PASS seed={} iterations={} calls={} ok={} err={} denied={} enosys={} unknown={}\n",
            seed, iterations, calls, ok, err, denied, enosys, unknown_calls
        ),
    );
    0
}
