#![no_std]
#![no_main]

extern crate alloc;

use user::*;

/// Capability sandbox launcher for Rust OS.
///
/// Usage:
///   sandbox -c <caps> <program> [args...]          spawn with a cap mask and wait
///   sandbox enter -c <caps> <program> [args...]    exec into the mask (irreversible)
///   sandbox caps                                   print this task's capability mask
///   sandbox list                                   list live tasks and their masks
///   sandbox probe                                  check allow/deny behavior of this task
///
/// `<caps>` is a comma-separated list (`all`, `none`, or names built from
/// fs-read, fs-write, fs-delete, net, spawn, registry, audio, kill, win32,
/// sysinfo, vault; `-` and `_` are interchangeable, e.g. `-c fs-read,net`).
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let a = |i: i64| -> &'static str { if i < argc { unsafe { arg(argc, argv, i) } } else { "" } };
    if argc < 2 {
        usage();
        return 2;
    }
    match a(1) {
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        "caps" => {
            let mask = caps_get();
            fprint(1, format_args!("sandbox: caps={:#x} [{}]\n", mask, format_caps(mask)));
            0
        }
        "list" => {
            let mut buf = [0u8; 1024];
            let n = tasks_list(&mut buf);
            if n < 0 {
                eprint("sandbox: task listing failed\n");
                return 1;
            }
            write_all(1, &buf[..n as usize]);
            0
        }
        "probe" => probe(),
        "-c" => {
            if argc < 4 {
                usage();
                return 2;
            }
            let mask = match parse_caps(a(2)) {
                Ok(m) => m,
                Err(()) => {
                    fprint(2, format_args!("sandbox: unknown capability string '{}'\n", a(2)));
                    return 2;
                }
            };
            run_child(mask, argc, argv, a(3), 4)
        }
        "enter" => {
            if a(2) != "-c" || argc < 5 {
                usage();
                return 2;
            }
            let mask = match parse_caps(a(3)) {
                Ok(m) => m,
                Err(()) => {
                    fprint(2, format_args!("sandbox: unknown capability string '{}'\n", a(3)));
                    return 2;
                }
            };
            exec_into(mask, argc, argv, a(4), 5)
        }
        other => {
            fprint(2, format_args!("sandbox: unknown subcommand '{}'\n", other));
            usage();
            2
        }
    }
}

fn usage() {
    eprint(
        "usage: sandbox -c <caps> <program> [args...]\n\
         \x20      sandbox enter -c <caps> <program> [args...]\n\
         \x20      sandbox caps | list | probe\n\
         \x20caps: all, none, or comma list of fs-read,fs-write,fs-delete,net,spawn,registry,audio,kill,win32,sysinfo,vault\n",
    );
}

fn collect_args<'a>(argc: i64, argv: *const *const u8, program: &'static str, first: i64) -> ([&'static str; MAX_ARGS], usize) {
    let mut out = [""; MAX_ARGS];
    out[0] = program;
    let mut n = 1usize;
    let mut i = first;
    while i < argc && n < MAX_ARGS {
        out[n] = unsafe { arg(argc, argv, i) };
        n += 1;
        i += 1;
    }
    (out, n)
}

fn run_child(mask: u32, argc: i64, argv: *const *const u8, program: &'static str, first: i64) -> i64 {
    let (args, n) = collect_args(argc, argv, program, first);
    let pid = spawn_caps(program, &args[..n], mask);
    if pid == ERR {
        fprint(2, format_args!("sandbox: spawn {} failed\n", program));
        return 1;
    }
    let status = wait(pid);
    if status == ERR {
        fprint(2, format_args!("sandbox: wait {} failed\n", program));
        return 1;
    }
    if status & WAIT_FAULT_BIT != 0 {
        fprint(2, format_args!("sandbox: {} faulted (vector={})\n", program, status & !WAIT_FAULT_BIT));
        return 1;
    }
    status as i64
}

fn exec_into(mask: u32, argc: i64, argv: *const *const u8, program: &'static str, first: i64) -> i64 {
    let (args, n) = collect_args(argc, argv, program, first);
    let r = exec_caps(program, &args[..n], mask);
    if r == ERR {
        fprint(2, format_args!("sandbox: exec {} failed\n", program));
        return 1;
    }
    0
}

fn probe() -> i64 {
    let caps = caps_get();
    fprint(1, format_args!("sandbox: probe caps={:#x} [{}]\n", caps, format_caps(caps)));
    let fd = open("/hello.txt");
    if fd >= 0 {
        let mut buf = [0u8; 32];
        let n = read(fd as u64, &mut buf);
        close(fd as u64);
        fprint(1, format_args!("sandbox: probe fs-read=allowed bytes={}\n", n.max(0)));
    } else {
        eprint("sandbox: probe fs-read=denied\n");
    }
    let r = unsafe { syscall3(SYS_SOCKET, AF_INET, SOCK_STREAM, 0) };
    if r == ERR_CAP_DENIED {
        print("sandbox: probe net=denied code=ERR_CAP_DENIED\n");
    } else if r == ERR {
        print("sandbox: probe net=error code=ERR\n");
    } else {
        close(r);
        print("sandbox: probe net=allowed\n");
    }
    // Drop a capability irreversibly and confirm it stays gone.
    let audio_dropped = caps_drop(CAP_AUDIO);
    if audio_dropped & CAP_AUDIO == 0 {
        print("sandbox: probe caps-drop=ok\n");
    } else {
        eprint("sandbox: probe caps-drop=failed\n");
    }
    print("SANDBOX-PROBE:DONE\n");
    0
}
