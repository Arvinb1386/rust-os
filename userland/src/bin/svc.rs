#![no_std]
#![no_main]

use user::*;

/// `svc` — inspect and control services managed by `/bin/init`.
///
/// Usage:
///   svc [list]            list registered services with state, pid and restarts
///   svc start <name>      ask init to start a stopped/failed service
///   svc stop <name>       ask init to stop a service
///   svc restart <name>    ask init to restart a service

fn list() -> i64 {
    let mut buf = [0u8; 2048];
    let n = svc_list(&mut buf);
    if n < 0 {
        eprintln!("svc: service registry unavailable");
        return 1;
    }
    write_all(1, &buf[..n as usize]);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let a1 = unsafe { arg(argc, argv, 1) };
    match a1 {
        "" | "list" | "ls" => list(),
        "help" | "-h" | "--help" => {
            print("svc list | svc start <name> | svc stop <name> | svc restart <name>\n");
            0
        }
        "start" => control(SVC_CTRL_START, argc, argv),
        "stop" => control(SVC_CTRL_STOP, argc, argv),
        "restart" => control(SVC_CTRL_RESTART, argc, argv),
        other => {
            eprintln!("svc: unknown command '{}'", other);
            2
        }
    }
}

fn control(op: u64, argc: i64, argv: *const *const u8) -> i64 {
    let name = unsafe { arg(argc, argv, 2) };
    if name.is_empty() {
        eprintln!("svc: missing service name");
        return 2;
    }
    if svc_control(op, name) < 0 {
        eprintln!("svc: control request failed");
        return 1;
    }
    let verb = match op {
        SVC_CTRL_START => "start",
        SVC_CTRL_STOP => "stop",
        _ => "restart",
    };
    println!("svc: requested {} {}", verb, name);
    0
}
