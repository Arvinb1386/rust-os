#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use user::*;

/// Rust OS init process and service manager.
///
/// Reads the service table from `/etc/services` on the boot volume (one
/// `name path [args...]` per line, `#` starts a comment, blank lines ignored) and
/// falls back to a built-in default table (`idle /bin/idle`) when the file does
/// not exist. Every service is spawned as a child, registered in the kernel service
/// registry and restarted when it exits or faults, with an exponential backoff
/// (20, 40, 80 ticks) and a cap of 3 restarts before the service is marked failed.
/// Lifecycle events are logged to the console.
///
/// Control requests from `svc start|stop|restart <name>` are drained from the
/// kernel control queue on every loop iteration.

const DEFAULT_SERVICES: &str = "\
# Built-in default service table (used when /etc/services is missing)
idle /bin/idle
";

const MAX_RESTARTS: u32 = 3;
const BACKOFF_BASE_TICKS: u64 = 20;
const BACKOFF_MAX_TICKS: u64 = 160;

struct ServiceDef {
    name: String,
    path: String,
    args: Vec<String>,
}

struct Service {
    def: ServiceDef,
    pid: u64,
    alive: bool,
    desired: bool,
    restarts: u32,
    next_start: u64,
}

fn parse_table(text: &str) -> Vec<ServiceDef> {
    let mut defs: Vec<ServiceDef> = Vec::new();
    for raw in text.lines() {
        let line = match raw.find('#') {
            Some(i) => &raw[..i],
            None => raw,
        };
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(path) = parts.next() else { continue };
        if name.len() > 63 || path.len() > 255 || !path.starts_with('/') {
            continue;
        }
        if defs.iter().any(|d| d.name == name) {
            continue;
        }
        defs.push(ServiceDef {
            name: String::from(name),
            path: String::from(path),
            args: parts.map(String::from).collect(),
        });
    }
    defs
}

fn backoff_ticks(restarts: u32) -> u64 {
    let shift = restarts.saturating_sub(1).min(4);
    (BACKOFF_BASE_TICKS << shift).min(BACKOFF_MAX_TICKS)
}

fn status_text(status: u64) -> String {
    if status & WAIT_FAULT_BIT != 0 {
        format!("faulted (vector={})", status & !WAIT_FAULT_BIT)
    } else {
        format!("exited (code={})", status as i64)
    }
}

fn start_service(s: &mut Service) {
    let mut argv: Vec<String> = Vec::with_capacity(1 + s.def.args.len());
    argv.push(s.def.name.clone());
    for a in &s.def.args {
        argv.push(a.clone());
    }
    let refs: Vec<&str> = argv.iter().map(|a| a.as_str()).collect();
    let pid = spawn(&s.def.path, &refs);
    if pid == ERR {
        if s.restarts >= MAX_RESTARTS {
            s.desired = false;
            if s.pid != 0 {
                svc_update(s.pid, SVC_STATE_FAILED, ERR);
            }
            println!(
                "[init] {}: spawn {} failed; restart limit reached, service failed",
                s.def.name, s.def.path
            );
        } else {
            s.restarts += 1;
            let backoff = backoff_ticks(s.restarts);
            s.next_start = getticks() + backoff;
            println!(
                "[init] {}: spawn {} failed; retry {}/{} in {} ticks",
                s.def.name, s.def.path, s.restarts, MAX_RESTARTS, backoff
            );
        }
        return;
    }
    s.pid = pid;
    s.alive = true;
    let id = svc_register(&s.def.name, &s.def.path, pid);
    if id == ERR {
        println!("[init] {}: registry update failed", s.def.name);
    }
    println!("[init] start {} pid={} path={}", s.def.name, pid, s.def.path);
}

fn reap_services(services: &mut Vec<Service>) {
    for s in services.iter_mut() {
        if !s.alive || s.pid == 0 {
            continue;
        }
        let status = try_wait(s.pid);
        if status == WAIT_STILL_RUNNING || status == ERR {
            continue;
        }
        s.alive = false;
        let desc = status_text(status);
        if !s.desired {
            svc_update(s.pid, SVC_STATE_STOPPED, status);
            println!("[init] {} stopped (pid={}, {})", s.def.name, s.pid, desc);
            continue;
        }
        if s.restarts >= MAX_RESTARTS {
            s.desired = false;
            svc_update(s.pid, SVC_STATE_FAILED, status);
            println!(
                "[init] {} {}; restart limit reached ({}), service failed",
                s.def.name, desc, MAX_RESTARTS
            );
            continue;
        }
        s.restarts += 1;
        let backoff = backoff_ticks(s.restarts);
        s.next_start = getticks() + backoff;
        svc_update(s.pid, SVC_STATE_RESTARTING, status);
        println!(
            "[init] {} {}; restart {}/{} in {} ticks",
            s.def.name, desc, s.restarts, MAX_RESTARTS, backoff
        );
    }
}

fn poll_control(services: &mut Vec<Service>) {
    let mut buf = [0u8; 256];
    loop {
        let n = svc_poll(&mut buf);
        if n <= 0 {
            break;
        }
        let Ok(text) = core::str::from_utf8(&buf[..n as usize]) else {
            continue;
        };
        let mut parts = text.split_whitespace();
        let Some(op_s) = parts.next() else { continue };
        let Some(name) = parts.next() else { continue };
        let Ok(op) = op_s.parse::<u64>() else { continue };
        let Some(s) = services.iter_mut().find(|s| s.def.name == name) else {
            println!("[init] control: unknown service '{}'", name);
            continue;
        };
        match op {
            SVC_CTRL_START => {
                if s.alive {
                    println!("[init] control: {} already running (pid={})", s.def.name, s.pid);
                } else {
                    s.desired = true;
                    s.restarts = 0;
                    s.next_start = 0;
                    println!("[init] control: starting {}", s.def.name);
                }
            }
            SVC_CTRL_STOP => {
                s.desired = false;
                if s.alive {
                    kill(s.pid);
                    println!("[init] control: stopping {} (pid={})", s.def.name, s.pid);
                } else {
                    s.restarts = 0;
                    if s.pid != 0 {
                        svc_update(s.pid, SVC_STATE_STOPPED, 0);
                    }
                    println!("[init] control: {} already stopped", s.def.name);
                }
            }
            SVC_CTRL_RESTART => {
                s.restarts = 0;
                s.desired = true;
                if s.alive {
                    kill(s.pid);
                    println!("[init] control: restarting {} (pid={})", s.def.name, s.pid);
                } else {
                    s.next_start = 0;
                    println!("[init] control: restarting {}", s.def.name);
                }
            }
            _ => {}
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn user_main(_argc: i64, _argv: *const *const u8) -> i64 {
    let (source, text) = match read_to_string("/etc/services") {
        Ok(t) => ("/etc/services", t),
        Err(_) => ("built-in default", String::from(DEFAULT_SERVICES)),
    };
    let mut services: Vec<Service> = parse_table(&text)
        .into_iter()
        .map(|def| Service {
            def,
            pid: 0,
            alive: false,
            desired: true,
            restarts: 0,
            next_start: 0,
        })
        .collect();
    println!("[init] Rust OS init pid={} started", getpid());
    println!(
        "[init] services loaded from {}: {} entries",
        source,
        services.len()
    );
    for i in 0..services.len() {
        start_service(&mut services[i]);
    }
    loop {
        poll_control(&mut services);
        let now = getticks();
        for i in 0..services.len() {
            let s = &mut services[i];
            if s.desired && !s.alive && now >= s.next_start {
                start_service(s);
            }
        }
        reap_services(&mut services);
        yield_now();
    }
}
