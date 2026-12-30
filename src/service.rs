//! Kernel-side service registry and control queue for the ring-3 init process.
//!
//! `/bin/init` registers every service it spawns through `SYS_SERVICE_REGISTER`
//! (re-registering the same name after a crash counts as one restart) and reports
//! state transitions through `SYS_SERVICE_UPDATE`. The `svc` tool lists the
//! registry (`SYS_SERVICE_LIST`) and queues start/stop/restart requests
//! (`SYS_SERVICE_CONTROL`) that init drains with `SYS_SERVICE_POLL`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::task::IrqLock;

pub const STATE_RUNNING: u64 = 0;
pub const STATE_RESTARTING: u64 = 1;
pub const STATE_STOPPED: u64 = 2;
pub const STATE_FAILED: u64 = 3;

pub const CTRL_START: u64 = 1;
pub const CTRL_STOP: u64 = 2;
pub const CTRL_RESTART: u64 = 3;

pub const MAX_SERVICES: usize = 16;
pub const MAX_NAME: usize = 64;
pub const MAX_PATH: usize = 128;
const MAX_CONTROL: usize = 16;

#[derive(Clone)]
pub struct Service {
    pub id: u32,
    pub name: String,
    pub path: String,
    pub pid: u32,
    pub state: u64,
    pub restarts: u32,
    pub status: u64,
}

impl Service {
    pub fn state_name(&self) -> &'static str {
        state_name(self.state)
    }
}

pub fn state_name(state: u64) -> &'static str {
    match state {
        STATE_RUNNING => "running",
        STATE_RESTARTING => "restarting",
        STATE_STOPPED => "stopped",
        STATE_FAILED => "failed",
        _ => "unknown",
    }
}

struct ControlReq {
    op: u64,
    name: String,
}

struct Registry {
    services: Vec<Service>,
    next_id: u32,
    control: Vec<ControlReq>,
}

static REGISTRY: IrqLock<Registry> = IrqLock::new(Registry {
    services: Vec::new(),
    next_id: 1,
    control: Vec::new(),
});

/// Registers (or re-registers) a service by name. Re-registering an existing name
/// means init restarted it, so the restart counter goes up.
pub fn register(name: &str, path: &str, pid: u32) -> Result<u32, &'static str> {
    if name.is_empty() || name.len() > MAX_NAME || path.is_empty() || path.len() > MAX_PATH {
        return Err("bad-register-args");
    }
    if pid == 0 {
        return Err("bad-pid");
    }
    REGISTRY.with(|r| {
        if let Some(s) = r.services.iter_mut().find(|s| s.name == name) {
            s.path = String::from(path);
            s.pid = pid;
            s.state = STATE_RUNNING;
            s.restarts = s.restarts.saturating_add(1);
            return Ok(s.id);
        }
        if r.services.len() >= MAX_SERVICES {
            return Err("service-table-full");
        }
        let id = r.next_id;
        r.next_id += 1;
        r.services.push(Service {
            id,
            name: String::from(name),
            path: String::from(path),
            pid,
            state: STATE_RUNNING,
            restarts: 0,
            status: 0,
        });
        Ok(id)
    })
}

/// Records a state change for the service last started as `pid`.
pub fn update(pid: u32, state: u64, status: u64) -> bool {
    if pid == 0 || state > STATE_FAILED {
        return false;
    }
    REGISTRY.with(|r| {
        if let Some(s) = r.services.iter_mut().rev().find(|s| s.pid == pid) {
            s.state = state;
            s.status = status;
            true
        } else {
            false
        }
    })
}

/// One line per service, as shown by `svc list`.
pub fn list_text() -> String {
    REGISTRY.with(|r| {
        if r.services.is_empty() {
            return String::from("(no services)\n");
        }
        let mut out = String::new();
        for s in &r.services {
            out.push_str(&format!(
                "{} {} state={} pid={} restarts={} path={}\n",
                s.id,
                s.name,
                s.state_name(),
                s.pid,
                s.restarts,
                s.path
            ));
        }
        out
    })
}

/// Queues a start/stop/restart request for init to pick up.
pub fn request_control(op: u64, name: &str) -> Result<(), &'static str> {
    if !(CTRL_START..=CTRL_RESTART).contains(&op) {
        return Err("bad-op");
    }
    if name.is_empty() || name.len() > MAX_NAME {
        return Err("bad-name");
    }
    REGISTRY.with(|r| {
        if r.control.len() >= MAX_CONTROL {
            return Err("control-queue-full");
        }
        r.control.push(ControlReq {
            op,
            name: String::from(name),
        });
        Ok(())
    })
}

/// Pops the oldest queued control request.
pub fn next_control() -> Option<(u64, String)> {
    REGISTRY.with(|r| {
        if r.control.is_empty() {
            None
        } else {
            let c = r.control.remove(0);
            Some((c.op, c.name))
        }
    })
}

/// Copy of the registry for tests and diagnostics.
pub fn snapshot() -> Vec<Service> {
    REGISTRY.with(|r| r.services.clone())
}

/// Clears the registry and control queue (used between self-tests).
pub fn reset() {
    REGISTRY.with(|r| {
        r.services.clear();
        r.next_id = 1;
        r.control.clear();
    });
}
