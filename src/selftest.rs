//! Headless smoke-test runner triggered from the kernel cmdline (`smoke=1`).
//!
//! Used by `scripts/smoke_test.py` and CI to verify boot, DHCP, ping to the
//! gateway, OTA manifest check and (when a newer version is offered) ELF
//! download + SHA-256 verification without opening the GUI.
//!
//! Cmdline keys (space-separated tokens passed through Limine):
//!   smoke=1                enable the smoke test
//!   smoke_manifest=<url>   manifest URL (default: `updater::DEFAULT_MANIFEST_URL`)
//!   smoke_ping=<a.b.c.d>   optional ping target (default: DHCP gateway)
//!
//! Every result is printed to COM1 as a single line starting with `SMOKE:`,
//! followed by `SMOKE: DONE pass=N fail=M` and an ACPI power-off so QEMU exits.

use core::arch::asm;

use alloc::format;
use alloc::string::String;

use crate::interrupts::{TIMER_HZ, ticks};
use crate::net::{self, DhcpJob, JobPoll, PingJob};
use crate::nic;
use crate::ramfs::RamFs;
use crate::serial;
use crate::sysinfo;
use crate::updater::{self, UpdateJob, UpdateState};
use crate::version;

pub struct SmokeConfig {
    pub manifest_url: String,
    pub ping_target: Option<[u8; 4]>,
}

fn cmdline_value<'a>(cmdline: &'a str, key: &str) -> Option<&'a str> {
    cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(key)?.strip_prefix('='))
}

/// Returns `Some(config)` when the kernel cmdline contains the token `smoke=1`.
pub fn parse_cmdline(cmdline: &str) -> Option<SmokeConfig> {
    if !cmdline.split_whitespace().any(|tok| tok == "smoke=1") {
        return None;
    }
    let manifest_url = cmdline_value(cmdline, "smoke_manifest")
        .filter(|u| !u.is_empty())
        .map(String::from)
        .unwrap_or_else(|| String::from(updater::DEFAULT_MANIFEST_URL));
    let ping_target = cmdline_value(cmdline, "smoke_ping").and_then(net::parse_ipv4);
    Some(SmokeConfig {
        manifest_url,
        ping_target,
    })
}

/// Keeps every marker on exactly one serial line (CR/LF become spaces).
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

fn marker(line: &str) {
    serial::_print(format_args!("SMOKE: {}\n", line));
}

struct Tally {
    pass: u32,
    fail: u32,
}

impl Tally {
    fn pass(&mut self, name: &str, detail: &str) {
        self.pass += 1;
        marker(&format!("{} PASS {}", name, detail));
    }

    fn fail(&mut self, name: &str, detail: &str) {
        self.fail += 1;
        marker(&format!("{} FAIL {}", name, detail));
    }

    fn skip(&self, name: &str, detail: &str) {
        marker(&format!("{} SKIP {}", name, detail));
    }
}

/// Sleeps until the next timer tick (100 Hz) so jobs pace themselves without
/// busy-spinning; IRQs stay enabled and wake `hlt`.
fn wait_tick() {
    let t = ticks();
    while ticks() == t {
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

fn run_dhcp(t: &mut Tally) -> Option<net::NetConfig> {
    let mut job = match DhcpJob::start(TIMER_HZ * 5) {
        Ok(job) => job,
        Err(e) => {
            t.fail("dhcp", &format!("error={}", one_line(e)));
            return None;
        }
    };
    let deadline = ticks() + TIMER_HZ * 15;
    loop {
        match job.step() {
            JobPoll::Pending(_) => {
                if ticks() >= deadline {
                    t.fail("dhcp", "error=selftest timeout");
                    return None;
                }
                wait_tick();
            }
            JobPoll::Done(Ok(cfg)) => {
                t.pass(
                    "dhcp",
                    &format!(
                        "ip={} gw={} dns={}",
                        net::format_ip(cfg.ip),
                        net::format_ip(cfg.gateway),
                        net::format_ip(cfg.dns)
                    ),
                );
                return Some(cfg);
            }
            JobPoll::Done(Err(e)) => {
                t.fail("dhcp", &format!("error={}", one_line(&e)));
                return None;
            }
        }
    }
}

fn run_ping(t: &mut Tally, target: [u8; 4]) {
    let target_s = net::format_ip(target);
    let mut job = match PingJob::start(target, TIMER_HZ * 5) {
        Ok(job) => job,
        Err(e) => {
            t.fail("ping", &format!("target={} error={}", target_s, one_line(e)));
            return;
        }
    };
    let deadline = ticks() + TIMER_HZ * 15;
    loop {
        match job.step() {
            JobPoll::Pending(_) => {
                if ticks() >= deadline {
                    t.fail("ping", &format!("target={} error=selftest timeout", target_s));
                    return;
                }
                wait_tick();
            }
            JobPoll::Done(Ok(ms)) => {
                t.pass("ping", &format!("target={} rtt_ms={}", target_s, ms));
                return;
            }
            JobPoll::Done(Err(e)) => {
                t.fail("ping", &format!("target={} error={}", target_s, one_line(&e)));
                return;
            }
        }
    }
}

fn run_update(t: &mut Tally, manifest_url: &str, ramfs: &mut RamFs) {
    let mut job = match UpdateJob::start_check(manifest_url) {
        Ok(job) => job,
        Err(e) => {
            t.fail("update_check", &format!("error={}", one_line(e)));
            return;
        }
    };
    // `UpdateJob::step` is passed `None` for the disk volume on purpose: the
    // smoke test never flashes /boot/kernel, it only verifies download + SHA-256
    // and RamFS staging.
    let deadline = ticks() + TIMER_HZ * 40;
    let state = loop {
        if let Some(st) = job.step(ramfs, None)
            && UpdateJob::is_done_state(&st)
        {
            break st;
        }
        if ticks() >= deadline {
            break UpdateState::Error(String::from("selftest timeout"));
        }
        wait_tick();
    };
    let manifest = match state {
        UpdateState::Available(m) => {
            t.pass(
                "update_check",
                &format!("version={} newer=true", one_line(&m.version)),
            );
            m
        }
        UpdateState::UpToDate(v) => {
            t.pass(
                "update_check",
                &format!("version={} newer=false", one_line(&v)),
            );
            t.skip("update_download", "reason=already-up-to-date");
            return;
        }
        UpdateState::Error(e) => {
            t.fail("update_check", &format!("error={}", one_line(&e)));
            return;
        }
        other => {
            t.fail("update_check", &format!("unexpected_state={:?}", other));
            return;
        }
    };

    let mut dl = match UpdateJob::start_download(manifest) {
        Ok(job) => job,
        Err(e) => {
            t.fail("update_download", &format!("error={}", one_line(e)));
            return;
        }
    };
    let deadline = ticks() + TIMER_HZ * 90;
    loop {
        if let Some(st) = dl.step(ramfs, None)
            && UpdateJob::is_done_state(&st)
        {
            match st {
                UpdateState::Downloaded {
                    version,
                    filename,
                    bytes,
                    verified,
                    disk_updated,
                } => {
                    let detail = format!(
                        "version={} bytes={} verified={} disk_updated={} file={}",
                        one_line(&version),
                        bytes,
                        verified,
                        disk_updated,
                        one_line(&filename)
                    );
                    if bytes > 0 && verified {
                        t.pass("update_download", &detail);
                    } else {
                        t.fail("update_download", &detail);
                    }
                }
                UpdateState::Error(e) => {
                    t.fail("update_download", &format!("error={}", one_line(&e)));
                }
                other => {
                    t.fail("update_download", &format!("unexpected_state={:?}", other));
                }
            }
            return;
        }
        if ticks() >= deadline {
            t.fail("update_download", "error=selftest timeout");
            return;
        }
        wait_tick();
    }
}

/// Runs the smoke-test sequence and shuts the machine down; never returns.
pub fn run(cfg: &SmokeConfig, ramfs: &mut RamFs) -> ! {
    let n = nic::info();
    marker(&format!(
        "START version={} nic={} manifest={}",
        version::VERSION,
        if n.present { n.driver_name } else { "none" },
        one_line(&cfg.manifest_url)
    ));

    let mut t = Tally { pass: 0, fail: 0 };

    if let Some(lease) = run_dhcp(&mut t) {
        let target = cfg.ping_target.unwrap_or(lease.gateway);
        if target == [0, 0, 0, 0] {
            t.fail("ping", "error=no gateway in DHCP lease");
        } else {
            run_ping(&mut t, target);
        }
        run_update(&mut t, &cfg.manifest_url, ramfs);
    } else {
        t.fail("ping", "error=skipped (no DHCP lease)");
        t.fail("update_check", "error=skipped (no DHCP lease)");
    }

    marker(&format!("DONE pass={} fail={}", t.pass, t.fail));
    sysinfo::power_shutdown();
}
