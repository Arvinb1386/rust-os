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
mod fuzz;
mod gui_app;
mod ipc_sec;
mod mem_stress;
mod pe;
mod registry;
mod signing;
mod storage;
mod sync_smp;
mod text_render;
mod ui_widgets;
mod vault;
mod win32;
mod win_abi;

use core::ptr;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::elf::{self, ElfError};
use crate::interrupts::{TIMER_HZ, ticks};
use crate::memory;
use crate::net::{self, DhcpJob, HttpJob, JobPoll, PingJob};
use crate::nic;
use crate::program;
use crate::ramfs::RamFs;
use crate::serial;
use crate::sysinfo;
use crate::task;
use crate::updater::{self, UpdateJob, UpdateState};
use crate::version;
use crate::vmm::{self, AddressSpace, Mapper, Translation, VmmError};

pub struct SmokeConfig {
    pub manifest_url: String,
    pub ping_target: Option<[u8; 4]>,
    /// Optional URL fetched and parsed by the browser engine (smoke_browser=<url>).
    pub browser_url: Option<String>,
    /// Optional URL whose scripts are executed by the browser engine (smoke_js=<url>).
    pub js_url: Option<String>,
    /// Optional URL fetched by the ring-3 /bin/wget tool (smoke_net=<url>).
    pub net_url: Option<String>,
    /// Optional URL for the Win32 crypto/HTTP exe (smoke_crypto=<url>); falls
    /// back to `net_url`. `https://` exercises the WinHTTP TLS path.
    pub crypto_url: Option<String>,
    /// Optional fixed fuzz seed (smoke_seed=<decimal|0xhex>); random when absent.
    pub fuzz_seed: Option<u64>,
    /// Local quick mode (smoke_quick=1): skip the slow fuzz and JS-engine checks.
    pub quick: bool,
    /// Run only one named check (smoke_only=notepadpp), used by the local app
    /// compatibility loop.
    pub only: Option<String>,
}

fn cmdline_value<'a>(cmdline: &'a str, key: &str) -> Option<&'a str> {
    cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(key)?.strip_prefix('='))
}

fn parse_fuzz_seed(text: &str) -> Option<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u64>().ok()
    }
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
    let browser_url = cmdline_value(cmdline, "smoke_browser")
        .filter(|u| !u.is_empty())
        .map(String::from);
    let js_url = cmdline_value(cmdline, "smoke_js")
        .filter(|u| !u.is_empty())
        .map(String::from);
    let net_url = cmdline_value(cmdline, "smoke_net")
        .filter(|u| !u.is_empty())
        .map(String::from);
    let crypto_url = cmdline_value(cmdline, "smoke_crypto")
        .filter(|u| !u.is_empty())
        .map(String::from);
    let fuzz_seed = cmdline_value(cmdline, "smoke_seed").and_then(parse_fuzz_seed);
    let quick = cmdline_value(cmdline, "smoke_quick").is_some_and(|v| v == "1" || v == "true");
    let only = cmdline_value(cmdline, "smoke_only")
        .filter(|v| !v.is_empty())
        .map(String::from);
    Some(SmokeConfig {
        manifest_url,
        ping_target,
        browser_url,
        js_url,
        net_url,
        crypto_url,
        fuzz_seed,
        quick,
        only,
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

/// Headless browser check (cmdline token smoke_browser=<url>): fetches the page over
/// the real HTTP/TLS stack and parses it with the browser HTML engine, reporting the
/// status, byte count, block count and title. Kept out of the default run so the
/// core smoke test never depends on third-party sites.
fn run_browser(t: &mut Tally, url: &str) {
    let timeout = TIMER_HZ * 30;
    let mut job = match HttpJob::start(url, timeout) {
        Ok(job) => job,
        Err(e) => {
            t.fail("browser", &format!("error={}", one_line(e)));
            return;
        }
    };
    let deadline = ticks() + timeout + TIMER_HZ * 30;
    loop {
        match job.step() {
            JobPoll::Done(Ok(resp)) => {
                let text = String::from_utf8_lossy(&resp.body);
                let doc = crate::browser::html::parse_html(&text);
                if resp.status_code >= 400 {
                    t.fail(
                        "browser",
                        &format!(
                            "error=http-status-{} bytes={} url={}",
                            resp.status_code,
                            resp.body.len(),
                            one_line(&resp.url)
                        ),
                    );
                } else if doc.blocks.is_empty() {
                    t.fail(
                        "browser",
                        &format!(
                            "error=no-blocks status={} bytes={} url={}",
                            resp.status_code,
                            resp.body.len(),
                            one_line(&resp.url)
                        ),
                    );
                } else {
                    t.pass(
                        "browser",
                        &format!(
                            "status={} bytes={} blocks={} title=\"{}\" url={}",
                            resp.status_code,
                            resp.body.len(),
                            doc.blocks.len(),
                            one_line(&doc.title),
                            one_line(&resp.url)
                        ),
                    );
                }
                return;
            }
            JobPoll::Done(Err(e)) => {
                t.fail("browser", &format!("error={}", one_line(&e)));
                return;
            }
            JobPoll::Pending(_) => {}
        }
        if ticks() >= deadline {
            t.fail("browser", "error=selftest timeout");
            return;
        }
        wait_tick();
    }
}

/// Fetches one URL synchronously (polling the job and sleeping between ticks).
fn fetch_http(url: &str, timeout: u64) -> Result<net::HttpResponse, String> {
    let mut job = HttpJob::start(url, timeout).map_err(String::from)?;
    let deadline = ticks() + timeout + TIMER_HZ * 30;
    loop {
        match job.step() {
            JobPoll::Done(Ok(resp)) => return Ok(resp),
            JobPoll::Done(Err(e)) => return Err(e),
            JobPoll::Pending(_) => {}
        }
        if ticks() >= deadline {
            return Err(String::from("timeout"));
        }
        wait_tick();
    }
}

/// HTML of the built-in JavaScript engine check (no network needed).
const JS_ENGINE_HTML: &str = r#"<html><head><title>Engine</title></head><body>
<h1 id="h">raw</h1><ul id="l"></ul><p id="p">x</p>
<script>
var n = 0;
function add(v) { n += v; return n; }
document.getElementById('h').textContent = 'JS-' + add(2) + '-' + add(3);
for (var i = 0; i < 3; i++) {
  var li = document.createElement('li');
  li.textContent = 'i' + i;
  document.getElementById('l').appendChild(li);
}
var ok = [3, 1, 2].sort(function(a, b) { return a - b; }).join('') === '123'
  && /^a.+z$/.test('abcz') && JSON.parse(JSON.stringify({ v: 7 })).v === 7
  && 'a,b,c'.split(',').reverse().join(',') === 'c,b,a'
if (ok) { document.getElementById('h').className = 'ok'; }
console.log('sum', add(10));
document.getElementById('h').addEventListener('click', function() {
  this.setAttribute('data-c', '1');
});
setTimeout(function() { document.title = 'Timed'; }, 50);
</script></body></html>"#;

/// CPU-side JavaScript engine check (always part of the smoke test): runs a script
/// against a DOM without any network, then verifies DOM edits, regex/JSON/array
/// built-ins, events and timers.
fn run_js_engine(t: &mut Tally) {
    use crate::browser::dom::{self, Dom};
    use crate::browser::js::Interp;
    use alloc::rc::Rc;
    use core::cell::RefCell;

    let dom_rc = Rc::new(RefCell::new(Dom::parse(JS_ENGINE_HTML)));
    let mut it = Interp::new(dom_rc.clone(), "http://example.test/engine.html");
    let scripts = {
        let d = dom_rc.borrow();
        dom::extract_scripts(&d)
    };
    let mut ran = 0usize;
    for s in &scripts {
        if let dom::ScriptItem::Inline(code) = s {
            it.run_script(code);
            ran += 1;
        }
    }
    let h_node = dom_rc.borrow().find_by_id("h");
    let text_ok = {
        let d = dom_rc.borrow();
        h_node.map(|id| d.text_content(id) == "JS-2-5").unwrap_or(false)
    };
    let (list_ok, class_ok, attr_absent) = {
        let d = dom_rc.borrow();
        let items: Vec<String> = d
            .by_tag(d.root, "li")
            .into_iter()
            .map(|id| d.text_content(id))
            .collect();
        let class_ok = h_node
            .map(|id| d.class_list_has(id, "ok"))
            .unwrap_or(false);
        let attr_absent = h_node.map(|id| !d.has_attr(id, "data-c")).unwrap_or(false);
        (
            items.len() == 3 && items[0] == "i0" && items[1] == "i1" && items[2] == "i2",
            class_ok,
            attr_absent,
        )
    };
    let console_ok = it.output.contains("sum 15");
    let allowed = h_node.map(|id| it.dispatch_click(id)).unwrap_or(false);
    let attr_after = h_node
        .map(|id| dom_rc.borrow().get_attr(id, "data-c").as_deref() == Some("1"))
        .unwrap_or(false);
    it.fire_timers(1000.0);
    let title_ok = dom_rc.borrow().document_title() == "Timed";
    let errs = it.take_errors();
    let checks = [
        ("script", ran == 1),
        ("text", text_ok),
        ("list", list_ok),
        ("class", class_ok),
        ("console", console_ok),
        ("click", attr_absent && allowed && attr_after),
        ("timer", title_ok),
        ("errors", errs.is_empty()),
    ];
    let failed: Vec<&str> = checks.iter().filter(|(_, ok)| !ok).map(|(n, _)| *n).collect();
    if failed.is_empty() {
        t.pass("js", &format!("checks={} console={}B", checks.len(), it.output.len()));
    } else {
        t.fail(
            "js",
            &format!(
                "failed={} errors={} click(absent={} allowed={} after={})",
                failed.join(","),
                one_line(&errs.join("; ")),
                attr_absent,
                allowed,
                attr_after
            ),
        );
    }
}

/// Networked JavaScript check (cmdline token smoke_js=<url>): fetches the page,
/// runs its inline and external scripts against a DOM, then checks the rendered
/// text and title.
fn run_js_net(t: &mut Tally, url: &str) {
    use crate::browser::dom::{self, Dom, ScriptItem};
    use crate::browser::html::BlockKind;
    use crate::browser::js::Interp;
    use alloc::rc::Rc;
    use core::cell::RefCell;

    let timeout = TIMER_HZ * 30;
    let resp = match fetch_http(url, timeout) {
        Ok(r) => r,
        Err(e) => {
            t.fail("js_net", &format!("error={}", one_line(&e)));
            return;
        }
    };
    let text = String::from_utf8_lossy(&resp.body);
    let dom_rc = Rc::new(RefCell::new(Dom::parse(&text)));
    let mut it = Interp::new(dom_rc.clone(), &resp.url);
    let scripts = {
        let d = dom_rc.borrow();
        dom::extract_scripts(&d)
    };
    let mut ran = 0usize;
    let mut ext_err = String::new();
    for s in &scripts {
        match s {
            ScriptItem::Inline(code) => {
                it.run_script(code);
                ran += 1;
            }
            ScriptItem::External(src) => {
                let full = crate::browser::resolve_url(&resp.url, src);
                match fetch_http(&full, timeout) {
                    Ok(r2) => {
                        let body = String::from_utf8_lossy(&r2.body);
                        it.run_script(&body);
                        ran += 1;
                    }
                    Err(e) => ext_err = e,
                }
            }
        }
    }
    it.fire_timers(2000.0);
    let mut errs = it.take_errors();
    if !ext_err.is_empty() {
        errs.push(format!("external: {}", ext_err));
    }
    let doc = dom::render(&dom_rc.borrow(), None);
    let mut rendered = String::new();
    for b in &doc.blocks {
        match &b.kind {
            BlockKind::Heading(_, s) | BlockKind::Paragraph(s) | BlockKind::ListItem(s) | BlockKind::Code(s) => {
                rendered.push_str(s)
            }
            BlockKind::Link { text, .. } => rendered.push_str(text),
            BlockKind::Rule => {}
        }
        rendered.push('\n');
    }
    let checks = [
        ("text", rendered.contains("JS-OK")),
        ("extern", rendered.contains("lib-42")),
        ("title", doc.title.contains("JS Smoke OK")),
        ("errors", errs.is_empty()),
    ];
    let failed: Vec<&str> = checks.iter().filter(|(_, ok)| !ok).map(|(n, _)| *n).collect();
    if failed.is_empty() {
        t.pass(
            "js_net",
            &format!(
                "status={} bytes={} blocks={} scripts={} title=\"{}\" url={}",
                resp.status_code,
                resp.body.len(),
                doc.blocks.len(),
                ran,
                one_line(&doc.title),
                one_line(&resp.url)
            ),
        );
    } else {
        t.fail(
            "js_net",
            &format!(
                "failed={} errors=\"{}\" blocks={} title=\"{}\"",
                failed.join(","),
                one_line(&errs.join("; ")),
                doc.blocks.len(),
                one_line(&doc.title)
            ),
        );
    }
}
/// Restores a saved CR3 when it goes out of scope, even on an early error return.
struct Cr3Guard(u64);

impl Drop for Cr3Guard {
    fn drop(&mut self) {
        unsafe {
            vmm::write_cr3(self.0);
        }
    }
}

/// Sets EFLAGS.AC around deliberate supervisor reads/writes of user pages (the VMM
/// test dereferences its own user mapping) and clears it again on drop for SMAP.
struct StacGuard;

impl StacGuard {
    fn new() -> Self {
        unsafe {
            crate::cpu::stac();
        }
        Self
    }
}

impl Drop for StacGuard {
    fn drop(&mut self) {
        unsafe {
            crate::cpu::clac();
        }
    }
}

fn check_leaf(tr: Option<Translation>, phys: u64, size: u64, what: &str) -> Result<Translation, String> {
    let tr = tr.ok_or_else(|| format!("reason={}-translate-none", what))?;
    if tr.phys != phys || tr.page_size != size {
        return Err(format!(
            "reason={}-translate-mismatch phys={:#x} expected={:#x} size={:#x}",
            what, tr.phys, phys, tr.page_size
        ));
    }
    Ok(tr)
}

/// Exercises the VMM against real hardware page tables: a kernel `Mapper` on the live
/// address space (map / translate / access / protect / unmap) and a fresh `AddressSpace`
/// (private user half, shared kernel half, CR3 switch, 2 MiB huge page split, reclamation).
fn vmm_checks() -> Result<String, String> {
    let hhdm = memory::hhdm_offset();
    if hhdm == 0 {
        return Err(String::from("reason=no-hhdm"));
    }
    let kernel_cr3 = vmm::read_cr3();
    let used_before = memory::stats().used_frames;
    let mut checks: u32 = 0;

    // ----- 1. Kernel mapper on the currently active address space -----
    let kva: u64 = 0xffff_c000_0000_0000;
    let km = Mapper::kernel(hhdm);
    if km.translate(kva).is_some() {
        return Err(format!("reason=kernel-test-address-busy va={:#x}", kva));
    }
    let frame = memory::alloc_frame().ok_or_else(|| String::from("reason=out-of-frames"))?;
    let hptr = (hhdm + frame) as *mut u64;
    unsafe { ptr::write_volatile(hptr, 0x1122_3344_5566_7788) };
    unsafe { km.map_page(kva, frame, vmm::PRESENT | vmm::WRITABLE | vmm::NO_EXECUTE) }
        .map_err(|e| format!("reason=kernel-map error={}", e))?;
    let tr = check_leaf(km.translate(kva), frame, vmm::PAGE, "kernel-map")?;
    if !tr.is_writable() || tr.is_executable() {
        return Err(format!("reason=kernel-map-flags flags={:#x}", tr.flags));
    }
    // Real load/store through the new mapping vs. the HHDM alias of the same frame.
    let via_map = unsafe { ptr::read_volatile(kva as *const u64) };
    unsafe { ptr::write_volatile(kva as *mut u64, 0xCAFE_BABE_DEAD_BEEF) };
    let via_hhdm = unsafe { ptr::read_volatile(hptr as *const u64) };
    if via_map != 0x1122_3344_5566_7788 || via_hhdm != 0xCAFE_BABE_DEAD_BEEF {
        return Err(String::from("reason=kernel-mapping-data-mismatch"));
    }
    checks += 3;

    km.protect_page(kva, vmm::PRESENT | vmm::NO_EXECUTE)
        .map_err(|e| format!("reason=kernel-protect error={}", e))?;
    let tr = check_leaf(km.translate(kva), frame, vmm::PAGE, "kernel-protect")?;
    if tr.is_writable() || tr.flags & vmm::NO_EXECUTE == 0 {
        return Err(format!("reason=kernel-protect-flags flags={:#x}", tr.flags));
    }
    if km.unmap_page(kva).map_err(|e| format!("reason=kernel-unmap error={}", e))? != frame
        || km.translate(kva).is_some()
    {
        return Err(String::from("reason=kernel-unmap-mismatch"));
    }
    memory::free_frame(frame);
    checks += 2;
    if memory::stats().used_frames != used_before {
        return Err(format!(
            "reason=kernel-leak used={} expected={}",
            memory::stats().used_frames,
            used_before
        ));
    }
    checks += 1;

    // ----- 2. AddressSpace: private user half, shared kernel half -----
    let Some(space) = AddressSpace::new() else {
        return Err(String::from("reason=address-space-alloc"));
    };
    if memory::stats().used_frames != used_before + 1 {
        return Err(format!(
            "reason=address-space-frames used={} expected={}",
            memory::stats().used_frames,
            used_before + 1
        ));
    }

    let uva: u64 = 0x0000_0000_4000_0000; // 1 GiB, low half
    let uflags = vmm::WRITABLE | vmm::NO_EXECUTE;
    let uframe = memory::alloc_frame().ok_or_else(|| String::from("reason=out-of-frames"))?;
    let uptr = (hhdm + uframe) as *mut u64;
    unsafe { ptr::write_volatile(uptr, 0xAAAA_BBBB_CCCC_DDDD) };
    space
        .map(uva, uframe, uflags)
        .map_err(|e| format!("reason=user-map error={}", e))?;
    let tr = check_leaf(space.translate(uva), uframe, vmm::PAGE, "user-map")?;
    if !tr.is_user() || !tr.is_writable() || tr.is_executable() {
        return Err(format!("reason=user-map-flags flags={:#x}", tr.flags));
    }
    if space.map(uva, uframe, uflags) != Err(VmmError::AlreadyMapped) {
        return Err(String::from("reason=user-double-map-accepted"));
    }
    if space.map(vmm::USER_LIMIT, uframe, uflags) != Err(VmmError::KernelAddress) {
        return Err(String::from("reason=user-kernel-half-map-accepted"));
    }
    if space.translate(hhdm + uframe).is_some() {
        return Err(String::from("reason=user-kernel-half-visible"));
    }
    if space.translate(uva + 0x1000).is_some() {
        return Err(String::from("reason=user-next-page-visible"));
    }
    checks += 3;

    {
        let _restore = Cr3Guard(kernel_cr3);
        // Run on the new address space: the user mapping and the shared kernel half
        // (HHDM for `uptr`, kernel text for the code doing this) must both work.
        unsafe { space.switch_to() };
        let _ac = StacGuard::new();
        let seen_user = unsafe { ptr::read_volatile(uva as *const u64) };
        unsafe { ptr::write_volatile(uva as *mut u64, 0x0123_4567_89AB_CDEF) };
        let seen_hhdm = unsafe { ptr::read_volatile(uptr as *const u64) };
        if seen_user != 0xAAAA_BBBB_CCCC_DDDD {
            return Err(format!("reason=user-read-mismatch value={:#x}", seen_user));
        }
        if seen_hhdm != 0x0123_4567_89AB_CDEF {
            return Err(format!("reason=user-write-mismatch value={:#x}", seen_hhdm));
        }
        // Read-only protection is visible through a second switch.
        space
            .protect(uva, vmm::NO_EXECUTE)
            .map_err(|e| format!("reason=user-protect error={}", e))?;
        let tr = check_leaf(space.translate(uva), uframe, vmm::PAGE, "user-protect")?;
        if tr.is_writable() || !tr.is_user() {
            return Err(format!("reason=user-protect-flags flags={:#x}", tr.flags));
        }
        unsafe { space.switch_to() };
        let _ac = StacGuard::new();
        let seen_ro = unsafe { ptr::read_volatile(uva as *const u64) };
        if seen_ro != 0x0123_4567_89AB_CDEF {
            return Err(format!("reason=user-ro-read-mismatch value={:#x}", seen_ro));
        }
        space
            .protect(uva, uflags)
            .map_err(|e| format!("reason=user-unprotect error={}", e))?;
        // Leave this block through the guard: CR3 returns to the kernel address space.
    }
    if vmm::read_cr3() & vmm::ADDR_MASK != kernel_cr3 & vmm::ADDR_MASK {
        return Err(String::from("reason=cr3-not-restored"));
    }
    checks += 3;

    let freed = space
        .unmap(uva)
        .map_err(|e| format!("reason=user-unmap error={}", e))?;
    if freed != uframe || space.translate(uva).is_some() {
        return Err(String::from("reason=user-unmap-mismatch"));
    }
    // Only the PML4 and the still-allocated `uframe` remain: the three page tables
    // (PDPT, PD, PT) were reclaimed by `unmap`.
    if memory::stats().used_frames != used_before + 2 {
        return Err(format!(
            "reason=user-unmap-reclaim used={} expected={}",
            memory::stats().used_frames,
            used_before + 2
        ));
    }
    memory::free_frame(uframe);
    checks += 2;

    // ----- 3. 2 MiB huge page, split by a 4 KiB mapping, drop reclaims all tables -----
    // The huge page maps physical 0..2 MiB as a placeholder 2 MiB-aligned range. Only the
    // single 4 KiB page that is remapped to a frame owned by this test is ever dereferenced;
    // the neighbouring entries are checked through `translate` only.
    let hva: u64 = 0x0000_0000_8000_0000; // 2 GiB, 2 MiB aligned
    let huge_used = memory::stats().used_frames; // PML4 of `space` only
    space
        .map_huge_2m(hva, 0, uflags)
        .map_err(|e| format!("reason=huge-map error={}", e))?;
    let tr = check_leaf(space.translate(hva + 0x123000), 0x123000, vmm::SIZE_2M, "huge-map")?;
    if !tr.is_user() || !tr.is_writable() || tr.is_executable() {
        return Err(format!("reason=huge-map-flags flags={:#x}", tr.flags));
    }
    if memory::stats().used_frames != huge_used + 2 {
        // PML4 already exists; a fresh PDPT + PD are needed for the huge mapping.
        return Err(format!(
            "reason=huge-map-frames used={} expected={}",
            memory::stats().used_frames,
            huge_used + 2
        ));
    }
    let sframe = memory::alloc_frame().ok_or_else(|| String::from("reason=out-of-frames"))?;
    let sptr = (hhdm + sframe) as *mut u64;
    unsafe { ptr::write_volatile(sptr, 0x5A5A_A5A5_1234_5678) };
    let split_used = memory::stats().used_frames;
    space
        .map(hva, sframe, uflags)
        .map_err(|e| format!("reason=huge-split-map error={}", e))?;
    if memory::stats().used_frames != split_used + 1 {
        // The split allocates exactly one new page table (the 4 KiB page table).
        return Err(format!(
            "reason=huge-split-frames used={} expected={}",
            memory::stats().used_frames,
            split_used + 1
        ));
    }
    let tr = check_leaf(space.translate(hva), sframe, vmm::PAGE, "huge-split-leaf")?;
    if !tr.is_user() || !tr.is_writable() || tr.is_executable() {
        return Err(format!("reason=huge-split-leaf-flags flags={:#x}", tr.flags));
    }
    let tr = check_leaf(
        space.translate(hva + vmm::SIZE_2M - vmm::PAGE),
        vmm::SIZE_2M - vmm::PAGE,
        vmm::PAGE,
        "huge-split-tail",
    )?;
    if !tr.is_user() || !tr.is_writable() || tr.flags & vmm::HUGE_PAGE != 0 {
        return Err(format!("reason=huge-split-tail-flags flags={:#x}", tr.flags));
    }
    checks += 3;

    {
        let _restore = Cr3Guard(kernel_cr3);
        // Only the remapped 4 KiB page inside the split huge page is dereferenced: the
        // neighbouring entries still point into the (not exclusively owned) 2 MiB range,
        // so those are verified through `translate` above instead of by loading from them.
        unsafe { space.switch_to() };
        let _ac = StacGuard::new();
        let seen_split = unsafe { ptr::read_volatile(hva as *const u64) };
        let seen_hhdm = unsafe { ptr::read_volatile(sptr as *const u64) };
        if seen_split != 0x5A5A_A5A5_1234_5678 {
            return Err(format!("reason=huge-split-read-mismatch value={:#x}", seen_split));
        }
        if seen_hhdm != 0x5A5A_A5A5_1234_5678 {
            return Err(format!("reason=huge-split-write-mismatch value={:#x}", seen_hhdm));
        }
    }

    let freed = space
        .unmap(hva)
        .map_err(|e| format!("reason=huge-split-unmap error={}", e))?;
    if freed != sframe || space.translate(hva).is_some() {
        return Err(String::from("reason=huge-split-unmap-mismatch"));
    }
    // Neighbours of the unmapped 4 KiB page still resolve inside the split huge page.
    check_leaf(
        space.translate(hva + vmm::PAGE),
        vmm::PAGE,
        vmm::PAGE,
        "huge-split-neighbour",
    )?;
    memory::free_frame(sframe);
    checks += 2;

    let tables_before_drop = memory::stats().used_frames;
    drop(space);
    if memory::stats().used_frames != used_before {
        return Err(format!(
            "reason=address-space-leak used={} expected={} (tables_before_drop={})",
            memory::stats().used_frames,
            used_before,
            tables_before_drop
        ));
    }
    checks += 1;

    Ok(format!(
        "checks={} leak=0 frames_reclaimed={}",
        checks,
        tables_before_drop.saturating_sub(used_before)
    ))
}

fn run_vmm(t: &mut Tally) {
    match vmm_checks() {
        Ok(detail) => t.pass("vmm", &detail),
        Err(detail) => t.fail("vmm", &one_line(&detail)),
    }
}

// ---------------------------------------------------------------------------
// Step 3 checks: ELF64 loader, ring-3 tasks, `syscall` instruction + scheduler
// ---------------------------------------------------------------------------

const USER_CODE_BASE: u64 = 0x40_0000;
/// Iterations of the busy loop in each user task; long enough to be preempted.
const USER_SPIN: u64 = 4_000_000;

/// Minimal x86_64 assembler for the ring-3 test programs.
struct UserAsm {
    code: Vec<u8>,
}

impl UserAsm {
    fn new() -> Self {
        Self { code: Vec::new() }
    }

    fn mov_rax(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xB8]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn mov_rdi(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xBF]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    /// Emits `mov rsi, imm64` and returns the file offset of the immediate (for patching).
    fn mov_rsi(&mut self, v: u64) -> usize {
        self.code.extend_from_slice(&[0x48, 0xBE]);
        let pos = self.code.len();
        self.code.extend_from_slice(&v.to_le_bytes());
        pos
    }

    fn mov_rdx(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xBA]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn mov_rcx(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xB9]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn syscall(&mut self) {
        self.code.extend_from_slice(&[0x0F, 0x05]);
    }

    fn dec_rcx(&mut self) {
        self.code.extend_from_slice(&[0x48, 0xFF, 0xC9]);
    }

    fn jnz_back(&mut self, rel: i8) {
        self.code.extend_from_slice(&[0x75, rel as u8]);
    }

    fn jmp_self(&mut self) {
        self.code.extend_from_slice(&[0xEB, 0xFE]);
    }

    fn patch_imm64(&mut self, pos: usize, v: u64) {
        self.code[pos..pos + 8].copy_from_slice(&v.to_le_bytes());
    }
}

/// Wraps raw machine code in a minimal static ELF64 image: one RX `PT_LOAD` segment
/// whose virtual address is `USER_CODE_BASE` and whose file offset is `0x1000`.
fn wrap_user_elf(code: &[u8]) -> Vec<u8> {
    wrap_user_elf_flags(code, 5)
}

/// Like `wrap_user_elf` but with explicit `p_flags` (used to craft a W+X image).
fn wrap_user_elf_flags(code: &[u8], p_flags: u32) -> Vec<u8> {
    const SEG_OFF: usize = 0x1000;
    let mut image = Vec::new();
    image.resize(SEG_OFF, 0u8);
    image[0..4].copy_from_slice(b"\x7fELF");
    image[4] = 2; // ELFCLASS64
    image[5] = 1; // ELFDATA2LSB
    image[6] = 1; // EV_CURRENT
    image[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    image[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
    image[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    image[24..32].copy_from_slice(&USER_CODE_BASE.to_le_bytes()); // e_entry
    image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    image[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    image[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    image[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header (ELF64_Phdr) at offset 64.
    let ph = 64;
    image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    image[ph + 4..ph + 8].copy_from_slice(&p_flags.to_le_bytes()); // segment permissions
    image[ph + 8..ph + 16].copy_from_slice(&(SEG_OFF as u64).to_le_bytes()); // p_offset
    image[ph + 16..ph + 24].copy_from_slice(&USER_CODE_BASE.to_le_bytes()); // p_vaddr
    image[ph + 24..ph + 32].copy_from_slice(&USER_CODE_BASE.to_le_bytes()); // p_paddr
    image[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
    image[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz
    image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    image.extend_from_slice(code);
    image
}

/// Builds a ring-3 program that writes `start` to fd 1, spins (so the timer can
/// preempt it), writes `end`, and exits with `exit_code`.
fn build_user_elf(start: &[u8], end: &[u8], spin: u64, exit_code: u64) -> Vec<u8> {
    let mut a = UserAsm::new();
    // write(1, start, start.len())
    a.mov_rax(1);
    a.mov_rdi(1);
    let start_patch = a.mov_rsi(0);
    a.mov_rdx(start.len() as u64);
    a.syscall();
    // spin: mov rcx, spin; loop: dec rcx; jnz loop
    a.mov_rcx(spin);
    a.dec_rcx();
    a.jnz_back(-5);
    // write(1, end, end.len())
    a.mov_rax(1);
    a.mov_rdi(1);
    let end_patch = a.mov_rsi(0);
    a.mov_rdx(end.len() as u64);
    a.syscall();
    // exit(exit_code)
    a.mov_rax(2);
    a.mov_rdi(exit_code);
    a.syscall();
    a.jmp_self();

    let start_off = a.code.len();
    a.code.extend_from_slice(start);
    let end_off = a.code.len();
    a.code.extend_from_slice(end);
    a.patch_imm64(start_patch, USER_CODE_BASE + start_off as u64);
    a.patch_imm64(end_patch, USER_CODE_BASE + end_off as u64);
    wrap_user_elf(&a.code)
}

fn task_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;
    task::clear_output();

    // --- ELF loader validation (on fresh address spaces) ---
    let elf_a = build_user_elf(b"USER:a:start\n", b"USER:a:end\n", USER_SPIN, 42);
    let elf_b = build_user_elf(b"USER:b:start\n", b"USER:b:end\n", USER_SPIN, 7);

    let space_a = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    if elf::load(&[0u8; 64], &space_a).err() != Some(ElfError::BadMagic) {
        return Err(String::from("reason=elf-bad-magic-accepted"));
    }
    let mut kva_elf = elf_a.clone();
    // Point the segment at a kernel address: the loader must refuse it.
    kva_elf[64 + 16..64 + 24].copy_from_slice(&0xffff_8000_0000_0000u64.to_le_bytes());
    if elf::load(&kva_elf, &space_a).err() != Some(ElfError::AddressOutOfRange) {
        return Err(String::from("reason=elf-kernel-segment-accepted"));
    }
    if space_a.translate(USER_CODE_BASE).is_some() {
        return Err(String::from("reason=elf-failed-load-left-mapping"));
    }

    let info_a = elf::load(&elf_a, &space_a).map_err(|e| format!("reason=elf-load-a error={}", e.as_str()))?;
    if info_a.entry != USER_CODE_BASE || info_a.segments != 1 || info_a.pages != 1 {
        return Err(format!(
            "reason=elf-info entry={:#x} segments={} pages={}",
            info_a.entry, info_a.segments, info_a.pages
        ));
    }
    let tr = space_a.translate(info_a.entry).ok_or_else(|| String::from("reason=elf-entry-unmapped"))?;
    if !tr.is_user() || !tr.is_executable() || tr.is_writable() {
        return Err(format!("reason=elf-entry-flags flags={:#x}", tr.flags));
    }
    // The stack must not exist before spawn (spawn maps it).
    if space_a.translate(task::USER_STACK_TOP - 8).is_some() {
        return Err(String::from("reason=task-stack-pre-mapped"));
    }

    let id_a = task::spawn_user("task-a", info_a.entry, space_a).map_err(|e| format!("reason=spawn-a error={}", e))?;
    let space_b = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    let info_b = elf::load(&elf_b, &space_b).map_err(|e| format!("reason=elf-load-b error={}", e.as_str()))?;
    let id_b = task::spawn_user("task-b", info_b.entry, space_b).map_err(|e| format!("reason=spawn-b error={}", e))?;

    // Task that reads a kernel address: must die with #PF (vector 14).
    let mut pf = UserAsm::new();
    pf.code.extend_from_slice(&[0x48, 0xA1]);
    pf.code.extend_from_slice(&0xffff_ffff_8000_0000u64.to_le_bytes());
    pf.jmp_self();
    let space_pf = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    let info_pf = elf::load(&wrap_user_elf(&pf.code), &space_pf)
        .map_err(|e| format!("reason=elf-load-pf error={}", e.as_str()))?;
    let id_pf = task::spawn_user("task-pagefault", info_pf.entry, space_pf)
        .map_err(|e| format!("reason=spawn-pf error={}", e))?;

    // Task that runs a privileged instruction (`cli`): must die with #GP (vector 13).
    let mut gp = UserAsm::new();
    gp.code.push(0xFA); // cli
    gp.jmp_self();
    let space_gp = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    let info_gp = elf::load(&wrap_user_elf(&gp.code), &space_gp)
        .map_err(|e| format!("reason=elf-load-gp error={}", e.as_str()))?;
    let id_gp = task::spawn_user("task-privileged", info_gp.entry, space_gp)
        .map_err(|e| format!("reason=spawn-gp error={}", e))?;

    let alive = task::alive();
    if alive > 4 {
        return Err(format!("reason=task-alive-count count={}", alive));
    }

    // Let the timer preempt the kernel and run the tasks; every tick round-robins.
    let deadline = ticks() + TIMER_HZ * 20;
    let mut timed_out = false;
    while task::alive() > 0 {
        if ticks() >= deadline {
            task::kill_all();
            timed_out = true;
            break;
        }
        wait_tick();
    }

    let summaries = task::reap_finished();
    if timed_out {
        return Err(format!("reason=task-timeout reaped={}", summaries.len()));
    }
    if summaries.len() != 4 {
        return Err(format!("reason=task-reap-count count={}", summaries.len()));
    }
    let (mut saw_a, mut saw_b, mut saw_pf, mut saw_gp) = (false, false, false, false);
    for s in &summaries {
        match s.name {
            "task-a" => {
                if s.id != id_a || s.exit_code != 42 || s.fault.is_some() {
                    return Err(format!("reason=task-a-result id={} exit={} fault={:?}", s.id, s.exit_code, s.fault));
                }
                saw_a = true;
            }
            "task-b" => {
                if s.id != id_b || s.exit_code != 7 || s.fault.is_some() {
                    return Err(format!("reason=task-b-result id={} exit={} fault={:?}", s.id, s.exit_code, s.fault));
                }
                saw_b = true;
            }
            "task-pagefault" => {
                if s.id != id_pf || s.fault != Some(14) {
                    return Err(format!("reason=task-pagefault-not-killed id={} fault={:?}", s.id, s.fault));
                }
                saw_pf = true;
            }
            "task-privileged" => {
                if s.id != id_gp || s.fault != Some(13) {
                    return Err(format!("reason=task-privileged-not-killed id={} fault={:?}", s.id, s.fault));
                }
                saw_gp = true;
            }
            other => return Err(format!("reason=task-unexpected name={}", other)),
        }
    }
    if !(saw_a && saw_b && saw_pf && saw_gp) {
        return Err(String::from("reason=task-missing-summary"));
    }

    // Syscall `write` output captured on the kernel side must contain all four lines.
    let out = task::output_copy();
    let text = core::str::from_utf8(&out).map_err(|_| String::from("reason=task-output-not-utf8"))?;
    for needle in ["USER:a:start\n", "USER:a:end\n", "USER:b:start\n", "USER:b:end\n"] {
        if !text.contains(needle) {
            return Err(format!(
                "reason=task-output-missing needle={} output={}",
                one_line(needle),
                one_line(text)
            ));
        }
    }

    // All user frames, page tables and kernel stacks must be back with the PMM.
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=task-leak used={} expected={}",
            used_after, used_before
        ));
    }

    Ok(format!(
        "elf=ok ring3=ok syscall=ok tasks=4 exit_a=42 exit_b=7 faults=14,13 switches={} leak=0",
        task::switches()
    ))
}

// ---------------------------------------------------------------------------
// Memory-hardening checks: ASLR, W^X, SMEP/SMAP
// ---------------------------------------------------------------------------

/// Minimal ET_DYN (PIE) image: RX code at vaddr 0, RW data at vaddr 0x1000 with a
/// PT_DYNAMIC table and one R_X86_64_RELATIVE relocation at vaddr 0x1300 (addend 0x42).
fn build_pie_elf() -> Vec<u8> {
    const SEG1_OFF: usize = 0x1000;
    const SEG2_OFF: usize = 0x2000;
    let mut image = Vec::new();
    image.resize(SEG2_OFF + 0x1000, 0u8);
    image[0..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    image[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[24..32].copy_from_slice(&0u64.to_le_bytes()); // e_entry offset 0
    image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[54..56].copy_from_slice(&56u16.to_le_bytes());
    image[56..58].copy_from_slice(&3u16.to_le_bytes());

    let mut ph = |idx: usize, p_type: u32, flags: u32, off: u64, vaddr: u64, size: u64| {
        let b = 64 + idx * 56;
        image[b..b + 4].copy_from_slice(&p_type.to_le_bytes());
        image[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
        image[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
        image[b + 16..b + 24].copy_from_slice(&vaddr.to_le_bytes());
        image[b + 24..b + 32].copy_from_slice(&vaddr.to_le_bytes());
        image[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
        image[b + 40..b + 48].copy_from_slice(&size.to_le_bytes());
        image[b + 48..b + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    ph(0, 1, 5, SEG1_OFF as u64, 0, 0x1000);
    ph(1, 1, 6, SEG2_OFF as u64, 0x1000, 0x1000);
    ph(2, 2, 6, (SEG2_OFF + 0x100) as u64, 0x1100, 64);

    image[SEG1_OFF] = 0xEB; // jmp $
    image[SEG1_OFF + 1] = 0xFE;
    let dyn_off = SEG2_OFF + 0x100;
    for (i, (tag, val)) in [(7u64, 0x1200u64), (8, 24), (9, 24), (0, 0)]
        .into_iter()
        .enumerate()
    {
        image[dyn_off + i * 16..dyn_off + i * 16 + 8].copy_from_slice(&tag.to_le_bytes());
        image[dyn_off + i * 16 + 8..dyn_off + i * 16 + 16].copy_from_slice(&val.to_le_bytes());
    }
    let rela_off = SEG2_OFF + 0x200;
    image[rela_off..rela_off + 8].copy_from_slice(&0x1300u64.to_le_bytes());
    image[rela_off + 8..rela_off + 16].copy_from_slice(&8u64.to_le_bytes());
    image[rela_off + 16..rela_off + 24].copy_from_slice(&0x42u64.to_le_bytes());
    image
}

fn aslr_checks() -> Result<String, String> {
    let mut pids = [0u32; 2];
    for (i, name) in ["aslr-a", "aslr-b"].into_iter().enumerate() {
        pids[i] = program::spawn_path_named(name, "/bin/hello", &["hello"], None)
            .map_err(|e| format!("reason=spawn-{} error={}", name, e))?;
    }
    let la = task::layout_of(pids[0]).ok_or_else(|| String::from("reason=layout-a-missing"))?;
    let lb = task::layout_of(pids[1]).ok_or_else(|| String::from("reason=layout-b-missing"))?;

    let min_top = task::USER_STACK_TOP - task::ASLR_STACK_SPAN_PAGES * vmm::PAGE;
    for (which, l, pid) in [("a", la, pids[0]), ("b", lb, pids[1])] {
        if l.stack_top & (vmm::PAGE - 1) != 0 {
            return Err(format!("reason=stack-unaligned which={} top={:#x}", which, l.stack_top));
        }
        if l.stack_top < min_top || l.stack_top >= task::USER_STACK_TOP {
            return Err(format!("reason=stack-out-of-range which={} top={:#x}", which, l.stack_top));
        }
        if l.mmap_base < task::MMAP_BASE
            || l.mmap_base >= task::MMAP_BASE + task::ASLR_MMAP_SPAN_PAGES * vmm::PAGE
            || l.mmap_base & (vmm::PAGE - 1) != 0
        {
            return Err(format!("reason=mmap-base-invalid which={} base={:#x}", which, l.mmap_base));
        }
        let tr = task::translate_of(pid, l.stack_top - 8)
            .ok_or_else(|| format!("reason=stack-unmapped which={}", which))?;
        if !tr.is_user() || !tr.is_writable() || tr.is_executable() {
            return Err(format!("reason=stack-flags which={} flags={:#x}", which, tr.flags));
        }
        match task::write_exec_pages_of(pid) {
            Some(0) => {}
            Some(n) => return Err(format!("reason=loaded-wx-pages which={} count={}", which, n)),
            None => return Err(format!("reason=wx-audit-missing which={}", which)),
        }
    }
    if la.stack_top == lb.stack_top {
        return Err(format!("reason=stack-bases-equal top={:#x}", la.stack_top));
    }
    if la.mmap_base == lb.mmap_base {
        return Err(format!("reason=mmap-bases-equal base={:#x}", la.mmap_base));
    }

    // PIE path: ET_DYN image gets a random load bias and relative relocations applied.
    let pie = build_pie_elf();
    let s1 = AddressSpace::new().ok_or_else(|| String::from("reason=pie-space-alloc"))?;
    let i1 = elf::load(&pie, &s1).map_err(|e| format!("reason=pie-load-1 error={}", e.as_str()))?;
    let s2 = AddressSpace::new().ok_or_else(|| String::from("reason=pie-space-alloc"))?;
    let i2 = elf::load(&pie, &s2).map_err(|e| format!("reason=pie-load-2 error={}", e.as_str()))?;
    if i1.load_bias == i2.load_bias {
        return Err(format!("reason=pie-bias-equal bias={:#x}", i1.load_bias));
    }
    if i1.load_bias & (vmm::PAGE - 1) != 0 || i1.entry != i1.load_bias {
        return Err(format!("reason=pie-bias-invalid bias={:#x} entry={:#x}", i1.load_bias, i1.entry));
    }
    if i1.relocs_applied != 1 {
        return Err(format!("reason=pie-relocs count={}", i1.relocs_applied));
    }
    let tr = s1
        .translate(i1.load_bias + 0x1300)
        .ok_or_else(|| String::from("reason=pie-reloc-unmapped"))?;
    let hhdm = memory::hhdm_offset();
    let relocated = unsafe { ptr::read_unaligned((hhdm + tr.phys) as *const u64) };
    let expected = i1.load_bias.wrapping_add(0x42);
    if relocated != expected {
        return Err(format!(
            "reason=pie-reloc-mismatch value={:#x} expected={:#x}",
            relocated, expected
        ));
    }
    s1.unmap_all();
    drop(s1);
    s2.unmap_all();
    drop(s2);

    let summaries = wait_all_tasks(TIMER_HZ * 10)?;
    for pid in pids {
        let s = summaries
            .iter()
            .find(|s| s.id == pid)
            .ok_or_else(|| format!("reason=summary-missing pid={}", pid))?;
        if s.exit_code != 0 || s.fault.is_some() {
            return Err(format!(
                "reason=aslr-child-exit pid={} exit={} fault={:?}",
                pid, s.exit_code, s.fault
            ));
        }
    }

    Ok(format!(
        "stack_a={:#x} stack_b={:#x} mmap_a={:#x} mmap_b={:#x} pie_bias={:#x} relocs={}",
        la.stack_top, lb.stack_top, la.mmap_base, lb.mmap_base, i1.load_bias, i1.relocs_applied
    ))
}

fn run_aslr(t: &mut Tally) {
    match aslr_checks() {
        Ok(detail) => t.pass("aslr", &detail),
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("aslr", &one_line(&detail));
        }
    }
}

fn wx_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;
    let space = AddressSpace::new().ok_or_else(|| String::from("reason=wx-space-alloc"))?;

    // A W+X ELF segment must be refused before anything is mapped.
    let wx_elf = wrap_user_elf_flags(&[0xEB, 0xFE], 7);
    if elf::load(&wx_elf, &space).err() != Some(ElfError::WriteExecSegment) {
        return Err(String::from("reason=wx-elf-accepted"));
    }
    if space.translate(USER_CODE_BASE).is_some() {
        return Err(String::from("reason=wx-elf-left-mapping"));
    }

    // VMM must refuse W+X mappings and protections outright.
    let frame = memory::alloc_frame().ok_or_else(|| String::from("reason=wx-out-of-frames"))?;
    let base = 0x4000_0000u64;
    if space.map(base, frame, vmm::WRITABLE) != Err(VmmError::WriteExec) {
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-map-accepted"));
    }
    if space.map(base, frame, vmm::WRITABLE | vmm::NO_EXECUTE).is_err() {
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-rw-rejected"));
    }
    if space.protect(base, vmm::WRITABLE) != Err(VmmError::WriteExec) {
        let _ = space.unmap(base);
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-protect-accepted"));
    }
    if space.map_huge_2m(0x8000_0000, 0, vmm::WRITABLE) != Err(VmmError::WriteExec) {
        let _ = space.unmap(base);
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-huge-accepted"));
    }
    let tr = space
        .translate(base)
        .ok_or_else(|| String::from("reason=wx-rw-page-missing"))?;
    if tr.is_executable() || !tr.is_writable() {
        let _ = space.unmap(base);
        memory::free_frame(frame);
        return Err(format!("reason=wx-rw-page-flags flags={:#x}", tr.flags));
    }
    let mapped_wx = space.write_exec_pages();
    let freed = space.unmap(base);
    memory::free_frame(frame);
    drop(space);
    if freed != Ok(frame) || mapped_wx != 0 {
        return Err(format!("reason=wx-audit mapped_wx={}", mapped_wx));
    }
    if memory::stats().used_frames != used_before {
        return Err(format!(
            "reason=wx-leak used={} expected={}",
            memory::stats().used_frames,
            used_before
        ));
    }
    Ok(String::from("elf_wx=rejected vmm_wx=rejected rw_page=nx loaded_process_wx=0"))
}

fn run_wx(t: &mut Tally) {
    match wx_checks() {
        Ok(detail) => t.pass("wx", &detail),
        Err(detail) => t.fail("wx", &one_line(&detail)),
    }
}

fn cpu_checks() -> Result<String, String> {
    let (smep_sup, smap_sup, smep_on, smap_on) = crate::cpu::state();
    let cr4 = crate::cpu::read_cr4();
    if (cr4 & crate::cpu::CR4_SMEP != 0) != smep_on || (cr4 & crate::cpu::CR4_SMAP != 0) != smap_on {
        return Err(format!(
            "reason=cr4-state-mismatch smep={} smap={} cr4={:#x}",
            smep_on, smap_on, cr4
        ));
    }
    if smep_sup && !smep_on {
        return Err(String::from("reason=smep-supported-but-off"));
    }
    if smap_sup && !smap_on {
        return Err(String::from("reason=smap-supported-but-off"));
    }
    Ok(format!(
        "smep={} smap={} cpuid_support={},{} cr4={:#x}",
        if smep_on { "on" } else { "off" },
        if smap_on { "on" } else { "off" },
        smep_sup,
        smap_sup,
        cr4
    ))
}

fn run_cpu(t: &mut Tally) {
    match cpu_checks() {
        Ok(detail) => t.pass("cpu", &detail),
        Err(detail) => t.fail("cpu", &one_line(&detail)),
    }
}

fn run_task(t: &mut Tally) {
    match task_checks() {
        Ok(detail) => t.pass("task", &detail),
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("task", &one_line(&detail));
        }
    }
}

// ---------------------------------------------------------------------------
// Step 4 checks: exec/spawn/wait, file syscalls and the ring-3 shell running
// from the boot FAT32 volume
// ---------------------------------------------------------------------------

/// Shell script run by the first shell check: builtin echo, spawned programs,
/// file reads/listings, a faulting child followed by a normal command, a failed
/// open followed by a normal command.
const SHELL_SCRIPT: &str = "echo SHELL:START; hello; cat /hello.txt; ls /; ls /bin; /bin/echo SPAWN:OK; /bin/crash; echo AFTER:CRASH; cat /missing.txt; echo SHELL:END";

/// Waits until no task is alive (or the deadline passes), kills everything on
/// timeout and returns the reaped summaries.
fn wait_all_tasks(timeout_ticks: u64) -> Result<Vec<task::TaskSummary>, String> {
    let deadline = ticks() + timeout_ticks;
    let mut timed_out = false;
    while task::alive() > 0 {
        if ticks() >= deadline {
            task::kill_all();
            timed_out = true;
            break;
        }
        wait_tick();
    }
    let summaries = task::reap_finished();
    if timed_out {
        return Err(format!("reason=shell-timeout reaped={}", summaries.len()));
    }
    Ok(summaries)
}

/// Runs one \`sh -c <script>\` from the boot volume as a root task and returns the
/// captured output text. Fails with a reason when the shell did not exit cleanly.
fn run_sh(script: &str, timeout_ticks: u64) -> Result<String, String> {
    task::clear_output();
    program::spawn_path_named("sh", "/bin/sh", &["sh", "-c", script], None)
        .map_err(|e| format!("reason=spawn-sh error={}", e))?;
    let summaries = wait_all_tasks(timeout_ticks)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=shell-output-not-utf8"))?
        .into();
    // The root shell is reaped by the kernel with its exit status; children were
    // either collected by the shell's `wait` or faulted while the shell waited, so
    // its summary is the one named "sh".
    let Some(s) = summaries.iter().find(|s| s.name == "sh") else {
        return Err(format!(
            "reason=shell-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(c) = s.fault {
        return Err(format!("reason=shell-fault vector={} output={}", c, one_line(&text)));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=shell-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    Ok(text)
}

fn shell_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let used_before = memory::stats().used_frames;

    // --- Run 1: script with builtins, spawned children, fault and error handling ---
    let text = run_sh(SHELL_SCRIPT, TIMER_HZ * 30)?;
    // Directory listings may show short names in either case (LFN vs. NT lowercase
    // flags), so the needle check is case-insensitive (all needles are ASCII).
    let text_lc = text.to_ascii_lowercase();
    let needles = [
        "shell:start\n",
        "hello from rust userland",
        "hello:from:fat32",
        "bin/\n",
        "hello.txt\n",
        "\nsh\n",
        "\ncrash\n",
        "spawn:ok\n",
        "fault vector=14",
        "after:crash\n",
        "shell:end",
    ];
    for needle in needles {
        if !text_lc.contains(needle) {
            return Err(format!(
                "reason=shell-output-missing needle={} output={}",
                one_line(needle),
                one_line(&text)
            ));
        }
    }
    // The missing-file error must be reported after AFTER:CRASH (so the failed cat
    // neither killed the shell nor stopped the script) and before the final marker.
    match (
        text.find("missing.txt"),
        text.find("AFTER:CRASH"),
        text.find("SHELL:END"),
    ) {
        (Some(missing), Some(after), Some(end)) if after < missing && missing < end => {}
        _ => {
            return Err(format!(
                "reason=shell-order output={}",
                one_line(&text)
            ));
        }
    }

    // --- Run 2: exec replaces the shell with another program ---
    let text2 = run_sh("exec /bin/echo EXEC:OK", TIMER_HZ * 10)?;
    if !text2.contains("EXEC:OK") {
        return Err(format!(
            "reason=shell-exec-missing output={}",
            one_line(&text2)
        ));
    }
    if text2.contains("SHELL:") {
        return Err(String::from("reason=shell-exec-not-replaced"));
    }

    // --- Run 3: exec of a missing program fails and leaves the shell alive ---
    let text3 = run_sh("exec /bin/nope; echo STILL:ALIVE", TIMER_HZ * 10)?;
    if !text3.contains("STILL:ALIVE") {
        return Err(format!(
            "reason=shell-bad-exec-missing output={}",
            one_line(&text3)
        ));
    }

    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=shell-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!(
        "scripts=3 spawn=ok exec=ok fault=14 wait=ok files=ok leak=0 switches={}",
        task::switches()
    ))
}

fn run_shell(t: &mut Tally) {
    match shell_checks() {
        Ok(detail) => t.pass("shell", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("shell", "reason=no-boot-volume");
        }
        Err(detail) => t.fail("shell", &one_line(&detail)),
    }
}

// ---------------------------------------------------------------------------
// Sandbox checks: per-task capability masks filter syscalls
// ---------------------------------------------------------------------------

fn sandbox_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let denials_before = crate::sandbox::denial_count();

    // (a) Permitted syscalls under `-c fs-read`: read a file and list a directory.
    let permit = run_sh(
        "sandbox -c fs-read /bin/cat /hello.txt; sandbox -c fs-read /bin/ls /; echo SBX:PERMIT",
        TIMER_HZ * 20,
    )?;
    let permit_lc = permit.to_ascii_lowercase();
    for needle in ["hello:from:fat32", "bin/", "sbx:permit"] {
        if !permit_lc.contains(needle) {
            return Err(format!(
                "reason=sandbox-permit-missing needle={} output={}",
                one_line(needle),
                one_line(&permit)
            ));
        }
    }

    // (b) Denied syscalls: fs-write dropped -> `touch` fails; net dropped -> `wget`
    // cannot even create a socket. The script continues afterwards.
    let deny = run_sh(
        "sandbox -c fs-read /bin/touch /sbx_denied.txt; sandbox -c fs-read /bin/wget http://127.0.0.1:1/; echo SBX:AFTER-DENY",
        TIMER_HZ * 20,
    )?;
    let deny_lc = deny.to_ascii_lowercase();
    for needle in [
        "touch: /sbx_denied.txt: cannot create",
        "wget: socket failed",
        "sbx:after-deny",
    ] {
        if !deny_lc.contains(needle) {
            return Err(format!(
                "reason=sandbox-deny-missing needle={} output={}",
                one_line(needle),
                one_line(&deny)
            ));
        }
    }
    if program::read_file("/sbx_denied.txt").is_ok() {
        let _ = program::delete_file("/sbx_denied.txt");
        return Err(String::from("reason=sandbox-write-not-blocked"));
    }

    // (c) Direct check of the denial error code and irreversible cap drop.
    let probe = run_sh(
        "sandbox -c fs-read /bin/sandbox probe; sandbox caps",
        TIMER_HZ * 20,
    )?;
    let probe_lc = probe.to_ascii_lowercase();
    for needle in [
        "sandbox: probe caps=0x1 [fs-read]",
        "sandbox: probe fs-read=allowed",
        "sandbox: probe net=denied code=err_cap_denied",
        "sandbox: probe caps-drop=ok",
        "sandbox: probe caps=0x1 [fs-read]", // caps unchanged after dropping an absent bit
        "sandbox: caps=0xfff [all]",         // normal (unsandboxed) task keeps all caps
    ] {
        if !probe_lc.contains(needle) {
            return Err(format!(
                "reason=sandbox-probe-missing needle={} output={}",
                one_line(needle),
                one_line(&probe)
            ));
        }
    }

    // (d) Visibility: task listing shows name and capability list.
    let list = run_sh("sandbox -c fs-read /bin/sandbox list", TIMER_HZ * 20)?;
    let list_lc = list.to_ascii_lowercase();
    if !list_lc.contains("caps=0x1 [fs-read]") || !list_lc.contains("name=sh") {
        return Err(format!(
            "reason=sandbox-list-missing output={}",
            one_line(&list)
        ));
    }

    // (e) Unsandboxed path still works, and explicit fs-write allows writes.
    let normal = run_sh(
        "touch /sbx_normal.txt; sandbox -c fs-write,fs-read /bin/touch /sbx_wr.txt; echo SBX:NORMAL",
        TIMER_HZ * 20,
    )?;
    if !normal.to_ascii_lowercase().contains("sbx:normal")
        || program::read_file("/sbx_normal.txt").is_err()
        || program::read_file("/sbx_wr.txt").is_err()
    {
        let _ = program::delete_file("/sbx_normal.txt");
        let _ = program::delete_file("/sbx_wr.txt");
        return Err(format!(
            "reason=sandbox-normal-path-failed output={}",
            one_line(&normal)
        ));
    }
    let _ = program::delete_file("/sbx_normal.txt");
    let _ = program::delete_file("/sbx_wr.txt");

    let denials = crate::sandbox::denial_count().saturating_sub(denials_before);
    if denials < 2 {
        return Err(format!("reason=sandbox-audit-count denials={}", denials));
    }
    Ok(format!(
        "caps=12 permit=ok deny=fs-write+net code=ERR_CAP_DENIED probe=ok list=ok normal=ok audit_denied={} switches={}",
        denials,
        task::switches()
    ))
}

fn run_sandbox(t: &mut Tally) {
    match sandbox_checks() {
        Ok(detail) => t.pass("sandbox", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("sandbox", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("sandbox", &one_line(&detail));
        }
    }
}

// ---------------------------------------------------------------------------
// Step 5 checks: /bin/init service manager (service table, crash restart, svc tool)
// ---------------------------------------------------------------------------

fn init_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    crate::service::reset();
    task::clear_output();
    program::spawn_path_named("init", "/bin/init", &["init"], None)
        .map_err(|e| format!("reason=spawn-init error={}", e))?;

    let deadline = ticks() + TIMER_HZ * 30;
    let mut phase = 0u8;
    let mut restarted = false;
    let mut crashed_status_ok = false;
    let mut stop_restarts = 0u32;
    let mut stop_hold_until = 0u64;
    let mut log_snapshot = String::new();

    while ticks() < deadline {
        let snap = crate::service::snapshot();
        let hello = snap.iter().find(|s| s.name == "hello").cloned();
        let crasher = snap.iter().find(|s| s.name == "crasher").cloned();
        match phase {
            0 => {
                if let (Some(h), Some(c)) = (hello.as_ref(), crasher.as_ref())
                    && h.restarts >= 1
                    && c.restarts >= 1
                {
                    crashed_status_ok = c.status & task::WAIT_FAULT_BIT != 0
                        && (c.status & !task::WAIT_FAULT_BIT) == 14;
                    restarted = true;
                    log_snapshot = String::from_utf8_lossy(&task::output_copy()).into_owned();
                    crate::service::request_control(crate::service::CTRL_STOP, "crasher")
                        .map_err(|e| format!("reason=control-queue error={}", e))?;
                    phase = 1;
                }
            }
            1 => {
                if let Some(c) = crasher {
                    if c.state == crate::service::STATE_STOPPED {
                        stop_restarts = c.restarts;
                        stop_hold_until = ticks() + TIMER_HZ * 2;
                        phase = 2;
                    }
                }
            }
            2 => {
                if let Some(c) = crasher
                    && (c.restarts != stop_restarts
                        || c.state != crate::service::STATE_STOPPED)
                {
                    task::kill_all();
                    let _ = task::reap_finished();
                    return Err(format!(
                        "reason=init-stop-not-sticky state={} restarts={} expected={}",
                        c.state, c.restarts, stop_restarts
                    ));
                }
                if ticks() >= stop_hold_until {
                    break;
                }
            }
            _ => break,
        }
        wait_tick();
    }
    if !restarted || phase < 2 {
        let snap = crate::service::snapshot();
        let services: Vec<String> = snap
            .iter()
            .map(|s| format!("{}:{}:r{}", s.name, s.state_name(), s.restarts))
            .collect();
        task::kill_all();
        let _ = task::reap_finished();
        return Err(format!(
            "reason=init-timeout phase={} services={}",
            phase,
            services.join(",")
        ));
    }
    if !crashed_status_ok {
        task::kill_all();
        let _ = task::reap_finished();
        return Err(String::from("reason=init-crash-status-not-fault14"));
    }

    let lc = log_snapshot.to_ascii_lowercase();
    for needle in [
        "/etc/services",
        "2 entries",
        "[init] start hello",
        "[init] start crasher",
        "crasher faulted (vector=14)",
        "restart 1/3",
    ] {
        if !lc.contains(needle) {
            task::kill_all();
            let _ = task::reap_finished();
            return Err(format!(
                "reason=init-log-missing needle={} log={}",
                one_line(needle),
                one_line(&log_snapshot)
            ));
        }
    }

    // All remaining tasks (init plus its services) are killed and reaped.
    task::kill_all();
    let _ = task::reap_finished();

    // `svc list` shows the registry through the user-visible tool.
    task::clear_output();
    program::spawn_path_named("svc", "/bin/svc", &["svc", "list"], None)
        .map_err(|e| format!("reason=spawn-svc error={}", e))?;
    let _ = wait_all_tasks(TIMER_HZ * 5)?;
    let svc_out = String::from_utf8_lossy(&task::output_copy()).into_owned();
    let svc_lc = svc_out.to_ascii_lowercase();
    for needle in ["hello", "crasher", "state=stopped"] {
        if !svc_lc.contains(needle) {
            return Err(format!(
                "reason=svc-list-missing needle={} output={}",
                one_line(needle),
                one_line(&svc_out)
            ));
        }
    }
    crate::service::reset();
    Ok(format!(
        "table=/etc/services services=2 restarts=hello+crasher fault=14 stop=ok svc_list=ok switches={}",
        task::switches()
    ))
}

fn run_init(t: &mut Tally) {
    match init_checks() {
        Ok(detail) => t.pass("init", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("init", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            crate::service::reset();
            t.fail("init", &one_line(&detail));
        }
    }
}

/// Ring-3 socket check (cmdline token smoke_net=<url>): spawns /bin/wget, which
/// opens a smoltcp-backed TCP socket through the socket syscalls, connects to the
/// local test server and prints the HTTP body.
fn run_socket_r3(t: &mut Tally, url: &str) {
    if !program::has_boot_volume() {
        t.skip("socket", "reason=no-boot-volume");
        return;
    }
    task::clear_output();
    if let Err(e) = program::spawn_path_named("wget", "/bin/wget", &["wget", url], None) {
        t.fail("socket", &format!("error=spawn-wget {}", one_line(e)));
        return;
    }
    let summaries = match wait_all_tasks(TIMER_HZ * 20) {
        Ok(s) => s,
        Err(e) => {
            t.fail("socket", &format!("error={}", one_line(&e)));
            return;
        }
    };
    let out = String::from_utf8_lossy(&task::output_copy()).into_owned();
    let code = summaries
        .iter()
        .find(|s| s.name == "wget")
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    if code == 0 && out.contains("SOCKET-OK") {
        t.pass(
            "socket",
            &format!("tool=wget bytes={} body=SOCKET-OK url={}", out.len(), one_line(url)),
        );
    } else {
        t.fail(
            "socket",
            &format!(
                "tool=wget exit={} output={} url={}",
                code,
                one_line(&out),
                one_line(url)
            ),
        );
    }
}

fn run_audio(t: &mut Tally) {
    let Some(info) = crate::ac97::info() else {
        t.fail("audio", "reason=controller-not-found");
        return;
    };
    let ids = format!(
        "pci={:02x}:{:02x} dev={:04x}:{:04x} nam={:#x} nabm={:#x} codec={:#06x} ext={:#06x} rate={}",
        info.pci_bus,
        info.pci_slot,
        info.vendor_id,
        info.device_id,
        info.nam_base,
        info.nabm_base,
        info.codec_id,
        info.ext_id,
        info.sample_rate
    );
    if !info.codec_ready {
        t.fail("audio", &format!("reason=codec-not-ready {}", ids));
        return;
    }
    let ok = crate::ac97::play_tone(440, 80);
    let Some(s) = crate::ac97::last_stats() else {
        t.fail("audio", "reason=no-playback-stats");
        return;
    };
    if !(ok && s.completed && s.samples > 0 && s.civ == s.lvi) {
        t.fail(
            "audio",
            &format!(
                "reason=playback-incomplete {} samples={} entries={} lvi={} civ={} sr={:#04x} ms={}",
                ids, s.samples, s.entries, s.lvi, s.civ, s.status, s.elapsed_ms
            ),
        );
        return;
    }
    let mut beep = "skip";
    if program::has_boot_volume() {
        match run_sh("/bin/beep 440 40", TIMER_HZ * 10) {
            Ok(text) if text.contains("beep: 440 Hz for 40 ms") => beep = "ok",
            Ok(text) => {
                t.fail("audio", &format!("reason=beep-output output={}", one_line(&text)));
                return;
            }
            Err(e) => {
                t.fail("audio", &format!("reason=beep-run {}", one_line(&e)));
                return;
            }
        }
    }
    t.pass(
        "audio",
        &format!(
            "{} samples={} entries={} lvi={} civ={} sr={:#04x} ms={} beep={}",
            ids, s.samples, s.entries, s.lvi, s.civ, s.status, s.elapsed_ms, beep
        ),
    );
}

fn run_xhci(t: &mut Tally) {
    let Some(s) = crate::xhci::summary() else {
        t.fail("xhci", "reason=controller-not-found");
        return;
    };
    let devs = crate::xhci::devices();
    let kbd = devs.iter().find(|d| d.is_hid_keyboard);
    match kbd {
        Some(d) if s.connected_ports > 0 && s.max_ports > 0 => t.pass(
            "xhci",
            &format!(
                "ports={} connected={} devices={} kbd={:04x}:{:04x} speed={} slot={} port={}",
                s.max_ports,
                s.connected_ports,
                devs.len(),
                d.vendor_id,
                d.product_id,
                d.speed,
                d.slot,
                d.port
            ),
        ),
        Some(d) => t.fail(
            "xhci",
            &format!("reason=no-ports ports={} kbd={:04x}:{:04x}", s.max_ports, d.vendor_id, d.product_id),
        ),
        None => t.fail(
            "xhci",
            &format!(
                "reason=keyboard-not-enumerated ports={} connected={} devices={}",
                s.max_ports,
                s.connected_ports,
                devs.len()
            ),
        ),
    }
}

/// Runs the smoke-test sequence and shuts the machine down; never returns.
fn run_power(t: &mut Tally) {
    let Some(info) = crate::power::info() else {
        t.fail("power", "reason=no-acpi-power-info");
        return;
    };
    let states = crate::power::states_label();
    if info.pm1a_cnt != 0 && info.states[5] {
        t.pass(
            "power",
            &format!(
                "s5=ready pm1a_cnt={:#x} slp_typ={} src={} pm1b={} reset={} pwrbtn={} idle={} states=[{}]",
                info.pm1a_cnt,
                info.slp_typ_a,
                if info.slp_typ_from_dsdt { "dsdt" } else { "default" },
                match info.pm1b_cnt {
                    Some(a) => format!("{:#x}", a),
                    None => String::from("none"),
                },
                match info.reset_addr {
                    Some(a) => format!("{:#x}/val={:#x}", a, info.reset_value),
                    None => String::from("none"),
                },
                if info.power_button_armed { "armed" } else { "off" },
                info.idle_policy,
                states
            ),
        );
    } else {
        t.fail(
            "power",
            &format!(
                "reason=no-s5-pm1a_cnt={:#x} slp_typ={} states=[{}]",
                info.pm1a_cnt, info.slp_typ_a, states
            ),
        );
    }
}

pub fn run(cfg: &SmokeConfig, ramfs: &mut RamFs) -> ! {
    let n = nic::info();
    marker(&format!(
        "START version={} nic={} manifest={}",
        version::VERSION,
        if n.present { n.driver_name } else { "none" },
        one_line(&cfg.manifest_url)
    ));

    let mut t = Tally { pass: 0, fail: 0 };
    if let Some(only) = cfg.only.as_deref() {
        if only == "notepadpp" {
            win32::run_win32_notepadpp(&mut t);
            marker(&format!("DONE pass={} fail={}", t.pass, t.fail));
            sysinfo::power_shutdown();
        }
    }
    let fuzz_seed = cfg.fuzz_seed.unwrap_or_else(crate::rng::next_u64);

    // CPU-side checks first: they need no network and run before DHCP touches the NIC.
    run_vmm(&mut t);
    mem_stress::run_mem_stress(&mut t);
    sync_smp::run_sync_smp(&mut t);
    ipc_sec::run_ipc_sec(&mut t);
    run_audio(&mut t);
    storage::run_storage(&mut t);
    run_xhci(&mut t);
    run_power(&mut t);
    pe::run_pe(&mut t);
    win_abi::run_win_abi(&mut t);
    win32::run_win32(&mut t);
    registry::run_registry(&mut t);
    vault::run_vault(&mut t);
    run_task(&mut t);
    signing::run_signing(&mut t);
    run_shell(&mut t);
    run_sandbox(&mut t);
    if cfg.quick {
        t.skip("fuzz", "reason=smoke_quick");
    } else {
        fuzz::run_fuzz(&mut t, fuzz_seed);
    }
    run_aslr(&mut t);
    run_wx(&mut t);
    run_cpu(&mut t);
    win32::run_exe(&mut t);
    win32::run_win32_fs(&mut t);
    win32::run_win32_dll(&mut t);
    win32::run_win32_threads(&mut t);
    win32::run_win32_seh(&mut t);
    win32::run_win32_crt(&mut t);
    win32::run_win32_com(&mut t);
    run_init(&mut t);
    if cfg.quick {
        t.skip("js", "reason=smoke_quick");
    } else {
        run_js_engine(&mut t);
    }
    text_render::run_text_render(&mut t);
    ui_widgets::run_ui_widgets(&mut t);
    gui_app::run_gui_app(&mut t);
    win32::run_win32_gui(&mut t);
    win32::run_win32_uictl(&mut t);
    win32::run_win32_notepadpp(&mut t);

    if let Some(lease) = run_dhcp(&mut t) {
        let target = cfg.ping_target.unwrap_or(lease.gateway);
        if target == [0, 0, 0, 0] {
            t.fail("ping", "error=no gateway in DHCP lease");
        } else {
            run_ping(&mut t, target);
        }
        if let Some(url) = &cfg.net_url {
            run_socket_r3(&mut t, url);
            win32::run_win32_winsock(&mut t, url);
            win32::run_win32_crypto(&mut t, cfg.crypto_url.as_deref().unwrap_or(url));
        } else {
            t.skip("socket", "reason=no-smoke_net");
            t.skip("win32_winsock", "reason=no-smoke_net");
            t.skip("win32_crypto", "reason=no-smoke_net");
        }
        run_update(&mut t, &cfg.manifest_url, ramfs);
        if let Some(url) = &cfg.browser_url {
            run_browser(&mut t, url);
        }
        if let Some(url) = &cfg.js_url {
            run_js_net(&mut t, url);
        }
    } else {
        t.fail("ping", "error=skipped (no DHCP lease)");
        t.fail("update_check", "error=skipped (no DHCP lease)");
        t.fail("win32_winsock", "error=skipped (no DHCP lease)");
        t.fail("win32_crypto", "error=skipped (no DHCP lease)");
        if cfg.browser_url.is_some() {
            t.fail("browser", "error=skipped (no DHCP lease)");
        }
        if cfg.js_url.is_some() {
            t.fail("js_net", "error=skipped (no DHCP lease)");
        }
    }

    marker(&format!("DONE pass={} fail={}", t.pass, t.fail));
    sysinfo::power_shutdown();
}
