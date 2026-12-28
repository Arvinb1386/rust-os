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
use core::ptr;

use alloc::format;
use alloc::string::String;

use crate::interrupts::{TIMER_HZ, ticks};
use crate::memory;
use crate::net::{self, DhcpJob, JobPoll, PingJob};
use crate::nic;
use crate::ramfs::RamFs;
use crate::serial;
use crate::sysinfo;
use crate::updater::{self, UpdateJob, UpdateState};
use crate::version;
use crate::vmm::{self, AddressSpace, Mapper, Translation, VmmError};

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

/// Restores a saved CR3 when it goes out of scope, even on an early error return.
struct Cr3Guard(u64);

impl Drop for Cr3Guard {
    fn drop(&mut self) {
        unsafe {
            vmm::write_cr3(self.0);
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

    // CPU-side checks first: they need no network and run before DHCP touches the NIC.
    run_vmm(&mut t);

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
