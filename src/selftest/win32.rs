//! Phase 3 Win32 (`kernel32.dll`) stub mapping & PE32+ IAT binding smoke checks.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::ptr;

use crate::interrupts::TIMER_HZ;
use crate::memory;
use crate::pe;
use crate::program;
use crate::task;
use crate::vmm::AddressSpace;
use crate::win32;

use super::{Tally, one_line};

pub(super) fn run_win32(t: &mut Tally) {
    match win32_checks() {
        Ok(detail) => t.pass("win32", &detail),
        Err(detail) => t.fail("win32", &one_line(&detail)),
    }
}

fn read_u64_phys(phys: u64) -> u64 {
    let hhdm = memory::hhdm_offset();
    unsafe { ptr::read_volatile((hhdm + phys) as *const u64) }
}

fn write_bytes(buf: &mut [u8], off: usize, data: &[u8]) {
    buf[off..off + data.len()].copy_from_slice(data);
}

fn win32_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;
    let mut img = vec![0u8; 2048];

    // DOS + PE headers
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    img[0x40..0x44].copy_from_slice(b"PE\0\0");
    img[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    img[0x46..0x48].copy_from_slice(&2u16.to_le_bytes()); // 2 sections (.text, .idata)
    img[0x54..0x56].copy_from_slice(&240u16.to_le_bytes()); // opt header size

    // PE32+ optional header at 0x58
    img[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes());
    img[0x58 + 16..0x58 + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    img[0x58 + 24..0x58 + 32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // image base
    img[0x58 + 56..0x58 + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // size of image
    img[0x58 + 108..0x58 + 112].copy_from_slice(&16u32.to_le_bytes()); // num data dirs
    // Data directory 1 (IMPORT) -> RVA 0x2000, size 40
    img[0x58 + 112 + 8..0x58 + 112 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    img[0x58 + 112 + 12..0x58 + 112 + 16].copy_from_slice(&40u32.to_le_bytes());

    // Section 0: .text (RVA 0x1000, file 512, size 512, RX)
    let s0 = 0x58 + 240;
    write_bytes(&mut img, s0, b".text");
    img[s0 + 8..s0 + 12].copy_from_slice(&16u32.to_le_bytes());
    img[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 16..s0 + 20].copy_from_slice(&512u32.to_le_bytes());
    img[s0 + 20..s0 + 24].copy_from_slice(&512u32.to_le_bytes());
    img[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    img[512] = 0xC3;

    // Section 1: .idata (RVA 0x2000, file 1024, size 512, RW)
    let s1 = s0 + 40;
    write_bytes(&mut img, s1, b".idata");
    img[s1 + 8..s1 + 12].copy_from_slice(&256u32.to_le_bytes());
    img[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    img[s1 + 16..s1 + 20].copy_from_slice(&512u32.to_le_bytes());
    img[s1 + 20..s1 + 24].copy_from_slice(&1024u32.to_le_bytes());
    img[s1 + 36..s1 + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes());

    // Build import descriptor table at file offset 1024 (RVA 0x2000)
    // +0:  OriginalFirstThunk (RVA 0x2040)
    // +12: Name (RVA 0x2080 = "kernel32.dll\0")
    // +16: FirstThunk / IAT (RVA 0x2060)
    img[1024..1028].copy_from_slice(&0x2040u32.to_le_bytes());
    img[1024 + 12..1024 + 16].copy_from_slice(&0x2080u32.to_le_bytes());
    img[1024 + 16..1024 + 20].copy_from_slice(&0x2060u32.to_le_bytes());
    // ILT entries at 0x2040 (file 1024+0x40) pointing to Hint/Name entries
    img[1024 + 0x40..1024 + 0x48].copy_from_slice(&0x20A0u64.to_le_bytes()); // GetStdHandle
    img[1024 + 0x48..1024 + 0x50].copy_from_slice(&0x20C0u64.to_le_bytes()); // WriteFile
    img[1024 + 0x50..1024 + 0x58].copy_from_slice(&0x20E0u64.to_le_bytes()); // ExitProcess
    // DLL name
    write_bytes(&mut img, 1024 + 0x80, b"kernel32.dll\0");
    // Hint/Name entries (2-byte hint + ASCII name + NUL)
    write_bytes(&mut img, 1024 + 0xA0 + 2, b"GetStdHandle\0");
    write_bytes(&mut img, 1024 + 0xC0 + 2, b"WriteFile\0");
    write_bytes(&mut img, 1024 + 0xE0 + 2, b"ExitProcess\0");

    let space = AddressSpace::new().ok_or_else(|| String::from("reason=win32-space-alloc"))?;
    let info = pe::load(&img, &space).map_err(|e| format!("reason=win32-pe-load err={}", e.as_str()))?;
    let report = win32::bind_imports(&space, info.image_base, info.import_rva, info.import_size)
        .map_err(|e| format!("reason=win32-bind err={}", e))?;

    if report.bound != 3 || !report.unresolved.is_empty() {
        return Err(format!(
            "reason=win32-bind-count bound={} unresolved={}",
            report.bound,
            report.unresolved.len()
        ));
    }

    // Verify each IAT slot was patched to a stub address inside the executable stub page.
    let expected = [
        ("GetStdHandle", 0u64),
        ("WriteFile", 8u64),
        ("ExitProcess", 16u64),
    ];
    for (name, off) in expected {
        let iat_va = info.image_base + 0x2060 + off;
        let tr = space.translate(iat_va).ok_or_else(|| String::from("reason=win32-iat-unmapped"))?;
        let patched = read_u64_phys(tr.phys);
        let want = win32::stubs::lookup("kernel32.dll", name).unwrap_or(0);
        if patched != want {
            return Err(format!("reason=win32-iat-mismatch fn={} got={:#x} want={:#x}", name, patched, want));
        }
        let stub_tr = space.translate(patched).ok_or_else(|| String::from("reason=win32-stub-unmapped"))?;
        if !stub_tr.is_user() || !stub_tr.is_executable() {
            return Err(format!("reason=win32-stub-flags flags={:#x}", stub_tr.flags));
        }
    }

    space.unmap_all();
    drop(space);
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!("reason=win32-leak used={} expected={}", used_after, used_before));
    }
    Ok(format!("bound=3 stubs={} leak=0", win32::stubs::STUBS.len()))
}


/// Spawns the real PE32+ console payload (`/bin/pehello.exe`) as a ring-3 task,
/// waits for it to exit and checks its console output and exit code.
pub(super) fn run_exe(t: &mut Tally) {
    match exe_checks() {
        Ok(detail) => t.pass("exe", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("exe", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("exe", &one_line(&detail));
        }
    }
}

fn exe_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let used_before = memory::stats().used_frames;
    task::clear_output();
    program::spawn_path_named("pehello", "/bin/pehello.exe", &["pehello.exe", "smoke"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 20)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=exe-output-not-utf8"))?
        .into();
    if text.contains("PE:FAIL") {
        return Err(format!("reason=exe-selfcheck-failed output={}", one_line(&text)));
    }
    for needle in ["PE:HELLO", "PE:OK"] {
        if !text.contains(needle) {
            return Err(format!(
                "reason=exe-output-missing needle={} output={}",
                needle,
                one_line(&text)
            ));
        }
    }
    let Some(s) = summaries.iter().find(|s| s.name == "pehello") else {
        return Err(format!(
            "reason=exe-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!("reason=exe-fault vector={} output={}", v, one_line(&text)));
    }
    if s.exit_code != 42 {
        return Err(format!(
            "reason=exe-exit code={} expected=42 output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=exe-not-reaped alive={}", task::alive()));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=exe-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!("exit={} output=ok reaped=1 leak=0", s.exit_code))
}

/// Spawns the real PE32+ file-API payload (`/bin/pefile.exe`) as a ring-3 task,
/// waits for it to exit, checks its output/exit code and verifies it left the
/// filesystem clean.
pub(super) fn run_win32_fs(t: &mut Tally) {
    match win32_fs_checks() {
        Ok(detail) => t.pass("win32_fs", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_fs", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_fs", &one_line(&detail));
        }
    }
}

fn win32_fs_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    // Start from a clean slate if a previous run died mid-test.
    let _ = program::delete_file("/FSDIR/DATA.TXT");
    let _ = program::delete_file("/FSDIR/OTHER.BIN");
    let _ = program::delete_file("/FSDIR/RENAMED.TXT");
    let _ = program::delete_file("/FSDIR/REL.TXT");
    let _ = program::rmdir("/FSDIR");
    let used_before = memory::stats().used_frames;
    task::clear_output();
    program::spawn_path_named("pefile", "/bin/pefile.exe", &["pefile.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 30)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_fs-output-not-utf8"))?
        .into();
    if text.contains("FS:FAIL") {
        let code = summaries
            .iter()
            .find(|s| s.name == "pefile")
            .map(|s| s.exit_code)
            .unwrap_or(-1);
        return Err(format!(
            "reason=win32_fs-selfcheck-failed check={} output={}",
            code,
            one_line(&text)
        ));
    }
    if !text.contains("FS:OK") {
        return Err(format!(
            "reason=win32_fs-output-missing needle=FS:OK output={}",
            one_line(&text)
        ));
    }
    let Some(s) = summaries.iter().find(|s| s.name == "pefile") else {
        return Err(format!(
            "reason=win32_fs-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!("reason=win32_fs-fault vector={} output={}", v, one_line(&text)));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_fs-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_fs-not-reaped alive={}", task::alive()));
    }
    // The test directory and its files must be gone.
    if program::metadata("/FSDIR").is_ok() {
        return Err(String::from("reason=win32_fs-left-dir"));
    }
    if let Ok(entries) = program::list_dir("/") {
        if entries.iter().any(|e| e.name.eq_ignore_ascii_case("FSDIR")) {
            return Err(String::from("reason=win32_fs-root-listing-dirty"));
        }
    }
    if program::metadata("/NOPE.TXT").is_ok() {
        return Err(String::from("reason=win32_fs-left-file"));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_fs-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!(
        "exit={} output=ok fs_clean=1 reaped=1 leak=0",
        s.exit_code
    ))
}
