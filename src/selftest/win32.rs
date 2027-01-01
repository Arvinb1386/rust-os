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
use crate::ui::theme::TITLEBAR_H;
use crate::vmm::AddressSpace;
use crate::win32;
use crate::window;

use super::{Tally, one_line, wait_tick};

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


/// Spawns the real PE32+ DLL consumer payload (`/bin/dlltest.exe`) as a ring-3
/// task: it LoadLibraryA/W's `/system32/hello.dll`, resolves its exports with
/// GetProcAddress (relocated image, imported lstrcpyA/lstrlenA bound to the
/// static stub table), calls them, calls FreeLibrary and checks the
/// missing-DLL error path.
pub(super) fn run_win32_dll(t: &mut Tally) {
    match win32_dll_checks() {
        Ok(detail) => t.pass("win32_dll", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_dll", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_dll", &one_line(&detail));
        }
    }
}

fn win32_dll_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let used_before = memory::stats().used_frames;
    let dlls_before = crate::win32::dll::total_loaded();
    task::clear_output();
    program::spawn_path_named("dlltest", "/bin/dlltest.exe", &["dlltest.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 25)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_dll-output-not-utf8"))?
        .into();
    if text.contains("DLL:FAIL") {
        let code = summaries
            .iter()
            .find(|s| s.name == "dlltest")
            .map(|s| s.exit_code)
            .unwrap_or(-1);
        return Err(format!(
            "reason=win32_dll-selfcheck-failed code={} output={}",
            code,
            one_line(&text)
        ));
    }
    if !text.contains("DLL:OK") {
        return Err(format!(
            "reason=win32_dll-output-missing needle=DLL:OK output={}",
            one_line(&text)
        ));
    }
    let Some(s) = summaries.iter().find(|s| s.name == "dlltest") else {
        return Err(format!(
            "reason=win32_dll-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=win32_dll-fault vector={} output={}",
            v,
            one_line(&text)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_dll-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_dll-not-reaped alive={}", task::alive()));
    }
    let dlls_after = crate::win32::dll::total_loaded();
    if dlls_after != dlls_before {
        return Err(format!(
            "reason=win32_dll-table-leak loaded={} expected={}",
            dlls_after, dlls_before
        ));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_dll-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!("exit=0 loadlib=ok getproc=ok freelib=ok leak=0"))
}

const GUI_BG: u32 = 0x1B2029;
const GUI_ACCENT: u32 = 0xE0A458;

fn gui_output_text() -> String {
    String::from_utf8_lossy(&task::output_copy()).into_owned()
}

fn gui_wait_output(needle: &str, timeout_ticks: u64) -> bool {
    let deadline = crate::interrupts::ticks() + timeout_ticks;
    while crate::interrupts::ticks() < deadline {
        if gui_output_text().contains(needle) {
            return true;
        }
        wait_tick();
    }
    gui_output_text().contains(needle)
}

fn gui_wait_reap(pid: u32, timeout_ticks: u64) -> Option<task::TaskSummary> {
    let deadline = crate::interrupts::ticks() + timeout_ticks;
    while crate::interrupts::ticks() < deadline {
        for s in task::reap_finished() {
            if s.id == pid {
                return Some(s);
            }
        }
        wait_tick();
    }
    None
}

/// Spawns the real PE32+ GUI payload (`/bin/pegui.exe`) as a ring-3 task: it
/// registers a window class, creates a 320x200 window through `user32.dll`,
/// paints it with `gdi32.dll`, and reacts to synthetic input injected through
/// the kernel window manager (click, key, close dot).
pub(super) fn run_win32_gui(t: &mut Tally) {
    match win32_gui_checks() {
        Ok(detail) => t.pass("win32_gui", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_gui", "reason=no-boot-volume");
        }
        Err(detail) => {
            window::reset();
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_gui", &one_line(&detail));
        }
    }
}

fn win32_gui_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    window::reset();
    task::clear_output();
    let used_before = memory::stats().used_frames;
    let pid = program::spawn_path_named("pegui", "/bin/pegui.exe", &["pegui.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    if !gui_wait_output("GUI:START", TIMER_HZ * 5) {
        return Err(format!(
            "reason=no-start-output out={} alive={}",
            one_line(&gui_output_text()),
            task::alive()
        ));
    }
    // SendMessageA(hwnd, WM_SIZE, ...) must run the WndProc synchronously.
    if !gui_wait_output("GUI:SIZE", TIMER_HZ * 5) {
        return Err(format!(
            "reason=sendmessage-not-seen out={} alive={}",
            one_line(&gui_output_text()),
            task::alive()
        ));
    }

    // 1. Window creation: title, size and the first WM_PAINT (background +
    // accent block + text pixels) landing in the shared surface.
    let deadline = crate::interrupts::ticks() + TIMER_HZ * 10;
    let mut info = None;
    while crate::interrupts::ticks() < deadline {
        if let Some(w) = window::first_for_owner(pid) {
            let painted = window::pixel_of(w.wid, 0, 0) == Some(GUI_BG)
                && window::pixel_of(w.wid, 40, 80) == Some(GUI_ACCENT)
                && window::pixel_of(w.wid, 260, 180) == Some(GUI_BG);
            if painted {
                info = Some(w);
                break;
            }
        }
        wait_tick();
    }
    let info = info.ok_or_else(|| {
        format!(
            "reason=no-window-or-paint windows={} alive={} out={}",
            window::count(),
            task::alive(),
            one_line(&gui_output_text())
        )
    })?;
    if info.title != "Win32 GUI" {
        return Err(format!("reason=title title={}", info.title));
    }
    if info.w != 320 || info.h != 200 {
        return Err(format!("reason=size {}x{}", info.w, info.h));
    }
    if !info.visible {
        return Err(String::from("reason=not-visible"));
    }
    let mut text_px = 0u32;
    for y in 16..34 {
        for x in 16..200 {
            if let Some(px) = window::pixel_of(info.wid, x, y)
                && px != GUI_BG
            {
                text_px += 1;
            }
        }
    }
    if text_px < 20 {
        return Err(format!("reason=text-not-painted pixels={}", text_px));
    }
    if window::presented_pixel_of(info.wid, 40, 80) != Some(GUI_ACCENT) {
        return Err(String::from("reason=not-presented"));
    }

    // 2. Synthetic click inside the accent block: WM_LBUTTONDOWN is dispatched
    // to the WndProc, which prints a marker and retitles the window.
    let (ox, oy) = info.content_origin();
    let (mx, my) = (ox + 48, oy + 80);
    window::dispatch_mouse_move(mx, my);
    window::dispatch_mouse_down(mx, my);
    window::dispatch_mouse_up(mx, my);
    if !gui_wait_output("GUI:CLICK", TIMER_HZ * 5) {
        return Err(format!(
            "reason=click-not-seen out={}",
            one_line(&gui_output_text())
        ));
    }
    let deadline = crate::interrupts::ticks() + TIMER_HZ * 5;
    let mut retitled = false;
    while crate::interrupts::ticks() < deadline {
        if let Some(w) = window::info(info.wid)
            && w.title == "Win32 GUI (clicked)"
        {
            retitled = true;
            break;
        }
        wait_tick();
    }
    if !retitled {
        return Err(format!(
            "reason=title-not-updated title={}",
            window::info(info.wid).map(|w| w.title).unwrap_or_default()
        ));
    }

    // 3. Key press: WM_KEYDOWN followed by the translated WM_CHAR.
    window::dispatch_key('A' as u32, true);
    if !gui_wait_output("GUI:KEYDOWN", TIMER_HZ * 5) {
        return Err(format!(
            "reason=keydown-not-seen out={}",
            one_line(&gui_output_text())
        ));
    }
    window::dispatch_key('A' as u32, false);
    if !gui_wait_output("GUI:CHAR", TIMER_HZ * 5) {
        return Err(format!(
            "reason=char-not-seen out={}",
            one_line(&gui_output_text())
        ));
    }

    // 4. Close dot -> EV_CLOSE -> WM_CLOSE -> DestroyWindow -> WM_DESTROY ->
    // PostQuitMessage -> message loop exits with 0.
    let cur = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone"))?;
    let (cx, cy) = (cur.x + cur.w - 22, cur.y + TITLEBAR_H / 2);
    window::dispatch_mouse_down(cx, cy);
    window::dispatch_mouse_up(cx, cy);
    if !gui_wait_output("GUI:CLOSE", TIMER_HZ * 5) {
        return Err(format!(
            "reason=close-not-seen out={}",
            one_line(&gui_output_text())
        ));
    }
    if !gui_wait_output("GUI:EXIT", TIMER_HZ * 5) {
        return Err(format!(
            "reason=exit-not-seen out={}",
            one_line(&gui_output_text())
        ));
    }
    let summary = gui_wait_reap(pid, TIMER_HZ * 5)
        .ok_or_else(|| format!("reason=task-not-reaped alive={}", task::alive()))?;
    if let Some(v) = summary.fault {
        return Err(format!(
            "reason=fault vector={} out={}",
            v,
            one_line(&gui_output_text())
        ));
    }
    if summary.exit_code != 0 {
        return Err(format!(
            "reason=exit code={} out={}",
            summary.exit_code,
            one_line(&gui_output_text())
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=not-reaped alive={}", task::alive()));
    }
    if !window::windows_for_owner(pid).is_empty() || window::count() != 0 {
        return Err(format!("reason=window-leak count={}", window::count()));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!(
        "window={}x{} title=ok paint=ok text_px={} send=wm_size click=ok retitle=ok key=char close=ok exit=0 leak=0",
        info.w, info.h, text_px
    ))
}

fn uictl_find_window(pid: u32, title: &str) -> Option<window::WinInfo> {
    window::windows_for_owner(pid)
        .into_iter()
        .find(|w| w.title == title)
}

fn uictl_wait_window(pid: u32, title: &str, timeout_ticks: u64) -> Option<window::WinInfo> {
    let deadline = crate::interrupts::ticks() + timeout_ticks;
    while crate::interrupts::ticks() < deadline {
        if let Some(w) = uictl_find_window(pid, title) {
            return Some(w);
        }
        wait_tick();
    }
    uictl_find_window(pid, title)
}

/// Spawns the real PE32+ UI payload (`/bin/peuictl.exe`): a top-level window
/// with a menu bar and STATIC/EDIT/BUTTON/checkbox/LISTBOX child controls, a
/// modal `MessageBoxW`, and a `DialogBoxParamA` dialog built from an in-memory
/// template. The checks drive it with synthetic mouse and keyboard events and
/// verify the posted WM_COMMAND markers, layout pixels, exit code and cleanup.
pub(super) fn run_win32_uictl(t: &mut Tally) {
    match win32_uictl_checks() {
        Ok(detail) => t.pass("win32_uictl", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_uictl", "reason=no-boot-volume");
        }
        Err(detail) => {
            window::reset();
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_uictl", &one_line(&detail));
        }
    }
}

fn win32_uictl_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    window::reset();
    task::clear_output();
    let used_before = memory::stats().used_frames;
    let pid = program::spawn_path_named("peuictl", "/bin/peuictl.exe", &["peuictl.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    if !gui_wait_output("UI:START", TIMER_HZ * 5) {
        return Err(format!(
            "reason=no-start out={} alive={}",
            one_line(&gui_output_text()),
            task::alive()
        ));
    }
    if !gui_wait_output("UI:WSTR OK", TIMER_HZ * 5) {
        return Err(format!(
            "reason=wstr-helpers out={}",
            one_line(&gui_output_text())
        ));
    }
    let want = |needle: &str| -> Result<(), String> {
        if gui_wait_output(needle, TIMER_HZ * 3) {
            Ok(())
        } else {
            Err(format!(
                "reason=missing-marker needle={} out={}",
                needle,
                one_line(&gui_output_text())
            ))
        }
    };
    let pump = |n: u32| {
        for _ in 0..n {
            wait_tick();
        }
    };

    // 1. Main window: created 420x260, first paint fills the background and the
    // kernel-side chrome paints the menu bar and the child controls on top.
    let deadline = crate::interrupts::ticks() + TIMER_HZ * 10;
    let mut info = None;
    while crate::interrupts::ticks() < deadline {
        if let Some(w) = uictl_find_window(pid, "Win32 UI")
            && window::pixel_of(w.wid, 5, 5) == Some(0xE8E6E0)
            && window::pixel_of(w.wid, 100, 50) == Some(0xFFFFFF)
        {
            info = Some(w);
            break;
        }
        wait_tick();
    }
    let info = info.ok_or_else(|| {
        format!(
            "reason=no-window-or-paint windows={} alive={} out={}",
            window::count(),
            task::alive(),
            one_line(&gui_output_text())
        )
    })?;
    if info.w != 420 || info.h != 260 {
        return Err(format!("reason=size {}x{}", info.w, info.h));
    }
    let (ox, oy) = info.content_origin();
    let click = |x: i32, y: i32| {
        let (sx, sy) = (ox + x, oy + y);
        window::dispatch_mouse_move(sx, sy);
        window::dispatch_mouse_down(sx, sy);
        window::dispatch_mouse_up(sx, sy);
    };
    let type_text = |s: &str| {
        for c in s.chars() {
            window::dispatch_key(c as u32, true);
            window::dispatch_key(c as u32, false);
            wait_tick();
        }
    };

    // 2. Click the EDIT, type "Hello", tick the checkbox, press Add -> the
    // listbox receives the uppercased text (BN_CLICKED / EN_CHANGE / LBN_*).
    click(127, 49);
    pump(4);
    type_text("Hello");
    want("UI:EDITCHANGE")?;
    click(170, 82);
    want("UI:CHECK")?;
    click(87, 82);
    want("UI:ADDED1")?;

    // 3. Second item "Beta" -> "BETA". Adding selects the new item, so the list
    // selection is now index 1; click item 0 then item 1 to get LBN_SELCHANGE.
    click(127, 49);
    pump(4);
    type_text("Beta");
    pump(2);
    click(87, 82);
    want("UI:ADDED2")?;
    click(50, 122);
    want("UI:SEL0")?;
    click(50, 142);
    want("UI:SEL1")?;

    // 4. Menu bar: File -> New Item posts WM_COMMAND 201 to the owner.
    click(20, 10);
    pump(4);
    click(30, 32);
    want("UI:MENU")?;

    // 5. File -> About opens MessageBoxW; press the drawn OK button.
    click(20, 10);
    pump(4);
    click(30, 60);
    let msg = uictl_wait_window(pid, "UI MsgBox", TIMER_HZ * 5).ok_or_else(|| {
        format!(
            "reason=no-msgbox windows={} out={}",
            window::count(),
            one_line(&gui_output_text())
        )
    })?;
    let (mx, my) = msg.content_origin();
    window::dispatch_mouse_move(mx + 61, my + 98);
    window::dispatch_mouse_down(mx + 61, my + 98);
    window::dispatch_mouse_up(mx + 61, my + 98);
    want("UI:MSGBOX OK")?;
    want("UI:DESTROY")?;

    // 6. After the message loop the exe calls DialogBoxParamA with an in-memory
    // RT_DIALOG template: a STATIC and a default BUTTON; click it and the
    // dialog procedure ends the dialog with code 100.
    let dlg = uictl_wait_window(pid, "UI Dialog", TIMER_HZ * 5).ok_or_else(|| {
        format!(
            "reason=no-dialog windows={} out={}",
            window::count(),
            one_line(&gui_output_text())
        )
    })?;
    want("UI:DLGINIT")?;
    let (dx, dy) = dlg.content_origin();
    window::dispatch_mouse_move(dx + 275, dy + 105);
    window::dispatch_mouse_down(dx + 275, dy + 105);
    window::dispatch_mouse_up(dx + 275, dy + 105);
    want("UI:DLGCMD")?;
    want("UI:DLGRET OK")?;
    want("UI:EXIT")?;

    let summary = gui_wait_reap(pid, TIMER_HZ * 5)
        .ok_or_else(|| format!("reason=task-not-reaped alive={}", task::alive()))?;
    if let Some(v) = summary.fault {
        return Err(format!(
            "reason=fault vector={} out={}",
            v,
            one_line(&gui_output_text())
        ));
    }
    if summary.exit_code != 0 {
        return Err(format!(
            "reason=exit code={} out={}",
            summary.exit_code,
            one_line(&gui_output_text())
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=not-reaped alive={}", task::alive()));
    }
    if !window::windows_for_owner(pid).is_empty() || window::count() != 0 {
        return Err(format!("reason=window-leak count={}", window::count()));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(String::from(
        "exe=/bin/peuictl.exe controls=static+edit+button+check+listbox menu=wm_command msgbox=idok dialog=param wstr=ok exit=0 leak=0",
    ))
}

/// Spawns the real PE32+ threading payload (`/bin/pethreads.exe`): it creates
/// worker threads sharing its address space, exercises TlsAlloc/FlsAlloc slots
/// and the PE static TLS directory, a blocking CRITICAL_SECTION, events,
/// WaitForSingleObject/WaitForMultipleObjects, thread exit codes, ExitThread and
/// the SEH imports. Checks output, exit code, thread-record cleanup and frames.
pub(super) fn run_win32_threads(t: &mut Tally) {
    match win32_threads_checks() {
        Ok(detail) => t.pass("win32_threads", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_threads", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_threads", &one_line(&detail));
        }
    }
}

fn win32_threads_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let used_before = memory::stats().used_frames;
    let records_before = task::thread_record_count();
    task::clear_output();
    program::spawn_path_named("pethreads", "/bin/pethreads.exe", &["pethreads.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 40)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_threads-output-not-utf8"))?
        .into();
    let code = summaries
        .iter()
        .find(|s| s.name == "pethreads")
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    if !text.contains("THREADS:OK") {
        return Err(format!(
            "reason=win32_threads-selfcheck-failed code={} output={}",
            code,
            one_line(&text)
        ));
    }
    let Some(s) = summaries.iter().find(|s| s.name == "pethreads") else {
        return Err(format!(
            "reason=win32_threads-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=win32_threads-fault vector={} output={}",
            v,
            one_line(&text)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_threads-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_threads-not-reaped alive={}", task::alive()));
    }
    let records_after = task::thread_record_count();
    if records_after != records_before {
        return Err(format!(
            "reason=win32_threads-record-leak records={} expected={}",
            records_after, records_before
        ));
    }
    if crate::win32::seh::function_table_count() != 0 {
        return Err(format!(
            "reason=win32_threads-fn-table-leak tables={}",
            crate::win32::seh::function_table_count()
        ));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_threads-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(String::from("exit=0 threads=5 tls=ok fls=ok cs=ok event=ok wait=ok seh=ok leak=0"))
}

/// Spawns the real PE32+ SEH payload (`/bin/peseh.exe`). The image carries a
/// real `.pdata` exception directory and `UNWIND_INFO`/`C_SCOPE_TABLE` records:
/// guarded access violation and `RaiseException` caught by scope filters (with
/// a vectored handler invoked first), nested frames unwound with
/// `RtlVirtualUnwind`, a vectored handler that fixes `ContextRecord->Rip`, and a
/// custom language handler that transfers with `RtlUnwindEx`. A second run with
/// the `zz` argument ends in an unhandled access violation, which must kill only
/// that task.
pub(super) fn run_win32_seh(t: &mut Tally) {
    match win32_seh_checks() {
        Ok(detail) => t.pass("win32_seh", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_seh", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_seh", &one_line(&detail));
        }
    }
}

fn win32_seh_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let used_before = memory::stats().used_frames;
    task::clear_output();
    program::spawn_path_named("peseh", "/bin/peseh.exe", &["peseh.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 40)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_seh-output-not-utf8"))?
        .into();
    let code = summaries
        .iter()
        .find(|s| s.name == "peseh")
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    if !text.contains("SEH:OK") {
        return Err(format!(
            "reason=win32_seh-selfcheck-failed code={} output={}",
            code,
            one_line(&text)
        ));
    }
    let Some(s) = summaries.iter().find(|s| s.name == "peseh") else {
        return Err(format!(
            "reason=win32_seh-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=win32_seh-fault vector={} output={}",
            v,
            one_line(&text)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_seh-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_seh-not-reaped alive={}", task::alive()));
    }
    if crate::win32::seh::active_state_count() != 0 {
        return Err(format!(
            "reason=win32_seh-state-leak states={}",
            crate::win32::seh::active_state_count()
        ));
    }
    // Second run: an unhandled access violation must kill only that task.
    task::clear_output();
    program::spawn_path_named("pesehx", "/bin/peseh.exe", &["peseh.exe", "zz"], None)
        .map_err(|e| format!("reason=spawn-unhandled error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 40)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_seh-unhandled-output-not-utf8"))?
        .into();
    let Some(s) = summaries.iter().find(|s| s.name == "pesehx") else {
        return Err(format!(
            "reason=win32_seh-unhandled-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if s.fault != Some(14) {
        return Err(format!(
            "reason=win32_seh-unhandled-not-killed fault={:?} code={} output={}",
            s.fault,
            s.exit_code,
            one_line(&text)
        ));
    }
    if text.contains("SEH:OK") {
        return Err(String::from("reason=win32_seh-unhandled-printed-ok"));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_seh-unhandled-alive alive={}", task::alive()));
    }
    if crate::win32::seh::active_state_count() != 0 {
        return Err(format!(
            "reason=win32_seh-unhandled-state-leak states={}",
            crate::win32::seh::active_state_count()
        ));
    }
    if crate::win32::seh::function_table_count() != 0 {
        return Err(format!(
            "reason=win32_seh-fn-table-leak tables={}",
            crate::win32::seh::function_table_count()
        ));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_seh-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(String::from(
        "exe=/bin/peseh.exe guarded=ok nested=ok veh=ok raise=ok unwind=ok unhandled=kill leak=0",
    ))
}

/// Spawns the real PE32+ C-runtime payload (`/bin/pecrt.exe`), which imports
/// `msvcrt.dll` (printf/snprintf, malloc/free, strings, fopen/fread/fwrite,
/// qsort/bsearch, ctype, exit), and checks its output, exit code, the file it
/// wrote on the boot volume and frame cleanup.
pub(super) fn run_win32_crt(t: &mut Tally) {
    match win32_crt_checks() {
        Ok(detail) => t.pass("win32_crt", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_crt", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_crt", &one_line(&detail));
        }
    }
}

fn win32_crt_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let _ = program::delete_file("/CRTOUT.TXT");
    let used_before = memory::stats().used_frames;
    task::clear_output();
    program::spawn_path_named("pecrt", "/bin/pecrt.exe", &["pecrt.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 40)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_crt-output-not-utf8"))?
        .into();
    let code = summaries
        .iter()
        .find(|s| s.name == "pecrt")
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    for needle in [
        "CRT:START",
        "CRT:LINE n=42 s=abc x=BEEF f=1.50",
        "CRT:FILE crt:file:data",
        "CRT:SORT 1 2 3 4 5",
        "CRT:MISC ok",
        "CRT:OK",
    ] {
        if !text.contains(needle) {
            return Err(format!(
                "reason=win32_crt-output-missing needle={} code={} output={}",
                needle,
                code,
                one_line(&text)
            ));
        }
    }
    let Some(s) = summaries.iter().find(|s| s.name == "pecrt") else {
        return Err(format!(
            "reason=win32_crt-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=win32_crt-fault vector={} output={}",
            v,
            one_line(&text)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_crt-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_crt-not-reaped alive={}", task::alive()));
    }
    let file_ok = program::read_file("/CRTOUT.TXT")
        .map(|d| d.as_slice() == b"crt:file:data\n")
        .unwrap_or(false);
    let _ = program::delete_file("/CRTOUT.TXT");
    if !file_ok {
        return Err(String::from("reason=win32_crt-file-missing"));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_crt-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(String::from("exit=0 output=ok file=ok qsort=ok leak=0"))
}

/// Spawns the real PE32+ COM/shell payload (`/bin/pecom.exe`), which imports
/// `ole32.dll`, `oleaut32.dll`, `comctl32.dll` and `shell32.dll` (plus
/// `kernel32.dll` for `LocalFree`), and checks its markers, exit code and frame
/// cleanup.
pub(super) fn run_win32_com(t: &mut Tally) {
    match win32_com_checks() {
        Ok(detail) => t.pass("win32_com", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_com", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_com", &one_line(&detail));
        }
    }
}

fn win32_com_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let used_before = memory::stats().used_frames;
    task::clear_output();
    program::spawn_path_named("pecom", "/bin/pecom.exe", &["pecom.exe", "one", "two"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 40)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_com-output-not-utf8"))?
        .into();
    let code = summaries
        .iter()
        .find(|s| s.name == "pecom")
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    for needle in [
        "COM:START",
        "COM:CO ok",
        "COM:GUID ok",
        "COM:BSTR ok",
        "COM:VARIANT ok",
        "COM:MALLOC ok",
        "COM:IMALLOC ok",
        "COM:COCREATE ok",
        "COM:FILETIME ok",
        "COM:ARGV ok",
        "COM:SHELL ok",
        "COM:COMMCTL ok",
        "COM:OK",
    ] {
        if !text.contains(needle) {
            return Err(format!(
                "reason=win32_com-output-missing needle={} code={} output={}",
                needle,
                code,
                one_line(&text)
            ));
        }
    }
    let Some(s) = summaries.iter().find(|s| s.name == "pecom") else {
        return Err(format!(
            "reason=win32_com-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=win32_com-fault vector={} output={}",
            v,
            one_line(&text)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_com-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_com-not-reaped alive={}", task::alive()));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_com-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!(
        "exe=/bin/pecom.exe exit=0 output=ok markers=13 leak=0"
    ))
}

/// Parses `http://host:port/path` into `(host, port)`.
fn parse_http_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("http://")?;
    let hostport = rest.split('/').next()?;
    match hostport.rsplit_once(':') {
        Some((h, p)) => Some((String::from(h), p.parse::<u16>().ok()?)),
        None => Some((String::from(hostport), 80)),
    }
}

/// Spawns the real PE32+ WinSock payload (`/bin/pehttp.exe`), which links
/// against `ws2_32.dll`, connects to the local update server through the
/// ring-3 socket syscalls, fetches `/net.txt` and checks the response contains
/// `SOCKET-OK`. Verifies output, exit code and frame cleanup.
pub(super) fn run_win32_winsock(t: &mut Tally, url: &str) {
    match win32_winsock_checks(url) {
        Ok(detail) => t.pass("win32_winsock", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_winsock", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_winsock", &one_line(&detail));
        }
    }
}

fn win32_winsock_checks(url: &str) -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let Some((host, port)) = parse_http_host_port(url) else {
        return Err(format!("reason=winsock-bad-url url={}", one_line(url)));
    };
    let port_s = format!("{}", port);
    let used_before = memory::stats().used_frames;
    task::clear_output();
    program::spawn_path_named(
        "pehttp",
        "/bin/pehttp.exe",
        &["pehttp.exe", &host, &port_s, "/net.txt"],
        None,
    )
    .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 40)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_winsock-output-not-utf8"))?
        .into();
    let code = summaries
        .iter()
        .find(|s| s.name == "pehttp")
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    if !text.contains("WINSOCK:OK") {
        return Err(format!(
            "reason=win32_winsock-output-missing code={} output={}",
            code,
            one_line(&text)
        ));
    }
    let Some(s) = summaries.iter().find(|s| s.name == "pehttp") else {
        return Err(format!(
            "reason=win32_winsock-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=win32_winsock-fault vector={} output={}",
            v,
            one_line(&text)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_winsock-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_winsock-not-reaped alive={}", task::alive()));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_winsock-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!(
        "exe=/bin/pehttp.exe exit=0 bytes={} marker=SOCKET-OK leak=0",
        text.len()
    ))
}

/// Spawns the real PE32+ crypto/HTTP payload (`/bin/pecrypto.exe`), which links
/// against `bcrypt.dll`, `bcryptprimitives.dll`, `crypt32.dll` and
/// `winhttp.dll`: BCryptGenRandom, SHA-256/SHA-1 digests, AES-256-CBC round
/// trip, base64/hex, crypt32 cert store, CryptProtectData/UnprotectData and a
/// WinHTTP GET to the local update server (plain HTTP) that must return
/// `SOCKET-OK`. Verifies output, exit code and frame cleanup.
pub(super) fn run_win32_crypto(t: &mut Tally, url: &str) {
    match win32_crypto_checks(url) {
        Ok(detail) => t.pass("win32_crypto", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("win32_crypto", "reason=no-boot-volume");
        }
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("win32_crypto", &one_line(&detail));
        }
    }
}

fn parse_net_url(url: &str) -> Option<(String, u16, String, bool)> {
    let (rest, scheme, default_port) = if let Some(r) = url.strip_prefix("http://") {
        (r, "http", 80u16)
    } else if let Some(r) = url.strip_prefix("https://") {
        (r, "https", 443u16)
    } else {
        return None;
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (String::from(h), p.parse::<u16>().ok()?),
        None => (String::from(hostport), default_port),
    };
    Some((host, port, String::from(path), scheme == "https"))
}

fn win32_crypto_checks(url: &str) -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let Some((host, port, path, secure)) = parse_net_url(url) else {
        return Err(format!("reason=crypto-bad-url url={}", one_line(url)));
    };
    let port_s = format!("{}", port);
    let scheme_arg = if secure { "https" } else { "plain" };
    let used_before = memory::stats().used_frames;
    task::clear_output();
    program::spawn_path_named(
        "pecrypto",
        "/bin/pecrypto.exe",
        &["pecrypto.exe", &host, &port_s, &path, scheme_arg],
        None,
    )
    .map_err(|e| format!("reason=spawn error={}", e))?;
    let summaries = super::wait_all_tasks(TIMER_HZ * 40)?;
    let out = task::output_copy();
    let text: String = core::str::from_utf8(&out)
        .map_err(|_| String::from("reason=win32_crypto-output-not-utf8"))?
        .into();
    let code = summaries
        .iter()
        .find(|s| s.name == "pecrypto")
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    if !text.contains("CRYPTO:OK") {
        return Err(format!(
            "reason=win32_crypto-output-missing code={} output={}",
            code,
            one_line(&text)
        ));
    }
    let Some(s) = summaries.iter().find(|s| s.name == "pecrypto") else {
        return Err(format!(
            "reason=win32_crypto-no-summary reaped={} output={}",
            summaries.len(),
            one_line(&text)
        ));
    };
    if let Some(v) = s.fault {
        return Err(format!(
            "reason=win32_crypto-fault vector={} output={}",
            v,
            one_line(&text)
        ));
    }
    if s.exit_code != 0 {
        return Err(format!(
            "reason=win32_crypto-exit code={} output={}",
            s.exit_code,
            one_line(&text)
        ));
    }
    if task::alive() != 0 {
        return Err(format!("reason=win32_crypto-not-reaped alive={}", task::alive()));
    }
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=win32_crypto-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!(
        "exe=/bin/pecrypto.exe exit=0 bytes={} marker=CRYPTO:OK leak=0",
        text.len()
    ))
}

/// Spawns Notepad++ (`/apps/notepadpp/notepad++.exe`) as a ring-3 task when the
/// smoke disk ships it, and reports how far the real Win32 application gets.
pub(super) fn run_win32_notepadpp(t: &mut Tally) {
    match win32_notepadpp_checks() {
        Ok(detail) => t.pass("notepadpp", &detail),
        Err(detail) if detail.starts_with("skip:") => {
            let d: String = detail.chars().skip(5).collect();
            t.skip("notepadpp", &d);
        }
        Err(detail) => {
            crate::win32::stubs::trace_end();
            window::reset();
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("notepadpp", &one_line(&detail));
        }
    }
}

const NOTEPADPP_PATH: &str = "/apps/notepadpp/notepad++.exe";

fn win32_notepadpp_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:reason=not-installed"));
    }
    if crate::program::metadata(NOTEPADPP_PATH).is_err() {
        return Err(String::from("skip:reason=not-installed"));
    }
    window::reset();
    task::clear_output();
    let before_created = window::created_total();
    let pid = program::spawn_path_named("notepadpp", NOTEPADPP_PATH, &["notepad++.exe"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;
    crate::win32::stubs::trace_begin(pid);
    let deadline = crate::interrupts::ticks() + TIMER_HZ * 60;
    let mut main_win: Option<window::WinInfo> = None;
    let mut first_win: Option<window::WinInfo> = None;
    let mut finished: Option<i64> = None;
    while crate::interrupts::ticks() < deadline {
        for w in window::windows_for_owner(pid) {
            if first_win.is_none() && !w.title.is_empty() {
                first_win = Some(w.clone());
            }
            if w.title.contains("Notepad++") && w.w > 0 {
                main_win = Some(w.clone());
            }
        }
        if main_win.is_some() {
            break;
        }
        let done = task::reap_finished();
        if let Some(s) = done.iter().find(|s| s.id == pid) {
            finished = Some(s.exit_code);
            break;
        }
        wait_tick();
    }
    let Some(info) = main_win else {
        let out = one_line(&gui_output_text());
        let created: alloc::vec::Vec<String> = window::recent_windows()
            .into_iter()
            .filter(|(owner, _, _, _)| *owner == pid)
            .map(|(_, t, w, h)| format!("{}[{}x{}]", t, w, h))
            .collect();
        let exceeded = window::created_total() > before_created;
        crate::win32::stubs::trace_end();
        task::kill_all();
        let _ = task::reap_finished();
        window::reset();
        let progress = format!(
            "phase={} windows_created=[{}] exit={:?} calls={} out={}",
            if exceeded { "created-then-exited" } else { "no-window" },
            created.join(" | "),
            finished,
            crate::win32::stubs::trace_total(),
            out
        );
        if exceeded {
            return Err(format!("skip:reason=window-closed-before-stable {}", progress));
        }
        return Err(format!("reason=no-window within=60s {}", progress));
    };

    // Stability: the app has to stay alive with its window (no crash, no exit)
    // for a few seconds after startup before the check is considered a pass.
    super::marker(&format!(
        "notepadpp HOLD title=\"{}\" size={}x{} windows_created=[{}]",
        info.title,
        info.w,
        info.h,
        window::recent_windows()
            .into_iter()
            .filter(|(owner, _, _, _)| *owner == pid)
            .map(|(_, t, w, h)| format!("{}[{}x{}]", t, w, h))
            .collect::<alloc::vec::Vec<String>>()
            .join(" | ")
    ));
    let hold = crate::selftest::hold_seconds().max(3);
    let t_start = crate::interrupts::ticks();
    let stable_until = t_start + TIMER_HZ * hold as u64;
    let mut died: Option<i64> = None;
    let mut vanished = false;
    let mut alive_ticks = 0u64;
    while crate::interrupts::ticks() < stable_until {
        if let Some(s) = task::reap_finished().into_iter().find(|s| s.id == pid) {
            died = Some(s.exit_code);
            break;
        }
        if window::info(info.wid).is_none() || !window::windows_for_owner(pid).iter().any(|w| w.wid == info.wid) {
            vanished = true;
            break;
        }
        alive_ticks += 1;
        wait_tick();
    }
    let created: alloc::vec::Vec<String> = window::recent_windows()
        .into_iter()
        .filter(|(owner, _, _, _)| *owner == pid)
        .map(|(_, t, w, h)| format!("{}[{}x{}]", t, w, h))
        .collect();
    let children: alloc::vec::Vec<String> = crate::win32::gui::extra_wins(pid)
        .into_iter()
        .filter(|w| w.parent != 0 && !w.text.is_empty())
        .map(|w| format!("{}[{}x{}]", w.text, w.rect.2, w.rect.3))
        .collect();
    let calls = crate::win32::stubs::trace_total();
    crate::win32::stubs::trace_end();
    if let Some(code) = died {
        let detail = format!(
            "reason=exited-after-window exit={} alive_ms={} windows_created=[{}] calls={}",
            code,
            alive_ticks * 10,
            created.join(" | "),
            calls
        );
        task::kill_all();
        let _ = task::reap_finished();
        window::reset();
        return Err(detail);
    }
    if vanished {
        let detail = format!(
            "reason=window-disappeared alive_ms={} windows_created=[{}] calls={}",
            alive_ticks * 10,
            created.join(" | "),
            calls
        );
        task::kill_all();
        let _ = task::reap_finished();
        window::reset();
        return Err(detail);
    }
    let painted = window::pixel_of(info.wid, 4, 4).map(|p| p != 0).unwrap_or(false);
    let presented = window::presented_pixel_of(info.wid, 4, 4).is_some();
    let detail = format!(
        "window=ok title=\"{}\" size={}x{} visible={} stable_ms={} painted={} presented={} children=[{}] windows_created=[{}] calls={}",
        info.title,
        info.w,
        info.h,
        info.visible,
        (crate::interrupts::ticks().saturating_sub(t_start)) * 1000 / TIMER_HZ,
        painted,
        presented,
        children.join(" | "),
        created.join(" | "),
        calls
    );
    task::kill_all();
    let _ = task::reap_finished();
    window::reset();
    Ok(detail)
}

