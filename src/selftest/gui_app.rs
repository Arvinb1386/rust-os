//! Headless GUI-app self-test (`SMOKE: gui_app`): spawns the ring-3 `/bin/guihello`
//! window program, checks window creation, shared surface writes, title updates,
//! synthetic input delivered through the window manager's event queue and window
//! cleanup when the task exits.

use alloc::format;
use alloc::string::String;

use crate::interrupts::TIMER_HZ;
use crate::program;
use crate::task;
use crate::ui::theme::TITLEBAR_H;
use crate::window;

use super::{Tally, one_line, wait_tick};

const BAND: u32 = 0x273040;
const BTN: u32 = 0x3A6EA5;
const BTN_X: i32 = 16;
const BTN_Y: i32 = 62;
const BTN_W: i32 = 168;
const BTN_H: i32 = 44;

fn output_text() -> String {
    String::from_utf8_lossy(&task::output_copy()).into_owned()
}

fn wait_output(needle: &str, timeout_ticks: u64) -> bool {
    let deadline = crate::interrupts::ticks() + timeout_ticks;
    while crate::interrupts::ticks() < deadline {
        if output_text().contains(needle) {
            return true;
        }
        wait_tick();
    }
    output_text().contains(needle)
}

fn wait_reap(pid: u32, timeout_ticks: u64) -> Option<task::TaskSummary> {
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

fn gui_app_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    window::reset();
    task::clear_output();

    let pid = program::spawn_path_named("guihello", "/bin/guihello", &["guihello"], None)
        .map_err(|e| format!("reason=spawn error={}", e))?;

    // 1. Wait for the window to appear and the first paint to land in the surface.
    let deadline = crate::interrupts::ticks() + TIMER_HZ * 5;
    let mut info = None;
    while crate::interrupts::ticks() < deadline {
        if let Some(w) = window::first_for_owner(pid)
            && window::pixel_of(w.wid, 0, 0) == Some(BAND)
            && window::pixel_of(w.wid, BTN_X + 4, BTN_Y + 4) == Some(BTN)
        {
            info = Some(w);
            break;
        }
        wait_tick();
    }
    let info = info.ok_or_else(|| {
        format!(
            "reason=no-window alive={} windows={} out={}",
            task::alive(),
            window::count(),
            one_line(&output_text())
        )
    })?;
    if info.title != "GUI Hello" {
        return Err(format!("reason=title title={}", info.title));
    }
    if !info.visible {
        return Err(String::from("reason=not-visible"));
    }
    if info.w != 320 || info.h != 200 {
        return Err(format!("reason=size {}x{}", info.w, info.h));
    }
    if !info.focused {
        return Err(String::from("reason=not-focused"));
    }
    if window::pixel_of(info.wid, BTN_X + 4, BTN_Y + 4) != Some(BTN) {
        return Err(String::from("reason=surface-button-pixel"));
    }

    // 2. Synthetic click inside the app's button: the desktop WM raises/focuses
    // the window and queues EV_MOUSE_MOVE/DOWN/UP in content coordinates.
    let (ox, oy) = info.content_origin();
    let (mx, my) = (ox + BTN_X + 20, oy + BTN_Y + 16);
    window::dispatch_mouse_move(mx, my);
    window::dispatch_mouse_down(mx, my);
    window::dispatch_mouse_up(mx, my);
    if !wait_output("guihello: click=1", TIMER_HZ * 5) {
        return Err(format!("reason=click-not-seen out={}", one_line(&output_text())));
    }
    let after_click = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone-after-click"))?;
    if after_click.title != "GUI Hello (clicked)" {
        return Err(format!("reason=win-title title={}", after_click.title));
    }

    // 3. Synthetic key press goes to the focused window.
    window::dispatch_key('A' as u32, true);
    if !wait_output("guihello: key=65", TIMER_HZ * 5) {
        return Err(format!("reason=key-not-seen out={}", one_line(&output_text())));
    }

    // 4. Close button on the title bar queues EV_CLOSE; the app exits without
    // calling win_close, so the kernel must clean up the window on task exit.
    let (cx, cy) = (after_click.x + after_click.w - 22, after_click.y + TITLEBAR_H / 2);
    window::dispatch_mouse_down(cx, cy);
    window::dispatch_mouse_up(cx, cy);
    if !wait_output("guihello: closing", TIMER_HZ * 5) {
        return Err(format!("reason=close-not-seen out={}", one_line(&output_text())));
    }
    let summary = wait_reap(pid, TIMER_HZ * 5)
        .ok_or_else(|| format!("reason=task-not-reaped alive={}", task::alive()))?;
    if summary.fault.is_some() || summary.exit_code != 0 {
        return Err(format!(
            "reason=bad-exit code={} fault={:?}",
            summary.exit_code, summary.fault
        ));
    }
    if !window::windows_for_owner(pid).is_empty() || window::count() != 0 {
        return Err(format!("reason=window-leak count={}", window::count()));
    }

    // 5. Sandbox gate: a task without CAP_GUI cannot create a window.
    task::clear_output();
    let sbx = program::spawn_path_caps(
        "guihello-sbx",
        "/bin/guihello",
        &["guihello"],
        None,
        crate::sandbox::CAP_FS_READ,
    )
    .map_err(|e| format!("reason=spawn-sbx error={}", e))?;
    let sbx_summary = wait_reap(sbx, TIMER_HZ * 5)
        .ok_or_else(|| String::from("reason=sandbox-task-not-reaped"))?;
    let sbx_out = output_text();
    if !sbx_out.contains("guihello: win_create failed") || window::count() != 0 {
        return Err(format!(
            "reason=cap-not-enforced windows={} out={}",
            window::count(),
            one_line(&sbx_out)
        ));
    }
    if sbx_summary.exit_code != 1 {
        return Err(format!("reason=sbx-exit code={}", sbx_summary.exit_code));
    }

    Ok(format!(
        "window={}x{} title=ok surface=shared click=1 key=65 close=ok cleanup=ok cap=gui switches={}",
        info.w,
        info.h,
        task::switches()
    ))
}

pub(super) fn run_gui_app(t: &mut Tally) {
    match gui_app_checks() {
        Ok(detail) => t.pass("gui_app", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("gui_app", "reason=no-boot-volume");
        }
        Err(detail) => {
            window::reset();
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("gui_app", &one_line(&detail));
        }
    }
}
