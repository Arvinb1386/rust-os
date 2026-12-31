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
const BG: u32 = 0x1B2029;
const BTN: u32 = 0x3A6EA5;
const BTN_X: i32 = 16;
const BTN_Y: i32 = 62;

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

/// Waits until the app repainted the new surface (header band spans the full
/// width, background fills the bottom) and published it with `win_present`.
fn wait_resize_paint(wid: u32, w: i32, h: i32) -> bool {
    let deadline = crate::interrupts::ticks() + TIMER_HZ * 5;
    while crate::interrupts::ticks() < deadline {
        let painted = window::pixel_of(wid, w - 1, 0) == Some(BAND)
            && window::pixel_of(wid, 100, h - 1) == Some(BG)
            && window::pixel_of(wid, w / 2, h / 2) == Some(BG);
        let presented = window::presented_pixel_of(wid, w - 1, 0) == Some(BAND)
            && window::presented_pixel_of(wid, 100, h - 1) == Some(BG);
        if painted && presented {
            return true;
        }
        wait_tick();
    }
    false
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

    // 4. Resize: drag the bottom-right corner (+64, +40). The kernel reallocates
    // the shared surface, remaps it into the task and queues EV_RESIZE; the app
    // re-fetches it via win_surface and repaints at the new size.
    let pre = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone-before-resize"))?;
    let (rx, ry) = (pre.x + pre.w - 2, pre.y + TITLEBAR_H + pre.h - 2);
    window::dispatch_mouse_move(rx, ry);
    window::dispatch_mouse_down(rx, ry);
    window::dispatch_mouse_move(rx + 64, ry + 40);
    window::dispatch_mouse_move(rx + 64, ry + 40);
    window::dispatch_mouse_up(rx + 64, ry + 40);
    if !wait_output("guihello: resize=384x240 max=0", TIMER_HZ * 5) {
        return Err(format!("reason=resize-not-seen out={}", one_line(&output_text())));
    }
    let resized = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone-after-resize"))?;
    if resized.w != 384 || resized.h != 240 {
        return Err(format!("reason=resized-size {}x{}", resized.w, resized.h));
    }
    let Some((_, len, sw, sh)) = window::surface_info(info.wid as u64, pid) else {
        return Err(String::from("reason=surface-info-after-resize"));
    };
    if len != (384u64 * 240 * 4) || sw != 384 || sh != 240 {
        return Err(format!("reason=surface-size len={} {}x{}", len, sw, sh));
    }
    if !wait_resize_paint(info.wid, 384, 240) {
        return Err(format!("reason=resize-not-painted out={}", one_line(&output_text())));
    }

    // 5. Maximize via the title-bar maximize dot: fills the screen (clamped to
    // the surface budget) and notifies the owner with the maximized flag set.
    let (m_x, m_y) = (resized.x + resized.w - 46, resized.y + TITLEBAR_H / 2);
    window::dispatch_mouse_down(m_x, m_y);
    window::dispatch_mouse_up(m_x, m_y);
    let (max_w, max_h) = window::maximized_size();
    let max_msg = format!("guihello: resize={}x{} max=1", max_w, max_h);
    if !wait_output(&max_msg, TIMER_HZ * 5) {
        return Err(format!("reason=maximize-not-seen want={} out={}", max_msg, one_line(&output_text())));
    }
    let maxed = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone-after-maximize"))?;
    if maxed.x != 0 || maxed.y != 0 || maxed.w != max_w || maxed.h != max_h {
        return Err(format!(
            "reason=maximized-rect {}x{} at {},{}",
            maxed.w, maxed.h, maxed.x, maxed.y
        ));
    }
    let Some((_, len, sw, sh)) = window::surface_info(info.wid as u64, pid) else {
        return Err(String::from("reason=surface-info-after-maximize"));
    };
    if len != (max_w as u64) * (max_h as u64) * 4 || sw as i32 != max_w || sh as i32 != max_h {
        return Err(format!("reason=surface-size-max len={} {}x{}", len, sw, sh));
    }
    if !wait_resize_paint(info.wid, max_w, max_h) {
        return Err(format!("reason=maximize-not-painted out={}", one_line(&output_text())));
    }

    // 6. Restore: toggling again returns to the dragged 384x240 rect at its
    // previous screen position.
    let (m2_x, m2_y) = (maxed.x + maxed.w - 46, maxed.y + TITLEBAR_H / 2);
    window::dispatch_mouse_down(m2_x, m2_y);
    window::dispatch_mouse_up(m2_x, m2_y);
    if !wait_output("guihello: resize=384x240 max=0", TIMER_HZ * 5) {
        return Err(format!("reason=restore-not-seen out={}", one_line(&output_text())));
    }
    let restored = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone-after-restore"))?;
    if restored.w != 384 || restored.h != 240 || restored.x != resized.x || restored.y != resized.y {
        return Err(format!(
            "reason=restore-rect {}x{} at {},{}",
            restored.w, restored.h, restored.x, restored.y
        ));
    }
    if !wait_resize_paint(info.wid, 384, 240) {
        return Err(format!("reason=restore-not-painted out={}", one_line(&output_text())));
    }

    // 7. Double-click on the title bar toggles maximize and back.
    let (tx, ty) = (restored.x + restored.w / 2, restored.y + TITLEBAR_H / 2);
    for _ in 0..2 {
        window::dispatch_mouse_down(tx, ty);
        window::dispatch_mouse_up(tx, ty);
    }
    if !wait_output(&max_msg, TIMER_HZ * 5) {
        return Err(format!("reason=dblclick-max-not-seen out={}", one_line(&output_text())));
    }
    let dbl_max = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone-after-dblclick"))?;
    if dbl_max.w != max_w || dbl_max.h != max_h || dbl_max.x != 0 || dbl_max.y != 0 {
        return Err(format!("reason=dblclick-max-rect {}x{}", dbl_max.w, dbl_max.h));
    }
    let (tx2, ty2) = (dbl_max.x + dbl_max.w / 2, dbl_max.y + TITLEBAR_H / 2);
    for _ in 0..2 {
        window::dispatch_mouse_down(tx2, ty2);
        window::dispatch_mouse_up(tx2, ty2);
    }
    if !wait_output("guihello: resize=384x240 max=0", TIMER_HZ * 5) {
        return Err(format!("reason=dblclick-restore-not-seen out={}", one_line(&output_text())));
    }
    let dbl_restored = window::info(info.wid).ok_or_else(|| String::from("reason=window-gone-after-dblclick-restore"))?;
    if dbl_restored.w != 384 || dbl_restored.h != 240 {
        return Err(format!("reason=dblclick-restore-rect {}x{}", dbl_restored.w, dbl_restored.h));
    }
    if !wait_resize_paint(info.wid, 384, 240) {
        return Err(format!("reason=dblclick-restore-not-painted out={}", one_line(&output_text())));
    }

    // 8. Close button on the title bar queues EV_CLOSE; the app exits without
    // calling win_close, so the kernel must clean up the window on task exit.
    let (cx, cy) = (dbl_restored.x + dbl_restored.w - 22, dbl_restored.y + TITLEBAR_H / 2);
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
        "window={}x{} title=ok surface=shared click=1 key=65 resize=384x240 max={}x{} restore=ok dblclick=ok close=ok cleanup=ok cap=gui switches={}",
        info.w,
        info.h,
        max_w,
        max_h,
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
