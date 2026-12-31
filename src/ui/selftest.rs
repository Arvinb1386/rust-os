//! Headless checks for the UI library: pure geometry/hit-test helpers and a
//! real off-screen widget render on a [`Canvas`](super::Canvas).

use alloc::format;
use alloc::string::String;

use super::{
    draw_list_row, draw_text_field, draw_toggle, draw_window_chrome, list_row_rect, toggle_knob_rect,
    window_control_hit, window_controls, Button, ButtonKind, Canvas, Rect, TextField, WindowControl,
};

fn check(cond: bool, reason: &str) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(String::from(reason))
    }
}

/// Verifies pure layout/hit-test helpers and a small widget render pass.
pub(super) fn run() -> Result<String, String> {
    let r = Rect::new(10, 20, 30, 40);
    check(r.contains(10, 20) && r.contains(39, 59), "rect-contains-inside")?;
    check(!r.contains(40, 20) && !r.contains(10, 60) && !r.contains(9, 20), "rect-contains-outside")?;
    check(r.right() == 40 && r.bottom() == 60 && r.center() == (25, 40), "rect-edges")?;
    check(r.inset(4) == Rect::new(14, 24, 22, 32), "rect-inset")?;

    let row = Rect::new(0, 0, 100, 20);
    let c0 = row.split_row(0, 3, 5);
    let c1 = row.split_row(1, 3, 5);
    let c2 = row.split_row(2, 3, 5);
    check(c0 == Rect::new(0, 0, 30, 20) && c1.x == 35 && c2.x == 70 && c2.w == 30, "rect-split-row")?;
    check(row.split_row(3, 3, 5).w == 0, "rect-split-row-out-of-range")?;
    let v0 = row.split_col(0, 2, 4);
    let v1 = row.split_col(1, 2, 4);
    check(v0.h == 8 && v1.y == 12 && v1.h == 8, "rect-split-col")?;

    let track = Rect::new(0, 0, 46, 24);
    let knob_off = toggle_knob_rect(track, false);
    let knob_on = toggle_knob_rect(track, true);
    check(knob_off == Rect::new(2, 2, 20, 20), "toggle-knob-off")?;
    check(knob_on == Rect::new(24, 2, 20, 20), "toggle-knob-on")?;
    check(track.contains(knob_on.x, knob_on.y) && !knob_off.contains(24, 2), "toggle-knob-bounds")?;

    let list = Rect::new(0, 0, 100, 200);
    check(
        list_row_rect(list, 2, 28, 24, 4) == Rect::new(4, 62, 92, 24),
        "list-row-rect",
    )?;

    let frame = Rect::new(100, 50, 300, 200);
    let controls = window_controls(frame);
    check(controls.close.center() == (378, 69), "chrome-close-center")?;
    check(controls.maximize.center() == (354, 69), "chrome-max-center")?;
    check(
        window_control_hit(frame, 378, 69) == Some(WindowControl::Close),
        "chrome-hit-close",
    )?;
    check(
        window_control_hit(frame, 354, 69) == Some(WindowControl::Maximize),
        "chrome-hit-max",
    )?;
    check(window_control_hit(frame, 200, 120).is_none(), "chrome-hit-empty")?;

    // Off-screen render: every widget must change pixels and the text field must
    // record its span (window chrome title stays non-selectable).
    let mut canvas = Canvas::new(360, 200);
    check(canvas.width() == 360 && canvas.height() == 200, "canvas-size")?;
    canvas.reset_frame();
    let before = canvas.pixels().to_vec();
    let button_rect = Rect::new(16, 12, 96, 28);
    let save = Button::new(button_rect, "Save").kind(ButtonKind::Pearl).radius(10);
    check(save.contains(60, 26) && !save.contains(16, 12 - 1), "button-hit")?;
    save.draw(&mut canvas);
    draw_toggle(&mut canvas, Rect::new(130, 14, 46, 24), true, true);
    draw_list_row(&mut canvas, Rect::new(16, 52, 140, 24), true, false);
    let mut field = TextField::new(32, false);
    field.set_text("Hi");
    let field_rect = Rect::new(16, 86, 160, 24);
    draw_text_field(&mut canvas, &mut field, field_rect, true, true, "name");
    draw_window_chrome(&mut canvas, Rect::new(190, 40, 160, 120), "Title", true, 202, 12);

    let changed = |x: i32, y: i32| -> bool {
        canvas.pixels()[(y as usize) * 360 + x as usize] != before[(y as usize) * 360 + x as usize]
    };
    check(changed(60, 26), "draw-button")?;
    check(changed(138 + 34, 26), "draw-toggle")?;
    check(changed(20 + 8, 52 + 12), "draw-list-row")?;
    check(changed(16 + 12, 86 + 4), "draw-text-field")?;
    check(changed(190 + 120, 40 + 30), "draw-window-chrome")?;

    let spans = canvas.text_spans();
    check(
        spans.len() == 1 && spans[0].text == "Hi" && spans[0].w == 18,
        "text-field-span",
    )?;

    // A second frame must clear prior spans via reset_frame.
    canvas.reset_frame();
    check(canvas.text_spans().is_empty(), "reset-frame-clears-spans")?;

    Ok(format!(
        "rect=ok split=ok toggle=ok chrome=ok widgets=ok spans=1 center=({},{})",
        button_rect.center().0,
        button_rect.center().1
    ))
}
