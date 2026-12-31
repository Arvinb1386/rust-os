//! Reusable interactive widgets built on [`Canvas`]: buttons, toggle switches,
//! list rows, text fields, and frosted-glass window chrome.
//!
//! Widgets are small declarative helpers: layout is expressed with [`Rect`],
//! hit-testing uses the pure helpers here (so it can be unit-tested in the
//! headless self-test), and drawing is a single call on a [`Canvas`].

use super::canvas::Canvas;
use super::geometry::{hit_circle, Rect};
use super::text_input::TextField;
use super::theme::*;

/// Visual treatment for a [`Button`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonKind {
    /// Neutral pillowy clay button with a light label.
    Clay,
    /// Primary pearl button with a dark label.
    Pearl,
    /// Destructive clay-rose button.
    Danger,
    /// Neutral clay button with a muted secondary label.
    Muted,
    /// Flat active/hovered clay surface (selected segments, open dock apps).
    Active,
}

/// Declarative push button: geometry, label and appearance state.
///
/// ```ignore
/// Button::new(Rect::new(16, 16, 72, 26), "Save")
///     .kind(ButtonKind::Pearl)
///     .draw(&mut canvas);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Button<'a> {
    /// Button bounds in screen pixels.
    pub rect: Rect,
    /// Centered label text.
    pub label: &'a str,
    /// Visual style.
    pub kind: ButtonKind,
    /// Corner radius in pixels.
    pub radius: i32,
    /// Disabled buttons draw a dim label.
    pub enabled: bool,
    /// Hovered clay buttons brighten to the active surface.
    pub hovered: bool,
}

impl<'a> Button<'a> {
    /// Creates a clay button with the default 9px radius.
    pub fn new(rect: Rect, label: &'a str) -> Self {
        Self {
            rect,
            label,
            kind: ButtonKind::Clay,
            radius: 9,
            enabled: true,
            hovered: false,
        }
    }

    /// Sets the visual style.
    pub fn kind(mut self, kind: ButtonKind) -> Self {
        self.kind = kind;
        self
    }

    /// Sets the corner radius in pixels.
    pub fn radius(mut self, radius: i32) -> Self {
        self.radius = radius;
        self
    }

    /// Marks the button enabled or disabled.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Marks the button hovered or idle.
    pub fn hovered(mut self, hovered: bool) -> Self {
        self.hovered = hovered;
        self
    }

    /// Pure hit test: `true` when `(px, py)` is inside the button.
    pub fn contains(&self, px: i32, py: i32) -> bool {
        self.rect.contains(px, py)
    }

    /// Draws the button surface and centered label.
    pub fn draw(self, canvas: &mut Canvas) {
        let (top, bot, highlight, fg) = match self.kind {
            ButtonKind::Clay if self.hovered => (
                CLAY_ACTIVE_TOP,
                CLAY_ACTIVE_BOT,
                52,
                if self.enabled { TEXT_PRIMARY } else { TEXT_DIM },
            ),
            ButtonKind::Clay => (
                CLAY_TOP,
                CLAY_BOTTOM,
                32,
                if self.enabled { TEXT_PRIMARY } else { TEXT_DIM },
            ),
            ButtonKind::Pearl => (PEARL_TOP, PEARL_BOT, 90, TEXT_DARK),
            ButtonKind::Danger => (DOT_CLOSE, DOT_CLOSE, 32, TEXT_PRIMARY),
            ButtonKind::Muted => (CLAY_TOP, CLAY_BOTTOM, 30, TEXT_MUTED),
            ButtonKind::Active => (CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 48, TEXT_PRIMARY),
        };
        let r = self.rect;
        canvas.draw_clay_rect(r.x, r.y, r.w, r.h, self.radius, top, bot, highlight, true);
        canvas.draw_text_centered(r.to_tuple(), self.label, fg);
    }
}

/// Pure layout helper: the knob rectangle of a toggle switch inside `rect`.
///
/// The knob sits on the left when `on` is `false` and on the right when `true`;
/// it is always inset two pixels from the track so it stays inside the track.
pub fn toggle_knob_rect(rect: Rect, on: bool) -> Rect {
    let d = (rect.h - 4).max(4);
    let x = if on {
        rect.x + rect.w - 2 - d
    } else {
        rect.x + 2
    };
    Rect::new(x, rect.y + (rect.h - d) / 2, d, d)
}

/// Draws an on/off switch whose knob slides right when `on`.
///
/// `rect` is the pill track (e.g. 46×24). Focused toggles draw a brighter rim.
pub fn draw_toggle(canvas: &mut Canvas, rect: Rect, on: bool, focused: bool) {
    let r = rect.h / 2;
    canvas.draw_recessed_well(rect.x, rect.y, rect.w, rect.h, r);
    if on {
        canvas.fill_rounded_rect(
            rect.x + 2,
            rect.y + 2,
            (rect.w - 4).max(0),
            (rect.h - 4).max(0),
            (rect.h - 4) / 2,
            PEARL_TOP,
            170,
        );
    }
    let k = toggle_knob_rect(rect, on);
    let (top, bot) = if on {
        (PEARL_TOP, PEARL_BOT)
    } else {
        (CLAY_TOP, CLAY_BOTTOM)
    };
    canvas.draw_clay_rect(k.x, k.y, k.w, k.h, k.h / 2, top, bot, 90, true);
    if focused {
        canvas.draw_rounded_border(rect.x, rect.y, rect.w, rect.h, r, PEARL_TOP, 130, 70);
    }
}

/// Draws the clay highlight of a list row when it is selected or hovered.
pub fn draw_list_row(canvas: &mut Canvas, rect: Rect, selected: bool, hovered: bool) {
    if selected {
        canvas.draw_clay_rect(
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            7,
            CLAY_ACTIVE_TOP,
            CLAY_ACTIVE_BOT,
            44,
            false,
        );
    } else if hovered {
        canvas.draw_clay_rect(
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            7,
            CLAY_ACTIVE_TOP,
            CLAY_ACTIVE_BOT,
            32,
            false,
        );
    }
}

/// Pure layout helper: the rectangle for row `index` inside a recessed list
/// viewport, inset horizontally by `inset` with a 6px top padding.
pub fn list_row_rect(list: Rect, index: usize, stride: i32, height: i32, inset: i32) -> Rect {
    Rect::new(
        list.x + inset,
        list.y + 6 + index as i32 * stride,
        (list.w - inset * 2).max(0),
        height,
    )
}

/// Draws a recessed single-line text field using `field`'s editing state.
pub fn draw_text_field(
    canvas: &mut Canvas,
    field: &mut TextField,
    rect: Rect,
    focused: bool,
    show_caret: bool,
    placeholder: &str,
) {
    canvas.draw_recessed_well(rect.x, rect.y, rect.w, rect.h, 8);
    field.draw_single_line(
        canvas,
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        focused,
        show_caret,
        placeholder,
    );
}

/// Title-bar control dot of a window frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowControl {
    /// Grey maximize/restore dot.
    Maximize,
    /// Muted rose close dot.
    Close,
}

/// Hit regions (20×20 squares, 10px hit radius) for a window's title-bar dots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowControls {
    /// Maximize/restore dot region.
    pub maximize: Rect,
    /// Close dot region.
    pub close: Rect,
}

/// Pure layout helper: title-bar control regions for a window frame.
pub fn window_controls(rect: Rect) -> WindowControls {
    let cy = rect.y + TITLEBAR_H / 2;
    let close_cx = rect.x + rect.w - 22;
    let max_cx = rect.x + rect.w - 46;
    WindowControls {
        close: Rect::new(close_cx - 10, cy - 10, 20, 20),
        maximize: Rect::new(max_cx - 10, cy - 10, 20, 20),
    }
}

/// Pure hit test for a window's title-bar control dots. Close is tested first,
/// matching the window manager's click routing.
pub fn window_control_hit(rect: Rect, px: i32, py: i32) -> Option<WindowControl> {
    let controls = window_controls(rect);
    let close_c = controls.close.center();
    let max_c = controls.maximize.center();
    if hit_circle(close_c.0, close_c.1, 10, px, py) {
        Some(WindowControl::Close)
    } else if hit_circle(max_c.0, max_c.1, 10, px, py) {
        Some(WindowControl::Maximize)
    } else {
        None
    }
}

/// Draws a frosted-glass window frame: glass panel, titlebar divider,
/// non-selectable title text and the maximize/close control dots.
pub fn draw_window_chrome(
    canvas: &mut Canvas,
    rect: Rect,
    title: &str,
    active: bool,
    tint_alpha: u8,
    radius: i32,
) {
    canvas.draw_glass_panel(
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        radius,
        GLASS_TINT,
        tint_alpha,
        active,
    );
    canvas.draw_hline(
        rect.x + 18,
        rect.y + TITLEBAR_H,
        rect.w - 36,
        GLASS_TOP_RIM,
        if active { 22 } else { 12 },
    );
    let prev = canvas.recording_text();
    canvas.set_recording_text(false);
    canvas.draw_text(
        rect.x + 20,
        rect.y + 9,
        title,
        if active { TEXT_PRIMARY } else { TEXT_MUTED },
        rect.x + rect.w - 72,
    );
    canvas.set_recording_text(prev);

    let controls = window_controls(rect);
    let max_c = controls.maximize.center();
    let close_c = controls.close.center();
    canvas.fill_circle(max_c.0, max_c.1, 6, DOT_MAX, if active { 215 } else { 130 });
    canvas.fill_circle(close_c.0, close_c.1, 6, DOT_CLOSE, if active { 235 } else { 145 });
}

/// Draws a frosted glass panel (shadow, live blur, tint, rim highlight).
pub fn draw_glass_panel(
    canvas: &mut Canvas,
    rect: Rect,
    tint: u32,
    tint_alpha: u8,
    active: bool,
    radius: i32,
) {
    canvas.draw_glass_panel(
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        radius,
        tint,
        tint_alpha,
        active,
    );
}
