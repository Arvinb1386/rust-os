//! Modular Settings app state, click handler, and renderer.
//!
//! Uses the [`crate::ui`] widget library for segmented buttons, the clock
//! seconds toggle, and footer actions.

use alloc::format;

use crate::ui::theme::*;
use crate::ui::{draw_toggle, hit_rect, Button, ButtonKind, Canvas, Rect};
use crate::version;

pub(super) struct SettingsState {
    pub show_seconds: bool,
    pub hour_12: bool,
    pub glass_level: u8,     // 0 = light (168), 1 = balanced (202), 2 = solid (232)
    pub mouse_speed: u8,     // 1 = slow, 2 = normal, 3 = fast
    pub wallpaper_style: u8, // 0 = Obsidian, 1 = Slate, 2 = Graphite
}

impl SettingsState {
    pub(super) fn new() -> Self {
        Self {
            show_seconds: true,
            hour_12: false,
            glass_level: 1,
            mouse_speed: 2,
            wallpaper_style: 0,
        }
    }

    pub(super) fn glass_alpha(&self) -> u8 {
        match self.glass_level {
            0 => 168,
            2 => 232,
            _ => 202,
        }
    }

    pub(super) fn format_clock(&self, hour: u8, minute: u8, second: u8) -> alloc::string::String {
        if self.hour_12 {
            let (h12, suffix) = if hour == 0 {
                (12, "AM")
            } else if hour < 12 {
                (hour, "AM")
            } else if hour == 12 {
                (12, "PM")
            } else {
                (hour - 12, "PM")
            };
            if self.show_seconds {
                format!("{:02}:{:02}:{:02} {}", h12, minute, second, suffix)
            } else {
                format!("{:02}:{:02} {}", h12, minute, suffix)
            }
        } else if self.show_seconds {
            format!("{:02}:{:02}:{:02}", hour, minute, second)
        } else {
            format!("{:02}:{:02}", hour, minute)
        }
    }

    /// Geometry of the "Clock Seconds" toggle switch inside the settings panel.
    pub(super) fn seconds_toggle_rect(&self, wx: i32, wy: i32, ww: i32) -> Rect {
        let rx = wx + ww - 222;
        let y1 = wy + TITLEBAR_H + 22 + 44;
        Rect::new(rx, y1 + 1, 46, 24)
    }
}

pub(super) enum SettingsAction {
    None,
    Changed,
    WallpaperChanged(u8),
    MouseSpeedChanged(u8),
    OpenUpdater,
    Reboot,
    Shutdown,
}

pub(super) fn handle_click(
    state: &mut SettingsState,
    mx: i32,
    my: i32,
    wx: i32,
    wy: i32,
    ww: i32,
    wh: i32,
) -> SettingsAction {
    let rx = wx + ww - 222;
    let y0 = wy + TITLEBAR_H + 22;

    // Row 1: Clock format (24h / 12h)
    let r_24 = (rx, y0, 96, 26);
    let r_12 = (rx + 104, y0, 96, 26);
    if hit_rect(mx, my, r_24) {
        state.hour_12 = false;
        return SettingsAction::Changed;
    }
    if hit_rect(mx, my, r_12) {
        state.hour_12 = true;
        return SettingsAction::Changed;
    }

    // Row 2: Show seconds toggle (clicking the switch or its row label toggles)
    let y1 = y0 + 44;
    if hit_rect(mx, my, (rx, y1, 200, 26)) {
        state.show_seconds = !state.show_seconds;
        return SettingsAction::Changed;
    }

    // Row 3: Wallpaper theme
    let y2 = y1 + 44;
    for i in 0..3u8 {
        let btn = (wx + ww - 246 + (i as i32) * 76, y2, 70, 26);
        if hit_rect(mx, my, btn) {
            state.wallpaper_style = i;
            return SettingsAction::WallpaperChanged(i);
        }
    }

    // Row 4: Glass opacity
    let y3 = y2 + 44;
    for i in 0..3u8 {
        let btn = (wx + ww - 246 + (i as i32) * 76, y3, 70, 26);
        if hit_rect(mx, my, btn) {
            state.glass_level = i;
            return SettingsAction::Changed;
        }
    }

    // Row 5: Mouse speed
    let y4 = y3 + 44;
    for i in 0..3u8 {
        let btn = (wx + ww - 246 + (i as i32) * 76, y4, 70, 26);
        if hit_rect(mx, my, btn) {
            state.mouse_speed = i + 1;
            return SettingsAction::MouseSpeedChanged(i + 1);
        }
    }

    // Footer action buttons
    let fy = wy + wh - 50;
    if hit_rect(mx, my, (wx + 20, fy, 128, 30)) {
        return SettingsAction::OpenUpdater;
    }
    if hit_rect(mx, my, (wx + ww - 196, fy, 84, 30)) {
        return SettingsAction::Reboot;
    }
    if hit_rect(mx, my, (wx + ww - 104, fy, 84, 30)) {
        return SettingsAction::Shutdown;
    }

    SettingsAction::None
}

fn draw_seg(comp: &mut Canvas, rect: Rect, label: &str, selected: bool) {
    let kind = if selected {
        ButtonKind::Pearl
    } else {
        ButtonKind::Muted
    };
    Button::new(rect, label)
        .kind(kind)
        .radius(8)
        .draw(comp);
}

pub(super) fn draw(
    comp: &mut Canvas,
    state: &SettingsState,
    wx: i32,
    wy: i32,
    ww: i32,
    wh: i32,
) {
    let rx = wx + ww - 222;
    let y0 = wy + TITLEBAR_H + 22;

    // Row 1: Clock format
    comp.draw_text(wx + 22, y0 + 5, "Clock Format", TEXT_PRIMARY, rx - 10);
    draw_seg(comp, Rect::new(rx, y0, 96, 26), "24-hour", !state.hour_12);
    draw_seg(comp, Rect::new(rx + 104, y0, 96, 26), "12-hour", state.hour_12);

    // Row 2: Show seconds
    let y1 = y0 + 44;
    comp.draw_text(wx + 22, y1 + 5, "Clock Seconds", TEXT_PRIMARY, rx - 10);
    draw_toggle(comp, state.seconds_toggle_rect(wx, wy, ww), state.show_seconds, false);
    comp.draw_text(
        rx + 56,
        y1 + 5,
        if state.show_seconds { "On" } else { "Off" },
        TEXT_MUTED,
        wx + ww - 22,
    );

    // Row 3: Wallpaper theme
    let y2 = y1 + 44;
    comp.draw_text(wx + 22, y2 + 5, "Wallpaper", TEXT_PRIMARY, wx + ww - 252);
    let wall_labels = ["Obsidian", "Slate", "Graph"];
    for (i, lbl) in wall_labels.iter().enumerate() {
        let btn = Rect::new(wx + ww - 246 + (i as i32) * 76, y2, 70, 26);
        draw_seg(comp, btn, lbl, state.wallpaper_style == i as u8);
    }

    // Row 4: Glass opacity
    let y3 = y2 + 44;
    comp.draw_text(wx + 22, y3 + 5, "Glass Opacity", TEXT_PRIMARY, wx + ww - 252);
    let glass_labels = ["Light", "Normal", "Solid"];
    for (i, lbl) in glass_labels.iter().enumerate() {
        let btn = Rect::new(wx + ww - 246 + (i as i32) * 76, y3, 70, 26);
        draw_seg(comp, btn, lbl, state.glass_level == i as u8);
    }

    // Row 5: Mouse speed
    let y4 = y3 + 44;
    comp.draw_text(wx + 22, y4 + 5, "Mouse Speed", TEXT_PRIMARY, wx + ww - 252);
    let spd_labels = ["Slow", "Normal", "Fast"];
    for (i, lbl) in spd_labels.iter().enumerate() {
        let btn = Rect::new(wx + ww - 246 + (i as i32) * 76, y4, 70, 26);
        draw_seg(comp, btn, lbl, state.mouse_speed == (i as u8 + 1));
    }

    // Info divider & summary
    let div_y = y4 + 44;
    comp.draw_hline(wx + 20, div_y, ww - 40, DIVIDER, 140);
    comp.draw_text(
        wx + 22,
        div_y + 12,
        &format!("{}  {}  |  Right-click anywhere for Copy / Paste", version::OS_NAME, version::VERSION_TAG),
        TEXT_DIM,
        wx + ww - 20,
    );

    // Footer actions
    let fy = wy + wh - 50;
    Button::new(Rect::new(wx + 20, fy, 128, 30), "Check Updates").draw(comp);
    Button::new(Rect::new(wx + ww - 196, fy, 84, 30), "Restart").draw(comp);
    Button::new(Rect::new(wx + ww - 104, fy, 84, 30), "Shutdown")
        .kind(ButtonKind::Danger)
        .draw(comp);
}
