//! Modular Settings app state, click handler, and renderer.

use alloc::format;

use crate::version;

use super::theme::*;
use super::widgets::Compositor;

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

fn hit(mx: i32, my: i32, r: (i32, i32, i32, i32)) -> bool {
    mx >= r.0 && mx < r.0 + r.2 && my >= r.1 && my < r.1 + r.3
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
    if hit(mx, my, r_24) {
        state.hour_12 = false;
        return SettingsAction::Changed;
    }
    if hit(mx, my, r_12) {
        state.hour_12 = true;
        return SettingsAction::Changed;
    }

    // Row 2: Show seconds
    let y1 = y0 + 44;
    let r_sec_on = (rx, y1, 96, 26);
    let r_sec_off = (rx + 104, y1, 96, 26);
    if hit(mx, my, r_sec_on) {
        state.show_seconds = true;
        return SettingsAction::Changed;
    }
    if hit(mx, my, r_sec_off) {
        state.show_seconds = false;
        return SettingsAction::Changed;
    }

    // Row 3: Wallpaper theme
    let y2 = y1 + 44;
    for i in 0..3u8 {
        let btn = (wx + ww - 246 + (i as i32) * 76, y2, 70, 26);
        if hit(mx, my, btn) {
            state.wallpaper_style = i;
            return SettingsAction::WallpaperChanged(i);
        }
    }

    // Row 4: Glass opacity
    let y3 = y2 + 44;
    for i in 0..3u8 {
        let btn = (wx + ww - 246 + (i as i32) * 76, y3, 70, 26);
        if hit(mx, my, btn) {
            state.glass_level = i;
            return SettingsAction::Changed;
        }
    }

    // Row 5: Mouse speed
    let y4 = y3 + 44;
    for i in 0..3u8 {
        let btn = (wx + ww - 246 + (i as i32) * 76, y4, 70, 26);
        if hit(mx, my, btn) {
            state.mouse_speed = i + 1;
            return SettingsAction::MouseSpeedChanged(i + 1);
        }
    }

    // Footer action buttons
    let fy = wy + wh - 50;
    if hit(mx, my, (wx + 20, fy, 128, 30)) {
        return SettingsAction::OpenUpdater;
    }
    if hit(mx, my, (wx + ww - 196, fy, 84, 30)) {
        return SettingsAction::Reboot;
    }
    if hit(mx, my, (wx + ww - 104, fy, 84, 30)) {
        return SettingsAction::Shutdown;
    }

    SettingsAction::None
}

fn draw_seg(comp: &mut Compositor, rect: (i32, i32, i32, i32), label: &str, selected: bool) {
    let (top, bot, fg, hi) = if selected {
        (PEARL_TOP, PEARL_BOT, TEXT_DARK, 88)
    } else {
        (CLAY_TOP, CLAY_BOTTOM, TEXT_MUTED, 28)
    };
    comp.draw_clay_rect(rect.0, rect.1, rect.2, rect.3, 8, top, bot, hi, true);
    comp.draw_text_centered(rect, label, fg);
}

pub(super) fn draw(
    comp: &mut Compositor,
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
    draw_seg(comp, (rx, y0, 96, 26), "24-hour", !state.hour_12);
    draw_seg(comp, (rx + 104, y0, 96, 26), "12-hour", state.hour_12);

    // Row 2: Show seconds
    let y1 = y0 + 44;
    comp.draw_text(wx + 22, y1 + 5, "Clock Seconds", TEXT_PRIMARY, rx - 10);
    draw_seg(comp, (rx, y1, 96, 26), "Show", state.show_seconds);
    draw_seg(comp, (rx + 104, y1, 96, 26), "Hide", !state.show_seconds);

    // Row 3: Wallpaper theme
    let y2 = y1 + 44;
    comp.draw_text(wx + 22, y2 + 5, "Wallpaper", TEXT_PRIMARY, wx + ww - 252);
    let wall_labels = ["Obsidian", "Slate", "Graph"];
    for (i, lbl) in wall_labels.iter().enumerate() {
        let btn = (wx + ww - 246 + (i as i32) * 76, y2, 70, 26);
        draw_seg(comp, btn, lbl, state.wallpaper_style == i as u8);
    }

    // Row 4: Glass opacity
    let y3 = y2 + 44;
    comp.draw_text(wx + 22, y3 + 5, "Glass Opacity", TEXT_PRIMARY, wx + ww - 252);
    let glass_labels = ["Light", "Normal", "Solid"];
    for (i, lbl) in glass_labels.iter().enumerate() {
        let btn = (wx + ww - 246 + (i as i32) * 76, y3, 70, 26);
        draw_seg(comp, btn, lbl, state.glass_level == i as u8);
    }

    // Row 5: Mouse speed
    let y4 = y3 + 44;
    comp.draw_text(wx + 22, y4 + 5, "Mouse Speed", TEXT_PRIMARY, wx + ww - 252);
    let spd_labels = ["Slow", "Normal", "Fast"];
    for (i, lbl) in spd_labels.iter().enumerate() {
        let btn = (wx + ww - 246 + (i as i32) * 76, y4, 70, 26);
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
    comp.draw_clay_rect(wx + 20, fy, 128, 30, 9, CLAY_TOP, CLAY_BOTTOM, 32, true);
    comp.draw_text_centered((wx + 20, fy, 128, 30), "Check Updates", TEXT_PRIMARY);
    comp.draw_clay_rect(wx + ww - 196, fy, 84, 30, 9, CLAY_TOP, CLAY_BOTTOM, 32, true);
    comp.draw_text_centered((wx + ww - 196, fy, 84, 30), "Restart", TEXT_PRIMARY);
    comp.draw_clay_rect(wx + ww - 104, fy, 84, 30, 9, DOT_CLOSE, DOT_CLOSE, 32, true);
    comp.draw_text_centered((wx + ww - 104, fy, 84, 30), "Shutdown", TEXT_PRIMARY);
}
