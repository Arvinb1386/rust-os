//! Direct-to-GUI Dark Claymorphism + Glassmorphism Desktop (v0.5.0).
//!
//! Features:
//! - Monochrome obsidian & brushed-platinum palette (calm, classy, zero neon)
//! - Cached ambient wallpaper with soft sculpted monochrome light orbs
//! - Real region-scoped separable box blur behind frosted glass windows, dock & top bar
//! - Anti-aliased SDF rounded rectangles with pillowy clay bevels and soft multi-layer shadows
//! - Floating top status bar + centered floating glass dock
//! - Draggable, maximizable apps: System Monitor, Files (RamFS), Text Editor, Calculator

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fat32::Fat32Volume;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::installer::{InstallJob, InstallState, SetupPayload};
use crate::interrupts::{TIMER_HZ, ticks};
use crate::keyboard::{self, KeyEvent};
use crate::net::{DhcpJob, JobPoll, PingJob};
use crate::ramfs::RamFs;
use crate::updater::{self, UpdateJob, UpdateState};
use crate::{console, disk, memory, mouse, net, nic, serial, sysinfo, version};


mod settings;

/// Renders a sample Persian/mixed string through the canvas text path for the
/// headless self-test (`SMOKE: text_render`).
pub(crate) fn text_render_check(text: &str) -> Result<alloc::string::String, alloc::string::String> {
    crate::ui::canvas::text_render_probe(text)
}

use settings::{SettingsAction, SettingsState};
use crate::ui::theme::*;
use crate::ui::{
    draw_glass_panel, draw_list_row, draw_text_field, draw_window_chrome, hit_rect, list_row_rect,
    progress,
    window_control_hit,
    Button, ButtonKind, Canvas, CursorKind, GlobalSelection, Rect, RectAnim, TextField,
    WindowControl,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResizeEdge {
    left: bool,
    right: bool,
    top: bool,
    bottom: bool,
}

impl ResizeEdge {
    fn cursor_kind(self) -> CursorKind {
        if (self.left && self.top) || (self.right && self.bottom) {
            CursorKind::ResizeNwSe
        } else if (self.right && self.top) || (self.left && self.bottom) {
            CursorKind::ResizeNeSw
        } else if self.left || self.right {
            CursorKind::ResizeEw
        } else {
            CursorKind::ResizeNs
        }
    }
}

struct Window {
    id: usize,
    title: &'static str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    saved_rect: Option<(i32, i32, i32, i32)>,
    open: bool,
}

impl Window {
    fn rect(&self) -> Rect {
        Rect::new(self.x, self.y, self.w, self.h)
    }

    fn in_titlebar(&self, mx: i32, my: i32) -> bool {
        mx >= self.x && mx < self.x + self.w - 60 && my >= self.y && my < self.y + TITLEBAR_H
    }

    fn in_bounds(&self, mx: i32, my: i32) -> bool {
        self.rect().contains(mx, my)
    }

    fn resize_hit(&self, mx: i32, my: i32) -> Option<ResizeEdge> {
        if self.saved_rect.is_some() || !self.in_bounds(mx, my) {
            return None;
        }
        let edge = 8;
        let corner = 16;
        let near_l = mx < self.x + edge;
        let near_r = mx >= self.x + self.w - edge;
        let near_t = my < self.y + edge;
        let near_b = my >= self.y + self.h - edge;

        let in_br = mx >= self.x + self.w - corner && my >= self.y + self.h - corner;
        let in_bl = mx < self.x + corner && my >= self.y + self.h - corner;
        let in_tr = mx >= self.x + self.w - corner && my < self.y + corner;
        let in_tl = mx < self.x + corner && my < self.y + corner;

        let left = near_l || in_bl || in_tl;
        let right = near_r || in_br || in_tr;
        let top = near_t || in_tr || in_tl;
        let bottom = near_b || in_br || in_bl;

        if left || right || top || bottom {
            Some(ResizeEdge { left, right, top, bottom })
        } else {
            None
        }
    }

    fn toggle_maximize(&mut self, sw_i: i32, bottom_limit: i32) {
        if let Some((ox, oy, ow, oh)) = self.saved_rect.take() {
            self.x = ox;
            self.y = oy;
            self.w = ow;
            self.h = oh;
        } else {
            self.saved_rect = Some((self.x, self.y, self.w, self.h));
            self.x = 16;
            self.y = TOPBAR_H + 10;
            self.w = (sw_i - 32).max(260);
            self.h = (bottom_limit - self.y - 10).max(200);
        }
    }
}

struct CalcState {
    display: String,
    acc: i64,
    pending_op: Option<char>,
    reset_on_digit: bool,
    error: bool,
}

impl CalcState {
    fn new() -> Self {
        Self {
            display: String::from("0"),
            acc: 0,
            pending_op: None,
            reset_on_digit: true,
            error: false,
        }
    }

    fn press(&mut self, key: char) {
        match key {
            'C' | 'c' => *self = Self::new(),
            '0'..='9' => {
                if self.error || self.reset_on_digit || self.display == "0" {
                    self.display.clear();
                    self.error = false;
                    self.reset_on_digit = false;
                }
                if self.display.len() < 15 {
                    self.display.push(key);
                }
            }
            'B' => {
                if !self.error && !self.reset_on_digit {
                    self.display.pop();
                    if self.display.is_empty() || self.display == "-" {
                        self.display = String::from("0");
                        self.reset_on_digit = true;
                    }
                }
            }
            '+' | '-' | '*' | '/' => {
                let val = self.parse_display();
                if let Some(op) = self.pending_op
                    && !self.reset_on_digit
                {
                    self.apply(op, val);
                } else {
                    self.acc = val;
                }
                if !self.error {
                    self.pending_op = Some(key);
                    self.reset_on_digit = true;
                }
            }
            '=' => {
                if let Some(op) = self.pending_op.take() {
                    let val = self.parse_display();
                    self.apply(op, val);
                    self.reset_on_digit = true;
                }
            }
            _ => {}
        }
    }

    fn parse_display(&self) -> i64 {
        self.display.parse::<i64>().unwrap_or(0)
    }

    fn apply(&mut self, op: char, rhs: i64) {
        let res = match op {
            '+' => self.acc.checked_add(rhs),
            '-' => self.acc.checked_sub(rhs),
            '*' => self.acc.checked_mul(rhs),
            '/' => {
                if rhs == 0 {
                    None
                } else {
                    self.acc.checked_div(rhs)
                }
            }
            _ => Some(rhs),
        };
        match res {
            Some(v) => {
                self.acc = v;
                self.display = format!("{}", v);
            }
            None => {
                self.display = String::from("Error");
                self.pending_op = None;
                self.error = true;
                self.reset_on_digit = true;
            }
        }
    }
}

struct EditorState {
    filename: String,
    input: TextField,
    modified: bool,
    status: String,
}

impl EditorState {
    fn open_file(&mut self, ramfs: &RamFs, name: &str) {
        self.filename = String::from(name);
        self.input.set_text(ramfs.read(name).unwrap_or(""));
        self.modified = false;
        self.status = String::from("Saved");
    }

    fn save(&mut self, ramfs: &mut RamFs, mounted_vol: Option<&Fat32Volume>) {
        if self.filename.is_empty() {
            self.filename = String::from("untitled.txt");
        }
        ramfs.write(&self.filename, &self.input.text);
        self.modified = false;
        if let Some(vol) = mounted_vol {
            let path = format!("/{}", self.filename);
            if vol.write_file(&path, self.input.text.as_bytes()).is_ok() {
                let _ = disk::flush(vol.disk_id);
                self.status = format!("Saved {}B (Disk)", self.input.text.len());
            } else {
                self.status = String::from("Disk Write Err");
            }
        } else {
            self.status = format!("Saved {}B (RAM)", self.input.text.len());
        }
    }
}

fn bring_to_front(order: &mut [usize; WIN_COUNT], target: usize) {
    if let Some(pos) = order.iter().position(|&v| v == target) {
        for i in pos..(WIN_COUNT - 1) {
            order[i] = order[i + 1];
        }
        order[WIN_COUNT - 1] = target;
    }
}

/// Maps a desktop key event to the code delivered to ring-3 windows.
fn key_code(ev: &KeyEvent) -> Option<u32> {
    Some(match ev {
        KeyEvent::Char(c) => *c as u32,
        KeyEvent::Enter => 13,
        KeyEvent::Backspace => 8,
        KeyEvent::Tab => 9,
        KeyEvent::Esc => 27,
        KeyEvent::Delete => 127,
        KeyEvent::Up => 0x101,
        KeyEvent::Down => 0x102,
        KeyEvent::Left => 0x103,
        KeyEvent::Right => 0x104,
        KeyEvent::Home => 0x105,
        KeyEvent::End => 0x106,
        _ => return None,
    })
}

/// Launches the pure-GUI Dark Clay + Glassmorphism desktop (runs forever).
pub fn run(
    ramfs: &mut RamFs,
    firmware: &str,
    cpu_vendor: &str,
    cpu_brand: &str,
    setup_payload: SetupPayload,
    mounted_vol: Option<Fat32Volume>,
) -> ! {
    let (sw, sh) = match console::screen_size() {
        Some(dims) => dims,
        None => {
            serial::_print(format_args!("[FAIL] No framebuffer available for GUI.\n"));
            crate::power::idle_loop();
        }
    };

    mouse::set_bounds(sw, sh);
    crate::window::set_screen(sw, sh);
    serial::_print(format_args!(
        "[ OK ] Direct-to-GUI {} desktop launched ({}x{})\n",
        version::VERSION_TAG,
        sw,
        sh
    ));

    let mut comp = Canvas::new(sw, sh);

    let sw_i = sw as i32;
    let sh_i = sh as i32;
    let dock_y = sh_i - DOCK_H - DOCK_BOTTOM_MARGIN;
    let dock_w = 760.min(sw_i - 28);
    let dock_x = (sw_i - dock_w) / 2;
    let work_top = TOPBAR_H + 18;
    let work_bottom = dock_y - 18;
    let work_h = (work_bottom - work_top).max(260);
    let margin = if sw_i >= 1200 { 44 } else { 22 };
    let gap = if sw_i >= 1200 { 28 } else { 18 };
    let usable_w = (sw_i - margin * 2).max(400);

    // Calm, airy, balanced two-window default layout
    let sys_w = ((usable_w * 42) / 100).clamp(360, 500);
    let sys_h = 330.min(work_h - 16);
    let sys_y = work_top + (work_h - sys_h) / 3;

    let files_x = margin + sys_w + gap;
    let files_w = (usable_w - sys_w - gap).max(340);
    let files_h = 410.min(work_h - 12);
    let files_y = work_top + (work_h - files_h) / 2;

    let ed_w = ((usable_w * 60) / 100).clamp(440, 680);
    let ed_h = (work_h - 56).clamp(300, 440);
    let ed_x = (sw_i - ed_w) / 2;
    let ed_y = work_top + (work_h - ed_h) / 2;

    let calc_w = 278;
    let calc_h = 352;
    let calc_x = (sw_i - calc_w) / 2;
    let calc_y = work_top + (work_h - calc_h) / 2;

    let upd_w = ((usable_w * 58) / 100).clamp(480, 640);
    let upd_h = 410.min(work_h - 16);
    let upd_x = (sw_i - upd_w) / 2;
    let upd_y = work_top + (work_h - upd_h) / 2;

    let inst_w = ((usable_w * 54) / 100).clamp(460, 580);
    let inst_h = 360.min(work_h - 16);
    let inst_x = (sw_i - inst_w) / 2;
    let inst_y = work_top + (work_h - inst_h) / 2;

    let mut windows = [
        Window {
            id: WIN_SYS,
            title: "System",
            x: margin,
            y: sys_y,
            w: sys_w,
            h: sys_h,
            saved_rect: None,
            open: false,
        },
        Window {
            id: WIN_FILES,
            title: "Files",
            x: files_x,
            y: files_y,
            w: files_w,
            h: files_h,
            saved_rect: None,
            open: false,
        },
        Window {
            id: WIN_EDITOR,
            title: "Editor",
            x: ed_x,
            y: ed_y,
            w: ed_w,
            h: ed_h,
            saved_rect: None,
            open: false,
        },
        Window {
            id: WIN_CALC,
            title: "Calculator",
            x: calc_x,
            y: calc_y,
            w: calc_w,
            h: calc_h,
            saved_rect: None,
            open: false,
        },
        Window {
            id: WIN_UPDATER,
            title: "Network & Update",
            x: upd_x,
            y: upd_y,
            w: upd_w,
            h: upd_h,
            saved_rect: None,
            open: false,
        },
        Window {
            id: WIN_INSTALLER,
            title: "Allin OS Setup",
            x: inst_x,
            y: inst_y,
            w: inst_w,
            h: inst_h,
            saved_rect: None,
            open: setup_payload.is_setup_iso,
        },
        Window {
            id: WIN_TERMINAL,
            title: "Terminal",
            x: (sw_i - 676.min(sw_i - 40)) / 2,
            y: (work_top + (work_h - 460.min(work_h - 24)) / 2).max(work_top),
            w: 676.min(sw_i - 40),
            h: 460.min(work_h - 24),
            saved_rect: None,
            open: false,
        },
        Window {
            id: WIN_BROWSER,
            title: "Browser",
            x: (sw_i - 720.min(sw_i - 40)) / 2,
            y: (work_top + (work_h - 480.min(work_h - 24)) / 2).max(work_top),
            w: 720.min(sw_i - 40),
            h: 480.min(work_h - 24),
            saved_rect: None,
            open: false,
        },
        Window {
            id: WIN_SETTINGS,
            title: "Settings",
            x: (sw_i - 520.min(sw_i - 40)) / 2,
            y: (work_top + (work_h - 360.min(work_h - 24)) / 2).max(work_top),
            w: 520.min(sw_i - 40),
            h: 360.min(work_h - 24),
            saved_rect: None,
            open: false,
        },
    ];
    let mut order: [usize; WIN_COUNT] = if setup_payload.is_setup_iso {
        [WIN_SETTINGS, WIN_BROWSER, WIN_TERMINAL, WIN_EDITOR, WIN_CALC, WIN_UPDATER, WIN_SYS, WIN_FILES, WIN_INSTALLER]
    } else {
        [WIN_SETTINGS, WIN_BROWSER, WIN_TERMINAL, WIN_INSTALLER, WIN_EDITOR, WIN_CALC, WIN_UPDATER, WIN_SYS, WIN_FILES]
    };

    if let Some(ref vol) = mounted_vol {
        if let Ok(entries) = vol.list_dir("/") {
            ramfs.clear();
            for ent in entries {
                if !ent.is_dir && ent.size <= 64 * 1024 {
                    if let Ok(data) = vol.read_file(&format!("/{}", ent.name)) {
                        if let Ok(text) = core::str::from_utf8(&data) {
                            ramfs.write(&ent.name, text);
                        }
                    }
                }
            }
        }
    }

    let mut disks = disk::list();
    let mut selected_disk: usize = 0;
    let mut install_job: Option<InstallJob> = None;
    let mut install_state = InstallState::Idle;

    let mut selected_file: usize = 0;
    let mut new_file_counter: usize = 1;
    let mut editor = EditorState {
        filename: String::from("readme.txt"),
        input: TextField::new(4096, true),
        modified: false,
        status: String::from("Saved"),
    };
    if let Some(first) = ramfs.files().first() {
        let name = first.name.clone();
        editor.open_file(ramfs, &name);
    }
    let mut clipboard = String::new();
    let mut global_sel = GlobalSelection::new();
    let mut calc = CalcState::new();
    let mut terminal = crate::terminal::Terminal::new(
        crate::terminal::DEFAULT_COLS,
        crate::terminal::DEFAULT_ROWS,
    );
    let mut terminal_attach_tried = false;
    let mut fm = crate::file_manager::FileManager::new();
    fm.refresh(mounted_vol.as_ref(), ramfs);
    let mut filter_input = TextField::new(32, false);
    let mut browser = crate::browser::Browser::new();
    let mut url_input = TextField::new(160, false);
    url_input.set_text(&browser.url_input);
    let mut browser_links: Vec<((i32, i32, i32, i32), String, Option<usize>)> = Vec::new();
    let mut url_selecting = false;
    let mut update_url = String::from(updater::DEFAULT_MANIFEST_URL);
    let mut update_state = UpdateState::Idle;
    let mut dhcp_job: Option<DhcpJob> = if !net::config().dhcp_ok && nic::info().present {
        DhcpJob::start(TIMER_HZ * 3).ok()
    } else {
        None
    };
    let mut ping_job: Option<PingJob> = None;
    let mut update_job: Option<UpdateJob> = None;
    let mut pending_check_after_dhcp = false;
    let mut auto_dhcp_retries: u8 = 0;
    let mut last_dhcp_try: u64 = ticks();
    let mut net_status = {
        let st = nic::info();
        if net::config().dhcp_ok {
            format!("Online ({})", net::format_ip(net::config().ip))
        } else if dhcp_job.is_some() {
            format!("{} acquiring IP...", st.driver_name)
        } else if st.present {
            format!("{} ready", st.driver_name)
        } else if let Some((vid, did)) = st.unknown_pci {
            format!("Unsupported {:04x}:{:04x}", vid, did)
        } else {
            String::from("No PCI NIC detected")
        }
    };

    let mut settings = SettingsState::new();
    let mut win_anims: [RectAnim; WIN_COUNT] = [RectAnim::idle(); WIN_COUNT];
    let mut menu_open = false;
    let mut menu_open_tick: u64 = 0;
    let mut ctx_menu: Option<(i32, i32, Option<usize>)> = None;
    let mut ctx_open_tick: u64 = 0;
    let mut dock_lifts: [i32; 8] = [0; 8];
    let mut dragging: Option<(usize, i32, i32)> = None;
    let mut resizing: Option<(usize, ResizeEdge, i32, i32, i32, i32, i32, i32)> = None;
    let mut prev_buttons: u8 = 0;
    let mut prev_mouse = mouse::state();
    let mut last_tick = ticks();
    let mut dirty = true;

    // Dock pill geometry (centered 8 tactile buttons inside floating dock).
    // Pills shrink on narrow screens so the row never overflows the dock background.
    let pill_gap = 6;
    let pill_h = 34;
    let pill_w = ((dock_w - 16 - 7 * pill_gap) / 8).clamp(24, 86);
    let total_pills = 8 * pill_w + 7 * pill_gap;
    let pills_x0 = dock_x + (dock_w - total_pills) / 2;
    let pill_y = dock_y + (DOCK_H - pill_h) / 2 - 2;
    let dock_apps = (pills_x0, pill_y, pill_w, pill_h);
    let dock_web = (pills_x0 + (pill_w + pill_gap), pill_y, pill_w, pill_h);
    let dock_term = (pills_x0 + 2 * (pill_w + pill_gap), pill_y, pill_w, pill_h);
    let dock_sys = (pills_x0 + 3 * (pill_w + pill_gap), pill_y, pill_w, pill_h);
    let dock_files = (pills_x0 + 4 * (pill_w + pill_gap), pill_y, pill_w, pill_h);
    let dock_edit = (pills_x0 + 5 * (pill_w + pill_gap), pill_y, pill_w, pill_h);
    let dock_calc = (pills_x0 + 6 * (pill_w + pill_gap), pill_y, pill_w, pill_h);
    let dock_upd = (pills_x0 + 7 * (pill_w + pill_gap), pill_y, pill_w, pill_h);

    // Top-right power/control button
    let top_power_btn = (sw_i - 84, 5, 70, 24);

    // Floating control/apps popover above the dock
    let menu_w = 248;
    let menu_items: [(&str, usize); 9] = [
        ("System Monitor", 0),
        ("Files", 1),
        ("Text Editor", 2),
        ("Calculator", 3),
        ("Network & Update", 4),
        ("Settings", 8),
        ("Setup / Install", 7),
        ("Restart", 5),
        ("Shut Down", 6),
    ];
    let menu_item_h = 32;
    let menu_h = 42 + (menu_items.len() as i32) * menu_item_h + 12;
    let menu_x = dock_x;
    let menu_y = dock_y - menu_h - 10;

    const CALC_KEYS: [[char; 4]; 4] = [
        ['7', '8', '9', '/'],
        ['4', '5', '6', '*'],
        ['1', '2', '3', '-'],
        ['C', '0', '=', '+'],
    ];

    loop {
        if crate::window::take_dirty() {
            dirty = true;
        }
        let top_open = order.iter().rev().copied().find(|&id| windows[id].open);

        // 1. Keyboard routing (Editor, Calculator, Updater URL)
        while let Some(ev) = keyboard::pop_event() {
            if crate::window::has_focus() {
                if let Some(code) = key_code(&ev) {
                    crate::window::dispatch_key(code, true);
                }
                dirty = true;
                continue;
            }
            match ev {
                KeyEvent::Esc => {
                    if menu_open || ctx_menu.is_some() || global_sel.has_selection() {
                        menu_open = false;
                        ctx_menu = None;
                        global_sel.clear();
                        dirty = true;
                    }
                }
                KeyEvent::CtrlS if top_open == Some(WIN_EDITOR) => {
                    editor.save(ramfs, mounted_vol.as_ref());
                    dirty = true;
                }
                KeyEvent::CtrlC if global_sel.has_selection() => {
                    clipboard.clear();
                    clipboard.push_str(&global_sel.selected_text);
                    dirty = true;
                }
                KeyEvent::CtrlA
                    if !matches!(top_open, Some(WIN_EDITOR) | Some(WIN_BROWSER) | Some(WIN_FILES)) =>
                {
                    if let Some(id) = top_open {
                        let w = &windows[id];
                        global_sel.select_rect((w.x, w.y, w.w, w.h), comp.text_spans());
                        dirty = true;
                    }
                }
                _ => match top_open {
                    Some(WIN_EDITOR) => {
                        let (handled, modified) = editor.input.handle_key(ev, &mut clipboard);
                        if modified {
                            editor.modified = true;
                            editor.status = String::from("Unsaved");
                        }
                        if handled {
                            dirty = true;
                        }
                    }
                    Some(WIN_CALC) => match ev {
                        KeyEvent::Char(ch) => {
                            calc.press(ch);
                            dirty = true;
                        }
                        KeyEvent::Enter => {
                            calc.press('=');
                            dirty = true;
                        }
                        KeyEvent::Backspace => {
                            calc.press('B');
                            dirty = true;
                        }
                        _ => {}
                    },
                    Some(WIN_TERMINAL) => {
                        if ev == KeyEvent::CtrlV {
                            terminal.paste_str(&clipboard);
                        } else {
                            terminal.handle_key(ev);
                        }
                        dirty = true;
                    }
                    Some(WIN_BROWSER) => match ev {
                        KeyEvent::Enter => {
                            browser.url_input = url_input.text.clone();
                            let target = browser.url_input.clone();
                            browser.navigate(&target, true);
                            url_input.set_text(&browser.url_input);
                            dirty = true;
                        }
                        KeyEvent::Down => {
                            if browser.scroll + 1 < browser.blocks.len() {
                                browser.scroll += 1;
                                dirty = true;
                            }
                        }
                        KeyEvent::Up => {
                            if browser.scroll > 0 {
                                browser.scroll -= 1;
                                dirty = true;
                            }
                        }
                        _ => {
                            let (handled, modified) = url_input.handle_key(ev, &mut clipboard);
                            if modified {
                                browser.url_input = url_input.text.clone();
                            }
                            if handled {
                                dirty = true;
                            }
                        }
                    },
                    Some(WIN_FILES) => {
                        let (handled, modified) = filter_input.handle_key(ev, &mut clipboard);
                        if modified {
                            fm.search = filter_input.text.clone();
                            fm.selected = 0;
                        }
                        if handled {
                            dirty = true;
                        }
                    }
                    Some(WIN_UPDATER) => match ev {
                        KeyEvent::Enter => {
                            if !matches!(
                                update_state,
                                UpdateState::Checking(_) | UpdateState::Downloading(_) | UpdateState::Installing { .. }
                            ) && update_job.is_none()
                            {
                                if !net::config().dhcp_ok && nic::info().present {
                                    let dhcp_ready = if dhcp_job.is_some() {
                                        true
                                    } else {
                                        // Only one network job at a time: stop a running ping first.
                                        ping_job = None;
                                        match DhcpJob::start(TIMER_HZ * 3) {
                                            Ok(job) => {
                                                dhcp_job = Some(job);
                                                true
                                            }
                                            Err(e) => {
                                                net_status = format!("DHCP: {}", e);
                                                update_state = UpdateState::Error(format!("DHCP failed: {}", e));
                                                false
                                            }
                                        }
                                    };
                                    if dhcp_ready {
                                        pending_check_after_dhcp = true;
                                        update_state = UpdateState::Checking(String::from("Acquiring DHCP lease..."));
                                    }
                                } else if dhcp_job.is_some() {
                                    update_state = UpdateState::Error(String::from("DHCP is running; try again when it finishes"));
                                } else {
                                    ping_job = None;
                                    match UpdateJob::start_check(&update_url) {
                                        Ok(job) => {
                                            update_job = Some(job);
                                            update_state = UpdateState::Checking(String::from("Starting request..."));
                                        }
                                        Err(e) => update_state = UpdateState::Error(String::from(e)),
                                    }
                                }
                                dirty = true;
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                },
            }
        }

        // 2. Mouse input
        let m = mouse::state();
        let left_down = (m.buttons & 1) != 0;
        let left_pressed = left_down && (prev_buttons & 1) == 0;
        let right_pressed = (m.buttons & 2) != 0 && (prev_buttons & 2) == 0;

        let mut wm_redraw = false;
        if m.x != prev_mouse.x || m.y != prev_mouse.y {
            dirty = true;
            prev_mouse = m;
            wm_redraw = true;
        }
        if wm_redraw || crate::window::is_dragging() {
            crate::window::dispatch_mouse_move(m.x, m.y);
        }
        let wm_hit = crate::window::topmost_at(m.x, m.y).is_some();

        if right_pressed && !wm_hit {
            menu_open = false;
            let hit_idx = order.iter().rev().copied().find(|&id| windows[id].open && windows[id].in_bounds(m.x, m.y));
            if let Some(idx) = hit_idx {
                bring_to_front(&mut order, idx);
            }
            let cx = m.x.clamp(8, (sw_i - 144).max(8));
            let cy = m.y.clamp(TOPBAR_H + 4, (dock_y - 124).max(TOPBAR_H + 4));
            ctx_menu = Some((cx, cy, hit_idx));
            ctx_open_tick = ticks();
            dirty = true;
        }

        if left_pressed && wm_hit {
            crate::window::dispatch_mouse_down(m.x, m.y);
            dirty = true;
        }
        if left_pressed && !wm_hit {
            crate::window::clear_focus();
            let mut handled = false;
            if let Some((cx, cy, target_win)) = ctx_menu.take() {
                let cw = 136;
                let item_h = 26;
                let ch = 8 + 4 * item_h;
                if hit_rect(m.x, m.y, (cx, cy, cw, ch)) {
                    handled = true;
                    let rel_y = m.y - (cy + 4);
                    if rel_y >= 0 {
                        let eff_win = target_win.or(top_open);
                        let has_input_sel = match eff_win {
                            Some(WIN_BROWSER) => url_input.selected_range().is_some(),
                            Some(WIN_FILES) => filter_input.selected_range().is_some(),
                            Some(WIN_EDITOR) => editor.input.selected_range().is_some(),
                            _ => false,
                        };
                        let has_input_text = match eff_win {
                            Some(WIN_BROWSER) => !url_input.text.is_empty(),
                            Some(WIN_FILES) => !filter_input.text.is_empty(),
                            Some(WIN_EDITOR) => !editor.input.text.is_empty(),
                            _ => false,
                        };
                        let can_cut = has_input_sel;
                        let can_copy = has_input_sel || global_sel.has_selection();
                        let can_paste = matches!(
                            eff_win,
                            Some(WIN_BROWSER) | Some(WIN_FILES) | Some(WIN_EDITOR) | Some(WIN_TERMINAL)
                        ) && !clipboard.is_empty();
                        let can_sel_all = has_input_text || !comp.text_spans().is_empty();

                        match rel_y / item_h {
                            0 if can_cut => match eff_win {
                                Some(WIN_BROWSER) => {
                                    if url_input.cut(&mut clipboard) {
                                        browser.url_input = url_input.text.clone();
                                    }
                                }
                                Some(WIN_FILES) => {
                                    if filter_input.cut(&mut clipboard) {
                                        fm.search = filter_input.text.clone();
                                        fm.selected = 0;
                                    }
                                }
                                Some(WIN_EDITOR) => {
                                    if editor.input.cut(&mut clipboard) {
                                        editor.modified = true;
                                        editor.status = String::from("Unsaved");
                                    }
                                }
                                _ => {}
                            },
                            1 if can_copy => {
                                let copied = match eff_win {
                                    Some(WIN_BROWSER) if url_input.selected_range().is_some() => url_input.copy(&mut clipboard),
                                    Some(WIN_FILES) if filter_input.selected_range().is_some() => filter_input.copy(&mut clipboard),
                                    Some(WIN_EDITOR) if editor.input.selected_range().is_some() => editor.input.copy(&mut clipboard),
                                    _ => false,
                                };
                                if !copied && global_sel.has_selection() {
                                    clipboard.clear();
                                    clipboard.push_str(&global_sel.selected_text);
                                }
                            }
                            2 if can_paste => match eff_win {
                                Some(WIN_BROWSER) => {
                                    if url_input.paste(&clipboard) {
                                        browser.url_input = url_input.text.clone();
                                    }
                                }
                                Some(WIN_FILES) => {
                                    if filter_input.paste(&clipboard) {
                                        fm.search = filter_input.text.clone();
                                        fm.selected = 0;
                                    }
                                }
                                Some(WIN_EDITOR) => {
                                    if editor.input.paste(&clipboard) {
                                        editor.modified = true;
                                        editor.status = String::from("Unsaved");
                                    }
                                }
                                Some(WIN_TERMINAL) => terminal.paste_str(&clipboard),
                                _ => {}
                            },
                            3 if can_sel_all => match eff_win {
                                Some(WIN_BROWSER) if !url_input.text.is_empty() => url_input.select_all(),
                                Some(WIN_FILES) if !filter_input.text.is_empty() => filter_input.select_all(),
                                Some(WIN_EDITOR) if !editor.input.text.is_empty() => editor.input.select_all(),
                                Some(id) => {
                                    let w = &windows[id];
                                    global_sel.select_rect((w.x, w.y, w.w, w.h), comp.text_spans());
                                }
                                None => {
                                    global_sel.select_rect((0, 0, sw_i, sh_i), comp.text_spans());
                                }
                            },
                            _ => {}
                        }
                    }
                }
                dirty = true;
            }
            if !handled {
                global_sel.clear();
                global_sel.pending_anchor = Some((m.x, m.y));
            }
            if !handled && menu_open {
                if hit_rect(m.x, m.y, (menu_x, menu_y, menu_w, menu_h)) {
                    handled = true;
                    let rel_y = m.y - (menu_y + 42);
                    if rel_y >= 0 {
                        let idx = (rel_y / menu_item_h) as usize;
                        if let Some(&(_, action)) = menu_items.get(idx) {
                            match action {
                                0 => {
                                    windows[WIN_SYS].open = true;
                                    bring_to_front(&mut order, WIN_SYS);
                                }
                                1 => {
                                    windows[WIN_FILES].open = true;
                                    bring_to_front(&mut order, WIN_FILES);
                                }
                                2 => {
                                    windows[WIN_EDITOR].open = true;
                                    bring_to_front(&mut order, WIN_EDITOR);
                                }
                                3 => {
                                    windows[WIN_CALC].open = true;
                                    bring_to_front(&mut order, WIN_CALC);
                                }
                                4 => {
                                    windows[WIN_UPDATER].open = true;
                                    bring_to_front(&mut order, WIN_UPDATER);
                                }
                                5 => sysinfo::power_reboot(),
                                6 => sysinfo::power_shutdown(),
                                7 => {
                                    windows[WIN_INSTALLER].open = true;
                                    bring_to_front(&mut order, WIN_INSTALLER);
                                }
                                8 => {
                                    windows[WIN_SETTINGS].open = true;
                                    bring_to_front(&mut order, WIN_SETTINGS);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                menu_open = false;
                dirty = true;
            }

            if !handled {
                if hit_rect(m.x, m.y, top_power_btn) {
                    menu_open = !menu_open;
                    if menu_open {
                        menu_open_tick = ticks();
                    }
                    dirty = true;
                } else if hit_rect(m.x, m.y, (dock_x, dock_y, dock_w, DOCK_H)) {
                    let prev_open: [bool; WIN_COUNT] = core::array::from_fn(|i| windows[i].open);
                    let mut opened_id: Option<usize> = None;
                    if hit_rect(m.x, m.y, dock_apps) {
                        menu_open = !menu_open;
                        if menu_open {
                            menu_open_tick = ticks();
                        }
                    } else if hit_rect(m.x, m.y, dock_web) {
                        windows[WIN_BROWSER].open = true;
                        bring_to_front(&mut order, WIN_BROWSER);
                        opened_id = Some(WIN_BROWSER);
                    } else if hit_rect(m.x, m.y, dock_term) {
                        windows[WIN_TERMINAL].open = true;
                        bring_to_front(&mut order, WIN_TERMINAL);
                        opened_id = Some(WIN_TERMINAL);
                    } else if hit_rect(m.x, m.y, dock_sys) {
                        windows[WIN_SYS].open = true;
                        bring_to_front(&mut order, WIN_SYS);
                        opened_id = Some(WIN_SYS);
                    } else if hit_rect(m.x, m.y, dock_files) {
                        windows[WIN_FILES].open = true;
                        bring_to_front(&mut order, WIN_FILES);
                        opened_id = Some(WIN_FILES);
                    } else if hit_rect(m.x, m.y, dock_edit) {
                        windows[WIN_EDITOR].open = true;
                        bring_to_front(&mut order, WIN_EDITOR);
                        opened_id = Some(WIN_EDITOR);
                    } else if hit_rect(m.x, m.y, dock_calc) {
                        windows[WIN_CALC].open = true;
                        bring_to_front(&mut order, WIN_CALC);
                        opened_id = Some(WIN_CALC);
                    } else if hit_rect(m.x, m.y, dock_upd) {
                        windows[WIN_UPDATER].open = true;
                        bring_to_front(&mut order, WIN_UPDATER);
                        opened_id = Some(WIN_UPDATER);
                    }
                    if let Some(oid) = opened_id && !prev_open[oid] {
                        let w = &windows[oid];
                        win_anims[oid].start((w.x + 12, w.y + 18, w.w - 24, w.h - 18), (w.x, w.y, w.w, w.h), ticks(), 16);
                    }
                    dirty = true;
                } else {
                    let mut hit_idx: Option<usize> = None;
                    for &idx in order.iter().rev() {
                        if windows[idx].open && windows[idx].in_bounds(m.x, m.y) {
                            hit_idx = Some(idx);
                            break;
                        }
                    }
                    if let Some(idx) = hit_idx {
                        bring_to_front(&mut order, idx);
                        let control = window_control_hit(windows[idx].rect(), m.x, m.y);
                        if control == Some(WindowControl::Close) {
                            windows[idx].open = false;
                            dragging = None;
                            resizing = None;
                        } else if control == Some(WindowControl::Maximize) {
                            let from = (windows[idx].x, windows[idx].y, windows[idx].w, windows[idx].h);
                            windows[idx].toggle_maximize(sw_i, dock_y);
                            let to = (windows[idx].x, windows[idx].y, windows[idx].w, windows[idx].h);
                            win_anims[idx].start(from, to, ticks(), 18);
                            dragging = None;
                            resizing = None;
                        } else if let Some(edge) = windows[idx].resize_hit(m.x, m.y) {
                            let w = &windows[idx];
                            resizing = Some((idx, edge, m.x, m.y, w.x, w.y, w.w, w.h));
                        } else if windows[idx].in_titlebar(m.x, m.y) {
                            if windows[idx].saved_rect.is_none() {
                                dragging = Some((idx, m.x - windows[idx].x, m.y - windows[idx].y));
                            }
                        } else {
                            match windows[idx].id {
                                WIN_FILES => {
                                    let wx = windows[idx].x;
                                    let wy = windows[idx].y;
                                    let ww = windows[idx].w;
                                    let wh = windows[idx].h;
                                    let tb_y = wy + TITLEBAR_H + 10;
                                    let btn_up = (wx + 16, tb_y, 44, 26);
                                    let btn_new = (wx + 66, tb_y, 52, 26);
                                    let btn_open = (wx + 124, tb_y, 58, 26);
                                    let btn_del = (wx + 188, tb_y, 48, 26);
                                    let btn_view = (wx + 242, tb_y, 56, 26);
                                    if hit_rect(m.x, m.y, btn_up) {
                                        fm.go_up(mounted_vol.as_ref(), ramfs);
                                    } else if hit_rect(m.x, m.y, btn_view) {
                                        fm.toggle_view();
                                    } else if hit_rect(m.x, m.y, btn_new) {
                                        let mut name = format!("note{}.txt", new_file_counter);
                                        while ramfs.read(&name).is_some() {
                                            new_file_counter += 1;
                                            name = format!("note{}.txt", new_file_counter);
                                        }
                                        new_file_counter += 1;
                                        let init_text = "New note.\n";
                                        let full = fm.join_path(&name);
                                        if let Some(ref vol) = mounted_vol {
                                            let _ = vol.write_file(&full, init_text.as_bytes());
                                            let _ = disk::flush(vol.disk_id);
                                        }
                                        ramfs.write(&name, init_text);
                                        fm.refresh(mounted_vol.as_ref(), ramfs);
                                        editor.open_file(ramfs, &name);
                                        windows[WIN_EDITOR].open = true;
                                        bring_to_front(&mut order, WIN_EDITOR);
                                    } else if hit_rect(m.x, m.y, btn_open) {
                                        if let Some(item) = fm.selected_item().cloned() {
                                            if item.is_dir {
                                                let target = fm.join_path(&item.name);
                                                fm.navigate(&target, mounted_vol.as_ref(), ramfs);
                                            } else {
                                                let full = fm.join_path(&item.name);
                                                if let Some(ref vol) = mounted_vol {
                                                    if let Ok(bytes) = vol.read_file(&full) {
                                                        if let Ok(text) = core::str::from_utf8(&bytes) {
                                                            ramfs.write(&item.name, text);
                                                        }
                                                    }
                                                }
                                                editor.open_file(ramfs, &item.name);
                                                windows[WIN_EDITOR].open = true;
                                                bring_to_front(&mut order, WIN_EDITOR);
                                            }
                                        }
                                    } else if hit_rect(m.x, m.y, btn_del) {
                                        if let Some(item) = fm.selected_item().cloned() {
                                            if !item.is_dir {
                                                let full = fm.join_path(&item.name);
                                                ramfs.remove(&item.name);
                                                if let Some(ref vol) = mounted_vol {
                                                    let _ = vol.delete_file(&full);
                                                    let _ = disk::flush(vol.disk_id);
                                                }
                                                fm.refresh(mounted_vol.as_ref(), ramfs);
                                            }
                                        }
                                    } else {
                                        let bar_y = wy + TITLEBAR_H + 42;
                                        let bar_w = ww - 32;
                                        let filter_w = 152.min((bar_w / 2).max(90));
                                        let filter_x = wx + 16 + bar_w - filter_w - 4;
                                        if hit_rect(m.x, m.y, (filter_x, bar_y, filter_w, 24)) {
                                            filter_input.set_caret_from_click(m.x, filter_x + 8, false);
                                        }
                                        let body_y = wy + TITLEBAR_H + 74;
                                        let body_h = (wy + wh - 14 - body_y).max(60);
                                        let sb_x = wx + 16;
                                        let sb_w = 82;
                                        let list_x = sb_x + sb_w + 8;
                                        let list_w = ((ww - sb_w - 48) * 52 / 100).max(150);
                                        if m.x >= sb_x && m.x < sb_x + sb_w && m.y >= body_y {
                                            let row = ((m.y - body_y - 6) / 28) as usize;
                                            if let Some(&(_, path)) = crate::file_manager::QUICK_ACCESS.get(row) {
                                                fm.navigate(path, mounted_vol.as_ref(), ramfs);
                                            }
                                        } else if m.x >= list_x && m.x < list_x + list_w && m.y >= body_y && m.y < body_y + body_h {
                                            let count = fm.filtered_len();
                                            match fm.view {
                                                crate::file_manager::ViewMode::List => {
                                                    let row = ((m.y - body_y - 6) / 28) as usize;
                                                    if row < count {
                                                        if row == fm.selected {
                                                            if let Some(item) = fm.selected_item().cloned() {
                                                                if item.is_dir {
                                                                    let target = fm.join_path(&item.name);
                                                                    fm.navigate(&target, mounted_vol.as_ref(), ramfs);
                                                                }
                                                            }
                                                        } else {
                                                            fm.selected = row;
                                                        }
                                                    }
                                                }
                                                crate::file_manager::ViewMode::Grid => {
                                                    let cols = ((list_w - 12) / 76).max(2) as usize;
                                                    let col = ((m.x - list_x - 6) / 76).max(0) as usize;
                                                    let row = ((m.y - body_y - 6) / 58).max(0) as usize;
                                                    let idx_hit = row * cols + col;
                                                    if col < cols && idx_hit < count {
                                                        if idx_hit == fm.selected {
                                                            if let Some(item) = fm.selected_item().cloned() {
                                                                if item.is_dir {
                                                                    let target = fm.join_path(&item.name);
                                                                    fm.navigate(&target, mounted_vol.as_ref(), ramfs);
                                                                }
                                                            }
                                                        } else {
                                                            fm.selected = idx_hit;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                WIN_EDITOR => {
                                    let wx = windows[idx].x;
                                    let wy = windows[idx].y;
                                    let tb_y = wy + TITLEBAR_H + 10;
                                    let btn_save = (wx + 16, tb_y, 72, 26);
                                    let btn_new_ed = (wx + 96, tb_y, 64, 26);
                                    if hit_rect(m.x, m.y, btn_save) {
                                        editor.save(ramfs, mounted_vol.as_ref());
                                    } else if hit_rect(m.x, m.y, btn_new_ed) {
                                        let mut name = format!("note{}.txt", new_file_counter);
                                        while ramfs.read(&name).is_some() {
                                            new_file_counter += 1;
                                            name = format!("note{}.txt", new_file_counter);
                                        }
                                        new_file_counter += 1;
                                        ramfs.touch(&name);
                                        if let Some(ref vol) = mounted_vol {
                                            let _ = vol.write_file(&format!("/{}", name), b"");
                                            let _ = disk::flush(vol.disk_id);
                                        }
                                        editor.open_file(ramfs, &name);
                                    }
                                }
                                WIN_CALC => {
                                    let wx = windows[idx].x;
                                    let wy = windows[idx].y;
                                    let ww = windows[idx].w;
                                    let pad = 16;
                                    let grid_y = wy + TITLEBAR_H + 84;
                                    let cell_gap = 10;
                                    let cell_w = (ww - pad * 2 - cell_gap * 3) / 4;
                                    let cell_h = 48;
                                    for (r, row) in CALC_KEYS.iter().enumerate() {
                                        for (c, &k) in row.iter().enumerate() {
                                            let rx = wx + pad + (c as i32) * (cell_w + cell_gap);
                                            let ry = grid_y + (r as i32) * (cell_h + cell_gap);
                                            if hit_rect(m.x, m.y, (rx, ry, cell_w, cell_h)) {
                                                calc.press(k);
                                            }
                                        }
                                    }
                                }
                                WIN_UPDATER => {
                                    let wx = windows[idx].x;
                                    let wy = windows[idx].y;
                                    let btn_dhcp = (wx + 20, wy + TITLEBAR_H + 122, 100, 28);
                                    let btn_ping = (wx + 130, wy + TITLEBAR_H + 122, 112, 28);
                                    let btn_check = (wx + 20, wy + TITLEBAR_H + 228, 136, 30);
                                    let btn_dl = (wx + 166, wy + TITLEBAR_H + 228, 132, 30);
                                    let btn_reset = (wx + 308, wy + TITLEBAR_H + 228, 86, 30);

                                    if hit_rect(m.x, m.y, btn_dhcp) {
                                        if dhcp_job.is_some() {
                                            dhcp_job = None;
                                            // An explicit cancel must stick: disable the automatic
                                            // boot-time DHCP retries so the job does not restart itself.
                                            auto_dhcp_retries = 3;
                                            net_status = String::from("DHCP cancelled");
                                            if pending_check_after_dhcp {
                                                pending_check_after_dhcp = false;
                                                update_state = UpdateState::Idle;
                                            }
                                        } else if update_job.is_some() {
                                            net_status = String::from("Busy: update transfer in progress");
                                        } else {
                                            // Only one network job at a time.
                                            ping_job = None;
                                            last_dhcp_try = ticks();
                                            match DhcpJob::start(TIMER_HZ * 3) {
                                                Ok(job) => {
                                                    dhcp_job = Some(job);
                                                    net_status = String::from("DHCP: discovering...");
                                                }
                                                Err(e) => net_status = format!("DHCP: {}", e),
                                            }
                                        }
                                    } else if hit_rect(m.x, m.y, btn_ping) {
                                        if ping_job.is_some() {
                                            ping_job = None;
                                            net_status = String::from("Ping cancelled");
                                        } else if dhcp_job.is_some() || update_job.is_some() {
                                            net_status = String::from("Busy: another network job is running");
                                        } else {
                                            let gw = net::config().gateway;
                                            if gw == [0; 4] {
                                                net_status = String::from("No gateway (run DHCP)");
                                            } else {
                                                match PingJob::start(gw, TIMER_HZ * 2) {
                                                    Ok(job) => {
                                                        ping_job = Some(job);
                                                        net_status = format!("Pinging {}...", net::format_ip(gw));
                                                    }
                                                    Err(e) => net_status = format!("Ping: {}", e),
                                                }
                                            }
                                        }
                                    } else if hit_rect(m.x, m.y, btn_check) {
                                        if matches!(update_state, UpdateState::Checking(_)) || pending_check_after_dhcp {
                                            update_job = None;
                                            pending_check_after_dhcp = false;
                                            update_state = UpdateState::Idle;
                                        } else if !matches!(
                                            update_state,
                                            UpdateState::Downloading(_) | UpdateState::Installing { .. }
                                        ) && update_job.is_none() {
                                            if !net::config().dhcp_ok && nic::info().present {
                                                let dhcp_ready = if dhcp_job.is_some() {
                                                    true
                                                } else {
                                                    // Only one network job at a time: stop a running ping first.
                                                    ping_job = None;
                                                    match DhcpJob::start(TIMER_HZ * 3) {
                                                        Ok(job) => {
                                                            dhcp_job = Some(job);
                                                            true
                                                        }
                                                        Err(e) => {
                                                            net_status = format!("DHCP: {}", e);
                                                            update_state = UpdateState::Error(format!("DHCP failed: {}", e));
                                                            false
                                                        }
                                                    }
                                                };
                                                if dhcp_ready {
                                                    pending_check_after_dhcp = true;
                                                    update_state = UpdateState::Checking(String::from("Acquiring DHCP lease..."));
                                                }
                                            } else if dhcp_job.is_some() {
                                                update_state = UpdateState::Error(String::from("DHCP is running; try again when it finishes"));
                                            } else {
                                                ping_job = None;
                                                match UpdateJob::start_check(&update_url) {
                                                    Ok(job) => {
                                                        update_job = Some(job);
                                                        update_state = UpdateState::Checking(String::from("Starting request..."));
                                                    }
                                                    Err(e) => update_state = UpdateState::Error(String::from(e)),
                                                }
                                            }
                                        }
                                    } else if hit_rect(m.x, m.y, btn_dl) {
                                        if matches!(update_state, UpdateState::Downloaded { disk_updated: true, .. }) {
                                            sysinfo::power_reboot();
                                        } else if let UpdateState::Available(manifest) = update_state.clone()
                                            && !manifest.url.is_empty()
                                        {
                                            if dhcp_job.is_some() || update_job.is_some() {
                                                update_state = UpdateState::Error(String::from("Network busy; try again"));
                                            } else {
                                                ping_job = None;
                                                match UpdateJob::start_download(manifest) {
                                                    Ok(job) => {
                                                        update_job = Some(job);
                                                        update_state = UpdateState::Downloading(String::from("Connecting to package..."));
                                                    }
                                                    Err(e) => update_state = UpdateState::Error(String::from(e)),
                                                }
                                            }
                                        }
                                    } else if hit_rect(m.x, m.y, btn_reset) {
                                        update_job = None;
                                        pending_check_after_dhcp = false;
                                        update_url = String::from(updater::DEFAULT_MANIFEST_URL);
                                        update_state = UpdateState::Idle;
                                    }
                                }
                                WIN_BROWSER => {
                                    let wx = windows[idx].x;
                                    let wy = windows[idx].y;
                                    let ww = windows[idx].w;
                                    let tb_y = wy + TITLEBAR_H + 8;
                                    let btn_back = (wx + 12, tb_y, 50, 26);
                                    let btn_home = (wx + 68, tb_y, 50, 26);
                                    let btn_go = (wx + ww - 58, tb_y, 46, 26);
                                    let url_x = wx + 124;
                                    let url_w = (btn_go.0 - url_x - 6).max(80);
                                    if hit_rect(m.x, m.y, btn_back) {
                                        browser.go_back();
                                        url_input.set_text(&browser.url_input);
                                    } else if hit_rect(m.x, m.y, btn_home) {
                                        browser.navigate(crate::browser::HOME_URL, true);
                                        url_input.set_text(&browser.url_input);
                                    } else if hit_rect(m.x, m.y, btn_go) {
                                        browser.url_input = url_input.text.clone();
                                        let target = browser.url_input.clone();
                                        browser.navigate(&target, true);
                                        url_input.set_text(&browser.url_input);
                                    } else if hit_rect(m.x, m.y, (url_x, tb_y, url_w, 26)) {
                                        url_input.set_caret_from_click(m.x, url_x + 8, false);
                                        url_selecting = true;
                                    } else {
                                        for (rect, href, node) in browser_links.iter() {
                                            if hit_rect(m.x, m.y, *rect) {
                                                // Give page scripts the first chance to handle the
                                                // click (preventDefault / JS navigation / DOM edits).
                                                let mut handled = false;
                                                if let Some(node) = node {
                                                    handled = browser.click_node(*node);
                                                }
                                                if !handled {
                                                    let url = crate::browser::resolve_url(&browser.current_url, href);
                                                    if !url.is_empty() {
                                                        browser.navigate(&url, true);
                                                    }
                                                }
                                                url_input.set_text(&browser.url_input);
                                                break;
                                            }
                                        }
                                    }
                                }
                                WIN_INSTALLER => {
                                    let wx = windows[idx].x;
                                    let wy = windows[idx].y;
                                    let wh = windows[idx].h;
                                    let ww = windows[idx].w;
                                    let list_y = wy + TITLEBAR_H + 56;
                                    for i in 0..disks.len().min(3) {
                                        let row = (wx + 24, list_y + (i as i32) * 32, ww - 48, 28);
                                        if hit_rect(m.x, m.y, row) {
                                            selected_disk = i;
                                        }
                                    }
                                    let btn_install = (wx + 20, wy + wh - 52, 168, 32);
                                    let btn_close_live = (wx + 198, wy + wh - 52, 136, 32);
                                    if hit_rect(m.x, m.y, btn_install) {
                                        match &install_state {
                                            InstallState::Done { .. } => sysinfo::power_reboot(),
                                            InstallState::Installing { .. } => {}
                                            _ => {
                                                if let Some(d) = disks.get(selected_disk).cloned() {
                                                    match InstallJob::start(d, setup_payload) {
                                                        Ok(job) => {
                                                            install_job = Some(job);
                                                            install_state = InstallState::Installing {
                                                                pct: 4,
                                                                label: String::from("Preparing disk installation..."),
                                                            };
                                                        }
                                                        Err(e) => install_state = InstallState::Error(String::from(e)),
                                                    }
                                                } else {
                                                    install_state = InstallState::Error(String::from("No writable disk selected"));
                                                }
                                            }
                                        }
                                    } else if hit_rect(m.x, m.y, btn_close_live) {
                                        windows[WIN_INSTALLER].open = false;
                                    }
                                }
                                WIN_SETTINGS => {
                                    let w = &windows[idx];
                                    match settings::handle_click(&mut settings, m.x, m.y, w.x, w.y, w.w, w.h) {
                                        SettingsAction::WallpaperChanged(v) => comp.generate_wallpaper_variant(v),
                                        SettingsAction::MouseSpeedChanged(s) => mouse::set_speed(s),
                                        SettingsAction::OpenUpdater => {
                                            windows[WIN_UPDATER].open = true;
                                            bring_to_front(&mut order, WIN_UPDATER);
                                        }
                                        SettingsAction::Reboot => sysinfo::power_reboot(),
                                        SettingsAction::Shutdown => sysinfo::power_shutdown(),
                                        SettingsAction::Changed | SettingsAction::None => {}
                                    }
                                }
                                _ => {}
                            }
                        }
                        dirty = true;
                    }
                }
            }
        }

        if left_down
            && let Some((idx, ox, oy)) = dragging
        {
            let win = &mut windows[idx];
            let new_x = (m.x - ox).clamp(0, (sw_i - win.w).max(0));
            let new_y = (m.y - oy).clamp(TOPBAR_H + 2, (dock_y - TITLEBAR_H).max(TOPBAR_H + 2));
            if win.x != new_x || win.y != new_y {
                win.x = new_x;
                win.y = new_y;
                dirty = true;
            }
        }
        if left_down
            && let Some((idx, edge, sx, sy, ox, oy, ow, oh)) = resizing
        {
            let dx = m.x - sx;
            let dy = m.y - sy;
            let min_w = 300;
            let min_h = 220;
            let top_limit = TOPBAR_H + 2;
            let bot_limit = (dock_y - 4).max(top_limit + min_h);
            let mut nx = ox;
            let mut ny = oy;
            let mut nw = ow;
            let mut nh = oh;
            if edge.right {
                nw = (ow + dx).clamp(min_w, (sw_i - ox).max(min_w));
            }
            if edge.left {
                let right_edge = ox + ow;
                let clamped_x = (ox + dx).clamp(0, (right_edge - min_w).max(0));
                nx = clamped_x;
                nw = right_edge - clamped_x;
            }
            if edge.bottom {
                nh = (oh + dy).clamp(min_h, (bot_limit - oy).max(min_h));
            }
            if edge.top {
                let bot_edge = oy + oh;
                let clamped_y = (oy + dy).clamp(top_limit, (bot_edge - min_h).max(top_limit));
                ny = clamped_y;
                nh = bot_edge - clamped_y;
            }
            let win = &mut windows[idx];
            if win.x != nx || win.y != ny || win.w != nw || win.h != nh {
                win.x = nx;
                win.y = ny;
                win.w = nw;
                win.h = nh;
                dirty = true;
            }
        }
        if left_down && url_selecting && windows[WIN_BROWSER].open {
            let url_x = windows[WIN_BROWSER].x + 124;
            let prev = url_input.caret;
            url_input.set_caret_from_click(m.x, url_x + 8, true);
            if url_input.caret != prev {
                dirty = true;
            }
        }
        if left_down && dragging.is_none() && resizing.is_none() && !url_selecting {
            if let Some((px, py)) = global_sel.pending_anchor {
                if (m.x - px).abs() > 3 || (m.y - py).abs() > 3 {
                    global_sel.anchor = Some((px, py));
                    global_sel.focus = Some((m.x, m.y));
                    global_sel.dragging = true;
                    global_sel.pending_anchor = None;
                    global_sel.recompute(comp.text_spans());
                    dirty = true;
                }
            } else if global_sel.dragging {
                let next = Some((m.x, m.y));
                if global_sel.focus != next {
                    global_sel.focus = next;
                    global_sel.recompute(comp.text_spans());
                    dirty = true;
                }
            }
        }
        if !left_down {
            if (prev_buttons & 1) != 0 {
                crate::window::dispatch_mouse_up(m.x, m.y);
            }
            dragging = None;
            resizing = None;
            url_selecting = false;
            global_sel.dragging = false;
            global_sel.pending_anchor = None;
        }
        prev_buttons = m.buttons;

        let now = ticks();
        if let Some(job) = dhcp_job.as_mut() {
            match job.step() {
                JobPoll::Pending(stage) => {
                    if net_status != stage {
                        net_status = stage;
                        dirty = true;
                    }
                }
                JobPoll::Done(res) => {
                    dhcp_job = None;
                    last_dhcp_try = now;
                    match res {
                        Ok(cfg) => {
                            net_status = format!("Online ({})", net::format_ip(cfg.ip));
                            if pending_check_after_dhcp {
                                pending_check_after_dhcp = false;
                                match UpdateJob::start_check(&update_url) {
                                    Ok(ujob) => {
                                        update_job = Some(ujob);
                                        update_state = UpdateState::Checking(String::from("Starting request..."));
                                    }
                                    Err(e) => update_state = UpdateState::Error(String::from(e)),
                                }
                            }
                        }
                        Err(e) => {
                            net_status = format!("DHCP: {}", e);
                            if pending_check_after_dhcp {
                                pending_check_after_dhcp = false;
                                update_state = UpdateState::Error(format!("DHCP failed: {}", e));
                            }
                        }
                    }
                    dirty = true;
                }
            }
        } else if !net::config().dhcp_ok
            && nic::info().present
            && auto_dhcp_retries < 3
            && ping_job.is_none()
            && update_job.is_none()
            && now.saturating_sub(last_dhcp_try) >= TIMER_HZ * 5
        {
            last_dhcp_try = now;
            auto_dhcp_retries += 1;
            match DhcpJob::start(TIMER_HZ * 3) {
                Ok(job) => {
                    dhcp_job = Some(job);
                    net_status = format!("DHCP retry {}/3...", auto_dhcp_retries);
                }
                Err(e) => net_status = format!("DHCP retry {}/3: {}", auto_dhcp_retries, e),
            }
            dirty = true;
        }

        if let Some(job) = ping_job.as_mut() {
            match job.step() {
                JobPoll::Pending(stage) => {
                    if net_status != stage {
                        net_status = stage;
                        dirty = true;
                    }
                }
                JobPoll::Done(res) => {
                    ping_job = None;
                    let gw = net::config().gateway;
                    net_status = match res {
                        Ok(ms) => format!("Ping {} OK ({} ms)", net::format_ip(gw), ms),
                        Err(e) => format!("Ping: {}", e),
                    };
                    dirty = true;
                }
            }
        }

        if windows[WIN_TERMINAL].open && !terminal_attach_tried {
            terminal_attach_tried = true;
            terminal.try_attach_shell();
            dirty = true;
        }
        if terminal.poll_output() {
            dirty = true;
        }
        if browser.step() {
            dirty = true;
        }

        if let Some(job) = install_job.as_mut() {
            let next_st = job.step();
            let finished = matches!(next_st, InstallState::Done { .. } | InstallState::Error(_));
            install_state = next_st;
            if finished {
                install_job = None;
                disks = disk::list();
            }
            dirty = true;
        }

        if let Some(job) = update_job.as_mut() {
            if let Some(next_state) = job.step(ramfs, mounted_vol.as_ref()) {
                let done = UpdateJob::is_done_state(&next_state);
                update_state = next_state;
                if done {
                    update_job = None;
                }
                dirty = true;
            }
        } else if dhcp_job.is_none() && ping_job.is_none() {
            net::poll();
        }

        let mut animating = false;
        for idx in 0..WIN_COUNT {
            if let Some((ax, ay, aw, ah)) = win_anims[idx].step(now) {
                windows[idx].x = ax;
                windows[idx].y = ay;
                windows[idx].w = aw;
                windows[idx].h = ah;
                dirty = true;
                if win_anims[idx].is_active() {
                    animating = true;
                }
            }
        }
        if menu_open && progress(now, menu_open_tick, 14) < 256 {
            animating = true;
            dirty = true;
        }
        if ctx_menu.is_some() && progress(now, ctx_open_tick, 10) < 256 {
            animating = true;
            dirty = true;
        }

        let busy_net = dhcp_job.is_some()
            || ping_job.is_some()
            || update_job.is_some()
            || install_job.is_some()
            || matches!(
                update_state,
                UpdateState::Checking(_) | UpdateState::Downloading(_) | UpdateState::Installing { .. }
            );
        let refresh_interval = if animating {
            TIMER_HZ / 60
        } else if busy_net {
            TIMER_HZ / 20
        } else {
            TIMER_HZ / 2
        };
        if now.saturating_sub(last_tick) >= refresh_interval {
            last_tick = now;
            dirty = true;
        }

        // 3. Composite desktop frame
        if dirty {
            dirty = false;
            comp.reset_frame();

            let active_id = order.iter().rev().copied().find(|&id| windows[id].open);
            let mem = memory::stats();
            let dt = crate::rtc::read_datetime();

            // --- Minimal Frosted Top Status Bar (system chrome: non-selectable) ---
            comp.set_recording_text(false);
            comp.blur_region(0, 0, sw_i, TOPBAR_H, 6);
            comp.fill_rounded_rect(0, 0, sw_i, TOPBAR_H, 0, GLASS_BAR_TINT, 178);
            comp.draw_hline(0, TOPBAR_H - 1, sw_i, GLASS_TOP_RIM, 24);
            comp.draw_text(16, 7, version::OS_NAME, TEXT_PRIMARY, 200);
            comp.draw_text(98, 7, version::VERSION_TAG, TEXT_DIM, 220);

            let clock_str = settings.format_clock(dt.hour, dt.minute, dt.second);
            let clock_w = (clock_str.len() * GLYPH_WIDTH) as i32;
            comp.draw_text((sw_i - clock_w) / 2, 7, &clock_str, TEXT_PRIMARY, sw_i);

            let free_mib = (mem.free_frames * memory::PAGE_SIZE) / (1024 * 1024);
            let net_online = net::config().dhcp_ok;
            let ram_str = format!("{} MiB free", free_mib);
            let ram_w = (ram_str.len() * GLYPH_WIDTH) as i32;
            let ram_x = top_power_btn.0 - ram_w - 18;
            let net_dot_color = if dhcp_job.is_some() {
                if (now / (TIMER_HZ / 4)) % 2 == 0 {
                    PEARL_TOP
                } else {
                    TEXT_DIM
                }
            } else if net_online {
                STATUS_SAGE
            } else {
                TEXT_DIM
            };
            comp.fill_circle(
                ram_x - 62,
                16,
                4,
                net_dot_color,
                235,
            );
            comp.draw_text(
                ram_x - 52,
                7,
                "Net",
                if net_online || dhcp_job.is_some() { TEXT_PRIMARY } else { TEXT_DIM },
                ram_x - 12,
            );
            comp.draw_text(
                ram_x,
                7,
                &ram_str,
                TEXT_MUTED,
                top_power_btn.0 - 8,
            );
            comp.draw_clay_rect(
                top_power_btn.0,
                top_power_btn.1,
                top_power_btn.2,
                top_power_btn.3,
                12,
                if menu_open { CLAY_ACTIVE_TOP } else { CLAY_TOP },
                if menu_open { CLAY_ACTIVE_BOT } else { CLAY_BOTTOM },
                38,
                false,
            );
            comp.draw_text_centered(top_power_btn, "Menu", TEXT_PRIMARY);

            // --- Floating Frosted-Glass Windows ---
            for &idx in &order {
                let win = &windows[idx];
                if !win.open {
                    continue;
                }
                let active = Some(idx) == active_id;
                let base_alpha = settings.glass_alpha();
                let win_alpha = if active { base_alpha } else { base_alpha.saturating_sub(24) };
                let title_text = if win.id == WIN_EDITOR {
                    if editor.modified {
                        format!("Editor  |  {}*", editor.filename)
                    } else {
                        format!("Editor  |  {}", editor.filename)
                    }
                } else {
                    String::from(win.title)
                };
                draw_window_chrome(&mut comp, win.rect(), &title_text, active, win_alpha, 18);
                comp.set_recording_text(true);

                let bx = win.x + 20;
                let by = win.y + TITLEBAR_H + 16;
                let max_x = win.x + win.w - 20;

                match win.id {
                    WIN_SYS => {
                        let used_phys_mib = (mem.used_frames * memory::PAGE_SIZE) / (1024 * 1024);
                        let total_phys_mib = (mem.total_frames * memory::PAGE_SIZE) / (1024 * 1024);
                        let phys_pct = if mem.total_frames > 0 {
                            (mem.used_frames * 100) / mem.total_frames
                        } else {
                            0
                        };
                        let heap_used_mib = mem.heap_used / (1024 * 1024);
                        let heap_total_mib = mem.heap_total / (1024 * 1024);
                        let heap_pct = if mem.heap_total > 0 {
                            (mem.heap_used * 100) / mem.heap_total
                        } else {
                            0
                        };

                        // Soft clay summary header card
                        let card_w = win.w - 40;
                        comp.draw_clay_rect(bx, by, card_w, 92, 14, CLAY_TOP, CLAY_BOTTOM, 32, true);
                        comp.draw_text(bx + 16, by + 12, version::OS_TITLE, TEXT_PRIMARY, bx + card_w - 14);
                        comp.draw_text(
                            bx + 16,
                            by + 38,
                            &format!("{}  |  {}", firmware, cpu_vendor),
                            TEXT_MUTED,
                            bx + card_w - 14,
                        );
                        comp.draw_text(bx + 16, by + 62, cpu_brand, TEXT_DIM, bx + card_w - 14);

                        // Memory clay bars
                        let my = by + 114;
                        comp.draw_text(bx, my, "Memory", TEXT_PRIMARY, max_x);
                        let phys_label = format!("{} / {} MiB ({}%)", used_phys_mib, total_phys_mib, phys_pct);
                        let pw = (phys_label.len() * GLYPH_WIDTH) as i32;
                        comp.draw_text(bx + card_w - pw, my, &phys_label, TEXT_MUTED, max_x);
                        comp.draw_progress_bar(bx, my + 26, card_w, 16, phys_pct);

                        let hy = my + 62;
                        comp.draw_text(bx, hy, "Kernel Heap", TEXT_PRIMARY, max_x);
                        let heap_label = format!("{} / {} MiB ({}%)", heap_used_mib, heap_total_mib, heap_pct);
                        let hw = (heap_label.len() * GLYPH_WIDTH) as i32;
                        comp.draw_text(bx + card_w - hw, hy, &heap_label, TEXT_MUTED, max_x);
                        comp.draw_progress_bar(bx, hy + 26, card_w, 16, heap_pct);

                        let iy = hy + 62;
                        comp.draw_text(
                            bx,
                            iy,
                            &format!(
                                "Kbd: {}  Mouse: {}  Allocs: {}",
                                keyboard::key_press_count(),
                                mouse::packet_count(),
                                mem.alloc_count
                            ),
                            TEXT_DIM,
                            max_x,
                        );
                        comp.draw_text(bx, iy + 22, "Power", TEXT_PRIMARY, max_x);
                        comp.draw_text(bx, iy + 42, &crate::power::summary_line(), TEXT_DIM, max_x);
                        comp.draw_text(
                            bx,
                            iy + 62,
                            &format!("Tasks: {}", crate::task::caps_summary_line()),
                            TEXT_DIM,
                            max_x,
                        );
                    }
                    WIN_FILES => {
                        let tb_y = win.y + TITLEBAR_H + 10;
                        let btn_up = (win.x + 16, tb_y, 44, 26);
                        let btn_new = (win.x + 66, tb_y, 52, 26);
                        let btn_open = (win.x + 124, tb_y, 58, 26);
                        let btn_del = (win.x + 188, tb_y, 48, 26);
                        let btn_view = (win.x + 242, tb_y, 56, 26);
                        Button::new(Rect::from_tuple(btn_up), "Up").enabled(fm.cwd != "/").draw(&mut comp);
                        Button::new(Rect::from_tuple(btn_new), "New").draw(&mut comp);
                        Button::new(Rect::from_tuple(btn_open), "Open").draw(&mut comp);
                        Button::new(Rect::from_tuple(btn_del), "Del").kind(ButtonKind::Muted).draw(&mut comp);
                        let view_lbl = match fm.view {
                            crate::file_manager::ViewMode::List => "Grid",
                            crate::file_manager::ViewMode::Grid => "List",
                        };
                        Button::new(Rect::from_tuple(btn_view), view_lbl).draw(&mut comp);

                        let storage_lbl = if mounted_vol.is_some() { "FAT32" } else { "RamFS" };
                        let storage_dot = if mounted_vol.is_some() { STATUS_SAGE } else { TEXT_DIM };
                        comp.fill_circle(win.x + win.w - 78, tb_y + 13, 4, storage_dot, 230);
                        comp.draw_text(win.x + win.w - 68, tb_y + 4, storage_lbl, TEXT_MUTED, win.x + win.w - 14);

                        let bar_y = win.y + TITLEBAR_H + 42;
                        let bar_w = win.w - 32;
                        let filter_w = 152.min((bar_w / 2).max(90));
                        let filter_x = win.x + 16 + bar_w - filter_w - 4;
                        comp.draw_recessed_well(win.x + 16, bar_y, bar_w, 24, 8);
                        comp.draw_text(win.x + 26, bar_y + 3, &fm.cwd, TEXT_PRIMARY, filter_x - 8);
                        let show_caret = active && (now / (TIMER_HZ / 2)) % 2 == 0;
                        filter_input.draw_single_line(
                            &mut comp,
                            filter_x,
                            bar_y + 1,
                            filter_w,
                            22,
                            active,
                            show_caret,
                            "filter...",
                        );

                        let body_y = win.y + TITLEBAR_H + 74;
                        let body_h = (win.y + win.h - 14 - body_y).max(60);
                        let sb_x = win.x + 16;
                        let sb_w = 82;
                        let sidebar_rect = Rect::new(sb_x, body_y, sb_w, body_h);
                        comp.draw_recessed_well(sb_x, body_y, sb_w, body_h, 11);
                        for (i, &(label, path)) in crate::file_manager::QUICK_ACCESS.iter().enumerate() {
                            let ry = body_y + 6 + (i as i32) * 28;
                            if ry + 24 > body_y + body_h {
                                break;
                            }
                            let is_cur = fm.cwd.eq_ignore_ascii_case(path);
                            let row_rect = list_row_rect(sidebar_rect, i, 28, 24, 4);
                            draw_list_row(&mut comp, row_rect, is_cur, false);
                            comp.draw_text(sb_x + 12, ry + 3, label, if is_cur { TEXT_PRIMARY } else { TEXT_MUTED }, sb_x + sb_w - 6);
                        }

                        let list_x = sb_x + sb_w + 8;
                        let list_w = ((win.w - sb_w - 48) * 52 / 100).max(150);
                        let list_rect = Rect::new(list_x, body_y, list_w, body_h);
                        comp.draw_recessed_well(list_x, body_y, list_w, body_h, 12);

                        let items = fm.filtered();
                        match fm.view {
                            crate::file_manager::ViewMode::List => {
                                for (i, item) in items.iter().enumerate() {
                                    let ry = body_y + 6 + (i as i32) * 28;
                                    if ry + 24 > body_y + body_h - 4 {
                                        break;
                                    }
                                    if i == fm.selected {
                                        draw_list_row(
                                            &mut comp,
                                            list_row_rect(list_rect, i, 28, 24, 4),
                                            true,
                                            false,
                                        );
                                    }
                                    let (glyph_ch, badge_col) = item.badge();
                                    comp.fill_rounded_rect(list_x + 10, ry + 3, 18, 18, 5, badge_col, 210);
                                    comp.draw_text(list_x + 15, ry + 3, glyph_ch, TEXT_DARK, list_x + 28);
                                    let sz = item.size_label();
                                    let sz_x = list_x + list_w - 46;
                                    comp.draw_text(
                                        list_x + 34,
                                        ry + 3,
                                        &item.name,
                                        if i == fm.selected { TEXT_PRIMARY } else { TEXT_MUTED },
                                        sz_x - 4,
                                    );
                                    comp.draw_text(sz_x, ry + 3, &sz, TEXT_DIM, list_x + list_w - 6);
                                }
                            }
                            crate::file_manager::ViewMode::Grid => {
                                let cols = ((list_w - 12) / 76).max(2) as usize;
                                for (i, item) in items.iter().enumerate() {
                                    let col = i % cols;
                                    let row = i / cols;
                                    let cx = list_x + 6 + (col as i32) * 76;
                                    let cy = body_y + 6 + (row as i32) * 58;
                                    if cy + 52 > body_y + body_h - 4 {
                                        break;
                                    }
                                    if i == fm.selected {
                                        comp.draw_clay_rect(cx, cy, 70, 52, 9, CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 48, true);
                                    } else {
                                        comp.fill_rounded_rect(cx, cy, 70, 52, 9, CLAY_BOTTOM, 140);
                                    }
                                    let (glyph_ch, badge_col) = item.badge();
                                    comp.fill_rounded_rect(cx + 23, cy + 6, 24, 22, 6, badge_col, 220);
                                    comp.draw_text(cx + 31, cy + 8, glyph_ch, TEXT_DARK, cx + 48);
                                    comp.draw_text(cx + 6, cy + 31, &item.name, TEXT_PRIMARY, cx + 64);
                                }
                            }
                        }

                        let px = list_x + list_w + 8;
                        let pw = (win.x + win.w - 16 - px).max(90);
                        comp.draw_recessed_well(px, body_y, pw, body_h, 12);
                        if let Some(sel) = fm.selected_item() {
                            comp.draw_text(
                                px + 12,
                                body_y + 10,
                                &format!("{} ({})", sel.name, sel.size_label()),
                                TEXT_PRIMARY,
                                px + pw - 10,
                            );
                            comp.draw_hline(px + 10, body_y + 34, pw - 20, DIVIDER, 130);
                            let preview = fm.preview_text(mounted_vol.as_ref(), ramfs);
                            let max_cols = ((pw - 24).max(10) as usize) / GLYPH_WIDTH;
                            let mut ly = body_y + 42;
                            for raw_line in preview.lines() {
                                if raw_line.is_empty() {
                                    ly += 14;
                                    continue;
                                }
                                let mut remaining = raw_line;
                                loop {
                                    if ly + (GLYPH_HEIGHT as i32) > body_y + body_h - 8 {
                                        break;
                                    }
                                    let Some((split, _)) = remaining.char_indices().nth(max_cols) else {
                                        comp.draw_text(px + 12, ly, remaining, TEXT_MUTED, px + pw - 10);
                                        ly += 18;
                                        break;
                                    };
                                    let cut = remaining[..split]
                                        .rfind(' ')
                                        .filter(|&pos| pos > 0)
                                        .unwrap_or(split);
                                    comp.draw_text(px + 12, ly, &remaining[..cut], TEXT_MUTED, px + pw - 10);
                                    remaining = remaining[cut..].trim_start();
                                    ly += 18;
                                }
                            }
                        } else {
                            comp.draw_text(px + 12, body_y + 14, "No files found.", TEXT_DIM, px + pw - 10);
                        }
                    }
                    WIN_EDITOR => {
                        let tb_y = win.y + TITLEBAR_H + 10;
                        let btn_save = (win.x + 16, tb_y, 72, 26);
                        let btn_new_ed = (win.x + 96, tb_y, 64, 26);
                        Button::new(Rect::from_tuple(btn_save), "Save")
                            .kind(ButtonKind::Pearl)
                            .radius(10)
                            .draw(&mut comp);
                        Button::new(Rect::from_tuple(btn_new_ed), "New")
                            .radius(10)
                            .draw(&mut comp);

                        let dot_color = if editor.modified { TEXT_PRIMARY } else { STATUS_SAGE };
                        comp.fill_circle(win.x + 180, tb_y + 13, 3, dot_color, 230);
                        comp.draw_text(win.x + 190, tb_y + 3, &editor.status, TEXT_MUTED, win.x + win.w - 16);

                        let area_y = win.y + TITLEBAR_H + 48;
                        let area_h = (win.y + win.h - 36 - area_y).max(70);
                        let area_w = (win.w - 32).max(120);
                        comp.draw_recessed_well(win.x + 16, area_y, area_w, area_h, 14);

                        let max_cols = ((area_w - 28).max(10) as usize) / GLYPH_WIDTH;
                        let max_lines = ((area_h - 18).max(20) as usize) / 22;
                        let mut lines: Vec<(usize, usize, &str)> = Vec::new();
                        let mut char_pos = 0usize;
                        for raw in editor.input.text.split('\n') {
                            let mut s = raw;
                            let mut line_start = char_pos;
                            if s.is_empty() {
                                lines.push((line_start, line_start, ""));
                            } else {
                                // Wrap by character count on UTF-8 boundaries (never slice bytes).
                                while let Some((split, _)) = s.char_indices().nth(max_cols) {
                                    let seg = &s[..split];
                                    let seg_len = seg.chars().count();
                                    lines.push((line_start, line_start + seg_len, seg));
                                    line_start += seg_len;
                                    s = &s[split..];
                                }
                                let rem_len = s.chars().count();
                                lines.push((line_start, line_start + rem_len, s));
                            }
                            char_pos += raw.chars().count() + 1;
                        }
                        if lines.is_empty() {
                            lines.push((0, 0, ""));
                        }
                        let start_line = lines.len().saturating_sub(max_lines);
                        let visible = &lines[start_line..];
                        let sel = if active { editor.input.selected_range() } else { None };
                        for (i, &(l_start, l_end, line)) in visible.iter().enumerate() {
                            let ly = area_y + 10 + (i as i32) * 22;
                            if let Some((sa, sb)) = sel {
                                let oa = sa.max(l_start);
                                let ob = sb.min(l_end);
                                if ob > oa {
                                    let sx = win.x + 28 + ((oa - l_start) * GLYPH_WIDTH) as i32;
                                    let sw = ((ob - oa) * GLYPH_WIDTH) as i32;
                                    comp.fill_rounded_rect(sx, ly + 1, sw, 18, 2, SEL_BG, 180);
                                }
                            }
                            comp.draw_text(win.x + 28, ly, line, TEXT_PRIMARY, win.x + 16 + area_w - 12);
                        }
                        if active && (now / (TIMER_HZ / 2)) % 2 == 0 {
                            let caret = editor.input.caret;
                            let mut caret_pos: Option<(usize, usize)> = None;
                            for (i, &(l_start, l_end, _)) in visible.iter().enumerate() {
                                if caret >= l_start && caret <= l_end {
                                    caret_pos = Some((i, caret - l_start));
                                }
                            }
                            let (ci, cc) = caret_pos.unwrap_or_else(|| {
                                let last_i = visible.len().saturating_sub(1);
                                let last_len = visible.last().map(|l| l.2.chars().count()).unwrap_or(0);
                                (last_i, last_len)
                            });
                            let cx_cur = win.x + 28 + (cc * GLYPH_WIDTH) as i32;
                            let cy_cur = area_y + 10 + (ci as i32) * 22;
                            if cx_cur + 2 < win.x + 16 + area_w - 6 {
                                comp.fill_rounded_rect(cx_cur, cy_cur + 2, 2, 16, 1, PEARL_TOP, 235);
                            }
                        }

                        comp.draw_text(
                            win.x + 18,
                            win.y + win.h - 27,
                            &format!("{} lines  |  {}B  |  Ctrl+A/C/X/V/S", lines.len(), editor.input.text.len()),
                            TEXT_DIM,
                            win.x + win.w - 16,
                        );
                    }
                    WIN_CALC => {
                        let pad = 16;
                        let disp_x = win.x + pad;
                        let disp_y = win.y + TITLEBAR_H + 14;
                        let disp_w = win.w - pad * 2;
                        comp.draw_recessed_well(disp_x, disp_y, disp_w, 54, 14);
                        if let Some(op) = calc.pending_op {
                            comp.draw_text(disp_x + 14, disp_y + 17, &format!("{}", op), TEXT_DIM, disp_x + 34);
                        }
                        let dw = (calc.display.len() * GLYPH_WIDTH) as i32;
                        let dx = (disp_x + disp_w - 16 - dw).max(disp_x + 36);
                        comp.draw_text(
                            dx,
                            disp_y + 17,
                            &calc.display,
                            if calc.error { DOT_CLOSE } else { TEXT_PRIMARY },
                            disp_x + disp_w - 8,
                        );

                        let grid_y = win.y + TITLEBAR_H + 84;
                        let cell_gap = 10;
                        let cell_w = (disp_w - cell_gap * 3) / 4;
                        let cell_h = 48;
                        for (r, row) in CALC_KEYS.iter().enumerate() {
                            for (c, &k) in row.iter().enumerate() {
                                let rx = disp_x + (c as i32) * (cell_w + cell_gap);
                                let ry = grid_y + (r as i32) * (cell_h + cell_gap);
                                match k {
                                    '=' => {
                                        comp.draw_clay_rect(rx, ry, cell_w, cell_h, 14, PEARL_TOP, PEARL_BOT, 100, true);
                                        comp.draw_text_centered((rx, ry, cell_w, cell_h), "=", TEXT_DARK);
                                    }
                                    'C' => {
                                        comp.draw_clay_rect(rx, ry, cell_w, cell_h, 14, rgb(64, 42, 46), rgb(44, 30, 34), 38, true);
                                        comp.draw_text_centered((rx, ry, cell_w, cell_h), "C", TEXT_PRIMARY);
                                    }
                                    '+' | '-' | '*' | '/' => {
                                        comp.draw_clay_rect(rx, ry, cell_w, cell_h, 14, CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 44, true);
                                        comp.draw_text_centered((rx, ry, cell_w, cell_h), &format!("{}", k), TEXT_PRIMARY);
                                    }
                                    _ => {
                                        comp.draw_clay_rect(rx, ry, cell_w, cell_h, 14, CLAY_TOP, CLAY_BOTTOM, 32, true);
                                        comp.draw_text_centered((rx, ry, cell_w, cell_h), &format!("{}", k), TEXT_PRIMARY);
                                    }
                                }
                            }
                        }
                    }
                    WIN_UPDATER => {
                        let card_w = win.w - 40;
                        let nic = nic::info();
                        let cfg = net::config();

                        // Network card info well
                        comp.draw_clay_rect(bx, by, card_w, 108, 14, CLAY_TOP, CLAY_BOTTOM, 32, true);
                        let nic_line = if nic.present {
                            format!(
                                "{} (PCI {:02x}:{:02x})  |  {}",
                                nic.driver_name,
                                nic.pci_bus,
                                nic.pci_slot,
                                if nic.link_up { "Link UP" } else { "Link DOWN" }
                            )
                        } else if let Some((vid, did)) = nic.unknown_pci {
                            format!("Unsupported PCI NIC ({:04x}:{:04x})", vid, did)
                        } else {
                            String::from("No PCI network adapter detected")
                        };
                        if dhcp_job.is_some() {
                            comp.draw_spinner(bx + 18, by + 20, 6, now, PEARL_TOP);
                        } else {
                            comp.fill_circle(
                                bx + 18,
                                by + 20,
                                4,
                                if cfg.dhcp_ok { STATUS_SAGE } else { DOT_CLOSE },
                                235,
                            );
                        }
                        comp.draw_text(bx + 30, by + 10, &nic_line, TEXT_PRIMARY, bx + card_w - 12);

                        let mac_ip = format!(
                            "MAC: {}  |  IP: {}",
                            net::format_mac(nic.mac),
                            if cfg.dhcp_ok {
                                net::format_ip(cfg.ip)
                            } else {
                                String::from("0.0.0.0")
                            }
                        );
                        comp.draw_text(bx + 16, by + 36, &mac_ip, TEXT_MUTED, bx + card_w - 12);

                        let gw_dns = format!(
                            "GW: {}  |  DNS: {}",
                            net::format_ip(cfg.gateway),
                            net::format_ip(cfg.dns)
                        );
                        comp.draw_text(bx + 16, by + 60, &gw_dns, TEXT_DIM, bx + card_w - 12);

                        let tx_rx = format!(
                            "TX: {}  RX: {}  |  {}",
                            nic.tx_packets, nic.rx_packets, net_status
                        );
                        comp.draw_text(bx + 16, by + 82, &tx_rx, TEXT_DIM, bx + card_w - 12);

                        // Network buttons
                        let dhcp_busy = dhcp_job.is_some();
                        let ping_busy = ping_job.is_some();
                        let btn_dhcp = (win.x + 20, win.y + TITLEBAR_H + 122, 100, 28);
                        let btn_ping = (win.x + 130, win.y + TITLEBAR_H + 122, 112, 28);
                        comp.draw_clay_rect(
                            btn_dhcp.0,
                            btn_dhcp.1,
                            btn_dhcp.2,
                            btn_dhcp.3,
                            10,
                            if dhcp_busy { CLAY_ACTIVE_TOP } else { CLAY_TOP },
                            if dhcp_busy { CLAY_ACTIVE_BOT } else { CLAY_BOTTOM },
                            if dhcp_busy { 46 } else { 34 },
                            true,
                        );
                        if dhcp_busy {
                            comp.draw_spinner(btn_dhcp.0 + 18, btn_dhcp.1 + btn_dhcp.3 / 2, 6, now, PEARL_TOP);
                            comp.draw_text(btn_dhcp.0 + 34, btn_dhcp.1 + 4, "DHCP", TEXT_PRIMARY, btn_dhcp.0 + btn_dhcp.2 - 6);
                        } else {
                            comp.draw_text_centered(btn_dhcp, "DHCP", TEXT_PRIMARY);
                        }
                        comp.draw_clay_rect(
                            btn_ping.0,
                            btn_ping.1,
                            btn_ping.2,
                            btn_ping.3,
                            10,
                            if ping_busy { CLAY_ACTIVE_TOP } else { CLAY_TOP },
                            if ping_busy { CLAY_ACTIVE_BOT } else { CLAY_BOTTOM },
                            if ping_busy { 46 } else { 34 },
                            true,
                        );
                        if ping_busy {
                            comp.draw_spinner(btn_ping.0 + 18, btn_ping.1 + btn_ping.3 / 2, 6, now, PEARL_TOP);
                            comp.draw_text(btn_ping.0 + 34, btn_ping.1 + 4, "Ping", TEXT_PRIMARY, btn_ping.0 + btn_ping.2 - 6);
                        } else {
                            comp.draw_text_centered(btn_ping, "Ping GW", TEXT_PRIMARY);
                        }

                        // Update Progress overview (no raw URL shown)
                        let uy = win.y + TITLEBAR_H + 162;
                        comp.draw_text(bx, uy, &format!("System Update (current: {})", version::VERSION_TAG), TEXT_PRIMARY, max_x);
                        match &update_state {
                            UpdateState::Installing { pct, .. } => {
                                comp.draw_colored_progress_bar(bx, uy + 28, card_w, 16, *pct, PEARL_TOP, PEARL_BOT);
                                let pct_lbl = format!("{}%", pct);
                                comp.draw_text(bx + card_w - 40, uy, &pct_lbl, TEXT_MUTED, max_x);
                            }
                            UpdateState::Downloaded { .. } => {
                                comp.draw_colored_progress_bar(bx, uy + 28, card_w, 16, 100, STATUS_SAGE, STATUS_SAGE);
                                comp.draw_text(bx + card_w - 44, uy, "100%", STATUS_SAGE, max_x);
                            }
                            UpdateState::Checking(_) | UpdateState::Downloading(_) => {
                                comp.draw_indeterminate_bar(bx, uy + 28, card_w, 16, now);
                            }
                            UpdateState::UpToDate(_) => {
                                comp.draw_colored_progress_bar(bx, uy + 28, card_w, 16, 100, STATUS_SAGE, STATUS_SAGE);
                            }
                            _ => {
                                comp.draw_colored_progress_bar(bx, uy + 28, card_w, 16, 0, PEARL_TOP, PEARL_BOT);
                            }
                        }

                        // Updater action buttons
                        let is_checking = matches!(update_state, UpdateState::Checking(_));
                        let is_downloading = matches!(update_state, UpdateState::Downloading(_));
                        let is_installing = matches!(update_state, UpdateState::Installing { .. });
                        let is_busy = is_downloading || is_installing;
                        let btn_check = (win.x + 20, win.y + TITLEBAR_H + 228, 136, 30);
                        let btn_dl = (win.x + 166, win.y + TITLEBAR_H + 228, 132, 30);
                        let btn_reset = (win.x + 308, win.y + TITLEBAR_H + 228, 86, 30);
                        comp.draw_clay_rect(btn_check.0, btn_check.1, btn_check.2, btn_check.3, 11, PEARL_TOP, PEARL_BOT, 90, true);
                        if is_checking {
                            comp.draw_spinner(btn_check.0 + 22, btn_check.1 + btn_check.3 / 2, 6, now, TEXT_DARK);
                            comp.draw_text(btn_check.0 + 40, btn_check.1 + 5, "Cancel", TEXT_DARK, btn_check.0 + btn_check.2 - 6);
                        } else {
                            comp.draw_text_centered(btn_check, "Check", TEXT_DARK);
                        }

                        let can_dl = matches!(&update_state, UpdateState::Available(m) if !m.url.is_empty());
                        let can_reboot = matches!(update_state, UpdateState::Downloaded { disk_updated: true, .. });
                        let dl_highlight = can_dl || is_busy || can_reboot;
                        comp.draw_clay_rect(
                            btn_dl.0,
                            btn_dl.1,
                            btn_dl.2,
                            btn_dl.3,
                            11,
                            if dl_highlight { CLAY_ACTIVE_TOP } else { CLAY_BOTTOM },
                            if dl_highlight { CLAY_ACTIVE_BOT } else { CLAY_WELL },
                            if dl_highlight { 46 } else { 14 },
                            dl_highlight,
                        );
                        if is_downloading {
                            comp.draw_spinner(btn_dl.0 + 20, btn_dl.1 + btn_dl.3 / 2, 6, now, PEARL_TOP);
                            comp.draw_text(btn_dl.0 + 38, btn_dl.1 + 5, "Loading", TEXT_PRIMARY, btn_dl.0 + btn_dl.2 - 6);
                        } else if is_installing {
                            comp.draw_spinner(btn_dl.0 + 20, btn_dl.1 + btn_dl.3 / 2, 6, now, PEARL_TOP);
                            comp.draw_text(btn_dl.0 + 38, btn_dl.1 + 5, "Install", TEXT_PRIMARY, btn_dl.0 + btn_dl.2 - 6);
                        } else if can_reboot {
                            comp.draw_text_centered(btn_dl, "Reboot", STATUS_SAGE);
                        } else {
                            comp.draw_text_centered(
                                btn_dl,
                                "Download",
                                if can_dl { TEXT_PRIMARY } else { TEXT_DIM },
                            );
                        }

                        comp.draw_clay_rect(btn_reset.0, btn_reset.1, btn_reset.2, btn_reset.3, 11, CLAY_TOP, CLAY_BOTTOM, 30, true);
                        comp.draw_text_centered(btn_reset, "Reset", TEXT_MUTED);

                        // Status card
                        let sy = win.y + TITLEBAR_H + 272;
                        let sh_card = (win.y + win.h - 16 - sy).max(66);
                        comp.draw_recessed_well(bx, sy, card_w, sh_card, 12);
                        match &update_state {
                            UpdateState::Idle => {
                                comp.draw_text(bx + 14, sy + 14, "Ready. Click Check to look for updates.", TEXT_MUTED, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 38, "Uses verified HTTPS + SHA-256 checksums.", TEXT_DIM, bx + card_w - 12);
                            }
                            UpdateState::Checking(stage) => {
                                comp.draw_spinner(bx + 22, sy + 20, 6, now, PEARL_TOP);
                                comp.draw_text(bx + 36, sy + 10, "Checking for updates...", PEARL_TOP, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 40, stage, TEXT_DIM, bx + card_w - 12);
                            }
                            UpdateState::Downloading(stage) => {
                                let hdr = match &update_job {
                                    Some(UpdateJob::Download { manifest, .. }) => {
                                        format!("Downloading v{}...", manifest.version.trim_start_matches('v'))
                                    }
                                    _ => String::from("Downloading update..."),
                                };
                                comp.draw_spinner(bx + 22, sy + 20, 6, now, PEARL_TOP);
                                comp.draw_text(bx + 36, sy + 10, &hdr, PEARL_TOP, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 40, stage, TEXT_DIM, bx + card_w - 12);
                            }
                            UpdateState::Installing { pct, label } => {
                                comp.draw_spinner(bx + 22, sy + 20, 6, now, PEARL_TOP);
                                comp.draw_text(bx + 36, sy + 10, &format!("Installing update... {}%", pct), PEARL_TOP, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 40, label, TEXT_DIM, bx + card_w - 12);
                            }
                            UpdateState::UpToDate(v) => {
                                comp.draw_text(bx + 14, sy + 16, &format!("Up to date (latest: v{})", v.trim_start_matches('v')), STATUS_SAGE, bx + card_w - 12);
                            }
                            UpdateState::Available(m) => {
                                comp.draw_text(bx + 14, sy + 12, &format!("Update available: v{}", m.version.trim_start_matches('v')), PEARL_TOP, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 36, &m.notes, TEXT_MUTED, bx + card_w - 12);
                                let hint = if m.url.is_empty() {
                                    "Release notes found (no binary asset attached)."
                                } else {
                                    "Click Download to fetch & verify SHA-256."
                                };
                                comp.draw_text(bx + 14, sy + 60, hint, TEXT_DIM, bx + card_w - 12);
                            }
                            UpdateState::Downloaded { version, filename, bytes, verified, disk_updated } => {
                                comp.draw_text(
                                    bx + 14,
                                    sy + 12,
                                    &format!("{} v{} ({} bytes)", if *disk_updated { "Installed" } else { "Downloaded" }, version.trim_start_matches('v'), bytes),
                                    STATUS_SAGE,
                                    bx + card_w - 12,
                                );
                                comp.draw_text(
                                    bx + 14,
                                    sy + 36,
                                    &format!("Target: {}  |  SHA-256: {}", filename, if *verified { "OK" } else { "N/A" }),
                                    TEXT_MUTED,
                                    bx + card_w - 12,
                                );
                                let foot = if *disk_updated {
                                    "Kernel flashed to disk! Click Reboot to apply."
                                } else {
                                    "Open in Files app to inspect package."
                                };
                                comp.draw_text(bx + 14, sy + 60, foot, TEXT_DIM, bx + card_w - 12);
                            }
                            UpdateState::Error(msg) => {
                                comp.draw_text(bx + 14, sy + 16, &format!("Error: {}", msg), DOT_CLOSE, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 40, "Check NAT/DNS or verify URL (http/https).", TEXT_DIM, bx + card_w - 12);
                            }
                        }
                    }
                    WIN_TERMINAL => {
                        // WezTerm-inspired tab strip + deep obsidian cell grid pane
                        let px = win.x + 12;
                        let py = win.y + TITLEBAR_H + 6;
                        let pw = win.w - 24;
                        let ph = win.h - TITLEBAR_H - 18;
                        // Subtle tab bar
                        let tab_h = 26;
                        comp.fill_rounded_rect(px, py, pw, tab_h, 8, CLAY_WELL, 235);
                        comp.draw_clay_rect(px + 4, py + 3, 96, tab_h - 6, 6, CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 40, true);
                        comp.draw_text(px + 14, py + 5, terminal.tab_title, TEXT_PRIMARY, px + 96);
                        // Pane background
                        let pane_y = py + tab_h + 4;
                        let pane_h = (ph - tab_h - 4).max(40);
                        comp.fill_rounded_rect(px, pane_y, pw, pane_h, 10, crate::terminal::DEFAULT_BG, 248);
                        // Draw visible cells
                        let pad_x = 10;
                        let pad_y = 8;
                        let max_cols = ((pw - pad_x * 2).max(0) as usize / GLYPH_WIDTH).min(terminal.grid.cols);
                        let max_rows = ((pane_h - pad_y * 2).max(0) as usize / GLYPH_HEIGHT).min(terminal.grid.rows);
                        for r in 0..max_rows {
                            let gy = pane_y + pad_y + (r * GLYPH_HEIGHT) as i32;
                            for c in 0..max_cols {
                                let cell = terminal.grid.cell(c, r);
                                let gx = px + pad_x + (c * GLYPH_WIDTH) as i32;
                                if cell.bg != crate::terminal::DEFAULT_BG {
                                    comp.fill_rounded_rect(gx, gy, GLYPH_WIDTH as i32, GLYPH_HEIGHT as i32, 0, cell.bg, 255);
                                }
                                if cell.ch != b' ' {
                                    let ch = cell.ch as char;
                                    let mut s = [0u8; 4];
                                    let txt = ch.encode_utf8(&mut s);
                                    comp.draw_text(gx, gy, txt, cell.fg, gx + GLYPH_WIDTH as i32 + 1);
                                }
                            }
                        }
                        // Blinking block cursor
                        if active && terminal.grid.scroll_offset == 0 && (now / (TIMER_HZ / 2)) % 2 == 0 {
                            let cx = px + pad_x + (terminal.grid.cursor_x.min(max_cols.saturating_sub(1)) * GLYPH_WIDTH) as i32;
                            let cy = pane_y + pad_y + (terminal.grid.cursor_y.min(max_rows.saturating_sub(1)) * GLYPH_HEIGHT) as i32;
                            comp.fill_rounded_rect(cx, cy + 1, GLYPH_WIDTH as i32, GLYPH_HEIGHT as i32 - 2, 1, PEARL_TOP, 210);
                        }
                    }
                    WIN_BROWSER => {
                        browser_links.clear();
                        let tb_y = win.y + TITLEBAR_H + 8;
                        let btn_back = (win.x + 12, tb_y, 50, 26);
                        let btn_home = (win.x + 68, tb_y, 50, 26);
                        let btn_go = (win.x + win.w - 58, tb_y, 46, 26);
                        let url_x = win.x + 124;
                        let url_w = (btn_go.0 - url_x - 6).max(80);
                        Button::new(Rect::from_tuple(btn_back), "Back")
                            .radius(8)
                            .enabled(!browser.history.is_empty())
                            .draw(&mut comp);
                        Button::new(Rect::from_tuple(btn_home), "Home")
                            .radius(8)
                            .draw(&mut comp);
                        let show_caret = active && (now / (TIMER_HZ / 2)) % 2 == 0;
                        draw_text_field(
                            &mut comp,
                            &mut url_input,
                            Rect::new(url_x, tb_y, url_w, 26),
                            active,
                            show_caret,
                            "Enter URL...",
                        );
                        Button::new(Rect::from_tuple(btn_go), "Go")
                            .kind(ButtonKind::Pearl)
                            .radius(8)
                            .draw(&mut comp);

                        let view_y = win.y + TITLEBAR_H + 42;
                        let view_h = (win.y + win.h - 26 - view_y).max(60);
                        let view_x = win.x + 12;
                        let view_w = win.w - 24;
                        let page_bg = browser.page_bg.unwrap_or(crate::terminal::DEFAULT_BG);
                        let page_fg = browser.page_fg.unwrap_or(TEXT_MUTED);
                        comp.fill_rounded_rect(view_x, view_y, view_w, view_h, 10, page_bg, 252);
                        if browser.loading {
                            comp.draw_indeterminate_bar(view_x + 8, view_y + 6, view_w - 16, 6, now);
                        }
                        let mut ly = view_y + 14;
                        for block in browser.blocks.iter().skip(browser.scroll) {
                            let st = &block.style;
                            if st.hidden {
                                continue;
                            }
                            ly += st.margin_top;
                            if ly + (GLYPH_HEIGHT as i32) > view_y + view_h - 8 {
                                break;
                            }
                            let bx = view_x + 12;
                            let bw = (view_w - 24).max(40);
                            let px = bx + st.pad_x;
                            let inner_w = (bw - st.pad_x * 2).max(GLYPH_WIDTH as i32);
                            let max_cols = (inner_w as usize) / GLYPH_WIDTH;
                            let has_box = st.bg.is_some() || st.border_color.is_some();

                            let draw_aligned = |comp: &mut Canvas, y: i32, text: &str, col: u32| -> i32 {
                                let tw = (text.chars().count() * GLYPH_WIDTH).min(inner_w as usize) as i32;
                                let tx = match st.align {
                                    crate::browser::TextAlign::Center => px + ((inner_w - tw).max(0)) / 2,
                                    crate::browser::TextAlign::Right => px + (inner_w - tw).max(0),
                                    crate::browser::TextAlign::Left => px,
                                };
                                comp.draw_text(tx, y, text, col, px + inner_w);
                                tx
                            };

                            match &block.kind {
                                crate::browser::BlockKind::Heading(lvl, text) => {
                                    let col = st.fg.unwrap_or(if *lvl <= 1 { PEARL_TOP } else { STATUS_SAGE });
                                    let bh = (GLYPH_HEIGHT as i32) + st.pad_y * 2;
                                    if let Some(bg) = st.bg {
                                        comp.fill_rounded_rect(bx, ly, bw, bh, st.border_radius, bg, 255);
                                    }
                                    if let Some(bc) = st.border_color {
                                        comp.draw_rounded_border(bx, ly, bw, bh, st.border_radius, bc, 220, 220);
                                    }
                                    draw_aligned(&mut comp, ly + st.pad_y, text, col);
                                    ly += bh + 4 + st.margin_bottom;
                                }
                                crate::browser::BlockKind::Paragraph(text) => {
                                    let col = st.fg.unwrap_or(page_fg);
                                    let mut lines: Vec<&str> = Vec::new();
                                    let mut rem = text.as_str();
                                    while !rem.is_empty() {
                                        let Some((split, _)) = rem.char_indices().nth(max_cols) else {
                                            lines.push(rem);
                                            break;
                                        };
                                        let cut = rem[..split].rfind(' ').filter(|&p| p > 0).unwrap_or(split);
                                        lines.push(&rem[..cut]);
                                        rem = rem[cut..].trim_start();
                                    }
                                    let bh = (lines.len() as i32) * 18 + st.pad_y * 2;
                                    if has_box {
                                        if let Some(bg) = st.bg {
                                            comp.fill_rounded_rect(bx, ly, bw, bh, st.border_radius, bg, 255);
                                        }
                                        if let Some(bc) = st.border_color {
                                            comp.draw_rounded_border(bx, ly, bw, bh, st.border_radius, bc, 220, 220);
                                        }
                                    }
                                    let mut ty = ly + st.pad_y;
                                    for ln in lines {
                                        if ty + (GLYPH_HEIGHT as i32) > view_y + view_h - 8 {
                                            break;
                                        }
                                        draw_aligned(&mut comp, ty, ln, col);
                                        ty += 18;
                                    }
                                    ly += bh + 4 + st.margin_bottom;
                                }
                                crate::browser::BlockKind::Link { text, href } => {
                                    let col = st.fg.unwrap_or(0x9B_B7_D4);
                                    let lw = (text.chars().count() * GLYPH_WIDTH).min(inner_w as usize) as i32;
                                    let bh = (GLYPH_HEIGHT as i32) + st.pad_y * 2;
                                    if let Some(bg) = st.bg {
                                        comp.fill_rounded_rect(bx, ly, lw + st.pad_x * 2 + 4, bh, st.border_radius, bg, 255);
                                    }
                                    if let Some(bc) = st.border_color {
                                        comp.draw_rounded_border(bx, ly, lw + st.pad_x * 2 + 4, bh, st.border_radius, bc, 220, 220);
                                    }
                                    let tx = draw_aligned(&mut comp, ly + st.pad_y, text, col);
                                    if st.underline.unwrap_or(true) {
                                        comp.draw_hline(tx, ly + st.pad_y + 17, lw, col, 180);
                                    }
                                    browser_links.push(((tx - 2, ly, lw + 4, bh), href.clone(), block.node));
                                    ly += bh + 4 + st.margin_bottom;
                                }
                                crate::browser::BlockKind::ListItem(text) => {
                                    let col = st.fg.unwrap_or(page_fg);
                                    let item_txt = format!("- {}", text);
                                    draw_aligned(&mut comp, ly + st.pad_y, &item_txt, col);
                                    ly += 18 + st.pad_y * 2 + st.margin_bottom;
                                }
                                crate::browser::BlockKind::Code(text) => {
                                    let bg = st.bg.unwrap_or(CLAY_WELL);
                                    let col = st.fg.unwrap_or(TEXT_PRIMARY);
                                    let bh = 20 + st.pad_y * 2;
                                    comp.fill_rounded_rect(bx, ly, bw, bh, st.border_radius.max(4), bg, 240);
                                    if let Some(bc) = st.border_color {
                                        comp.draw_rounded_border(bx, ly, bw, bh, st.border_radius.max(4), bc, 220, 220);
                                    }
                                    draw_aligned(&mut comp, ly + st.pad_y + 1, text, col);
                                    ly += bh + 4 + st.margin_bottom;
                                }
                                crate::browser::BlockKind::Rule => {
                                    let col = st.fg.or(st.border_color).unwrap_or(DIVIDER);
                                    comp.draw_hline(bx, ly + 6, bw, col, 150);
                                    ly += 14 + st.margin_bottom;
                                }
                            }
                        }
                        comp.draw_text(win.x + 16, win.y + win.h - 22, &format!("{}  |  {}", browser.title, browser.status), TEXT_DIM, win.x + win.w - 16);
                    }
                    WIN_SETTINGS => {
                        comp.set_recording_text(false);
                        settings::draw(&mut comp, &settings, win.x, win.y, win.w, win.h);
                        comp.set_recording_text(true);
                    }
                    WIN_INSTALLER => {
                        let card_w = win.w - 40;
                        let mode_str = if mounted_vol.is_some() && !setup_payload.is_setup_iso {
                            format!("Installed Mode  |  FAT32 Disk Mounted ({})", version::VERSION_TAG)
                        } else if setup_payload.ready() {
                            format!("Setup ISO Ready  |  Install {} to Hard Disk", version::VERSION_TAG)
                        } else {
                            String::from("Boot from Setup ISO to install Allin OS to disk.")
                        };
                        comp.draw_text(bx, by, &mode_str, TEXT_PRIMARY, max_x);

                        // Disk list well
                        let list_y = by + 30;
                        let list_h = 114;
                        comp.draw_recessed_well(bx, list_y, card_w, list_h, 12);
                        if disks.is_empty() {
                            comp.draw_text(bx + 14, list_y + 18, "No writable SATA/IDE disk detected.", DOT_CLOSE, bx + card_w - 12);
                            comp.draw_text(bx + 14, list_y + 44, "Attach a virtual hard disk (>= 64 MiB).", TEXT_DIM, bx + card_w - 12);
                        } else {
                            for (i, d) in disks.iter().take(3).enumerate() {
                                let row = (bx + 6, list_y + 8 + (i as i32) * 32, card_w - 12, 28);
                                let sel = i == selected_disk;
                                if sel {
                                    comp.draw_clay_rect(row.0, row.1, row.2, row.3, 8, CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 40, false);
                                }
                                let line = format!("Disk {}: {} | {} ({} MiB)", d.id, d.driver, d.model, d.size_mib);
                                comp.draw_text(row.0 + 10, row.1 + 4, &line, if sel { TEXT_PRIMARY } else { TEXT_MUTED }, row.0 + row.2 - 8);
                            }
                        }

                        // Status / Progress well
                        let sy = list_y + list_h + 14;
                        let sh_card = (win.y + win.h - 66 - sy).max(66);
                        comp.draw_recessed_well(bx, sy, card_w, sh_card, 12);
                        match &install_state {
                            InstallState::Idle => {
                                comp.draw_text(bx + 14, sy + 14, "Formats selected disk as MBR + FAT32 (UEFI + BIOS).", TEXT_MUTED, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 38, "Copies Limine bootloader and Allin OS kernel.", TEXT_DIM, bx + card_w - 12);
                            }
                            InstallState::Installing { pct, label } => {
                                comp.draw_spinner(bx + 22, sy + 20, 6, now, PEARL_TOP);
                                comp.draw_text(bx + 36, sy + 10, &format!("Installing... {}%", pct), PEARL_TOP, bx + card_w - 12);
                                comp.draw_progress_bar(bx + 14, sy + 38, card_w - 28, 12, *pct);
                                comp.draw_text(bx + 14, sy + 56, label, TEXT_DIM, bx + card_w - 12);
                            }
                            InstallState::Done { disk_id, size_mib } => {
                                comp.draw_text(bx + 14, sy + 14, &format!("Installed to Disk {} ({} MiB)!", disk_id, size_mib), STATUS_SAGE, bx + card_w - 12);
                                comp.draw_text(bx + 14, sy + 38, "Eject Setup ISO & click Reboot to boot from disk.", TEXT_MUTED, bx + card_w - 12);
                            }
                            InstallState::Error(msg) => {
                                comp.draw_text(bx + 14, sy + 16, &format!("Setup Error: {}", msg), DOT_CLOSE, bx + card_w - 12);
                            }
                        }

                        // Action buttons
                        let btn_install = (win.x + 20, win.y + win.h - 52, 168, 32);
                        let btn_close_live = (win.x + 198, win.y + win.h - 52, 136, 32);
                        let is_busy = matches!(install_state, InstallState::Installing { .. });
                        let is_done = matches!(install_state, InstallState::Done { .. });
                        comp.draw_clay_rect(btn_install.0, btn_install.1, btn_install.2, btn_install.3, 11, PEARL_TOP, PEARL_BOT, 90, true);
                        if is_busy {
                            comp.draw_spinner(btn_install.0 + 20, btn_install.1 + btn_install.3 / 2, 6, now, TEXT_DARK);
                            comp.draw_text(btn_install.0 + 36, btn_install.1 + 6, "Installing", TEXT_DARK, btn_install.0 + btn_install.2 - 6);
                        } else if is_done {
                            comp.draw_text_centered(btn_install, "Reboot Now", TEXT_DARK);
                        } else {
                            comp.draw_text_centered(btn_install, "Install OS", TEXT_DARK);
                        }
                        comp.draw_clay_rect(btn_close_live.0, btn_close_live.1, btn_close_live.2, btn_close_live.3, 11, CLAY_TOP, CLAY_BOTTOM, 32, true);
                        comp.draw_text_centered(btn_close_live, "Use Live", TEXT_MUTED);
                    }
                    _ => {}
                }
            }

            // --- Ring-3 task windows (kernel window manager) ---
            for tw in crate::window::render_windows() {
                let rect = Rect::new(tw.info.x, tw.info.y, tw.info.w, TITLEBAR_H + tw.info.h);
                let active = tw.info.focused;
                let base_alpha = settings.glass_alpha();
                let win_alpha = if active { base_alpha } else { base_alpha.saturating_sub(24) };
                draw_window_chrome(&mut comp, rect, &tw.info.title, active, win_alpha, 18);
                comp.set_recording_text(false);
                comp.blit_rgb(rect.x, rect.y + TITLEBAR_H, rect.w, tw.info.h, &tw.pixels);
            }

            // --- Centered Floating Glass-Clay Dock (system chrome: non-selectable) ---
            comp.set_recording_text(false);
            draw_glass_panel(&mut comp, Rect::new(dock_x, dock_y, dock_w, DOCK_H), GLASS_BAR_TINT, 196, true, 22);
            let dock_specs: [((i32, i32, i32, i32), &str, bool); 8] = [
                (dock_apps, "Apps", menu_open),
                (dock_web, "Web", windows[WIN_BROWSER].open),
                (dock_term, "Term", windows[WIN_TERMINAL].open),
                (dock_sys, "System", windows[WIN_SYS].open),
                (dock_files, "Files", windows[WIN_FILES].open),
                (dock_edit, "Editor", windows[WIN_EDITOR].open),
                (dock_calc, "Calc", windows[WIN_CALC].open),
                (dock_upd, "Update", windows[WIN_UPDATER].open),
            ];
            for (di, (rect, label, is_open)) in dock_specs.into_iter().enumerate() {
                let hovered = hit_rect(m.x, m.y, rect);
                let target_lift = if hovered { -4 } else { 0 };
                if dock_lifts[di] != target_lift {
                    dock_lifts[di] += if target_lift < dock_lifts[di] { -1 } else { 1 };
                    dirty = true;
                }
                let lift_rect = (rect.0, rect.1 + dock_lifts[di], rect.2, rect.3);
                let kind = if is_open && label == "Apps" {
                    ButtonKind::Pearl
                } else if hovered || is_open {
                    ButtonKind::Active
                } else {
                    ButtonKind::Muted
                };
                Button::new(Rect::from_tuple(lift_rect), label)
                    .kind(kind)
                    .radius(13)
                    .hovered(hovered)
                    .draw(&mut comp);
                if is_open && label != "Apps" {
                    comp.fill_rounded_rect(
                        lift_rect.0 + lift_rect.2 / 2 - 7,
                        dock_y + DOCK_H - 7,
                        14,
                        3,
                        1,
                        PEARL_TOP,
                        210,
                    );
                }
            }

            // --- Global Text Selection Highlights ---
            comp.set_recording_text(false);
            for &(hx, hy, hw, hh) in &global_sel.highlights {
                comp.fill_rounded_rect(hx, hy, hw, hh, 2, SEL_BG, 128);
            }

            // --- Frosted Popover Menu (animated slide-up + fade) ---
            if menu_open {
                let p = progress(now, menu_open_tick, 14);
                let slide_y = ((256 - p) as i32 * 14) / 256;
                let my_anim = menu_y + slide_y;
                let m_alpha = ((218 * p) / 256) as u8;
                comp.draw_glass_panel(menu_x, my_anim, menu_w, menu_h, 18, GLASS_TINT, m_alpha, true);
                comp.draw_text(menu_x + 18, my_anim + 12, version::OS_TITLE, TEXT_PRIMARY, menu_x + menu_w - 14);
                comp.draw_hline(menu_x + 14, my_anim + 36, menu_w - 28, GLASS_TOP_RIM, 24);
                for (i, &(label, _)) in menu_items.iter().enumerate() {
                    let iy = my_anim + 42 + (i as i32) * menu_item_h;
                    let item_rect = (menu_x + 10, iy, menu_w - 20, menu_item_h - 4);
                    if i == 7 {
                        comp.draw_hline(menu_x + 18, iy - 2, menu_w - 36, DIVIDER, 130);
                    }
                    draw_list_row(&mut comp, Rect::from_tuple(item_rect), false, hit_rect(m.x, m.y, item_rect));
                    comp.draw_text(
                        menu_x + 22,
                        iy + 4,
                        label,
                        if i == 8 { DOT_CLOSE } else { TEXT_PRIMARY },
                        menu_x + menu_w - 14,
                    );
                }
            }

            // --- Right-Click Context Menu (animated pop-in + fade) ---
            if let Some((cx, cy, target_win)) = ctx_menu {
                let p = progress(now, ctx_open_tick, 10);
                let cy_anim = cy - ((256 - p) as i32 * 8) / 256;
                let c_alpha = ((224 * p) / 256) as u8;
                let eff_win = target_win.or(active_id);
                let has_input_sel = match eff_win {
                    Some(WIN_BROWSER) => url_input.selected_range().is_some(),
                    Some(WIN_FILES) => filter_input.selected_range().is_some(),
                    Some(WIN_EDITOR) => editor.input.selected_range().is_some(),
                    _ => false,
                };
                let has_input_text = match eff_win {
                    Some(WIN_BROWSER) => !url_input.text.is_empty(),
                    Some(WIN_FILES) => !filter_input.text.is_empty(),
                    Some(WIN_EDITOR) => !editor.input.text.is_empty(),
                    _ => false,
                };
                let enabled = [
                    has_input_sel,
                    has_input_sel || global_sel.has_selection(),
                    matches!(
                        eff_win,
                        Some(WIN_BROWSER) | Some(WIN_FILES) | Some(WIN_EDITOR) | Some(WIN_TERMINAL)
                    ) && !clipboard.is_empty(),
                    has_input_text || !comp.text_spans().is_empty(),
                ];
                let cw = 136;
                let item_h = 26;
                let ch = 8 + 4 * item_h;
                comp.draw_glass_panel(cx, cy_anim, cw, ch, 10, GLASS_TINT, c_alpha, true);
                let labels = ["Cut", "Copy", "Paste", "Select All"];
                let hints = ["^X", "^C", "^V", "^A"];
                for i in 0..4 {
                    let iy = cy_anim + 4 + (i as i32) * item_h;
                    let rect = (cx + 4, iy, cw - 8, item_h - 2);
                    draw_list_row(&mut comp, Rect::from_tuple(rect), false, enabled[i] && hit_rect(m.x, m.y, rect));
                    let fg = if enabled[i] { TEXT_PRIMARY } else { TEXT_DIM };
                    comp.draw_text(cx + 12, iy + 4, labels[i], fg, cx + cw - 34);
                    comp.draw_text(cx + cw - 28, iy + 4, hints[i], TEXT_DIM, cx + cw - 6);
                }
            }

            let cursor_kind = if let Some((_, edge, _, _, _, _, _, _)) = resizing {
                edge.cursor_kind()
            } else if let Some(idx) = order.iter().rev().copied().find(|&id| windows[id].open && windows[id].in_bounds(m.x, m.y)) {
                let win = &windows[idx];
                if let Some(edge) = win.resize_hit(m.x, m.y) {
                    edge.cursor_kind()
                } else if win.id == WIN_BROWSER
                    && hit_rect(m.x, m.y, (win.x + 124, win.y + TITLEBAR_H + 8, (win.w - 58 - 124 - 6).max(80), 26))
                {
                    CursorKind::IBeam
                } else if win.id == WIN_EDITOR
                    && hit_rect(m.x, m.y, (win.x + 16, win.y + TITLEBAR_H + 48, (win.w - 32).max(120), (win.h - 36 - TITLEBAR_H - 48).max(70)))
                {
                    CursorKind::IBeam
                } else if win.id == WIN_FILES
                    && hit_rect(m.x, m.y, (win.x + 16, win.y + TITLEBAR_H + 42, win.w - 32, 24))
                {
                    CursorKind::IBeam
                } else if win.id == WIN_TERMINAL
                    && hit_rect(m.x, m.y, (win.x + 12, win.y + TITLEBAR_H + 36, win.w - 24, (win.h - TITLEBAR_H - 48).max(40)))
                {
                    CursorKind::IBeam
                } else {
                    CursorKind::Arrow
                }
            } else {
                CursorKind::Arrow
            };
            comp.draw_cursor_kind(m.x, m.y, cursor_kind);
            console::blit_frame(comp.pixels());
        }

        crate::power::idle_once();
    }
}
