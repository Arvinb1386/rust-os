//! Win32 GUI compatibility layer: `user32.dll` window/message stubs and
//! `gdi32.dll` drawing stubs on top of the kernel ring-3 window API.
//!
//! Every Win32 GUI handle (HWND, HDC, HBRUSH) lives in a small kernel-side table
//! owned by the calling task and is backed by a kernel window from
//! [`crate::window`]:
//! - `RegisterClassA/W` records a class (name, window procedure, background
//!   brush); `CreateWindowExA/W` allocates a kernel window and maps it to an
//!   HWND.
//! - `GetMessageA/W` translates kernel `WinEvent`s (mouse, key, close, resize)
//!   into `WM_*` messages and blocks with `hlt` until one is available;
//!   `TranslateMessage` turns `WM_KEYDOWN` into a queued `WM_CHAR`, and
//!   `DispatchMessageA/W` redirects the syscall return frame into the
//!   window's user-mode `WndProc` via a `add rsp, 0x28; ret` stub gadget.
//! - `gdi32` DCs draw directly into the window's shared pixel surface
//!   (0x00RRGGBB per pixel) or into an in-memory DC buffer for `BitBlt`.
//!   `TextOutA`/`DrawTextA` render with the kernel's 9x18 bitmap font.
//!
//! The tables are cleared when the owning task exits (`cleanup_task`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::asm;

use crate::interrupts::InterruptFrame;
use crate::task::{self, IrqLock};
use crate::window;
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::{self, StubDef};

pub const USER32_ID_BASE: u32 = 2000;
pub const GDI32_ID_BASE: u32 = 3000;

pub mod uid {
    pub const REGISTER_CLASS_A: u32 = 2000;
    pub const REGISTER_CLASS_W: u32 = 2001;
    pub const CREATE_WINDOW_EX_A: u32 = 2002;
    pub const CREATE_WINDOW_EX_W: u32 = 2003;
    pub const SHOW_WINDOW: u32 = 2004;
    pub const UPDATE_WINDOW: u32 = 2005;
    pub const DESTROY_WINDOW: u32 = 2006;
    pub const DEF_WINDOW_PROC_A: u32 = 2007;
    pub const DEF_WINDOW_PROC_W: u32 = 2008;
    pub const GET_MESSAGE_A: u32 = 2009;
    pub const GET_MESSAGE_W: u32 = 2010;
    pub const PEEK_MESSAGE_A: u32 = 2011;
    pub const PEEK_MESSAGE_W: u32 = 2012;
    pub const TRANSLATE_MESSAGE: u32 = 2013;
    pub const DISPATCH_MESSAGE_A: u32 = 2014;
    pub const DISPATCH_MESSAGE_W: u32 = 2015;
    pub const POST_QUIT_MESSAGE: u32 = 2016;
    pub const POST_MESSAGE_A: u32 = 2017;
    pub const POST_MESSAGE_W: u32 = 2018;
    pub const SEND_MESSAGE_A: u32 = 2019;
    pub const SEND_MESSAGE_W: u32 = 2020;
    pub const MESSAGE_BOX_A: u32 = 2021;
    pub const MESSAGE_BOX_W: u32 = 2022;
    pub const SET_WINDOW_TEXT_A: u32 = 2023;
    pub const SET_WINDOW_TEXT_W: u32 = 2024;
    pub const INVALIDATE_RECT: u32 = 2025;
    pub const BEGIN_PAINT: u32 = 2026;
    pub const END_PAINT: u32 = 2027;
    pub const GET_CLIENT_RECT: u32 = 2028;
    pub const GET_WINDOW_RECT: u32 = 2029;
    pub const SET_FOCUS: u32 = 2030;
    pub const GET_SYSTEM_METRICS: u32 = 2031;
    pub const LOAD_CURSOR_A: u32 = 2032;
    pub const LOAD_ICON_A: u32 = 2033;
}

pub mod gid {
    pub const GET_DC: u32 = 3000;
    pub const RELEASE_DC: u32 = 3001;
    pub const CREATE_COMPATIBLE_DC: u32 = 3002;
    pub const CREATE_SOLID_BRUSH: u32 = 3003;
    pub const SELECT_OBJECT: u32 = 3004;
    pub const DELETE_OBJECT: u32 = 3005;
    pub const FILL_RECT: u32 = 3006;
    pub const RECTANGLE: u32 = 3007;
    pub const TEXT_OUT_A: u32 = 3008;
    pub const DRAW_TEXT_A: u32 = 3009;
    pub const SET_TEXT_COLOR: u32 = 3010;
    pub const SET_BK_MODE: u32 = 3011;
    pub const SET_BK_COLOR: u32 = 3012;
    pub const BIT_BLT: u32 = 3013;
    pub const GET_STOCK_OBJECT: u32 = 3014;
    pub const DELETE_DC: u32 = 3015;
}

pub const USER32_STUBS: &[StubDef] = &[
    StubDef { dll: "user32.dll", name: "RegisterClassA", id: uid::REGISTER_CLASS_A },
    StubDef { dll: "user32.dll", name: "RegisterClassW", id: uid::REGISTER_CLASS_W },
    StubDef { dll: "user32.dll", name: "CreateWindowExA", id: uid::CREATE_WINDOW_EX_A },
    StubDef { dll: "user32.dll", name: "CreateWindowExW", id: uid::CREATE_WINDOW_EX_W },
    StubDef { dll: "user32.dll", name: "ShowWindow", id: uid::SHOW_WINDOW },
    StubDef { dll: "user32.dll", name: "UpdateWindow", id: uid::UPDATE_WINDOW },
    StubDef { dll: "user32.dll", name: "DestroyWindow", id: uid::DESTROY_WINDOW },
    StubDef { dll: "user32.dll", name: "DefWindowProcA", id: uid::DEF_WINDOW_PROC_A },
    StubDef { dll: "user32.dll", name: "DefWindowProcW", id: uid::DEF_WINDOW_PROC_W },
    StubDef { dll: "user32.dll", name: "GetMessageA", id: uid::GET_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "GetMessageW", id: uid::GET_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "PeekMessageA", id: uid::PEEK_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "PeekMessageW", id: uid::PEEK_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "TranslateMessage", id: uid::TRANSLATE_MESSAGE },
    StubDef { dll: "user32.dll", name: "DispatchMessageA", id: uid::DISPATCH_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "DispatchMessageW", id: uid::DISPATCH_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "PostQuitMessage", id: uid::POST_QUIT_MESSAGE },
    StubDef { dll: "user32.dll", name: "PostMessageA", id: uid::POST_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "PostMessageW", id: uid::POST_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "SendMessageA", id: uid::SEND_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "SendMessageW", id: uid::SEND_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "MessageBoxA", id: uid::MESSAGE_BOX_A },
    StubDef { dll: "user32.dll", name: "MessageBoxW", id: uid::MESSAGE_BOX_W },
    StubDef { dll: "user32.dll", name: "SetWindowTextA", id: uid::SET_WINDOW_TEXT_A },
    StubDef { dll: "user32.dll", name: "SetWindowTextW", id: uid::SET_WINDOW_TEXT_W },
    StubDef { dll: "user32.dll", name: "InvalidateRect", id: uid::INVALIDATE_RECT },
    StubDef { dll: "user32.dll", name: "BeginPaint", id: uid::BEGIN_PAINT },
    StubDef { dll: "user32.dll", name: "EndPaint", id: uid::END_PAINT },
    StubDef { dll: "user32.dll", name: "GetClientRect", id: uid::GET_CLIENT_RECT },
    StubDef { dll: "user32.dll", name: "GetWindowRect", id: uid::GET_WINDOW_RECT },
    StubDef { dll: "user32.dll", name: "SetFocus", id: uid::SET_FOCUS },
    StubDef { dll: "user32.dll", name: "GetSystemMetrics", id: uid::GET_SYSTEM_METRICS },
    StubDef { dll: "user32.dll", name: "LoadCursorA", id: uid::LOAD_CURSOR_A },
    StubDef { dll: "user32.dll", name: "LoadIconA", id: uid::LOAD_ICON_A },
    // Reserved slot holding the `add rsp, 0x28; ret` gadget (see stubs.rs).
    StubDef {
        dll: "user32.dll",
        name: "!dispatch_ret",
        id: stubs::id::DISPATCH_RET_GADGET,
    },
];

pub const GDI32_STUBS: &[StubDef] = &[
    StubDef { dll: "gdi32.dll", name: "GetDC", id: gid::GET_DC },
    StubDef { dll: "gdi32.dll", name: "ReleaseDC", id: gid::RELEASE_DC },
    StubDef { dll: "gdi32.dll", name: "CreateCompatibleDC", id: gid::CREATE_COMPATIBLE_DC },
    StubDef { dll: "gdi32.dll", name: "CreateSolidBrush", id: gid::CREATE_SOLID_BRUSH },
    StubDef { dll: "gdi32.dll", name: "SelectObject", id: gid::SELECT_OBJECT },
    StubDef { dll: "gdi32.dll", name: "DeleteObject", id: gid::DELETE_OBJECT },
    StubDef { dll: "gdi32.dll", name: "FillRect", id: gid::FILL_RECT },
    StubDef { dll: "gdi32.dll", name: "Rectangle", id: gid::RECTANGLE },
    StubDef { dll: "gdi32.dll", name: "TextOutA", id: gid::TEXT_OUT_A },
    StubDef { dll: "gdi32.dll", name: "DrawTextA", id: gid::DRAW_TEXT_A },
    StubDef { dll: "gdi32.dll", name: "SetTextColor", id: gid::SET_TEXT_COLOR },
    StubDef { dll: "gdi32.dll", name: "SetBkMode", id: gid::SET_BK_MODE },
    StubDef { dll: "gdi32.dll", name: "SetBkColor", id: gid::SET_BK_COLOR },
    StubDef { dll: "gdi32.dll", name: "BitBlt", id: gid::BIT_BLT },
    StubDef { dll: "gdi32.dll", name: "GetStockObject", id: gid::GET_STOCK_OBJECT },
    StubDef { dll: "gdi32.dll", name: "DeleteDC", id: gid::DELETE_DC },
];

const MAX_CLASSES: usize = 8;
const MAX_GUI_WINDOWS: usize = 8;
const MAX_DCS: usize = 16;
const MAX_BRUSHES: usize = 16;
const MAX_QUEUES: usize = 8;
const MAX_POSTED: usize = 64;

const HWND_BASE: u64 = 0x0001_0000;
const HDC_BASE: u64 = 0x0002_0000;
const HBRUSH_BASE: u64 = 0x0003_0000;
const STOCK_BASE: u64 = 0x0000_5000;
const STOCK_END: u64 = 0x0000_5100;

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;

const MK_LBUTTON: u64 = 0x0001;
const SIZE_MAXIMIZED: u64 = 2;

const TRANSPARENT: u32 = 1;
const OPAQUE: u32 = 2;

const ID_OK: u64 = 1;
const SW_HIDE: u64 = 0;
const DUMMY_CURSOR: u64 = 0x0000_0000_0000_6001;
const DUMMY_ICON: u64 = 0x0000_0000_0000_6002;

const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;

const GLYPH_W: i32 = crate::font::GLYPH_WIDTH as i32;
const GLYPH_H: i32 = crate::font::GLYPH_HEIGHT as i32;

struct ClassDef {
    owner: u32,
    atom: u64,
    name: String,
    wndproc: u64,
    bg_brush: u64,
    #[allow(dead_code)]
    cursor: u64,
    #[allow(dead_code)]
    icon: u64,
}

struct W32Window {
    hwnd: u64,
    owner: u32,
    wid: u32,
    wndproc: u64,
    visible: bool,
    destroyed: bool,
    paint_pending: bool,
    erase_pending: bool,
}

#[derive(Clone, Copy)]
struct MsgData {
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
    time: u32,
    x: i32,
    y: i32,
}

struct PostedMsg {
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
    time: u32,
    x: i32,
    y: i32,
}

struct TaskQueue {
    owner: u32,
    posted: Vec<PostedMsg>,
    peeked: Option<MsgData>,
    quit: bool,
    quit_code: i32,
}

impl TaskQueue {
    fn new(owner: u32) -> Self {
        Self {
            owner,
            posted: Vec::new(),
            peeked: None,
            quit: false,
            quit_code: 0,
        }
    }
}

struct DcState {
    hdc: u64,
    owner: u32,
    #[allow(dead_code)]
    hwnd: u64,
    wid: u32,
    memory: bool,
    w: i32,
    h: i32,
    buf: Vec<u32>,
    brush: u64,
    text_color: u32,
    bk_color: u32,
    bk_mode: u32,
}

struct BrushObj {
    handle: u64,
    owner: u32,
    color: u32,
}

struct Gui {
    next_hwnd: u64,
    next_hdc: u64,
    next_brush: u64,
    next_atom: u64,
    classes: Vec<ClassDef>,
    windows: Vec<W32Window>,
    queues: Vec<TaskQueue>,
    dcs: Vec<DcState>,
    brushes: Vec<BrushObj>,
}

impl Gui {
    const fn new() -> Self {
        Self {
            next_hwnd: 1,
            next_hdc: 1,
            next_brush: 1,
            next_atom: 1,
            classes: Vec::new(),
            windows: Vec::new(),
            queues: Vec::new(),
            dcs: Vec::new(),
            brushes: Vec::new(),
        }
    }

    fn ensure_queue(&mut self, owner: u32) -> usize {
        if let Some(i) = self.queues.iter().position(|q| q.owner == owner) {
            return i;
        }
        if self.queues.len() >= MAX_QUEUES {
            self.queues.remove(0);
        }
        self.queues.push(TaskQueue::new(owner));
        self.queues.len() - 1
    }

    fn push_posted(&mut self, owner: u32, m: PostedMsg) {
        let qi = self.ensure_queue(owner);
        let q = &mut self.queues[qi];
        if q.posted.len() >= MAX_POSTED {
            q.posted.remove(0);
        }
        q.posted.push(m);
    }
}

static GUI: IrqLock<Gui> = IrqLock::new(Gui::new());

fn now_ms() -> u32 {
    (crate::interrupts::ticks() * 10) as u32
}

fn set_err(code: u32) {
    api::set_last_error(code);
}

fn truncate_title(s: &str) -> String {
    if s.len() <= window::MAX_TITLE_LEN {
        return String::from(s);
    }
    let mut end = window::MAX_TITLE_LEN;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}

fn ansi_string(addr: u64) -> Option<String> {
    if addr == 0 {
        return Some(String::new());
    }
    let raw = api::rd_cstr(addr, 1024)?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

fn wide_or_ansi(addr: u64, wide: bool) -> Option<String> {
    if wide {
        if addr == 0 {
            return Some(String::new());
        }
        api::rd_wide(addr, 512)
    } else {
        ansi_string(addr)
    }
}

fn le64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

fn stack_arg(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    let mut b = [0u8; 8];
    if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    }
}

fn colorref_to_pixel(c: u32) -> u32 {
    let r = c & 0xFF;
    let g = (c >> 8) & 0xFF;
    let b = (c >> 16) & 0xFF;
    (r << 16) | (g << 8) | b
}

fn pixel_to_colorref(p: u32) -> u32 {
    let r = (p >> 16) & 0xFF;
    let g = (p >> 8) & 0xFF;
    let b = p & 0xFF;
    (b << 16) | (g << 8) | r
}

fn blend(dst: u32, src: u32, a: u32) -> u32 {
    let inv = 255 - a;
    let r = (((src >> 16) & 0xFF) * a + ((dst >> 16) & 0xFF) * inv) / 255;
    let g = (((src >> 8) & 0xFF) * a + ((dst >> 8) & 0xFF) * inv) / 255;
    let b = ((src & 0xFF) * a + (dst & 0xFF) * inv) / 255;
    (r << 16) | (g << 8) | b
}

// --- window / class lookup ---------------------------------------------------

fn window_index(g: &Gui, hwnd: u64, owner: u32) -> Option<usize> {
    g.windows.iter().position(|w| w.hwnd == hwnd && w.owner == owner)
}

fn class_lookup(g: &Gui, owner: u32, class_arg: u64, wide: bool) -> Option<(String, u64, u64)> {
    if class_arg == 0 {
        return None;
    }
    if class_arg < 0x10000 {
        let c = g.classes.iter().find(|c| c.owner == owner && c.atom == class_arg)?;
        return Some((c.name.clone(), c.wndproc, c.bg_brush));
    }
    let name = if wide {
        api::rd_wide(class_arg, 128)?
    } else {
        ansi_string(class_arg)?
    };
    let c = g
        .classes
        .iter()
        .find(|c| c.owner == owner && c.name.eq_ignore_ascii_case(&name))?;
    Some((c.name.clone(), c.wndproc, c.bg_brush))
}

fn wndproc_of(g: &Gui, hwnd: u64, owner: u32) -> Option<u64> {
    let i = window_index(g, hwnd, owner)?;
    Some(g.windows[i].wndproc)
}

// --- message translation -----------------------------------------------------

fn pack_xy(x: i32, y: i32) -> u64 {
    let lo = (x as u32) & 0xFFFF;
    let hi = (y as u32) & 0xFFFF;
    ((hi as u64) << 16) | (lo as u64)
}

fn translate_event(ev: window::WinEvent, hwnd: u64, time: u32) -> Option<MsgData> {
    let mut m = MsgData {
        hwnd,
        msg: 0,
        wparam: 0,
        lparam: 0,
        time,
        x: ev.x,
        y: ev.y,
    };
    match ev.kind {
        window::EV_MOUSE_MOVE => {
            m.msg = WM_MOUSEMOVE;
            m.wparam = if ev.buttons & window::BTN_LEFT != 0 { MK_LBUTTON } else { 0 };
            m.lparam = pack_xy(ev.x, ev.y);
        }
        window::EV_MOUSE_DOWN => {
            m.msg = WM_LBUTTONDOWN;
            m.wparam = MK_LBUTTON;
            m.lparam = pack_xy(ev.x, ev.y);
        }
        window::EV_MOUSE_UP => {
            m.msg = WM_LBUTTONUP;
            m.wparam = 0;
            m.lparam = pack_xy(ev.x, ev.y);
        }
        window::EV_KEY_DOWN => {
            m.msg = WM_KEYDOWN;
            m.wparam = ev.key as u64;
            m.lparam = 1;
        }
        window::EV_KEY_UP => {
            m.msg = WM_KEYUP;
            m.wparam = ev.key as u64;
            m.lparam = 1;
        }
        window::EV_CLOSE => {
            m.msg = WM_CLOSE;
        }
        window::EV_RESIZE => {
            m.msg = WM_SIZE;
            m.wparam = if ev.key != 0 { SIZE_MAXIMIZED } else { 0 };
            let w = (ev.x as u32) & 0xFFFF;
            let h = (ev.y as u32) & 0xFFFF;
            m.lparam = ((h as u64) << 16) | (w as u64);
        }
        _ => return None,
    }
    Some(m)
}

/// Pulls the next available message for `pid` from the posted queue, the window
/// event queues or the pending-paint flags.
fn next_message(pid: u32, hwnd_filter: u64) -> Option<MsgData> {
    GUI.with(|g| {
        if let Some(qi) = g.queues.iter().position(|q| q.owner == pid) {
            if g.queues[qi].quit {
                g.queues[qi].quit = false;
                let code = g.queues[qi].quit_code;
                return Some(MsgData {
                    hwnd: 0,
                    msg: WM_QUIT,
                    wparam: code as u32 as u64,
                    lparam: 0,
                    time: now_ms(),
                    x: 0,
                    y: 0,
                });
            }
            let pos = g.queues[qi].posted.iter().position(|m| {
                m.msg == WM_QUIT || hwnd_filter == 0 || m.hwnd == hwnd_filter
            });
            if let Some(pos) = pos {
                let m = g.queues[qi].posted.remove(pos);
                return Some(MsgData {
                    hwnd: m.hwnd,
                    msg: m.msg,
                    wparam: m.wparam,
                    lparam: m.lparam,
                    time: m.time,
                    x: m.x,
                    y: m.y,
                });
            }
        }
        let count = g.windows.len();
        for wi in 0..count {
            if g.windows[wi].owner != pid || g.windows[wi].destroyed {
                continue;
            }
            if hwnd_filter != 0 && g.windows[wi].hwnd != hwnd_filter {
                continue;
            }
            let hwnd = g.windows[wi].hwnd;
            let wid = g.windows[wi].wid;
            let evs = window::pop_events(wid, pid, 1);
            if let Some(ev) = evs.first().copied() {
                if ev.kind != window::EV_NONE {
                    if let Some(m) = translate_event(ev, hwnd, now_ms()) {
                        if ev.kind == window::EV_RESIZE {
                            g.windows[wi].paint_pending = true;
                            g.windows[wi].erase_pending = true;
                        }
                        return Some(m);
                    }
                }
            }
            if g.windows[wi].paint_pending {
                g.windows[wi].paint_pending = false;
                return Some(MsgData {
                    hwnd,
                    msg: WM_PAINT,
                    wparam: 0,
                    lparam: 0,
                    time: now_ms(),
                    x: 0,
                    y: 0,
                });
            }
        }
        None
    })
}

fn write_msg(ptr: u64, m: &MsgData) -> bool {
    if ptr == 0 {
        return false;
    }
    let mut raw = [0u8; 48];
    raw[0..8].copy_from_slice(&m.hwnd.to_le_bytes());
    raw[8..12].copy_from_slice(&m.msg.to_le_bytes());
    raw[16..24].copy_from_slice(&m.wparam.to_le_bytes());
    raw[24..32].copy_from_slice(&m.lparam.to_le_bytes());
    raw[32..36].copy_from_slice(&m.time.to_le_bytes());
    raw[36..40].copy_from_slice(&m.x.to_le_bytes());
    raw[40..44].copy_from_slice(&m.y.to_le_bytes());
    api::wr_bytes(ptr, &raw)
}

fn read_msg(ptr: u64) -> Option<MsgData> {
    let mut raw = [0u8; 48];
    if !api::rd_bytes(ptr, &mut raw) {
        return None;
    }
    Some(MsgData {
        hwnd: le64(&raw, 0),
        msg: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        wparam: le64(&raw, 16),
        lparam: le64(&raw, 24),
        time: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
        x: i32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        y: i32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
    })
}

fn take_peeked(pid: u32) -> Option<MsgData> {
    GUI.with(|g| {
        let qi = g.queues.iter().position(|q| q.owner == pid)?;
        g.queues[qi].peeked.take()
    })
}

fn put_peeked(pid: u32, m: MsgData) {
    GUI.with(|g| {
        let qi = g.ensure_queue(pid);
        g.queues[qi].peeked = Some(m);
    });
}

/// Blocking (or non-blocking) message retrieval. Returns `(message, is_quit)`.
fn fetch_message(lpmsg: u64, hwnd_filter: u64, blocking: bool) -> Option<(MsgData, bool)> {
    let pid = task::current_id();
    if pid == 0 {
        return None;
    }
    loop {
        let msg = take_peeked(pid).or_else(|| next_message(pid, hwnd_filter));
        if let Some(m) = msg {
            let is_quit = m.msg == WM_QUIT;
            if write_msg(lpmsg, &m) {
                return Some((m, is_quit));
            }
            return None;
        }
        if !blocking {
            return None;
        }
        unsafe {
            asm!("sti; hlt; cli", options(nomem, nostack));
        }
    }
}

fn peek_message(lpmsg: u64, hwnd_filter: u64, remove: bool) -> bool {
    let pid = task::current_id();
    if pid == 0 || lpmsg == 0 {
        return false;
    }
    let found = if let Some(m) = take_peeked(pid) {
        Some(m)
    } else {
        next_message(pid, hwnd_filter)
    };
    let Some(m) = found else {
        return false;
    };
    if !remove {
        put_peeked(pid, m);
    }
    write_msg(lpmsg, &m)
}

// --- window procedure dispatch ----------------------------------------------

/// Redirects the syscall's user return frame into `wndproc(hwnd, msg, wparam,
/// lparam)`; the window procedure returns through the `add rsp, 0x28; ret`
/// gadget in the stub page, which lands back on the caller's return address.
fn redirect_to_wndproc(
    frame: &mut InterruptFrame,
    wndproc: u64,
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
) -> bool {
    if wndproc == 0 {
        return false;
    }
    let new_rsp = frame.rsp.wrapping_sub(0x30);
    if !api::wr_u64(new_rsp, stubs::DISPATCH_RET_GADGET) {
        return false;
    }
    frame.rsp = new_rsp;
    frame.rip = wndproc;
    frame.rcx = hwnd;
    frame.rdx = msg as u64;
    frame.r8 = wparam;
    frame.r9 = lparam;
    frame.rax = 0;
    true
}

fn destroy_window_internal(pid: u32, hwnd: u64) -> bool {
    let found = GUI.with(|g| {
        let i = window_index(g, hwnd, pid)?;
        if g.windows[i].destroyed {
            return None;
        }
        g.windows[i].destroyed = true;
        g.windows[i].visible = false;
        g.windows[i].paint_pending = false;
        let wid = g.windows[i].wid;
        g.push_posted(
            pid,
            PostedMsg {
                hwnd,
                msg: WM_DESTROY,
                wparam: 0,
                lparam: 0,
                time: now_ms(),
                x: 0,
                y: 0,
            },
        );
        Some(wid)
    });
    match found {
        Some(wid) => {
            let _ = window::close_owned(wid as u64, pid);
            true
        }
        None => false,
    }
}

// --- task cleanup -------------------------------------------------------------

/// Drops every class, window, queue, DC and brush owned by `pid`.
pub fn cleanup_task(pid: u32) {
    if pid == 0 {
        return;
    }
    GUI.with(|g| {
        g.classes.retain(|c| c.owner != pid);
        g.windows.retain(|w| w.owner != pid);
        g.queues.retain(|q| q.owner != pid);
        g.dcs.retain(|d| d.owner != pid);
        g.brushes.retain(|b| b.owner != pid);
    });
}

// --- user32 dispatch ----------------------------------------------------------

pub fn dispatch_user(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let pid = task::current_id();
    let ret: u64 = match stub_id {
        uid::REGISTER_CLASS_A | uid::REGISTER_CLASS_W => {
            let wide = stub_id == uid::REGISTER_CLASS_W;
            register_class(pid, a0, wide)
        }
        uid::CREATE_WINDOW_EX_A | uid::CREATE_WINDOW_EX_W => {
            let wide = stub_id == uid::CREATE_WINDOW_EX_W;
            create_window_ex(pid, frame, a0, a1, a2, wide)
        }
        uid::SHOW_WINDOW => {
            let cmd = a1;
            let r = GUI.with(|g| {
                let Some(i) = window_index(g, a0, pid) else {
                    return None;
                };
                let prev = g.windows[i].visible;
                let vis = cmd != SW_HIDE;
                g.windows[i].visible = vis;
                if vis {
                    g.windows[i].paint_pending = true;
                }
                Some((prev, g.windows[i].wid))
            });
            match r {
                Some((prev, wid)) => {
                    let _ = window::set_visible(wid as u64, pid, cmd != SW_HIDE);
                    prev as u64
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::UPDATE_WINDOW => GUI.with(|g| {
            if let Some(i) = window_index(g, a0, pid) {
                g.windows[i].paint_pending = true;
                1
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }),
        uid::DESTROY_WINDOW => {
            if destroy_window_internal(pid, a0) {
                1
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }
        uid::DEF_WINDOW_PROC_A | uid::DEF_WINDOW_PROC_W => {
            let msg = a1 as u32;
            match msg {
                WM_CLOSE => {
                    destroy_window_internal(pid, a0);
                }
                _ => {}
            }
            0
        }
        uid::GET_MESSAGE_A | uid::GET_MESSAGE_W => match fetch_message(a0, a1, true) {
            Some((_, true)) => 0,
            Some((_, false)) => 1,
            None => u64::MAX,
        },
        uid::PEEK_MESSAGE_A | uid::PEEK_MESSAGE_W => {
            let remove = stack_arg(frame, 5) != 0;
            if peek_message(a0, a1, remove) { 1 } else { 0 }
        }
        uid::TRANSLATE_MESSAGE => {
            let Some(m) = read_msg(a0) else {
                return Win32Action::Value(0);
            };
            if m.msg == WM_KEYDOWN {
                let ch = m.wparam as u32;
                if (0x20..=0x7E).contains(&ch) {
                    GUI.with(|g| {
                        g.push_posted(
                            pid,
                            PostedMsg {
                                hwnd: m.hwnd,
                                msg: WM_CHAR,
                                wparam: ch as u64,
                                lparam: 1,
                                time: now_ms(),
                                x: 0,
                                y: 0,
                            },
                        );
                    });
                }
            }
            1
        }
        uid::DISPATCH_MESSAGE_A | uid::DISPATCH_MESSAGE_W => {
            let Some(m) = read_msg(a0) else {
                return Win32Action::Value(0);
            };
            let proc = GUI.with(|g| wndproc_of(g, m.hwnd, pid).filter(|&p| p != 0));
            if let Some(proc) = proc
                && redirect_to_wndproc(frame, proc, m.hwnd, m.msg, m.wparam, m.lparam)
            {
                return Win32Action::Redirect;
            }
            0
        }
        uid::POST_QUIT_MESSAGE => {
            GUI.with(|g| {
                let qi = g.ensure_queue(pid);
                g.queues[qi].quit = true;
                g.queues[qi].quit_code = a0 as i32;
            });
            0
        }
        uid::POST_MESSAGE_A | uid::POST_MESSAGE_W => {
            let owner = if a0 == 0 {
                Some(pid)
            } else {
                GUI.with(|g| {
                    let i = window_index(g, a0, pid)?;
                    Some(g.windows[i].owner)
                })
            };
            let Some(owner) = owner else {
                set_err(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            GUI.with(|g| {
                g.push_posted(
                    owner,
                    PostedMsg {
                        hwnd: a0,
                        msg: a1 as u32,
                        wparam: a2,
                        lparam: a3,
                        time: now_ms(),
                        x: 0,
                        y: 0,
                    },
                );
            });
            1
        }
        uid::SEND_MESSAGE_A | uid::SEND_MESSAGE_W => {
            let proc = GUI.with(|g| wndproc_of(g, a0, pid).filter(|&p| p != 0));
            if let Some(proc) = proc
                && redirect_to_wndproc(frame, proc, a0, a1 as u32, a2, a3)
            {
                return Win32Action::Redirect;
            }
            0
        }
        uid::MESSAGE_BOX_A | uid::MESSAGE_BOX_W => {
            // Minimal: acknowledge without blocking; the default button is OK.
            ID_OK
        }
        uid::SET_WINDOW_TEXT_A | uid::SET_WINDOW_TEXT_W => {
            let wide = stub_id == uid::SET_WINDOW_TEXT_W;
            let Some(text) = wide_or_ansi(a1, wide) else {
                set_err(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            };
            let title = truncate_title(&text);
            let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
            match wid {
                Some(wid) => {
                    if window::set_title(wid as u64, pid, &title) {
                        1
                    } else {
                        set_err(ERROR_INVALID_PARAMETER);
                        0
                    }
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::INVALIDATE_RECT => GUI.with(|g| {
            if let Some(i) = window_index(g, a0, pid) {
                g.windows[i].paint_pending = true;
                g.windows[i].erase_pending = a2 != 0;
                1
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }),
        uid::BEGIN_PAINT => begin_paint(pid, a0, a1),
        uid::END_PAINT => end_paint(pid, a0, a1),
        uid::GET_CLIENT_RECT => {
            let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
            match wid.and_then(|w| window::info(w)) {
                Some(info) => {
                    let mut raw = [0u8; 16];
                    raw[0..4].copy_from_slice(&0i32.to_le_bytes());
                    raw[4..8].copy_from_slice(&0i32.to_le_bytes());
                    raw[8..12].copy_from_slice(&info.w.to_le_bytes());
                    raw[12..16].copy_from_slice(&info.h.to_le_bytes());
                    if api::wr_bytes(a1, &raw) { 1 } else { 0 }
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::GET_WINDOW_RECT => {
            let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
            match wid.and_then(|w| window::info(w)) {
                Some(info) => {
                    let mut raw = [0u8; 16];
                    raw[0..4].copy_from_slice(&info.x.to_le_bytes());
                    raw[4..8].copy_from_slice(&info.y.to_le_bytes());
                    raw[8..12].copy_from_slice(&(info.x + info.w).to_le_bytes());
                    raw[12..16]
                        .copy_from_slice(&(info.y + crate::ui::theme::TITLEBAR_H + info.h).to_le_bytes());
                    if api::wr_bytes(a1, &raw) { 1 } else { 0 }
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::SET_FOCUS => {
            if GUI.with(|g| window_index(g, a0, pid).is_some()) {
                0
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }
        uid::GET_SYSTEM_METRICS => {
            let (sw, sh) = window::screen_size();
            let v: i32 = match a0 as u32 {
                0 => sw,
                1 => sh,
                2 | 10 => 16,
                3 | 9 => 16,
                4 => crate::ui::theme::TITLEBAR_H,
                5 | 6 => 1,
                7 | 8 => 3,
                11 | 12 | 13 | 14 => 32,
                15 => 20,
                16 => sw,
                17 => sh - crate::ui::theme::TITLEBAR_H,
                _ => 0,
            };
            v as i32 as u64
        }
        uid::LOAD_CURSOR_A => DUMMY_CURSOR,
        uid::LOAD_ICON_A => DUMMY_ICON,
        _ => {
            set_err(ERROR_INVALID_PARAMETER);
            u64::MAX
        }
    };
    Win32Action::Value(ret)
}

fn register_class(pid: u32, ptr: u64, wide: bool) -> u64 {
    let mut raw = [0u8; 72];
    if ptr == 0 || !api::rd_bytes(ptr, &mut raw) {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let wndproc = le64(&raw, 8);
    let hicon = le64(&raw, 32);
    let hcursor = le64(&raw, 40);
    let bg = le64(&raw, 48);
    let name_ptr = le64(&raw, 64);
    let Some(name) = widestr(name_ptr, wide) else {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if name.is_empty() {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    }
    GUI.with(|g| {
        if let Some(atom) = g
            .classes
            .iter()
            .find(|c| c.owner == pid && c.name.eq_ignore_ascii_case(&name))
            .map(|c| c.atom)
        {
            set_err(ERROR_CLASS_ALREADY_EXISTS);
            return atom;
        }
        if g.classes.len() >= MAX_CLASSES {
            set_err(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let atom = g.next_atom;
        g.next_atom += 1;
        g.classes.push(ClassDef {
            owner: pid,
            atom,
            name,
            wndproc,
            bg_brush: bg,
            cursor: hcursor,
            icon: hicon,
        });
        atom
    })
}

fn widestr(ptr: u64, wide: bool) -> Option<String> {
    if ptr == 0 {
        return Some(String::new());
    }
    if wide {
        api::rd_wide(ptr, 256)
    } else {
        ansi_string(ptr)
    }
}

fn create_window_ex(
    pid: u32,
    frame: &InterruptFrame,
    _exstyle: u64,
    class_arg: u64,
    title_ptr: u64,
    wide: bool,
) -> u64 {
    if task::current_caps() & crate::sandbox::CAP_GUI == 0 {
        set_err(ERROR_ACCESS_DENIED);
        return 0;
    }
    let Some((_class_name, wndproc, _bg)) = GUI.with(|g| class_lookup(g, pid, class_arg, wide)) else {
        set_err(ERROR_CLASS_DOES_NOT_EXIST);
        return 0;
    };
    let title = match widestr(title_ptr, wide) {
        Some(t) => truncate_title(&t),
        None => String::new(),
    };
    let mut w = stack_arg(frame, 7) as u32 as i32;
    let mut h = stack_arg(frame, 8) as u32 as i32;
    if w <= 0 || w == 0x8000_0000u32 as i32 {
        w = 320;
    }
    if h <= 0 || h == 0x8000_0000u32 as i32 {
        h = 200;
    }
    let w = w.clamp(8, window::MAX_WIN_W as i32) as u32;
    let h = h.clamp(8, window::MAX_WIN_H as i32) as u32;
    let wid = window::create_current(&title, w, h);
    if wid == u64::MAX {
        set_err(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    GUI.with(|g| {
        if g.windows.len() >= MAX_GUI_WINDOWS {
            set_err(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let hwnd = HWND_BASE + g.next_hwnd;
        g.next_hwnd += 1;
        g.windows.push(W32Window {
            hwnd,
            owner: pid,
            wid: wid as u32,
            wndproc,
            visible: true,
            destroyed: false,
            paint_pending: true,
            erase_pending: true,
        });
        hwnd
    })
}

fn begin_paint(pid: u32, hwnd: u64, lp_paint: u64) -> u64 {
    let info = GUI.with(|g| {
        let i = window_index(g, hwnd, pid)?;
        if g.windows[i].destroyed {
            return None;
        }
        g.windows[i].paint_pending = false;
        let erase = g.windows[i].erase_pending;
        g.windows[i].erase_pending = false;
        let wid = g.windows[i].wid;
        Some((wid, erase))
    });
    let Some((wid, erase)) = info else {
        set_err(ERROR_INVALID_HANDLE);
        return 0;
    };
    let Some(win_info) = window::info(wid) else {
        set_err(ERROR_INVALID_HANDLE);
        return 0;
    };
    let (w, h) = (win_info.w, win_info.h);
    let hdc = GUI.with(|g| {
        if g.dcs.len() >= MAX_DCS {
            return 0;
        }
        let hdc = HDC_BASE + g.next_hdc;
        g.next_hdc += 1;
        g.dcs.push(DcState {
            hdc,
            owner: pid,
            hwnd,
            wid,
            memory: false,
            w,
            h,
            buf: Vec::new(),
            brush: 0,
            text_color: 0x00FF_FFFF,
            bk_color: 0,
            bk_mode: OPAQUE,
        });
        hdc
    });
    if hdc == 0 {
        set_err(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    let mut ps = [0u8; 72];
    ps[0..8].copy_from_slice(&hdc.to_le_bytes());
    ps[8..12].copy_from_slice(&(if erase { 1u32 } else { 0 }).to_le_bytes());
    ps[12..16].copy_from_slice(&0i32.to_le_bytes());
    ps[16..20].copy_from_slice(&0i32.to_le_bytes());
    ps[20..24].copy_from_slice(&w.to_le_bytes());
    ps[24..28].copy_from_slice(&h.to_le_bytes());
    let _ = api::wr_bytes(lp_paint, &ps);
    hdc
}

fn end_paint(pid: u32, _hwnd: u64, lp_paint: u64) -> u64 {
    let mut raw = [0u8; 8];
    if lp_paint == 0 || !api::rd_bytes(lp_paint, &mut raw) {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let hdc = u64::from_le_bytes(raw);
    let wid = GUI.with(|g| {
        let i = g.dcs.iter().position(|d| d.hdc == hdc && d.owner == pid)?;
        let wid = g.dcs[i].wid;
        g.dcs.remove(i);
        Some(wid)
    });
    match wid {
        Some(wid) => {
            let _ = window::present(wid as u64, pid);
            1
        }
        None => {
            set_err(ERROR_INVALID_HANDLE);
            0
        }
    }
}

// --- gdi32 dispatch -----------------------------------------------------------

/// Borrowed drawing destination: the shared window surface or an in-memory DC.
enum Target<'a> {
    Window { va: u64, w: i32, h: i32 },
    Buffer { buf: &'a mut Vec<u32>, w: i32, h: i32 },
}

impl<'a> Target<'a> {
    fn size(&self) -> (i32, i32) {
        match self {
            Target::Window { w, h, .. } => (*w, *h),
            Target::Buffer { w, h, .. } => (*w, *h),
        }
    }

    fn read_row(&self, x: i32, y: i32, out: &mut [u32]) -> bool {
        let (w, h) = self.size();
        if y < 0 || y >= h || x < 0 || x + out.len() as i32 > w {
            return false;
        }
        match self {
            Target::Window { va, w: tw, .. } => {
                let off = (y as u64 * *tw as u64 + x as u64) * 4;
                let mut raw = vec![0u8; out.len() * 4];
                if !task::copy_from_current(*va + off, &mut raw) {
                    return false;
                }
                for (i, v) in out.iter_mut().enumerate() {
                    *v = u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
                }
                true
            }
            Target::Buffer { buf, w: tw, .. } => {
                let base = y as usize * *tw as usize + x as usize;
                let src = buf.as_slice();
                for (i, v) in out.iter_mut().enumerate() {
                    *v = src[base + i];
                }
                true
            }
        }
    }

    fn write_row(&mut self, x: i32, y: i32, row: &[u32]) -> bool {
        let (w, h) = self.size();
        if y < 0 || y >= h || x < 0 || x + row.len() as i32 > w {
            return false;
        }
        match self {
            Target::Window { va, w: tw, .. } => {
                let off = (y as u64 * *tw as u64 + x as u64) * 4;
                let mut raw = vec![0u8; row.len() * 4];
                for (i, v) in row.iter().enumerate() {
                    raw[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
                task::copy_to_current(*va + off, &raw)
            }
            Target::Buffer { buf, w: tw, .. } => {
                let base = y as usize * *tw as usize + x as usize;
                let dst = buf.as_mut_slice();
                dst[base..base + row.len()].copy_from_slice(row);
                true
            }
        }
    }
}

fn dc_size(g: &Gui, idx: usize, pid: u32) -> Option<(i32, i32)> {
    let dc = g.dcs.get(idx)?;
    if dc.owner != pid {
        return None;
    }
    if dc.memory {
        Some((dc.w, dc.h))
    } else {
        let info = window::info(dc.wid)?;
        Some((info.w, info.h))
    }
}

fn with_target<R>(
    g: &mut Gui,
    idx: usize,
    pid: u32,
    f: impl FnOnce(&mut Target) -> R,
) -> Option<R> {
    let dc = g.dcs.get(idx)?;
    if dc.owner != pid {
        return None;
    }
    if dc.memory {
        let (w, h) = (g.dcs[idx].w, g.dcs[idx].h);
        let mut t = Target::Buffer {
            buf: &mut g.dcs[idx].buf,
            w,
            h,
        };
        Some(f(&mut t))
    } else {
        let wid = g.dcs[idx].wid;
        let (va, _len, sw, sh) = window::surface_info(wid as u64, pid)?;
        let mut t = Target::Window {
            va,
            w: sw as i32,
            h: sh as i32,
        };
        Some(f(&mut t))
    }
}

fn dc_index(g: &Gui, hdc: u64, pid: u32) -> Option<usize> {
    g.dcs.iter().position(|d| d.hdc == hdc && d.owner == pid)
}

fn brush_color(g: &Gui, handle: u64) -> Option<u32> {
    if (STOCK_BASE..STOCK_END).contains(&handle) {
        return match handle - STOCK_BASE {
            0 => Some(0x00FF_FFFF),
            1 => Some(0x00C0_C0C0),
            2 => Some(0x0080_8080),
            3 => Some(0x0040_4040),
            4 => Some(0x0000_0000),
            5 => None,
            _ => Some(0x0000_0000),
        };
    }
    g.brushes
        .iter()
        .find(|b| b.handle == handle)
        .map(|b| b.color)
}

fn tgt_fill(t: &mut Target, x0: i32, y0: i32, x1: i32, y1: i32, color: u32) {
    let (w, h) = t.size();
    let x0 = x0.max(0);
    let y0 = y0.max(0);
    let x1 = x1.min(w);
    let y1 = y1.min(h);
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let row = vec![color; (x1 - x0) as usize];
    for y in y0..y1 {
        let _ = t.write_row(x0, y, &row);
    }
}

fn tgt_text(
    t: &mut Target,
    x: i32,
    y: i32,
    text: &str,
    color: u32,
    bk: u32,
    bk_mode: u32,
    clip: (i32, i32, i32, i32),
) {
    let (tw, th) = t.size();
    let (cl, ct, cr, cb) = clip;
    let mut px = x;
    for ch in text.chars() {
        let g = crate::font::glyph(ch);
        for gy in 0..GLYPH_H {
            let py = y + gy;
            if py < 0 || py >= th || py < ct || py >= cb {
                continue;
            }
            let gx0 = px.max(0).max(cl);
            let gx1 = (px + GLYPH_W).min(tw).min(cr);
            if gx0 >= gx1 {
                continue;
            }
            let len = (gx1 - gx0) as usize;
            let mut row = vec![0u32; len];
            if !t.read_row(gx0, py, &mut row) {
                continue;
            }
            for (i, v) in row.iter_mut().enumerate() {
                let gxx = gx0 + i as i32 - px;
                if gxx < 0 || gxx >= GLYPH_W {
                    continue;
                }
                let a = g[gy as usize * crate::font::GLYPH_WIDTH + gxx as usize] as u32;
                if a == 0 {
                    if bk_mode == OPAQUE {
                        *v = bk;
                    }
                } else {
                    let base = if bk_mode == OPAQUE { bk } else { *v };
                    *v = blend(base, color, a);
                }
            }
            let _ = t.write_row(gx0, py, &row);
        }
        px += GLYPH_W;
    }
}

fn text_dimensions(text: &str) -> (i32, i32) {
    (text.chars().count() as i32 * GLYPH_W, GLYPH_H)
}

pub fn dispatch_gdi(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let pid = task::current_id();
    let ret: u64 = match stub_id {
        gid::GET_DC => {
            let info = GUI.with(|g| {
                let i = window_index(g, a0, pid)?;
                let wid = g.windows[i].wid;
                Some((a0, wid))
            });
            match info {
                Some((hwnd, wid)) => {
                    let Some(win_info) = window::info(wid) else {
                        set_err(ERROR_INVALID_HANDLE);
                        return Win32Action::Value(0);
                    };
                    GUI.with(|g| {
                        if g.dcs.len() >= MAX_DCS {
                            return 0;
                        }
                        let hdc = HDC_BASE + g.next_hdc;
                        g.next_hdc += 1;
                        g.dcs.push(DcState {
                            hdc,
                            owner: pid,
                            hwnd,
                            wid,
                            memory: false,
                            w: win_info.w,
                            h: win_info.h,
                            buf: Vec::new(),
                            brush: 0,
                            text_color: 0x00FF_FFFF,
                            bk_color: 0,
                            bk_mode: OPAQUE,
                        });
                        hdc
                    })
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        gid::RELEASE_DC | gid::DELETE_DC => {
            let hdc = if stub_id == gid::DELETE_DC { a0 } else { a1 };
            GUI.with(|g| {
                if let Some(i) = dc_index(g, hdc, pid) {
                    g.dcs.remove(i);
                    1
                } else {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            })
        }
        gid::CREATE_COMPATIBLE_DC => {
            let mut dims = (64i32, 64i32);
            GUI.with(|g| {
                if let Some(i) = dc_index(g, a0, pid)
                    && let Some((w, h)) = dc_size(g, i, pid)
                {
                    dims = (w, h);
                }
            });
            let (w, h) = (dims.0.clamp(8, 1280), dims.1.clamp(8, 1024));
            GUI.with(|g| {
                if g.dcs.len() >= MAX_DCS {
                    set_err(ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
                let hdc = HDC_BASE + g.next_hdc;
                g.next_hdc += 1;
                g.dcs.push(DcState {
                    hdc,
                    owner: pid,
                    hwnd: 0,
                    wid: 0,
                    memory: true,
                    w,
                    h,
                    buf: vec![0u32; (w as usize) * (h as usize)],
                    brush: 0,
                    text_color: 0x00FF_FFFF,
                    bk_color: 0,
                    bk_mode: OPAQUE,
                });
                hdc
            })
        }
        gid::CREATE_SOLID_BRUSH => GUI.with(|g| {
            if g.brushes.len() >= MAX_BRUSHES {
                set_err(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
            let handle = HBRUSH_BASE + g.next_brush;
            g.next_brush += 1;
            g.brushes.push(BrushObj {
                handle,
                owner: pid,
                color: colorref_to_pixel(a0 as u32),
            });
            handle
        }),
        gid::SELECT_OBJECT => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            if a1 == 0 {
                return 0;
            }
            let old = g.dcs[i].brush;
            g.dcs[i].brush = a1;
            old
        }),
        gid::DELETE_OBJECT => GUI.with(|g| {
            if let Some(i) = g
                .brushes
                .iter()
                .position(|b| b.handle == a0 && b.owner == pid)
            {
                g.brushes.remove(i);
                1
            } else if (STOCK_BASE..STOCK_END).contains(&a0) {
                0
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }),
        gid::FILL_RECT => {
            let mut raw = [0u8; 16];
            if a1 == 0 || !api::rd_bytes(a1, &mut raw) {
                set_err(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let left = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let top = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let right = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let bottom = i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let color = match brush_color(g, a2) {
                    Some(c) => c,
                    None => return 1,
                };
                match with_target(g, idx, pid, |t| tgt_fill(t, left, top, right, bottom, color)) {
                    Some(_) => 1,
                    None => 0,
                }
            })
        }
        gid::RECTANGLE => {
            let bottom = stack_arg(frame, 5) as i32;
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let brush = g.dcs[idx].brush;
                let color = brush_color(g, brush).unwrap_or(0x0000_0000);
                let (l, t, r, b) = (a1 as i32, a2 as i32, a3 as i32, bottom);
                if r <= l || b <= t {
                    return 1;
                }
                match with_target(g, idx, pid, |tgt| {
                    tgt_fill(tgt, l, t, r, t + 1, color);
                    tgt_fill(tgt, l, b - 1, r, b, color);
                    tgt_fill(tgt, l, t, l + 1, b, color);
                    tgt_fill(tgt, r - 1, t, r, b, color);
                }) {
                    Some(_) => 1,
                    None => 0,
                }
            })
        }
        gid::TEXT_OUT_A => {
            let cch = stack_arg(frame, 5) as i32;
            let text = match ansi_string(a3) {
                Some(s) => s,
                None => {
                    set_err(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                }
            };
            let text: String = if cch >= 0 {
                text.chars().take(cch as usize).collect()
            } else {
                text
            };
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let (color, bk, mode) = (g.dcs[idx].text_color, g.dcs[idx].bk_color, g.dcs[idx].bk_mode);
                let clip = match with_target(g, idx, pid, |t| t.size()) {
                    Some((w, h)) => (0, 0, w, h),
                    None => return 0,
                };
                match with_target(g, idx, pid, |t| {
                    tgt_text(t, a1 as i32, a2 as i32, &text, color, bk, mode, clip)
                }) {
                    Some(_) => 1,
                    None => 0,
                }
            })
        }
        gid::DRAW_TEXT_A => {
            let cch = a2 as i32;
            let format = stack_arg(frame, 5) as u32;
            let mut raw = [0u8; 16];
            if a3 == 0 || !api::rd_bytes(a3, &mut raw) {
                set_err(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let l = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let t = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let r = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let b = i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            let text = match ansi_string(a1) {
                Some(s) => s,
                None => {
                    set_err(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                }
            };
            let text: String = if cch >= 0 {
                text.chars().take(cch as usize).collect()
            } else {
                text
            };
            let (tw, th) = text_dimensions(&text);
            let mut x = l;
            let mut y = t;
            if format & DT_CENTER != 0 {
                x = l + ((r - l) - tw) / 2;
            } else if format & DT_RIGHT != 0 {
                x = r - tw;
            }
            if format & DT_VCENTER != 0 {
                y = t + ((b - t) - th) / 2;
            }
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let (color, bk, mode) = (g.dcs[idx].text_color, g.dcs[idx].bk_color, g.dcs[idx].bk_mode);
                match with_target(g, idx, pid, |tgt| {
                    tgt_text(tgt, x, y, &text, color, bk, mode, (l, t, r, b))
                }) {
                    Some(_) => th as u64,
                    None => 0,
                }
            })
        }
        gid::SET_TEXT_COLOR => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            let old = g.dcs[i].text_color;
            g.dcs[i].text_color = colorref_to_pixel(a1 as u32);
            pixel_to_colorref(old) as u64
        }),
        gid::SET_BK_MODE => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            let old = g.dcs[i].bk_mode;
            g.dcs[i].bk_mode = if a1 as u32 == TRANSPARENT { TRANSPARENT } else { OPAQUE };
            old as u64
        }),
        gid::SET_BK_COLOR => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            let old = g.dcs[i].bk_color;
            g.dcs[i].bk_color = colorref_to_pixel(a1 as u32);
            pixel_to_colorref(old) as u64
        }),
        gid::BIT_BLT => {
            let cy = stack_arg(frame, 5) as i32;
            let src_hdc = stack_arg(frame, 6);
            let sx = stack_arg(frame, 7) as i32;
            let sy = stack_arg(frame, 8) as i32;
            let dx = a1 as i32;
            let dy = a2 as i32;
            let cx = a3 as i32;
            GUI.with(|g| {
                let (Some(dst_idx), Some(src_idx)) =
                    (dc_index(g, a0, pid), dc_index(g, src_hdc, pid))
                else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let (Some((sw, sh)), Some((dw, dh))) =
                    (dc_size(g, src_idx, pid), dc_size(g, dst_idx, pid))
                else {
                    return 0;
                };
                let (mut sx, mut sy, mut dx, mut dy) = (sx, sy, dx, dy);
                let (mut cw, mut ch) = (cx, cy);
                if sx < 0 {
                    dx -= sx;
                    cw += sx;
                    sx = 0;
                }
                if sy < 0 {
                    dy -= sy;
                    ch += sy;
                    sy = 0;
                }
                if dx < 0 {
                    sx -= dx;
                    cw += dx;
                    dx = 0;
                }
                if dy < 0 {
                    sy -= dy;
                    ch += dy;
                    dy = 0;
                }
                cw = cw.min(sw - sx).min(dw - dx);
                ch = ch.min(sh - sy).min(dh - dy);
                if cw <= 0 || ch <= 0 {
                    return 1;
                }
                let mut pixels = Vec::with_capacity((cw as usize) * (ch as usize));
                let ok = with_target(g, src_idx, pid, |t| {
                    for row in 0..ch {
                        let mut line = vec![0u32; cw as usize];
                        if !t.read_row(sx, sy + row, &mut line) {
                            return false;
                        }
                        pixels.extend_from_slice(&line);
                    }
                    true
                });
                if ok != Some(true) {
                    return 0;
                }
                let ok2 = with_target(g, dst_idx, pid, |t| {
                    for row in 0..ch {
                        let start = (row as usize) * (cw as usize);
                        if !t.write_row(dx, dy + row, &pixels[start..start + cw as usize]) {
                            return false;
                        }
                    }
                    true
                });
                if ok2 == Some(true) { 1 } else { 0 }
            })
        }
        gid::GET_STOCK_OBJECT => {
            let idx = a0 as u32 as u64;
            if idx < (STOCK_END - STOCK_BASE) {
                STOCK_BASE + idx
            } else {
                set_err(ERROR_INVALID_PARAMETER);
                0
            }
        }
        _ => {
            set_err(ERROR_INVALID_PARAMETER);
            u64::MAX
        }
    };
    Win32Action::Value(ret)
}
