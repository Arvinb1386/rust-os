//! Kernel window manager for ring-3 GUI applications.
//!
//! A ring-3 task creates a window with `SYS_WIN_CREATE`; the kernel allocates a
//! page-backed pixel surface (`w * h * 4` bytes, `0x00RRGGBB` per pixel), maps
//! those pages into the owning task's address space (`SYS_WIN_SURFACE` returns
//! the user pointer) and keeps the window in a small per-task table. The task
//! paints into the shared pages and calls `SYS_WIN_PRESENT`; the desktop
//! compositor (`src/gui`) draws every visible task window on top of the built-in
//! apps with the same glass/clay chrome, and routes mouse/keyboard input into
//! each window's event queue (`SYS_WIN_POLL`).
//!
//! This module owns:
//! - the window table (title, content w/h, screen x/y, z-order, focus, visible
//!   and dirty flags, user mapping, surface frames) and the event ring per window;
//! - hit testing, dragging, focus/z-order and event synthesis for the compositor
//!   (`dispatch_mouse_*`, `dispatch_key`) as well as the headless self-test;
//! - cleanup when a window is closed or its owning task exits.
//!
//! Event layout (`WinEvent`, 24 bytes, little-endian):
//! ```text
//! offset  size  field
//!   0      4    kind    (0 none, 1 mouse move, 2 mouse down, 3 mouse up,
//!                        4 key down, 5 key up, 6 close request)
//!   4      4    buttons (bit 0 left, bit 1 right, bit 2 middle)
//!   8      4    x       content-relative x for mouse events
//!  12      4    y       content-relative y for mouse events
//!  16      4    key     unicode scalar for key events, button bit for mouse
//!  20      4    pad     reserved, zero
//! ```

use core::ptr;

use alloc::string::String;
use alloc::vec::Vec;

use crate::memory;
use crate::task::{self, IrqLock};
use crate::ui::theme::TITLEBAR_H;
use crate::vmm;

pub const MAX_WINDOWS: usize = 8;
pub const MAX_WINDOWS_PER_TASK: usize = 4;
pub const MAX_TITLE_LEN: usize = 48;
pub const MAX_WIN_W: u32 = 1024;
pub const MAX_WIN_H: u32 = 1024;
/// Largest surface, in 4 KiB pages (1 MiB).
pub const MAX_SURFACE_PAGES: usize = 256;
pub const EVENT_QUEUE_LEN: usize = 64;
const FRAME_PIXELS: usize = 1024;

pub const EV_NONE: u32 = 0;
pub const EV_MOUSE_MOVE: u32 = 1;
pub const EV_MOUSE_DOWN: u32 = 2;
pub const EV_MOUSE_UP: u32 = 3;
pub const EV_KEY_DOWN: u32 = 4;
pub const EV_KEY_UP: u32 = 5;
pub const EV_CLOSE: u32 = 6;

pub const BTN_LEFT: u32 = 1;

/// Input event delivered to a ring-3 window (`SYS_WIN_POLL`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinEvent {
    pub kind: u32,
    pub buttons: u32,
    pub x: i32,
    pub y: i32,
    pub key: u32,
    pub pad: u32,
}

impl WinEvent {
    pub const EMPTY: WinEvent = WinEvent {
        kind: EV_NONE,
        buttons: 0,
        x: 0,
        y: 0,
        key: 0,
        pad: 0,
    };
}

/// Window metadata copied out for the compositor and the self-test.
#[derive(Clone)]
pub struct WinInfo {
    pub wid: u32,
    pub owner: u32,
    pub title: String,
    /// Screen x of the outer window rect.
    pub x: i32,
    /// Screen y of the outer window rect (title bar top).
    pub y: i32,
    pub w: i32,
    /// Content height (the outer rect is `TITLEBAR_H + h` tall).
    pub h: i32,
    pub focused: bool,
    pub visible: bool,
    #[allow(dead_code)]
    pub dirty: bool,
    pub z: u32,
}

impl WinInfo {
    /// Screen position of content (0,0): below the title bar.
    pub fn content_origin(&self) -> (i32, i32) {
        (self.x, self.y + TITLEBAR_H)
    }
}

/// A visible window plus a copy of its pixels, ready to blit.
pub struct WinRender {
    pub info: WinInfo,
    pub pixels: Vec<u32>,
}

struct Win {
    wid: u32,
    owner: u32,
    title: String,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    z: u32,
    visible: bool,
    dirty: bool,
    focused: bool,
    user_va: u64,
    frames: Vec<u64>,
    ev_head: usize,
    ev_len: usize,
    events: [WinEvent; EVENT_QUEUE_LEN],
}

impl Win {
    fn rect_contains(&self, mx: i32, my: i32) -> bool {
        mx >= self.x && mx < self.x + self.w && my >= self.y && my < self.y + TITLEBAR_H + self.h
    }

    fn in_content(&self, mx: i32, my: i32) -> bool {
        mx >= self.x && mx < self.x + self.w && my >= self.y + TITLEBAR_H && my < self.y + TITLEBAR_H + self.h
    }

    fn push_event(&mut self, ev: WinEvent) {
        if self.ev_len == EVENT_QUEUE_LEN {
            self.ev_head = (self.ev_head + 1) % EVENT_QUEUE_LEN;
            self.ev_len -= 1;
        }
        let idx = (self.ev_head + self.ev_len) % EVENT_QUEUE_LEN;
        self.events[idx] = ev;
        self.ev_len += 1;
    }

    fn pop_event(&mut self) -> Option<WinEvent> {
        if self.ev_len == 0 {
            return None;
        }
        let ev = self.events[self.ev_head];
        self.ev_head = (self.ev_head + 1) % EVENT_QUEUE_LEN;
        self.ev_len -= 1;
        Some(ev)
    }

    fn pages(&self) -> usize {
        self.frames.len()
    }

    fn pixel(&self, px: i32, py: i32) -> Option<u32> {
        if px < 0 || py < 0 || px >= self.w || py >= self.h {
            return None;
        }
        let idx = (py as usize) * (self.w as usize) + (px as usize);
        let frame = idx / FRAME_PIXELS;
        let off = (idx % FRAME_PIXELS) * 4;
        let phys = *self.frames.get(frame)?;
        let hhdm = memory::hhdm_offset();
        Some(unsafe { ptr::read_volatile((hhdm + phys + off as u64) as *const u32) })
    }

    fn copy_pixels(&self) -> Vec<u32> {
        let count = (self.w as usize) * (self.h as usize);
        let mut out = Vec::with_capacity(count);
        let hhdm = memory::hhdm_offset();
        for f in &self.frames {
            let per = *f;
            let n = FRAME_PIXELS.min(count - out.len());
            for i in 0..n {
                let v = unsafe { ptr::read_volatile((hhdm + per + (i * 4) as u64) as *const u32) };
                out.push(v);
            }
            if out.len() >= count {
                break;
            }
        }
        out.truncate(count);
        out
    }
}

struct Wm {
    windows: [Option<Win>; MAX_WINDOWS],
    next_wid: u32,
    next_z: u32,
    screen_w: i32,
    screen_h: i32,
    drag: Option<(u32, i32, i32)>,
    capture: Option<u32>,
    wm_dirty: bool,
}

impl Wm {
    const fn new() -> Self {
        Self {
            windows: [const { None }; MAX_WINDOWS],
            next_wid: 1,
            next_z: 1,
            screen_w: 1024,
            screen_h: 768,
            drag: None,
            capture: None,
            wm_dirty: false,
        }
    }

    fn find(&self, wid: u32) -> Option<usize> {
        self.windows
            .iter()
            .position(|w| matches!(w, Some(w) if w.wid == wid))
    }

    fn find_owned(&self, wid: u32, owner: u32) -> Option<usize> {
        self.windows
            .iter()
            .position(|w| matches!(w, Some(w) if w.wid == wid && w.owner == owner))
    }

    fn owner_count(&self, owner: u32) -> usize {
        self.windows
            .iter()
            .filter(|w| matches!(w, Some(w) if w.owner == owner))
            .count()
    }

    fn topmost_at(&self, mx: i32, my: i32) -> Option<usize> {
        let mut best: Option<(usize, u32)> = None;
        for (i, w) in self.windows.iter().enumerate() {
            if let Some(w) = w
                && w.visible
                && w.rect_contains(mx, my)
                && best.is_none_or(|(_, bz)| w.z > bz)
            {
                best = Some((i, w.z));
            }
        }
        best.map(|(i, _)| i)
    }

    fn focus_only(&mut self, wid: u32) {
        for w in self.windows.iter_mut().flatten() {
            let f = w.wid == wid;
            if w.focused != f {
                w.focused = f;
                w.dirty = true;
            }
        }
        self.wm_dirty = true;
    }

    fn raise(&mut self, i: usize) {
        self.next_z = self.next_z.wrapping_add(1);
        if let Some(w) = self.windows[i].as_mut() {
            w.z = self.next_z;
            self.wm_dirty = true;
        }
    }

    fn remove_at(&mut self, i: usize) -> Option<Win> {
        let taken = self.windows[i].take();
        if let Some(w) = &taken {
            if self.capture == Some(w.wid) {
                self.capture = None;
            }
            if matches!(self.drag, Some((d, _, _)) if d == w.wid) {
                self.drag = None;
            }
            self.wm_dirty = true;
        }
        taken
    }
}

static WM: IrqLock<Wm> = IrqLock::new(Wm::new());

/// Records the screen size used to clamp dragged windows.
pub fn set_screen(w: usize, h: usize) {
    WM.with(|wm| {
        wm.screen_w = w as i32;
        wm.screen_h = h as i32;
    });
}

/// Resizes the surface for `(w, h)` pixels, or `None` when the title or size is
/// invalid or too large.
fn surface_pages(w: u32, h: u32) -> Option<usize> {
    if !(8..=MAX_WIN_W).contains(&w) || !(8..=MAX_WIN_H).contains(&h) {
        return None;
    }
    let bytes = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
    let pages = bytes.div_ceil(vmm::PAGE as usize);
    if pages == 0 || pages > MAX_SURFACE_PAGES {
        return None;
    }
    Some(pages)
}

/// `SYS_WIN_CREATE`: creates a window owned by the calling task, allocates and
/// maps its pixel surface and focuses it. Returns the window id or `u64::MAX`.
pub fn create_current(title: &str, w: u32, h: u32) -> u64 {
    let owner = task::current_id();
    if owner == 0 || title.len() > MAX_TITLE_LEN {
        return u64::MAX;
    }
    let Some(pages) = surface_pages(w, h) else {
        return u64::MAX;
    };
    let hhdm = memory::hhdm_offset();
    let mut frames: Vec<u64> = Vec::with_capacity(pages);
    for _ in 0..pages {
        let Some(f) = memory::alloc_frame() else {
            for f in frames {
                memory::free_frame(f);
            }
            return u64::MAX;
        };
        unsafe {
            ptr::write_bytes((hhdm + f) as *mut u8, 0, vmm::PAGE as usize);
        }
        frames.push(f);
    }
    let Some(user_va) = task::map_frames_current(&frames) else {
        for f in frames {
            memory::free_frame(f);
        }
        return u64::MAX;
    };
    let title_string = String::from(title);
    let wid = WM.with(|wm| {
        if wm.owner_count(owner) >= MAX_WINDOWS_PER_TASK {
            return 0;
        }
        let Some(slot) = wm.windows.iter().position(|w| w.is_none()) else {
            return 0;
        };
        let wid = wm.next_wid;
        wm.next_wid = wm.next_wid.wrapping_add(1).max(1);
        wm.next_z = wm.next_z.wrapping_add(1);
        let z = wm.next_z;
        let n = wm.windows.iter().flatten().count() as i32;
        let x = 56 + (n % 5) * 30;
        let y = 64 + (n % 5) * 26;
        for w in wm.windows.iter_mut().flatten() {
            w.focused = false;
        }
        wm.windows[slot] = Some(Win {
            wid,
            owner,
            title: title_string,
            x,
            y,
            w: w as i32,
            h: h as i32,
            z,
            visible: true,
            dirty: true,
            focused: true,
            user_va,
            frames,
            ev_head: 0,
            ev_len: 0,
            events: [WinEvent::EMPTY; EVENT_QUEUE_LEN],
        });
        wm.wm_dirty = true;
        wid
    });
    if wid == 0 {
        task::unmap_frames_current(user_va, pages);
        return u64::MAX;
    }
    wid as u64
}

/// `SYS_WIN_SURFACE`: returns `(ptr, byte_len, width, height)` for the shared
/// pixel buffer of a window owned by the calling task.
pub fn surface_info(wid: u64, owner: u32) -> Option<(u64, u64, u32, u32)> {
    WM.with(|wm| {
        let i = wm.find_owned(wid as u32, owner)?;
        let w = wm.windows[i].as_ref()?;
        let len = (w.w as u64) * (w.h as u64) * 4;
        Some((w.user_va, len, w.w as u32, w.h as u32))
    })
}

/// `SYS_WIN_PRESENT`: marks the window dirty so the compositor repaints it.
pub fn present(wid: u64, owner: u32) -> bool {
    WM.with(|wm| {
        let Some(i) = wm.find_owned(wid as u32, owner) else {
            return false;
        };
        if let Some(w) = wm.windows[i].as_mut() {
            w.visible = true;
            w.dirty = true;
            wm.wm_dirty = true;
            true
        } else {
            false
        }
    })
}

/// `SYS_WIN_TITLE`: replaces the window title.
pub fn set_title(wid: u64, owner: u32, title: &str) -> bool {
    if title.len() > MAX_TITLE_LEN {
        return false;
    }
    WM.with(|wm| {
        let Some(i) = wm.find_owned(wid as u32, owner) else {
            return false;
        };
        if let Some(w) = wm.windows[i].as_mut() {
            w.title = String::from(title);
            w.dirty = true;
            wm.wm_dirty = true;
            true
        } else {
            false
        }
    })
}

/// `SYS_WIN_CLOSE`: destroys a window owned by the calling task and frees its
/// surface (the user mapping is torn down here too).
pub fn close_owned(wid: u64, owner: u32) -> bool {
    let removed = WM.with(|wm| {
        let Some(i) = wm.find_owned(wid as u32, owner) else {
            return None;
        };
        wm.remove_at(i)
    });
    match removed {
        Some(w) => {
            task::unmap_frames_current(w.user_va, w.pages());
            true
        }
        None => false,
    }
}

/// `SYS_WIN_POLL`: drains up to `max` queued events for a window owned by the
/// calling task into `buf` (each entry is a 24-byte [`WinEvent`]). Returns the
/// number of events copied, 0 when the queue is empty, or `u64::MAX` on error.
pub fn poll_current(wid: u64, owner: u32, buf: u64, max: u64) -> u64 {
    let max = (max as usize).min(EVENT_QUEUE_LEN);
    let events: Vec<WinEvent> = WM.with(|wm| {
        let mut out = Vec::new();
        let Some(i) = wm.find_owned(wid as u32, owner) else {
            return out;
        };
        if let Some(w) = wm.windows[i].as_mut() {
            while out.len() < max {
                match w.pop_event() {
                    Some(ev) => out.push(ev),
                    None => break,
                }
            }
        }
        out
    });
    if events.is_empty() {
        return 0;
    }
    let mut raw = [0u8; EVENT_QUEUE_LEN * 24];
    for (i, ev) in events.iter().enumerate() {
        let b = &mut raw[i * 24..i * 24 + 24];
        b[0..4].copy_from_slice(&ev.kind.to_le_bytes());
        b[4..8].copy_from_slice(&ev.buttons.to_le_bytes());
        b[8..12].copy_from_slice(&ev.x.to_le_bytes());
        b[12..16].copy_from_slice(&ev.y.to_le_bytes());
        b[16..20].copy_from_slice(&ev.key.to_le_bytes());
        b[20..24].copy_from_slice(&ev.pad.to_le_bytes());
    }
    let len = events.len();
    if !task::copy_to_current(buf, &raw[..len * 24]) {
        return u64::MAX;
    }
    len as u64
}

/// Removes every window owned by `pid`. Called from task teardown paths while the
/// scheduler lock is held; the task's address space teardown frees the surface
/// frames, so only the window records are dropped here.
pub fn close_all_for_task(pid: u32) {
    if pid == 0 {
        return;
    }
    WM.with(|wm| {
        for i in 0..MAX_WINDOWS {
            if matches!(&wm.windows[i], Some(w) if w.owner == pid) {
                wm.remove_at(i);
            }
        }
    });
}

/// Removes every window in the system (used when tests kill all tasks).
pub fn close_all() {
    WM.with(|wm| {
        for i in 0..MAX_WINDOWS {
            wm.remove_at(i);
        }
    });
}

/// Resets the window manager to its initial state (self-test cleanup).
pub fn reset() {
    close_all();
    WM.with(|wm| {
        wm.drag = None;
        wm.capture = None;
        wm.wm_dirty = false;
    });
}

/// Returns true when a window changed since the last call, clearing the dirty
/// flags (the compositor uses this to schedule a repaint).
pub fn take_dirty() -> bool {
    WM.with(|wm| {
        let mut any = wm.wm_dirty;
        for w in wm.windows.iter_mut().flatten() {
            if w.dirty {
                any = true;
                w.dirty = false;
            }
        }
        wm.wm_dirty = false;
        any
    })
}

fn info_of(w: &Win) -> WinInfo {
    WinInfo {
        wid: w.wid,
        owner: w.owner,
        title: w.title.clone(),
        x: w.x,
        y: w.y,
        w: w.w,
        h: w.h,
        focused: w.focused,
        visible: w.visible,
        dirty: w.dirty,
        z: w.z,
    }
}

/// Metadata of every window, in z-order (bottom first).
pub fn list() -> Vec<WinInfo> {
    WM.with(|wm| {
        let mut out: Vec<WinInfo> = wm.windows.iter().flatten().map(info_of).collect();
        out.sort_by_key(|w| w.z);
        out
    })
}

/// Windows owned by one task, in z-order.
pub fn windows_for_owner(pid: u32) -> Vec<WinInfo> {
    let mut out = list();
    out.retain(|w| w.owner == pid);
    out
}

pub fn count() -> usize {
    WM.with(|wm| wm.windows.iter().flatten().count())
}

/// First visible window owned by `pid`.
pub fn first_for_owner(pid: u32) -> Option<WinInfo> {
    windows_for_owner(pid).into_iter().next()
}

/// Looks up one window's metadata by id.
pub fn info(wid: u32) -> Option<WinInfo> {
    WM.with(|wm| {
        let i = wm.find(wid)?;
        wm.windows[i].as_ref().map(info_of)
    })
}

/// Reads one surface pixel of a window (kernel-side view of the shared buffer).
pub fn pixel_of(wid: u32, x: i32, y: i32) -> Option<u32> {
    WM.with(|wm| {
        let i = wm.find(wid)?;
        wm.windows[i].as_ref()?.pixel(x, y)
    })
}

/// Visible windows with a copy of their pixels, bottom-to-top, for compositing.
pub fn render_windows() -> Vec<WinRender> {
    WM.with(|wm| {
        let mut order: Vec<usize> = (0..MAX_WINDOWS)
            .filter(|&i| matches!(&wm.windows[i], Some(w) if w.visible))
            .collect();
        order.sort_by_key(|&i| wm.windows[i].as_ref().map(|w| w.z).unwrap_or(0));
        let mut out = Vec::new();
        for i in order {
            if let Some(w) = wm.windows[i].as_ref() {
                out.push(WinRender {
                    info: info_of(w),
                    pixels: w.copy_pixels(),
                });
            }
        }
        out
    })
}

/// True when a task window is currently focused (keyboard goes there).
pub fn has_focus() -> bool {
    WM.with(|wm| wm.windows.iter().flatten().any(|w| w.focused && w.visible))
}

/// Drops keyboard focus from every task window (when the user clicks the desktop
/// or a built-in app window).
pub fn clear_focus() {
    WM.with(|wm| {
        let mut any = false;
        for w in wm.windows.iter_mut().flatten() {
            if w.focused {
                w.focused = false;
                w.dirty = true;
                any = true;
            }
        }
        if any {
            wm.wm_dirty = true;
        }
    });
}

/// Topmost visible window under screen position `(mx, my)`, if any.
pub fn topmost_at(mx: i32, my: i32) -> Option<WinInfo> {
    WM.with(|wm| {
        let i = wm.topmost_at(mx, my)?;
        wm.windows[i].as_ref().map(info_of)
    })
}

pub fn is_dragging() -> bool {
    WM.with(|wm| wm.drag.is_some())
}

fn rel(w: &Win, mx: i32, my: i32) -> (i32, i32) {
    (mx - w.x, my - (w.y + TITLEBAR_H))
}

/// Handles a left-button press at screen `(mx, my)`: focus + raise the hit window,
/// start a title-bar drag, queue a close request on the close dot, or deliver a
/// content click (`EV_MOUSE_DOWN`) to the window's event queue.
pub fn dispatch_mouse_down(mx: i32, my: i32) {
    WM.with(|wm| {
        let Some(i) = wm.topmost_at(mx, my) else {
            for w in wm.windows.iter_mut().flatten() {
                w.focused = false;
            }
            wm.wm_dirty = true;
            return;
        };
        wm.raise(i);
        let wid = wm.windows[i].as_ref().map(|w| w.wid).unwrap_or(0);
        wm.focus_only(wid);
        let (close_cx, close_cy, local) = {
            let w = wm.windows[i].as_ref().expect("checked");
            (w.x + w.w - 22, w.y + TITLEBAR_H / 2, rel(w, mx, my))
        };
        let dx = mx - close_cx;
        let dy = my - close_cy;
        let on_close = dx * dx + dy * dy <= 100;
        if on_close {
            if let Some(w) = wm.windows[i].as_mut() {
                w.push_event(WinEvent {
                    kind: EV_CLOSE,
                    ..WinEvent::EMPTY
                });
            }
            return;
        }
        let (titlebar_bottom, win_x, win_y) = {
            let w = wm.windows[i].as_ref().expect("checked");
            (w.y + TITLEBAR_H, w.x, w.y)
        };
        if my < titlebar_bottom {
            wm.drag = Some((wid, mx - win_x, my - win_y));
            wm.wm_dirty = true;
            return;
        }
        wm.capture = Some(wid);
        if let Some(w) = wm.windows[i].as_mut() {
            w.push_event(WinEvent {
                kind: EV_MOUSE_DOWN,
                buttons: BTN_LEFT,
                x: local.0,
                y: local.1,
                key: BTN_LEFT,
                pad: 0,
            });
        }
    });
}

/// Handles a left-button release at screen `(mx, my)`: ends a drag, or delivers
/// `EV_MOUSE_UP` to the window that received the press.
pub fn dispatch_mouse_up(mx: i32, my: i32) {
    WM.with(|wm| {
        if wm.drag.take().is_some() {
            wm.wm_dirty = true;
            return;
        }
        let Some(wid) = wm.capture.take() else {
            return;
        };
        if let Some(i) = wm.find(wid)
            && let Some(w) = wm.windows[i].as_mut()
        {
            let (rx, ry) = rel(w, mx, my);
            w.push_event(WinEvent {
                kind: EV_MOUSE_UP,
                buttons: 0,
                x: rx,
                y: ry,
                key: BTN_LEFT,
                pad: 0,
            });
        }
    });
}

/// Handles pointer motion at screen `(mx, my)`: drags the grabbed window or sends
/// `EV_MOUSE_MOVE` to the captured/hovered window.
pub fn dispatch_mouse_move(mx: i32, my: i32) {
    WM.with(|wm| {
        if let Some((wid, ox, oy)) = wm.drag {
            let (screen_w, screen_h) = (wm.screen_w, wm.screen_h);
            let mut moved = false;
            if let Some(i) = wm.find(wid)
                && let Some(w) = wm.windows[i].as_mut()
            {
                let max_x = (screen_w - w.w).max(0);
                let max_y = (screen_h - w.h - TITLEBAR_H).max(0);
                let nx = (mx - ox).clamp(0, max_x);
                let ny = (my - oy).clamp(0, max_y);
                if w.x != nx || w.y != ny {
                    w.x = nx;
                    w.y = ny;
                    moved = true;
                }
            }
            if moved {
                wm.wm_dirty = true;
            }
            return;
        }
        let target = wm.capture;
        let i = match target {
            Some(wid) => wm.find(wid),
            None => wm.topmost_at(mx, my),
        };
        if let Some(i) = i
            && let Some(w) = wm.windows[i].as_mut()
            && (w.capture_match(target) || w.in_content(mx, my))
        {
            let (rx, ry) = rel(w, mx, my);
            w.push_event(WinEvent {
                kind: EV_MOUSE_MOVE,
                buttons: if target.is_some() { BTN_LEFT } else { 0 },
                x: rx,
                y: ry,
                key: 0,
                pad: 0,
            });
        }
    });
}

impl Win {
    fn capture_match(&self, capture: Option<u32>) -> bool {
        capture.is_some_and(|wid| wid == self.wid)
    }
}

/// Delivers a key press/release to the focused window's event queue. `code` is
/// the character's unicode scalar (or a small control code).
pub fn dispatch_key(code: u32, down: bool) {
    WM.with(|wm| {
        let Some(i) = wm
            .windows
            .iter()
            .position(|w| matches!(w, Some(w) if w.focused && w.visible))
        else {
            return;
        };
        if let Some(w) = wm.windows[i].as_mut() {
            w.push_event(WinEvent {
                kind: if down { EV_KEY_DOWN } else { EV_KEY_UP },
                buttons: 0,
                x: 0,
                y: 0,
                key: code,
                pad: 0,
            });
        }
    });
}
