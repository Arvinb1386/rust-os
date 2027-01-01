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
//! Windows can be moved (title-bar drag), resized (edge/corner drag with a
//! minimum content size) and maximized/restored (maximize dot or double-click on
//! the title bar). A size change reallocates the shared surface, remaps it into
//! the owner task and queues an `EV_RESIZE` event carrying the new dimensions.
//!
//! Double buffering: the mapped surface is the task's single back buffer; the
//! task paints into it and `SYS_WIN_PRESENT` copies it atomically into the
//! kernel's front buffer, which is the only buffer the compositor blits. A
//! compose therefore never sees a half-painted frame.
//!
//! This module owns:
//! - the window table (title, content w/h, screen x/y, z-order, focus, visible
//!   and dirty flags, user mapping, surface frames, presented front buffer) and
//!   the event ring per window;
//! - hit testing, dragging, resizing, maximize/restore, focus/z-order and event
//!   synthesis for the compositor (`dispatch_mouse_*`, `dispatch_key`) as well
//!   as the headless self-test;
//! - cleanup when a window is closed or its owning task exits.
//!
//! Event layout (`WinEvent`, 24 bytes, little-endian):
//! ```text
//! offset  size  field
//!   0      4    kind    (0 none, 1 mouse move, 2 mouse down, 3 mouse up,
//!                        4 key down, 5 key up, 6 close request, 7 resize)
//!   4      4    buttons (bit 0 left, bit 1 right, bit 2 middle)
//!   8      4    x       content-relative x for mouse events; new width for resize
//!  12      4    y       content-relative y for mouse events; new height for resize
//!  16      4    key     unicode scalar for key events, button bit for mouse,
//!                       1 when the resize made the window maximized else 0
//!  20      4    pad     reserved, zero
//! ```

use core::ptr;

use alloc::string::String;
use alloc::vec::Vec;

use crate::memory;
use crate::task::{self, IrqLock};
use crate::ui::theme::TITLEBAR_H;
use crate::vmm;

pub const MAX_WINDOWS: usize = 24;
pub const MAX_WINDOWS_PER_TASK: usize = 12;
pub const MAX_TITLE_LEN: usize = 48;
pub const MAX_WIN_W: u32 = 1280;
pub const MAX_WIN_H: u32 = 1024;
/// Smallest content size a window can be resized to.
pub const MIN_WIN_W: u32 = 160;
pub const MIN_WIN_H: u32 = 120;
/// Largest surface, in 4 KiB pages (4 MiB).
pub const MAX_SURFACE_PAGES: usize = 1024;
pub const EVENT_QUEUE_LEN: usize = 64;
const FRAME_PIXELS: usize = 1024;
/// Width of the edge/corner drag band, in pixels.
const RESIZE_BORDER: i32 = 6;
/// Two title-bar presses within this many timer ticks toggle maximize.
const DOUBLE_CLICK_TICKS: u64 = 35;

pub const EV_NONE: u32 = 0;
pub const EV_MOUSE_MOVE: u32 = 1;
pub const EV_MOUSE_DOWN: u32 = 2;
pub const EV_MOUSE_UP: u32 = 3;
pub const EV_KEY_DOWN: u32 = 4;
pub const EV_KEY_UP: u32 = 5;
pub const EV_CLOSE: u32 = 6;
pub const EV_RESIZE: u32 = 7;

pub const BTN_LEFT: u32 = 1;

const EDGE_LEFT: u32 = 1;
const EDGE_RIGHT: u32 = 2;
const EDGE_TOP: u32 = 4;
const EDGE_BOTTOM: u32 = 8;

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
    maximized: bool,
    /// Rect `(x, y, w, h)` to restore when leaving the maximized state.
    restore: Option<(i32, i32, i32, i32)>,
    user_va: u64,
    frames: Vec<u64>,
    /// Presented snapshot the compositor blits (`w * h` pixels).
    front: Vec<u32>,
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

#[derive(Clone, Copy)]
struct Resize {
    wid: u32,
    edges: u32,
    start_mx: i32,
    start_my: i32,
    start_x: i32,
    start_y: i32,
    start_w: i32,
    start_h: i32,
}

struct Wm {
    windows: [Option<Win>; MAX_WINDOWS],
    next_wid: u32,
    next_z: u32,
    screen_w: i32,
    screen_h: i32,
    drag: Option<(u32, i32, i32)>,
    resize: Option<Resize>,
    last_title_press: Option<(u32, u64)>,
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
            resize: None,
            last_title_press: None,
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
            if matches!(self.resize, Some(r) if r.wid == w.wid) {
                self.resize = None;
            }
            if matches!(self.last_title_press, Some((t, _)) if t == w.wid) {
                self.last_title_press = None;
            }
            self.wm_dirty = true;
        }
        taken
    }
}

static WM: IrqLock<Wm> = IrqLock::new(Wm::new());

/// Records the screen size used to clamp dragged, resized and maximized windows.
pub fn set_screen(w: usize, h: usize) {
    WM.with(|wm| {
        wm.screen_w = w as i32;
        wm.screen_h = h as i32;
    });
}

/// Current desktop resolution in pixels.
pub fn screen_size() -> (i32, i32) {
    WM.with(|wm| (wm.screen_w, wm.screen_h))
}

/// Shows or hides a window owned by `owner` (`SYS_WIN_*`/Win32 `ShowWindow`).
pub fn set_visible(wid: u64, owner: u32, visible: bool) -> bool {
    WM.with(|wm| {
        let Some(i) = wm.find_owned(wid as u32, owner) else {
            return false;
        };
        if let Some(w) = wm.windows[i].as_mut() {
            w.visible = visible;
            w.dirty = true;
            wm.wm_dirty = true;
            true
        } else {
            false
        }
    })
}

/// Pops up to `max` queued input events of a window kernel-side (no user copy).
pub fn pop_events(wid: u32, owner: u32, max: usize) -> Vec<WinEvent> {
    WM.with(|wm| {
        let mut out = Vec::new();
        let Some(i) = wm.find_owned(wid, owner) else {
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
    })
}


/// Clamps a requested content size to the allowed range and the surface budget.
fn clamp_size(w: i32, h: i32) -> (i32, i32) {
    let sw = w.clamp(MIN_WIN_W as i32, MAX_WIN_W as i32);
    let max_px = MAX_SURFACE_PAGES * FRAME_PIXELS;
    let max_h = ((max_px / sw as usize).min(MAX_WIN_H as usize) as i32).max(MIN_WIN_H as i32);
    let sh = h.clamp(MIN_WIN_H as i32, max_h);
    (sw, sh)
}

/// Content size of a maximized window on the current screen.
pub fn maximized_size() -> (i32, i32) {
    WM.with(|wm| clamp_size(wm.screen_w, wm.screen_h - TITLEBAR_H))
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
            maximized: false,
            restore: None,
            user_va,
            frames,
            front: alloc::vec![0u32; (w as usize) * (h as usize)],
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
    CREATED_TOTAL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    RECENT.with(|r| {
        if r.len() >= 16 {
            r.remove(0);
        }
        r.push((owner, String::from(title), w, h));
    });
    wid as u64
}

static RECENT: task::IrqLock<Vec<(u32, String, u32, u32)>> = task::IrqLock::new(Vec::new());
static CREATED_TOTAL: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Titles of the last windows created by any task (newest last). Used by the
/// headless compatibility checks to report windows that lived briefly.
pub fn recent_windows() -> Vec<(u32, String, u32, u32)> {
    RECENT.with(|r| r.clone())
}

/// Total number of windows ever created since boot.
pub fn created_total() -> u32 {
    CREATED_TOTAL.load(core::sync::atomic::Ordering::Relaxed)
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

/// `SYS_WIN_PRESENT`: snapshots the task's back buffer into the window's front
/// buffer atomically (the compositor only ever blits that snapshot) and marks
/// the window dirty so the desktop repaints it.
pub fn present(wid: u64, owner: u32) -> bool {
    WM.with(|wm| {
        let Some(i) = wm.find_owned(wid as u32, owner) else {
            return false;
        };
        let Some(w) = wm.windows[i].as_mut() else {
            return false;
        };
        w.front = w.copy_pixels();
        w.visible = true;
        w.dirty = true;
        wm.wm_dirty = true;
        true
    })
}

/// Replaces a window's shared surface with a fresh `new_w x new_h` buffer mapped
/// into the owner task and queues `EV_RESIZE` with the new dimensions. Runs
/// outside the window-manager lock because it allocates frames and touches the
/// task's page tables. Returns false (leaving the window untouched) on failure.
fn reallocate_surface(wid: u32, new_w: i32, new_h: i32, maximized: bool) -> bool {
    if new_w <= 0 || new_h <= 0 {
        return false;
    }
    let Some(pages) = surface_pages(new_w as u32, new_h as u32) else {
        return false;
    };
    let owner = WM.with(|wm| {
        wm.find(wid)
            .and_then(|i| wm.windows[i].as_ref())
            .map(|w| w.owner)
    });
    let Some(owner) = owner else {
        return false;
    };
    let hhdm = memory::hhdm_offset();
    let mut frames: Vec<u64> = Vec::with_capacity(pages);
    for _ in 0..pages {
        let Some(f) = memory::alloc_frame() else {
            for f in frames {
                memory::free_frame(f);
            }
            return false;
        };
        unsafe {
            ptr::write_bytes((hhdm + f) as *mut u8, 0, vmm::PAGE as usize);
        }
        frames.push(f);
    }
    let Some(new_va) = task::map_frames_for(owner, &frames) else {
        for f in frames {
            memory::free_frame(f);
        }
        return false;
    };
    let swapped = WM.with(|wm| {
        let Some(i) = wm.find(wid) else {
            return None;
        };
        let w = wm.windows[i].as_mut()?;
        let old = (w.user_va, w.frames.len());
        w.frames = frames;
        w.user_va = new_va;
        w.w = new_w;
        w.h = new_h;
        w.maximized = maximized;
        w.front = alloc::vec![0u32; (new_w as usize) * (new_h as usize)];
        w.dirty = true;
        w.push_event(WinEvent {
            kind: EV_RESIZE,
            buttons: 0,
            x: new_w,
            y: new_h,
            key: if maximized { 1 } else { 0 },
            pad: 0,
        });
        wm.wm_dirty = true;
        Some(old)
    });
    match swapped {
        Some((old_va, old_pages)) => {
            task::unmap_frames_for(owner, old_va, old_pages);
            true
        }
        None => {
            task::unmap_frames_for(owner, new_va, pages);
            false
        }
    }
}

/// Toggles the maximized state of a window: fills the screen (minus the title
/// bar) or restores the previous rect.
fn toggle_maximize(wid: u32) {
    let cur = WM.with(|wm| {
        let i = wm.find(wid)?;
        let w = wm.windows[i].as_ref()?;
        Some((w.x, w.y, w.w, w.h, w.maximized, w.restore))
    });
    let Some((cx, cy, cw, ch, is_max, restore)) = cur else {
        return;
    };
    let (nx, ny, nw, nh, maximized) = if is_max {
        let (rx, ry, rw, rh) = restore.unwrap_or((cx, cy, cw, ch));
        (rx, ry, rw, rh, false)
    } else {
        let (mw, mh) = maximized_size();
        (0, 0, mw, mh, true)
    };
    if !reallocate_surface(wid, nw, nh, maximized) {
        return;
    }
    WM.with(|wm| {
        if let Some(i) = wm.find(wid)
            && let Some(w) = wm.windows[i].as_mut()
        {
            w.x = nx;
            w.y = ny;
            w.restore = if maximized {
                Some((cx, cy, cw, ch))
            } else {
                None
            };
            wm.wm_dirty = true;
        }
    });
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
    let events = pop_events(wid as u32, owner, max);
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
        wm.resize = None;
        wm.last_title_press = None;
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

/// Reads one surface pixel of a window (kernel-side view of the shared buffer
/// the task paints into).
pub fn pixel_of(wid: u32, x: i32, y: i32) -> Option<u32> {
    WM.with(|wm| {
        let i = wm.find(wid)?;
        wm.windows[i].as_ref()?.pixel(x, y)
    })
}

/// Reads one pixel from the front buffer captured by the last `win_present`.
pub fn presented_pixel_of(wid: u32, x: i32, y: i32) -> Option<u32> {
    WM.with(|wm| {
        let i = wm.find(wid)?;
        let w = wm.windows[i].as_ref()?;
        if x < 0 || y < 0 || x >= w.w || y >= w.h {
            return None;
        }
        w.front.get((y as usize) * (w.w as usize) + x as usize).copied()
    })
}

/// Visible windows with their presented (front) buffers, bottom-to-top, for
/// compositing.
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
                    pixels: w.front.clone(),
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
    WM.with(|wm| wm.drag.is_some() || wm.resize.is_some())
}

fn rel(w: &Win, mx: i32, my: i32) -> (i32, i32) {
    (mx - w.x, my - (w.y + TITLEBAR_H))
}

/// Which resize edges/corners the pointer is on, or 0 when it is not in the
/// border band of the window.
fn edge_flags(w: &Win, mx: i32, my: i32) -> u32 {
    let left = w.x;
    let right = w.x + w.w;
    let top = w.y;
    let bottom = w.y + TITLEBAR_H + w.h;
    let mut flags = 0;
    if my >= top && my < bottom {
        if mx >= left && mx < left + RESIZE_BORDER {
            flags |= EDGE_LEFT;
        }
        if mx < right && mx >= right - RESIZE_BORDER {
            flags |= EDGE_RIGHT;
        }
    }
    if mx >= left && mx < right {
        if my >= top && my < top + RESIZE_BORDER {
            flags |= EDGE_TOP;
        }
        if my < bottom && my >= bottom - RESIZE_BORDER {
            flags |= EDGE_BOTTOM;
        }
    }
    flags
}

/// Handles a left-button press at screen `(mx, my)`: focus + raise the hit window,
/// then route the press to the close dot (`EV_CLOSE`), the maximize dot
/// (maximize/restore), an edge/corner (resize drag), the title bar (drag or
/// double-click maximize/restore) or the content (`EV_MOUSE_DOWN`).
pub fn dispatch_mouse_down(mx: i32, my: i32) {
    let mut toggle_wid: Option<u32> = None;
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
        let (close_cx, close_cy, max_cx, max_cy, local) = {
            let w = wm.windows[i].as_ref().expect("checked");
            (
                w.x + w.w - 22,
                w.y + TITLEBAR_H / 2,
                w.x + w.w - 46,
                w.y + TITLEBAR_H / 2,
                rel(w, mx, my),
            )
        };
        let dx = mx - close_cx;
        let dy = my - close_cy;
        if dx * dx + dy * dy <= 100 {
            if let Some(w) = wm.windows[i].as_mut() {
                w.push_event(WinEvent {
                    kind: EV_CLOSE,
                    ..WinEvent::EMPTY
                });
            }
            return;
        }
        let mdx = mx - max_cx;
        let mdy = my - max_cy;
        if mdx * mdx + mdy * mdy <= 100 {
            wm.last_title_press = None;
            toggle_wid = Some(wid);
            return;
        }
        let (maximized, edges) = {
            let w = wm.windows[i].as_ref().expect("checked");
            (w.maximized, edge_flags(w, mx, my))
        };
        if !maximized && edges != 0 {
            if let Some(w) = wm.windows[i].as_ref() {
                wm.resize = Some(Resize {
                    wid,
                    edges,
                    start_mx: mx,
                    start_my: my,
                    start_x: w.x,
                    start_y: w.y,
                    start_w: w.w,
                    start_h: w.h,
                });
            }
            wm.drag = None;
            wm.capture = None;
            wm.last_title_press = None;
            return;
        }
        let (titlebar_bottom, win_x, win_y) = {
            let w = wm.windows[i].as_ref().expect("checked");
            (w.y + TITLEBAR_H, w.x, w.y)
        };
        if my < titlebar_bottom {
            let now = crate::interrupts::ticks();
            let dbl = wm
                .last_title_press
                .is_some_and(|(lw, t)| lw == wid && now.saturating_sub(t) <= DOUBLE_CLICK_TICKS);
            if dbl {
                wm.last_title_press = None;
                toggle_wid = Some(wid);
                return;
            }
            wm.last_title_press = Some((wid, now));
            if !maximized {
                wm.drag = Some((wid, mx - win_x, my - win_y));
                wm.wm_dirty = true;
            }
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
    if let Some(wid) = toggle_wid {
        toggle_maximize(wid);
    }
}

/// Handles a left-button release at screen `(mx, my)`: ends a drag/resize, or
/// delivers `EV_MOUSE_UP` to the window that received the press.
pub fn dispatch_mouse_up(mx: i32, my: i32) {
    WM.with(|wm| {
        if wm.drag.take().is_some() || wm.resize.take().is_some() {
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

/// Applies a resize-drag/restore rect: reallocates the surface when the content
/// size changed and repositions the window.
fn apply_resize_rect(wid: u32, nx: i32, ny: i32, nw: i32, nh: i32) {
    if reallocate_surface(wid, nw, nh, false) {
        WM.with(|wm| {
            if let Some(i) = wm.find(wid)
                && let Some(w) = wm.windows[i].as_mut()
            {
                w.x = nx;
                w.y = ny;
                wm.wm_dirty = true;
            }
        });
    }
}

/// Handles pointer motion at screen `(mx, my)`: resizes the grabbed edge, drags
/// the grabbed window or sends `EV_MOUSE_MOVE` to the captured/hovered window.
pub fn dispatch_mouse_move(mx: i32, my: i32) {
    let mut resize_to: Option<(u32, i32, i32, i32, i32)> = None;
    WM.with(|wm| {
        if let Some(rs) = wm.resize {
            let (screen_w, screen_h) = (wm.screen_w, wm.screen_h);
            let Some(i) = wm.find(rs.wid) else {
                return;
            };
            let Some(w) = wm.windows[i].as_ref() else {
                return;
            };
            let dx = mx - rs.start_mx;
            let dy = my - rs.start_my;
            let mut nx = rs.start_x;
            let mut ny = rs.start_y;
            let mut nw = rs.start_w;
            let mut nh = rs.start_h;
            if rs.edges & EDGE_LEFT != 0 {
                nx = rs.start_x + dx;
                nw = rs.start_w - dx;
                nw = nw.min(rs.start_x + rs.start_w);
            }
            if rs.edges & EDGE_RIGHT != 0 {
                nw = rs.start_w + dx;
                nw = nw.min(screen_w - rs.start_x);
            }
            if rs.edges & EDGE_TOP != 0 {
                ny = rs.start_y + dy;
                nh = rs.start_h - dy;
                nh = nh.min(rs.start_y + rs.start_h);
            }
            if rs.edges & EDGE_BOTTOM != 0 {
                nh = rs.start_h + dy;
                nh = nh.min(screen_h - TITLEBAR_H - rs.start_y);
            }
            let (want_w, want_h) = (nw, nh);
            let (cw, ch) = clamp_size(nw, nh);
            if rs.edges & EDGE_LEFT != 0 && cw != want_w {
                nx = rs.start_x + rs.start_w - cw;
            }
            if rs.edges & EDGE_TOP != 0 && ch != want_h {
                ny = rs.start_y + rs.start_h - ch;
            }
            nx = nx.clamp(0, (screen_w - cw).max(0));
            ny = ny.clamp(0, (screen_h - TITLEBAR_H - ch).max(0));
            if cw != w.w || ch != w.h {
                resize_to = Some((rs.wid, nx, ny, cw, ch));
            }
            return;
        }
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
    if let Some((wid, nx, ny, nw, nh)) = resize_to {
        apply_resize_rect(wid, nx, ny, nw, nh);
    }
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
