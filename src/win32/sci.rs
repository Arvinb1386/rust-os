//! Minimal Scintilla-compatible editing control (the `"Scintilla"` child class).
//!
//! Notepad++ creates its editor with
//! `CreateWindowEx(WS_CHILD, L"Scintilla", L"Notepad++", ...)` and then talks to
//! it either through `SendMessage(hwnd, SCI_*, ...)` or through the direct-call
//! pointer returned by `SCI_GETDIRECTFUNCTION`. The kernel provides the control:
//! it keeps a per-window document (text, caret, selection), answers the message
//! subset Notepad++ uses and lets the compositor paint the text into the parent
//! window's surface.

use alloc::vec::Vec;

use crate::task::IrqLock;

// ---- Scintilla message ids (Scintilla.h) --------------------------------------

pub const SCI_ADDTEXT: u32 = 2001;
pub const SCI_INSERTTEXT: u32 = 2003;
pub const SCI_CLEARALL: u32 = 2004;
pub const SCI_GETLENGTH: u32 = 2006;
pub const SCI_GETCHARAT: u32 = 2007;
pub const SCI_GETCURRENTPOS: u32 = 2008;
pub const SCI_GETANCHOR: u32 = 2009;
pub const SCI_GETTEXTLENGTH: u32 = 2183;
pub const SCI_GETMODIFY: u32 = 2159;
pub const SCI_SETSEL: u32 = 2160;
pub const SCI_REPLACESEL: u32 = 2170;
pub const SCI_SETTEXT: u32 = 2181;
pub const SCI_GETTEXT: u32 = 2182;
pub const SCI_GETDIRECTFUNCTION: u32 = 2184;
pub const SCI_GETDIRECTPOINTER: u32 = 2185;
pub const SCI_GETLINECOUNT: u32 = 2154;
pub const SCI_LINEFROMPOSITION: u32 = 2166;
pub const SCI_POSITIONFROMLINE: u32 = 2167;
pub const SCI_GETLINEENDPOSITION: u32 = 2136;
pub const SCI_GETCOLUMN: u32 = 2129;
pub const SCI_GETSELECTIONSTART: u32 = 2143;
pub const SCI_GETSELECTIONEND: u32 = 2145;
pub const SCI_SETCURRENTPOS: u32 = 2141;
pub const SCI_SETANCHOR: u32 = 2027;
pub const SCI_GOTOLINE: u32 = 2024;
pub const SCI_GOTOPOS: u32 = 2025;
pub const SCI_SETREADONLY: u32 = 2171;
pub const SCI_GETREADONLY: u32 = 2140;
pub const SCI_GETSTYLEAT: u32 = 2010;
pub const SCI_STYLESETFORE: u32 = 2051;
pub const SCI_STYLESETBACK: u32 = 2052;
pub const SCI_STYLESETSIZE: u32 = 2055;
pub const SCI_STYLESETFONT: u32 = 2056;
pub const SCI_GETFIRSTVISIBLELINE: u32 = 2152;
pub const SCI_LINESONSCREEN: u32 = 2370;

pub const WM_USER_BASE: u32 = 0x0400;

pub struct Sci {
    pub hwnd: u64,
    pub owner: u32,
    pub text: Vec<u8>,
    pub caret: usize,
    pub anchor: usize,
    pub read_only: bool,
    pub modified: bool,
    pub bg: u32,
    pub fg: u32,
    pub font_h: i32,
    pub first_line: usize,
    pub tab_w: i32,
    pub unknown: Vec<u32>,
}

impl Sci {
    fn new(hwnd: u64, owner: u32) -> Self {
        Self {
            hwnd,
            owner,
            text: Vec::new(),
            caret: 0,
            anchor: 0,
            read_only: false,
            modified: false,
            bg: 0xFFFFFF,
            fg: 0x101418,
            font_h: 14,
            first_line: 0,
            tab_w: 4,
            unknown: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.text.len()
    }

    fn line_of(&self, pos: usize) -> usize {
        let end = pos.min(self.text.len());
        self.text[..end].iter().filter(|&&b| b == b'\n').count()
    }

    fn line_start(&self, line: usize) -> usize {
        if line == 0 {
            return 0;
        }
        let mut n = 0;
        for (i, &b) in self.text.iter().enumerate() {
            if b == b'\n' {
                n += 1;
                if n == line {
                    return i + 1;
                }
            }
        }
        self.text.len()
    }

    fn line_end(&self, line: usize) -> usize {
        let start = self.line_start(line);
        self.text[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| start + p)
            .unwrap_or(self.text.len())
    }

    fn line_count(&self) -> usize {
        if self.text.is_empty() {
            return 1;
        }
        self.text.iter().filter(|&&b| b == b'\n').count() + 1
    }

    fn clamp_pos(&self, pos: usize) -> usize {
        pos.min(self.text.len())
    }

    fn insert(&mut self, pos: usize, bytes: &[u8]) {
        let p = self.clamp_pos(pos);
        self.text.splice(p..p, bytes.iter().copied());
        self.caret = p + bytes.len();
        self.anchor = self.caret;
        self.modified = true;
    }

    fn replace_sel(&mut self, bytes: &[u8]) {
        let (a, b) = if self.anchor <= self.caret {
            (self.anchor, self.caret)
        } else {
            (self.caret, self.anchor)
        };
        let a = self.clamp_pos(a);
        let b = self.clamp_pos(b);
        self.text.splice(a..b, bytes.iter().copied());
        self.caret = a + bytes.len();
        self.anchor = self.caret;
        self.modified = true;
    }

    /// Drawable lines of the document (bounded), starting at `first_line`.
    pub fn visible_lines(&self, max_lines: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut line = 0usize;
        let mut start = 0usize;
        while out.len() < max_lines && start <= self.text.len() {
            if line >= self.first_line {
                let end = self.text[start..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|p| start + p)
                    .unwrap_or(self.text.len());
                let mut l: Vec<u8> = self.text[start..end].to_vec();
                if l.last() == Some(&b'\r') {
                    l.pop();
                }
                out.push(l);
            }
            match self.text[start..].iter().position(|&b| b == b'\n') {
                Some(p) => {
                    start = start + p + 1;
                    line += 1;
                }
                None => break,
            }
        }
        out
    }
}

static SCI: IrqLock<Vec<Sci>> = IrqLock::new(Vec::new());

pub fn create(hwnd: u64, owner: u32) {
    SCI.with(|v| {
        v.push(Sci::new(hwnd, owner));
    });
}

pub fn destroy_owner(owner: u32) {
    SCI.with(|v| v.retain(|s| s.owner != owner));
}

/// Snapshot of the editor state used by the compositor.
pub struct SciView {
    pub rect: (i32, i32, i32, i32),
    pub lines: Vec<Vec<u8>>,
    pub caret: usize,
    pub anchor: usize,
    pub first_line: usize,
    pub bg: u32,
    pub fg: u32,
    pub font_h: i32,
}

/// Reads the visible document slice of `hwnd` for painting.
pub fn view(hwnd: u64, rect: (i32, i32, i32, i32)) -> Option<SciView> {
    SCI.with(|v| {
        let s = v.iter().find(|s| s.hwnd == hwnd)?;
        let lines = s.visible_lines(64);
        Some(SciView {
            rect,
            lines,
            caret: s.caret,
            anchor: s.anchor,
            first_line: s.first_line,
            bg: s.bg,
            fg: s.fg,
            font_h: s.font_h,
        })
    })
}

fn read_user(addr: u64, max: usize) -> Option<Vec<u8>> {
    if addr == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for i in 0..max {
        let mut b = [0u8; 1];
        if !crate::win32::api::rd_bytes(addr.wrapping_add(i as u64), &mut b) {
            break;
        }
        if b[0] == 0 {
            break;
        }
        out.push(b[0]);
    }
    Some(out)
}

fn write_user(addr: u64, bytes: &[u8]) -> bool {
    if addr == 0 {
        return false;
    }
    crate::win32::api::wr_bytes(addr, bytes)
}

/// Handles one `SCI_*` message for the editor window `hwnd`.
/// `direct` is the value handed out by `SCI_GETDIRECTFUNCTION`.
pub fn handle(pid: u32, hwnd: u64, msg: u32, wparam: u64, lparam: u64, direct: u64) -> Option<u64> {
    if msg < 2000 {
        return None;
    }
    let mut reply: u64 = 0;
    SCI.with(|v| {
        let Some(s) = v.iter_mut().find(|s| s.hwnd == hwnd && (s.owner == pid || pid == 0)) else {
            return;
        };
        match msg {
            SCI_GETDIRECTFUNCTION => reply = direct,
            SCI_GETDIRECTPOINTER => reply = hwnd,
            SCI_GETLENGTH | SCI_GETTEXTLENGTH => reply = s.len() as u64,
            SCI_GETCURRENTPOS => reply = s.caret as u64,
            SCI_GETANCHOR => reply = s.anchor as u64,
            SCI_SETCURRENTPOS => {
                s.caret = s.clamp_pos(wparam as usize);
            }
            SCI_SETANCHOR => {
                s.anchor = s.clamp_pos(wparam as usize);
            }
            SCI_SETSEL => {
                s.anchor = s.clamp_pos(wparam as usize);
                let c = lparam as i64;
                s.caret = if c < 0 {
                    s.len()
                } else {
                    s.clamp_pos(c as usize)
                };
            }
            SCI_GETSELECTIONSTART => reply = s.anchor.min(s.caret) as u64,
            SCI_GETSELECTIONEND => reply = s.anchor.max(s.caret) as u64,
            SCI_GETLINECOUNT => reply = s.line_count() as u64,
            SCI_LINEFROMPOSITION => reply = s.line_of(wparam as usize) as u64,
            SCI_POSITIONFROMLINE => reply = s.line_start(wparam as usize) as u64,
            SCI_GETLINEENDPOSITION => reply = s.line_end(wparam as usize) as u64,
            SCI_GETCOLUMN => {
                let pos = s.clamp_pos(wparam as usize);
                let ls = s.line_start(s.line_of(pos));
                reply = pos.saturating_sub(ls) as u64;
            }
            SCI_GETCHARAT => {
                reply = s
                    .text
                    .get(wparam as usize)
                    .copied()
                    .unwrap_or(0) as u64;
            }
            SCI_SETTEXT => {
                if let Some(t) = read_user(lparam, 1 << 20) {
                    s.text = t;
                    s.anchor = 0;
                    s.caret = s.text.len();
                    s.modified = false;
                    reply = 1;
                }
            }
            SCI_GETTEXT => {
                let cap = wparam as usize;
                let n = s.text.len().min(cap.saturating_sub(1));
                let mut out = s.text[..n].to_vec();
                out.push(0);
                if write_user(lparam, &out) {
                    reply = n as u64;
                }
            }
            SCI_ADDTEXT | SCI_INSERTTEXT => {
                if let Some(t) = read_user(lparam, 1 << 20) {
                    s.insert(wparam as usize, &t);
                    reply = 0;
                }
            }
            SCI_REPLACESEL => {
                if let Some(t) = read_user(lparam, 1 << 20) {
                    s.replace_sel(&t);
                }
            }
            SCI_CLEARALL => {
                s.text.clear();
                s.caret = 0;
                s.anchor = 0;
                s.modified = true;
            }
            SCI_GOTOLINE => {
                s.caret = s.line_start(wparam as usize);
                s.anchor = s.caret;
            }
            SCI_GOTOPOS => {
                s.caret = s.clamp_pos(wparam as usize);
                s.anchor = s.caret;
            }
            SCI_SETREADONLY => s.read_only = wparam != 0,
            SCI_GETREADONLY => reply = s.read_only as u64,
            SCI_GETMODIFY => reply = s.modified as u64,
            SCI_GETFIRSTVISIBLELINE => reply = s.first_line as u64,
            SCI_LINESONSCREEN => reply = 24,
            SCI_GETSTYLEAT => reply = 0,
            SCI_STYLESETFORE => {
                if (wparam == 0 || wparam == 32) && lparam <= 0xFFFFFF {
                    s.fg = lparam as u32;
                }
            }
            SCI_STYLESETBACK => {
                if (wparam == 0 || wparam == 32) && lparam <= 0xFFFFFF {
                    s.bg = lparam as u32;
                }
            }
            SCI_STYLESETSIZE => {
                if wparam == 0 || wparam == 32 {
                    let h = lparam as i32;
                    if (6..=48).contains(&h) {
                        s.font_h = h;
                    }
                }
            }
            SCI_STYLESETFONT => {}
            _ => {
                // Record the first few unknown messages so gaps are easy to spot.
                if s.unknown.len() < 24 && !s.unknown.contains(&msg) {
                    s.unknown.push(msg);
                }
            }
        }
    });
    Some(reply)
}

/// Inserts a typed character into the editor (WM_CHAR path).
pub fn type_char(hwnd: u64, ch: u32) -> bool {
    SCI.with(|v| {
        let Some(s) = v.iter_mut().find(|s| s.hwnd == hwnd) else {
            return false;
        };
        if s.read_only {
            return true;
        }
        match ch {
            0x08 => {
                // backspace
                let (a, b) = if s.anchor <= s.caret {
                    (s.anchor, s.caret)
                } else {
                    (s.caret, s.anchor)
                };
                if a != b {
                    let a = s.clamp_pos(a);
                    let b = s.clamp_pos(b);
                    s.text.drain(a..b);
                    s.caret = a;
                    s.anchor = a;
                } else if s.caret > 0 {
                    let p = s.caret - 1;
                    s.text.drain(p..s.caret);
                    s.caret = p;
                    s.anchor = p;
                }
                s.modified = true;
            }
            _ => {
                let mut buf = [0u8; 4];
                let s_out = if ch < 0x80 {
                    buf[0] = ch as u8;
                    &buf[..1]
                } else if ch < 0x800 {
                    buf[0] = 0xC0 | (ch >> 6) as u8;
                    buf[1] = 0x80 | (ch & 0x3F) as u8;
                    &buf[..2]
                } else {
                    buf[0] = 0xE0 | (ch >> 12) as u8;
                    buf[1] = 0x80 | ((ch >> 6) & 0x3F) as u8;
                    buf[2] = 0x80 | (ch & 0x3F) as u8;
                    &buf[..3]
                };
                s.replace_sel(s_out);
            }
        }
        true
    })
}

/// Unknown `SCI_*` messages seen so far (diagnostics).
pub fn unknown_messages(hwnd: u64) -> Vec<u32> {
    SCI.with(|v| {
        v.iter()
            .find(|s| s.hwnd == hwnd)
            .map(|s| s.unknown.clone())
            .unwrap_or_default()
    })
}
