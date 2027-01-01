//! Extra user32 entry points for the extra Win32 stub dispatch table.

use super::*;

pub(super) fn user32_dispatch(id: u32, frame: &InterruptFrame, a: &[u64; 4]) -> Option<u64> {
    use eid::*;
    let (a0, a1, a2, a3) = (a[0], a[1], a[2], a[3]);
    let pid = task::current_id();
    let v: u64 = match id {
        U_FILLRECT => gdi_call(crate::win32::gui::gid::FILL_RECT, a0, a1, a2, 0),
        U_GETDC | U_GETWINDOWDC => {
            if a0 == 0 {
                crate::win32::gui::extra_screen_dc()
            } else {
                gdi_call(crate::win32::gui::gid::GET_DC, a0, 0, 0, 0)
            }
        }
        U_GETDCEX => gdi_call(crate::win32::gui::gid::GET_DC, a0, 0, 0, 0),
        U_RELEASEDC => gdi_call(crate::win32::gui::gid::RELEASE_DC, a0, a1, 0, 0),
        U_DRAWTEXTW | U_DRAWTEXTEXW => {
            let cch = a2 as i32;
            let text = match wstr(a1, 8192) {
                Some(s) => s,
                None => return Some(0),
            };
            let text: String = if cch >= 0 {
                text.chars().take(cch as usize).collect()
            } else {
                text
            };
            let Some(rect) = rect_read(a3) else {
                return Some(0);
            };
            let format = arg(frame, 4) as u32;
            let r = crate::win32::gui::extra_draw_text(a0, &text, rect, format);
            r as i64 as u64
        }
        U_GETSYSCOLOR => sys_color(a0 as u32) as u64,
        U_GETSYSCOLORBRUSH => {
            let color = sys_color(a0 as u32);
            gdi_call(crate::win32::gui::gid::CREATE_SOLID_BRUSH, color as u64, 0, 0, 0)
        }
        U_GETWINDOWLONGPTRW | U_GETWINDOWLONGW => {
            let index = a1 as i32;
            let w = crate::win32::gui::extra_win(pid, a0);
            match index {
                -16 => w.map(|w| w.style as u64).unwrap_or(0),          // GWL_STYLE
                -4 => w.map(|w| w.wndproc).unwrap_or(0),                // GWLP_WNDPROC
                -21 => get_userdata(pid, a0),                           // GWLP_USERDATA
                -8 => w.map(|w| w.parent).unwrap_or(0),                 // GWLP_HWNDPARENT
                -12 => w.map(|w| w.id as u64).unwrap_or(0),             // GWL_ID
                -20 => 0,                                               // GWL_EXSTYLE
                _ => 0,
            }
        }
        U_SETWINDOWLONGPTRW => {
            let index = a1 as i32;
            let w = crate::win32::gui::extra_win(pid, a0);
            match index {
                -16 => {
                    let old = w.map(|w| w.style as u64).unwrap_or(0);
                    let style = a2 as u32;
                    if !crate::win32::gui::extra_set_style(pid, a0, style) {
                        return Some(0);
                    }
                    crate::win32::gui::extra_repaint_window(pid, a0);
                    old
                }
                -21 => set_userdata(pid, a0, a2),
                -4 => w.map(|w| w.wndproc).unwrap_or(0),
                _ => 0,
            }
        }
        U_SETWINDOWPOS => {
            let flags = arg(frame, 5) as u32;
            let w = crate::win32::gui::extra_win(pid, a0);
            let Some(w) = w else { return Some(0); };
            let (mut x, mut y, mut cx, mut cy) = (a1 as i32, a2 as i32, a3 as i32, arg(frame, 4) as i32);
            if flags & 0x0002 != 0 {
                x = w.rect.0;
                cx = w.rect.2 - w.rect.0;
            }
            if flags & 0x0001 != 0 {
                y = w.rect.1;
                cy = w.rect.3 - w.rect.1;
            }
            if flags & 0x0010 == 0 && cx <= 0 {
                cx = (w.rect.2 - w.rect.0).max(1);
            }
            if flags & 0x0008 == 0 && cy <= 0 {
                cy = (w.rect.3 - w.rect.1).max(1);
            }
            crate::win32::gui::extra_set_rect(pid, a0, (x, y, x + cx, y + cy));
            if flags & 0x0040 == 0 {
                crate::win32::gui::extra_repaint_window(pid, a0);
            }
            1
        }
        U_MOVEWINDOW => {
            let w = crate::win32::gui::extra_win(pid, a0);
            let Some(w) = w else { return Some(0); };
            let (x, y, cx, cy) = (a1 as i32, a2 as i32, a3 as i32, arg(frame, 4) as i32);
            let _ = w;
            crate::win32::gui::extra_set_rect(pid, a0, (x, y, x + cx, y + cy));
            if arg(frame, 5) != 0 {
                crate::win32::gui::extra_repaint_window(pid, a0);
            }
            1
        }
        U_ISWINDOW => crate::win32::gui::extra_win(pid, a0).is_some() as u64,
        U_ISWINDOWVISIBLE => {
            let w = crate::win32::gui::extra_win(pid, a0);
            w.map(|w| (w.visible && (w.style & 0x1000_0000 != 0 || w.parent == 0)) as u64)
                .unwrap_or(0)
        }
        U_ISWINDOWENABLED => crate::win32::gui::extra_win(pid, a0).map(|w| w.enabled as u64).unwrap_or(0),
        U_ENABLEWINDOW => {
            let w = crate::win32::gui::extra_win(pid, a0);
            match w {
                Some(w) => {
                    let style = if a1 != 0 { w.style & !0x0800_0000 } else { w.style | 0x0800_0000 };
                    crate::win32::gui::extra_set_style(pid, a0, style);
                    crate::win32::gui::extra_repaint_window(pid, a0);
                    1
                }
                None => 0,
            }
        }
        U_GETPARENT => crate::win32::gui::extra_win(pid, a0).map(|w| w.parent).unwrap_or(0),
        U_GETANCESTOR => {
            let flags = a1 as u32;
            let mut cur = a0;
            if flags & 1 != 0 {
                return Some(crate::win32::gui::extra_win(pid, cur).map(|w| w.parent).unwrap_or(0));
            }
            for _ in 0..32 {
                let Some(w) = crate::win32::gui::extra_win(pid, cur) else { break; };
                if w.parent == 0 {
                    break;
                }
                cur = w.parent;
                if flags & 2 != 0 {
                    if let Some(pw) = crate::win32::gui::extra_win(pid, cur)
                        && pw.parent == 0
                    {
                        return Some(cur);
                    }
                }
            }
            if flags & 2 != 0 { 0 } else { cur }
        }
        U_ISCHILD => {
            let mut cur = a1;
            for _ in 0..32 {
                let Some(w) = crate::win32::gui::extra_win(pid, cur) else { return Some(0); };
                if w.parent == 0 {
                    return Some(0);
                }
                if w.parent == a0 {
                    return Some(1);
                }
                cur = w.parent;
            }
            0
        }
        U_GETWINDOW => {
            let cmd = a1 as u32;
            let wins = crate::win32::gui::extra_wins(pid);
            let idx = wins.iter().position(|w| w.hwnd == a0);
            match cmd {
                5 => wins.iter().find(|w| w.parent == a0).map(|w| w.hwnd).unwrap_or(0), // GW_CHILD
                2 => match idx {
                    Some(i) => wins.get(i + 1).map(|w| w.hwnd).unwrap_or(0), // GW_HWNDNEXT
                    None => 0,
                },
                3 => match idx {
                    Some(i) if i > 0 => wins[i - 1].hwnd,
                    _ => 0,
                },
                4 => crate::win32::gui::extra_win(pid, a0).map(|w| w.parent).unwrap_or(0), // GW_OWNER
                0 => wins.first().map(|w| w.hwnd).unwrap_or(0),
                _ => 0,
            }
        }
        U_FINDWINDOWW => {
            let class = wstr(a0, 128);
            let title = wstr(a1, 256);
            find_window_match(pid, None, class.as_deref(), title.as_deref(), None)
                .unwrap_or(0)
        }
        U_FINDWINDOWEXW => {
            let class = wstr(a2, 128);
            let title = wstr(a3, 256);
            find_window_match(pid, Some(a0), class.as_deref(), title.as_deref(), Some(a1))
                .unwrap_or(0)
        }
        U_GETCLASSNAMEW => {
            let name = crate::win32::gui::extra_class_name(pid, a0);
            if a1 == 0 || a2 as usize == 0 {
                return Some(0);
            }
            api::wr_wide(a1, a2 as usize, &name);
            api::wide_units(&name) as u64
        }
        U_GETCLASSNAMEA => {
            let name = crate::win32::gui::extra_class_name(pid, a0);
            if a1 == 0 || a2 as usize == 0 {
                return Some(0);
            }
            api::wr_cstr(a1, a2 as usize, &name);
            name.len() as u64
        }
        U_GETWINDOWTHREADPROCESSID => {
            if a1 != 0 {
                api::wr_u32(a1, task::current_tgid() as u32);
            }
            task::current_id() as u64
        }
        U_GETMESSAGETIME => now_ms() as u64,
        U_GETCAPTURE => EXTRA.with(|e| e.capture.iter().find(|c| c.0 == pid).map(|c| c.1).unwrap_or(0)),
        U_SETCAPTURE => EXTRA.with(|e| {
            let old = e.capture.iter().find(|c| c.0 == pid).map(|c| c.1).unwrap_or(0);
            if let Some(c) = e.capture.iter_mut().find(|c| c.0 == pid) {
                c.1 = a0;
            } else {
                e.capture.push((pid, a0));
            }
            old
        }),
        U_RELEASECAPTURE => EXTRA.with(|e| {
            let old = e.capture.iter().find(|c| c.0 == pid).map(|c| c.1).unwrap_or(0);
            e.capture.retain(|c| c.0 != pid);
            old
        }),
        U_SETTIMER => {
            let elapse = a2 as u32;
            let hwnd = a0;
            EXTRA.with(|e| {
                if elapse == 0 {
                    e.timers.retain(|t| !(t.pid == pid && t.hwnd == hwnd && t.id == a1 as u32));
                    return 1;
                }
                let id = if a1 != 0 {
                    a1 as u32
                } else {
                    e.next_timer = e.next_timer.wrapping_add(1).max(1);
                    e.next_timer
                };
                let due = now_ms().wrapping_add(elapse);
                if let Some(t) = e.timers.iter_mut().find(|t| t.pid == pid && t.hwnd == hwnd && t.id == id) {
                    t.interval_ms = elapse;
                    t.due_ms = due;
                } else {
                    e.timers.push(TimerObj { pid, hwnd, id, interval_ms: elapse, due_ms: due });
                }
                id as u64
            })
        }
        U_KILLTIMER => EXTRA.with(|e| {
            let before = e.timers.len();
            e.timers.retain(|t| !(t.pid == pid && (a0 == 0 || t.hwnd == a0) && t.id == a1 as u32));
            (e.timers.len() != before) as u64
        }),
        U_SETPROPW => {
            let Some(key) = prop_key(pid, a0, a1) else { return Some(0); };
            EXTRA.with(|e| {
                if let Some(p) = e.props.iter_mut().find(|p| p.0 == pid && p.1 == a0 && p.2 == key) {
                    p.3 = a2;
                    return 1;
                }
                e.props.push((pid, a0, key, a2));
                1
            })
        }
        U_GETPROPW => {
            let Some(key) = prop_key(pid, a0, a1) else { return Some(0); };
            EXTRA.with(|e| {
                e.props
                    .iter()
                    .find(|p| p.0 == pid && p.1 == a0 && p.2 == key)
                    .map(|p| p.3)
                    .unwrap_or(0)
            })
        }
        U_REMOVEPROPW => {
            let Some(key) = prop_key(pid, a0, a1) else { return Some(0); };
            EXTRA.with(|e| {
                let old = e
                    .props
                    .iter()
                    .find(|p| p.0 == pid && p.1 == a0 && p.2 == key)
                    .map(|p| p.3);
                e.props.retain(|p| !(p.0 == pid && p.1 == a0 && p.2 == key));
                old.unwrap_or(0)
            })
        }
        U_REGISTERCLIPBOARDFORMATW => {
            let name = wstr(a0, 128).unwrap_or_default();
            let fmt = 0xC000u64 + (name.len() as u64 % 0x0FFF);
            fmt
        }
        U_OPENCLIPBOARD => 1,
        U_CLOSECLIPBOARD => 1,
        U_EMPTYCLIPBOARD => {
            EXTRA.with(|e| e.clipboard.clear());
            1
        }
        U_ISCLIPBOARDFORMATAVAILABLE => EXTRA.with(|e| e.clipboard.iter().any(|c| c.0 == a0 as u32) as u64),
        U_GETCLIPBOARDDATA => EXTRA.with(|e| {
            e.clipboard
                .iter()
                .find(|c| c.0 == a0 as u32)
                .map(|c| c.1.as_ptr() as u64)
                .unwrap_or(0)
        }),
        U_SETCLIPBOARDDATA => {
            if a1 == 0 {
                return Some(0);
            }
            let mut buf = vec![0u8; 256];
            let n = read_u32_ptr(a1 - 4).unwrap_or(64).min(256) as usize;
            api::rd_bytes(a1, &mut buf[..n]);
            buf.truncate(n);
            EXTRA.with(|e| {
                e.clipboard.retain(|c| c.0 != a0 as u32);
                e.clipboard.push((a0 as u32, buf));
            });
            a1
        }
        U_ADDCLIPBOARDFORMATLISTENER => 1,
        U_REMOVECLIPBOARDFORMATLISTENER => 1,
        U_CHANGECLIPBOARDCHAIN => 0,
        U_SETCLIPBOARDVIEWER => 0,
        U_GETCURSORPOS => {
            if a0 != 0 {
                let (sw, sh) = crate::window::screen_size();
                let mut raw = [0u8; 8];
                raw[0..4].copy_from_slice(&(sw / 2).to_le_bytes());
                raw[4..8].copy_from_slice(&(sh / 2).to_le_bytes());
                api::wr_bytes(a0, &raw);
            }
            1
        }
        U_SETCURSOR => 0,
        U_SHOWCURSOR => 1,
        U_DESTROYCURSOR => 1,
        U_GETDOUBLECLICKTIME => 500,
        U_GETCARETBLINKTIME => 530,
        U_CREATECARET | U_DESTROYCARET | U_SETCARETPOS | U_SHOWCARET | U_HIDECARET => 1,
        U_GETKEYSTATE => 0,
        U_GETKEYBOARDSTATE => {
            if a0 != 0 {
                let z = [0u8; 256];
                api::wr_bytes(a0, &z);
            }
            1
        }
        U_GETKEYBOARDLAYOUT => {
            if a0 != 0 {
                task::current_id() as u64
            } else {
                0x0409_0409
            }
        }
        U_MAPVIRTUALKEYW => a0 & 0xFF,
        U_TOASCII => 0,
        U_ISCHARALPHANUMERICW => char::from_u32(a0 as u32).map(|c| c.is_alphanumeric() as u64).unwrap_or(0),
        U_ISCHARALPHAW => char::from_u32(a0 as u32).map(|c| c.is_alphabetic() as u64).unwrap_or(0),
        U_ISCHARLOWERW => char::from_u32(a0 as u32).map(|c| c.is_lowercase() as u64).unwrap_or(0),
        U_CHARLOWERW | U_CHARUPPERW => {
            let lower = id == U_CHARLOWERW;
            if a0 < 0x10000 {
                // Atom-style low word: no-op in Rust OS.
                return Some(a0);
            }
            let Some(s) = wstr(a0, 512) else { return Some(a0); };
            let out: String = if lower { s.to_lowercase() } else { s.to_uppercase() };
            api::wr_wide(a0, 512, &out);
            a0
        }
        U_CLIENTTOSCREEN => {
            if let Some(r) = rect_read(a0) {
                let w = crate::win32::gui::extra_win(pid, a1);
                let (wx, wy) = w.map(|w| (w.rect.0, w.rect.1)).unwrap_or((0, 0));
                rect_write(a0, (r.0 + wx, r.1 + wy, r.2 + wx, r.3 + wy));
            }
            1
        }
        U_SCREENTOCLIENT => {
            if let Some(r) = rect_read(a0) {
                let w = crate::win32::gui::extra_win(pid, a1);
                let (wx, wy) = w.map(|w| (w.rect.0, w.rect.1)).unwrap_or((0, 0));
                rect_write(a0, (r.0 - wx, r.1 - wy, r.2 - wx, r.3 - wy));
            }
            1
        }
        U_MAPWINDOWPOINTS => {
            let count = a2 as i32;
            let w = crate::win32::gui::extra_win(pid, a0);
            let (dx, dy) = match (a1, w) {
                (_, Some(from)) if a3 == 0 => (-from.rect.0, -from.rect.1),
                (_, Some(from)) => {
                    let to = crate::win32::gui::extra_win(pid, a3);
                    let (tx, ty) = to.map(|t| (t.rect.0, t.rect.1)).unwrap_or((0, 0));
                    (from.rect.0 - tx, from.rect.1 - ty)
                }
                _ => (0, 0),
            };
            let mut n = 0;
            for i in 0..count.max(0).min(256) {
                let addr = a0_addr(a, i as u64 * 8);
                if let (Some(x), Some(y)) = (read_i32_ptr(addr), read_i32_ptr(addr + 4)) {
                    write_i32_ptr(addr, x + dx);
                    write_i32_ptr(addr + 4, y + dy);
                    n = 1;
                }
            }
            let _ = n;
            0
        }
        U_OFFSETRECT => {
            if let Some(r) = rect_read(a0) {
                let (dx, dy) = (a1 as i32, a2 as i32);
                rect_write(a0, (r.0 + dx, r.1 + dy, r.2 + dx, r.3 + dy));
            }
            1
        }
        U_INFLATERECT => {
            if let Some(r) = rect_read(a0) {
                let (dx, dy) = (a1 as i32, a2 as i32);
                rect_write(a0, (r.0 - dx, r.1 - dy, r.2 + dx, r.3 + dy));
            }
            1
        }
        U_INTERSECTRECT => {
            let (Some(p), Some(q)) = (rect_read(a1), rect_read(a2)) else { return Some(0); };
            let r = (p.0.max(q.0), p.1.max(q.1), p.2.min(q.2), p.3.min(q.3));
            rect_write(a0, r);
            (r.2 > r.0 && r.3 > r.1) as u64
        }
        U_EQUALRECT => {
            let (Some(p), Some(q)) = (rect_read(a0), rect_read(a1)) else { return Some(0); };
            (p == q) as u64
        }
        U_PTINRECT => {
            let Some(r) = rect_read(a0) else { return Some(0); };
            let mut raw = [0u8; 8];
            if !api::rd_bytes(a1, &mut raw) {
                return Some(0);
            }
            let (x, y) = (
                i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
                i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            );
            (x >= r.0 && x < r.2 && y >= r.1 && y < r.3) as u64
        }
        U_SETRECTEMPTY => {
            rect_write(a0, (0, 0, 0, 0));
            1
        }
        U_ADJUSTWINDOWRECTEX => {
            if let Some(r) = rect_read(a0) {
                let style = a1 as u32;
                let (mut l, mut t, mut rr, mut b) = r;
                if style & 0x00C0_0000 != 0 {
                    l -= 4;
                    t -= 4;
                    rr += 4;
                    b += 4;
                }
                if style & 0x0004_0000 != 0 {
                    b += 26;
                }
                rect_write(a0, (l, t, rr, b));
            }
            1
        }
        U_REDRAWWINDOW => {
            let _ = frame;
            if a1 == 0 || (arg(frame, 4) as u32 & 0x0001 != 0) {
                crate::win32::gui::extra_repaint_window(pid, a0);
            }
            1
        }
        U_VALIDATERECT => 1,
        U_GETUPDATERGN => 1,
        U_LOCKWINDOWUPDATE => 1,
        U_GETFOCUS => crate::win32::gui::extra_focus(pid),
        U_SETFOREGROUNDWINDOW | U_BRINGWINDOWTOTOP => 1,
        U_GETACTIVEWINDOW => crate::win32::gui::extra_wins(pid)
            .into_iter()
            .find(|w| w.parent == 0 && w.visible)
            .map(|w| w.hwnd)
            .unwrap_or(0),
        U_GETLASTACTIVEPOPUP => a0,
        U_ISICONIC | U_ISZOOMED => 0,
        U_GETWINDOWPLACEMENT => {
            let mut raw = [0u8; 44];
            raw[0..4].copy_from_slice(&44u32.to_le_bytes());
            raw[4..8].copy_from_slice(&1u32.to_le_bytes());
            api::wr_bytes(a1, &raw);
            1
        }
        U_SETWINDOWPLACEMENT => 1,
        U_MONITORFROMPOINT | U_MONITORFROMRECT | U_MONITORFROMWINDOW => 0x1000_0001,
        U_GETMONITORINFOW => {
            let (sw, sh) = crate::window::screen_size();
            let mut raw = [0u8; 40];
            raw[0..4].copy_from_slice(&40u32.to_le_bytes());
            raw[4..8].copy_from_slice(&0i32.to_le_bytes());
            raw[8..12].copy_from_slice(&0i32.to_le_bytes());
            raw[12..16].copy_from_slice(&sw.to_le_bytes());
            raw[16..20].copy_from_slice(&sh.to_le_bytes());
            raw[20..24].copy_from_slice(&0i32.to_le_bytes());
            raw[24..28].copy_from_slice(&0i32.to_le_bytes());
            raw[28..32].copy_from_slice(&sw.to_le_bytes());
            raw[32..36].copy_from_slice(&sh.to_le_bytes());
            raw[36..40].copy_from_slice(&1u32.to_le_bytes());
            api::wr_bytes(a1, &raw);
            1
        }
        U_ENUMDISPLAYMONITORS => 1,
        U_ENUMCHILDWINDOWS | U_ENUMTHREADWINDOWS => 1,
        U_CHILDWINDOWFROMPOINTEX | U_WINDOWFROMPOINT => 0,
        U_REGISTERWINDOWMESSAGEW => {
            let name = wstr(a0, 128).unwrap_or_default();
            EXTRA.with(|e| {
                if let Some(m) = e.reg_msgs.iter().find(|m| m.0 == name) {
                    return m.1 as u64;
                }
                let id = e.next_msg_id;
                e.next_msg_id = e.next_msg_id.wrapping_add(1);
                e.reg_msgs.push((name, id));
                id as u64
            })
        }
        U_SENDMESSAGETIMEOUTW => {
            let r = user32_call(crate::win32::gui::uid::SEND_MESSAGE_W, a0, a1, a2, a3);
            if arg(frame, 6) != 0 {
                api::wr_u32(arg(frame, 6), 0);
            }
            r
        }
        U_CALLWINDOWPROCW => {
            let _ = (a1, a2, a3);
            let _ = frame;
            0
        }
        U_CALLNEXTHOOKEX => 0,
        U_SETWINDOWSHOOKEXW => 1,
        U_UNHOOKWINDOWSHOOKEX => 1,
        U_SETLAYEREDWINDOWATTRIBUTES => 1,
        U_FLASHWINDOWEX => 0,
        U_MESSAGEBEEP => 1,
        U_TRACKMOUSEEVENT => 1,
        U_NOTIFYWINEVENT => 0,
        U_MOUSE_EVENT => 0,
        U_GETDLGCTRLID => crate::win32::gui::extra_win(pid, a0).map(|w| w.id as u64).unwrap_or(0),
        U_GETDLGITEMINT => 0,
        U_SETDLGITEMINT => 1,
        U_SENDDLGITEMMESSAGEW => {
            let item = user32_call(crate::win32::gui::uid::GET_DLG_ITEM, a0, a1, 0, 0);
            if item == 0 {
                return Some(0);
            }
            user32_call(crate::win32::gui::uid::SEND_MESSAGE_W, item, a2, a3, arg(frame, 4))
        }
        U_CREATEDIALOGPARAMW | U_CREATEDIALOGINDIRECTPARAMW => {
            crate::win32::gui::create_dialog_ex(pid, a1, a3)
        }
        U_DIALOGBOXINDIRECTPARAMW => 0,
        U_ISDIALOGMESSAGEW => 0,
        U_CREATEACCELERATORTABLEW => 0x7100,
        U_DESTROYACCELERATORTABLE => 1,
        U_TRANSLATEACCELERATORW => 0,
        U_LOADSTRINGW => {
            if a3 != 0 && a2 > 0 {
                api::wr_wide(a3, a2 as usize, "");
            }
            0
        }
        U_LOADSTRINGA => {
            if a3 != 0 && a2 > 0 {
                api::wr_cstr(a3, a2 as usize, "");
            }
            0
        }
        U_LOADICONW | U_LOADCURSORW | U_LOADBITMAPW | U_LOADMENUW | U_LOADIMAGEW => {
            if crate::win32::stubs::trace_enabled() {
                crate::serial::_print(core::format_args!(
                    "[W32] loadres a0={:#x} a1={:#x} a2={:#x} a3={:#x} -> 0x6000
",
                    a0, a1, a2, a3
                ));
            }
            0x6000
        }
        U_DESTROYICON => 1,
        U_CREATEICONINDIRECT => 0x6000,
        U_GETICONINFO => 1,
        U_DRAWICONEX => 1,
        U_INSERTMENUITEMW | U_INSERTMENUW | U_MODIFYMENUW => {
            let _ = (a0, a1, a2, a3);
            1
        }
        U_DELETEMENU | U_REMOVEMENU => 1,
        U_GETMENUITEMID | U_GETMENUSTATE | U_GETMENUSTRINGW | U_GETMENUITEMINFOW => 0,
        U_SETMENUITEMINFOW | U_SETMENUITEMBITMAPS => 1,
        U_CHECKMENURADIOITEM => 1,
        U_DRAWMENUBAR => 1,
        U_TRACKPOPUPMENUEX => 0,
        U_GETMENUBARINFO | U_GETSCROLLBARINFO | U_GETSCROLLINFO | U_GETSCROLLPOS | U_GETSCROLLRANGE => 0,
        U_SETSCROLLINFO | U_SETSCROLLPOS | U_SETSCROLLRANGE | U_SHOWSCROLLBAR | U_SCROLLWINDOW => 1,
        U_GETCOMBOBOXINFO => 0,
        U_DRAWEDGE | U_DRAWFOCUSRECT | U_DRAWFRAMECONTROL | U_FRAMERECT => 1,
        U_BEGINDEFERWINDOWPOS => 1,
        U_DEFERWINDOWPOS => 1,
        U_ENDDEFERWINDOWPOS => 1,
        U_UNREGISTERCLASSW => 1,
        U_SYSTEMPARAMETERSINFOA | U_SYSTEMPARAMETERSINFOW => {
            let (sw, sh) = crate::window::screen_size();
            let action = a1 as u32;
            let out = a3;
            match action {
                0x0030 => {
                    // SPI_GETWORKAREA
                    if out != 0 {
                        rect_write(out, (0, 0, sw, sh - 40));
                    }
                }
                0x0005 => {
                    // SPI_GETKEYBOARDDELAY
                    if out != 0 {
                        api::wr_u32(out, 1);
                    }
                }
                0x0010 | 0x0011 | 0x0012 => {
                    // SPI_GETFONTSMOOTHING / DROPSHADOW / etc
                    if out != 0 {
                        api::wr_u32(out, 0);
                    }
                }
                0x0013 | 0x001B | 0x0020 => {
                    if out != 0 {
                        api::wr_u32(out, 32);
                    }
                }
                _ => {
                    if out != 0 {
                        api::wr_u32(out, 0);
                    }
                }
            }
            if a2 != 0 && out != 0 {
                // pvParam is the second data pointer for some queries
            }
            1
        }
        U_MSGWAITFORMULTIPLEOBJECTS => {
            crate::win32::api::dispatch_sleep_pub(a1 as u32 as u64);
            0
        }
        U_SETPARENT => {
            let w = crate::win32::gui::extra_win(pid, a0);
            match w {
                Some(mut w) => {
                    let style = w.style;
                    crate::win32::gui::extra_set_style(pid, a0, style);
                    let _ = w;
                    0
                }
                None => 0,
            }
        }
        U_WSPRINTFW => {
            let text = wsprintf_w(frame, a0, a1, a2, a3);
            if text == 0 {
                0
            } else {
                text
            }
        }
        _ => return None,
    };
    Some(v)
}
