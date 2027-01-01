//! Extra gdi32 entry points for the extra Win32 stub dispatch table.

use super::*;

// --- gdi32 extras --------------------------------------------------------------

struct FontObj {
    handle: u64,
    pid: u32,
    lf_bytes: Vec<u8>,
}

static FONTS: IrqLock<Vec<FontObj>> = IrqLock::new(Vec::new());
static GDI_SEQ: IrqLock<u32> = IrqLock::new(1);

fn gdi_next_handle(base: u64) -> u64 {
    GDI_SEQ.with(|s| {
        *s = s.wrapping_add(1);
        base + (*s & 0xFFF) as u64
    })
}

fn gdi_font_create(pid: u32, lf_bytes: Vec<u8>) -> u64 {
    let h = gdi_next_handle(0x0008_0000);
    FONTS.with(|f| f.push(FontObj { handle: h, pid, lf_bytes }));
    h
}

fn wide_len_limited(addr: u64, max: usize) -> usize {
    let mut n = 0;
    while n < max {
        let mut b = [0u8; 2];
        if !api::rd_bytes(addr + (n as u64) * 2, &mut b) {
            break;
        }
        if u16::from_le_bytes(b) == 0 {
            break;
        }
        n += 1;
    }
    n
}

pub(super) fn gdi_dispatch(id: u32, frame: &InterruptFrame, a: &[u64; 4]) -> Option<u64> {
    use eid::*;
    let (a0, a1, a2, a3) = (a[0], a[1], a[2], a[3]);
    let pid = task::current_id();
    let v: u64 = match id {
        G_CREATEFONTINDIRECTW => {
            let mut lf = vec![0u8; 92];
            if a0 != 0 {
                api::rd_bytes(a0, &mut lf);
            }
            gdi_font_create(pid, lf)
        }
        G_CREATEFONTW => {
            let mut lf = vec![0u8; 92];
            let h = a0 as i32;
            let w = a2 as i32;
            lf[0..4].copy_from_slice(&h.to_le_bytes());
            lf[4..8].copy_from_slice(&w.to_le_bytes());
            lf[16..20].copy_from_slice(&(a3 as i32).to_le_bytes()); // weight/quality word
            gdi_font_create(pid, lf)
        }
        G_GETOBJECTW => {
            let cb = a1 as i32;
            if a2 == 0 || cb <= 0 {
                return Some(0);
            }
            let mut buf = vec![0u8; cb as usize];
            let found = FONTS.with(|f| {
                f.iter()
                    .find(|fo| fo.handle == a0 && fo.pid == pid)
                    .map(|fo| fo.lf_bytes.clone())
            });
            if let Some(lf) = found {
                let n = lf.len().min(buf.len());
                buf[..n].copy_from_slice(&lf[..n]);
                api::wr_bytes(a2, &buf);
                return Some(n.min(cb as usize) as u64);
            }
            if a0 >= 0x000A_0000 && a0 < 0x000B_0000 {
                // bitmap: fill BITMAP (width, height, bpp) minimally
                buf[4..8].copy_from_slice(&1i32.to_le_bytes());
                buf[8..12].copy_from_slice(&1i32.to_le_bytes());
                buf[20..22].copy_from_slice(&32u16.to_le_bytes());
                api::wr_bytes(a2, &buf);
                return Some(buf.len() as u64);
            }
            api::wr_bytes(a2, &buf);
            cb as u64
        }
        G_GETTEXTMETRICSW => {
            if a1 == 0 {
                return Some(0);
            }
            let mut m = [0u8; 60];
            // TEXTMETRICW: tmHeight at +0, tmAscent +4, tmDescent +8, tmAveCharWidth +20,
            // tmMaxCharWidth +24, tmWeight +32, tmOverhang +44, tmDigitizedAspectX/Y +52/+56
            m[0..4].copy_from_slice(&18i32.to_le_bytes());
            m[4..8].copy_from_slice(&14i32.to_le_bytes());
            m[8..12].copy_from_slice(&4i32.to_le_bytes());
            m[12..16].copy_from_slice(&6i32.to_le_bytes());
            m[16..20].copy_from_slice(&2i32.to_le_bytes());
            m[20..24].copy_from_slice(&9i32.to_le_bytes());
            m[24..28].copy_from_slice(&9i32.to_le_bytes());
            m[32..36].copy_from_slice(&400i32.to_le_bytes());
            m[40..42].copy_from_slice(&96u16.to_le_bytes());
            m[42..44].copy_from_slice(&96u16.to_le_bytes());
            api::wr_bytes(a1, &m);
            1
        }
        G_GETTEXTEXTENTPOINT32W | G_GETTEXTEXTENTPOINTW => {
            let s = wstr(a0, 8192).unwrap_or_default();
            let (tw, th) = crate::win32::gui::extra_measure_text(&s);
            let (tw, th) = if a2 >= 0 && (a2 as usize) < s.chars().count() {
                (a2 as i32 * 9, th)
            } else {
                (tw, th)
            };
            if a3 != 0 {
                let _ = api::wr_u32(a3, tw as u32);
                let _ = api::wr_u32(a3 + 4, th as u32);
            }
            1
        }
        G_GETTEXTEXTENTPOINT32A => {
            let s = astr(a0, 8192).unwrap_or_default();
            let (tw, th) = crate::win32::gui::extra_measure_text(&s);
            if a3 != 0 {
                let _ = api::wr_u32(a3, tw as u32);
                let _ = api::wr_u32(a3 + 4, th as u32);
            }
            1
        }
        G_GETTEXTEXTENTEXPOINTW | G_GETTEXTEXTENTEXPOINTA => {
            let s = if id == G_GETTEXTEXTENTEXPOINTW {
                wstr(a0, 8192).unwrap_or_default()
            } else {
                astr(a0, 8192).unwrap_or_default()
            };
            let max_w = a2 as i32;
            let (fit, dx) = fit_text(&s, max_w);
            if a3 != 0 {
                api::wr_u32(a3, fit as u32);
            }
            if a4_ptr(frame, 5) != 0 && a4_ptr(frame, 5) != 0 {
                let ptr = a4_ptr(frame, 5);
                for i in 0..fit {
                    api::wr_u32(ptr + (i as u64) * 4, (i as i32 + 1) as u32 * 9);
                }
            }
            if let Some(out) = a4_out(frame, 6) {
                let _ = api::wr_u32(out, fit as u32 * 9);
                let _ = api::wr_u32(out + 4, 18);
            } else if a4_ptr(frame, 6) != 0 {
                let _ = api::wr_u32(a4_ptr(frame, 6), fit as u32 * 9);
                let _ = api::wr_u32(a4_ptr(frame, 6) + 4, 18);
            }
            let _ = dx;
            1
        }
        G_EXTTEXTOUTA | G_EXTTEXTOUTW => {
            let wide = id == G_EXTTEXTOUTW;
            let str_ptr = arg(frame, 5);
            let cch = arg(frame, 6) as i32;
            let text = if wide {
                wstr(str_ptr, 8192).unwrap_or_default()
            } else {
                astr(str_ptr, 8192).unwrap_or_default()
            };
            let text: String = if cch >= 0 {
                text.chars().take(cch as usize).collect()
            } else {
                text
            };
            crate::win32::gui::extra_text_out(a0, a1 as i32, a2 as i32, &text) as u64
        }
        G_GETDEVICECAPS => match a1 as u32 {
            8 => 1000,
            10 => 700,
            12 => 32,
            14 => 1,
            88 | 90 => 96,
            104 => 1280,
            105 => 1024,
            106 => 1024,
            _ => 0,
        },
        G_GETPIXEL => 0x00FF_FFFF,
        G_CREATEBITMAP | G_CREATECOMPATIBLEBITMAP | G_CREATEDIBSECTION | G_CREATEPEN
        | G_EXTCREATEPEN | G_CREATEHATCHBRUSH | G_CREATEPATTERNBRUSH | G_CREATERECTRGN
        | G_CREATERECTRGNINDIRECT => gdi_next_handle(0x000A_0000),
        G_COMBINERGN => 1,
        G_SELECTCLIPRGN | G_GETCLIPRGN | G_EXCLUDECLIPRECT | G_INTERSECTCLIPRECT => 1,
        G_SAVEDC | G_RESTOREDC => 1,
        G_SETROP2 | G_SETSTRETCHBLTMODE | G_SETTEXTALIGN | G_SETDCBRUSHCOLOR | G_SETBRUSHORGEX
        | G_SETWINDOWORGEX | G_OFFSETWINDOWORGEX | G_DPTOLP => 1,
        G_GETROP2 => 13,
        G_MOVETOEX => 1,
        G_LINETO | G_POLYLINE | G_POLYGON | G_ELLIPSE | G_ROUNDRECT | G_PATBLT | G_RECTVISIBLE
        | G_ENUMFONTFAMILIESEXW | G_STRETCHBLT | G_STRETCHDIBITS | G_GDIALPHABLEND
        | G_GETDIBITS | G_SETDIBITS | G_STARTDOCW | G_STARTPAGE | G_ENDPAGE | G_ENDDOC => 1,
        _ => return None,
    };
    Some(v)
}

fn a4_ptr(frame: &InterruptFrame, idx: usize) -> u64 {
    arg(frame, idx)
}

fn a4_out(frame: &InterruptFrame, idx: usize) -> Option<u64> {
    let p = arg(frame, idx);
    if p != 0 { Some(p) } else { None }
}

fn fit_text(s: &str, max_w: i32) -> (usize, i32) {
    let total = s.chars().count();
    if max_w <= 0 {
        return (0, 0);
    }
    let fit = ((max_w / 9) as usize).min(total);
    (fit, fit as i32 * 9)
}
