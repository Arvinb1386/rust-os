//! Extra shlwapi entry points for the extra Win32 stub dispatch table.

use super::*;

// --- shlwapi extras -------------------------------------------------------------

fn path_split_index(s: &str) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let mut idx = 0;
    for i in 0..chars.len() {
        if chars[i] == '\\' || chars[i] == '/' {
            idx = i + 1;
        }
    }
    idx
}

fn path_normalize(src: &str) -> String {
    let src = src.replace('/', "\\");
    let (prefix, rest) = if src.len() >= 2 && src.as_bytes()[1] == b':' {
        (&src[..2], &src[2..])
    } else if src.starts_with("\\\\") {
        ("\\\\", &src[2..])
    } else if src.starts_with('\\') {
        ("\\", &src[1..])
    } else {
        ("", &src[..])
    };
    let mut parts: Vec<&str> = Vec::new();
    let absolute = rest.starts_with('\\') || !prefix.is_empty();
    for seg in rest.split('\\') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    let mut out = String::from(prefix);
    if absolute {
        out.push('\\');
    }
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push('\\');
        }
        out.push_str(p);
    }
    out
}

fn wstr_index_char(s: &str, idx: usize) -> u64 {
    let units: usize = s.chars().take(idx).map(|c| c.len_utf16()).sum();
    (units * 2) as u64
}

pub(super) fn shlwapi_dispatch(id: u32, _frame: &InterruptFrame, a: &[u64; 4]) -> Option<u64> {
    use eid::*;
    use xid::*;

    let (a0, a1, a2, a3) = (a[0], a[1], a[2], a[3]);
    let v: u64 = match id {
        SW_PATHFINDFILENAMEW => {
            let Some(s) = wstr(a0, 1024) else { return Some(0); };
            let idx = path_split_index(&s);
            a0 + wstr_index_char(&s, idx)
        }
        SW_PATHREMOVEFILESPECW => {
            let Some(s) = wstr(a0, 1024) else { return Some(0); };
            let idx = path_split_index(&s);
            if idx == 0 {
                return Some(0);
            }
            let mut end = idx;
            let chars: Vec<char> = s.chars().collect();
            if end > 0 && (chars[end - 1] == '\\' || chars[end - 1] == '/') && end > 1 {
                end -= 1;
            }
            let truncated: String = chars[..end].iter().collect();

            api::wr_wide(a0, 1024, &truncated);
            if end <= 2 && s.as_bytes().get(1) == Some(&b':') {
                api::wr_wide(a0, 1024, &format!("{}\\", truncated));
            }
            1
        }
        SW_PATHREMOVEEXTENSIONW => {
            let Some(s) = wstr(a0, 1024) else { return Some(0); };
            let chars: Vec<char> = s.chars().collect();
            let start = path_split_index(&s);
            let mut cut = None;
            for i in start..chars.len() {
                if chars[i] == '.' {
                    cut = Some(i);
                }
            }
            match cut {
                Some(i) => {
                    let truncated: String = chars[..i].iter().collect();
                    api::wr_wide(a0, 1024, &truncated);
                    1
                }
                None => 0,
            }
        }
        SW_PATHFINDEXTENSIONW => {
            let Some(s) = wstr(a0, 1024) else { return Some(0); };
            let chars: Vec<char> = s.chars().collect();
            let start = path_split_index(&s);
            let mut cut = None;
            for i in start..chars.len() {
                if chars[i] == '.' {
                    cut = Some(i);
                }
            }
            match cut {
                Some(i) => a0 + wstr_index_char(&s, i),
                None => a0 + wstr_index_char(&s, chars.len()),
            }
        }
        SW_PATHCOMBINEW => {
            let dir = wstr(a1, 1024).unwrap_or_default();
            let file = wstr(a2, 1024).unwrap_or_default();
            let combined = if file.len() >= 2 && file.as_bytes()[1] == b':' {
                file.clone()
            } else if file.starts_with('\\') || file.starts_with('/') {
                file.clone()
            } else if dir.is_empty() {
                file.clone()
            } else if dir.ends_with('\\') || dir.ends_with('/') {
                format!("{}{}", dir, file)
            } else {
                format!("{}\\{}", dir, file)
            };
            api::wr_wide(a0, 1024, &combined);
            a0
        }
        SW_PATHAPPENDW => {
            let base = wstr(a0, 1024).unwrap_or_default();
            let more = wstr(a1, 1024).unwrap_or_default();
            let combined = if base.is_empty() {
                more.clone()
            } else if more.starts_with('\\') || more.starts_with('/') {
                format!("{}\\{}", base.trim_end_matches(['\\', '/']), more.trim_start_matches(['\\', '/']))
            } else {
                format!("{}\\{}", base.trim_end_matches(['\\', '/']), more)
            };
            api::wr_wide(a0, 1024, &combined);
            1
        }
        SW_PATHCANONICALIZEW => {
            let src = wstr(a1, 1024).unwrap_or_default();
            let out = path_normalize(&src);
            api::wr_wide(a0, 1024, &out);
            1
        }
        SW_PATHSTRIPPATHW => {
            let Some(s) = wstr(a0, 1024) else { return Some(0); };
            let idx = path_split_index(&s);
            let file: String = s.chars().skip(idx).collect();
            api::wr_wide(a0, 1024, &file);
            0
        }
        SW_PATHISRELATIVEW => {
            let s = wstr(a0, 1024).unwrap_or_default();
            let b = s.as_bytes();
            let rel = !(b.len() >= 2 && b[1] == b':') && !s.starts_with('\\') && !s.starts_with('/');
            rel as u64
        }
        SW_PATHISNETWORKPATHW => 0,
        SW_PATHGETDRIVENUMBERW => {
            let s = wstr(a0, 1024).unwrap_or_default();
            let b = s.as_bytes();
            if b.len() >= 2 && b[1] == b':' {
                let c = b[0].to_ascii_uppercase();
                if c.is_ascii_uppercase() {
                    return Some((c - b'A') as u64);
                }
            }
            u64::MAX
        }
        SW_PATHMATCHSPECW => {
            let path = wstr(a0, 1024).unwrap_or_default();
            let spec = wstr(a1, 1024).unwrap_or_default();
            wildcard_match(&spec, &path) as u64
        }
        SW_PATHCOMPACTPATHEXW => {
            let src = wstr(a1, 1024).unwrap_or_default();
            let max_chars = a2 as usize;
            let out: String = if src.chars().count() <= max_chars {
                src
            } else if max_chars >= 4 {
                let tail: String = src.chars().skip(src.chars().count() - (max_chars - 3)).collect();
                format!("...{}", tail)
            } else {
                src.chars().take(max_chars).collect()
            };
            api::wr_wide(a0, 1024, &out);
            1
        }
        SW_PATHFILEEXISTSW => {
            let s = wstr(a0, 1024).unwrap_or_default();
            let cwd = task::win_cwd_current();
            match crate::win32::fs::to_fs_path_pub(&s, &cwd) {
                Ok(p) => crate::program::metadata(&p).is_ok() as u64,
                Err(_) => 0,
            }
        }
        SW_PATHCREATEFROMURLW | SW_ASSOCQUERYSTRINGW => 0,
        SW_COLORADJUSTLUMA => {
            let rgb = a0 as u32;
            let (r, g, b) = ((rgb & 0xFF) as i32, ((rgb >> 8) & 0xFF) as i32, ((rgb >> 16) & 0xFF) as i32);
            let pct = a1 as i32;
            let f = |c: i32| ((c * pct) / 100).clamp(0, 255) as u32;
            (r_out(r) & 0) as u64 | ((f(r) | (f(g) << 8) | (f(b) << 16)) as u64)
        }
        SW_COLORHLSTORGB => {
            let h = (a0 & 0xFF) as f32 / 240.0 * 360.0;
            let l = ((a0 >> 8) & 0xFF) as f32 / 240.0;
            let s = ((a0 >> 16) & 0xFF) as f32 / 240.0;
            let (r, g, b) = hls_to_rgb(h, l, s);
            ((r as u64) | ((g as u64) << 8) | ((b as u64) << 16)) as u64
        }
        SW_COLORRGBTOHLS => {
            let rgb = a0 as u32;
            let (r, g, b) = ((rgb & 0xFF) as f32 / 255.0, ((rgb >> 8) & 0xFF) as f32 / 255.0, ((rgb >> 16) & 0xFF) as f32 / 255.0);
            let (h, l, s) = rgb_to_hls(r, g, b);
            let h = ((h / 360.0 * 240.0) as u32) & 0xFF;
            let l = ((l * 240.0) as u32) & 0xFF;
            let s = ((s * 240.0) as u32) & 0xFF;
            (h | (l << 8) | (s << 16)) as u64
        }
        SW_STRSTRIW | SW_STRSTRW => {
            let hay = wstr(a0, 4096).unwrap_or_default();
            let needle = wstr(a1, 4096).unwrap_or_default();
            let (hay_l, needle_l) = if id == SW_STRSTRIW {
                (hay.to_lowercase(), needle.to_lowercase())
            } else {
                (hay.clone(), needle.clone())
            };
            match hay_l.find(&needle_l) {
                Some(byte_idx) => {
                    let char_idx = hay_l[..byte_idx].chars().count();
                    a0 + wstr_index_char(&hay, char_idx)
                }
                None => 0,
            }
        }
        SW_STRCHRW => {
            let hay = wstr(a0, 4096).unwrap_or_default();
            let target = char::from_u32(a1 as u32).unwrap_or('\0');
            match hay.chars().position(|c| c == target) {
                Some(i) => a0 + wstr_index_char(&hay, i),
                None => 0,
            }
        }
        SW_STRCMPIW => {
            let x = wstr(a0, 4096).unwrap_or_default().to_lowercase();
            let y = wstr(a1, 4096).unwrap_or_default().to_lowercase();
            cmp_str(&x, &y) as i64 as u64
        }
        SW_STRCMPNIW => {
            let n = a2 as i32;
            let x: String = wstr(a0, 4096).unwrap_or_default().chars().take(n.max(0) as usize).collect();
            let y: String = wstr(a1, 4096).unwrap_or_default().chars().take(n.max(0) as usize).collect();
            cmp_str(&x.to_lowercase(), &y.to_lowercase()) as i64 as u64
        }
        SW_STRCPYW => {
            let s = wstr(a1, 4096).unwrap_or_default();
            api::wr_wide(a0, 4096, &s);
            a0
        }
        SW_STRCATW => {
            let base = wstr(a0, 4096).unwrap_or_default();
            let more = wstr(a1, 4096).unwrap_or_default();
            api::wr_wide(a0, 4096, &format!("{}{}", base, more));
            a0
        }
        SW_PATHREMOVEBACKSLASHW => {
            let s = wstr(a0, 1024).unwrap_or_default();
            let trimmed = s.trim_end_matches('\\');
            let modified = trimmed.len() != s.len();
            if modified {
                api::wr_wide(a0, 1024, trimmed);
            }
            a0 + (trimmed.chars().count() as u64) * 2 + if modified { 0 } else { 0 }
        }
        SW_PATHADDBACKSLASHW => {
            let s = wstr(a0, 1024).unwrap_or_default();
            if !s.ends_with('\\') {
                let out = format!("{}\\", s);
                api::wr_wide(a0, 1024, &out);
                a0 + wstr_index_char(&out, out.chars().count())
            } else {
                a0 + wstr_index_char(&s, s.chars().count())
            }
        }
        SW_SHGETVALUEW => 2,
        _ => return None,
    };
    Some(v)
}

fn r_out(v: i32) -> u32 {
    v as u32
}


fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let n: Vec<char> = name.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ni;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn hls_to_rgb(h: f32, l: f32, s: f32) -> (u8, u8, u8) {
    if s <= 0.0 {
        let v = (l * 255.0).clamp(0.0, 255.0) as u8;
        return (v, v, v);
    }
    let q = if l < 0.5 { l * (1.0 + s) } else { l + s - l * s };
    let p = 2.0 * l - q;
    let hue = |mut t: f32| -> f32 {
        if t < 0.0 { t += 1.0; }
        if t > 1.0 { t -= 1.0; }
        if t < 1.0 / 6.0 { p + (q - p) * 6.0 * t }
        else if t < 0.5 { q }
        else if t < 2.0 / 3.0 { p + (q - p) * (2.0 / 3.0 - t) * 6.0 }
        else { p }
    };
    let hh = h / 360.0;
    let r = hue(hh + 1.0 / 3.0);
    let g = hue(hh);
    let b = hue(hh - 1.0 / 3.0);
    (
        (r * 255.0).clamp(0.0, 255.0) as u8,
        (g * 255.0).clamp(0.0, 255.0) as u8,
        (b * 255.0).clamp(0.0, 255.0) as u8,
    )
}

fn rgb_to_hls(r: f32, g: f32, b: f32) -> (f32, f32, f32) {
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let l = (max + min) / 2.0;
    if max == min {
        return (0.0, l, 0.0);
    }
    let d = max - min;
    let s = if l > 0.5 { d / (2.0 - max - min) } else { d / (max + min) };
    let h = if max == r {
        ((g - b) / d + if g < b { 6.0 } else { 0.0 }) / 6.0
    } else if max == g {
        ((b - r) / d + 2.0) / 6.0
    } else {
        ((r - g) / d + 4.0) / 6.0
    };
    (h * 360.0, l, s)
}
