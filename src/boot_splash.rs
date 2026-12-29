//! Modular Boot Splash Screen (Dark Clay + Glass foundation).
//!
//! Draws directly to the Limine linear framebuffer using integer-only math and zero
//! heap allocations, so it works immediately after `console::init()` (before the PMM
//! and kernel heap are initialized).
//!
//! Layout, colors, and emblem geometry are grouped at the top so the design can be
//! tweaked quickly without touching rendering logic.

use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, glyph};
use crate::framebuffer::{Canvas, Color};
use crate::{console, serial, version};

// --- Theme (matching the desktop's monochrome dark clay + platinum palette) ---
pub const BG_TOP: Color = Color::rgb(11, 12, 16);
pub const BG_BOTTOM: Color = Color::rgb(20, 22, 29);
pub const GLOW_CENTER: Color = Color::rgb(46, 50, 66);
pub const TILE_TOP: Color = Color::rgb(48, 52, 64);
pub const TILE_BOTTOM: Color = Color::rgb(26, 28, 36);
pub const TILE_RIM: Color = Color::rgb(96, 102, 120);
pub const EMBLEM_RING: Color = Color::rgb(232, 235, 244);
pub const EMBLEM_CORE: Color = Color::rgb(20, 22, 30);
pub const EMBLEM_ACCENT: Color = Color::rgb(212, 198, 170); // Subtle warm platinum
pub const TITLE_FG: Color = Color::rgb(242, 244, 249);
pub const SUBTITLE_FG: Color = Color::rgb(138, 144, 162);
pub const STATUS_FG: Color = Color::rgb(162, 168, 184);
pub const TRACK_BG: Color = Color::rgb(16, 17, 23);
pub const TRACK_BORDER: Color = Color::rgb(52, 56, 70);
pub const FILL_START: Color = Color::rgb(186, 192, 210);
pub const FILL_END: Color = Color::rgb(242, 244, 249);

// --- Layout constants ---
const TILE_SIZE: usize = 88;
const TILE_RADIUS: i32 = 22;
const BAR_WIDTH: usize = 260;
const BAR_HEIGHT: usize = 8;
const BAR_RADIUS: i32 = 4;

/// Integer square root for SDF rounded corners (no floating point).
#[inline]
fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = 1u64 << ((64 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Evaluates the background color (vertical gradient + soft centered radial glow)
/// at pixel `(x, y)` for a canvas of size `(w, h)`.
#[inline]
fn background_at(x: usize, y: usize, w: usize, h: usize) -> Color {
    let t = ((y * 255) / h.max(1)) as u8;
    let base = Color::blend(BG_BOTTOM, BG_TOP, t);

    let cx = (w / 2) as i64;
    let cy = ((h * 44) / 100) as i64;
    let dx = x as i64 - cx;
    let dy = y as i64 - cy;
    let max_r = (w.min(h) / 2).max(1) as i64;
    let dist_sq = (dx * dx + dy * dy) as u64;
    let max_sq = (max_r * max_r) as u64;
    if dist_sq < max_sq {
        let d = isqrt(dist_sq) as i64;
        // Soft falloff from 72/255 at center down to 0 at radius.
        let glow = (((max_r - d) * 72) / max_r) as u8;
        Color::blend(GLOW_CENTER, base, glow)
    } else {
        base
    }
}

/// Signed distance inside a rounded rectangle centered at `(cx, cy)` with half-size `(hw, hh)`.
#[inline]
fn rounded_rect_coverage(px: i32, py: i32, cx: i32, cy: i32, hw: i32, hh: i32, r: i32) -> u8 {
    let ax = (px - cx).abs() - (hw - r);
    let ay = (py - cy).abs() - (hh - r);
    let ox = ax.max(0) as i64;
    let oy = ay.max(0) as i64;
    let out_dist = isqrt((ox * ox + oy * oy) as u64) as i32;
    let in_dist = ax.max(ay).min(0);
    // Approximate signed distance in pixels * 16 for smooth 1px AA edge.
    let sd = out_dist + in_dist - r;
    if sd <= -1 {
        255
    } else if sd >= 1 {
        0
    } else {
        // sd == 0 sits on the edge
        140
    }
}

/// Draws the background across the full framebuffer.
fn draw_background(canvas: &mut Canvas) {
    let w = canvas.width;
    let h = canvas.height;
    for y in 0..h {
        for x in 0..w {
            let c = background_at(x, y, w, h);
            canvas.put_pixel(x, y, c);
        }
    }
}

/// Draws the sculpted dark-clay emblem tile with a minimalist geometric ring mark.
fn draw_emblem(canvas: &mut Canvas, cx: usize, cy: usize) {
    let half = (TILE_SIZE / 2) as i32;
    let x0 = cx.saturating_sub(TILE_SIZE / 2 + 12);
    let y0 = cy.saturating_sub(TILE_SIZE / 2 + 10);
    let x1 = (cx + TILE_SIZE / 2 + 12).min(canvas.width);
    let y1 = (cy + TILE_SIZE / 2 + 18).min(canvas.height);

    // 1. Soft drop shadow slightly below tile.
    for y in y0..y1 {
        for x in x0..x1 {
            let cov = rounded_rect_coverage(
                x as i32,
                y as i32,
                cx as i32,
                (cy + 10) as i32,
                half + 2,
                half + 2,
                TILE_RADIUS + 2,
            );
            if cov > 0 {
                let bg = background_at(x, y, canvas.width, canvas.height);
                let alpha = ((cov as u16 * 105) / 255) as u8;
                canvas.put_pixel(x, y, Color::blend(Color::rgb(0, 0, 0), bg, alpha));
            }
        }
    }

    // 2. Elevated clay tile body + subtle top rim highlight.
    let tx0 = cx.saturating_sub(TILE_SIZE / 2);
    let ty0 = cy.saturating_sub(TILE_SIZE / 2);
    let tx1 = (cx + TILE_SIZE / 2).min(canvas.width);
    let ty1 = (cy + TILE_SIZE / 2).min(canvas.height);
    for y in ty0..ty1 {
        let vt = (((y - ty0) * 255) / TILE_SIZE.max(1)) as u8;
        let body = Color::blend(TILE_BOTTOM, TILE_TOP, vt);
        for x in tx0..tx1 {
            let cov = rounded_rect_coverage(
                x as i32,
                y as i32,
                cx as i32,
                cy as i32,
                half,
                half,
                TILE_RADIUS,
            );
            if cov == 0 {
                continue;
            }
            let bg = background_at(x, y, canvas.width, canvas.height);
            let mut color = body;
            // Subtle inner 1px rim highlight at the top edge.
            let inner = rounded_rect_coverage(
                x as i32,
                y as i32,
                cx as i32,
                cy as i32,
                half - 1,
                half - 1,
                TILE_RADIUS - 1,
            );
            if inner == 0 {
                let rim_alpha = if y < cy { 150 } else { 48 };
                color = Color::blend(TILE_RIM, color, rim_alpha);
            }
            canvas.put_pixel(x, y, Color::blend(color, bg, cov));
        }
    }

    // 3. Geometric minimalist emblem: crisp open ring + warm platinum center dot.
    let outer_r: i64 = 22;
    let inner_r: i64 = 14;
    let dot_r: i64 = 4;
    let gx0 = cx.saturating_sub(24);
    let gy0 = cy.saturating_sub(24);
    let gx1 = (cx + 24).min(canvas.width);
    let gy1 = (cy + 24).min(canvas.height);
    for y in gy0..gy1 {
        for x in gx0..gx1 {
            let dx = x as i64 - cx as i64;
            let dy = y as i64 - cy as i64;
            let d2 = (dx * dx + dy * dy) as u64;
            if d2 <= (dot_r * dot_r) as u64 {
                canvas.put_pixel(x, y, EMBLEM_ACCENT);
            } else if d2 <= (inner_r * inner_r) as u64 {
                canvas.put_pixel(x, y, EMBLEM_CORE);
            } else if d2 <= (outer_r * outer_r) as u64 {
                // Leave a sleek diagonal notch at the top-right for a modern mark.
                if dx > 2 && dy < -2 && (dx + dy).abs() <= 4 {
                    continue;
                }
                canvas.put_pixel(x, y, EMBLEM_RING);
            }
        }
    }
}

/// Draws a centered string with optional integer scale and letter tracking against
/// the splash background (no boxy solid rectangle behind text).
fn draw_centered_text(
    canvas: &mut Canvas,
    y: usize,
    text: &str,
    fg: Color,
    scale: usize,
    tracking: usize,
) {
    let char_count = text.chars().count();
    if char_count == 0 {
        return;
    }
    let adv = GLYPH_WIDTH * scale + tracking;
    let total_w = char_count * adv - tracking;
    let start_x = canvas.width.saturating_sub(total_w) / 2;

    let mut cur_x = start_x;
    for ch in text.chars() {
        let bmp = glyph(ch);
        for row in 0..GLYPH_HEIGHT {
            for col in 0..GLYPH_WIDTH {
                let alpha = bmp[row * GLYPH_WIDTH + col];
                if alpha == 0 {
                    continue;
                }
                for sy in 0..scale {
                    let py = y + row * scale + sy;
                    if py >= canvas.height {
                        continue;
                    }
                    for sx in 0..scale {
                        let px = cur_x + col * scale + sx;
                        if px >= canvas.width {
                            continue;
                        }
                        let bg = background_at(px, py, canvas.width, canvas.height);
                        canvas.put_pixel(px, py, Color::blend(fg, bg, alpha));
                    }
                }
            }
        }
        cur_x += adv;
    }
}

/// Draws (or updates) the recessed progress bar track and smooth fill.
fn draw_progress_bar(canvas: &mut Canvas, bar_x: usize, bar_y: usize, pct: usize) {
    let pct = pct.min(100);
    let fill_w = (BAR_WIDTH * pct) / 100;
    let half_w = (BAR_WIDTH / 2) as i32;
    let half_h = (BAR_HEIGHT / 2) as i32;
    let cx = (bar_x + BAR_WIDTH / 2) as i32;
    let cy = (bar_y + BAR_HEIGHT / 2) as i32;

    for y in bar_y..(bar_y + BAR_HEIGHT).min(canvas.height) {
        for x in bar_x..(bar_x + BAR_WIDTH).min(canvas.width) {
            let cov = rounded_rect_coverage(x as i32, y as i32, cx, cy, half_w, half_h, BAR_RADIUS);
            if cov == 0 {
                continue;
            }
            let bg = background_at(x, y, canvas.width, canvas.height);
            let rel = x - bar_x;
            let mut color = if rel < fill_w {
                let ft = ((rel * 255) / BAR_WIDTH.max(1)) as u8;
                Color::blend(FILL_END, FILL_START, ft)
            } else {
                TRACK_BG
            };
            let inner = rounded_rect_coverage(
                x as i32,
                y as i32,
                cx,
                cy,
                half_w - 1,
                half_h - 1,
                (BAR_RADIUS - 1).max(0),
            );
            if inner == 0 && rel >= fill_w {
                color = TRACK_BORDER;
            }
            canvas.put_pixel(x, y, Color::blend(color, bg, cov));
        }
    }
}

/// Clears the status text strip back to the smooth splash background before redrawing.
fn clear_status_strip(canvas: &mut Canvas, y: usize, h: usize) {
    let y_end = (y + h).min(canvas.height);
    for py in y..y_end {
        for px in 0..canvas.width {
            let bg = background_at(px, py, canvas.width, canvas.height);
            canvas.put_pixel(px, py, bg);
        }
    }
}

/// Computes the vertical anchor points shared between `show()` and `set_progress()`.
fn layout_metrics(h: usize) -> (usize, usize, usize, usize, usize) {
    let emblem_cy = (h * 41) / 100;
    let title_y = emblem_cy + TILE_SIZE / 2 + 28;
    let subtitle_y = title_y + GLYPH_HEIGHT * 2 + 8;
    let bar_y = subtitle_y + GLYPH_HEIGHT + 34;
    let status_y = bar_y + BAR_HEIGHT + 16;
    (emblem_cy, title_y, subtitle_y, bar_y, status_y)
}

/// Renders the initial full-screen boot splash. Safe to call immediately after
/// `console::init()` (before PMM/heap initialization).
pub fn show(initial_status: &str) {
    serial::_print(format_args!("[BOOT] Splash: {} (0%)\n", initial_status));
    console::with_canvas(|canvas| {
        let (w, h) = (canvas.width, canvas.height);
        let (emblem_cy, title_y, subtitle_y, bar_y, status_y) = layout_metrics(h);

        draw_background(canvas);
        draw_emblem(canvas, w / 2, emblem_cy);
        draw_centered_text(canvas, title_y, "ALLIN OS", TITLE_FG, 2, 5);
        draw_centered_text(canvas, subtitle_y, version::VERSION_TAG, SUBTITLE_FG, 1, 1);

        let bar_x = w.saturating_sub(BAR_WIDTH) / 2;
        draw_progress_bar(canvas, bar_x, bar_y, 6);
        draw_centered_text(canvas, status_y, initial_status, STATUS_FG, 1, 0);
    });
}

/// Updates the splash progress bar (`0..=100`) and status label smoothly.
pub fn set_progress(pct: usize, status: &str) {
    serial::_print(format_args!("[BOOT] {} ({}%)\n", status, pct.min(100)));
    console::with_canvas(|canvas| {
        let (w, h) = (canvas.width, canvas.height);
        let (_, _, _, bar_y, status_y) = layout_metrics(h);
        let bar_x = w.saturating_sub(BAR_WIDTH) / 2;

        draw_progress_bar(canvas, bar_x, bar_y, pct);
        clear_status_strip(canvas, status_y, GLYPH_HEIGHT + 4);
        draw_centered_text(canvas, status_y, status, STATUS_FG, 1, 0);
    });
}
