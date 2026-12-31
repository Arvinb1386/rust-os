//! Software drawing surface: SDF rounded rectangles, frosted-glass blur, clay
//! surfaces, progress indicators, glyph rendering and cursor sprites.
//!
//! [`Canvas`] owns the framebuffer-sized pixel buffer (`0x00RRGGBB` pixels) plus
//! the cached wallpaper. Call [`Canvas::reset_frame`] before each composited
//! frame, draw with the primitives below (or the widgets in
//! [`super::widgets`]), then blit [`Canvas::pixels`] to the screen.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, glyph};
use crate::text_bidi;
use super::selection::TextSpan;
use super::theme::*;

/// Mouse cursor sprite selected by the window manager for the current pointer
/// position or drag edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorKind {
    /// Standard arrow pointer.
    Arrow,
    /// Diagonal NW-SE resize arrow.
    ResizeNwSe,
    /// Diagonal NE-SW resize arrow.
    ResizeNeSw,
    /// Horizontal E-W resize arrow.
    ResizeEw,
    /// Vertical N-S resize arrow.
    ResizeNs,
    /// Text I-beam cursor.
    IBeam,
}

/// Off-screen software rendering surface for the Alpha desktop UI.
pub struct Canvas {
    w: usize,
    h: usize,
    wallpaper: Vec<u32>,
    pixels: Vec<u32>,
    blur_tmp: Vec<u32>,
    text_spans: Vec<TextSpan>,
    record_text: bool,
}

impl Canvas {
    /// Creates a canvas of `w × h` pixels filled with the default wallpaper.
    pub fn new(w: usize, h: usize) -> Self {
        let mut comp = Self {
            w,
            h,
            wallpaper: vec![WALL_TOP; w * h],
            pixels: vec![WALL_TOP; w * h],
            blur_tmp: Vec::new(),
            text_spans: Vec::new(),
            record_text: true,
        };
        comp.generate_wallpaper();
        comp
    }

    /// Canvas width in pixels.
    pub fn width(&self) -> usize {
        self.w
    }

    /// Canvas height in pixels.
    pub fn height(&self) -> usize {
        self.h
    }

    /// The composited frame buffer (`0x00RRGGBB` pixels, row-major).
    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// Text spans recorded during the current frame, used by global selection.
    pub fn text_spans(&self) -> &[TextSpan] {
        &self.text_spans
    }

    /// Whether [`Canvas::draw_text`] currently records selectable text spans.
    pub fn recording_text(&self) -> bool {
        self.record_text
    }

    /// Enables or disables text-span recording (chrome and labels disable it).
    pub fn set_recording_text(&mut self, on: bool) {
        self.record_text = on;
    }

    /// Generates a calm, sculpted monochrome dark backdrop with soft light orbs
    /// and a subtle matte-clay arch/ring so frosted glass blur visibly shines through.
    pub fn generate_wallpaper(&mut self) {
        let w = self.w;
        let h = self.h;
        let wi = w as i64;
        let hi = h as i64;

        // Three restrained monochrome light sources (silver-graphite & warm pewter)
        let o1x = (wi * 24) / 100;
        let o1y = (hi * 28) / 100;
        let o1r2 = ((wi * 36) / 100).max(120).pow(2);

        let o2x = (wi * 76) / 100;
        let o2y = (hi * 66) / 100;
        let o2r2 = ((wi * 42) / 100).max(140).pow(2);

        let o3x = (wi * 52) / 100;
        let o3y = (hi * 92) / 100;
        let o3r2 = ((wi * 30) / 100).max(100).pow(2);

        // Soft floating monochrome ring/disc behind windows for authentic glass refraction
        let ring_cx = (wi * 52) / 100;
        let ring_cy = (hi * 44) / 100;
        let ring_r = (hi * 31) / 100;
        let ring_thick = (hi * 7) / 100;

        for y in 0..h {
            let yi = y as i64;
            let ty = ((y * 255) / h.max(1)) as u8;
            let base_row = blend(WALL_BOTTOM, WALL_TOP, ty);
            let row_off = y * w;
            for x in 0..w {
                let xi = x as i64;
                let mut c = base_row;

                // Soft radial orb 1 (cool silver-graphite glow)
                let d1 = (xi - o1x) * (xi - o1x) + (yi - o1y) * (yi - o1y);
                if d1 < o1r2 {
                    let s = (o1r2 - d1) * 100 / o1r2;
                    let a = ((s * s) / 180).min(56) as u8;
                    c = blend(rgb(96, 102, 120), c, a);
                }

                // Soft radial orb 2 (warm graphite glow)
                let d2 = (xi - o2x) * (xi - o2x) + (yi - o2y) * (yi - o2y);
                if d2 < o2r2 {
                    let s = (o2r2 - d2) * 100 / o2r2;
                    let a = ((s * s) / 190).min(48) as u8;
                    c = blend(rgb(104, 100, 110), c, a);
                }

                // Subtle bottom-center ambient bounce under dock
                let d3 = (xi - o3x) * (xi - o3x) + (yi - o3y) * (yi - o3y);
                if d3 < o3r2 {
                    let s = (o3r2 - d3) * 100 / o3r2;
                    let a = ((s * s) / 220).min(42) as u8;
                    c = blend(rgb(138, 142, 156), c, a);
                }

                // Soft sculpted monochrome clay ring (gives glass windows something rich to blur)
                let dr2 = (xi - ring_cx) * (xi - ring_cx) + (yi - ring_cy) * (yi - ring_cy);
                let inner = (ring_r - ring_thick).max(0);
                let outer = ring_r + ring_thick;
                if dr2 >= inner * inner && dr2 <= outer * outer {
                    let dist = isqrt_u64(dr2 as u64) as i64;
                    let edge = (dist - ring_r).abs();
                    if edge < ring_thick {
                        let f = ((ring_thick - edge) * 255) / ring_thick.max(1);
                        let shade = if yi < ring_cy {
                            rgb(148, 152, 168)
                        } else {
                            rgb(70, 74, 88)
                        };
                        let alpha = ((f * 42) / 255) as u8;
                        c = blend(shade, c, alpha);
                    }
                }

                self.wallpaper[row_off + x] = c;
            }
        }
    }

    /// Copies the cached wallpaper into the frame buffer and clears text spans.
    pub fn reset_frame(&mut self) {
        self.pixels.copy_from_slice(&self.wallpaper);
        self.text_spans.clear();
        self.record_text = true;
    }

    #[inline]
    /// Writes one opaque pixel, clipping silently to the canvas bounds.
    pub fn set_px(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            self.pixels[(y as usize) * self.w + (x as usize)] = color;
        }
    }

    #[inline]
    /// Alpha-blends one pixel over the current frame, clipping to bounds.
    pub fn blend_px(&mut self, x: i32, y: i32, fg: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            let idx = (y as usize) * self.w + (x as usize);
            self.pixels[idx] = if alpha == 255 {
                fg
            } else {
                blend(fg, self.pixels[idx], alpha)
            };
        }
    }

    /// Copies a `w × h` pixel block (`0x00RRGGBB`, row-major) onto the canvas at
    /// `(x, y)`, clipping silently to the canvas bounds (used for task windows).
    pub fn blit_rgb(&mut self, x: i32, y: i32, w: i32, h: i32, src: &[u32]) {
        if w <= 0 || h <= 0 {
            return;
        }
        let x0 = x.clamp(0, self.w as i32);
        let y0 = y.clamp(0, self.h as i32);
        let x1 = x.saturating_add(w).clamp(0, self.w as i32);
        let y1 = y.saturating_add(h).clamp(0, self.h as i32);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for py in y0..y1 {
            let src_row = ((py - y) as usize) * (w as usize);
            let dst_row = (py as usize) * self.w;
            for px in x0..x1 {
                let si = src_row + (px - x) as usize;
                if let Some(&p) = src.get(si) {
                    self.pixels[dst_row + px as usize] = p;
                }
            }
        }
    }

    /// Applies a fast 2x-downsampled frosted blur to a bounded region for silky-smooth glassmorphism.
    pub fn blur_region(&mut self, x: i32, y: i32, w: i32, h: i32, _radius: usize) {
        let x0 = x.clamp(0, self.w as i32) as usize;
        let y0 = y.clamp(0, self.h as i32) as usize;
        let x1 = x.saturating_add(w).clamp(0, self.w as i32) as usize;
        let y1 = y.saturating_add(h).clamp(0, self.h as i32) as usize;
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let rw = x1 - x0;
        let rh = y1 - y0;
        // 4x downsampled grid for creamy wide-radius glass blur at very low CPU cost
        let dw = rw.div_ceil(4).max(1);
        let dh = rh.div_ceil(4).max(1);
        let need = dw * dh * 2;
        if self.blur_tmp.len() < need {
            self.blur_tmp.resize(need, 0);
        }
        let (ds, tmp) = self.blur_tmp.split_at_mut(dw * dh);

        // Downsample 4x4 blocks by averaging corner/center samples
        for gy in 0..dh {
            let sy0 = (y0 + gy * 4).min(self.h - 1);
            let sy1 = (sy0 + 2).min(self.h - 1);
            for gx in 0..dw {
                let sx0 = (x0 + gx * 4).min(self.w - 1);
                let sx1 = (sx0 + 2).min(self.w - 1);
                let p0 = self.pixels[sy0 * self.w + sx0];
                let p1 = self.pixels[sy0 * self.w + sx1];
                let p2 = self.pixels[sy1 * self.w + sx0];
                let p3 = self.pixels[sy1 * self.w + sx1];
                let r = (((p0 >> 16) & 0xFF) + ((p1 >> 16) & 0xFF) + ((p2 >> 16) & 0xFF) + ((p3 >> 16) & 0xFF)) >> 2;
                let g = (((p0 >> 8) & 0xFF) + ((p1 >> 8) & 0xFF) + ((p2 >> 8) & 0xFF) + ((p3 >> 8) & 0xFF)) >> 2;
                let b = ((p0 & 0xFF) + (p1 & 0xFF) + (p2 & 0xFF) + (p3 & 0xFF)) >> 2;
                ds[gy * dw + gx] = (r << 16) | (g << 8) | b;
            }
        }

        // Fast 3-tap horizontal + vertical pass on downsampled grid -> tmp then back to ds
        for gy in 0..dh {
            let row = gy * dw;
            for gx in 0..dw {
                let l = ds[row + gx.saturating_sub(1)];
                let c = ds[row + gx];
                let rt = ds[row + (gx + 1).min(dw - 1)];
                let r = (((l >> 16) & 0xFF) + (((c >> 16) & 0xFF) << 1) + ((rt >> 16) & 0xFF)) >> 2;
                let g = (((l >> 8) & 0xFF) + (((c >> 8) & 0xFF) << 1) + ((rt >> 8) & 0xFF)) >> 2;
                let b = ((l & 0xFF) + ((c & 0xFF) << 1) + (rt & 0xFF)) >> 2;
                tmp[row + gx] = (r << 16) | (g << 8) | b;
            }
        }
        for gy in 0..dh {
            let u = gy.saturating_sub(1) * dw;
            let c_row = gy * dw;
            let d = (gy + 1).min(dh - 1) * dw;
            for gx in 0..dw {
                let pu = tmp[u + gx];
                let pc = tmp[c_row + gx];
                let pd = tmp[d + gx];
                let r = (((pu >> 16) & 0xFF) + (((pc >> 16) & 0xFF) << 1) + ((pd >> 16) & 0xFF)) >> 2;
                let g = (((pu >> 8) & 0xFF) + (((pc >> 8) & 0xFF) << 1) + ((pd >> 8) & 0xFF)) >> 2;
                let b = ((pu & 0xFF) + ((pc & 0xFF) << 1) + (pd & 0xFF)) >> 2;
                ds[c_row + gx] = (r << 16) | (g << 8) | b;
            }
        }

        // Write blurred result back into pixels
        for ry in 0..rh {
            let gy = (ry / 4).min(dh - 1);
            let dst_row = (y0 + ry) * self.w + x0;
            let src_row = gy * dw;
            for rx in 0..rw {
                self.pixels[dst_row + rx] = ds[src_row + (rx / 4).min(dw - 1)];
            }
        }
    }

    /// Fills an anti-aliased rounded rectangle with `color` at coverage `alpha`.
    pub fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, color: u32, alpha: u8) {
        if w <= 0 || h <= 0 || alpha == 0 {
            return;
        }
        let x0 = x.clamp(0, self.w as i32);
        let y0 = y.clamp(0, self.h as i32);
        let x1 = x.saturating_add(w).clamp(0, self.w as i32);
        let y1 = y.saturating_add(h).clamp(0, self.h as i32);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for py in y0..y1 {
            for px in x0..x1 {
                let cov = rounded_rect_alpha(px, py, x, y, w, h, r);
                if cov > 0 {
                    let a = ((cov as u16 * alpha as u16) / 255) as u8;
                    self.blend_px(px, py, color, a);
                }
            }
        }
    }

    /// Strokes a 1px rounded outline fading from `alpha_top` to `alpha_bot`.
    pub fn draw_rounded_border(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, color: u32, alpha_top: u8, alpha_bot: u8) {
        if w <= 2 || h <= 2 {
            return;
        }
        let x0 = x.clamp(0, self.w as i32);
        let y0 = y.clamp(0, self.h as i32);
        let x1 = x.saturating_add(w).clamp(0, self.w as i32);
        let y1 = y.saturating_add(h).clamp(0, self.h as i32);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let ir = (r - 1).max(0);
        for py in y0..y1 {
            let t = ((py - y).max(0) as u32 * 255) / (h.max(1) as u32);
            let edge_alpha = ((alpha_top as u32 * (255 - t) + alpha_bot as u32 * t) / 255) as u8;
            for px in x0..x1 {
                let outer = rounded_rect_alpha(px, py, x, y, w, h, r);
                if outer == 0 {
                    continue;
                }
                let inner = rounded_rect_alpha(px, py, x + 1, y + 1, w - 2, h - 2, ir);
                let ring = outer.saturating_sub(inner);
                if ring > 0 {
                    let a = ((ring as u16 * edge_alpha as u16) / 255) as u8;
                    self.blend_px(px, py, color, a);
                }
            }
        }
    }

    /// Soft multi-layer ambient shadow for floating clay & glass elements.
    pub fn draw_soft_shadow(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, depth: i32) {
        self.fill_rounded_rect(x - depth, y + depth / 2 + 2, w + depth * 2, h + depth, r + depth, SHADOW_COLOR, 28);
        self.fill_rounded_rect(x - depth / 2, y + depth / 2 + 1, w + depth, h + depth / 2, r + depth / 2, SHADOW_COLOR, 42);
        self.fill_rounded_rect(x, y + 3, w, h, r, SHADOW_COLOR, 65);
    }

    /// Frosted glass panel: shadow + live blur behind + dark tint + specular rim highlight.
    pub fn draw_glass_panel(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, tint: u32, tint_alpha: u8, active: bool) {
        self.draw_soft_shadow(x, y, w, h, r, if active { 14 } else { 9 });
        // Fast frosted blur behind the panel
        self.blur_region(x, y, w, h, 8);
        self.fill_rounded_rect(x, y, w, h, r, tint, tint_alpha);
        // Subtle inner top gloss sheen
        self.fill_rounded_rect(x + 2, y + 2, w - 4, (h / 3).min(46), (r - 2).max(2), GLASS_TOP_RIM, if active { 10 } else { 6 });
        // Specular rim (stronger on top edge like real thick glass)
        self.draw_rounded_border(
            x,
            y,
            w,
            h,
            r,
            GLASS_TOP_RIM,
            if active { 56 } else { 32 },
            if active { 16 } else { 10 },
        );
    }

    /// Tactile pillowy clay button/card with soft gradient, shadow, and inner bevel.
    pub fn draw_clay_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, top_c: u32, bot_c: u32, highlight_alpha: u8, shadow: bool) {
        if w <= 0 || h <= 0 {
            return;
        }
        if shadow {
            self.fill_rounded_rect(x, y + 3, w, h, r, SHADOW_COLOR, 78);
        }
        let x0 = x.clamp(0, self.w as i32);
        let y0 = y.clamp(0, self.h as i32);
        let x1 = x.saturating_add(w).clamp(0, self.w as i32);
        let y1 = y.saturating_add(h).clamp(0, self.h as i32);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for py in y0..y1 {
            let t = (((py - y).max(0) as u32) * 255 / h.max(1) as u32) as u8;
            let row_c = blend(bot_c, top_c, t);
            for px in x0..x1 {
                let cov = rounded_rect_alpha(px, py, x, y, w, h, r);
                if cov > 0 {
                    self.blend_px(px, py, row_c, cov);
                }
            }
        }
        // Soft pillowy inner top rim highlight
        self.draw_rounded_border(x, y, w, h, r, GLASS_TOP_RIM, highlight_alpha, 8);
    }

    /// Draws an inset recessed well used for inputs, list backgrounds and tracks.
    pub fn draw_recessed_well(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32) {
        self.fill_rounded_rect(x, y, w, h, r, CLAY_WELL, 215);
        self.draw_rounded_border(x, y, w, h, r, SHADOW_COLOR, 110, 20);
        self.draw_rounded_border(x, y, w, h, r, GLASS_TOP_RIM, 6, 22);
    }

    /// Draws a recessed progress track with a pearl clay fill up to `pct` (0..=100).
    pub fn draw_progress_bar(&mut self, x: i32, y: i32, w: i32, h: i32, pct: usize) {
        let r = h / 2;
        self.draw_recessed_well(x, y, w, h, r);
        let filled = ((w.saturating_sub(4).max(0) as usize) * pct.min(100)) / 100;
        if filled >= 6 {
            self.draw_clay_rect(x + 2, y + 2, filled as i32, h - 4, (h - 4) / 2, PEARL_TOP, PEARL_BOT, 85, false);
        }
    }

    /// Smoothly gliding indeterminate progress pill inside a recessed clay track.
    /// Like [`Canvas::draw_progress_bar`] with a custom top/bottom fill color.
    pub fn draw_colored_progress_bar(&mut self, x: i32, y: i32, w: i32, h: i32, pct: usize, top: u32, bot: u32) {
        let r = h / 2;
        self.draw_recessed_well(x, y, w, h, r);
        let inner_w = (w - 4).max(0);
        let fill_w = (inner_w * pct.min(100) as i32) / 100;
        if fill_w >= 6 {
            self.draw_clay_rect(x + 2, y + 2, fill_w, h - 4, (h - 4) / 2, top, bot, 90, true);
        }
    }

    /// Draws a gliding indeterminate pill driven by the PIT tick counter.
    pub fn draw_indeterminate_bar(&mut self, x: i32, y: i32, w: i32, h: i32, tick: u64) {
        let r = h / 2;
        self.draw_recessed_well(x, y, w, h, r);
        let inner_w = (w - 4).max(10);
        let pill_w = (inner_w / 3).clamp(36, 120);
        let travel = (inner_w - pill_w).max(1) as u64;
        // Triangle ping-pong wave driven by PIT ticks (~100 Hz)
        let period = travel.max(1) * 2;
        let phase = (tick * 4) % period;
        let offset = if phase < travel { phase } else { period - phase } as i32;
        self.draw_clay_rect(
            x + 2 + offset,
            y + 2,
            pill_w,
            h - 4,
            (h - 4) / 2,
            PEARL_TOP,
            PEARL_BOT,
            85,
            false,
        );
    }

    /// Crisp 8-dot rotating spinner (pure integer offsets, zero floating point).
    pub fn draw_spinner(&mut self, cx: i32, cy: i32, r: i32, tick: u64, color: u32) {
        const DIRS: [(i32, i32); 8] = [
            (0, -100),
            (71, -71),
            (100, 0),
            (71, 71),
            (0, 100),
            (-71, 71),
            (-100, 0),
            (-71, -71),
        ];
        let head = ((tick / 6) % 8) as usize;
        for (i, &(dx, dy)) in DIRS.iter().enumerate() {
            let age = (head + 8 - i) % 8; // 0 = brightest leading dot
            let alpha = match age {
                0 => 255,
                1 => 205,
                2 => 155,
                3 => 115,
                4 => 80,
                5 => 55,
                _ => 34,
            };
            let px = cx + (dx * r) / 100;
            let py = cy + (dy * r) / 100;
            let dot_r = if age == 0 { 2 } else { 1 };
            self.fill_circle(px, py, dot_r, color, alpha);
        }
    }

    /// Fills an anti-aliased circle centered at `(cx, cy)`.
    pub fn fill_circle(&mut self, cx: i32, cy: i32, r: i32, color: u32, alpha: u8) {
        self.fill_rounded_rect(cx - r, cy - r, r * 2 + 1, r * 2 + 1, r, color, alpha);
    }

    /// Draws a horizontal hairline of `w` pixels.
    pub fn draw_hline(&mut self, x: i32, y: i32, w: i32, color: u32, alpha: u8) {
        let x0 = x.clamp(0, self.w as i32);
        let x1 = x.saturating_add(w).clamp(0, self.w as i32);
        for px in x0..x1 {
            self.blend_px(px, y, color, alpha);
        }
    }

    /// Draws a string run, shaping/reordering RTL text first. Returns the number
    /// of fixed-width glyph cells actually drawn and the visual string drawn.
    fn draw_run(&mut self, mut x: i32, y: i32, run: &str, color: u32, max_x: i32) -> usize {
        let start_x = x;
        let mut drawn_chars = 0usize;
        let mut sliced = String::new();
        for ch in run.chars() {
            if x + (GLYPH_WIDTH as i32) > max_x {
                break;
            }
            let bitmap = glyph(ch);
            for row in 0..GLYPH_HEIGHT {
                let off = row * GLYPH_WIDTH;
                let py = y + row as i32;
                for col in 0..GLYPH_WIDTH {
                    let a = bitmap[off + col];
                    if a > 0 {
                        self.blend_px(x + col as i32, py, color, a);
                    }
                }
            }
            x += GLYPH_WIDTH as i32;
            drawn_chars += 1;
            if self.record_text {
                sliced.push(ch);
            }
        }
        if self.record_text && drawn_chars > 0 && !sliced.trim().is_empty() {
            self.text_spans.push(TextSpan {
                x: start_x,
                y,
                w: x - start_x,
                h: GLYPH_HEIGHT as i32,
                text: sliced,
            });
        }
        drawn_chars
    }

    /// Draws `text` from `(x, y)` clipped before `max_x`, shaping/reordering RTL runs
    /// and recording a selectable span unless recording is disabled.
    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, color: u32, max_x: i32) {
        if !text_bidi::contains_rtl(text) {
            self.draw_run(x, y, text, color, max_x);
            return;
        }
        let display = text_bidi::display_text(text);
        self.draw_run(x, y, &display, color, max_x);
    }

    /// Draws `text` centered inside `(x, y, w, h)` without recording a text span.
    pub fn draw_text_centered(&mut self, rect: (i32, i32, i32, i32), text: &str, color: u32) {
        let (x, y, w, h) = rect;
        let cols = text_bidi::display_char_count(text);
        let tw = (cols * GLYPH_WIDTH) as i32;
        let tx = x + ((w - tw).max(0)) / 2;
        let ty = y + ((h - GLYPH_HEIGHT as i32).max(0)) / 2;
        // Centered labels are UI buttons/chrome, so exclude them from global text selection.
        let prev = self.record_text;
        self.record_text = false;
        self.draw_text(tx, ty, text, color, x + w - 2);
        self.record_text = prev;
    }

    /// Regenerates the cached wallpaper with one of the three built-in styles
    /// (`0` obsidian, `1` slate, `2` graphite).
    pub fn generate_wallpaper_variant(&mut self, variant: u8) {
        let (top_c, bot_c, orb1, orb2, orb3) = match variant {
            1 => (rgb(12, 18, 28), rgb(22, 32, 48), rgb(78, 114, 152), rgb(84, 102, 134), rgb(118, 148, 184)),
            2 => (rgb(18, 18, 20), rgb(34, 34, 38), rgb(112, 112, 118), rgb(96, 94, 98), rgb(156, 156, 162)),
            _ => (WALL_TOP, WALL_BOTTOM, rgb(96, 102, 120), rgb(104, 100, 110), rgb(138, 142, 156)),
        };
        let w = self.w;
        let h = self.h;
        let wi = w as i64;
        let hi = h as i64;

        let o1x = (wi * 24) / 100;
        let o1y = (hi * 28) / 100;
        let o1r2 = ((wi * 36) / 100).max(120).pow(2);
        let o2x = (wi * 76) / 100;
        let o2y = (hi * 66) / 100;
        let o2r2 = ((wi * 42) / 100).max(140).pow(2);
        let o3x = (wi * 52) / 100;
        let o3y = (hi * 92) / 100;
        let o3r2 = ((wi * 30) / 100).max(100).pow(2);

        let ring_cx = (wi * 52) / 100;
        let ring_cy = (hi * 44) / 100;
        let ring_r = (hi * 31) / 100;
        let ring_thick = (hi * 7) / 100;

        for y in 0..h {
            let yi = y as i64;
            let ty = ((y * 255) / h.max(1)) as u8;
            let base_row = blend(bot_c, top_c, ty);
            let row_off = y * w;
            for x in 0..w {
                let xi = x as i64;
                let mut c = base_row;

                let d1 = (xi - o1x) * (xi - o1x) + (yi - o1y) * (yi - o1y);
                if d1 < o1r2 {
                    let s = (o1r2 - d1) * 100 / o1r2;
                    let a = ((s * s) / 180).min(56) as u8;
                    c = blend(orb1, c, a);
                }

                let d2 = (xi - o2x) * (xi - o2x) + (yi - o2y) * (yi - o2y);
                if d2 < o2r2 {
                    let s = (o2r2 - d2) * 100 / o2r2;
                    let a = ((s * s) / 190).min(48) as u8;
                    c = blend(orb2, c, a);
                }

                let d3 = (xi - o3x) * (xi - o3x) + (yi - o3y) * (yi - o3y);
                if d3 < o3r2 {
                    let s = (o3r2 - d3) * 100 / o3r2;
                    let a = ((s * s) / 220).min(42) as u8;
                    c = blend(orb3, c, a);
                }

                let dr2 = (xi - ring_cx) * (xi - ring_cx) + (yi - ring_cy) * (yi - ring_cy);
                let inner = (ring_r - ring_thick).max(0);
                let outer = ring_r + ring_thick;
                if dr2 >= inner * inner && dr2 <= outer * outer {
                    let dist = isqrt_u64(dr2 as u64) as i64;
                    let edge = (dist - ring_r).abs();
                    if edge < ring_thick {
                        let f = ((ring_thick - edge) * 255) / ring_thick.max(1);
                        let shade = if yi < ring_cy { orb3 } else { orb1 };
                        let alpha = ((f * 42) / 255) as u8;
                        c = blend(shade, c, alpha);
                    }
                }

                self.wallpaper[row_off + x] = c;
            }
        }
    }

    /// Draws the requested cursor sprite anchored to the pointer position.
    pub fn draw_cursor_kind(&mut self, mx: i32, my: i32, kind: CursorKind) {
        let (rows, ox, oy): (&[&str], i32, i32) = match kind {
            CursorKind::Arrow => (&CURSOR_SPRITE, 0, 0),
            CursorKind::ResizeNwSe => (&RESIZE_CURSOR_SPRITE, 6, 6),
            CursorKind::ResizeNeSw => (&RESIZE_NESW_SPRITE, 6, 6),
            CursorKind::ResizeEw => (&RESIZE_EW_SPRITE, 8, 5),
            CursorKind::ResizeNs => (&RESIZE_NS_SPRITE, 5, 8),
            CursorKind::IBeam => (&IBEAM_CURSOR_SPRITE, 4, 7),
        };
        for (ry, line) in rows.iter().enumerate() {
            for (rx, b) in line.bytes().enumerate() {
                match b {
                    b'B' => self.set_px(mx - ox + rx as i32, my - oy + ry as i32, rgb(12, 14, 19)),
                    b'W' => self.set_px(mx - ox + rx as i32, my - oy + ry as i32, rgb(248, 249, 252)),
                    _ => {}
                }
            }
        }
    }
}

/// Off-screen render probe for the smoke/boot self-test: draws `text` through the
/// real compositor text path and verifies width, span recording and glyph ink for
/// every non-space cell of the shaped/visual string.
pub(crate) fn text_render_probe(text: &str) -> Result<String, String> {
    use alloc::format;
    let w = 160usize;
    let h = 32usize;
    let mut comp = Canvas::new(w, h);
    comp.reset_frame();
    comp.record_text = true;
    comp.draw_text(2, 4, text, 0xFFFF_FFFF, w as i32);
    let expected = text_bidi::display_char_count(text);
    let span = comp
        .text_spans
        .last()
        .ok_or_else(|| String::from("no text span recorded"))?;
    if span.w != (expected * GLYPH_WIDTH) as i32 {
        return Err(format!(
            "span width {} != {} cells * {}",
            span.w, expected, GLYPH_WIDTH
        ));
    }
    let display = text_bidi::display_text(text);
    let mut inked = 0usize;
    for (i, ch) in display.chars().enumerate() {
        if ch == ' ' {
            continue;
        }
        let mut cell_ink = 0usize;
        for py in 0..GLYPH_HEIGHT {
            for px in 0..GLYPH_WIDTH {
                let x = 2 + (i * GLYPH_WIDTH + px) as i32;
                let y = 4 + py as i32;
                let idx = (y as usize) * w + x as usize;
                if comp.pixels[idx] != comp.wallpaper[idx] {
                    cell_ink += 1;
                }
            }
        }
        if cell_ink == 0 {
            return Err(format!("no glyph ink in cell {} (U+{:04X})", i, ch as u32));
        }
        inked += 1;
    }
    Ok(format!(
        "chars={} cells={} width={} inked={}",
        text.chars().count(),
        expected,
        span.w,
        inked
    ))
}
