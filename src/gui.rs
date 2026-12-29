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
use alloc::vec;
use alloc::vec::Vec;
use core::arch::asm;

use crate::fat32::Fat32Volume;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, glyph};
use crate::installer::{InstallJob, InstallState, SetupPayload};
use crate::interrupts::{TIMER_HZ, ticks};
use crate::keyboard::{self, KeyEvent};
use crate::net::{DhcpJob, JobPoll, PingJob};
use crate::ramfs::RamFs;
use crate::updater::{self, UpdateJob, UpdateState};
use crate::{console, disk, memory, mouse, net, nic, serial, sysinfo, version};

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

#[inline]
fn blend(fg: u32, bg: u32, alpha: u8) -> u32 {
    let a = alpha as u32;
    let inv = 255 - a;
    let fr = (fg >> 16) & 0xFF;
    let fg_g = (fg >> 8) & 0xFF;
    let fb = fg & 0xFF;
    let br = (bg >> 16) & 0xFF;
    let bg_g = (bg >> 8) & 0xFF;
    let bb = bg & 0xFF;
    let r = (fr * a + br * inv + 127) / 255;
    let g = (fg_g * a + bg_g * inv + 127) / 255;
    let b = (fb * a + bb * inv + 127) / 255;
    (r << 16) | (g << 8) | b
}

// Fast integer square root for smooth SDF rounded corners (zero floating point)
#[inline]
fn isqrt_u64(n: u64) -> u64 {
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

// Refined monochrome dark clay & frosted-glass palette
const WALL_TOP: u32 = rgb(11, 12, 16);        // Deep obsidian
const WALL_BOTTOM: u32 = rgb(20, 22, 29);     // Soft charcoal
const GLASS_TINT: u32 = rgb(24, 26, 34);      // Frosted dark glass body
const GLASS_BAR_TINT: u32 = rgb(19, 21, 27);  // Top bar & dock tint
const GLASS_TOP_RIM: u32 = rgb(255, 255, 255);
const CLAY_TOP: u32 = rgb(44, 47, 57);        // Elevated pillowy clay highlight
const CLAY_BOTTOM: u32 = rgb(31, 33, 41);     // Soft matte clay base
const CLAY_ACTIVE_TOP: u32 = rgb(62, 66, 78);
const CLAY_ACTIVE_BOT: u32 = rgb(45, 48, 58);
const CLAY_WELL: u32 = rgb(15, 16, 21);       // Recessed well/input/track
const PEARL_TOP: u32 = rgb(236, 238, 244);    // Primary understated accent
const PEARL_BOT: u32 = rgb(196, 200, 212);
const TEXT_PRIMARY: u32 = rgb(240, 241, 246);
const TEXT_MUTED: u32 = rgb(146, 151, 166);
const TEXT_DIM: u32 = rgb(104, 109, 124);
const TEXT_DARK: u32 = rgb(18, 20, 26);
const DOT_CLOSE: u32 = rgb(184, 108, 112);    // Subtle muted clay-rose
const DOT_MAX: u32 = rgb(104, 110, 126);      // Brushed graphite
const STATUS_SAGE: u32 = rgb(134, 168, 152);  // Restrained muted sage
const DIVIDER: u32 = rgb(64, 68, 82);
const SHADOW_COLOR: u32 = rgb(4, 5, 8);

const TOPBAR_H: i32 = 34;
const DOCK_H: i32 = 52;
const DOCK_BOTTOM_MARGIN: i32 = 14;
const TITLEBAR_H: i32 = 38;

const WIN_SYS: usize = 0;
const WIN_FILES: usize = 1;
const WIN_EDITOR: usize = 2;
const WIN_CALC: usize = 3;
const WIN_UPDATER: usize = 4;
const WIN_INSTALLER: usize = 5;
const WIN_TERMINAL: usize = 6;
const WIN_BROWSER: usize = 7;
const WIN_COUNT: usize = 8;

const CURSOR_H: usize = 18;
const CURSOR_SPRITE: [&str; CURSOR_H] = [
    "B           ",
    "BB          ",
    "BWB         ",
    "BWWB        ",
    "BWWWB       ",
    "BWWWWB      ",
    "BWWWWWB     ",
    "BWWWWWWB    ",
    "BWWWWWWWB   ",
    "BWWWWWWWWB  ",
    "BWWWWWWWWWB ",
    "BWWWWWWBBBB ",
    "BWWBWWB     ",
    "BWB BWWB    ",
    "BB  BWWB    ",
    "B    BWWB   ",
    "     BWWB   ",
    "      BB    ",
];

/// Returns coverage alpha (0..=255) for an anti-aliased rounded rectangle SDF.
#[inline]
fn rounded_rect_alpha(px: i32, py: i32, x: i32, y: i32, w: i32, h: i32, r: i32) -> u8 {
    let rx = r.min(w / 2).min(h / 2).max(0);
    let qx = (px - x).min(x + w - 1 - px);
    let qy = (py - y).min(y + h - 1 - py);
    if qx < 0 || qy < 0 {
        return 0;
    }
    if qx >= rx || qy >= rx {
        return 255;
    }
    let dx = (rx - qx) as i64;
    let dy = (rx - qy) as i64;
    let dist_fp = isqrt_u64((dx * dx + dy * dy) as u64 * 256) as i64; // 1/16 px units
    let r_fp = (rx as i64) * 16;
    let diff = r_fp - dist_fp;
    if diff >= 8 {
        255
    } else if diff <= -8 {
        0
    } else {
        (((diff + 8) * 255) / 16) as u8
    }
}

struct Compositor {
    w: usize,
    h: usize,
    wallpaper: Vec<u32>,
    pixels: Vec<u32>,
    blur_tmp: Vec<u32>,
}

impl Compositor {
    fn new(w: usize, h: usize) -> Self {
        let mut comp = Self {
            w,
            h,
            wallpaper: vec![WALL_TOP; w * h],
            pixels: vec![WALL_TOP; w * h],
            blur_tmp: Vec::new(),
        };
        comp.generate_wallpaper();
        comp
    }

    /// Generates a calm, sculpted monochrome dark backdrop with soft light orbs
    /// and a subtle matte-clay arch/ring so frosted glass blur visibly shines through.
    fn generate_wallpaper(&mut self) {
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

    fn reset_frame(&mut self) {
        self.pixels.copy_from_slice(&self.wallpaper);
    }

    #[inline]
    fn set_px(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            self.pixels[(y as usize) * self.w + (x as usize)] = color;
        }
    }

    #[inline]
    fn blend_px(&mut self, x: i32, y: i32, fg: u32, alpha: u8) {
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

    /// Applies a fast 2x-downsampled frosted blur to a bounded region for silky-smooth glassmorphism.
    fn blur_region(&mut self, x: i32, y: i32, w: i32, h: i32, _radius: usize) {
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

    fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, color: u32, alpha: u8) {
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

    fn draw_rounded_border(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, color: u32, alpha_top: u8, alpha_bot: u8) {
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
    fn draw_soft_shadow(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, depth: i32) {
        self.fill_rounded_rect(x - depth, y + depth / 2 + 2, w + depth * 2, h + depth, r + depth, SHADOW_COLOR, 28);
        self.fill_rounded_rect(x - depth / 2, y + depth / 2 + 1, w + depth, h + depth / 2, r + depth / 2, SHADOW_COLOR, 42);
        self.fill_rounded_rect(x, y + 3, w, h, r, SHADOW_COLOR, 65);
    }

    /// Frosted glass panel: shadow + live blur behind + dark tint + specular rim highlight.
    fn draw_glass_panel(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, tint: u32, tint_alpha: u8, active: bool) {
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
    fn draw_clay_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, top_c: u32, bot_c: u32, highlight_alpha: u8, shadow: bool) {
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

    fn draw_recessed_well(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32) {
        self.fill_rounded_rect(x, y, w, h, r, CLAY_WELL, 215);
        self.draw_rounded_border(x, y, w, h, r, SHADOW_COLOR, 110, 20);
        self.draw_rounded_border(x, y, w, h, r, GLASS_TOP_RIM, 6, 22);
    }

    fn draw_progress_bar(&mut self, x: i32, y: i32, w: i32, h: i32, pct: usize) {
        let r = h / 2;
        self.draw_recessed_well(x, y, w, h, r);
        let filled = ((w.saturating_sub(4).max(0) as usize) * pct.min(100)) / 100;
        if filled >= 6 {
            self.draw_clay_rect(x + 2, y + 2, filled as i32, h - 4, (h - 4) / 2, PEARL_TOP, PEARL_BOT, 85, false);
        }
    }

    /// Smoothly gliding indeterminate progress pill inside a recessed clay track.
    fn draw_colored_progress_bar(&mut self, x: i32, y: i32, w: i32, h: i32, pct: usize, top: u32, bot: u32) {
        let r = h / 2;
        self.draw_recessed_well(x, y, w, h, r);
        let inner_w = (w - 4).max(0);
        let fill_w = (inner_w * pct.min(100) as i32) / 100;
        if fill_w >= 6 {
            self.draw_clay_rect(x + 2, y + 2, fill_w, h - 4, (h - 4) / 2, top, bot, 90, true);
        }
    }

    fn draw_indeterminate_bar(&mut self, x: i32, y: i32, w: i32, h: i32, tick: u64) {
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
    fn draw_spinner(&mut self, cx: i32, cy: i32, r: i32, tick: u64, color: u32) {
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

    fn fill_circle(&mut self, cx: i32, cy: i32, r: i32, color: u32, alpha: u8) {
        self.fill_rounded_rect(cx - r, cy - r, r * 2 + 1, r * 2 + 1, r, color, alpha);
    }

    fn draw_hline(&mut self, x: i32, y: i32, w: i32, color: u32, alpha: u8) {
        let x0 = x.clamp(0, self.w as i32);
        let x1 = x.saturating_add(w).clamp(0, self.w as i32);
        for px in x0..x1 {
            self.blend_px(px, y, color, alpha);
        }
    }

    fn draw_text(&mut self, mut x: i32, y: i32, text: &str, color: u32, max_x: i32) {
        for ch in text.chars() {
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
        }
    }

    fn draw_text_centered(&mut self, rect: (i32, i32, i32, i32), text: &str, color: u32) {
        let (x, y, w, h) = rect;
        let tw = (text.chars().count() * GLYPH_WIDTH) as i32;
        let tx = x + ((w - tw).max(0)) / 2;
        let ty = y + ((h - GLYPH_HEIGHT as i32).max(0)) / 2;
        self.draw_text(tx, ty, text, color, x + w - 2);
    }

    fn draw_cursor(&mut self, mx: i32, my: i32) {
        for (ry, line) in CURSOR_SPRITE.iter().enumerate() {
            for (rx, b) in line.bytes().enumerate() {
                match b {
                    b'B' => self.set_px(mx + rx as i32, my + ry as i32, rgb(12, 14, 19)),
                    b'W' => self.set_px(mx + rx as i32, my + ry as i32, rgb(248, 249, 252)),
                    _ => {}
                }
            }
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
    fn close_dot(&self) -> (i32, i32) {
        (self.x + self.w - 22, self.y + TITLEBAR_H / 2)
    }

    fn max_dot(&self) -> (i32, i32) {
        (self.x + self.w - 46, self.y + TITLEBAR_H / 2)
    }

    fn hit_circle(mx: i32, my: i32, center: (i32, i32), r: i32) -> bool {
        let dx = mx - center.0;
        let dy = my - center.1;
        dx * dx + dy * dy <= r * r
    }

    fn in_titlebar(&self, mx: i32, my: i32) -> bool {
        mx >= self.x && mx < self.x + self.w - 60 && my >= self.y && my < self.y + TITLEBAR_H
    }

    fn in_bounds(&self, mx: i32, my: i32) -> bool {
        mx >= self.x && mx < self.x + self.w && my >= self.y && my < self.y + self.h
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
    buffer: String,
    modified: bool,
    status: String,
}

impl EditorState {
    fn open_file(&mut self, ramfs: &RamFs, name: &str) {
        self.filename = String::from(name);
        self.buffer = String::from(ramfs.read(name).unwrap_or(""));
        self.modified = false;
        self.status = String::from("Saved");
    }

    fn save(&mut self, ramfs: &mut RamFs, mounted_vol: Option<&Fat32Volume>) {
        if self.filename.is_empty() {
            self.filename = String::from("untitled.txt");
        }
        ramfs.write(&self.filename, &self.buffer);
        self.modified = false;
        if let Some(vol) = mounted_vol {
            let path = format!("/{}", self.filename);
            if vol.write_file(&path, self.buffer.as_bytes()).is_ok() {
                let _ = disk::flush(vol.disk_id);
                self.status = format!("Saved {}B (Disk)", self.buffer.len());
            } else {
                self.status = String::from("Disk Write Err");
            }
        } else {
            self.status = format!("Saved {}B (RAM)", self.buffer.len());
        }
    }
}

fn hit_rect(mx: i32, my: i32, rect: (i32, i32, i32, i32)) -> bool {
    let (x, y, w, h) = rect;
    mx >= x && mx < x + w && my >= y && my < y + h
}

fn bring_to_front(order: &mut [usize; WIN_COUNT], target: usize) {
    if let Some(pos) = order.iter().position(|&v| v == target) {
        for i in pos..(WIN_COUNT - 1) {
            order[i] = order[i + 1];
        }
        order[WIN_COUNT - 1] = target;
    }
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
            loop {
                unsafe {
                    asm!("hlt", options(nomem, nostack));
                }
            }
        }
    };

    mouse::set_bounds(sw, sh);
    serial::_print(format_args!(
        "[ OK ] Direct-to-GUI {} desktop launched ({}x{})\n",
        version::VERSION_TAG,
        sw,
        sh
    ));

    let mut comp = Compositor::new(sw, sh);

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
            title: "Rust OS Setup",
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
    ];
    let mut order: [usize; WIN_COUNT] = if setup_payload.is_setup_iso {
        [WIN_BROWSER, WIN_TERMINAL, WIN_EDITOR, WIN_CALC, WIN_UPDATER, WIN_SYS, WIN_FILES, WIN_INSTALLER]
    } else {
        [WIN_BROWSER, WIN_TERMINAL, WIN_INSTALLER, WIN_EDITOR, WIN_CALC, WIN_UPDATER, WIN_SYS, WIN_FILES]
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
        buffer: String::new(),
        modified: false,
        status: String::from("Saved"),
    };
    if let Some(first) = ramfs.files().first() {
        let name = first.name.clone();
        editor.open_file(ramfs, &name);
    }
    let mut calc = CalcState::new();
    let mut terminal = crate::terminal::Terminal::new(
        crate::terminal::DEFAULT_COLS,
        crate::terminal::DEFAULT_ROWS,
    );
    let mut fm = crate::file_manager::FileManager::new();
    fm.refresh(mounted_vol.as_ref(), ramfs);
    let mut browser = crate::browser::Browser::new();
    let mut browser_links: Vec<((i32, i32, i32, i32), String)> = Vec::new();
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

    let mut menu_open = false;
    let mut dragging: Option<(usize, i32, i32)> = None;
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
    let menu_items: [(&str, usize); 8] = [
        ("System Monitor", 0),
        ("Files", 1),
        ("Text Editor", 2),
        ("Calculator", 3),
        ("Network & Update", 4),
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
        let top_open = order.iter().rev().copied().find(|&id| windows[id].open);

        // 1. Keyboard routing (Editor, Calculator, Updater URL)
        while let Some(ev) = keyboard::pop_event() {
            match ev {
                KeyEvent::Esc => {
                    if menu_open {
                        menu_open = false;
                        dirty = true;
                    }
                }
                KeyEvent::CtrlS if top_open == Some(WIN_EDITOR) => {
                    editor.save(ramfs, mounted_vol.as_ref());
                    dirty = true;
                }
                _ => match top_open {
                    Some(WIN_EDITOR) => match ev {
                        KeyEvent::Char(ch) if ch.is_ascii() && !ch.is_ascii_control() => {
                            if editor.buffer.len() < 4096 {
                                editor.buffer.push(ch);
                                editor.modified = true;
                                editor.status = String::from("Unsaved");
                                dirty = true;
                            }
                        }
                        KeyEvent::Enter => {
                            if editor.buffer.len() < 4096 {
                                editor.buffer.push('\n');
                                editor.modified = true;
                                editor.status = String::from("Unsaved");
                                dirty = true;
                            }
                        }
                        KeyEvent::Backspace => {
                            if editor.buffer.pop().is_some() {
                                editor.modified = true;
                                editor.status = String::from("Unsaved");
                                dirty = true;
                            }
                        }
                        KeyEvent::Tab => {
                            if editor.buffer.len() + 2 < 4096 {
                                editor.buffer.push_str("  ");
                                editor.modified = true;
                                editor.status = String::from("Unsaved");
                                dirty = true;
                            }
                        }
                        _ => {}
                    },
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
                        terminal.handle_key(ev);
                        dirty = true;
                    }
                    Some(WIN_BROWSER) => match ev {
                        KeyEvent::Char(ch) if ch.is_ascii() && !ch.is_ascii_control() => {
                            if browser.url_input.len() < 160 {
                                browser.url_input.push(ch);
                                dirty = true;
                            }
                        }
                        KeyEvent::Backspace => {
                            if browser.url_input.pop().is_some() {
                                dirty = true;
                            }
                        }
                        KeyEvent::Enter => {
                            let target = browser.url_input.clone();
                            browser.navigate(&target, true);
                            dirty = true;
                        }
                        KeyEvent::ArrowDown => {
                            if browser.scroll + 1 < browser.blocks.len() {
                                browser.scroll += 1;
                                dirty = true;
                            }
                        }
                        KeyEvent::ArrowUp => {
                            if browser.scroll > 0 {
                                browser.scroll -= 1;
                                dirty = true;
                            }
                        }
                        _ => {}
                    },
                    Some(WIN_FILES) => match ev {
                        KeyEvent::Char(ch) if ch.is_ascii() && !ch.is_ascii_control() => {
                            if fm.search.len() < 32 {
                                fm.search.push(ch);
                                fm.selected = 0;
                                dirty = true;
                            }
                        }
                        KeyEvent::Backspace => {
                            if fm.search.pop().is_some() {
                                fm.selected = 0;
                                dirty = true;
                            }
                        }
                        _ => {}
                    },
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

        if m.x != prev_mouse.x || m.y != prev_mouse.y {
            dirty = true;
            prev_mouse = m;
        }

        if left_pressed {
            let mut handled = false;
            if menu_open {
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
                    dirty = true;
                } else if hit_rect(m.x, m.y, (dock_x, dock_y, dock_w, DOCK_H)) {
                    if hit_rect(m.x, m.y, dock_apps) {
                        menu_open = !menu_open;
                    } else if hit_rect(m.x, m.y, dock_web) {
                        windows[WIN_BROWSER].open = true;
                        bring_to_front(&mut order, WIN_BROWSER);
                    } else if hit_rect(m.x, m.y, dock_term) {
                        windows[WIN_TERMINAL].open = true;
                        bring_to_front(&mut order, WIN_TERMINAL);
                    } else if hit_rect(m.x, m.y, dock_sys) {
                        windows[WIN_SYS].open = true;
                        bring_to_front(&mut order, WIN_SYS);
                    } else if hit_rect(m.x, m.y, dock_files) {
                        windows[WIN_FILES].open = true;
                        bring_to_front(&mut order, WIN_FILES);
                    } else if hit_rect(m.x, m.y, dock_edit) {
                        windows[WIN_EDITOR].open = true;
                        bring_to_front(&mut order, WIN_EDITOR);
                    } else if hit_rect(m.x, m.y, dock_calc) {
                        windows[WIN_CALC].open = true;
                        bring_to_front(&mut order, WIN_CALC);
                    } else if hit_rect(m.x, m.y, dock_upd) {
                        windows[WIN_UPDATER].open = true;
                        bring_to_front(&mut order, WIN_UPDATER);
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
                        let close_c = windows[idx].close_dot();
                        let max_c = windows[idx].max_dot();
                        if Window::hit_circle(m.x, m.y, close_c, 10) {
                            windows[idx].open = false;
                            dragging = None;
                        } else if Window::hit_circle(m.x, m.y, max_c, 10) {
                            windows[idx].toggle_maximize(sw_i, dock_y);
                            dragging = None;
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
                                    if hit_rect(m.x, m.y, btn_back) {
                                        browser.go_back();
                                    } else if hit_rect(m.x, m.y, btn_home) {
                                        browser.navigate(crate::browser::HOME_URL, true);
                                    } else if hit_rect(m.x, m.y, btn_go) {
                                        let target = browser.url_input.clone();
                                        browser.navigate(&target, true);
                                    } else {
                                        for (rect, href) in browser_links.iter() {
                                            if hit_rect(m.x, m.y, *rect) {
                                                let url = href.clone();
                                                browser.navigate(&url, true);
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
        if !left_down {
            dragging = None;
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

        let busy_net = dhcp_job.is_some()
            || ping_job.is_some()
            || update_job.is_some()
            || install_job.is_some()
            || matches!(
                update_state,
                UpdateState::Checking(_) | UpdateState::Downloading(_) | UpdateState::Installing { .. }
            );
        let refresh_interval = if busy_net { TIMER_HZ / 20 } else { TIMER_HZ / 2 };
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

            // --- Minimal Frosted Top Status Bar ---
            comp.blur_region(0, 0, sw_i, TOPBAR_H, 6);
            comp.fill_rounded_rect(0, 0, sw_i, TOPBAR_H, 0, GLASS_BAR_TINT, 178);
            comp.draw_hline(0, TOPBAR_H - 1, sw_i, GLASS_TOP_RIM, 24);
            comp.draw_text(16, 7, version::OS_NAME, TEXT_PRIMARY, 200);
            comp.draw_text(98, 7, version::VERSION_TAG, TEXT_DIM, 220);

            let clock_str = format!("{:02}:{:02}:{:02}", dt.hour, dt.minute, dt.second);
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
                comp.draw_glass_panel(win.x, win.y, win.w, win.h, 18, GLASS_TINT, if active { 188 } else { 164 }, active);

                // Subtle titlebar divider
                comp.draw_hline(win.x + 18, win.y + TITLEBAR_H, win.w - 36, GLASS_TOP_RIM, if active { 22 } else { 12 });

                let title_text = if win.id == WIN_EDITOR {
                    if editor.modified {
                        format!("Editor  |  {}*", editor.filename)
                    } else {
                        format!("Editor  |  {}", editor.filename)
                    }
                } else {
                    String::from(win.title)
                };
                comp.draw_text(
                    win.x + 20,
                    win.y + 9,
                    &title_text,
                    if active { TEXT_PRIMARY } else { TEXT_MUTED },
                    win.x + win.w - 72,
                );

                // Tactile minimal circular window controls
                let max_c = win.max_dot();
                let close_c = win.close_dot();
                comp.fill_circle(max_c.0, max_c.1, 6, DOT_MAX, if active { 215 } else { 130 });
                comp.fill_circle(close_c.0, close_c.1, 6, DOT_CLOSE, if active { 235 } else { 145 });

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
                    }
                    WIN_FILES => {
                        let tb_y = win.y + TITLEBAR_H + 10;
                        let btn_up = (win.x + 16, tb_y, 44, 26);
                        let btn_new = (win.x + 66, tb_y, 52, 26);
                        let btn_open = (win.x + 124, tb_y, 58, 26);
                        let btn_del = (win.x + 188, tb_y, 48, 26);
                        let btn_view = (win.x + 242, tb_y, 56, 26);
                        comp.draw_clay_rect(btn_up.0, btn_up.1, btn_up.2, btn_up.3, 9, CLAY_TOP, CLAY_BOTTOM, 30, true);
                        comp.draw_text_centered(btn_up, "Up", if fm.cwd == "/" { TEXT_DIM } else { TEXT_PRIMARY });
                        comp.draw_clay_rect(btn_new.0, btn_new.1, btn_new.2, btn_new.3, 9, CLAY_TOP, CLAY_BOTTOM, 34, true);
                        comp.draw_text_centered(btn_new, "New", TEXT_PRIMARY);
                        comp.draw_clay_rect(btn_open.0, btn_open.1, btn_open.2, btn_open.3, 9, CLAY_TOP, CLAY_BOTTOM, 34, true);
                        comp.draw_text_centered(btn_open, "Open", TEXT_PRIMARY);
                        comp.draw_clay_rect(btn_del.0, btn_del.1, btn_del.2, btn_del.3, 9, CLAY_TOP, CLAY_BOTTOM, 26, true);
                        comp.draw_text_centered(btn_del, "Del", TEXT_MUTED);
                        let view_lbl = match fm.view {
                            crate::file_manager::ViewMode::List => "Grid",
                            crate::file_manager::ViewMode::Grid => "List",
                        };
                        comp.draw_clay_rect(btn_view.0, btn_view.1, btn_view.2, btn_view.3, 9, CLAY_TOP, CLAY_BOTTOM, 30, true);
                        comp.draw_text_centered(btn_view, view_lbl, TEXT_PRIMARY);

                        let storage_lbl = if mounted_vol.is_some() { "FAT32" } else { "RamFS" };
                        let storage_dot = if mounted_vol.is_some() { STATUS_SAGE } else { TEXT_DIM };
                        comp.fill_circle(win.x + win.w - 78, tb_y + 13, 4, storage_dot, 230);
                        comp.draw_text(win.x + win.w - 68, tb_y + 4, storage_lbl, TEXT_MUTED, win.x + win.w - 14);

                        let bar_y = win.y + TITLEBAR_H + 42;
                        let bar_w = win.w - 32;
                        comp.draw_recessed_well(win.x + 16, bar_y, bar_w, 24, 8);
                        comp.draw_text(win.x + 26, bar_y + 3, &fm.cwd, TEXT_PRIMARY, win.x + bar_w - 120);
                        if !fm.search.is_empty() {
                            comp.draw_text(
                                win.x + bar_w - 110,
                                bar_y + 3,
                                &format!("filter:{}", fm.search),
                                STATUS_SAGE,
                                win.x + bar_w + 6,
                            );
                        } else {
                            comp.draw_text(win.x + bar_w - 104, bar_y + 3, "type to filter", TEXT_DIM, win.x + bar_w + 6);
                        }

                        let body_y = win.y + TITLEBAR_H + 74;
                        let body_h = (win.y + win.h - 14 - body_y).max(60);
                        let sb_x = win.x + 16;
                        let sb_w = 82;
                        comp.draw_recessed_well(sb_x, body_y, sb_w, body_h, 11);
                        for (i, &(label, path)) in crate::file_manager::QUICK_ACCESS.iter().enumerate() {
                            let ry = body_y + 6 + (i as i32) * 28;
                            if ry + 24 > body_y + body_h {
                                break;
                            }
                            let is_cur = fm.cwd.eq_ignore_ascii_case(path);
                            if is_cur {
                                comp.draw_clay_rect(sb_x + 4, ry, sb_w - 8, 24, 7, CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 44, false);
                            }
                            comp.draw_text(sb_x + 12, ry + 3, label, if is_cur { TEXT_PRIMARY } else { TEXT_MUTED }, sb_x + sb_w - 6);
                        }

                        let list_x = sb_x + sb_w + 8;
                        let list_w = ((win.w - sb_w - 48) * 52 / 100).max(150);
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
                                        comp.draw_clay_rect(list_x + 4, ry, list_w - 8, 24, 7, CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 46, false);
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
                        comp.draw_clay_rect(btn_save.0, btn_save.1, btn_save.2, btn_save.3, 10, PEARL_TOP, PEARL_BOT, 90, true);
                        comp.draw_text_centered(btn_save, "Save", TEXT_DARK);
                        comp.draw_clay_rect(btn_new_ed.0, btn_new_ed.1, btn_new_ed.2, btn_new_ed.3, 10, CLAY_TOP, CLAY_BOTTOM, 34, true);
                        comp.draw_text_centered(btn_new_ed, "New", TEXT_PRIMARY);

                        let dot_color = if editor.modified { TEXT_PRIMARY } else { STATUS_SAGE };
                        comp.fill_circle(win.x + 180, tb_y + 13, 3, dot_color, 230);
                        comp.draw_text(win.x + 190, tb_y + 3, &editor.status, TEXT_MUTED, win.x + win.w - 16);

                        let area_y = win.y + TITLEBAR_H + 48;
                        let area_h = (win.y + win.h - 36 - area_y).max(70);
                        let area_w = (win.w - 32).max(120);
                        comp.draw_recessed_well(win.x + 16, area_y, area_w, area_h, 14);

                        let max_cols = ((area_w - 28).max(10) as usize) / GLYPH_WIDTH;
                        let max_lines = ((area_h - 18).max(20) as usize) / 22;
                        let mut lines: Vec<&str> = Vec::new();
                        for raw in editor.buffer.split('\n') {
                            if raw.is_empty() {
                                lines.push("");
                                continue;
                            }
                            let mut s = raw;
                            // Wrap by character count on UTF-8 boundaries (never slice bytes).
                            while let Some((split, _)) = s.char_indices().nth(max_cols) {
                                lines.push(&s[..split]);
                                s = &s[split..];
                            }
                            lines.push(s);
                        }
                        if lines.is_empty() {
                            lines.push("");
                        }
                        let start_line = lines.len().saturating_sub(max_lines);
                        let visible = &lines[start_line..];
                        for (i, line) in visible.iter().enumerate() {
                            let ly = area_y + 10 + (i as i32) * 22;
                            comp.draw_text(win.x + 28, ly, line, TEXT_PRIMARY, win.x + 16 + area_w - 12);
                        }
                        if active && (now / (TIMER_HZ / 2)) % 2 == 0 {
                            let last_i = visible.len().saturating_sub(1);
                            let last_len = visible.last().map(|l| l.chars().count()).unwrap_or(0);
                            let cx_cur = win.x + 28 + (last_len * GLYPH_WIDTH) as i32;
                            let cy_cur = area_y + 10 + (last_i as i32) * 22;
                            if cx_cur + 2 < win.x + 16 + area_w - 6 {
                                comp.fill_rounded_rect(cx_cur, cy_cur + 2, 2, 16, 1, PEARL_TOP, 235);
                            }
                        }

                        comp.draw_text(
                            win.x + 18,
                            win.y + win.h - 27,
                            &format!("{} lines  |  {} bytes  |  Ctrl+S", lines.len(), editor.buffer.len()),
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
                        comp.draw_clay_rect(btn_back.0, btn_back.1, btn_back.2, btn_back.3, 8, CLAY_TOP, CLAY_BOTTOM, 30, true);
                        comp.draw_text_centered(btn_back, "Back", if browser.history.is_empty() { TEXT_DIM } else { TEXT_PRIMARY });
                        comp.draw_clay_rect(btn_home.0, btn_home.1, btn_home.2, btn_home.3, 8, CLAY_TOP, CLAY_BOTTOM, 30, true);
                        comp.draw_text_centered(btn_home, "Home", TEXT_PRIMARY);
                        comp.draw_recessed_well(url_x, tb_y, url_w, 26, 8);
                        comp.draw_text(url_x + 10, tb_y + 4, &browser.url_input, TEXT_PRIMARY, url_x + url_w - 8);
                        comp.draw_clay_rect(btn_go.0, btn_go.1, btn_go.2, btn_go.3, 8, PEARL_TOP, PEARL_BOT, 88, true);
                        comp.draw_text_centered(btn_go, "Go", TEXT_DARK);

                        let view_y = win.y + TITLEBAR_H + 42;
                        let view_h = (win.y + win.h - 26 - view_y).max(60);
                        let view_x = win.x + 12;
                        let view_w = win.w - 24;
                        comp.fill_rounded_rect(view_x, view_y, view_w, view_h, 10, crate::terminal::DEFAULT_BG, 248);
                        if browser.loading {
                            comp.draw_indeterminate_bar(view_x + 8, view_y + 6, view_w - 16, 6, now);
                        }
                        let max_cols = ((view_w - 28).max(10) as usize) / GLYPH_WIDTH;
                        let mut ly = view_y + 16;
                        for block in browser.blocks.iter().skip(browser.scroll) {
                            if ly + (GLYPH_HEIGHT as i32) > view_y + view_h - 8 {
                                break;
                            }
                            match block {
                                crate::browser::Block::Heading(lvl, text) => {
                                    let col = if *lvl <= 1 { PEARL_TOP } else { STATUS_SAGE };
                                    comp.draw_text(view_x + 14, ly, text, col, view_x + view_w - 12);
                                    ly += 22;
                                }
                                crate::browser::Block::Paragraph(text) => {
                                    let mut rem = text.as_str();
                                    while !rem.is_empty() && ly + (GLYPH_HEIGHT as i32) <= view_y + view_h - 8 {
                                        let Some((split, _)) = rem.char_indices().nth(max_cols) else {
                                            comp.draw_text(view_x + 14, ly, rem, TEXT_MUTED, view_x + view_w - 12);
                                            ly += 18;
                                            break;
                                        };
                                        let cut = rem[..split].rfind(' ').filter(|&p| p > 0).unwrap_or(split);
                                        comp.draw_text(view_x + 14, ly, &rem[..cut], TEXT_MUTED, view_x + view_w - 12);
                                        rem = rem[cut..].trim_start();
                                        ly += 18;
                                    }
                                    ly += 4;
                                }
                                crate::browser::Block::Link { text, href } => {
                                    let lw = (text.chars().count() * GLYPH_WIDTH).min((view_w - 28) as usize) as i32;
                                    comp.draw_text(view_x + 14, ly, text, 0x9B_B7_D4, view_x + view_w - 12);
                                    comp.draw_hline(view_x + 14, ly + 17, lw, 0x7F_9B_B8, 180);
                                    browser_links.push(((view_x + 12, ly, lw + 4, 20), href.clone()));
                                    ly += 22;
                                }
                                crate::browser::Block::ListItem(text) => {
                                    comp.draw_text(view_x + 14, ly, &format!("- {}", text), TEXT_MUTED, view_x + view_w - 12);
                                    ly += 18;
                                }
                                crate::browser::Block::Code(text) => {
                                    comp.fill_rounded_rect(view_x + 12, ly - 2, view_w - 24, 20, 4, CLAY_WELL, 230);
                                    comp.draw_text(view_x + 18, ly, text, TEXT_PRIMARY, view_x + view_w - 18);
                                    ly += 22;
                                }
                                crate::browser::Block::Rule => {
                                    comp.draw_hline(view_x + 14, ly + 6, view_w - 28, DIVIDER, 140);
                                    ly += 14;
                                }
                            }
                        }
                        comp.draw_text(win.x + 16, win.y + win.h - 22, &format!("{}  |  {}", browser.title, browser.status), TEXT_DIM, win.x + win.w - 16);
                    }
                    WIN_INSTALLER => {
                        let card_w = win.w - 40;
                        let mode_str = if mounted_vol.is_some() && !setup_payload.is_setup_iso {
                            format!("Installed Mode  |  FAT32 Disk Mounted ({})", version::VERSION_TAG)
                        } else if setup_payload.ready() {
                            format!("Setup ISO Ready  |  Install {} to Hard Disk", version::VERSION_TAG)
                        } else {
                            String::from("Boot from Setup ISO to install Rust OS to disk.")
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
                                comp.draw_text(bx + 14, sy + 38, "Copies Limine bootloader and Rust OS kernel.", TEXT_DIM, bx + card_w - 12);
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

            // --- Centered Floating Glass-Clay Dock ---
            comp.draw_glass_panel(dock_x, dock_y, dock_w, DOCK_H, 22, GLASS_BAR_TINT, 196, true);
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
            for (rect, label, is_open) in dock_specs {
                let (top_c, bot_c, fg) = if is_open && label == "Apps" {
                    (PEARL_TOP, PEARL_BOT, TEXT_DARK)
                } else if is_open {
                    (CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, TEXT_PRIMARY)
                } else {
                    (CLAY_TOP, CLAY_BOTTOM, TEXT_MUTED)
                };
                comp.draw_clay_rect(rect.0, rect.1, rect.2, rect.3, 13, top_c, bot_c, if is_open { 52 } else { 28 }, true);
                comp.draw_text_centered(rect, label, fg);
                if is_open && label != "Apps" {
                    comp.fill_rounded_rect(
                        rect.0 + rect.2 / 2 - 7,
                        dock_y + DOCK_H - 7,
                        14,
                        3,
                        1,
                        PEARL_TOP,
                        210,
                    );
                }
            }

            // --- Frosted Popover Menu ---
            if menu_open {
                comp.draw_glass_panel(menu_x, menu_y, menu_w, menu_h, 18, GLASS_TINT, 218, true);
                comp.draw_text(menu_x + 18, menu_y + 12, version::OS_TITLE, TEXT_PRIMARY, menu_x + menu_w - 14);
                comp.draw_hline(menu_x + 14, menu_y + 36, menu_w - 28, GLASS_TOP_RIM, 24);
                for (i, &(label, _)) in menu_items.iter().enumerate() {
                    let iy = menu_y + 42 + (i as i32) * menu_item_h;
                    let item_rect = (menu_x + 10, iy, menu_w - 20, menu_item_h - 4);
                    if i == 6 {
                        comp.draw_hline(menu_x + 18, iy - 2, menu_w - 36, DIVIDER, 130);
                    }
                    if hit_rect(m.x, m.y, item_rect) {
                        comp.draw_clay_rect(item_rect.0, item_rect.1, item_rect.2, item_rect.3, 9, CLAY_ACTIVE_TOP, CLAY_ACTIVE_BOT, 42, false);
                    }
                    comp.draw_text(
                        menu_x + 22,
                        iy + 4,
                        label,
                        if i == 7 { DOT_CLOSE } else { TEXT_PRIMARY },
                        menu_x + menu_w - 14,
                    );
                }
            }

            comp.draw_cursor(m.x, m.y);
            console::blit_frame(&comp.pixels);
        }

        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
