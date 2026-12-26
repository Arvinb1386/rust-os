//! Linear framebuffer drawing primitives with alpha-blended text rendering.

use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, glyph};
use crate::limine::Framebuffer;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Color {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    #[inline]
    pub const fn blend(fg: Self, bg: Self, alpha: u8) -> Self {
        let a = alpha as u16;
        let inv = 255 - a;
        Self {
            r: ((fg.r as u16 * a + bg.r as u16 * inv + 127) / 255) as u8,
            g: ((fg.g as u16 * a + bg.g as u16 * inv + 127) / 255) as u8,
            b: ((fg.b as u16 * a + bg.b as u16 * inv + 127) / 255) as u8,
        }
    }
}

pub struct Canvas {
    ptr: *mut u8,
    pub width: usize,
    pub height: usize,
    pitch: usize,
    bpp_bytes: usize,
    r_shift: u8,
    g_shift: u8,
    b_shift: u8,
}

// SAFETY: Access to the global framebuffer canvas is serialized through our console lock.
unsafe impl Send for Canvas {}

impl Canvas {
    pub fn from_limine(fb: &Framebuffer) -> Option<Self> {
        if fb.address.is_null() || fb.bpp < 24 {
            return None;
        }
        Some(Self {
            ptr: fb.address,
            width: fb.width as usize,
            height: fb.height as usize,
            pitch: fb.pitch as usize,
            bpp_bytes: (fb.bpp / 8) as usize,
            r_shift: fb.red_mask_shift,
            g_shift: fb.green_mask_shift,
            b_shift: fb.blue_mask_shift,
        })
    }

    #[inline]
    fn encode(&self, color: Color) -> u32 {
        ((color.r as u32) << self.r_shift)
            | ((color.g as u32) << self.g_shift)
            | ((color.b as u32) << self.b_shift)
    }

    #[inline]
    pub fn put_pixel_encoded(&mut self, x: usize, y: usize, encoded: u32) {
        let offset = y * self.pitch + x * self.bpp_bytes;
        unsafe {
            let dst = self.ptr.add(offset);
            if self.bpp_bytes == 4 {
                (dst as *mut u32).write_volatile(encoded);
            } else {
                let bytes = encoded.to_le_bytes();
                for i in 0..self.bpp_bytes {
                    dst.add(i).write_volatile(bytes[i]);
                }
            }
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub fn put_pixel(&mut self, x: usize, y: usize, color: Color) {
        if x >= self.width || y >= self.height {
            return;
        }
        let encoded = self.encode(color);
        self.put_pixel_encoded(x, y, encoded);
    }

    pub fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        let x_end = (x + w).min(self.width);
        let y_end = (y + h).min(self.height);
        if x >= x_end || y >= y_end {
            return;
        }
        let encoded = self.encode(color);
        if self.bpp_bytes == 4 {
            for py in y..y_end {
                let row_ptr = unsafe { self.ptr.add(py * self.pitch + x * 4) as *mut u32 };
                for dx in 0..(x_end - x) {
                    unsafe {
                        row_ptr.add(dx).write_volatile(encoded);
                    }
                }
            }
        } else {
            for py in y..y_end {
                for px in x..x_end {
                    self.put_pixel_encoded(px, py, encoded);
                }
            }
        }
    }

    /// Draws a smooth horizontal gradient bar (used for the top accent stripe).
    #[allow(dead_code)]
    pub fn draw_gradient_bar(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        left: Color,
        mid: Color,
        right: Color,
    ) {
        if w == 0 || h == 0 {
            return;
        }
        let max_x = (x + w).min(self.width);
        let max_y = (y + h).min(self.height);
        let half = (w / 2).max(1);
        for px in x..max_x {
            let rel = px - x;
            let color = if rel < half {
                let t = ((rel * 255) / half) as u8;
                Color::blend(mid, left, t)
            } else {
                let t = (((rel - half) * 255) / (w - half).max(1)) as u8;
                Color::blend(right, mid, t)
            };
            let encoded = self.encode(color);
            for py in y..max_y {
                self.put_pixel_encoded(px, py, encoded);
            }
        }
    }

    /// Renders a single anti-aliased glyph using pre-computed alpha coverage.
    pub fn draw_char(&mut self, x: usize, y: usize, ch: char, fg: Color, bg: Color) {
        if x + GLYPH_WIDTH > self.width || y + GLYPH_HEIGHT > self.height {
            return;
        }
        let bitmap = glyph(ch);
        let bg_enc = self.encode(bg);
        let fg_enc = self.encode(fg);

        for row in 0..GLYPH_HEIGHT {
            let base_y = y + row;
            let row_offset = row * GLYPH_WIDTH;
            for col in 0..GLYPH_WIDTH {
                let alpha = bitmap[row_offset + col];
                let enc = match alpha {
                    0 => bg_enc,
                    255 => fg_enc,
                    a => self.encode(Color::blend(fg, bg, a)),
                };
                self.put_pixel_encoded(x + col, base_y, enc);
            }
        }
    }

    /// Draws a string starting at pixel coordinates `(x, y)` without wrapping.
    #[allow(dead_code)]
    pub fn draw_str(&mut self, mut x: usize, y: usize, text: &str, fg: Color, bg: Color) {
        for ch in text.chars() {
            if x + GLYPH_WIDTH > self.width {
                break;
            }
            self.draw_char(x, y, ch, fg, bg);
            x += GLYPH_WIDTH;
        }
    }

    /// Scrolls a rectangular region upward by `dy` pixels and fills the vacated bottom strip with `bg`.
    #[allow(dead_code)]
    pub fn scroll_region_up(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        dy: usize,
        bg: Color,
    ) {
        let x_end = (x + w).min(self.width);
        let y_end = (y + h).min(self.height);
        if x >= x_end || y >= y_end {
            return;
        }
        let region_h = y_end - y;
        if dy >= region_h {
            self.fill_rect(x, y, x_end - x, region_h, bg);
            return;
        }
        let copy_bytes = (x_end - x) * self.bpp_bytes;
        let copy_rows = region_h - dy;
        for row in 0..copy_rows {
            let src_y = y + dy + row;
            let dst_y = y + row;
            unsafe {
                let src = self.ptr.add(src_y * self.pitch + x * self.bpp_bytes);
                let dst = self.ptr.add(dst_y * self.pitch + x * self.bpp_bytes);
                core::ptr::copy(src, dst, copy_bytes);
            }
        }
        self.fill_rect(x, y + copy_rows, x_end - x, dy, bg);
    }

    /// Blits a packed 0x00RRGGBB pixel buffer onto the framebuffer with zero tearing.
    pub fn blit_rgb(&mut self, buf: &[u32]) {
        let copy_w = self.width;
        let copy_h = self.height;
        if buf.len() < copy_w * copy_h {
            return;
        }
        // Fast path when framebuffer uses standard 32-bit xRGB (R=16, G=8, B=0).
        if self.bpp_bytes == 4 && self.r_shift == 16 && self.g_shift == 8 && self.b_shift == 0 {
            for y in 0..copy_h {
                unsafe {
                    let src = buf.as_ptr().add(y * copy_w);
                    let dst = self.ptr.add(y * self.pitch) as *mut u32;
                    core::ptr::copy_nonoverlapping(src, dst, copy_w);
                }
            }
        } else {
            for y in 0..copy_h {
                let row_off = y * copy_w;
                for x in 0..copy_w {
                    let p = buf[row_off + x];
                    let color = Color::rgb(((p >> 16) & 0xFF) as u8, ((p >> 8) & 0xFF) as u8, (p & 0xFF) as u8);
                    let encoded = self.encode(color);
                    self.put_pixel_encoded(x, y, encoded);
                }
            }
        }
    }
}
