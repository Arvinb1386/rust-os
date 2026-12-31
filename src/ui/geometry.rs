//! Integer screen-space geometry and pure hit-testing helpers.
//!
//! All UI rectangles are half-open: [`Rect::contains`] answers `true` for
//! `x..x + w` horizontally and `y..y + h` vertically, matching the mouse
//! hit-testing rules used by every app in the desktop.

/// Axis-aligned rectangle in framebuffer pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    /// Left edge in pixels.
    pub x: i32,
    /// Top edge in pixels.
    pub y: i32,
    /// Width in pixels (non-negative for valid rectangles).
    pub w: i32,
    /// Height in pixels (non-negative for valid rectangles).
    pub h: i32,
}

impl Rect {
    /// Creates a rectangle from its top-left corner and size.
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    /// Creates a rectangle from a legacy `(x, y, w, h)` tuple.
    pub const fn from_tuple(r: (i32, i32, i32, i32)) -> Self {
        Self { x: r.0, y: r.1, w: r.2, h: r.3 }
    }

    /// Converts the rectangle back to an `(x, y, w, h)` tuple.
    pub const fn to_tuple(self) -> (i32, i32, i32, i32) {
        (self.x, self.y, self.w, self.h)
    }

    /// Exclusive right edge (`x + w`).
    pub const fn right(self) -> i32 {
        self.x + self.w
    }

    /// Exclusive bottom edge (`y + h`).
    pub const fn bottom(self) -> i32 {
        self.y + self.h
    }

    /// Integer center point `(x + w / 2, y + h / 2)`.
    pub const fn center(self) -> (i32, i32) {
        (self.x + self.w / 2, self.y + self.h / 2)
    }

    /// Returns `true` when `(px, py)` lies inside the half-open rectangle.
    pub const fn contains(self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    /// Returns `true` when `(px, py)` lies inside the circle of `radius`
    /// around `(cx, cy)`, using the same squared-distance test as the GUI.
    pub const fn contains_circle(cx: i32, cy: i32, radius: i32, px: i32, py: i32) -> bool {
        let dx = px - cx;
        let dy = py - cy;
        dx * dx + dy * dy <= radius * radius
    }

    /// Shrinks (or grows, for negative `d`) the rectangle on every side.
    pub fn inset(self, d: i32) -> Self {
        Self::new(
            self.x + d,
            self.y + d,
            (self.w - d * 2).max(0),
            (self.h - d * 2).max(0),
        )
    }

    /// Splits the rectangle into `count` equal-width columns separated by `gap`
    /// pixels and returns the column at `index`.
    pub fn split_row(self, index: usize, count: usize, gap: i32) -> Self {
        if count == 0 || index >= count {
            return Self::new(self.x, self.y, 0, 0);
        }
        let total_gap = gap * (count as i32 - 1);
        let cell_w = ((self.w - total_gap) / count as i32).max(0);
        let x = self.x + index as i32 * (cell_w + gap);
        Self::new(x, self.y, cell_w, self.h)
    }

    /// Splits the rectangle into `count` equal-height rows separated by `gap`
    /// pixels and returns the row at `index`.
    pub fn split_col(self, index: usize, count: usize, gap: i32) -> Self {
        if count == 0 || index >= count {
            return Self::new(self.x, self.y, 0, 0);
        }
        let total_gap = gap * (count as i32 - 1);
        let cell_h = ((self.h - total_gap) / count as i32).max(0);
        let y = self.y + index as i32 * (cell_h + gap);
        Self::new(self.x, y, self.w, cell_h)
    }
}

/// Circle hit test kept as a free function for call sites that only have a
/// center and radius (window control dots, badges, list bullets).
pub const fn hit_circle(cx: i32, cy: i32, radius: i32, px: i32, py: i32) -> bool {
    Rect::contains_circle(cx, cy, radius, px, py)
}

/// Returns `true` when the legacy tuple rectangle contains `(px, py)`.
pub const fn hit_rect(px: i32, py: i32, rect: (i32, i32, i32, i32)) -> bool {
    Rect::from_tuple(rect).contains(px, py)
}
