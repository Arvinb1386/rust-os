//! Monochrome Dark Clay & Frosted Glass theme constants and color math.

pub(super) const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

#[inline]
pub(super) fn blend(fg: u32, bg: u32, alpha: u8) -> u32 {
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
pub(super) fn isqrt_u64(n: u64) -> u64 {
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
pub(super) const WALL_TOP: u32 = rgb(11, 12, 16);        // Deep obsidian
pub(super) const WALL_BOTTOM: u32 = rgb(20, 22, 29);     // Soft charcoal
pub(super) const GLASS_TINT: u32 = rgb(24, 26, 34);      // Frosted dark glass body
pub(super) const GLASS_BAR_TINT: u32 = rgb(19, 21, 27);  // Top bar & dock tint
pub(super) const GLASS_TOP_RIM: u32 = rgb(255, 255, 255);
pub(super) const CLAY_TOP: u32 = rgb(44, 47, 57);        // Elevated pillowy clay highlight
pub(super) const CLAY_BOTTOM: u32 = rgb(31, 33, 41);     // Soft matte clay base
pub(super) const CLAY_ACTIVE_TOP: u32 = rgb(62, 66, 78);
pub(super) const CLAY_ACTIVE_BOT: u32 = rgb(45, 48, 58);
pub(super) const CLAY_WELL: u32 = rgb(15, 16, 21);       // Recessed well/input/track
pub(super) const PEARL_TOP: u32 = rgb(236, 238, 244);    // Primary understated accent
pub(super) const PEARL_BOT: u32 = rgb(196, 200, 212);
pub(super) const TEXT_PRIMARY: u32 = rgb(240, 241, 246);
pub(super) const TEXT_MUTED: u32 = rgb(146, 151, 166);
pub(super) const TEXT_DIM: u32 = rgb(104, 109, 124);
pub(super) const TEXT_DARK: u32 = rgb(18, 20, 26);
pub(super) const DOT_CLOSE: u32 = rgb(184, 108, 112);    // Subtle muted clay-rose
pub(super) const DOT_MAX: u32 = rgb(104, 110, 126);      // Brushed graphite
pub(super) const STATUS_SAGE: u32 = rgb(134, 168, 152);  // Restrained muted sage
pub(super) const DIVIDER: u32 = rgb(64, 68, 82);
pub(super) const SHADOW_COLOR: u32 = rgb(4, 5, 8);

pub(super) const TOPBAR_H: i32 = 34;
pub(super) const DOCK_H: i32 = 52;
pub(super) const DOCK_BOTTOM_MARGIN: i32 = 14;
pub(super) const TITLEBAR_H: i32 = 38;

pub(super) const WIN_SYS: usize = 0;
pub(super) const WIN_FILES: usize = 1;
pub(super) const WIN_EDITOR: usize = 2;
pub(super) const WIN_CALC: usize = 3;
pub(super) const WIN_UPDATER: usize = 4;
pub(super) const WIN_INSTALLER: usize = 5;
pub(super) const WIN_TERMINAL: usize = 6;
pub(super) const WIN_BROWSER: usize = 7;
pub(super) const WIN_SETTINGS: usize = 8;
pub(super) const WIN_COUNT: usize = 9;

pub(super) const CURSOR_H: usize = 18;
pub(super) const CURSOR_SPRITE: [&str; CURSOR_H] = [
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

/// Diagonal NW-SE resize arrow (14x14, hotspot at center 7,7).
pub(super) const RESIZE_CURSOR_SPRITE: [&str; 14] = [
    "BBBBBBB       ",
    "BWWWWWB       ",
    "BWWWWB        ",
    "BWWWB         ",
    "BWWBWB        ",
    "BWB BWB       ",
    "BB   BWB   BB ",
    "      BWB BWB ",
    "       BWBWWB ",
    "        BWWWB ",
    "       BWWWWB ",
    "      BWWWWWB ",
    "      BBBBBBB ",
    "              ",
];

/// Diagonal NE-SW resize arrow (14x14, hotspot at center 6,6).
pub(super) const RESIZE_NESW_SPRITE: [&str; 14] = [
    "       BBBBBBB",
    "       BWWWWWB",
    "        BWWWWB",
    "         BWWWB",
    "        BWBWWB",
    "       BWB BWB",
    " BB   BWB   BB",
    " BWB BWB      ",
    " BWWBWB       ",
    " BWWWB        ",
    " BWWWWB       ",
    " BWWWWWB      ",
    " BBBBBBB      ",
    "              ",
];

/// Horizontal E-W resize arrow (11x17, hotspot at 8,5).
pub(super) const RESIZE_EW_SPRITE: [&str; 11] = [
    "    B       B    ",
    "   BB       BB   ",
    "  BWB       BWB  ",
    " BWWBBBBBBBBBWWB ",
    "BWWWWWWWWWWWWWWWB",
    "BWWWWWWWWWWWWWWWB",
    "BWWWWWWWWWWWWWWWB",
    " BWWBBBBBBBBBWWB ",
    "  BWB       BWB  ",
    "   BB       BB   ",
    "    B       B    ",
];

/// Vertical N-S resize arrow (17x11, hotspot at 5,8).
pub(super) const RESIZE_NS_SPRITE: [&str; 17] = [
    "    BBB    ",
    "   BWWWB   ",
    "  BWWWWWB  ",
    " BWWWWWWWB ",
    "BBBBWWWBBBB",
    "   BWWWB   ",
    "   BWWWB   ",
    "   BWWWB   ",
    "   BWWWB   ",
    "   BWWWB   ",
    "   BWWWB   ",
    "   BWWWB   ",
    "BBBBWWWBBBB",
    " BWWWWWWWB ",
    "  BWWWWWB  ",
    "   BWWWB   ",
    "    BBB    ",
];

/// Text I-beam cursor (16x9, hotspot at center 4,7).
pub(super) const IBEAM_CURSOR_SPRITE: [&str; 16] = [
    "BBBB BBBB",
    "BWWB BWWB",
    " BBBWBBB ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    "   BWB   ",
    " BBBWBBB ",
    "BWWB BWWB",
    "BBBB BBBB",
];

pub(super) const SEL_BG: u32 = rgb(92, 118, 152);

/// Returns coverage alpha (0..=255) for an anti-aliased rounded rectangle SDF.
#[inline]
pub(super) fn rounded_rect_alpha(px: i32, py: i32, x: i32, y: i32, w: i32, h: i32, r: i32) -> u8 {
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

