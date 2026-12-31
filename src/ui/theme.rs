//! Monochrome Dark Clay & Frosted Glass theme tokens and color math.
//!
//! Every widget in the UI library reads its colors and metrics from the
//! constants in this module, so an app can match the desktop chrome without
//! duplicating raw RGB values.

/// Packs an `RGB` triple into the framebuffer's `0x00RRGGBB` pixel format.
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Alpha-blends `fg` over `bg` (`alpha` = 0 keeps `bg`, 255 keeps `fg`).
#[inline]
pub fn blend(fg: u32, bg: u32, alpha: u8) -> u32 {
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

/// Fast integer square root used by the rounded-corner SDF (zero floating point).
#[inline]
pub fn isqrt_u64(n: u64) -> u64 {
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

/// Deep obsidian background at the top of the wallpaper.
pub const WALL_TOP: u32 = rgb(11, 12, 16);
/// Soft charcoal background at the bottom of the wallpaper.
pub const WALL_BOTTOM: u32 = rgb(20, 22, 29);
/// Frosted dark glass body tint for windows and popovers.
pub const GLASS_TINT: u32 = rgb(24, 26, 34);
/// Top bar, dock and menu glass tint.
pub const GLASS_BAR_TINT: u32 = rgb(19, 21, 27);
/// Specular glass rim highlight color.
pub const GLASS_TOP_RIM: u32 = rgb(255, 255, 255);
/// Elevated pillowy clay button highlight.
pub const CLAY_TOP: u32 = rgb(44, 47, 57);
/// Soft matte clay button base.
pub const CLAY_BOTTOM: u32 = rgb(31, 33, 41);
/// Active/hovered clay highlight.
pub const CLAY_ACTIVE_TOP: u32 = rgb(62, 66, 78);
/// Active/hovered clay base.
pub const CLAY_ACTIVE_BOT: u32 = rgb(45, 48, 58);
/// Recessed well/input/track color.
pub const CLAY_WELL: u32 = rgb(15, 16, 21);
/// Primary understated light accent (top).
pub const PEARL_TOP: u32 = rgb(236, 238, 244);
/// Primary understated light accent (bottom).
pub const PEARL_BOT: u32 = rgb(196, 200, 212);
/// Primary text color.
pub const TEXT_PRIMARY: u32 = rgb(240, 241, 246);
/// Secondary/muted text color.
pub const TEXT_MUTED: u32 = rgb(146, 151, 166);
/// Dim/disabled text color.
pub const TEXT_DIM: u32 = rgb(104, 109, 124);
/// Dark label color used on pearl buttons.
pub const TEXT_DARK: u32 = rgb(18, 20, 26);
/// Subtle muted clay-rose accent (close dot, destructive buttons).
pub const DOT_CLOSE: u32 = rgb(184, 108, 112);
/// Brushed graphite accent (maximize dot).
pub const DOT_MAX: u32 = rgb(104, 110, 126);
/// Restrained muted sage accent (online/verified states).
pub const STATUS_SAGE: u32 = rgb(134, 168, 152);
/// Hairline divider color.
pub const DIVIDER: u32 = rgb(64, 68, 82);
/// Ambient shadow color.
pub const SHADOW_COLOR: u32 = rgb(4, 5, 8);
/// Selected text background highlight.
pub const SEL_BG: u32 = rgb(92, 118, 152);

/// Height of the floating top status bar.
pub const TOPBAR_H: i32 = 34;
/// Height of the floating dock.
pub const DOCK_H: i32 = 52;
/// Gap between the dock and the bottom screen edge.
pub const DOCK_BOTTOM_MARGIN: i32 = 14;
/// Height of a window title bar (chrome + drag region).
pub const TITLEBAR_H: i32 = 38;

/// Built-in System Monitor window id.
pub const WIN_SYS: usize = 0;
/// Built-in Files window id.
pub const WIN_FILES: usize = 1;
/// Built-in Text Editor window id.
pub const WIN_EDITOR: usize = 2;
/// Built-in Calculator window id.
pub const WIN_CALC: usize = 3;
/// Built-in Network & Update window id.
pub const WIN_UPDATER: usize = 4;
/// Built-in Setup / Installer window id.
pub const WIN_INSTALLER: usize = 5;
/// Built-in Terminal window id.
pub const WIN_TERMINAL: usize = 6;
/// Built-in Browser window id.
pub const WIN_BROWSER: usize = 7;
/// Built-in Settings window id.
pub const WIN_SETTINGS: usize = 8;
/// Number of built-in windows.
pub const WIN_COUNT: usize = 9;

pub(crate) const CURSOR_H: usize = 18;
pub(crate) const CURSOR_SPRITE: [&str; CURSOR_H] = [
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
pub(crate) const RESIZE_CURSOR_SPRITE: [&str; 14] = [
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
pub(crate) const RESIZE_NESW_SPRITE: [&str; 14] = [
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
pub(crate) const RESIZE_EW_SPRITE: [&str; 11] = [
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
pub(crate) const RESIZE_NS_SPRITE: [&str; 17] = [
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
pub(crate) const IBEAM_CURSOR_SPRITE: [&str; 16] = [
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

/// Returns coverage alpha (`0..=255`) for an anti-aliased rounded rectangle SDF.
#[inline]
pub fn rounded_rect_alpha(px: i32, py: i32, x: i32, y: i32, w: i32, h: i32, r: i32) -> u8 {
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
