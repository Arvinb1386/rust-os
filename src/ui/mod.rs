//! # Rust OS UI library
//!
//! A small, dependency-free software UI toolkit for the ring-0 desktop. It is
//! the single place where the desktop's visual language lives, so apps, the
//! window manager and future surfaces can share one documented API instead of
//! reaching into drawing internals.
//!
//! ## Layers
//!
//! - [`geometry`] — integer [`Rect`] layout and pure hit-test helpers.
//! - [`theme`] — the Dark Clay + Frosted Glass palette tokens and color math
//!   ([`rgb`](theme::rgb), [`blend`](theme::blend), and named colors such as
//!   [`theme::CLAY_TOP`] or [`theme::TEXT_PRIMARY`]).
//! - [`canvas`] — the [`Canvas`] drawing surface (formerly the internal
//!   `Compositor`): SDF rounded rectangles, frosted-glass blur, clay surfaces,
//!   progress bars, spinners, shaped/RTL text, text-span recording and cursors.
//! - [`widgets`] — reusable widgets: [`Button`], [`draw_toggle`], list rows
//!   ([`draw_list_row`]), text fields ([`draw_text_field`]), frosted glass
//!   panels ([`draw_glass_panel`]) and window chrome ([`draw_window_chrome`]).
//! - [`text_input`] — the [`TextField`] editing state machine.
//! - [`selection`] — [`TextSpan`] recording and [`GlobalSelection`].
//! - [`motion`] — pure-integer easing and [`RectAnim`] window transitions.
//!
//! ## Example
//!
//! ```ignore
//! use crate::ui::{Button, ButtonKind, Canvas, Rect};
//!
//! let mut canvas = Canvas::new(320, 200);
//! canvas.reset_frame();
//! Button::new(Rect::new(16, 16, 96, 28), "Open")
//!     .kind(ButtonKind::Pearl)
//!     .draw(&mut canvas);
//! ```
//!
//! Everything here is `no_std` and allocation-conscious; no external crates are
//! used.

pub mod canvas;
pub mod geometry;
pub mod motion;
pub mod selection;
mod selftest;
pub mod text_input;
pub mod theme;
pub mod widgets;

pub use canvas::{Canvas, CursorKind};
#[allow(unused_imports)]
pub use geometry::{hit_circle, hit_rect, Rect};
#[allow(unused_imports)]
pub use motion::{ease_out_cubic, progress, RectAnim};
#[allow(unused_imports)]
pub use selection::{GlobalSelection, TextSpan};
pub use text_input::TextField;
#[allow(unused_imports)]
pub use widgets::{
    draw_glass_panel, draw_list_row, draw_text_field, draw_toggle, draw_window_chrome,
    list_row_rect, toggle_knob_rect, window_control_hit, window_controls, Button, ButtonKind,
    WindowControl, WindowControls,
};

/// Runs the UI library's pure layout/hit-test and widget drawing checks for the
/// headless smoke test (`SMOKE: ui_widgets`).
pub(crate) fn self_test() -> Result<alloc::string::String, alloc::string::String> {
    selftest::run()
}
