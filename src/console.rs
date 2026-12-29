//! Minimal framebuffer host & monochrome panic renderer for direct-to-GUI Rust OS.

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::framebuffer::{Canvas, Color};
use crate::limine::Framebuffer;
use crate::serial;

// Calm monochrome dark palette (matching GUI)
pub const BG: Color = Color::rgb(11, 12, 16);
pub const FG: Color = Color::rgb(240, 241, 246);
pub const MUTED: Color = Color::rgb(146, 151, 166);
pub const AMBER: Color = Color::rgb(212, 198, 170);
pub const ROSE: Color = Color::rgb(196, 124, 128);

struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let result = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        result
    }

    /// Non-blocking variant for exception/panic paths: returns None if the lock is
    /// already held (e.g. the fault happened while this CPU was printing).
    fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return None;
        }
        let result = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        Some(result)
    }
}

pub struct Console {
    canvas: Canvas,
    col: usize,
    row: usize,
    cols: usize,
    rows: usize,
    fg: Color,
}

impl Console {
    fn new(canvas: Canvas) -> Self {
        let cols = (canvas.width.saturating_sub(48) / GLYPH_WIDTH).max(1);
        let rows = (canvas.height.saturating_sub(48) / GLYPH_HEIGHT).max(1);
        Self {
            canvas,
            col: 0,
            row: 0,
            cols,
            rows,
            fg: FG,
        }
    }

    fn ensure_clear_for_panic(&mut self) {
        if self.col == 0 && self.row == 0 {
            self.canvas.fill_rect(0, 0, self.canvas.width, self.canvas.height, BG);
        }
    }

    fn write_char(&mut self, ch: char) {
        self.ensure_clear_for_panic();
        match ch {
            '\n' => {
                self.col = 0;
                if self.row + 1 < self.rows {
                    self.row += 1;
                }
            }
            '\r' => self.col = 0,
            c => {
                if self.col >= self.cols {
                    self.col = 0;
                    if self.row + 1 < self.rows {
                        self.row += 1;
                    }
                }
                let x = 24 + self.col * GLYPH_WIDTH;
                let y = 24 + self.row * GLYPH_HEIGHT;
                self.canvas.draw_char(x, y, c, self.fg, BG);
                self.col += 1;
            }
        }
    }
}

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            self.write_char(ch);
        }
        Ok(())
    }
}

static CONSOLE: SpinLock<Option<Console>> = SpinLock::new(None);

pub fn init(fb: &Framebuffer) -> Option<(usize, usize)> {
    let canvas = Canvas::from_limine(fb)?;
    let dims = (canvas.width, canvas.height);
    let console = Console::new(canvas);
    CONSOLE.with(|slot| {
        *slot = Some(console);
    });
    Some(dims)
}

pub fn screen_size() -> Option<(usize, usize)> {
    CONSOLE.with(|slot| slot.as_ref().map(|c| (c.canvas.width, c.canvas.height)))
}

pub fn blit_frame(buf: &[u32]) {
    CONSOLE.with(|slot| {
        if let Some(console) = slot.as_mut() {
            console.canvas.blit_rgb(buf);
        }
    });
}

/// Gives temporary access to the raw framebuffer canvas (used by `boot_splash`).
pub fn with_canvas(f: impl FnOnce(&mut Canvas)) {
    CONSOLE.with(|slot| {
        if let Some(console) = slot.as_mut() {
            f(&mut console.canvas);
        }
    });
}

pub fn _print_colored(color: Color, args: fmt::Arguments<'_>) {
    serial::_print(args);
    CONSOLE.with(|slot| {
        if let Some(console) = slot.as_mut() {
            let prev = console.fg;
            console.fg = color;
            let _ = console.write_fmt(args);
            console.fg = prev;
        }
    });
}

/// Normal-context status line. Currently only the emergency variant is called from the
/// kernel itself; this stays available for future logging (and the `log_err!` macro).
#[allow(dead_code)]
pub fn log_status(tag: &str, tag_color: Color, args: fmt::Arguments<'_>) {
    serial::_print(format_args!("[{}] ", tag));
    serial::_print(args);
    serial::_print(format_args!("\n"));
    CONSOLE.with(|slot| {
        if let Some(console) = slot.as_mut() {
            let prev = console.fg;
            console.fg = tag_color;
            let _ = console.write_fmt(format_args!("[{}] ", tag));
            console.fg = FG;
            let _ = console.write_fmt(args);
            console.write_char('\n');
            console.fg = prev;
        }
    });
}

/// Exception-context variant of `_print_colored`: never blocks on the console lock.
/// Serial output always happens; framebuffer output is skipped if the lock is held.
pub fn emergency_print_colored(color: Color, args: fmt::Arguments<'_>) {
    serial::_print(args);
    CONSOLE.try_with(|slot| {
        if let Some(console) = slot.as_mut() {
            let prev = console.fg;
            console.fg = color;
            let _ = console.write_fmt(args);
            console.fg = prev;
        }
    });
}

/// Exception-context variant of `log_status`: never blocks on the console lock.
pub fn emergency_log_status(tag: &str, tag_color: Color, args: fmt::Arguments<'_>) {
    serial::_print(format_args!("[{}] ", tag));
    serial::_print(args);
    serial::_print(format_args!("\n"));
    CONSOLE.try_with(|slot| {
        if let Some(console) = slot.as_mut() {
            let prev = console.fg;
            console.fg = tag_color;
            let _ = console.write_fmt(format_args!("[{}] ", tag));
            console.fg = FG;
            let _ = console.write_fmt(args);
            console.write_char('\n');
            console.fg = prev;
        }
    });
}

/// Exception-context variant of `blank_line`: never blocks on the console lock.
pub fn emergency_blank_line() {
    serial::_print(format_args!("\n"));
    CONSOLE.try_with(|slot| {
        if let Some(console) = slot.as_mut() {
            console.write_char('\n');
        }
    });
}

/// Normal-context blank line (counterpart of `emergency_blank_line`).
#[allow(dead_code)]
pub fn blank_line() {
    serial::_print(format_args!("\n"));
    CONSOLE.with(|slot| {
        if let Some(console) = slot.as_mut() {
            console.write_char('\n');
        }
    });
}

#[macro_export]
macro_rules! log_err {
    ($($arg:tt)*) => ($crate::console::log_status("FAIL", $crate::console::ROSE, format_args!($($arg)*)));
}

#[macro_export]
macro_rules! log_err_emergency {
    ($($arg:tt)*) => ($crate::console::emergency_log_status("FAIL", $crate::console::ROSE, format_args!($($arg)*)));
}
