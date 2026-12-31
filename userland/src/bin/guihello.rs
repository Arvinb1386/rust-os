#![no_std]
#![no_main]

extern crate alloc;

use user::*;

/// Ring-3 GUI demo for Rust OS.
///
/// Opens a 320x200 window, paints a small interactive panel into the shared
/// pixel surface and reacts to input events delivered by the kernel window
/// manager: clicking the button increments a counter, key presses are shown,
/// resizing/maximizing re-fetches the surface and relayouts the panel, and the
/// window manager's close button ends the program (the kernel cleans up the
/// window when the task exits).

const WIN_W: i32 = 320;
const WIN_H: i32 = 200;

const BG: u32 = 0x1B2029;
const BAND: u32 = 0x273040;
const TEXT: u32 = 0xE8ECF4;
const DIM: u32 = 0x7A879C;
const BTN: u32 = 0x3A6EA5;
const BTN_HOVER: u32 = 0x4C86C4;
const BTN_EDGE: u32 = 0x9CC4EA;
const ACCENT: u32 = 0xE0A458;

const BTN_X: i32 = 16;
const BTN_Y: i32 = 62;
const BTN_W: i32 = 168;
const BTN_H: i32 = 44;

struct Painter {
    pixels: *mut u32,
    w: i32,
    h: i32,
}

impl Painter {
    fn put(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && y >= 0 && x < self.w && y < self.h {
            unsafe {
                core::ptr::write_volatile(self.pixels.offset((y * self.w + x) as isize), color);
            }
        }
    }

    fn rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        for py in y..y + h {
            for px in x..x + w {
                self.put(px, py, color);
            }
        }
    }

    fn frame(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        for px in x..x + w {
            self.put(px, y, color);
            self.put(px, y + h - 1, color);
        }
        for py in y..y + h {
            self.put(x, py, color);
            self.put(x + w - 1, py, color);
        }
    }

    /// Draws uppercase text with a 3x5 bitmap font scaled by `s`.
    fn text(&mut self, mut x: i32, y: i32, s: &str, scale: i32, color: u32) {
        for ch in s.bytes() {
            let glyph = glyph(ch);
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..3 {
                    if bits & (1 << (2 - col)) != 0 {
                        for dy in 0..scale {
                            for dx in 0..scale {
                                self.put(x + col * scale + dx, y + (row as i32) * scale + dy, color);
                            }
                        }
                    }
                }
            }
            x += 4 * scale;
        }
    }
}

fn glyph(ch: u8) -> [u8; 5] {
    match ch.to_ascii_uppercase() {
        b'A' => [0b010, 0b101, 0b111, 0b101, 0b101],
        b'B' => [0b110, 0b101, 0b110, 0b101, 0b110],
        b'C' => [0b011, 0b100, 0b100, 0b100, 0b011],
        b'D' => [0b110, 0b101, 0b101, 0b101, 0b110],
        b'E' => [0b111, 0b100, 0b110, 0b100, 0b111],
        b'F' => [0b111, 0b100, 0b110, 0b100, 0b100],
        b'G' => [0b011, 0b100, 0b101, 0b101, 0b011],
        b'H' => [0b101, 0b101, 0b111, 0b101, 0b101],
        b'I' => [0b111, 0b010, 0b010, 0b010, 0b111],
        b'J' => [0b001, 0b001, 0b001, 0b101, 0b010],
        b'K' => [0b101, 0b101, 0b110, 0b101, 0b101],
        b'L' => [0b100, 0b100, 0b100, 0b100, 0b111],
        b'M' => [0b101, 0b111, 0b111, 0b101, 0b101],
        b'N' => [0b101, 0b111, 0b111, 0b111, 0b101],
        b'O' => [0b010, 0b101, 0b101, 0b101, 0b010],
        b'P' => [0b110, 0b101, 0b110, 0b100, 0b100],
        b'Q' => [0b010, 0b101, 0b101, 0b111, 0b011],
        b'R' => [0b110, 0b101, 0b110, 0b101, 0b101],
        b'S' => [0b011, 0b100, 0b010, 0b001, 0b110],
        b'T' => [0b111, 0b010, 0b010, 0b010, 0b010],
        b'U' => [0b101, 0b101, 0b101, 0b101, 0b111],
        b'V' => [0b101, 0b101, 0b101, 0b101, 0b010],
        b'W' => [0b101, 0b101, 0b111, 0b111, 0b101],
        b'X' => [0b101, 0b101, 0b010, 0b101, 0b101],
        b'Y' => [0b101, 0b101, 0b010, 0b010, 0b010],
        b'Z' => [0b111, 0b001, 0b010, 0b100, 0b111],
        b'0' => [0b111, 0b101, 0b101, 0b101, 0b111],
        b'1' => [0b010, 0b110, 0b010, 0b010, 0b111],
        b'2' => [0b110, 0b001, 0b010, 0b100, 0b111],
        b'3' => [0b110, 0b001, 0b010, 0b001, 0b110],
        b'4' => [0b101, 0b101, 0b111, 0b001, 0b001],
        b'5' => [0b111, 0b100, 0b110, 0b001, 0b110],
        b'6' => [0b011, 0b100, 0b111, 0b101, 0b111],
        b'7' => [0b111, 0b001, 0b010, 0b010, 0b010],
        b'8' => [0b111, 0b101, 0b111, 0b101, 0b111],
        b'9' => [0b111, 0b101, 0b111, 0b001, 0b110],
        b':' => [0b000, 0b010, 0b000, 0b010, 0b000],
        b'-' => [0b000, 0b000, 0b111, 0b000, 0b000],
        b'!' => [0b010, 0b010, 0b010, 0b000, 0b010],
        _ => [0b000, 0b000, 0b000, 0b000, 0b000],
    }
}

fn button_w(win_w: i32) -> i32 {
    BTN_W.min(win_w - BTN_X - 12).max(64)
}

fn paint(p: &mut Painter, clicks: u32, last_key: u8, hover: bool) {
    let (w, h) = (p.w, p.h);
    p.rect(0, 0, w, h, BG);
    p.rect(0, 0, w, 22, BAND);
    p.text(8, 5, "GUI HELLO", 2, TEXT);
    let dims = size_text(w, h);
    let dims_w = dims.len() as i32 * 8;
    if w >= 8 + dims_w + 8 + 9 * 8 + 16 {
        p.text(w - dims_w - 8, 5, &dims, 2, DIM);
    }
    if h >= 52 {
        p.text(12, 32, "CLICKS:", 2, DIM);
        p.text(96, 32, &num_text(clicks), 2, ACCENT);
    }

    if h >= BTN_Y + BTN_H + 4 {
        let bw = button_w(w);
        let btn_color = if hover { BTN_HOVER } else { BTN };
        p.rect(BTN_X, BTN_Y, bw, BTN_H, btn_color);
        p.frame(BTN_X, BTN_Y, bw, BTN_H, BTN_EDGE);
        let label = if bw >= 128 { "CLICK ME" } else { "CLICK" };
        p.text(BTN_X + 18, BTN_Y + 15, label, 2, TEXT);
    }

    if h >= 152 {
        p.text(12, 124, "KEY:", 2, DIM);
        let key_label = key_text(last_key);
        p.text(64, 124, &key_label, 2, TEXT);
        p.rect(104, 120, 28, 28, BAND);
        p.frame(104, 120, 28, 28, BTN_EDGE);
    }

    if h >= 184 {
        p.text(12, h - 24, "CLOSE THE WINDOW TO EXIT", 1, DIM);
    }
}

fn size_text(w: i32, h: i32) -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    let _ = write!(s, "{}X{}", w, h);
    s
}

fn num_text(n: u32) -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    let _ = write!(s, "{}", n);
    s
}

fn key_text(k: u8) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    if k == 0 {
        s.push('-');
    } else if k.is_ascii_graphic() {
        s.push(k as char);
    } else {
        use core::fmt::Write;
        let _ = write!(s, "#{}", k);
    }
    s
}

#[unsafe(no_mangle)]
pub extern "C" fn user_main(_argc: i64, _argv: *const *const u8) -> i64 {
    let wid = match win_create("GUI Hello", WIN_W, WIN_H) {
        Ok(w) => w,
        Err(_) => {
            print("guihello: win_create failed\n");
            return 1;
        }
    };
    let surf = match win_surface(wid) {
        Ok(s) => s,
        Err(_) => {
            print("guihello: win_surface failed\n");
            let _ = win_close(wid);
            return 1;
        }
    };
    fprint(
        1,
        format_args!(
            "guihello: ready wid={} surface={:#x} {}x{}\n",
            wid, surf.ptr as usize, surf.width, surf.height
        ),
    );
    let mut painter = Painter {
        pixels: surf.ptr,
        w: surf.width,
        h: surf.height,
    };
    let mut clicks: u32 = 0;
    let mut last_key: u8 = 0;
    let mut hover = false;
    paint(&mut painter, clicks, last_key, hover);
    let _ = win_present(wid);

    let mut events = [WinEvent::default(); 8];
    let mut titled = false;
    loop {
        let n = match win_poll(wid, &mut events) {
            Ok(n) => n,
            Err(_) => {
                print("guihello: win_poll failed\n");
                return 1;
            }
        };
        let mut changed = false;
        for ev in &events[..n] {
            let bw = button_w(painter.w);
            let on_button = ev.x >= BTN_X && ev.x < BTN_X + bw && ev.y >= BTN_Y && ev.y < BTN_Y + BTN_H;
            match ev.kind {
                WIN_EV_MOUSE_MOVE => {
                    if on_button != hover {
                        hover = on_button;
                        changed = true;
                    }
                }
                WIN_EV_MOUSE_UP => {
                    if hover {
                        hover = false;
                        changed = true;
                    }
                }
                WIN_EV_MOUSE_DOWN => {
                    if on_button {
                        clicks += 1;
                        fprint(1, format_args!("guihello: click={}\n", clicks));
                        if !titled {
                            titled = true;
                            let _ = win_title(wid, "GUI Hello (clicked)");
                        }
                        changed = true;
                    }
                }
                WIN_EV_KEY_DOWN => {
                    last_key = ev.key as u8;
                    fprint(1, format_args!("guihello: key={}\n", ev.key));
                    changed = true;
                }
                WIN_EV_RESIZE => {
                    match win_surface(wid) {
                        Ok(s) => {
                            painter = Painter {
                                pixels: s.ptr,
                                w: s.width,
                                h: s.height,
                            };
                            fprint(
                                1,
                                format_args!(
                                    "guihello: resize={}x{} max={}\n",
                                    s.width,
                                    s.height,
                                    if ev.maximized() { 1 } else { 0 }
                                ),
                            );
                            hover = false;
                            changed = true;
                        }
                        Err(_) => {
                            print("guihello: win_surface failed after resize\n");
                            return 1;
                        }
                    }
                }
                WIN_EV_CLOSE => {
                    print("guihello: closing\n");
                    // Exit without calling win_close: the kernel must clean up the
                    // window when the task exits.
                    return 0;
                }
                _ => {}
            }
        }
        if changed {
            paint(&mut painter, clicks, last_key, hover);
            let _ = win_present(wid);
        }
        yield_now();
    }
}
