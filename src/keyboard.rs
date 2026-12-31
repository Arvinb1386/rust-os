//! Interrupt-driven PS/2 keyboard driver (Scancode Set 1, US QWERTY).
//!
//! IRQ1 pushes decoded `KeyEvent` values into a lock-free ring buffer so interrupt
//! handlers never touch the framebuffer console lock.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::io::{inb, outb};

const PS2_DATA: u16 = 0x60;
const PS2_STATUS: u16 = 0x64;
const PS2_CMD: u16 = 0x64;

const QUEUE_SIZE: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEvent {
    Char(char),
    Enter,
    Backspace,
    Delete,
    Tab,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    ShiftLeft,
    ShiftRight,
    ShiftHome,
    ShiftEnd,
    Esc,
    CtrlA,
    CtrlC,
    CtrlL,
    CtrlS,
    CtrlV,
    CtrlX,
}

static mut QUEUE: [Option<KeyEvent>; QUEUE_SIZE] = [None; QUEUE_SIZE];
static HEAD: AtomicUsize = AtomicUsize::new(0);
static TAIL: AtomicUsize = AtomicUsize::new(0);
static KEY_PRESS_COUNT: AtomicU64 = AtomicU64::new(0);

static SHIFT_LEFT: AtomicBool = AtomicBool::new(false);
static SHIFT_RIGHT: AtomicBool = AtomicBool::new(false);
static CTRL: AtomicBool = AtomicBool::new(false);
static ALT: AtomicBool = AtomicBool::new(false);
static CAPS_LOCK: AtomicBool = AtomicBool::new(false);
static EXTENDED: AtomicBool = AtomicBool::new(false);

pub fn key_press_count() -> u64 {
    KEY_PRESS_COUNT.load(Ordering::Relaxed)
}

fn wait_input_clear() -> bool {
    for _ in 0..100_000 {
        if unsafe { inb(PS2_STATUS) } & 0x02 == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn wait_output_ready() -> bool {
    for _ in 0..100_000 {
        if unsafe { inb(PS2_STATUS) } & 0x01 != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn flush_output_buffer() {
    for _ in 0..64 {
        if unsafe { inb(PS2_STATUS) } & 0x01 != 0 {
            let _ = unsafe { inb(PS2_DATA) };
        } else {
            break;
        }
    }
}

/// Ensures the PS/2 keyboard port and IRQ1 are enabled and clears stale bytes.
pub fn init() {
    flush_output_buffer();

    // Enable first PS/2 port (keyboard)
    if wait_input_clear() {
        unsafe { outb(PS2_CMD, 0xAE) };
    }

    // Read controller configuration byte, enable IRQ1 + port 1 clock, write back.
    if wait_input_clear() {
        unsafe { outb(PS2_CMD, 0x20) };
        if wait_output_ready() {
            let mut config = unsafe { inb(PS2_DATA) };
            config |= 0x01; // Enable IRQ1 (keyboard interrupt)
            config &= !0x10; // Clear bit 4 (enable first PS/2 port clock)
            config |= 0x40; // Ensure Scancode Set 1 translation is enabled
            if wait_input_clear() {
                unsafe { outb(PS2_CMD, 0x60) };
                if wait_input_clear() {
                    unsafe { outb(PS2_DATA, config) };
                }
            }
        }
    }

    // Enable scanning on the keyboard itself (0xF4). Ignore ACK/timeout gracefully.
    if wait_input_clear() {
        unsafe { outb(PS2_DATA, 0xF4) };
        let _ = wait_output_ready();
    }

    flush_output_buffer();
}

fn push_event(event: KeyEvent) {
    let head = HEAD.load(Ordering::Relaxed);
    let next = (head + 1) % QUEUE_SIZE;
    if next != TAIL.load(Ordering::Acquire) {
        unsafe {
            QUEUE[head] = Some(event);
        }
        HEAD.store(next, Ordering::Release);
    }
}

/// Enqueues an event coming from a non-PS/2 input device (USB HID keyboard).
pub(crate) fn push_external_event(event: KeyEvent) {
    KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
    push_event(event);
}

pub fn pop_event() -> Option<KeyEvent> {
    let tail = TAIL.load(Ordering::Relaxed);
    if tail == HEAD.load(Ordering::Acquire) {
        crate::xhci::poll_keyboard();
    }
    let tail = TAIL.load(Ordering::Relaxed);
    if tail == HEAD.load(Ordering::Acquire) {
        return None;
    }
    let event = unsafe { QUEUE[tail].take() };
    TAIL.store((tail + 1) % QUEUE_SIZE, Ordering::Release);
    event
}

fn scancode_to_ascii(code: u8, shift: bool, caps: bool) -> Option<char> {
    let ch = match code {
        0x02 => if shift { '!' } else { '1' },
        0x03 => if shift { '@' } else { '2' },
        0x04 => if shift { '#' } else { '3' },
        0x05 => if shift { '$' } else { '4' },
        0x06 => if shift { '%' } else { '5' },
        0x07 => if shift { '^' } else { '6' },
        0x08 => if shift { '&' } else { '7' },
        0x09 => if shift { '*' } else { '8' },
        0x0A => if shift { '(' } else { '9' },
        0x0B => if shift { ')' } else { '0' },
        0x0C => if shift { '_' } else { '-' },
        0x0D => if shift { '+' } else { '=' },
        0x10 => 'q',
        0x11 => 'w',
        0x12 => 'e',
        0x13 => 'r',
        0x14 => 't',
        0x15 => 'y',
        0x16 => 'u',
        0x17 => 'i',
        0x18 => 'o',
        0x19 => 'p',
        0x1A => if shift { '{' } else { '[' },
        0x1B => if shift { '}' } else { ']' },
        0x1E => 'a',
        0x1F => 's',
        0x20 => 'd',
        0x21 => 'f',
        0x22 => 'g',
        0x23 => 'h',
        0x24 => 'j',
        0x25 => 'k',
        0x26 => 'l',
        0x27 => if shift { ':' } else { ';' },
        0x28 => if shift { '"' } else { '\'' },
        0x29 => if shift { '~' } else { '`' },
        0x2B => if shift { '|' } else { '\\' },
        0x2C => 'z',
        0x2D => 'x',
        0x2E => 'c',
        0x2F => 'v',
        0x30 => 'b',
        0x31 => 'n',
        0x32 => 'm',
        0x33 => if shift { '<' } else { ',' },
        0x34 => if shift { '>' } else { '.' },
        0x35 => if shift { '?' } else { '/' },
        0x39 => ' ',
        // Numpad digits & operators
        0x37 => '*',
        0x4A => '-',
        0x4E => '+',
        0x47 => '7',
        0x48 => '8',
        0x49 => '9',
        0x4B => '4',
        0x4C => '5',
        0x4D => '6',
        0x4F => '1',
        0x50 => '2',
        0x51 => '3',
        0x52 => '0',
        0x53 => '.',
        _ => return None,
    };

    if ch.is_ascii_lowercase() && (shift ^ caps) {
        Some(ch.to_ascii_uppercase())
    } else {
        Some(ch)
    }
}

/// Called from IRQ1 handler. Reads one scancode byte and enqueues a KeyEvent.
pub fn handle_irq() {
    let status = unsafe { inb(PS2_STATUS) };
    if (status & 0x01) == 0 {
        return;
    }
    let scancode = unsafe { inb(PS2_DATA) };
    // Ignore bytes coming from the auxiliary (mouse) port.
    if (status & 0x20) != 0 {
        return;
    }

    if scancode == 0xE0 {
        EXTENDED.store(true, Ordering::Relaxed);
        return;
    }

    if EXTENDED.swap(false, Ordering::Relaxed) {
        let released = (scancode & 0x80) != 0;
        let code = scancode & 0x7F;
        let shift = SHIFT_LEFT.load(Ordering::Relaxed) || SHIFT_RIGHT.load(Ordering::Relaxed);
        match code {
            0x1D => CTRL.store(!released, Ordering::Relaxed),
            0x38 => ALT.store(!released, Ordering::Relaxed),
            0x48 if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(KeyEvent::Up);
            }
            0x50 if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(KeyEvent::Down);
            }
            0x4B if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(if shift { KeyEvent::ShiftLeft } else { KeyEvent::Left });
            }
            0x4D if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(if shift { KeyEvent::ShiftRight } else { KeyEvent::Right });
            }
            0x47 if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(if shift { KeyEvent::ShiftHome } else { KeyEvent::Home });
            }
            0x4F if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(if shift { KeyEvent::ShiftEnd } else { KeyEvent::End });
            }
            0x53 if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(KeyEvent::Delete);
            }
            // Extended-keypad Enter (E0 1C) and slash (E0 35, printed as '/' even with NumLock off).
            0x1C if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(KeyEvent::Enter);
            }
            0x35 if !released => {
                KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
                push_event(KeyEvent::Char('/'));
            }
            _ => {}
        }
        return;
    }

    let released = (scancode & 0x80) != 0;
    let code = scancode & 0x7F;

    match code {
        0x2A => {
            SHIFT_LEFT.store(!released, Ordering::Relaxed);
            return;
        }
        0x36 => {
            SHIFT_RIGHT.store(!released, Ordering::Relaxed);
            return;
        }
        0x1D => {
            CTRL.store(!released, Ordering::Relaxed);
            return;
        }
        0x38 => {
            ALT.store(!released, Ordering::Relaxed);
            return;
        }
        0x3A if !released => {
            let prev = CAPS_LOCK.load(Ordering::Relaxed);
            CAPS_LOCK.store(!prev, Ordering::Relaxed);
            return;
        }
        _ => {}
    }

    if released {
        return;
    }

    // Ignore ACK/resend protocol bytes
    if scancode == 0xFA || scancode == 0xFE || scancode == 0x00 {
        return;
    }

    let ctrl = CTRL.load(Ordering::Relaxed);
    let alt = ALT.load(Ordering::Relaxed);
    let shift = SHIFT_LEFT.load(Ordering::Relaxed) || SHIFT_RIGHT.load(Ordering::Relaxed);
    let caps = CAPS_LOCK.load(Ordering::Relaxed);

    let event = match code {
        0x01 => Some(KeyEvent::Esc),
        0x1C => Some(KeyEvent::Enter),
        0x0E => Some(KeyEvent::Backspace),
        0x0F => Some(KeyEvent::Tab),
        _ if ctrl && !alt => match code {
            0x1E => Some(KeyEvent::CtrlA),
            0x2E => Some(KeyEvent::CtrlC),
            0x26 => Some(KeyEvent::CtrlL),
            0x1F => Some(KeyEvent::CtrlS),
            0x2F => Some(KeyEvent::CtrlV),
            0x2D => Some(KeyEvent::CtrlX),
            _ => None,
        },
        _ => scancode_to_ascii(code, shift, caps).map(KeyEvent::Char),
    };

    if let Some(ev) = event {
        KEY_PRESS_COUNT.fetch_add(1, Ordering::Relaxed);
        push_event(ev);
    }
}
