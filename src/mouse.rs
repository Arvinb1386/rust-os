//! Interrupt-driven PS/2 Mouse driver (IRQ12, standard 3-byte packet protocol).

use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::io::{inb, outb};

const PS2_DATA: u16 = 0x60;
const PS2_STATUS: u16 = 0x64;
const PS2_CMD: u16 = 0x64;

#[derive(Clone, Copy, Debug)]
pub struct MouseState {
    pub x: i32,
    pub y: i32,
    pub buttons: u8, // bit 0: left, bit 1: right, bit 2: middle
}

static MOUSE_X: AtomicI32 = AtomicI32::new(640);
static MOUSE_Y: AtomicI32 = AtomicI32::new(400);
static MAX_X: AtomicI32 = AtomicI32::new(1279);
static MAX_Y: AtomicI32 = AtomicI32::new(799);
static SPEED_NUM: AtomicI32 = AtomicI32::new(2);
static BUTTONS: AtomicU8 = AtomicU8::new(0);
static PACKET_COUNT: AtomicU64 = AtomicU64::new(0);
static CYCLE: AtomicUsize = AtomicUsize::new(0);
static mut PACKET: [u8; 3] = [0; 3];

pub fn state() -> MouseState {
    MouseState {
        x: MOUSE_X.load(Ordering::Relaxed),
        y: MOUSE_Y.load(Ordering::Relaxed),
        buttons: BUTTONS.load(Ordering::Relaxed),
    }
}

pub fn packet_count() -> u64 {
    PACKET_COUNT.load(Ordering::Relaxed)
}

pub fn set_speed(level: u8) {
    let num = match level {
        1 => 1,
        3 => 3,
        _ => 2,
    };
    SPEED_NUM.store(num, Ordering::Relaxed);
}

pub fn set_bounds(width: usize, height: usize) {
    let mx = width.saturating_sub(1) as i32;
    let my = height.saturating_sub(1) as i32;
    MAX_X.store(mx, Ordering::Relaxed);
    MAX_Y.store(my, Ordering::Relaxed);
    MOUSE_X.store(mx / 2, Ordering::Relaxed);
    MOUSE_Y.store(my / 2, Ordering::Relaxed);
}

fn wait_write() -> bool {
    for _ in 0..100_000 {
        if unsafe { inb(PS2_STATUS) } & 0x02 == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn wait_read() -> bool {
    for _ in 0..100_000 {
        if unsafe { inb(PS2_STATUS) } & 0x01 != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn write_mouse(byte: u8) {
    if wait_write() {
        unsafe { outb(PS2_CMD, 0xD4) };
    }
    if wait_write() {
        unsafe { outb(PS2_DATA, byte) };
    }
}

fn read_data_timeout() -> Option<u8> {
    if wait_read() {
        Some(unsafe { inb(PS2_DATA) })
    } else {
        None
    }
}

pub fn init(screen_width: usize, screen_height: usize) {
    set_bounds(screen_width, screen_height);

    // Enable auxiliary PS/2 port (mouse)
    if wait_write() {
        unsafe { outb(PS2_CMD, 0xA8) };
    }

    // Enable IRQ12 (bit 1) and clear mouse clock disable (bit 5) in controller config
    if wait_write() {
        unsafe { outb(PS2_CMD, 0x20) };
        if let Some(mut cfg) = read_data_timeout() {
            cfg |= 0x02; // Enable IRQ12
            cfg &= !0x20; // Enable mouse clock
            if wait_write() {
                unsafe { outb(PS2_CMD, 0x60) };
                if wait_write() {
                    unsafe { outb(PS2_DATA, cfg) };
                }
            }
        }
    }

    // Set default mouse settings (0xF6)
    write_mouse(0xF6);
    let _ = read_data_timeout(); // ACK

    // Enable packet streaming (0xF4)
    write_mouse(0xF4);
    let _ = read_data_timeout(); // ACK

    // Drain any leftover bytes
    for _ in 0..16 {
        if unsafe { inb(PS2_STATUS) } & 0x01 != 0 {
            let _ = unsafe { inb(PS2_DATA) };
        } else {
            break;
        }
    }

    CYCLE.store(0, Ordering::Relaxed);
}

/// Called from IRQ12 handler.
pub fn handle_irq() {
    let status = unsafe { inb(PS2_STATUS) };
    if (status & 0x01) == 0 {
        return;
    }
    let byte = unsafe { inb(PS2_DATA) };
    // Ignore if this byte wasn't from the auxiliary (mouse) port.
    if (status & 0x20) == 0 {
        return;
    }

    let cycle = CYCLE.load(Ordering::Relaxed);
    match cycle {
        0 => {
            // Bit 3 must always be 1 in a valid first byte of a PS/2 mouse packet.
            if (byte & 0x08) != 0 {
                unsafe { PACKET[0] = byte };
                CYCLE.store(1, Ordering::Relaxed);
            }
        }
        1 => {
            unsafe { PACKET[1] = byte };
            CYCLE.store(2, Ordering::Relaxed);
        }
        _ => {
            unsafe { PACKET[2] = byte };
            CYCLE.store(0, Ordering::Relaxed);

            let (flags, dx_raw, dy_raw) = unsafe { (PACKET[0], PACKET[1], PACKET[2]) };
            // Ignore packets with X or Y overflow flags set.
            if (flags & 0xC0) != 0 {
                return;
            }

            let dx = if (flags & 0x10) != 0 {
                (dx_raw as i32) - 256
            } else {
                dx_raw as i32
            };
            let dy = if (flags & 0x20) != 0 {
                (dy_raw as i32) - 256
            } else {
                dy_raw as i32
            };

            let max_x = MAX_X.load(Ordering::Relaxed);
            let max_y = MAX_Y.load(Ordering::Relaxed);
            let spd = SPEED_NUM.load(Ordering::Relaxed);
            let sdx = (dx * spd + if dx >= 0 { 1 } else { -1 }) / 2;
            let sdy = (dy * spd + if dy >= 0 { 1 } else { -1 }) / 2;
            let new_x = (MOUSE_X.load(Ordering::Relaxed) + sdx).clamp(0, max_x);
            // PS/2 Y axis is upward-positive; screen Y is downward-positive.
            let new_y = (MOUSE_Y.load(Ordering::Relaxed) - sdy).clamp(0, max_y);

            MOUSE_X.store(new_x, Ordering::Relaxed);
            MOUSE_Y.store(new_y, Ordering::Relaxed);
            BUTTONS.store(flags & 0x07, Ordering::Relaxed);
            PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }
}
