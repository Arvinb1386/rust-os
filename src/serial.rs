//! Simple COM1 (0x3F8) serial port driver for early kernel logging, QEMU output and
//! serial input (the interactive ring-3 shell reads stdin from here).

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::io::{inb, outb};

const COM1: u16 = 0x3F8;
const RX_CAP: usize = 256;

struct RxRing {
    buf: UnsafeCell<[u8; RX_CAP]>,
}

// Single CPU: produced/consumed with interrupts disabled (timer IRQ / syscall entry).
unsafe impl Sync for RxRing {}

static RX: RxRing = RxRing {
    buf: UnsafeCell::new([0; RX_CAP]),
};
static RX_HEAD: AtomicUsize = AtomicUsize::new(0);
static RX_TAIL: AtomicUsize = AtomicUsize::new(0);

pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00); // Disable interrupts
        outb(COM1 + 3, 0x80); // Enable DLAB (set baud rate divisor)
        outb(COM1 + 0, 0x01); // 115200 baud (low byte)
        outb(COM1 + 1, 0x00); // 115200 baud (high byte)
        outb(COM1 + 3, 0x03); // 8 bits, no parity, one stop bit
        outb(COM1 + 2, 0xC7); // Enable FIFO, clear them, 14-byte threshold
        outb(COM1 + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

pub fn write_byte(byte: u8) {
    unsafe {
        while (inb(COM1 + 5) & 0x20) == 0 {}
        outb(COM1, byte);
    }
}

/// Drains the COM1 receive FIFO into the kernel ring buffer. Called from the timer IRQ
/// (and from `read` on stdin), so it never blocks and never touches a lock.
pub fn poll_rx() {
    unsafe {
        while (inb(COM1 + 5) & 0x01) != 0 {
            let byte = inb(COM1);
            let head = RX_HEAD.load(Ordering::Relaxed);
            let tail = RX_TAIL.load(Ordering::Acquire);
            if head.wrapping_sub(tail) < RX_CAP {
                (*RX.buf.get())[head & (RX_CAP - 1)] = byte;
                RX_HEAD.store(head.wrapping_add(1), Ordering::Release);
            }
        }
    }
}

/// Reads up to `dst.len()` buffered input bytes without blocking (returns 0 when no
/// input is available).
pub fn read_input(dst: &mut [u8]) -> usize {
    poll_rx();
    let mut n = 0usize;
    while n < dst.len() {
        let tail = RX_TAIL.load(Ordering::Relaxed);
        let head = RX_HEAD.load(Ordering::Acquire);
        if tail == head {
            break;
        }
        dst[n] = unsafe { (*RX.buf.get())[tail & (RX_CAP - 1)] };
        RX_TAIL.store(tail.wrapping_add(1), Ordering::Release);
        n += 1;
    }
    n
}

pub struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if byte == b'\n' {
                write_byte(b'\r');
            }
            write_byte(byte);
        }
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    let _ = SerialWriter.write_fmt(args);
}
