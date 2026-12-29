//! Simple COM1 (0x3F8) serial port driver for early kernel logging, QEMU output and
//! serial input (the interactive ring-3 shell reads stdin from here).

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::io::{inb, outb};

const COM1: u16 = 0x3F8;
const RX_CAP: usize = 256;
const TX_CAP: usize = 4096;
const MAX_POLL_BYTES: usize = 64;

struct RxRing {
    buf: UnsafeCell<[u8; RX_CAP]>,
}

struct TxRing {
    buf: UnsafeCell<[u8; TX_CAP]>,
}

// Single CPU: produced/consumed with interrupts disabled (timer IRQ / syscall entry).
unsafe impl Sync for RxRing {}
unsafe impl Sync for TxRing {}

static COM1_PRESENT: AtomicBool = AtomicBool::new(false);
static RX: RxRing = RxRing {
    buf: UnsafeCell::new([0; RX_CAP]),
};
static RX_HEAD: AtomicUsize = AtomicUsize::new(0);
static RX_TAIL: AtomicUsize = AtomicUsize::new(0);

static TX: TxRing = TxRing {
    buf: UnsafeCell::new([0; TX_CAP]),
};
static TX_HEAD: AtomicUsize = AtomicUsize::new(0);
static TX_TAIL: AtomicUsize = AtomicUsize::new(0);

pub fn init() {
    unsafe {
        // Floating I/O bus (e.g. VirtualBox with Serial Ports disabled) reads 0xFF.
        if inb(COM1 + 5) == 0xFF {
            COM1_PRESENT.store(false, Ordering::Release);
            return;
        }
        outb(COM1 + 1, 0x00); // Disable interrupts
        outb(COM1 + 3, 0x80); // Enable DLAB (set baud rate divisor)
        outb(COM1 + 0, 0x01); // 115200 baud (low byte)
        outb(COM1 + 1, 0x00); // 115200 baud (high byte)
        outb(COM1 + 3, 0x03); // 8 bits, no parity, one stop bit
        outb(COM1 + 2, 0xC7); // Enable FIFO, clear them, 14-byte threshold
        outb(COM1 + 4, 0x1E); // Loopback mode to verify a real 16550 UART is present
        outb(COM1 + 0, 0xAE);
        if inb(COM1 + 0) != 0xAE {
            COM1_PRESENT.store(false, Ordering::Release);
            return;
        }
        outb(COM1 + 4, 0x0B); // Normal operation: IRQs enabled, RTS/DSR set
        COM1_PRESENT.store(true, Ordering::Release);
    }
}

pub fn write_byte(byte: u8) {
    if !COM1_PRESENT.load(Ordering::Acquire) {
        return;
    }
    unsafe {
        for _ in 0..100_000 {
            let lsr = inb(COM1 + 5);
            if lsr == 0xFF {
                return;
            }
            if (lsr & 0x20) != 0 {
                outb(COM1, byte);
                return;
            }
            core::hint::spin_loop();
        }
    }
}

/// Drains the COM1 receive FIFO into the kernel ring buffer. Called from the timer IRQ
/// (and from `read` on stdin), so it never blocks and never touches a lock.
pub fn poll_rx() {
    if !COM1_PRESENT.load(Ordering::Acquire) {
        return;
    }
    unsafe {
        for _ in 0..MAX_POLL_BYTES {
            let lsr = inb(COM1 + 5);
            if lsr == 0xFF || (lsr & 0x01) == 0 {
                break;
            }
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

/// Pushes input bytes into the shared stdin ring (used by a future GUI Terminal
/// alongside COM1). Drops bytes silently when the ring is full.
#[allow(dead_code)]
pub fn push_input(bytes: &[u8]) {
    for &byte in bytes {
        let head = RX_HEAD.load(Ordering::Relaxed);
        let tail = RX_TAIL.load(Ordering::Acquire);
        if head.wrapping_sub(tail) < RX_CAP {
            unsafe { (*RX.buf.get())[head & (RX_CAP - 1)] = byte };
            RX_HEAD.store(head.wrapping_add(1), Ordering::Release);
        }
    }
}

/// Appends console stdout/stderr bytes to the internal ring buffer for GUI Terminal
/// consumers. Overwrites nothing when full.
pub fn push_output(bytes: &[u8]) {
    for &byte in bytes {
        let head = TX_HEAD.load(Ordering::Relaxed);
        let tail = TX_TAIL.load(Ordering::Acquire);
        if head.wrapping_sub(tail) < TX_CAP {
            unsafe { (*TX.buf.get())[head & (TX_CAP - 1)] = byte };
            TX_HEAD.store(head.wrapping_add(1), Ordering::Release);
        }
    }
}

/// Drains buffered console stdout/stderr bytes into `dst` without blocking.
#[allow(dead_code)]
pub fn read_output(dst: &mut [u8]) -> usize {
    let mut n = 0usize;
    while n < dst.len() {
        let tail = TX_TAIL.load(Ordering::Relaxed);
        let head = TX_HEAD.load(Ordering::Acquire);
        if tail == head {
            break;
        }
        dst[n] = unsafe { (*TX.buf.get())[tail & (TX_CAP - 1)] };
        TX_TAIL.store(tail.wrapping_add(1), Ordering::Release);
        n += 1;
    }
    n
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
