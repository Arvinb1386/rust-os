//! Legacy 8259 Programmable Interrupt Controller (PIC) setup and remapping.
//!
//! Remaps IRQ0..=IRQ7 to vectors 32..=39 and IRQ8..=IRQ15 to vectors 40..=47
//! so hardware IRQs do not collide with CPU exceptions (vectors 0..=31).

use crate::io::{inb, io_wait, outb};

const PIC1_CMD: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_CMD: u16 = 0xA0;
const PIC2_DATA: u16 = 0xA1;

const ICW1_INIT: u8 = 0x10;
const ICW1_ICW4: u8 = 0x01;
const ICW4_8086: u8 = 0x01;
const PIC_EOI: u8 = 0x20;

pub const PIC1_OFFSET: u8 = 32;
pub const PIC2_OFFSET: u8 = 40;

pub const IRQ_TIMER: u8 = PIC1_OFFSET;
pub const IRQ_KEYBOARD: u8 = PIC1_OFFSET + 1;
pub const IRQ_MOUSE: u8 = PIC2_OFFSET + 4; // Vector 44

pub fn init() {
    unsafe {
        // Start initialization sequence (cascade mode)
        outb(PIC1_CMD, ICW1_INIT | ICW1_ICW4);
        io_wait();
        outb(PIC2_CMD, ICW1_INIT | ICW1_ICW4);
        io_wait();

        // Set vector offsets
        outb(PIC1_DATA, PIC1_OFFSET);
        io_wait();
        outb(PIC2_DATA, PIC2_OFFSET);
        io_wait();

        // Tell Master PIC there is a Slave PIC at IRQ2 (0000 0100)
        outb(PIC1_DATA, 4);
        io_wait();
        // Tell Slave PIC its cascade identity (0000 0010)
        outb(PIC2_DATA, 2);
        io_wait();

        // Set 8086/88 mode
        outb(PIC1_DATA, ICW4_8086);
        io_wait();
        outb(PIC2_DATA, ICW4_8086);
        io_wait();

        // Unmask IRQ0 (timer), IRQ1 (keyboard), IRQ2 (cascade to slave PIC).
        outb(PIC1_DATA, 0b1111_1000);
        io_wait();
        // Unmask IRQ12 (PS/2 mouse, bit 4 on slave PIC).
        outb(PIC2_DATA, 0b1110_1111);
        io_wait();

        // Drain any stale keyboard mask read just to be neat on older controllers
        let _ = inb(PIC1_DATA);
    }
}

#[inline]
pub fn send_eoi(vector: u8) {
    unsafe {
        if vector >= PIC2_OFFSET {
            outb(PIC2_CMD, PIC_EOI);
        }
        outb(PIC1_CMD, PIC_EOI);
    }
}

/// Configures the PIT (channel 0) to generate IRQ0 at roughly `hz` Hz.
pub fn init_pit(hz: u32) {
    let divisor: u16 = (1_193_182 / hz.max(19)).clamp(1, u16::MAX as u32) as u16;
    unsafe {
        // Channel 0, lobyte/hibyte, rate generator (mode 2)
        outb(0x43, 0x36);
        outb(0x40, (divisor & 0xFF) as u8);
        outb(0x40, ((divisor >> 8) & 0xFF) as u8);
    }
}
