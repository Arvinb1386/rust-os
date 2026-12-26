//! CMOS Real-Time Clock (RTC) reader returning UTC Unix timestamps for TLS X.509 validation.

use crate::io::{inb, outb};

const CMOS_ADDR: u16 = 0x70;
const CMOS_DATA: u16 = 0x71;

fn read_cmos(reg: u8) -> u8 {
    unsafe {
        // Keep NMI enabled (bit 7 = 0)
        outb(CMOS_ADDR, reg & 0x7F);
        inb(CMOS_DATA)
    }
}

fn is_updating() -> bool {
    (read_cmos(0x0A) & 0x80) != 0
}

fn bcd_to_bin(val: u8) -> u8 {
    (val & 0x0F) + ((val >> 4) * 10)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    pub year: u32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

pub fn read_datetime() -> DateTime {
    for _ in 0..10_000 {
        if !is_updating() {
            break;
        }
        core::hint::spin_loop();
    }

    let mut sec = read_cmos(0x00);
    let mut min = read_cmos(0x02);
    let mut hour = read_cmos(0x04);
    let mut day = read_cmos(0x07);
    let mut month = read_cmos(0x08);
    let mut year = read_cmos(0x09);
    let mut century = read_cmos(0x32);
    let reg_b = read_cmos(0x0B);

    // Re-read once to avoid torn reads across a second boundary.
    loop {
        if is_updating() {
            continue;
        }
        let s2 = read_cmos(0x00);
        let m2 = read_cmos(0x02);
        let h2 = read_cmos(0x04);
        let d2 = read_cmos(0x07);
        let mo2 = read_cmos(0x08);
        let y2 = read_cmos(0x09);
        let c2 = read_cmos(0x32);
        if (s2, m2, h2, d2, mo2, y2, c2) == (sec, min, hour, day, month, year, century) {
            break;
        }
        sec = s2;
        min = m2;
        hour = h2;
        day = d2;
        month = mo2;
        year = y2;
        century = c2;
    }

    let is_pm = (hour & 0x80) != 0;
    let is_bcd = (reg_b & 0x04) == 0;
    let is_24h = (reg_b & 0x02) != 0;

    if is_bcd {
        sec = bcd_to_bin(sec);
        min = bcd_to_bin(min);
        hour = bcd_to_bin(hour & 0x7F);
        day = bcd_to_bin(day);
        month = bcd_to_bin(month);
        year = bcd_to_bin(year);
        century = bcd_to_bin(century);
    } else {
        hour &= 0x7F;
    }

    if !is_24h {
        if is_pm && hour < 12 {
            hour += 12;
        } else if !is_pm && hour == 12 {
            hour = 0;
        }
    }

    let full_year = if (19..=21).contains(&century) {
        (century as u32) * 100 + (year as u32)
    } else {
        2000 + (year as u32)
    };

    DateTime {
        year: full_year,
        month: month.clamp(1, 12),
        day: day.clamp(1, 31),
        hour: hour.min(23),
        minute: min.min(59),
        second: sec.min(59),
    }
}

fn is_leap(y: u32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

/// Converts a UTC DateTime into seconds since the Unix epoch (1970-01-01T00:00:00Z).
pub fn unix_timestamp() -> u64 {
    let dt = read_datetime();
    let y = dt.year.max(2024);
    let mut days: u64 = 0;
    for yr in 1970..y {
        days += if is_leap(yr) { 366 } else { 365 };
    }
    const MONTH_DAYS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 1..dt.month {
        days += MONTH_DAYS[(m - 1) as usize] as u64;
        if m == 2 && is_leap(y) {
            days += 1;
        }
    }
    days += dt.day.saturating_sub(1) as u64;
    days * 86_400 + (dt.hour as u64) * 3_600 + (dt.minute as u64) * 60 + (dt.second as u64)
}
