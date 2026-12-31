#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use user::*;

/// Plays a tone on the PC speaker / AC'97 audio device.
/// Usage: `beep [freq_hz] [duration_ms]` (defaults: 440 Hz, 200 ms)
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let freq = if argc > 1 {
        match unsafe { arg(argc, argv, 1) }.parse::<u32>() {
            Ok(f) if (20..=20_000).contains(&f) => f,
            _ => {
                eprint("usage: beep [freq_hz 20..20000] [duration_ms]\n");
                return 1;
            }
        }
    } else {
        440
    };
    let ms = if argc > 2 {
        match unsafe { arg(argc, argv, 2) }.parse::<u32>() {
            Ok(ms) if (1..=5000).contains(&ms) => ms,
            _ => {
                eprint("usage: beep [freq_hz 20..20000] [duration_ms]\n");
                return 1;
            }
        }
    } else {
        200
    };
    match play_tone(freq, ms) {
        Ok(()) => {
            fprint(1, format_args!("beep: {} Hz for {} ms\n", freq, ms));
            0
        }
        Err(_) => {
            eprint("beep: AC'97 audio device not available\n");
            1
        }
    }
}
