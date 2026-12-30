#![no_std]
#![no_main]

use user::*;

/// Idle daemon used as the built-in default service: stays alive and yields.
#[unsafe(no_mangle)]
pub extern "C" fn user_main(_argc: i64, _argv: *const *const u8) -> i64 {
    loop {
        yield_now();
    }
}
