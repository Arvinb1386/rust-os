#![no_std]
#![no_main]

use user::*;

#[unsafe(no_mangle)]
pub extern "C" fn user_main(_argc: i64, _argv: *const *const u8) -> i64 {
    print("Hello from Rust userland! ");
    fprint(1, format_args!("pid={} ticks={}\n", getpid(), getticks()));
    0
}
