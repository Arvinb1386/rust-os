#![no_std]
#![no_main]

use user::*;

/// Prints its arguments separated by single spaces followed by a newline.
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let n = if argc < 0 { 0 } else { argc };
    let mut i = 1;
    while i < n {
        if i > 1 {
            print(" ");
        }
        print(unsafe { arg(argc, argv, i) });
        i += 1;
    }
    print("\n");
    0
}
