#![no_std]
#![no_main]

use user::*;

/// Removes files from the boot volume (unlink syscall). Supports multiple operands
/// and -f to ignore missing files; directories cannot be removed (no rmdir syscall).
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let mut force = false;
    let mut operands = 0usize;
    let mut status = 0i64;
    let mut i = 1;
    while i < argc {
        let a = unsafe { arg(argc, argv, i) };
        if a == "-f" {
            force = true;
            i += 1;
            continue;
        }
        operands += 1;
        if delete_file(a).is_err() && !force {
            fprint(2, format_args!("rm: {}: cannot remove\n", a));
            status = 1;
        }
        i += 1;
    }
    if operands == 0 {
        eprint("rm: missing operand\n");
        return 1;
    }
    status
}
