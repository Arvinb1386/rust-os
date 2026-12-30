#![no_std]
#![no_main]

use user::*;

/// Creates empty files (or truncates existing ones): open with create + truncate.
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    if argc < 2 {
        eprint("touch: missing file operand\n");
        return 1;
    }
    let mut status = 0i64;
    let mut i = 1;
    while i < argc {
        let path = unsafe { arg(argc, argv, i) };
        if create_file(path).and_then(|fd| if close(fd) < 0 { Err(SysError) } else { Ok(()) }).is_err() {
            fprint(2, format_args!("touch: {}: cannot create\n", path));
            status = 1;
        }
        i += 1;
    }
    status
}
