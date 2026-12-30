#![no_std]
#![no_main]

use user::*;

/// Copies the contents of one boot-volume file to another (create/truncate/write).
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    if argc < 3 {
        eprint("cp: missing file operand\n");
        return 1;
    }
    let src = unsafe { arg(argc, argv, 1) };
    let dst = unsafe { arg(argc, argv, 2) };
    let data = match read_file(src) {
        Ok(d) => d,
        Err(_) => {
            fprint(2, format_args!("cp: {}: cannot read\n", src));
            return 1;
        }
    };
    match write_file(dst, &data) {
        Ok(()) => 0,
        Err(_) => {
            fprint(2, format_args!("cp: {}: cannot write\n", dst));
            1
        }
    }
}
