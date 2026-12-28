#![no_std]
#![no_main]

use user::*;

/// Copies files from the boot volume to stdout. Reports every failure and keeps
/// going with the remaining files; exits 1 if any file could not be opened.
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    if argc < 2 {
        eprint("cat: missing file operand\n");
        return 1;
    }
    let mut status = 0i64;
    let mut i = 1;
    while i < argc {
        let path = unsafe { arg(argc, argv, i) };
        let fd = open(path);
        if fd < 0 {
            fprint(2, format_args!("cat: {}: cannot open\n", path));
            status = 1;
            i += 1;
            continue;
        }
        let mut buf = [0u8; 512];
        loop {
            let n = read(fd as u64, &mut buf);
            if n < 0 {
                fprint(2, format_args!("cat: {}: read error\n", path));
                status = 1;
                break;
            }
            if n == 0 {
                break;
            }
            write_all(1, &buf[..n as usize]);
        }
        close(fd as u64);
        i += 1;
    }
    status
}
