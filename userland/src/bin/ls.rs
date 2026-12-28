#![no_std]
#![no_main]

use user::*;

/// Lists directories of the boot volume (one entry per line; directories end with
/// \`/\`). With no argument it lists \`/\`.
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let mut status = 0i64;
    let mut buf = [0u8; 2048];
    if argc < 2 {
        if list_one("/", &mut buf) < 0 {
            status = 1;
        }
        return status;
    }
    let mut i = 1;
    while i < argc {
        let path = unsafe { arg(argc, argv, i) };
        if list_one(path, &mut buf) < 0 {
            status = 1;
        }
        i += 1;
    }
    status
}

fn list_one(path: &str, buf: &mut [u8; 2048]) -> i64 {
    let n = readdir(path, buf);
    if n < 0 {
        fprint(2, format_args!("ls: {}: cannot list directory\n", path));
        return -1;
    }
    write_all(1, &buf[..n as usize]);
    0
}
