#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use user::*;

/// Registry editor for the Rust OS kernel registry.
///
/// Usage:
///   reg get <key> [value]
///   reg set <key> <value> <data> [sz|dword|bin]
///   reg list [key]
///   reg delete <key> <value>
///   reg delkey <key>
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let a = |i: i64| unsafe { arg(argc, argv, i) };
    if argc < 2 {
        usage();
        return 1;
    }
    match a(1) {
        "get" => {
            if argc < 3 {
                usage();
                return 1;
            }
            let key = a(2);
            let value = if argc > 3 { a(3) } else { "" };
            match reg_get(key, value) {
                Ok(text) => {
                    print(&text);
                    print("\n");
                    0
                }
                Err(_) => {
                    eprint("reg: value not found\n");
                    1
                }
            }
        }
        "set" => {
            if argc < 5 {
                usage();
                return 1;
            }
            let key = a(2);
            let value = a(3);
            let data = a(4);
            let ty = if argc > 5 { a(5) } else { "sz" };
            let res = match ty {
                "sz" => reg_set(key, value, REG_SZ, data.as_bytes()),
                "dword" => match data.parse::<u32>() {
                    Ok(n) => reg_set(key, value, REG_DWORD, &n.to_le_bytes()),
                    Err(_) => {
                        eprint("reg: dword must be a number\n");
                        return 1;
                    }
                },
                "bin" => match hex_decode(data) {
                    Some(bytes) => reg_set(key, value, REG_BINARY, &bytes),
                    None => {
                        eprint("reg: bin data must be hex\n");
                        return 1;
                    }
                },
                _ => {
                    eprint("reg: type must be sz, dword or bin\n");
                    return 1;
                }
            };
            match res {
                Ok(()) => {
                    fprint(1, format_args!("reg: set {}\\{}\n", key, value));
                    0
                }
                Err(_) => {
                    eprint("reg: set failed\n");
                    1
                }
            }
        }
        "list" | "ls" => {
            let key = if argc > 2 { a(2) } else { "HKLM\\SOFTWARE\\RustOS" };
            match reg_list(key) {
                Ok(text) => {
                    print(&text);
                    0
                }
                Err(_) => {
                    eprint("reg: key not found\n");
                    1
                }
            }
        }
        "delete" | "del" => {
            if argc < 4 {
                usage();
                return 1;
            }
            match reg_delete_value(a(2), a(3)) {
                Ok(()) => {
                    fprint(1, format_args!("reg: deleted {}\\{}\n", a(2), a(3)));
                    0
                }
                Err(_) => {
                    eprint("reg: value not found\n");
                    1
                }
            }
        }
        "delkey" => {
            if argc < 3 {
                usage();
                return 1;
            }
            match reg_delete_key(a(2)) {
                Ok(()) => {
                    fprint(1, format_args!("reg: deleted key {}\n", a(2)));
                    0
                }
                Err(_) => {
                    eprint("reg: key not found or not empty\n");
                    1
                }
            }
        }
        _ => {
            usage();
            1
        }
    }
}

fn usage() {
    eprint("usage: reg get <key> [value]\n");
    eprint("       reg set <key> <value> <data> [sz|dword|bin]\n");
    eprint("       reg list [key]\n");
    eprint("       reg delete <key> <value>\n");
    eprint("       reg delkey <key>\n");
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}
