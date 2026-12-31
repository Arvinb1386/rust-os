#![no_std]
#![no_main]

extern crate alloc;

use user::*;

/// Encrypted vault tool for Rust OS (`/vault.dat` on the boot FAT32 volume).
///
/// Usage:
///   vault init <passphrase> [iterations]   create the encrypted vault
///   vault unlock <passphrase>              derive the key and open the vault
///   vault lock                             wipe the key and lock the vault
///   vault put <name> <value>               store a text entry
///   vault get <name>                       print an entry
///   vault list                             list entries (name and size)
///   vault delete <name>                    remove an entry
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let a = |i: i64| -> &'static str { if i < argc { unsafe { arg(argc, argv, i) } } else { "" } };
    if argc < 2 {
        usage();
        return 2;
    }
    match a(1) {
        "init" => {
            if argc < 3 {
                usage();
                return 2;
            }
            let iterations = if argc > 3 {
                match parse_u64(a(3)) {
                    Some(n) if n > 0 && n <= u32::MAX as u64 => n as u32,
                    _ => {
                        eprint("vault: iterations must be a positive number\n");
                        return 2;
                    }
                }
            } else {
                VAULT_DEFAULT_ITERATIONS
            };
            match vault_create(a(2), iterations) {
                Ok(()) => {
                    fprint(1, format_args!("vault: created /vault.dat (pbkdf2-hmac-sha256 iters={})\n", iterations));
                    0
                }
                Err(e) => {
                    fail("init", e);
                    1
                }
            }
        }
        "unlock" => {
            if argc < 3 {
                usage();
                return 2;
            }
            match vault_unlock(a(2)) {
                Ok(()) => {
                    print("vault: unlocked\n");
                    0
                }
                Err(e) => {
                    fail("unlock", e);
                    1
                }
            }
        }
        "lock" => match vault_lock() {
            Ok(()) => {
                print("vault: locked\n");
                0
            }
            Err(e) => {
                fail("lock", e);
                1
            }
        },
        "put" => {
            if argc < 4 {
                usage();
                return 2;
            }
            match vault_write(a(2), a(3).as_bytes()) {
                Ok(()) => {
                    fprint(1, format_args!("vault: wrote {}\n", a(2)));
                    0
                }
                Err(e) => {
                    fail("put", e);
                    1
                }
            }
        }
        "get" => {
            if argc < 3 {
                usage();
                return 2;
            }
            match vault_read(a(2)) {
                Ok(data) => {
                    write_all(1, &data);
                    if data.last() != Some(&b'\n') {
                        print("\n");
                    }
                    0
                }
                Err(e) => {
                    fail("get", e);
                    1
                }
            }
        }
        "list" | "ls" => match vault_list() {
            Ok(text) => {
                print(&text);
                0
            }
            Err(e) => {
                fail("list", e);
                1
            }
        },
        "delete" | "rm" => {
            if argc < 3 {
                usage();
                return 2;
            }
            match vault_delete(a(2)) {
                Ok(()) => {
                    fprint(1, format_args!("vault: deleted {}\n", a(2)));
                    0
                }
                Err(e) => {
                    fail("delete", e);
                    1
                }
            }
        }
        "help" | "-h" | "--help" => {
            usage();
            0
        }
        other => {
            fprint(2, format_args!("vault: unknown subcommand '{}'\n", other));
            usage();
            2
        }
    }
}

fn fail(op: &str, code: u64) {
    if code == ERR_CAP_DENIED {
        fprint(2, format_args!("vault: {}: denied (missing vault capability)\n", op));
    } else if code == ERR_VAULT_AUTH {
        fprint(2, format_args!("vault: {}: wrong passphrase or tampered vault\n", op));
    } else if code == ERR_VAULT_STATE {
        fprint(2, format_args!("vault: {}: invalid vault state (locked or already exists)\n", op));
    } else if code == ERR_VAULT_TOO_SMALL {
        fprint(2, format_args!("vault: {}: entry too large for buffer\n", op));
    } else {
        fprint(2, format_args!("vault: {}: failed\n", op));
    }
}

fn usage() {
    eprint(
        "usage: vault init <passphrase> [iterations]\n\
         \x20      vault unlock <passphrase>\n\
         \x20      vault lock\n\
         \x20      vault put <name> <value>\n\
         \x20      vault get <name>\n\
         \x20      vault list\n\
         \x20      vault delete <name>\n",
    );
}
