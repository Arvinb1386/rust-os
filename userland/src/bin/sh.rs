#![no_std]
#![no_main]

use user::*;

const MAX_LINE: usize = 512;
const MAX_TOKENS: usize = 16;

/// Rust OS shell.
///
/// Usage:
///   sh                interactive line-by-line prompt (stdin = COM1)
///   sh -c "<script>"  run commands separated by \`;\` or newlines, then exit
///
/// Builtins: echo, pid, help, exit [code], exec <program> [args...].
/// Any other command is resolved to \`/bin/<cmd>\` (or used as-is when it starts
/// with \`/\`), spawned as a child and waited for. A faulting or failing child is
/// reported and the shell keeps going.

#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    let a1 = unsafe { arg(argc, argv, 1) };
    if a1 == "-c" {
        let script = unsafe { arg(argc, argv, 2) };
        if argc < 3 {
            eprint("sh: -c requires a script argument\n");
            return 2;
        }
        run_script(script);
        return 0;
    }
    if a1 == "-h" || a1 == "--help" {
        print_help();
        return 0;
    }
    run_interactive();
}

fn print_help() {
    print("Rust OS shell\n");
    print("  builtins: echo, pid, help, exit [code], exec <program> [args...]\n");
    print("  commands are loaded from /bin (or from an absolute path when they start with /)\n");
    print("  /bin/sh, /bin/hello, /bin/echo, /bin/cat, /bin/ls, /bin/crash\n");
}

/// Splits \`script\` on \`;\` and newlines and runs every command in order.
fn run_script(script: &str) {
    let bytes = script.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    loop {
        let at_end = i == bytes.len();
        let sep = at_end || bytes[i] == b';' || bytes[i] == b'\n' || bytes[i] == b'\r';
        if sep {
            if let Some(code) = run_line(&script[start..i]) {
                exit(code);
            }
            start = i + 1;
        }
        if at_end {
            break;
        }
        i += 1;
    }
}

/// Interactive prompt: reads bytes from stdin (fd 0, COM1) with a \`yield\` while the
/// input buffer is empty, echoes typed characters and executes each line on Enter.
fn run_interactive() -> ! {
    print("Rust OS shell (type 'help' for commands)\n");
    let mut line = [0u8; MAX_LINE];
    let mut len = 0usize;
    loop {
        print("rust-os> ");
        loop {
            let mut ch = [0u8; 1];
            let n = read(0, &mut ch);
            if n <= 0 {
                yield_now();
                continue;
            }
            let b = ch[0];
            if b == b'\r' || b == b'\n' {
                print("\n");
                break;
            }
            if b == 0x7F || b == 0x08 {
                if len > 0 {
                    len -= 1;
                    print("\x08 \x08");
                }
                continue;
            }
            if (0x20..0x7F).contains(&b) && len < MAX_LINE - 1 {
                line[len] = b;
                len += 1;
                write_all(1, &[b]);
            }
        }
        let text = match core::str::from_utf8(&line[..len]) {
            Ok(s) => s,
            Err(_) => "",
        };
        if let Some(code) = run_line(text) {
            exit(code);
        }
        len = 0;
    }
}

fn resolve<'a>(cmd: &'a str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
    if cmd.starts_with('/') {
        if cmd.len() > 255 {
            return None;
        }
        return Some(cmd);
    }
    let prefix = b"/bin/";
    let cb = cmd.as_bytes();
    if prefix.len() + cb.len() > 255 {
        return None;
    }
    buf[..prefix.len()].copy_from_slice(prefix);
    buf[prefix.len()..prefix.len() + cb.len()].copy_from_slice(cb);
    core::str::from_utf8(&buf[..prefix.len() + cb.len()]).ok()
}

/// Runs one command line. Returns \`Some(code)\` only for the \`exit\` builtin.
fn run_line(line: &str) -> Option<i64> {
    let mut tokens: [&str; MAX_TOKENS] = [""; MAX_TOKENS];
    let mut ntok = 0usize;
    for tok in line.split_whitespace() {
        if ntok < MAX_TOKENS {
            tokens[ntok] = tok;
            ntok += 1;
        }
    }
    if ntok == 0 {
        return None;
    }
    match tokens[0] {
        "echo" => {
            let mut i = 1;
            while i < ntok {
                if i > 1 {
                    print(" ");
                }
                print(tokens[i]);
                i += 1;
            }
            print("\n");
            None
        }
        "help" => {
            print_help();
            None
        }
        "pid" => {
            fprint(1, format_args!("{}\n", getpid()));
            None
        }
        "exit" => {
            let code = if ntok > 1 {
                tokens[1].parse::<i64>().unwrap_or(0)
            } else {
                0
            };
            Some(code)
        }
        "exec" => {
            if ntok < 2 {
                eprint("[sh] exec: missing program\n");
                return None;
            }
            let mut buf = [0u8; 256];
            let Some(path) = resolve(tokens[1], &mut buf) else {
                fprint(2, format_args!("[sh] exec: {}: bad path\n", tokens[1]));
                return None;
            };
            let r = exec(path, &tokens[1..ntok]);
            // Only reached when exec failed; the shell stays alive.
            fprint(2, format_args!("[sh] exec: {}: cannot load ({})\n", tokens[1], r));
            None
        }
        cmd => {
            run_external(cmd, &tokens[..ntok]);
            None
        }
    }
}

fn run_external(cmd: &str, args: &[&str]) {
    let mut buf = [0u8; 256];
    let Some(path) = resolve(cmd, &mut buf) else {
        fprint(2, format_args!("[sh] {}: bad path\n", cmd));
        return;
    };
    let pid = spawn(path, args);
    if pid == ERR {
        fprint(2, format_args!("[sh] {}: not found or cannot load\n", cmd));
        return;
    }
    let status = wait(pid);
    if status == ERR {
        fprint(2, format_args!("[sh] {}: wait failed\n", cmd));
    } else if status & WAIT_FAULT_BIT != 0 {
        fprint(2, format_args!("[sh] {}: FAULT vector={}\n", cmd, status & !WAIT_FAULT_BIT));
    } else if status != 0 {
        fprint(2, format_args!("[sh] {}: exit {}\n", cmd, status));
    }
}
