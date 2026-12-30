#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use user::*;

const MAX_LINE: usize = 512;

/// Rust OS shell.
///
/// Usage:
///   sh                interactive line-by-line prompt (stdin = COM1)
///   sh -c "<script>"  run commands separated by `;` or newlines, then exit
///
/// Builtins: echo, pid, help, exit [code], exec <program> [args...].
/// Any other command is resolved to `/bin/<cmd>` (or used as-is when it starts
/// with `/`), spawned as a child and waited for. A faulting or failing child is
/// reported and the shell keeps going.
///
/// Words may be quoted with `'...'` (literal) or `"..."` (`\"` and `\\` escape
/// the quote and backslash) and `\` escapes the next character outside quotes.
/// `> file` redirects the output of the builtins (echo, pid, help) to `file`.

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

fn help_text() -> String {
    String::from(
        "Rust OS shell\n\
         \x20 builtins: echo, pid, help, exit [code], exec <program> [args...]\n\
         \x20 commands are loaded from /bin (or from an absolute path when they start with /)\n\
         \x20 quote words with '...' or \"...\"; redirect builtin output with `> file`\n\
         \x20 /bin/sh, /bin/hello, /bin/echo, /bin/cat, /bin/ls, /bin/crash, /bin/rm, /bin/cp, /bin/touch\n\
         \x20 services: `svc list`, `svc stop <name>`, `svc start <name>` (/bin/init manages them)\n",
    )
}

fn print_help() {
    print(&help_text());
}

/// Splits `script` on unquoted `;` and newlines and runs every command in order.
fn run_script(script: &str) {
    let bytes = script.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote = 0u8;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if quote == b'"' && b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                quote = b;
                i += 1;
            }
            b'\\' => {
                i = (i + 2).min(bytes.len());
            }
            b';' | b'\n' | b'\r' => {
                if let Some(code) = run_line(&script[start..i]) {
                    exit(code);
                }
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if let Some(code) = run_line(&script[start..]) {
        exit(code);
    }
}

/// Interactive prompt: reads bytes from stdin (fd 0, COM1) with a `yield` while the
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

struct Parsed {
    tokens: Vec<String>,
    redirect: Option<String>,
}

fn finish_token(
    tokens: &mut Vec<String>,
    cur: &mut Vec<u8>,
    pending_redirect: &mut bool,
    redirect: &mut Option<String>,
) -> core::result::Result<(), &'static str> {
    let Ok(text) = String::from_utf8(core::mem::take(cur)) else {
        return Err("invalid utf-8 in command");
    };
    if *pending_redirect {
        *pending_redirect = false;
        *redirect = Some(text);
    } else {
        tokens.push(text);
    }
    Ok(())
}

/// Splits a command line into quoted tokens and an optional `> file` redirect target.
fn parse_line(line: &str) -> core::result::Result<Parsed, &'static str> {
    let bytes = line.as_bytes();
    let mut tokens: Vec<String> = Vec::new();
    let mut redirect: Option<String> = None;
    let mut cur: Vec<u8> = Vec::new();
    let mut in_token = false;
    let mut pending_redirect = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' => {
                if in_token {
                    finish_token(&mut tokens, &mut cur, &mut pending_redirect, &mut redirect)?;
                    in_token = false;
                }
                i += 1;
            }
            b'\'' => {
                in_token = true;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err("unterminated single quote");
                }
                cur.extend_from_slice(&bytes[start..i]);
                i += 1;
            }
            b'"' => {
                in_token = true;
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'"' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    if c == b'\\' && i + 1 < bytes.len() && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\\') {
                        cur.push(bytes[i + 1]);
                        i += 2;
                    } else {
                        cur.push(c);
                        i += 1;
                    }
                }
                if !closed {
                    return Err("unterminated double quote");
                }
            }
            b'\\' => {
                in_token = true;
                if i + 1 < bytes.len() {
                    cur.push(bytes[i + 1]);
                    i += 2;
                } else {
                    cur.push(b'\\');
                    i += 1;
                }
            }
            b'>' => {
                if in_token {
                    finish_token(&mut tokens, &mut cur, &mut pending_redirect, &mut redirect)?;
                    in_token = false;
                }
                if pending_redirect {
                    return Err("duplicate redirection");
                }
                pending_redirect = true;
                i += 1;
            }
            _ => {
                in_token = true;
                cur.push(b);
                i += 1;
            }
        }
    }
    if in_token {
        finish_token(&mut tokens, &mut cur, &mut pending_redirect, &mut redirect)?;
    }
    if pending_redirect {
        return Err("missing redirection target");
    }
    Ok(Parsed { tokens, redirect })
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

/// Turns a path into an absolute boot-volume path (prefixes `/` when missing).
fn absolute<'a>(path: &'a str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
    if path.starts_with('/') {
        return if path.len() <= 255 { Some(path) } else { None };
    }
    if path.is_empty() || path.len() + 1 > 256 {
        return None;
    }
    buf[0] = b'/';
    buf[1..1 + path.len()].copy_from_slice(path.as_bytes());
    core::str::from_utf8(&buf[..1 + path.len()]).ok()
}

/// Writes builtin output to stdout or, when redirected, into `target`.
fn emit(text: &str, target: Option<&str>) {
    match target {
        Some(path) => match write_file(path, text.as_bytes()) {
            Ok(()) => {}
            Err(_) => fprint(2, format_args!("[sh] {}: cannot write\n", path)),
        },
        None => print(text),
    }
}

/// Runs one command line. Returns `Some(code)` only for the `exit` builtin.
fn run_line(line: &str) -> Option<i64> {
    let parsed = match parse_line(line) {
        Ok(p) => p,
        Err(e) => {
            fprint(2, format_args!("[sh] parse error: {}\n", e));
            return None;
        }
    };
    if parsed.tokens.is_empty() && parsed.redirect.is_none() {
        return None;
    }
    let mut abs_buf = [0u8; 256];
    let redirect: Option<&str> = match parsed.redirect.as_deref() {
        Some(t) => match absolute(t, &mut abs_buf) {
            Some(p) => Some(p),
            None => {
                fprint(2, format_args!("[sh] {}: bad redirection path\n", t));
                return None;
            }
        },
        None => None,
    };
    if parsed.tokens.is_empty() {
        // `> file` alone truncates/creates the file.
        emit("", redirect);
        return None;
    }
    let tokens: Vec<&str> = parsed.tokens.iter().map(|s| s.as_str()).collect();
    let ntok = tokens.len();
    match tokens[0] {
        "echo" => {
            let mut out = String::new();
            let mut i = 1;
            while i < ntok {
                if i > 1 {
                    out.push(' ');
                }
                out.push_str(tokens[i]);
                i += 1;
            }
            out.push('\n');
            emit(&out, redirect);
            None
        }
        "help" => {
            emit(&help_text(), redirect);
            None
        }
        "pid" => {
            let out = format!("{}\n", getpid());
            emit(&out, redirect);
            None
        }
        "exit" => {
            let code = if ntok > 1 {
                parse_i64(tokens[1]).unwrap_or(0)
            } else {
                0
            };
            Some(code)
        }
        "exec" => {
            if redirect.is_some() {
                eprint("[sh] exec: output redirection is only supported for builtins\n");
                return None;
            }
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
            if redirect.is_some() {
                fprint(
                    2,
                    format_args!("[sh] {}: output redirection is only supported for builtins\n", cmd),
                );
                return None;
            }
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
