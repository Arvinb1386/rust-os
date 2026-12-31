#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use user::*;

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

/// Fetches an HTTP resource over a ring-3 TCP socket and prints the response body.
/// Usage: `wget http://<ipv4>[:port][/path]`
#[unsafe(no_mangle)]
pub extern "C" fn user_main(argc: i64, argv: *const *const u8) -> i64 {
    if argc < 2 {
        eprint("usage: wget http://<ipv4>[:port][/path]\n");
        return 1;
    }
    let url = unsafe { arg(argc, argv, 1) };
    let Some(rest) = url.strip_prefix("http://") else {
        eprint("wget: only http:// URLs are supported\n");
        return 1;
    };
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h, port),
            Err(_) => {
                eprint("wget: invalid port\n");
                return 1;
            }
        },
        None => (host_port, 80u16),
    };
    let Some(ip) = parse_ipv4(host) else {
        fprint(2, format_args!("wget: '{}' is not an IPv4 address\n", host));
        return 1;
    };
    let fd = match socket(AF_INET, SOCK_STREAM, 0) {
        Ok(fd) => fd,
        Err(_) => {
            eprint("wget: socket failed\n");
            return 1;
        }
    };
    if bind(fd, [0, 0, 0, 0], 0).is_err() {
        eprint("wget: bind failed\n");
        close(fd);
        return 1;
    }
    if connect(fd, ip, port).is_err() {
        fprint(2, format_args!("wget: connect {}:{} failed\n", host, port));
        close(fd);
        return 1;
    }
    let host_hdr = if port == 80 {
        format!("{}", host)
    } else {
        format!("{}:{}", host, port)
    };
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: rust-os-wget\r\nConnection: close\r\n\r\n",
        path, host_hdr
    );
    if send(fd, req.as_bytes()).is_err() {
        eprint("wget: send failed\n");
        close(fd);
        return 1;
    }
    let mut response = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match recv(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&buf[..n]),
            Err(_) => {
                eprint("wget: recv failed\n");
                close(fd);
                return 1;
            }
        }
    }
    close(fd);
    // Print the body only when the header block is present.
    if let Some(sep) = response.windows(4).position(|w| w == b"\r\n\r\n") {
        write_all(1, &response[sep + 4..]);
    } else {
        write_all(1, &response);
    }
    0
}
