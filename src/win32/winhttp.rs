//! `winhttp.dll` stub backed by the ring-3 socket syscalls and the kernel's
//! rustls client (`crate::tls::TlsChannel`).
//!
//! `WinHttpSendRequest` performs the whole exchange synchronously: DNS through
//! `net::resolve_host`, TCP through the ring-3 socket table, then either plain
//! HTTP or a TLS 1.3/1.2 session driven by `TlsChannel` (webpki roots, CMOS RTC
//! clock). `WinHttpReceiveResponse` presents the already-received response and
//! `WinHttpQueryDataAvailable`/`WinHttpReadData` drain the body buffer.
//!
//! Handles are opaque tagged integers stored in [`WinHttpState`] on the process
//! leader task (session / connect / request).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::interrupts::{InterruptFrame, TIMER_HZ, ticks};
use crate::net::{self, RecvOutcome};
use crate::sandbox::CAP_NET;
use crate::task;
use crate::tls::{TlsChannel, TlsStep};
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::StubDef;

/// First stub id owned by this module.
pub const WINHTTP_ID_BASE: u32 = 8500;

pub mod id {
    pub const WINHTTP_OPEN: u32 = 8500;
    pub const WINHTTP_CONNECT: u32 = 8501;
    pub const WINHTTP_OPEN_REQUEST: u32 = 8502;
    pub const WINHTTP_SEND_REQUEST: u32 = 8503;
    pub const WINHTTP_RECEIVE_RESPONSE: u32 = 8504;
    pub const WINHTTP_QUERY_HEADERS: u32 = 8505;
    pub const WINHTTP_QUERY_DATA_AVAILABLE: u32 = 8506;
    pub const WINHTTP_READ_DATA: u32 = 8507;
    pub const WINHTTP_CLOSE_HANDLE: u32 = 8508;
    pub const WINHTTP_SET_OPTION: u32 = 8509;
    pub const WINHTTP_CRACK_URL: u32 = 8510;
    pub const WINHTTP_CREATE_URL: u32 = 8511;
    pub const WINHTTP_SET_TIMEOUTS: u32 = 8512;
}

pub const WINHTTP_STUBS: &[StubDef] = &[
    StubDef { dll: "winhttp.dll", name: "WinHttpOpen", id: id::WINHTTP_OPEN },
    StubDef { dll: "winhttp.dll", name: "WinHttpConnect", id: id::WINHTTP_CONNECT },
    StubDef { dll: "winhttp.dll", name: "WinHttpOpenRequest", id: id::WINHTTP_OPEN_REQUEST },
    StubDef { dll: "winhttp.dll", name: "WinHttpSendRequest", id: id::WINHTTP_SEND_REQUEST },
    StubDef { dll: "winhttp.dll", name: "WinHttpReceiveResponse", id: id::WINHTTP_RECEIVE_RESPONSE },
    StubDef { dll: "winhttp.dll", name: "WinHttpQueryHeaders", id: id::WINHTTP_QUERY_HEADERS },
    StubDef { dll: "winhttp.dll", name: "WinHttpQueryDataAvailable", id: id::WINHTTP_QUERY_DATA_AVAILABLE },
    StubDef { dll: "winhttp.dll", name: "WinHttpReadData", id: id::WINHTTP_READ_DATA },
    StubDef { dll: "winhttp.dll", name: "WinHttpCloseHandle", id: id::WINHTTP_CLOSE_HANDLE },
    StubDef { dll: "winhttp.dll", name: "WinHttpSetOption", id: id::WINHTTP_SET_OPTION },
    StubDef { dll: "winhttp.dll", name: "WinHttpCrackUrl", id: id::WINHTTP_CRACK_URL },
    StubDef { dll: "winhttp.dll", name: "WinHttpCreateUrl", id: id::WINHTTP_CREATE_URL },
    StubDef { dll: "winhttp.dll", name: "WinHttpSetTimeouts", id: id::WINHTTP_SET_TIMEOUTS },
];

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
const ERROR_WINHTTP_INVALID_URL: u32 = 12005;
const ERROR_WINHTTP_NAME_NOT_RESOLVED: u32 = 12007;
const ERROR_WINHTTP_INVALID_OPTION: u32 = 12009;
const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_CONNECTION_ERROR: u32 = 12030;
const ERROR_WINHTTP_INVALID_SERVER_RESPONSE: u32 = 12152;

const WINHTTP_FLAG_SECURE: u32 = 0x8000_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_CONTENT_TYPE: u32 = 4;
const WINHTTP_QUERY_RAW_HEADERS_CRLF: u32 = 22;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

const WINHTTP_OPTION_CONNECT_TIMEOUT: u32 = 1;
const WINHTTP_OPTION_SEND_TIMEOUT: u32 = 2;
const WINHTTP_OPTION_RECEIVE_TIMEOUT: u32 = 3;
const WINHTTP_OPTION_RESOLVE_TIMEOUT: u32 = 4;

const INTERNET_SCHEME_HTTP: u32 = 1;
const INTERNET_SCHEME_HTTPS: u32 = 2;

const MAX_RESPONSE: usize = 8 * 1024 * 1024;

const TAG_SESSION: u64 = 0xA1;
const TAG_CONNECT: u64 = 0xA2;
const TAG_REQUEST: u64 = 0xA3;

fn make_handle(tag: u64, idx: usize) -> u64 {
    (tag << 16) | (idx as u64) + 1
}

fn split_handle(h: u64) -> Option<(u64, usize)> {
    let tag = h >> 16;
    if tag != TAG_SESSION && tag != TAG_CONNECT && tag != TAG_REQUEST {
        return None;
    }
    let low = (h & 0xFFFF) as usize;
    if low == 0 {
        return None;
    }
    Some((tag, low - 1))
}

pub struct WinHttpSession {
    pub agent: String,
}

pub struct WinHttpConnect {
    pub host: String,
    pub port: u16,
}

pub struct WinHttpResponse {
    pub status: u32,
    pub headers: String,
    pub body: Vec<u8>,
}

pub struct WinHttpRequest {
    pub host: String,
    pub port: u16,
    pub secure: bool,
    pub verb: String,
    pub path: String,
    pub headers: String,
    pub body: Vec<u8>,
    pub response: Option<WinHttpResponse>,
    pub pos: usize,
}

pub struct WinHttpState {
    pub sessions: Vec<Option<WinHttpSession>>,
    pub connects: Vec<Option<WinHttpConnect>>,
    pub requests: Vec<Option<WinHttpRequest>>,
    /// connect, send, receive, resolve timeouts in milliseconds.
    pub timeouts: [u32; 4],
}

impl WinHttpState {
    pub fn new() -> Self {
        Self {
            sessions: Vec::new(),
            connects: Vec::new(),
            requests: Vec::new(),
            timeouts: [15_000, 15_000, 15_000, 8_000],
        }
    }
}

fn with_state<R>(f: impl FnOnce(&mut WinHttpState) -> R) -> Option<R> {
    task::with_current_winhttp(f)
}

fn stack_arg(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    let mut b = [0u8; 8];
    if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    }
}

fn read_wide(ptr: u64, max_chars: usize) -> Option<String> {
    if ptr == 0 {
        return None;
    }
    api::rd_wide(ptr, max_chars)
}

fn wide_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2 + 2);
    for ch in s.encode_utf16() {
        out.extend_from_slice(&ch.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn ms_to_ticks(ms: u32) -> u64 {
    ((ms as u64) * TIMER_HZ as u64) / 1000
}

fn pump_tick() {
    unsafe {
        core::arch::asm!("sti; hlt; cli", options(nomem, nostack));
    }
}

fn insert_slot<T>(slots: &mut Vec<Option<T>>, item: T) -> Option<usize> {
    if let Some(idx) = slots.iter().position(|s| s.is_none()) {
        slots[idx] = Some(item);
        return Some(idx);
    }
    if slots.len() >= 64 {
        return None;
    }
    slots.push(Some(item));
    Some(slots.len() - 1)
}

// ============================================================================
// HTTP exchange
// ============================================================================

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(String::from(v.trim()));
            }
        }
    }
    None
}

fn response_complete(raw: &[u8]) -> bool {
    let Some(hend) = header_end(raw) else {
        return false;
    };
    let Ok(head) = core::str::from_utf8(&raw[..hend]) else {
        return false;
    };
    if let Some(te) = header_value(head, "Transfer-Encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return raw.len() >= hend + 5 && raw.windows(5).any(|w| w == b"0\r\n\r\n");
        }
    }
    if let Some(cl) = header_value(head, "Content-Length") {
        if let Ok(n) = cl.trim().parse::<usize>() {
            return raw.len() >= hend + n;
        }
    }
    // Close-delimited (HTTP/1.0 style): wait for EOF.
    false
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let Some(line_end) = data[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = &data[i..i + line_end];
        let size_str = core::str::from_utf8(line)
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        i += line_end + 2;
        if size == 0 {
            break;
        }
        if i + size > data.len() {
            out.extend_from_slice(&data[i..]);
            break;
        }
        out.extend_from_slice(&data[i..i + size]);
        i += size;
        if data[i..].starts_with(b"\r\n") {
            i += 2;
        }
    }
    out
}

fn build_response(raw: &[u8]) -> Result<WinHttpResponse, u32> {
    let Some(hend) = header_end(raw) else {
        return Err(ERROR_WINHTTP_INVALID_SERVER_RESPONSE);
    };
    let head = String::from_utf8_lossy(&raw[..hend]).into_owned();
    let first_line = head.lines().next().unwrap_or("");
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(ERROR_WINHTTP_INVALID_SERVER_RESPONSE)?;
    let mut body = raw[hend..].to_vec();
    let chunked = header_value(&head, "Transfer-Encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if chunked {
        body = decode_chunked(&body);
    } else if let Some(cl) = header_value(&head, "Content-Length") {
        if let Ok(n) = cl.trim().parse::<usize>() {
            if body.len() > n {
                body.truncate(n);
            }
        }
    }
    Ok(WinHttpResponse {
        status,
        headers: head,
        body,
    })
}

fn open_tcp(host: &str, port: u16, resolve_ms: u32, connect_ms: u32) -> Result<(u64, u32), u32> {
    if task::current_caps() & CAP_NET == 0 {
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    }
    let ip = net::resolve_host(host, ms_to_ticks(resolve_ms).max(1))
        .ok_or(ERROR_WINHTTP_NAME_NOT_RESOLVED)?;
    let fd = crate::syscall::sys_socket(net::AF_INET, net::SOCK_STREAM);
    if fd == u64::MAX {
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    }
    let Some(idx) = task::socket_index_current(fd) else {
        let _ = task::close_current(fd);
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    };
    let addr = smoltcp::wire::Ipv4Address::new(ip[0], ip[1], ip[2], ip[3]);
    let mut r = net::sock_connect(idx, addr, port);
    if r == net::SOCK_PENDING {
        let deadline = ticks().saturating_add(ms_to_ticks(connect_ms).max(1));
        loop {
            net::poll();
            r = net::sock_connect_poll(idx);
            if r != net::SOCK_PENDING {
                break;
            }
            if ticks() >= deadline {
                r = net::SOCK_ERR;
                break;
            }
            pump_tick();
        }
    }
    if r != net::SOCK_OK {
        let _ = task::close_current(fd);
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    }
    Ok((fd, idx))
}

fn tcp_send_all(idx: u32, data: &[u8], deadline: u64) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        net::poll();
        let n = net::sock_send(idx, &data[off..]);
        if n > 0 {
            off += n as usize;
            continue;
        }
        if n < 0 {
            return false;
        }
        if ticks() >= deadline {
            return false;
        }
        pump_tick();
    }
    true
}

fn plain_exchange(
    idx: u32,
    request: &[u8],
    send_ms: u32,
    recv_ms: u32,
) -> Result<Vec<u8>, u32> {
    let send_deadline = ticks().saturating_add(ms_to_ticks(send_ms).max(1));
    if !tcp_send_all(idx, request, send_deadline) {
        return Err(ERROR_WINHTTP_TIMEOUT);
    }
    let deadline = ticks().saturating_add(ms_to_ticks(recv_ms).max(1));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        net::poll();
        match net::sock_recv(idx, &mut buf) {
            RecvOutcome::Data(n, _) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RESPONSE {
                    return Err(ERROR_WINHTTP_INVALID_SERVER_RESPONSE);
                }
                if response_complete(&raw) {
                    break;
                }
            }
            RecvOutcome::Eof => break,
            RecvOutcome::Error => {
                if raw.is_empty() {
                    return Err(ERROR_WINHTTP_CONNECTION_ERROR);
                }
                break;
            }
            RecvOutcome::Pending => {
                if ticks() >= deadline {
                    if raw.is_empty() {
                        return Err(ERROR_WINHTTP_TIMEOUT);
                    }
                    break;
                }
                pump_tick();
            }
        }
    }
    Ok(raw)
}

fn tls_exchange(
    idx: u32,
    host: &str,
    request: &[u8],
    send_ms: u32,
    recv_ms: u32,
) -> Result<Vec<u8>, u32> {
    let mut ch = TlsChannel::new(host).map_err(|_| ERROR_WINHTTP_CONNECTION_ERROR)?;
    let mut raw = Vec::new();
    let mut request_queued = false;
    let handshake_deadline = ticks().saturating_add(ms_to_ticks(send_ms.max(recv_ms)).max(1));
    let mut recv_deadline = 0u64;
    let mut buf = [0u8; 4096];
    loop {
        let step = ch.step();
        let out = ch.take_outgoing();
        if !out.is_empty() {
            let now = ticks().saturating_add(ms_to_ticks(send_ms).max(1));
            if !tcp_send_all(idx, &out, now) {
                return Err(ERROR_WINHTTP_TIMEOUT);
            }
        }
        match step {
            Err(_) => return Err(ERROR_WINHTTP_CONNECTION_ERROR),
            Ok(TlsStep::Done) => {
                raw.extend_from_slice(&ch.take_plaintext());
                break;
            }
            Ok(TlsStep::Pending(_)) => {}
        }
        if ch.handshake_done() && !request_queued {
            ch.queue_plaintext(request);
            request_queued = true;
            recv_deadline = ticks().saturating_add(ms_to_ticks(recv_ms).max(1));
            continue;
        }
        raw.extend_from_slice(&ch.take_plaintext());
        if response_complete(&raw) {
            break;
        }
        if ch.is_closed() {
            raw.extend_from_slice(&ch.take_plaintext());
            break;
        }
        net::poll();
        match net::sock_recv(idx, &mut buf) {
            RecvOutcome::Data(n, _) => {
                ch.feed(&buf[..n]);
                if raw.len() + ch.has_plaintext() as usize > MAX_RESPONSE {
                    return Err(ERROR_WINHTTP_INVALID_SERVER_RESPONSE);
                }
            }
            RecvOutcome::Eof => {
                let _ = ch.step();
                raw.extend_from_slice(&ch.take_plaintext());
                let out = ch.take_outgoing();
                if !out.is_empty() {
                    let _ = tcp_send_all(idx, &out, ticks().saturating_add(ms_to_ticks(send_ms).max(1)));
                }
                break;
            }
            RecvOutcome::Error => {
                if raw.is_empty() {
                    return Err(ERROR_WINHTTP_CONNECTION_ERROR);
                }
                break;
            }
            RecvOutcome::Pending => {
                let deadline = if request_queued {
                    recv_deadline
                } else {
                    handshake_deadline
                };
                if ticks() >= deadline {
                    if raw.is_empty() {
                        return Err(ERROR_WINHTTP_TIMEOUT);
                    }
                    break;
                }
                pump_tick();
            }
        }
        if request_queued && ticks() >= recv_deadline && !raw.is_empty() {
            break;
        }
        if !request_queued && ticks() >= handshake_deadline {
            return Err(ERROR_WINHTTP_TIMEOUT);
        }
    }
    Ok(raw)
}

fn exchange(req: &WinHttpRequest, timeouts: &[u32; 4]) -> Result<WinHttpResponse, u32> {
    let port = if req.port == 0 {
        if req.secure { 443 } else { 80 }
    } else {
        req.port
    };
    let default_port = if req.secure { 443 } else { 80 };
    let mut text = String::new();
    text.push_str(&req.verb);
    text.push(' ');
    text.push_str(if req.path.is_empty() { "/" } else { &req.path });
    text.push_str(" HTTP/1.1\r\nHost: ");
    text.push_str(&req.host);
    if port != default_port {
        text.push_str(&format!(":{}", port));
    }
    text.push_str("\r\nUser-Agent: RustOS-WinHTTP/1.0\r\nAccept: */*\r\n");
    if !req.headers.is_empty() {
        text.push_str(&req.headers);
        if !req.headers.ends_with("\r\n") {
            text.push_str("\r\n");
        }
    }
    if !req.body.is_empty() {
        text.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    text.push_str("Connection: close\r\n\r\n");
    let mut wire = text.into_bytes();
    wire.extend_from_slice(&req.body);

    let (fd, idx) = open_tcp(&req.host, port, timeouts[3], timeouts[0])?;
    let result = if req.secure {
        tls_exchange(idx, &req.host, &wire, timeouts[1], timeouts[2])
    } else {
        plain_exchange(idx, &wire, timeouts[1], timeouts[2])
    };
    let _ = task::close_current(fd);
    let raw = result?;
    build_response(&raw)
}

// ============================================================================
// URL parsing (WinHttpCrackUrl / WinHttpCreateUrl)
// ============================================================================

struct ParsedUrl {
    scheme: String,
    scheme_id: u32,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme_l = scheme.to_ascii_lowercase();
    let (scheme_id, default_port) = match scheme_l.as_str() {
        "http" => (INTERNET_SCHEME_HTTP, 80u16),
        "https" => (INTERNET_SCHEME_HTTPS, 443u16),
        _ => return None,
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, default_port),
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        scheme: scheme_l,
        scheme_id,
        host: String::from(host),
        port,
        path: String::from(path),
    })
}

fn wide_len(s: &str) -> u64 {
    s.encode_utf16().count() as u64
}

// ============================================================================
// Dispatch
// ============================================================================

pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let v: u64 = match stub_id {
        id::WINHTTP_OPEN => {
            let agent = read_wide(a0, 256).unwrap_or_default();
            let h = with_state(|st| insert_slot(&mut st.sessions, WinHttpSession { agent }));
            let h = h.flatten().map(|i| make_handle(TAG_SESSION, i));
            match h {
                Some(h) => h,
                None => {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                }
            }
        }
        id::WINHTTP_CONNECT => {
            let Some((tag, idx)) = split_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            if tag != TAG_SESSION {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            }
            let Some(host) = read_wide(a1, 256) else {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            };
            let port = a2 as u16;
            let ok = with_state(|st| st.sessions.get(idx).map(|s| s.is_some()).unwrap_or(false))
                .unwrap_or(false);
            if !ok {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            }
            let h = with_state(|st| insert_slot(&mut st.connects, WinHttpConnect { host, port }))
                .flatten()
                .map(|i| make_handle(TAG_CONNECT, i));
            match h {
                Some(h) => h,
                None => {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                }
            }
        }
        id::WINHTTP_OPEN_REQUEST => {
            let Some((tag, idx)) = split_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            if tag != TAG_CONNECT {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            }
            let Some(conn) = with_state(|st| {
                st.connects
                    .get(idx)
                    .and_then(|c| c.as_ref())
                    .map(|c| (c.host.clone(), c.port))
            })
            .flatten() else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            let verb = read_wide(a1, 32).unwrap_or_else(|| String::from("GET"));
            let path = read_wide(a2, 1024).unwrap_or_else(|| String::from("/"));
            let flags = stack_arg(frame, 7) as u32;
            let request = WinHttpRequest {
                host: conn.0,
                port: conn.1,
                secure: (flags & WINHTTP_FLAG_SECURE) != 0,
                verb,
                path,
                headers: String::new(),
                body: Vec::new(),
                response: None,
                pos: 0,
            };
            let h = with_state(|st| insert_slot(&mut st.requests, request))
                .flatten()
                .map(|i| make_handle(TAG_REQUEST, i));
            match h {
                Some(h) => h,
                None => {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                }
            }
        }
        id::WINHTTP_SEND_REQUEST => {
            let Some((tag, idx)) = split_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            if tag != TAG_REQUEST {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            }
            let headers_ptr = a1;
            let headers_len = a2 as u32;
            let opt_ptr = a3;
            let opt_len = stack_arg(frame, 5) as u32 as usize;
            let headers = if headers_ptr != 0 {
                read_wide(headers_ptr, 4096).unwrap_or_default()
            } else {
                String::new()
            };
            let _ = headers_len;
            if opt_len > 16 * 1024 * 1024 {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let mut body = vec![0u8; opt_len];
            if opt_len > 0 && (opt_ptr == 0 || !api::rd_bytes(opt_ptr, &mut body)) {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let prepared = with_state(|st| {
                let timeouts = st.timeouts;
                let req = st.requests.get_mut(idx)?.as_mut()?;
                req.headers = headers;
                req.body = body;
                req.response = None;
                req.pos = 0;
                Some((req.clone_for_exchange(), timeouts))
            })
            .flatten();
            let Some((request, timeouts)) = prepared else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            match exchange(&request, &timeouts) {
                Ok(resp) => {
                    let stored = with_state(|st| {
                        if let Some(r) = st.requests.get_mut(idx).and_then(|r| r.as_mut()) {
                            r.response = Some(resp);
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                    if stored { 1 } else { 0 }
                }
                Err(e) => {
                    api::set_last_error(e);
                    0
                }
            }
        }
        id::WINHTTP_RECEIVE_RESPONSE => {
            let ok = match split_handle(a0) {
                Some((TAG_REQUEST, idx)) => with_state(|st| {
                    st.requests
                        .get(idx)
                        .and_then(|r| r.as_ref())
                        .map(|r| r.response.is_some())
                })
                .flatten()
                .unwrap_or(false),
                _ => false,
            };
            if ok {
                1
            } else {
                api::set_last_error(ERROR_WINHTTP_CONNECTION_ERROR);
                0
            }
        }
        id::WINHTTP_QUERY_HEADERS => {
            let Some((tag, idx)) = split_handle(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            if tag != TAG_REQUEST {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            }
            let info = a1 as u32;
            let name = if a2 != 0 { read_wide(a2, 128) } else { None };
            let buf_ptr = a3;
            let len_ptr = stack_arg(frame, 5);
            let data = with_state(|st| {
                let r = st.requests.get(idx)?.as_ref()?;
                let resp = r.response.as_ref()?;
                Some((resp.status, resp.headers.clone(), resp.body.len()))
            })
            .flatten();
            let Some((status, headers, body_len)) = data else {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            };
            let query = info & 0xFFFF;
            let is_number = (info & WINHTTP_QUERY_FLAG_NUMBER) != 0;
            let number = if is_number {
                match query {
                    WINHTTP_QUERY_STATUS_CODE => Some(status),
                    WINHTTP_QUERY_CONTENT_LENGTH => {
                        let n = header_value(&headers, "Content-Length")
                            .and_then(|v| v.trim().parse::<u32>().ok())
                            .unwrap_or(body_len as u32);
                        Some(n)
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some(n) = number {
                if len_ptr == 0 {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                }
                if buf_ptr == 0 {
                    let _ = api::wr_u32(len_ptr, 4);
                    api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
                    return Win32Action::Value(0);
                }
                let cap = api::rd_u32(len_ptr).unwrap_or(0);
                if cap < 4 {
                    let _ = api::wr_u32(len_ptr, 4);
                    api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
                    return Win32Action::Value(0);
                }
                if !api::wr_u32(buf_ptr, n) {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                }
                let _ = api::wr_u32(len_ptr, 4);
                return Win32Action::Value(1);
            }
            let text: Option<String> = match query {
                WINHTTP_QUERY_RAW_HEADERS_CRLF => Some(headers.clone()),
                WINHTTP_QUERY_CONTENT_TYPE => header_value(&headers, "Content-Type"),
                _ => match &name {
                    Some(n) => header_value(&headers, n),
                    None => None,
                },
            };
            let Some(text) = text else {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            };
            if len_ptr == 0 {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let bytes = wide_bytes(&text);
            let needed = (bytes.len() / 2) as u32;
            if buf_ptr == 0 {
                let _ = api::wr_u32(len_ptr, needed);
                api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return Win32Action::Value(0);
            }
            let cap = api::rd_u32(len_ptr).unwrap_or(0);
            if cap < needed {
                let _ = api::wr_u32(len_ptr, needed);
                api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return Win32Action::Value(0);
            }
            if !api::wr_bytes(buf_ptr, &bytes) {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let _ = api::wr_u32(len_ptr, needed);
            1
        }
        id::WINHTTP_QUERY_DATA_AVAILABLE => {
            let avail = idx_of(a0).and_then(|idx| {
                with_state(|st| {
                    let r = st.requests.get(idx)?.as_ref()?;
                    let resp = r.response.as_ref()?;
                    Some(resp.body.len().saturating_sub(r.pos) as u32)
                })
                .flatten()
            });
            match avail {
                Some(n) => {
                    if a1 == 0 || !api::wr_u32(a1, n) {
                        api::set_last_error(ERROR_INVALID_PARAMETER);
                        0
                    } else {
                        1
                    }
                }
                None => {
                    api::set_last_error(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        id::WINHTTP_READ_DATA => {
            let Some(idx) = idx_of(a0) else {
                api::set_last_error(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            let want = a2 as u32 as usize;
            let read_ptr = a3;
            let chunk = with_state(|st| {
                let r = st.requests.get_mut(idx)?.as_mut()?;
                let resp = r.response.as_ref()?;
                let remaining = resp.body.len().saturating_sub(r.pos);
                let n = remaining.min(want);
                let data = resp.body[r.pos..r.pos + n].to_vec();
                r.pos += n;
                Some(data)
            })
            .flatten();
            match chunk {
                Some(data) => {
                    if !data.is_empty() && (a1 == 0 || !api::wr_bytes(a1, &data)) {
                        api::set_last_error(ERROR_INVALID_PARAMETER);
                        return Win32Action::Value(0);
                    }
                    if read_ptr != 0 {
                        let _ = api::wr_u32(read_ptr, data.len() as u32);
                    }
                    1
                }
                None => {
                    api::set_last_error(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        id::WINHTTP_CLOSE_HANDLE => {
            let removed = split_handle(a0)
                .map(|(tag, idx)| {
                    with_state(|st| match tag {
                        TAG_SESSION => st.sessions.get_mut(idx).map(|s| s.take()).is_some(),
                        TAG_CONNECT => st.connects.get_mut(idx).map(|s| s.take()).is_some(),
                        TAG_REQUEST => st.requests.get_mut(idx).map(|s| s.take()).is_some(),
                        _ => false,
                    })
                    .unwrap_or(false)
                })
                .unwrap_or(false);
            if removed { 1 } else { 0 }
        }
        id::WINHTTP_SET_OPTION => {
            let opt = a1 as u32;
            if (WINHTTP_OPTION_CONNECT_TIMEOUT..=WINHTTP_OPTION_RESOLVE_TIMEOUT).contains(&opt) {
                if a2 == 0 || a3 < 4 {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                } else if let Some(ms) = api::rd_u32(a2) {
                    let slot = (opt - WINHTTP_OPTION_CONNECT_TIMEOUT) as usize;
                    let _ = with_state(|st| st.timeouts[slot] = ms);
                    1
                } else {
                    api::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                }
            } else {
                api::set_last_error(ERROR_WINHTTP_INVALID_OPTION);
                0
            }
        }
        id::WINHTTP_SET_TIMEOUTS => {
            let resolve_ms = a1 as u32;
            let connect_ms = a2 as u32;
            let send_ms = a3 as u32;
            let recv_ms = stack_arg(frame, 5) as u32;
            let _ = with_state(|st| {
                if resolve_ms != 0 {
                    st.timeouts[3] = resolve_ms;
                }
                if connect_ms != 0 {
                    st.timeouts[0] = connect_ms;
                }
                if send_ms != 0 {
                    st.timeouts[1] = send_ms;
                }
                if recv_ms != 0 {
                    st.timeouts[2] = recv_ms;
                }
            });
            1
        }
        id::WINHTTP_CRACK_URL => crack_url(a0, a1, a2, a3),
        id::WINHTTP_CREATE_URL => create_url(a0, a1, a2, a3, stack_arg(frame, 5)),
        _ => 0,
    };
    Win32Action::Value(v)
}

fn idx_of(h: u64) -> Option<usize> {
    split_handle(h).map(|(_, idx)| idx)
}

impl WinHttpRequest {
    fn clone_for_exchange(&self) -> WinHttpRequest {
        WinHttpRequest {
            host: self.host.clone(),
            port: self.port,
            secure: self.secure,
            verb: self.verb.clone(),
            path: self.path.clone(),
            headers: self.headers.clone(),
            body: self.body.clone(),
            response: None,
            pos: 0,
        }
    }
}

const URL_COMPONENTS_SIZE: usize = 104;

fn crack_url(url_ptr: u64, url_len: u64, flags: u64, comp_ptr: u64) -> u64 {
    let _ = flags;
    if comp_ptr == 0 {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut raw = Vec::new();
    let max = if url_len == 0 { 2048 } else { url_len as usize };
    for i in 0..max {
        let mut b = [0u8; 2];
        if !api::rd_bytes(url_ptr + (i as u64) * 2, &mut b) {
            api::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let ch = u16::from_le_bytes(b);
        if ch == 0 {
            break;
        }
        raw.push(ch);
    }
    let text: String = raw
        .iter()
        .map(|&c| char::from_u32(c as u32).unwrap_or('?'))
        .collect();
    let Some(parsed) = parse_url(&text) else {
        api::set_last_error(ERROR_WINHTTP_INVALID_URL);
        return 0;
    };
    // Compute UTF-16 offsets of the pieces inside `text`.
    let Some(sep) = text.find("://") else {
        api::set_last_error(ERROR_WINHTTP_INVALID_URL);
        return 0;
    };
    let scheme_len = wide_len(&text[..sep]);
    let host_off = sep + 3;
    let host_len = wide_len(&parsed.host);
    let after_host = host_off + parsed.host.len();
    let path_char = text[after_host..].find('/').map(|i| after_host + i);
    let mut out = [0u8; URL_COMPONENTS_SIZE];
    out[8..16].copy_from_slice(&url_ptr.to_le_bytes());
    out[16..20].copy_from_slice(&(scheme_len as u32).to_le_bytes());
    out[20..24].copy_from_slice(&parsed.scheme_id.to_le_bytes());
    out[24..32].copy_from_slice(&(url_ptr + (host_off as u64) * 2).to_le_bytes());
    out[32..36].copy_from_slice(&(host_len as u32).to_le_bytes());
    out[36..38].copy_from_slice(&parsed.port.to_le_bytes());
    if let Some(pc) = path_char {
        let path_len = wide_len(&text[pc..]);
        out[72..80].copy_from_slice(&(url_ptr + (pc as u64) * 2).to_le_bytes());
        out[80..84].copy_from_slice(&(path_len as u32).to_le_bytes());
    }
    if !api::wr_bytes(comp_ptr, &out) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn read_component(comp_ptr: u64, ptr_off: usize, len_off: usize) -> Option<String> {
    let mut pb = [0u8; 8];
    if !api::rd_bytes(comp_ptr + ptr_off as u64, &mut pb) {
        return None;
    }
    let ptr = u64::from_le_bytes(pb);
    if ptr == 0 {
        return None;
    }
    let len = api::rd_u32(comp_ptr + len_off as u64).unwrap_or(0) as usize;
    let mut s = String::new();
    let max = if len == 0 { 2048 } else { len };
    for i in 0..max {
        let mut cb = [0u8; 2];
        if !api::rd_bytes(ptr + (i as u64) * 2, &mut cb) {
            return None;
        }
        let ch = u16::from_le_bytes(cb);
        if ch == 0 {
            break;
        }
        s.push(char::from_u32(ch as u32).unwrap_or('?'));
        if len != 0 && s.chars().count() >= len {
            break;
        }
    }
    Some(s)
}

fn create_url(comp_ptr: u64, flags: u64, url_ptr: u64, len_ptr: u64, _extra: u64) -> u64 {
    let _ = flags;
    if comp_ptr == 0 || len_ptr == 0 {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let scheme = read_component(comp_ptr, 8, 16);
    let net_scheme = api::rd_u32(comp_ptr + 20).unwrap_or(INTERNET_SCHEME_HTTP);
    let default_scheme = if net_scheme == INTERNET_SCHEME_HTTPS { "https" } else { "http" };
    let scheme = scheme.filter(|s| !s.is_empty()).unwrap_or_else(|| String::from(default_scheme));
    let Some(host) = read_component(comp_ptr, 24, 32).filter(|h| !h.is_empty()) else {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let mut port_bytes = [0u8; 2];
    api::rd_bytes(comp_ptr + 36, &mut port_bytes);
    let port = u16::from_le_bytes(port_bytes);
    let path = read_component(comp_ptr, 72, 80).unwrap_or_default();
    let extra = read_component(comp_ptr, 88, 96).unwrap_or_default();
    let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
    let mut url = String::new();
    url.push_str(&scheme);
    url.push_str("://");
    url.push_str(&host);
    if port != 0 && port != default_port {
        url.push_str(&format!(":{}", port));
    }
    if path.is_empty() {
        url.push('/');
    } else {
        url.push_str(&path);
    }
    url.push_str(&extra);
    let bytes = wide_bytes(&url);
    let needed = (bytes.len() / 2) as u32;
    if url_ptr == 0 {
        let _ = api::wr_u32(len_ptr, needed);
        api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let cap = api::rd_u32(len_ptr).unwrap_or(0);
    if cap < needed {
        let _ = api::wr_u32(len_ptr, needed);
        api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if !api::wr_bytes(url_ptr, &bytes) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let _ = api::wr_u32(len_ptr, needed);
    1
}
