//! HTTP/HTTPS job over a smoltcp TCP socket.

use super::*;
use super::net_ensure;

// --- HTTP job over a smoltcp TCP socket -------------------------------------

fn parse_url(url: &str) -> Result<(bool, String, u16, String), &'static str> {
    let url = url.trim();
    let url = url.split('#').next().unwrap_or(url);
    let (use_tls, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("URL must start with http:// or https://");
    };
    let split_at = rest.find(['/', '?']).unwrap_or(rest.len());
    let host_port = &rest[..split_at];
    let path = if split_at >= rest.len() {
        String::from("/")
    } else if rest.as_bytes()[split_at] == b'?' {
        format!("/{}", &rest[split_at..])
    } else {
        String::from(&rest[split_at..])
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "Invalid port")?),
        None => (host_port, default_port),
    };
    if host.is_empty() {
        return Err("Empty host");
    }
    let host = host.to_ascii_lowercase();
    if host
        .bytes()
        .any(|b| b < 0x21 || b == 0x7f || b == b'/' || b == b'@' || b == b'\\')
    {
        return Err("Invalid host");
    }
    Ok((use_tls, host, port, path))
}

fn build_http_request(host: &str, port: u16, use_tls: bool, path: &str, cookie: &str) -> Vec<u8> {
    let default_port = if use_tls { 443 } else { 80 };
    let host_hdr = if port == default_port {
        String::from(host)
    } else {
        format!("{}:{}", host, port)
    };
    let cookie_line = if cookie.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookie)
    };
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0 AllinOS/{}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,application/vnd.github+json,application/json,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: identity\r\n{}Connection: close\r\n\r\n",
        path, host_hdr, version::VERSION, cookie_line
    )
    .into_bytes()
}

fn find_header_value<'a>(headers: &'a str, key: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(key)
        {
            return Some(v.trim());
        }
    }
    None
}

fn decode_chunked_partial(data: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return (out, false);
        };
        let Ok(line) = core::str::from_utf8(&data[pos..pos + rel]) else {
            return (out, false);
        };
        let Some(size_hex) = line.split(';').next().map(str::trim) else {
            return (out, false);
        };
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return (out, false);
        };
        pos += rel + 2;
        if size == 0 {
            return (out, true);
        }
        if pos + size > data.len() {
            out.extend_from_slice(&data[pos..]);
            return (out, false);
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size;
        if pos + 2 <= data.len() && &data[pos..pos + 2] == b"\r\n" {
            pos += 2;
        } else {
            return (out, false);
        }
    }
}

fn http_response_complete(raw: &[u8]) -> bool {
    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let header_str = core::str::from_utf8(&raw[..sep]).unwrap_or("");
    let status_code = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code == 204 || status_code == 304 {
        return true;
    }
    let body = &raw[sep + 4..];
    if let Some(te) = find_header_value(header_str, "transfer-encoding")
        && te.to_ascii_lowercase().contains("chunked")
    {
        return decode_chunked_partial(body).1;
    }
    if let Some(cl) = find_header_value(header_str, "content-length")
        && let Ok(len) = cl.trim().parse::<usize>()
    {
        return body.len() >= len;
    }
    false
}

enum ParsedHttp {
    Redirect(String),
    Response(HttpResponse),
}

fn join_relative_path(dir: &str, rel: &str) -> String {
    let mut segs: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    let (path_part, suffix) = match rel.find(['?', '#']) {
        Some(i) => (&rel[..i], &rel[i..]),
        None => (rel, ""),
    };
    for part in path_part.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let mut out = String::from("/");
    for (i, seg) in segs.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    out.push_str(suffix);
    out
}

fn resolve_redirect_location(loc: &str, use_tls: bool, host: &str, port: u16, path: &str) -> String {
    let loc = loc.trim();
    let lower = loc.to_ascii_lowercase();
    let scheme = if use_tls { "https" } else { "http" };
    let default_port = if use_tls { 443 } else { 80 };
    let origin = if port == default_port {
        format!("{}://{}", scheme, host)
    } else {
        format!("{}://{}:{}", scheme, host, port)
    };
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return String::from(loc);
    }
    if loc.starts_with("//") {
        return format!("{}:{}", scheme, loc);
    }
    if loc.starts_with('/') {
        return format!("{}{}", origin, loc);
    }
    if loc.is_empty() || loc.starts_with('#') {
        return format!("{}{}", origin, path);
    }
    if let Some(query) = loc.strip_prefix('?') {
        let path_no_q = path.split('?').next().unwrap_or("/");
        return format!("{}{}?{}", origin, path_no_q, query);
    }
    let path_no_q = path.split(['?', '#']).next().unwrap_or("/");
    let dir = match path_no_q.rfind('/') {
        Some(p) => &path_no_q[..p + 1],
        None => "/",
    };
    format!("{}{}", origin, join_relative_path(dir, loc))
}

fn parse_http_response(
    raw: &[u8],
    use_tls: bool,
    host: &str,
    port: u16,
    path: &str,
    url: &str,
) -> Result<ParsedHttp, String> {
    if raw.is_empty() {
        return Err(String::from("Empty HTTP response"));
    }
    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(String::from("Malformed HTTP response"));
    };
    let header_str = core::str::from_utf8(&raw[..sep]).unwrap_or("");
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    if matches!(status_code, 301 | 302 | 303 | 307 | 308)
        && let Some(loc) = find_header_value(header_str, "location")
    {
        let next_url = resolve_redirect_location(loc, use_tls, host, port, path);
        return Ok(ParsedHttp::Redirect(next_url));
    }

    let raw_body = &raw[sep + 4..];
    let body = if let Some(te) = find_header_value(header_str, "transfer-encoding")
        && te.to_ascii_lowercase().contains("chunked")
    {
        decode_chunked_partial(raw_body).0
    } else if let Some(cl) = find_header_value(header_str, "content-length")
        && let Ok(len) = cl.trim().parse::<usize>()
    {
        Vec::from(&raw_body[..raw_body.len().min(len)])
    } else {
        Vec::from(raw_body)
    };

    Ok(ParsedHttp::Response(HttpResponse {
        status_code,
        body,
        url: String::from(url),
    }))
}

/// True when host is domain itself or a subdomain of it.
pub(super) fn domain_matches(host: &str, domain: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let domain = domain.trim_start_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    if host == domain {
        return true;
    }
    host.len() > domain.len()
        && host.ends_with(domain.as_str())
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn store_set_cookies(host: &str, header_str: &str) {
    let mut parsed: Vec<(String, String, String)> = Vec::new();
    for line in header_str.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else { continue };
        if !k.trim().eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let mut parts = v.trim().split(';');
        let Some(pair) = parts.next() else { continue };
        let Some((name, value)) = pair.split_once('=') else { continue };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let mut domain = String::from(host);
        for attr in parts {
            if let Some((ak, av)) = attr.trim().split_once('=') {
                if ak.trim().eq_ignore_ascii_case("domain") {
                    let d = av.trim().trim_start_matches('.').to_ascii_lowercase();
                    if !d.is_empty() && domain_matches(host, &d) {
                        domain = d;
                    }
                }
            }
        }
        parsed.push((domain, String::from(name), String::from(value.trim())));
    }
    if parsed.is_empty() {
        return;
    }
    NET.with(|slot| {
        if let Some(s) = slot.as_mut() {
            for (domain, name, value) in parsed {
                s.set_cookie(&domain, &name, &value);
            }
        }
    });
}

fn cookies_for_host(host: &str) -> String {
    NET.with(|slot| slot.as_ref().map(|s| s.cookies_for(host)).unwrap_or_default())
}


// --- Socket-level helpers used by HttpJob ------------------------------------

fn tcp_new() -> Option<SocketHandle> {
    net_ensure(|s| {
        let socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 8 * 1024]),
        );
        s.sockets.add(socket)
    })
}

fn tcp_drop(handle: SocketHandle) {
    NET.with(|slot| {
        if let Some(s) = slot.as_mut() {
            let _ = s.sockets.remove(handle);
        }
    });
}

fn tcp_connect(handle: SocketHandle, ip: Ipv4Address, port: u16, local_port: u16) -> Result<(), String> {
    net_ensure(|s| {
        let local_port = if local_port == 0 {
            s.alloc_port()
        } else {
            local_port
        };
        let NetState { iface, sockets, .. } = s;
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        let remote = IpEndpoint::new(IpAddress::Ipv4(ip), port);
        sock.connect(iface.context(), remote, local_port)
            .map_err(|e| format!("connect error: {}", e))
    })
    .unwrap_or_else(|| Err(String::from("Network offline")))
}

fn tcp_state(handle: SocketHandle) -> Option<tcp::State> {
    NET.with(|slot| {
        slot.as_ref().map(|s| s.sockets.get::<tcp::Socket>(handle).state())
    })
}

fn tcp_can_send(handle: SocketHandle) -> bool {
    NET.with(|slot| {
        slot.as_ref()
            .map(|s| {
                let sock = s.sockets.get::<tcp::Socket>(handle);
                sock.can_send()
            })
            .unwrap_or(false)
    })
}

fn tcp_send(handle: SocketHandle, data: &[u8]) -> usize {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return 0;
        };
        let sock = s.sockets.get_mut::<tcp::Socket>(handle);
        if !sock.can_send() {
            return 0;
        }
        sock.send_slice(data).unwrap_or(0)
    })
}

fn tcp_recv(handle: SocketHandle, out: &mut [u8]) -> Option<usize> {
    NET.with(|slot| {
        let s = slot.as_mut()?;
        let sock = s.sockets.get_mut::<tcp::Socket>(handle);
        if !sock.can_recv() {
            return None;
        }
        sock.recv_slice(out).ok()
    })
}

fn tcp_closed(handle: SocketHandle) -> bool {
    matches!(
        tcp_state(handle),
        None | Some(tcp::State::Closed)
            | Some(tcp::State::CloseWait)
            | Some(tcp::State::TimeWait)
            | Some(tcp::State::Closing)
            | Some(tcp::State::LastAck)
            | Some(tcp::State::FinWait1)
            | Some(tcp::State::FinWait2)
    )
}

enum HttpPhase {
    ResolveDns(Option<dns::QueryHandle>),
    Connecting,
    Stream,
}

pub struct HttpJob {
    handle: Option<SocketHandle>,
    phase: HttpPhase,
    use_tls: bool,
    host: String,
    port: u16,
    path: String,
    dst_ip: Ipv4Address,
    local_port: u16,
    raw: Vec<u8>,
    tx_pending: Vec<u8>,
    tls: Option<tls::TlsSession>,
    started_at: u64,
    last_activity: u64,
    timeout: u64,
    redirects_left: u8,
    tx_started: bool,
}

impl Drop for HttpJob {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            tcp_drop(h);
        }
    }
}

impl HttpJob {
    pub fn start(url: &str, timeout_ticks: u64) -> Result<Self, &'static str> {
        Self::start_inner(url, timeout_ticks, 8)
    }

    fn start_inner(url: &str, timeout_ticks: u64, redirects_left: u8) -> Result<Self, &'static str> {
        let cfg = config();
        if !cfg.dhcp_ok {
            return Err("Network offline (run DHCP)");
        }
        let (use_tls, host, port, path) = parse_url(url)?;
        let handle = tcp_new().ok_or("No supported NIC found")?;
        let (dst_ip, phase, local_port) = if let Some(ip) = parse_ipv4(&host) {
            (
                ipv4_from_bytes(ip),
                HttpPhase::Connecting,
                0u16,
            )
        } else {
            if cfg.dns == [0; 4] {
                tcp_drop(handle);
                return Err("DNS unavailable");
            }
            (Ipv4Address::UNSPECIFIED, HttpPhase::ResolveDns(None), 0)
        };
        let now_tick = ticks();
        let job = Self {
            handle: Some(handle),
            phase,
            use_tls,
            host,
            port,
            path,
            dst_ip,
            local_port,
            raw: Vec::new(),
            tx_pending: Vec::new(),
            tls: None,
            started_at: now_tick,
            last_activity: now_tick,
            timeout: timeout_ticks,
            redirects_left,
            tx_started: false,
        };
        if matches!(job.phase, HttpPhase::Connecting) && job.dst_ip != Ipv4Address::UNSPECIFIED {
            if let Err(e) = tcp_connect(handle, job.dst_ip, job.port, job.local_port) {
                return Err(if e.contains("offline") {
                    "Network offline"
                } else {
                    "TCP connect failed"
                });
            }
        }
        Ok(job)
    }

    fn current_url(&self) -> String {
        let scheme = if self.use_tls { "https" } else { "http" };
        let default_port = if self.use_tls { 443 } else { 80 };
        if self.port == default_port {
            format!("{}://{}{}", scheme, self.host, self.path)
        } else {
            format!("{}://{}:{}{}", scheme, self.host, self.port, self.path)
        }
    }

    fn finish_http(&mut self, body_bytes: &[u8]) -> JobPoll<HttpResponse> {
        if let Some(sep) = body_bytes.windows(4).position(|w| w == b"\r\n\r\n")
            && let Ok(header_str) = core::str::from_utf8(&body_bytes[..sep])
        {
            store_set_cookies(&self.host, header_str);
        }
        let url = self.current_url();
        match parse_http_response(body_bytes, self.use_tls, &self.host, self.port, &self.path, &url) {
            Ok(ParsedHttp::Response(resp)) => JobPoll::Done(Ok(resp)),
            Ok(ParsedHttp::Redirect(next_url)) => {
                if self.redirects_left == 0 {
                    return JobPoll::Done(Err(String::from("Too many redirects")));
                }
                match Self::start_inner(&next_url, self.timeout, self.redirects_left - 1) {
                    Ok(next_job) => {
                        *self = next_job;
                        JobPoll::Pending(format!("Redirecting to {}...", self.host))
                    }
                    Err(e) => JobPoll::Done(Err(String::from(e))),
                }
            }
            Err(e) => JobPoll::Done(Err(e)),
        }
    }

    fn start_connect(&mut self) -> Result<(), String> {
        let handle = self.handle.ok_or("no socket")?;
        tcp_connect(handle, self.dst_ip, self.port, self.local_port)?;
        self.phase = HttpPhase::Connecting;
        self.started_at = ticks();
        Ok(())
    }

    fn begin_stream(&mut self) -> Result<(), String> {
        let cookie = cookies_for_host(&self.host);
        let req = build_http_request(&self.host, self.port, self.use_tls, &self.path, &cookie);
        if self.use_tls {
            let mut session = tls::TlsSession::new(&self.host, req)?;
            let _ = session.step();
            let out = session.take_outgoing();
            self.tx_pending.extend_from_slice(&out);
            self.tls = Some(session);
            self.tx_started = true;
        } else {
            self.tx_pending.extend_from_slice(&req);
            self.tx_started = true;
        }
        self.phase = HttpPhase::Stream;
        self.last_activity = ticks();
        Ok(())
    }

    fn flush_tx(&mut self, handle: SocketHandle) {
        while !self.tx_pending.is_empty() {
            let n = tcp_send(handle, &self.tx_pending);
            if n == 0 {
                break;
            }
            self.tx_pending.drain(..n);
        }
    }

    pub fn step(&mut self) -> JobPoll<HttpResponse> {
        let _ = net_ensure(|s| s.poll_net());
        let now_tick = ticks();
        let Some(handle) = self.handle else {
            return JobPoll::Done(Err(String::from("No socket")));
        };
        match self.phase {
            HttpPhase::ResolveDns(query) => {
                let q = match query {
                    Some(q) => q,
                    None => match dns_start(&self.host) {
                        Ok(q) => {
                            self.phase = HttpPhase::ResolveDns(Some(q));
                            q
                        }
                        Err(e) => return JobPoll::Done(Err(e)),
                    },
                };
                match dns_poll(q) {
                    DnsLookup::Pending => {
                        if now_tick.saturating_sub(self.started_at) >= TIMER_HZ * 8 {
                            return JobPoll::Done(Err(String::from("DNS timeout")));
                        }
                        JobPoll::Pending(format!("Resolving {}...", self.host))
                    }
                    DnsLookup::Failed => JobPoll::Done(Err(String::from("DNS lookup failed"))),
                    DnsLookup::Ready(ip) => {
                        self.dst_ip = ip;
                        if let Err(e) = self.start_connect() {
                            return JobPoll::Done(Err(e));
                        }
                        JobPoll::Pending(format!(
                            "Connecting to {}:{}...",
                            format_ip(ip.octets()),
                            self.port
                        ))
                    }
                }
            }
            HttpPhase::Connecting => {
                let state = tcp_state(handle);
                match state {
                    Some(tcp::State::Established) => {
                        if let Err(e) = self.begin_stream() {
                            return JobPoll::Done(Err(e));
                        }
                        self.flush_tx(handle);
                        JobPoll::Pending(format!("Waiting for {}...", self.path))
                    }
                    Some(tcp::State::Closed)
                    | Some(tcp::State::TimeWait)
                    | Some(tcp::State::SynReceived) => {
                        JobPoll::Done(Err(String::from("Connection refused")))
                    }
                    _ => {
                        if now_tick.saturating_sub(self.started_at) >= self.timeout {
                            return JobPoll::Done(Err(String::from("TCP connect timeout")));
                        }
                        JobPoll::Pending(format!(
                            "Connecting to {}:{}...",
                            format_ip(self.dst_ip.octets()),
                            self.port
                        ))
                    }
                }
            }
            HttpPhase::Stream => {
                self.flush_tx(handle);
                let mut chunk = [0u8; 4096];
                let tls_active = self.tls.is_some();
                if tls_active {
                    loop {
                        match tcp_recv(handle, &mut chunk) {
                            Some(n) if n > 0 => {
                                self.last_activity = now_tick;
                                if let Some(session) = self.tls.as_mut() {
                                    session.feed_tcp(&chunk[..n]);
                                }
                            }
                            _ => break,
                        }
                    }
                } else {
                    loop {
                        match tcp_recv(handle, &mut chunk) {
                            Some(n) if n > 0 => {
                                self.last_activity = now_tick;
                                if self.raw.len() + n > MAX_HTTP_BODY {
                                    return JobPoll::Done(Err(String::from(
                                        "HTTP response exceeds 16 MiB",
                                    )));
                                }
                                self.raw.extend_from_slice(&chunk[..n]);
                            }
                            _ => break,
                        }
                    }
                }
                let closed = tcp_closed(handle);
                if tls_active {
                    let step_res = self.tls.as_mut().map(|s| s.step());
                    let out = self.tls.as_mut().map(|s| s.take_outgoing()).unwrap_or_default();
                    if !out.is_empty() {
                        self.tx_pending.extend_from_slice(&out);
                        self.flush_tx(handle);
                    }
                    match step_res {
                        Some(Ok(tls::TlsStep::Done)) => {
                            let buf = self
                                .tls
                                .as_ref()
                                .map(|s| Vec::from(s.plaintext()))
                                .unwrap_or_default();
                            return self.finish_http(&buf);
                        }
                        Some(Ok(tls::TlsStep::Pending(stage))) => {
                            let pt_len = self.tls.as_ref().map(|s| s.plaintext().len()).unwrap_or(0);
                            let complete = self
                                .tls
                                .as_ref()
                                .map(|s| http_response_complete(s.plaintext()))
                                .unwrap_or(false);
                            if complete || (closed && pt_len > 0) {
                                let buf = self
                                    .tls
                                    .as_ref()
                                    .map(|s| Vec::from(s.plaintext()))
                                    .unwrap_or_default();
                                return self.finish_http(&buf);
                            }
                            if closed && pt_len == 0 {
                                return self.finish_http(&[]);
                            }
                            if now_tick.saturating_sub(self.last_activity) >= self.timeout {
                                if pt_len > 0 {
                                    let buf = self
                                        .tls
                                        .as_ref()
                                        .map(|s| Vec::from(s.plaintext()))
                                        .unwrap_or_default();
                                    return self.finish_http(&buf);
                                }
                                return JobPoll::Done(Err(String::from("timeout")));
                            }
                            if pt_len > 0 {
                                return JobPoll::Pending(format!(
                                    "HTTPS receiving ({} bytes)...",
                                    pt_len
                                ));
                            }
                            return JobPoll::Pending(String::from(stage));
                        }
                        Some(Err(e)) => return JobPoll::Done(Err(e)),
                        None => return JobPoll::Done(Err(String::from("TLS state lost"))),
                    }
                }
                let complete = http_response_complete(&self.raw);
                if complete || closed {
                    let buf = core::mem::take(&mut self.raw);
                    if buf.is_empty() && closed {
                        return JobPoll::Done(Err(String::from("Connection closed")));
                    }
                    return self.finish_http(&buf);
                }
                if now_tick.saturating_sub(self.last_activity) >= self.timeout {
                    let buf = core::mem::take(&mut self.raw);
                    if !buf.is_empty() {
                        return self.finish_http(&buf);
                    }
                    return JobPoll::Done(Err(String::from("timeout")));
                }
                JobPoll::Pending(format!("Receiving ({} bytes)...", self.raw.len()))
            }
        }
    }
}
