//! smoltcp-backed TCP/IP stack over the unified NIC manager.
//!
//! One owner for the NIC hardware: a [`phy::Device`] built on `crate::nic`.
//! smoltcp provides Ethernet/ARP/IPv4/ICMP/UDP/TCP/DHCP/DNS; this module wraps it
//! in:
//!   * non-blocking jobs used by the GUI, OTA updater and browser
//!     ([`DhcpJob`], [`PingJob`], [`HttpJob`]),
//!   * an application socket table backing the ring-3 socket syscalls
//!     (`socket`/`bind`/`connect`/`listen`/`accept`/`send`/`recv`/`sendto`/
//!     `recvfrom`/`shutdown`).
//!
//! TLS stays in `crate::tls` (rustls) and is fed plaintext over the smoltcp TCP
//! socket by `HttpJob`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dhcpv4, dns, icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint,
    Ipv4Address, Ipv4Cidr,
};

use crate::interrupts::{TIMER_HZ, ticks};
use crate::{nic, serial, tls, version};

const MAX_HTTP_BODY: usize = 16 * 1024 * 1024;

/// Application socket table capacity shared by all ring-3 tasks.
pub const MAX_APP_SOCKETS: usize = 16;

/// Address-family / socket-type constants exposed to ring 3.
pub const AF_INET: u64 = 2;
pub const SOCK_STREAM: u64 = 1;
pub const SOCK_DGRAM: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub dhcp_ok: bool,
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns: [u8; 4],
    pub server_ip: [u8; 4],
}

impl NetConfig {
    const fn empty() -> Self {
        Self {
            dhcp_ok: false,
            ip: [0; 4],
            netmask: [255, 255, 255, 0],
            gateway: [0; 4],
            dns: [0; 4],
            server_ip: [0; 4],
        }
    }
}

#[derive(Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
    /// Final URL after following redirects.
    pub url: String,
}

pub enum JobPoll<T> {
    Pending(String),
    Done(Result<T, String>),
}

// --- smoltcp phy::Device over src/nic.rs ------------------------------------

struct NicDevice;

struct NicRxToken(Vec<u8>);
struct NicTxToken;

impl RxToken for NicRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for NicTxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0u8; len];
        let r = f(&mut frame);
        nic::send_frame(&frame);
        r
    }
}

impl Device for NicDevice {
    type RxToken<'a> = NicRxToken;
    type TxToken<'a> = NicTxToken;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        nic::recv_frame().map(|frame| (NicRxToken(frame), NicTxToken))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(NicTxToken)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1500;
        caps.max_burst_size = Some(8);
        caps
    }
}

fn now() -> Instant {
    let ms = ticks().saturating_mul(1000 / TIMER_HZ);
    Instant::from_millis(ms as i64)
}

// --- Stack state -------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum SockKind {
    Tcp,
    Udp,
}

struct AppSocket {
    owner: u32,
    kind: SockKind,
    handle: SocketHandle,
    local_ip: Option<Ipv4Address>,
    local_port: u16,
    peer: Option<IpEndpoint>,
    listening: bool,
    shut_rd: bool,
    shut_wr: bool,
}

struct NetState {
    iface: Interface,
    sockets: SocketSet<'static>,
    dhcp_handle: SocketHandle,
    dns_handle: SocketHandle,
    icmp_handle: SocketHandle,
    cfg: NetConfig,
    next_port: u16,
    next_ping_seq: u16,
    ping_ident: u16,
    app_sockets: Vec<Option<AppSocket>>,
    cookies: Vec<(String, String, String)>,
}

impl NetState {
    fn new() -> Self {
        let status = nic::info();
        let mac = status.mac;
        let mut iface_cfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        iface_cfg.random_seed = 0x5255_5354_0000_0000 ^ ticks();
        let mut device = NicDevice;
        let iface = Interface::new(iface_cfg, &mut device, now());
        let mut sockets: SocketSet<'static> = SocketSet::new(Vec::new());
        let dhcp_handle = sockets.add(dhcpv4::Socket::new());
        let dns_queries: Vec<Option<dns::DnsQuery>> = Vec::new();
        let dns_handle = sockets.add(dns::Socket::new(&[], dns_queries));
        let icmp_rx = icmp::PacketBuffer::new(
            vec![icmp::PacketMetadata::EMPTY; 8],
            vec![0u8; 2048],
        );
        let icmp_tx = icmp::PacketBuffer::new(
            vec![icmp::PacketMetadata::EMPTY; 8],
            vec![0u8; 2048],
        );
        let icmp_handle = sockets.add(icmp::Socket::new(icmp_rx, icmp_tx));
        let _ = sockets
            .get_mut::<icmp::Socket>(icmp_handle)
            .bind(icmp::Endpoint::Ident(0x1337));
        Self {
            iface,
            sockets,
            dhcp_handle,
            dns_handle,
            icmp_handle,
            cfg: NetConfig::empty(),
            next_port: 49152,
            next_ping_seq: 1,
            ping_ident: 0x1337,
            app_sockets: Vec::new(),
            cookies: Vec::new(),
        }
    }

    fn alloc_port(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port = if p >= 65000 { 49152 } else { p + 1 };
        p
    }

    fn poll_net(&mut self) {
        let ts = now();
        self.iface.poll(ts, &mut NicDevice, &mut self.sockets);
        self.handle_dhcp_event();
    }

    fn handle_dhcp_event(&mut self) {
        enum Ev {
            Configured {
                cidr: Ipv4Cidr,
                router: Option<Ipv4Address>,
                dns: Vec<IpAddress>,
                server: Ipv4Address,
            },
            Deconfigured,
        }
        let ev = {
            let sock = self.sockets.get_mut::<dhcpv4::Socket>(self.dhcp_handle);
            match sock.poll() {
                Some(dhcpv4::Event::Configured(cfg)) => Some(Ev::Configured {
                    cidr: cfg.address,
                    router: cfg.router,
                    dns: cfg
                        .dns_servers
                        .iter()
                        .map(|a| IpAddress::Ipv4(*a))
                        .collect(),
                    server: cfg.server.address,
                }),
                Some(dhcpv4::Event::Deconfigured) => Some(Ev::Deconfigured),
                None => None,
            }
        };
        match ev {
            Some(Ev::Configured { cidr, router, dns, server }) => {
                let ip = cidr.address().octets();
                let netmask = prefix_to_mask(cidr.prefix_len());
                let gateway = router.map(|r| r.octets()).unwrap_or([0; 4]);
                let dns_ip = dns
                    .first()
                    .and_then(|a| match a {
                        IpAddress::Ipv4(v) => Some(v.octets()),
                        _ => None,
                    })
                    .unwrap_or([0; 4]);
                self.cfg = NetConfig {
                    dhcp_ok: true,
                    ip,
                    netmask,
                    gateway,
                    dns: dns_ip,
                    server_ip: server.octets(),
                };
                self.iface.update_ip_addrs(|addrs| {
                    addrs.clear();
                    let _ = addrs.push(IpCidr::Ipv4(cidr));
                });
                if let Some(gw) = router {
                    let _ = self.iface.routes_mut().add_default_ipv4_route(gw);
                }
                let dns_sock = self.sockets.get_mut::<dns::Socket>(self.dns_handle);
                dns_sock.update_servers(&dns);
                serial::_print(format_args!(
                    "[ OK ] DHCP lease (smoltcp): IP={} GW={} DNS={}\n",
                    format_ip(ip),
                    format_ip(gateway),
                    format_ip(dns_ip)
                ));
            }
            Some(Ev::Deconfigured) => {
                self.cfg.dhcp_ok = false;
                self.iface.update_ip_addrs(|addrs| addrs.clear());
            }
            None => {}
        }
    }

    fn set_cookie(&mut self, domain: &str, name: &str, value: &str) {
        if domain.is_empty() || name.is_empty() {
            return;
        }
        if let Some(slot) = self
            .cookies
            .iter_mut()
            .find(|(d, n, _)| d == domain && n == name)
        {
            slot.2 = String::from(value);
            return;
        }
        if self.cookies.len() >= 96 {
            self.cookies.remove(0);
        }
        self.cookies
            .push((String::from(domain), String::from(name), String::from(value)));
    }

    fn cookies_for(&self, host: &str) -> String {
        let mut out = String::new();
        for (domain, name, value) in &self.cookies {
            if domain_matches(host, domain) {
                if !out.is_empty() {
                    out.push_str("; ");
                }
                out.push_str(name);
                out.push('=');
                out.push_str(value);
            }
        }
        out
    }
}

fn prefix_to_mask(prefix: u8) -> [u8; 4] {
    let mut mask = [0u8; 4];
    for (i, b) in mask.iter_mut().enumerate() {
        let bits = (prefix as i32 - (i as i32) * 8).clamp(0, 8) as u8;
        *b = if bits == 0 { 0 } else { (!0u8) << (8 - bits) };
    }
    mask
}

struct NetLock {
    locked: AtomicBool,
    data: core::cell::UnsafeCell<Option<NetState>>,
}

unsafe impl Sync for NetLock {}

impl NetLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: core::cell::UnsafeCell::new(None),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Option<NetState>) -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let r = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        r
    }

    /// Runs `f` with an initialized stack; returns None when no NIC is present.
    fn ensure<R>(&self, f: impl FnOnce(&mut NetState) -> R) -> Option<R> {
        self.with(|slot| {
            if slot.is_none() {
                if !nic::info().present {
                    return None;
                }
                *slot = Some(NetState::new());
            }
            slot.as_mut().map(f)
        })
    }
}

static NET: NetLock = NetLock::new();

pub fn config() -> NetConfig {
    NET.with(|slot| slot.as_ref().map(|s| s.cfg).unwrap_or(NetConfig::empty()))
}

pub fn format_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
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

/// Pumps the smoltcp interface (ingress + egress + timers) and handles DHCP events.
pub fn poll() {
    let _ = NET.ensure(|s| s.poll_net());
}

fn ipv4_from_bytes(b: [u8; 4]) -> Ipv4Address {
    Ipv4Address::new(b[0], b[1], b[2], b[3])
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

// --- DHCP job ----------------------------------------------------------------

pub struct DhcpJob {
    started_at: u64,
    timeout: u64,
}

impl DhcpJob {
    pub fn start(timeout_ticks: u64) -> Result<Self, &'static str> {
        if !nic::info().present {
            return Err("No supported NIC found");
        }
        if NET.ensure(|s| s.poll_net()).is_none() {
            return Err("No supported NIC found");
        }
        Ok(Self {
            started_at: ticks(),
            timeout: timeout_ticks,
        })
    }

    pub fn step(&mut self) -> JobPoll<NetConfig> {
        let _ = NET.ensure(|s| s.poll_net());
        let cfg = config();
        if cfg.dhcp_ok {
            return JobPoll::Done(Ok(cfg));
        }
        if ticks().saturating_sub(self.started_at) >= self.timeout {
            return JobPoll::Done(Err(String::from("DHCP timeout")));
        }
        JobPoll::Pending(String::from("DHCP: waiting for lease..."))
    }
}

// --- ICMP ping job -----------------------------------------------------------

pub struct PingJob {
    target: Ipv4Address,
    seq: u16,
    ident: u16,
    sent_at: Option<u64>,
    last_send: u64,
    started_at: u64,
    timeout: u64,
}

impl PingJob {
    pub fn start(target_ip: [u8; 4], timeout_ticks: u64) -> Result<Self, &'static str> {
        if !config().dhcp_ok {
            return Err("No IP (run DHCP first)");
        }
        let (ident, seq) = NET
            .ensure(|s| {
                let seq = s.next_ping_seq;
                s.next_ping_seq = seq.wrapping_add(1);
                (s.ping_ident, seq)
            })
            .ok_or("No supported NIC found")?;
        Ok(Self {
            target: ipv4_from_bytes(target_ip),
            seq,
            ident,
            sent_at: None,
            last_send: 0,
            started_at: ticks(),
            timeout: timeout_ticks,
        })
    }

    fn send_echo(&mut self) -> Result<(), String> {
        let mut icmp = Vec::with_capacity(24);
        icmp.extend_from_slice(&[8, 0, 0, 0]);
        icmp.extend_from_slice(&self.ident.to_be_bytes());
        icmp.extend_from_slice(&self.seq.to_be_bytes());
        icmp.extend_from_slice(b"rust-os-ping");
        let csum = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        let target = self.target;
        let sent = NET
            .ensure(|s| {
                s.poll_net();
                let sock = s.sockets.get_mut::<icmp::Socket>(s.icmp_handle);
                sock.send_slice(&icmp, IpAddress::Ipv4(target)).is_ok()
            })
            .unwrap_or(false);
        if !sent {
            return Err(String::from("Ping send failed"));
        }
        let now_tick = ticks();
        if self.sent_at.is_none() {
            self.sent_at = Some(now_tick);
        }
        self.last_send = now_tick;
        Ok(())
    }

    pub fn step(&mut self) -> JobPoll<u64> {
        let now_tick = ticks();
        if self.sent_at.is_none() {
            if let Err(e) = self.send_echo() {
                return JobPoll::Done(Err(e));
            }
            return JobPoll::Pending(format!("Pinging {}...", format_ip(self.target.octets())));
        }
        let reply = NET.ensure(|s| {
            s.poll_net();
            let sock = s.sockets.get_mut::<icmp::Socket>(s.icmp_handle);
            let mut found = false;
            while let Ok((data, _)) = sock.recv() {
                if data.len() >= 8
                    && data[0] == 0
                    && u16::from_be_bytes([data[4], data[5]]) == self.ident
                    && u16::from_be_bytes([data[6], data[7]]) == self.seq
                {
                    found = true;
                }
            }
            found
        });
        if reply == Some(true) {
            let sent = self.sent_at.unwrap_or(now_tick);
            let ms = now_tick.saturating_sub(sent).saturating_mul(1000) / TIMER_HZ;
            return JobPoll::Done(Ok(ms));
        }
        if now_tick.saturating_sub(self.started_at) >= self.timeout {
            return JobPoll::Done(Err(String::from("Ping timed out")));
        }
        if now_tick.saturating_sub(self.last_send) >= TIMER_HZ {
            if let Err(e) = self.send_echo() {
                return JobPoll::Done(Err(e));
            }
        }
        JobPoll::Pending(format!("Pinging {}...", format_ip(self.target.octets())))
    }
}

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
fn domain_matches(host: &str, domain: &str) -> bool {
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
    NET.ensure(|s| {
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
    NET.ensure(|s| {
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

fn dns_start(host: &str) -> Result<dns::QueryHandle, String> {
    NET.ensure(|s| {
        let NetState {
            iface,
            sockets,
            dns_handle,
            ..
        } = s;
        let dns_sock = sockets.get_mut::<dns::Socket>(*dns_handle);
        dns_sock
            .start_query(iface.context(), host, smoltcp::wire::DnsQueryType::A)
            .map_err(|e| format!("DNS error: {}", e))
    })
    .unwrap_or_else(|| Err(String::from("Network offline")))
}

enum DnsLookup {
    Pending,
    Ready(Ipv4Address),
    Failed,
}

fn dns_poll(query: dns::QueryHandle) -> DnsLookup {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return DnsLookup::Failed;
        };
        let dns_sock = s.sockets.get_mut::<dns::Socket>(s.dns_handle);
        match dns_sock.get_query_result(query) {
            Ok(addrs) => {
                for a in addrs.iter() {
                    if let IpAddress::Ipv4(v) = a {
                        return DnsLookup::Ready(*v);
                    }
                }
                DnsLookup::Failed
            }
            Err(dns::GetQueryResultError::Pending) => DnsLookup::Pending,
            Err(dns::GetQueryResultError::Failed) => DnsLookup::Failed,
        }
    })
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
        let _ = NET.ensure(|s| s.poll_net());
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

// --- Ring-3 socket table -----------------------------------------------------

/// Creates a new application socket owned by `owner`; returns its table index.
pub fn sock_create(owner: u32, ty: u64) -> Option<u32> {
    NET.ensure(|s| {
        let entry = match ty {
            SOCK_STREAM => {
                let socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
                    tcp::SocketBuffer::new(vec![0u8; 8 * 1024]),
                );
                AppSocket {
                    owner,
                    kind: SockKind::Tcp,
                    handle: s.sockets.add(socket),
                    local_ip: None,
                    local_port: 0,
                    peer: None,
                    listening: false,
                    shut_rd: false,
                    shut_wr: false,
                }
            }
            SOCK_DGRAM => {
                let rx = udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; 8],
                    vec![0u8; 8 * 1024],
                );
                let tx = udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; 8],
                    vec![0u8; 8 * 1024],
                );
                AppSocket {
                    owner,
                    kind: SockKind::Udp,
                    handle: s.sockets.add(udp::Socket::new(rx, tx)),
                    local_ip: None,
                    local_port: 0,
                    peer: None,
                    listening: false,
                    shut_rd: false,
                    shut_wr: false,
                }
            }
            _ => return None,
        };
        let slot = s
            .app_sockets
            .iter_mut()
            .position(|e| e.is_none())
            .or_else(|| {
                s.app_sockets.push(None);
                Some(s.app_sockets.len() - 1)
            })?;
        s.app_sockets[slot] = Some(entry);
        Some(slot as u32)
    })
    .flatten()
}

pub fn sock_bind(idx: u32, ip: Option<Ipv4Address>, port: u16) -> i32 {
    let r = NET.ensure(|s| {
        let port = if port == 0 { s.alloc_port() } else { port };
        let NetState {
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        else {
            return -1;
        };
        match entry.kind {
            SockKind::Udp => {
                let ep = IpListenEndpoint {
                    addr: ip.map(IpAddress::Ipv4),
                    port,
                };
                let sock = sockets.get_mut::<udp::Socket>(entry.handle);
                if sock.bind(ep).is_err() {
                    return -1;
                }
                entry.local_ip = ip;
                entry.local_port = port;
            }
            SockKind::Tcp => {
                entry.local_ip = ip;
                entry.local_port = port;
            }
        }
        0
    });
    r.unwrap_or(-1)
}

pub const SOCK_PENDING: i32 = 1;
pub const SOCK_OK: i32 = 0;
pub const SOCK_ERR: i32 = -1;
pub const SOCK_ACCEPT_PENDING: i32 = -2;

/// Starts a TCP connect (or records the UDP peer). Returns `SOCK_PENDING` while
/// the TCP handshake is in progress.
pub fn sock_connect(idx: u32, ip: Ipv4Address, port: u16) -> i32 {
    NET.ensure(|s| {
        let ephemeral = if s.next_port == 0 { 49152 } else { s.alloc_port() };
        let NetState {
            iface,
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        else {
            return SOCK_ERR;
        };
        match entry.kind {
            SockKind::Udp => {
                entry.peer = Some(IpEndpoint::new(IpAddress::Ipv4(ip), port));
                SOCK_OK
            }
            SockKind::Tcp => {
                let state = sockets.get::<tcp::Socket>(entry.handle).state();
                if state == tcp::State::Established {
                    return SOCK_OK;
                }
                if state != tcp::State::Closed && state != tcp::State::TimeWait {
                    return SOCK_PENDING;
                }
                let local_port = if entry.local_port == 0 {
                    entry.local_port = ephemeral;
                    ephemeral
                } else {
                    entry.local_port
                };
                let local_ip = entry.local_ip;
                let handle = entry.handle;
                let sock = sockets.get_mut::<tcp::Socket>(handle);
                let remote = IpEndpoint::new(IpAddress::Ipv4(ip), port);
                let local = IpListenEndpoint {
                    addr: local_ip.map(IpAddress::Ipv4),
                    port: local_port,
                };
                match sock.connect(iface.context(), remote, local) {
                    Ok(()) => SOCK_PENDING,
                    Err(_) => SOCK_ERR,
                }
            }
        }
    })
    .unwrap_or(SOCK_ERR)
}

pub fn sock_connect_poll(idx: u32) -> i32 {
    let _ = NET.ensure(|s| s.poll_net());
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return SOCK_ERR;
        };
        let NetState {
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get(idx as usize)
            .and_then(|e| e.as_ref())
        else {
            return SOCK_ERR;
        };
        match entry.kind {
            SockKind::Udp => SOCK_OK,
            SockKind::Tcp => match sockets.get::<tcp::Socket>(entry.handle).state() {
                tcp::State::Established => SOCK_OK,
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::SynReceived => SOCK_ERR,
                _ => SOCK_PENDING,
            },
        }
    })
}

pub fn sock_listen(idx: u32) -> i32 {
    NET.ensure(|s| {
        let ephemeral = if s.next_port == 0 { 49152 } else { s.alloc_port() };
        let NetState {
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        else {
            return SOCK_ERR;
        };
        match entry.kind {
            SockKind::Udp => SOCK_OK,
            SockKind::Tcp => {
                if entry.local_port == 0 {
                    entry.local_port = ephemeral;
                }
                let local = IpListenEndpoint {
                    addr: entry.local_ip.map(IpAddress::Ipv4),
                    port: entry.local_port,
                };
                let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
                if sock.listen(local).is_err() {
                    return SOCK_ERR;
                }
                entry.listening = true;
                SOCK_OK
            }
        }
    })
    .unwrap_or(SOCK_ERR)
}

/// Polls a listening TCP socket. When a connection arrives the listening handle is
/// handed over as an accepted socket (returned index) and a fresh listener is
/// installed in its place.
pub fn sock_accept_poll(idx: u32) -> i32 {
    let _ = NET.ensure(|s| s.poll_net());
    NET.ensure(|s| {
        let Some(ready) = ({
            let e = s.app_sockets.get(idx as usize).and_then(|e| e.as_ref());
            match e {
                Some(e) if e.kind == SockKind::Tcp => Some((
                    e.handle,
                    e.local_ip,
                    e.local_port,
                    e.owner,
                    s.sockets.get::<tcp::Socket>(e.handle).state(),
                    s.sockets.get::<tcp::Socket>(e.handle).remote_endpoint(),
                )),
                Some(_) => None,
                None => return SOCK_ERR,
            }
        }) else {
            return SOCK_ERR;
        };
        let (accepted_handle, local_ip, local_port, owner, state, peer) = ready;
        match state {
            tcp::State::Established | tcp::State::CloseWait => {}
            tcp::State::Closed | tcp::State::TimeWait => return SOCK_ERR,
            _ => return SOCK_ACCEPT_PENDING,
        }
        let new_listener = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 8 * 1024]),
        );
        let new_handle = s.sockets.add(new_listener);
        let local = IpListenEndpoint {
            addr: local_ip.map(IpAddress::Ipv4),
            port: local_port,
        };
        if s.sockets
            .get_mut::<tcp::Socket>(new_handle)
            .listen(local)
            .is_err()
        {
            let _ = s.sockets.remove(new_handle);
            return SOCK_ERR;
        }
        if let Some(listener) = s
            .app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        {
            listener.handle = new_handle;
            listener.listening = true;
        }
        let accepted = AppSocket {
            owner,
            kind: SockKind::Tcp,
            handle: accepted_handle,
            local_ip,
            local_port,
            peer,
            listening: false,
            shut_rd: false,
            shut_wr: false,
        };
        let slot = match s.app_sockets.iter_mut().position(|e| e.is_none()) {
            Some(i) => i,
            None => {
                s.app_sockets.push(None);
                s.app_sockets.len() - 1
            }
        };
        s.app_sockets[slot] = Some(accepted);
        slot as i32
    })
    .unwrap_or(SOCK_ERR)
}

pub fn sock_peer(idx: u32) -> Option<(Ipv4Address, u16)> {
    NET.with(|slot| {
        let s = slot.as_ref()?;
        let entry = s.app_sockets.get(idx as usize)?.as_ref()?;
        if let Some(ep) = entry.peer {
            if let IpAddress::Ipv4(v) = ep.addr {
                return Some((v, ep.port));
            }
        }
        if entry.kind != SockKind::Tcp {
            return None;
        }
        let sock = s.sockets.get::<tcp::Socket>(entry.handle);
        sock.remote_endpoint().and_then(|ep| match ep.addr {
            IpAddress::Ipv4(v) => Some((v, ep.port)),
            _ => None,
        })
    })
}

/// Attempts to send; returns the number of bytes queued (0 when the socket
/// buffer is full or not connected).
pub fn sock_send(idx: u32, data: &[u8]) -> i32 {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return SOCK_ERR;
        };
        let NetState {
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        else {
            return SOCK_ERR;
        };
        match entry.kind {
            SockKind::Tcp => {
                let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
                if !sock.can_send() {
                    return 0;
                }
                match sock.send_slice(data) {
                    Ok(n) => n as i32,
                    Err(_) => 0,
                }
            }
            SockKind::Udp => {
                let Some(peer) = entry.peer else {
                    return SOCK_ERR;
                };
                let sock = sockets.get_mut::<udp::Socket>(entry.handle);
                match sock.send_slice(data, peer) {
                    Ok(()) => data.len() as i32,
                    Err(_) => SOCK_ERR,
                }
            }
        }
    })
}

pub fn sock_send_to(idx: u32, data: &[u8], ip: Ipv4Address, port: u16) -> i32 {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return SOCK_ERR;
        };
        let NetState {
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        else {
            return SOCK_ERR;
        };
        if entry.kind == SockKind::Tcp {
            return SOCK_ERR;
        }
        let peer = IpEndpoint::new(IpAddress::Ipv4(ip), port);
        let sock = sockets.get_mut::<udp::Socket>(entry.handle);
        match sock.send_slice(data, peer) {
            Ok(()) => data.len() as i32,
            Err(_) => SOCK_ERR,
        }
    })
}

pub enum RecvOutcome {
    Data(usize, Option<(Ipv4Address, u16)>),
    Eof,
    Pending,
    Error,
}

pub fn sock_recv(idx: u32, buf: &mut [u8]) -> RecvOutcome {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return RecvOutcome::Error;
        };
        let NetState {
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        else {
            return RecvOutcome::Error;
        };
        if entry.shut_rd {
            return RecvOutcome::Eof;
        }
        match entry.kind {
            SockKind::Tcp => {
                let state = sockets.get::<tcp::Socket>(entry.handle).state();
                let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
                if sock.can_recv() {
                    return match sock.recv_slice(buf) {
                        Ok(n) => RecvOutcome::Data(n, None),
                        Err(_) => RecvOutcome::Error,
                    };
                }
                if matches!(
                    state,
                    tcp::State::Closed | tcp::State::TimeWait | tcp::State::CloseWait
                ) {
                    RecvOutcome::Eof
                } else {
                    RecvOutcome::Pending
                }
            }
            SockKind::Udp => {
                let sock = sockets.get_mut::<udp::Socket>(entry.handle);
                if sock.can_recv() {
                    match sock.recv_slice(buf) {
                        Ok((n, meta)) => {
                            let peer = match meta.endpoint.addr {
                                IpAddress::Ipv4(v) => Some((v, meta.endpoint.port)),
                                _ => None,
                            };
                            RecvOutcome::Data(n, peer)
                        }
                        Err(udp::RecvError::Truncated) => RecvOutcome::Error,
                        Err(_) => RecvOutcome::Pending,
                    }
                } else {
                    RecvOutcome::Pending
                }
            }
        }
    })
}

pub fn sock_shutdown(idx: u32, how: u64) -> i32 {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return SOCK_ERR;
        };
        let NetState {
            sockets,
            app_sockets,
            ..
        } = s;
        let Some(entry) = app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.as_mut())
        else {
            return SOCK_ERR;
        };
        if how == 0 || how == 2 {
            entry.shut_rd = true;
        }
        if how == 1 || how == 2 {
            if entry.kind == SockKind::Tcp {
                let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
                sock.close();
            }
            entry.shut_wr = true;
        }
        0
    })
}

/// Releases a socket entry back to the pool (called on `close`/task exit).
pub fn sock_close(idx: u32) {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return;
        };
        let Some(entry) = s
            .app_sockets
            .get_mut(idx as usize)
            .and_then(|e| e.take())
        else {
            return;
        };
        if entry.kind == SockKind::Tcp {
            let sock = s.sockets.get_mut::<tcp::Socket>(entry.handle);
            sock.abort();
        }
        let _ = s.sockets.remove(entry.handle);
    });
}


/// Non-blocking readiness check for `select`: true when a read would return data
/// (or EOF) immediately.
pub fn sock_readable(idx: u32) -> Option<bool> {
    NET.with(|slot| {
        let s = slot.as_mut()?;
        let entry = s.app_sockets.get(idx as usize)?.as_ref()?;
        match entry.kind {
            SockKind::Tcp => {
                let sock = s.sockets.get::<tcp::Socket>(entry.handle);
                let st = sock.state();
                Some(
                    sock.can_recv()
                        || matches!(
                            st,
                            tcp::State::Closed | tcp::State::TimeWait | tcp::State::CloseWait
                        ),
                )
            }
            SockKind::Udp => Some(s.sockets.get::<udp::Socket>(entry.handle).can_recv()),
        }
    })
}

/// Non-blocking readiness check for `select`: true when a write would not block.
pub fn sock_writable(idx: u32) -> Option<bool> {
    NET.with(|slot| {
        let s = slot.as_mut()?;
        let entry = s.app_sockets.get(idx as usize)?.as_ref()?;
        match entry.kind {
            SockKind::Tcp => {
                let sock = s.sockets.get::<tcp::Socket>(entry.handle);
                Some(sock.state() == tcp::State::Established)
            }
            SockKind::Udp => Some(s.sockets.get::<udp::Socket>(entry.handle).can_send()),
        }
    })
}

/// Resolves `host` (dotted IPv4 literal or DNS name) to an IPv4 address using the
/// kernel smoltcp DNS resolver, waiting up to `timeout_ticks` timer ticks.
pub fn resolve_host(host: &str, timeout_ticks: u64) -> Option<[u8; 4]> {
    if let Some(ip) = parse_ipv4(host) {
        return Some(ip);
    }
    let query = dns_start(host).ok()?;
    let start = ticks();
    loop {
        let _ = NET.ensure(|s| s.poll_net());
        match dns_poll(query) {
            DnsLookup::Ready(ip) => return Some(ip.octets()),
            DnsLookup::Failed => return None,
            DnsLookup::Pending => {}
        }
        if ticks().saturating_sub(start) >= timeout_ticks {
            return None;
        }
        unsafe {
            core::arch::asm!("sti; hlt; cli", options(nomem, nostack));
        }
    }
}

/// Closes every socket owned by `pid` (used when a task exits).
pub fn sock_close_owner(pid: u32) {
    NET.with(|slot| {
        let Some(s) = slot.as_mut() else {
            return;
        };
        for i in 0..s.app_sockets.len() {
            let owned = s.app_sockets[i]
                .as_ref()
                .map(|e| e.owner == pid)
                .unwrap_or(false);
            if owned {
                if let Some(entry) = s.app_sockets[i].take() {
                    if entry.kind == SockKind::Tcp {
                        s.sockets.get_mut::<tcp::Socket>(entry.handle).abort();
                    }
                    let _ = s.sockets.remove(entry.handle);
                }
            }
        }
    });
}
