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

mod dhcp;
mod http;
mod ping;

pub use dhcp::*;
pub use http::*;
pub use ping::*;

use http::domain_matches;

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
