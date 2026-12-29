//! Non-blocking zero-dependency network stack over the unified NIC manager:
//! Ethernet II, ARP, IPv4, ICMP (ping), UDP, DHCP client, DNS resolver, and TCP HTTP/1.0 GET.
//!
//! All interactive operations (`DhcpJob`, `PingJob`, `HttpJob`) advance via `.step()`
//! so the GUI remains 100% responsive with animated spinners and progress bars.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use crate::interrupts::{TIMER_HZ, ticks};
use crate::{nic, serial, tls, version};

const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV4: u16 = 0x0800;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

const BROADCAST_MAC: [u8; 6] = [0xFF; 6];
const MAX_HTTP_BODY: usize = 16 * 1024 * 1024;
const MAX_RX_QUEUE: usize = 128;

static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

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

struct NetState {
    config: NetConfig,
    arp_cache: [([u8; 4], [u8; 6], bool); 16],
    arp_next: usize,
    ephemeral_port: u16,
    ping_seq: u16,
    dhcp_rx: VecDeque<Vec<u8>>,
    icmp_rx: VecDeque<Vec<u8>>,
    dns_rx: VecDeque<Vec<u8>>,
    tcp_rx: VecDeque<Vec<u8>>,
    /// Persistent cookies as (domain, name, value); sent on later requests.
    cookies: Vec<(String, String, String)>,
}

impl NetState {
    const fn new() -> Self {
        Self {
            config: NetConfig::empty(),
            arp_cache: [([0; 4], [0; 6], false); 16],
            arp_next: 0,
            ephemeral_port: 49152,
            ping_seq: 1,
            dhcp_rx: VecDeque::new(),
            icmp_rx: VecDeque::new(),
            dns_rx: VecDeque::new(),
            tcp_rx: VecDeque::new(),
            cookies: Vec::new(),
        }
    }

    fn set_cookie(&mut self, domain: &str, name: &str, value: &str) {
        if domain.is_empty() || name.is_empty() {
            return;
        }
        if let Some(slot) = self.cookies.iter_mut().find(|(d, n, _)| d == domain && n == name) {
            slot.2 = String::from(value);
            return;
        }
        if self.cookies.len() >= 96 {
            self.cookies.remove(0);
        }
        self.cookies.push((String::from(domain), String::from(name), String::from(value)));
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

    fn set_arp(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        for entry in &mut self.arp_cache {
            if entry.2 && entry.0 == ip {
                entry.1 = mac;
                return;
            }
        }
        self.arp_cache[self.arp_next] = (ip, mac, true);
        self.arp_next = (self.arp_next + 1) % self.arp_cache.len();
    }

    fn lookup_arp(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        for entry in &self.arp_cache {
            if entry.2 && entry.0 == ip {
                return Some(entry.1);
            }
        }
        None
    }

    fn next_port(&mut self) -> u16 {
        let p = self.ephemeral_port;
        self.ephemeral_port = if p >= 65000 { 49152 } else { p + 1 };
        p
    }
}

struct NetLock {
    locked: AtomicBool,
    data: UnsafeCell<NetState>,
}

unsafe impl Sync for NetLock {}

impl NetLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(NetState::new()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut NetState) -> R) -> R {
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
}

static NET: NetLock = NetLock::new();

pub fn config() -> NetConfig {
    NET.with(|s| s.config)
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

fn tcp_udp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += proto as u32;
    sum += segment.len() as u32;

    let mut i = 0;
    while i + 1 < segment.len() {
        sum += u16::from_be_bytes([segment[i], segment[i + 1]]) as u32;
        i += 2;
    }
    if i < segment.len() {
        sum += (segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn send_eth(dst_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> bool {
    let src_mac = nic::mac_addr();
    let mut frame = Vec::with_capacity(14 + payload.len().max(46));
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    while frame.len() < 60 {
        frame.push(0);
    }
    nic::send_frame(&frame)
}

fn send_arp_reply(dst_mac: [u8; 6], dst_ip: [u8; 4], my_ip: [u8; 4]) {
    let my_mac = nic::mac_addr();
    let mut pkt = [0u8; 28];
    pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    pkt[4] = 6;
    pkt[5] = 4;
    pkt[6..8].copy_from_slice(&2u16.to_be_bytes());
    pkt[8..14].copy_from_slice(&my_mac);
    pkt[14..18].copy_from_slice(&my_ip);
    pkt[18..24].copy_from_slice(&dst_mac);
    pkt[24..28].copy_from_slice(&dst_ip);
    send_eth(dst_mac, ETHERTYPE_ARP, &pkt);
}

fn send_arp_request(target_ip: [u8; 4], my_ip: [u8; 4]) {
    let my_mac = nic::mac_addr();
    let mut pkt = [0u8; 28];
    pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    pkt[4] = 6;
    pkt[5] = 4;
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
    pkt[8..14].copy_from_slice(&my_mac);
    pkt[14..18].copy_from_slice(&my_ip);
    pkt[18..24].copy_from_slice(&[0; 6]);
    pkt[24..28].copy_from_slice(&target_ip);
    send_eth(BROADCAST_MAC, ETHERTYPE_ARP, &pkt);
}

fn build_ipv4_packet(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    let ip_id = NEXT_IP_ID.fetch_add(1, Ordering::Relaxed);
    pkt.extend_from_slice(&ip_id.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(proto);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    let csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn send_udp_raw(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    src_port: u16,
    dst_port: u16,
    data: &[u8],
) -> bool {
    let udp_len = (8 + data.len()) as u16;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(data);
    let csum = tcp_udp_checksum(src_ip, dst_ip, IP_PROTO_UDP, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    let ip_pkt = build_ipv4_packet(src_ip, dst_ip, IP_PROTO_UDP, &udp);
    send_eth(dst_mac, ETHERTYPE_IPV4, &ip_pkt)
}

fn push_bounded(q: &mut VecDeque<Vec<u8>>, frame: Vec<u8>) {
    if q.len() >= MAX_RX_QUEUE {
        q.pop_front();
    }
    q.push_back(frame);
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

/// Saves every Set-Cookie header of a response under the request host
/// (or the cookie's own Domain attribute when it is a suffix of the host).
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
    NET.with(|s| {
        for (domain, name, value) in parsed {
            s.set_cookie(&domain, &name, &value);
        }
    });
}

fn cookies_for_host(host: &str) -> String {
    NET.with(|s| s.cookies_for(host))
}

fn dispatch_frame(frame: Vec<u8>) {
    if frame.len() < 14 {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let payload = &frame[14..];

    if ethertype == ETHERTYPE_ARP && payload.len() >= 28 {
        let op = u16::from_be_bytes([payload[6], payload[7]]);
        let mut sender_mac = [0u8; 6];
        let mut sender_ip = [0u8; 4];
        let mut target_ip = [0u8; 4];
        sender_mac.copy_from_slice(&payload[8..14]);
        sender_ip.copy_from_slice(&payload[14..18]);
        target_ip.copy_from_slice(&payload[24..28]);

        let my_ip = NET.with(|s| {
            s.set_arp(sender_ip, sender_mac);
            s.config.ip
        });
        if op == 1 && my_ip != [0; 4] && target_ip == my_ip {
            send_arp_reply(sender_mac, sender_ip, my_ip);
        }
    } else if ethertype == ETHERTYPE_IPV4 && payload.len() >= 20 {
        let ihl = ((payload[0] & 0x0F) as usize) * 4;
        if ihl < 20 || payload.len() < ihl {
            return;
        }
        let proto = payload[9];
        let mut src_ip = [0u8; 4];
        let mut dst_ip = [0u8; 4];
        src_ip.copy_from_slice(&payload[12..16]);
        dst_ip.copy_from_slice(&payload[16..20]);
        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&frame[6..12]);
        let my_ip = NET.with(|s| {
            s.set_arp(src_ip, src_mac);
            s.config.ip
        });

        match proto {
            IP_PROTO_ICMP => {
                // Respect the IPv4 total length (strips Ethernet padding) and ignore fragments.
                let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
                let frag = u16::from_be_bytes([payload[6], payload[7]]);
                if (frag & 0x3FFF) != 0 || total_len < ihl + 8 || total_len > payload.len() {
                    return;
                }
                let icmp = &payload[ihl..total_len];
                if icmp[0] == 8 && dst_ip == my_ip && my_ip != [0; 4] {
                    let mut reply = Vec::from(icmp);
                    reply[0] = 0;
                    reply[2] = 0;
                    reply[3] = 0;
                    let csum = internet_checksum(&reply);
                    reply[2..4].copy_from_slice(&csum.to_be_bytes());
                    let ip_pkt = build_ipv4_packet(my_ip, src_ip, IP_PROTO_ICMP, &reply);
                    send_eth(src_mac, ETHERTYPE_IPV4, &ip_pkt);
                } else if icmp[0] == 0 {
                    NET.with(|s| push_bounded(&mut s.icmp_rx, frame));
                }
            }
            IP_PROTO_UDP if payload.len() >= ihl + 8 => {
                let udp = &payload[ihl..];
                let dport = u16::from_be_bytes([udp[2], udp[3]]);
                if dport == 68 {
                    NET.with(|s| push_bounded(&mut s.dhcp_rx, frame));
                } else {
                    NET.with(|s| push_bounded(&mut s.dns_rx, frame));
                }
            }
            IP_PROTO_TCP if payload.len() >= ihl + 20 => {
                NET.with(|s| push_bounded(&mut s.tcp_rx, frame));
            }
            _ => {}
        }
    }
}

fn pump_rx(max_frames: usize) {
    for _ in 0..max_frames {
        let Some(frame) = nic::recv_frame() else {
            break;
        };
        dispatch_frame(frame);
    }
}

fn pop_dhcp_frame() -> Option<Vec<u8>> {
    NET.with(|s| s.dhcp_rx.pop_front())
}

fn pop_icmp_frame() -> Option<Vec<u8>> {
    NET.with(|s| s.icmp_rx.pop_front())
}

fn pop_dns_frame() -> Option<Vec<u8>> {
    NET.with(|s| s.dns_rx.pop_front())
}

fn pop_tcp_frame() -> Option<Vec<u8>> {
    NET.with(|s| s.tcp_rx.pop_front())
}

pub fn poll() {
    pump_rx(16);
}

fn next_hop(dst_ip: [u8; 4], cfg: NetConfig) -> [u8; 4] {
    for i in 0..4 {
        if (dst_ip[i] & cfg.netmask[i]) != (cfg.ip[i] & cfg.netmask[i]) {
            return cfg.gateway;
        }
    }
    dst_ip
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

// --- DHCP Packet Helpers ---
fn build_dhcp_packet(
    xid: u32,
    mac: [u8; 6],
    msg_type: u8,
    req_ip: Option<[u8; 4]>,
    server_ip: Option<[u8; 4]>,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1;
    pkt[1] = 1;
    pkt[2] = 6;
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&[99, 130, 83, 99]);

    pkt.extend_from_slice(&[53, 1, msg_type]);
    if let Some(ip) = req_ip {
        pkt.extend_from_slice(&[50, 4]);
        pkt.extend_from_slice(&ip);
    }
    if let Some(sip) = server_ip {
        pkt.extend_from_slice(&[54, 4]);
        pkt.extend_from_slice(&sip);
    }
    pkt.extend_from_slice(&[55, 3, 1, 3, 6]);
    pkt.push(255);
    pkt
}

struct DhcpReply {
    msg_type: u8,
    yiaddr: [u8; 4],
    subnet: [u8; 4],
    gateway: [u8; 4],
    dns: [u8; 4],
    server_id: [u8; 4],
}

fn parse_dhcp_reply(frame: &[u8], expected_xid: u32) -> Option<DhcpReply> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip[9] != IP_PROTO_UDP || ip.len() < ihl + 8 + 240 {
        return None;
    }
    let udp = &ip[ihl..];
    if u16::from_be_bytes([udp[2], udp[3]]) != 68 {
        return None;
    }
    let dhcp = &udp[8..];
    if dhcp[0] != 2 || u32::from_be_bytes([dhcp[4], dhcp[5], dhcp[6], dhcp[7]]) != expected_xid {
        return None;
    }
    if dhcp[236..240] != [99, 130, 83, 99] {
        return None;
    }

    let mut yiaddr = [0u8; 4];
    yiaddr.copy_from_slice(&dhcp[16..20]);
    let mut reply = DhcpReply {
        msg_type: 0,
        yiaddr,
        // Zero means "option absent"; the caller falls back to OFFER values / classful default.
        subnet: [0; 4],
        gateway: [0; 4],
        dns: [0; 4],
        server_id: [0; 4],
    };

    let mut i = 240;
    while i < dhcp.len() {
        let opt = dhcp[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= dhcp.len() {
            break;
        }
        let len = dhcp[i + 1] as usize;
        if i + 2 + len > dhcp.len() {
            break;
        }
        let val = &dhcp[i + 2..i + 2 + len];
        match opt {
            53 if len >= 1 => reply.msg_type = val[0],
            1 if len >= 4 => reply.subnet.copy_from_slice(&val[0..4]),
            3 if len >= 4 => reply.gateway.copy_from_slice(&val[0..4]),
            6 if len >= 4 => reply.dns.copy_from_slice(&val[0..4]),
            54 if len >= 4 => reply.server_id.copy_from_slice(&val[0..4]),
            _ => {}
        }
        i += 2 + len;
    }
    Some(reply)
}

// --- Non-Blocking DHCP Job ---
pub enum JobPoll<T> {
    Pending(String),
    Done(Result<T, String>),
}

enum DhcpPhase {
    WaitOffer,
    WaitAck {
        offer_net: [u8; 4],
        offer_gw: [u8; 4],
        offer_dns: [u8; 4],
        offer_srv: [u8; 4],
    },
}

pub struct DhcpJob {
    xid: u32,
    phase: DhcpPhase,
    started_at: u64,
    timeout: u64,
}

impl DhcpJob {
    pub fn start(timeout_ticks: u64) -> Result<Self, &'static str> {
        if !nic::info().present {
            return Err("No supported NIC found");
        }
        let mac = nic::mac_addr();
        let xid = 0x5255_5354u32 ^ (ticks() as u32);
        let discover = build_dhcp_packet(xid, mac, 1, None, None);
        send_udp_raw([0, 0, 0, 0], [255, 255, 255, 255], BROADCAST_MAC, 68, 67, &discover);
        Ok(Self {
            xid,
            phase: DhcpPhase::WaitOffer,
            started_at: ticks(),
            timeout: timeout_ticks,
        })
    }

    pub fn step(&mut self) -> JobPoll<NetConfig> {
        let now = ticks();
        pump_rx(16);
        for _ in 0..16 {
            let Some(frame) = pop_dhcp_frame() else {
                break;
            };
            if let Some(rep) = parse_dhcp_reply(&frame, self.xid) {
                match self.phase {
                    DhcpPhase::WaitOffer if rep.msg_type == 2 => {
                        let mac = nic::mac_addr();
                        let req = build_dhcp_packet(
                            self.xid,
                            mac,
                            3,
                            Some(rep.yiaddr),
                            Some(rep.server_id),
                        );
                        send_udp_raw(
                            [0, 0, 0, 0],
                            [255, 255, 255, 255],
                            BROADCAST_MAC,
                            68,
                            67,
                            &req,
                        );
                        self.phase = DhcpPhase::WaitAck {
                            offer_net: rep.subnet,
                            offer_gw: rep.gateway,
                            offer_dns: rep.dns,
                            offer_srv: rep.server_id,
                        };
                        self.started_at = now;
                        return JobPoll::Pending(String::from("DHCP: requesting lease..."));
                    }
                    DhcpPhase::WaitAck { offer_net, offer_gw, offer_dns, offer_srv }
                        if rep.msg_type == 5 =>
                    {
                        let netmask = if rep.subnet != [0; 4] {
                            rep.subnet
                        } else if offer_net != [0; 4] {
                            offer_net
                        } else {
                            [255, 255, 255, 0]
                        };
                        let cfg = NetConfig {
                            dhcp_ok: true,
                            ip: rep.yiaddr,
                            netmask,
                            gateway: if rep.gateway != [0; 4] { rep.gateway } else { offer_gw },
                            dns: if rep.dns != [0; 4] { rep.dns } else { offer_dns },
                            server_ip: if rep.server_id != [0; 4] {
                                rep.server_id
                            } else {
                                offer_srv
                            },
                        };
                        NET.with(|s| s.config = cfg);
                        serial::_print(format_args!(
                            "[ OK ] DHCP lease: IP={} GW={} DNS={}\n",
                            format_ip(cfg.ip),
                            format_ip(cfg.gateway),
                            format_ip(cfg.dns)
                        ));
                        return JobPoll::Done(Ok(cfg));
                    }
                    _ => {}
                }
            }
        }

        if now.saturating_sub(self.started_at) >= self.timeout {
            return JobPoll::Done(Err(String::from(match self.phase {
                DhcpPhase::WaitOffer => "DHCP timeout (no OFFER)",
                DhcpPhase::WaitAck { .. } => "DHCP timeout (no ACK)",
            })));
        }

        JobPoll::Pending(match self.phase {
            DhcpPhase::WaitOffer => String::from("DHCP: waiting for offer..."),
            DhcpPhase::WaitAck { .. } => String::from("DHCP: waiting for ACK..."),
        })
    }
}

// --- Non-Blocking ICMP Ping Job ---
enum PingPhase {
    WaitArp,
    WaitReply { seq: u16, sent_at: u64 },
}

pub struct PingJob {
    target_ip: [u8; 4],
    hop_ip: [u8; 4],
    my_ip: [u8; 4],
    phase: PingPhase,
    started_at: u64,
    last_arp: u64,
    timeout: u64,
}

impl PingJob {
    pub fn start(target_ip: [u8; 4], timeout_ticks: u64) -> Result<Self, &'static str> {
        let cfg = config();
        if !cfg.dhcp_ok {
            return Err("No IP (run DHCP first)");
        }
        let hop_ip = next_hop(target_ip, cfg);
        Ok(Self {
            target_ip,
            hop_ip,
            my_ip: cfg.ip,
            phase: PingPhase::WaitArp,
            started_at: ticks(),
            last_arp: 0,
            timeout: timeout_ticks,
        })
    }

    pub fn step(&mut self) -> JobPoll<u64> {
        let now = ticks();
        match self.phase {
            PingPhase::WaitArp => {
                if let Some(mac) = NET.with(|s| s.lookup_arp(self.hop_ip)) {
                    let seq = NET.with(|s| {
                        let v = s.ping_seq;
                        s.ping_seq = v.wrapping_add(1);
                        v
                    });
                    let mut icmp = [0u8; 16];
                    icmp[0] = 8;
                    icmp[4..6].copy_from_slice(&0x1337u16.to_be_bytes());
                    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
                    let csum = internet_checksum(&icmp);
                    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
                    let ip_pkt = build_ipv4_packet(self.my_ip, self.target_ip, IP_PROTO_ICMP, &icmp);
                    send_eth(mac, ETHERTYPE_IPV4, &ip_pkt);
                    self.phase = PingPhase::WaitReply { seq, sent_at: now };
                    return JobPoll::Pending(format!("Pinging {}...", format_ip(self.target_ip)));
                }
                if self.last_arp == 0 || now.saturating_sub(self.last_arp) >= TIMER_HZ / 3 {
                    send_arp_request(self.hop_ip, self.my_ip);
                    self.last_arp = now.max(1);
                }
                poll();
                if now.saturating_sub(self.started_at) >= self.timeout {
                    return JobPoll::Done(Err(String::from("ARP failed")));
                }
                JobPoll::Pending(format!("Resolving {}...", format_ip(self.hop_ip)))
            }
            PingPhase::WaitReply { seq, sent_at } => {
                pump_rx(16);
                for _ in 0..16 {
                    let Some(frame) = pop_icmp_frame() else {
                        break;
                    };
                    if frame.len() >= 14 + 20 + 8
                        && u16::from_be_bytes([frame[12], frame[13]]) == ETHERTYPE_IPV4
                    {
                        let ip = &frame[14..];
                        let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
                        let ihl = ((ip[0] & 0x0F) as usize) * 4;
                        let frag = u16::from_be_bytes([ip[6], ip[7]]);
                        // Only accept an unfragmented ICMP echo reply from the exact host we pinged.
                        if ihl >= 20
                            && ip[9] == IP_PROTO_ICMP
                            && (frag & 0x3FFF) == 0
                            && total_len >= ihl + 8
                            && total_len <= ip.len()
                            && ip[12..16] == self.target_ip
                            && ip[16..20] == self.my_ip
                        {
                            let rep = &ip[ihl..total_len];
                            let rep_id = u16::from_be_bytes([rep[4], rep[5]]);
                            let rep_seq = u16::from_be_bytes([rep[6], rep[7]]);
                            if rep[0] == 0 && rep_id == 0x1337 && rep_seq == seq {
                                let ms = (now.saturating_sub(sent_at) * 1000) / TIMER_HZ;
                                return JobPoll::Done(Ok(ms));
                            }
                        }
                    }
                }
                if now.saturating_sub(sent_at) >= self.timeout {
                    return JobPoll::Done(Err(String::from("Ping timed out")));
                }
                JobPoll::Pending(format!("Pinging {}...", format_ip(self.target_ip)))
            }
        }
    }
}

// --- Non-Blocking TCP HTTP/1.0 GET Job ---
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

/// Maximum TCP segment payload we send (safely below the MSS advertised in SYN).
const TCP_MSS: usize = 1360;
/// Retransmission timeout for unacknowledged data, in timer ticks (35 ticks = 350 ms @ 100 Hz).
const TCP_RTO_TICKS: u64 = 35;

fn send_tcp_with_opts(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> bool {
    let opt_words = (options.len() + 3) / 4;
    let header_len = 20 + opt_words * 4;
    let mut tcp = Vec::with_capacity(header_len + payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(((header_len / 4) as u8) << 4);
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(options);
    while tcp.len() < header_len {
        tcp.push(0);
    }
    tcp.extend_from_slice(payload);
    let csum = tcp_udp_checksum(src_ip, dst_ip, IP_PROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    let ip_pkt = build_ipv4_packet(src_ip, dst_ip, IP_PROTO_TCP, &tcp);
    send_eth(dst_mac, ETHERTYPE_IPV4, &ip_pkt)
}

fn send_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> bool {
    send_tcp_with_opts(src_ip, dst_ip, dst_mac, src_port, dst_port, seq, ack, flags, &[], payload)
}

fn send_tcp_syn(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    src_port: u16,
    dst_port: u16,
    seq: u32,
) -> bool {
    // Advertise MSS = 1400 bytes so servers avoid tiny 536B segments or IP fragmentation.
    let mss_opt = [0x02u8, 0x04, 0x05, 0x78];
    send_tcp_with_opts(src_ip, dst_ip, dst_mac, src_port, dst_port, seq, 0, TCP_SYN, &mss_opt, &[])
}

fn parse_tcp_frame(
    frame: &[u8],
    expected_src_ip: [u8; 4],
    expected_src_port: u16,
    expected_dst_port: u16,
) -> Option<(u32, u32, u8, Vec<u8>)> {
    if frame.len() < 14 + 20 + 20 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip[9] != IP_PROTO_TCP || total_len < ihl + 20 || total_len > ip.len() {
        return None;
    }
    if ip[12..16] != expected_src_ip {
        return None;
    }
    let tcp = &ip[ihl..total_len];
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    if sport != expected_src_port || dport != expected_dst_port {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    if tcp.len() < data_off {
        return None;
    }
    let flags = tcp[13];
    let data = Vec::from(&tcp[data_off..]);
    Some((seq, ack, flags, data))
}

fn parse_url(url: &str) -> Result<(bool, String, u16, String), &'static str> {
    let url = url.trim();
    // Browsers never send the fragment part of a URL to the server.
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

/// Decodes a chunked body, tolerating a missing terminator. Returns the decoded bytes
/// so far and whether the terminating zero-length chunk was seen.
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
        // Every chunk is followed by CRLF; if it has not fully arrived yet, stop here.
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
    // Status line e.g. "HTTP/1.1 204 No Content": statuses without a body are complete
    // as soon as the header block has arrived.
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

/// Joins a relative reference against the directory part of an absolute path.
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

/// Resolves a Location header value (absolute, scheme-relative, root-relative,
/// query-only or path-relative) against the URL that produced the response.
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

fn send_dns_query(cfg: NetConfig, dns_ip: [u8; 4], mac: [u8; 6], host: &str, src_port: u16, txid: u16) -> Result<(), String> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0; 6]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(String::from("Invalid host"));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    send_udp_raw(cfg.ip, dns_ip, mac, src_port, 53, &q);
    Ok(())
}

#[inline]
fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

enum HttpPhase {
    ResolveDnsArp { dns_ip: [u8; 4], dns_hop: [u8; 4], last_arp: u64 },
    WaitDns { dns_ip: [u8; 4], dns_mac: [u8; 6], src_port: u16, txid: u16, last_send: u64 },
    WaitArp { hop_ip: [u8; 4], last_arp: u64 },
    WaitSynAck { last_syn: u64 },
    ReceiveBody,
    TlsExchange(tls::TlsSession),
}

pub struct HttpJob {
    cfg: NetConfig,
    use_tls: bool,
    host: String,
    port: u16,
    path: String,
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    src_port: u16,
    seq: u32,
    ack: u32,
    raw: Vec<u8>,
    ooo: Vec<(u32, Vec<u8>)>,
    peer_fin_seq: Option<u32>,
    peer_rst: bool,
    fin_acked: bool,
    /// Sequence number of the oldest unacknowledged byte we sent.
    snd_una: u32,
    /// Bytes sent but not yet acknowledged by the peer (starts at snd_una).
    unacked: Vec<u8>,
    /// Last time data was (re)transmitted, for the retransmission timer.
    last_tx: u64,
    phase: HttpPhase,
    started_at: u64,
    last_activity: u64,
    timeout: u64,
    redirects_left: u8,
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
        let now = ticks();
        let src_port = NET.with(|s| s.next_port());
        let seq = 0x1000_0000u32 ^ (now.wrapping_mul(2654435761) as u32);

        let (dst_ip, phase) = if let Some(ip) = parse_ipv4(&host) {
            let hop_ip = next_hop(ip, cfg);
            (ip, HttpPhase::WaitArp { hop_ip, last_arp: 0 })
        } else {
            if cfg.dns == [0; 4] {
                return Err("DNS unavailable");
            }
            let dns_hop = next_hop(cfg.dns, cfg);
            (
                [0; 4],
                HttpPhase::ResolveDnsArp {
                    dns_ip: cfg.dns,
                    dns_hop,
                    last_arp: 0,
                },
            )
        };

        Ok(Self {
            cfg,
            use_tls,
            host,
            port,
            path,
            dst_ip,
            dst_mac: [0; 6],
            src_port,
            seq,
            ack: 0,
            raw: Vec::new(),
            ooo: Vec::new(),
            peer_fin_seq: None,
            peer_rst: false,
            fin_acked: false,
            snd_una: seq,
            unacked: Vec::new(),
            last_tx: now,
            phase,
            started_at: now,
            last_activity: now,
            timeout: timeout_ticks,
            redirects_left,
        })
    }

    fn send_segmented(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let now = ticks();
        if self.unacked.is_empty() {
            self.snd_una = self.seq;
        }
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + TCP_MSS).min(data.len());
            let chunk = &data[offset..end];
            let flags = if end == data.len() { TCP_PSH | TCP_ACK } else { TCP_ACK };
            send_tcp(
                self.cfg.ip,
                self.dst_ip,
                self.dst_mac,
                self.src_port,
                self.port,
                self.seq,
                self.ack,
                flags,
                chunk,
            );
            self.seq = self.seq.wrapping_add(chunk.len() as u32);
            offset = end;
        }
        // Remember the data until the peer acknowledges it so it can be retransmitted.
        self.unacked.extend_from_slice(data);
        self.last_tx = now;
    }

    /// Advances the send window based on the peer's ACK number.
    fn handle_ack(&mut self, rack: u32) {
        if self.unacked.is_empty() {
            return;
        }
        // Only accept an ACK that acknowledges data we actually sent (snd_una < rack <= seq).
        if seq_after(rack, self.snd_una) && seq_before(rack, self.seq.wrapping_add(1)) {
            let acked = (rack.wrapping_sub(self.snd_una) as usize).min(self.unacked.len());
            self.unacked.drain(..acked);
            self.snd_una = self.snd_una.wrapping_add(acked as u32);
        }
    }

    /// Go-Back-N retransmission of unacknowledged data when the RTO expires.
    fn maybe_retransmit(&mut self, now: u64) {
        if self.unacked.is_empty() || self.peer_rst {
            return;
        }
        if now.saturating_sub(self.last_tx) < TCP_RTO_TICKS {
            return;
        }
        // Bound the work per call: at most 8 segments in one round.
        let limit = (TCP_MSS * 8).min(self.unacked.len());
        let mut offset = 0;
        while offset < limit {
            let end = (offset + TCP_MSS).min(limit);
            let flags = if end == self.unacked.len() { TCP_PSH | TCP_ACK } else { TCP_ACK };
            send_tcp(
                self.cfg.ip,
                self.dst_ip,
                self.dst_mac,
                self.src_port,
                self.port,
                self.snd_una.wrapping_add(offset as u32),
                self.ack,
                flags,
                &self.unacked[offset..end],
            );
            offset = end;
        }
        self.last_tx = now;
    }

    fn ingest_tcp_stream(&mut self, rseq: u32, flags: u8, data: Vec<u8>) -> Vec<u8> {
        let mut delivered = Vec::new();
        let mut need_ack = false;

        if !data.is_empty() {
            let end_seq = rseq.wrapping_add(data.len() as u32);
            if rseq == self.ack {
                delivered.extend_from_slice(&data);
                self.ack = end_seq;
                need_ack = true;
            } else if seq_before(rseq, self.ack) && seq_after(end_seq, self.ack) {
                let skip = self.ack.wrapping_sub(rseq) as usize;
                delivered.extend_from_slice(&data[skip..]);
                self.ack = end_seq;
                need_ack = true;
            } else if seq_after(rseq, self.ack) {
                if self.ooo.len() < 64 && !self.ooo.iter().any(|(s, _)| *s == rseq) {
                    self.ooo.push((rseq, data));
                }
                need_ack = true;
            } else {
                // Duplicate old segment: re-ACK so peer moves forward.
                need_ack = true;
            }
        }

        // Flush contiguous buffered out-of-order segments.
        loop {
            let mut found = None;
            for (i, (s, d)) in self.ooo.iter().enumerate() {
                let end_s = s.wrapping_add(d.len() as u32);
                if *s == self.ack || (seq_before(*s, self.ack) && seq_after(end_s, self.ack)) {
                    found = Some(i);
                    break;
                }
            }
            let Some(idx) = found else {
                break;
            };
            let (s, d) = self.ooo.swap_remove(idx);
            let skip = self.ack.wrapping_sub(s) as usize;
            if skip < d.len() {
                delivered.extend_from_slice(&d[skip..]);
                self.ack = self.ack.wrapping_add((d.len() - skip) as u32);
                need_ack = true;
            }
        }

        if (flags & TCP_RST) != 0 {
            self.peer_rst = true;
        }

        if need_ack && !self.peer_rst {
            send_tcp(
                self.cfg.ip,
                self.dst_ip,
                self.dst_mac,
                self.src_port,
                self.port,
                self.seq,
                self.ack,
                TCP_ACK,
                &[],
            );
        }

        delivered
    }

    fn process_tcp_frame(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let (rseq, rack, flags, data) =
            parse_tcp_frame(frame, self.dst_ip, self.port, self.src_port)?;
        if (flags & TCP_ACK) != 0 {
            self.handle_ack(rack);
        }
        let seg_len = data.len() as u32;
        let has_fin = (flags & TCP_FIN) != 0;
        let out = self.ingest_tcp_stream(rseq, flags & !TCP_FIN, data);
        if has_fin {
            let fin_seq = rseq.wrapping_add(seg_len);
            self.peer_fin_seq = Some(fin_seq);
        }
        if let Some(fin_seq) = self.peer_fin_seq
            && !self.fin_acked
            && !self.peer_rst
            && (fin_seq == self.ack || seq_before(fin_seq, self.ack))
        {
            self.ack = self.ack.wrapping_add(1);
            send_tcp(
                self.cfg.ip,
                self.dst_ip,
                self.dst_mac,
                self.src_port,
                self.port,
                self.seq,
                self.ack,
                TCP_FIN | TCP_ACK,
                &[],
            );
            self.fin_acked = true;
        }
        Some(out)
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
        // Remember cookies from every response, including redirects (consent / session flows).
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

    pub fn step(&mut self) -> JobPoll<HttpResponse> {
        let now = ticks();
        let mut phase = core::mem::replace(&mut self.phase, HttpPhase::ReceiveBody);
        let result = match &mut phase {
            HttpPhase::ResolveDnsArp { dns_ip, dns_hop, last_arp } => {
                if let Some(mac) = NET.with(|s| s.lookup_arp(*dns_hop)) {
                    let src_port = NET.with(|s| s.next_port());
                    let txid = 0xD15Cu16 ^ (now as u16);
                    if let Err(e) = send_dns_query(self.cfg, *dns_ip, mac, &self.host, src_port, txid) {
                        self.phase = phase;
                        return JobPoll::Done(Err(e));
                    }
                    phase = HttpPhase::WaitDns {
                        dns_ip: *dns_ip,
                        dns_mac: mac,
                        src_port,
                        txid,
                        last_send: now,
                    };
                    self.started_at = now;
                    JobPoll::Pending(format!("Resolving {}...", self.host))
                } else {
                    if *last_arp == 0 || now.saturating_sub(*last_arp) >= TIMER_HZ / 3 {
                        send_arp_request(*dns_hop, self.cfg.ip);
                        *last_arp = now.max(1);
                    }
                    poll();
                    if now.saturating_sub(self.started_at) >= TIMER_HZ * 4 {
                        self.phase = phase;
                        return JobPoll::Done(Err(String::from("DNS ARP failed")));
                    }
                    JobPoll::Pending(format!("Resolving DNS {}...", format_ip(*dns_hop)))
                }
            }
            HttpPhase::WaitDns { dns_ip, dns_mac, src_port, txid, last_send } => {
                pump_rx(16);
                let mut resolved = None;
                for _ in 0..16 {
                    let Some(frame) = pop_dns_frame() else {
                        break;
                    };
                    if let Some(ip) = parse_dns_a_reply(&frame, *dns_ip, *src_port, *txid) {
                        resolved = Some(ip);
                        break;
                    }
                }
                if let Some(ip) = resolved {
                    self.dst_ip = ip;
                    let hop_ip = next_hop(ip, self.cfg);
                    phase = HttpPhase::WaitArp { hop_ip, last_arp: 0 };
                    self.started_at = now;
                    JobPoll::Pending(format!("Connecting to {}:{}...", format_ip(ip), self.port))
                } else {
                    if now.saturating_sub(*last_send) >= (TIMER_HZ * 3) / 2 {
                        let _ = send_dns_query(self.cfg, *dns_ip, *dns_mac, &self.host, *src_port, *txid);
                        *last_send = now;
                    }
                    if now.saturating_sub(self.started_at) >= TIMER_HZ * 8 {
                        self.phase = phase;
                        return JobPoll::Done(Err(String::from("DNS timeout")));
                    }
                    JobPoll::Pending(format!("Resolving {}...", self.host))
                }
            }
            HttpPhase::WaitArp { hop_ip, last_arp } => {
                if let Some(mac) = NET.with(|s| s.lookup_arp(*hop_ip)) {
                    self.dst_mac = mac;
                    send_tcp_syn(self.cfg.ip, self.dst_ip, self.dst_mac, self.src_port, self.port, self.seq);
                    self.seq = self.seq.wrapping_add(1);
                    phase = HttpPhase::WaitSynAck { last_syn: now };
                    self.started_at = now;
                    self.last_activity = now;
                    JobPoll::Pending(format!("Connecting to {}:{}...", format_ip(self.dst_ip), self.port))
                } else {
                    if *last_arp == 0 || now.saturating_sub(*last_arp) >= TIMER_HZ / 3 {
                        send_arp_request(*hop_ip, self.cfg.ip);
                        *last_arp = now.max(1);
                    }
                    poll();
                    if now.saturating_sub(self.started_at) >= TIMER_HZ * 4 {
                        self.phase = phase;
                        return JobPoll::Done(Err(String::from("Gateway ARP failed")));
                    }
                    JobPoll::Pending(format!("Resolving {}...", format_ip(*hop_ip)))
                }
            }
            HttpPhase::WaitSynAck { last_syn } => {
                pump_rx(16);
                let mut connected = false;
                let mut refused = false;
                let mut unmatched = Vec::new();
                for _ in 0..16 {
                    let Some(frame) = pop_tcp_frame() else {
                        break;
                    };
                    if let Some((rseq, _rack, flags, _)) =
                        parse_tcp_frame(&frame, self.dst_ip, self.port, self.src_port)
                    {
                        if (flags & TCP_RST) != 0 {
                            refused = true;
                            break;
                        }
                        if (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) {
                            self.ack = rseq.wrapping_add(1);
                            send_tcp(
                                self.cfg.ip,
                                self.dst_ip,
                                self.dst_mac,
                                self.src_port,
                                self.port,
                                self.seq,
                                self.ack,
                                TCP_ACK,
                                &[],
                            );
                            connected = true;
                            break;
                        }
                    } else {
                        unmatched.push(frame);
                    }
                }
                if !unmatched.is_empty() {
                    NET.with(|s| {
                        for f in unmatched {
                            push_bounded(&mut s.tcp_rx, f);
                        }
                    });
                }
                if refused {
                    self.phase = phase;
                    return JobPoll::Done(Err(String::from("Connection refused")));
                }
                if connected {
                    let cookie = cookies_for_host(&self.host);
                    let req = build_http_request(&self.host, self.port, self.use_tls, &self.path, &cookie);
                    self.last_activity = now;
                    if self.use_tls {
                        match tls::TlsSession::new(&self.host, req) {
                            Ok(mut session) => {
                                let _ = session.step();
                                let out = session.take_outgoing();
                                if !out.is_empty() {
                                    self.send_segmented(&out);
                                }
                                phase = HttpPhase::TlsExchange(session);
                                JobPoll::Pending(String::from("TLS handshake..."))
                            }
                            Err(e) => {
                                self.phase = phase;
                                return JobPoll::Done(Err(e));
                            }
                        }
                    } else {
                        self.send_segmented(&req);
                        phase = HttpPhase::ReceiveBody;
                        JobPoll::Pending(format!("Waiting for {}...", self.path))
                    }
                } else {
                    if now.saturating_sub(*last_syn) >= (TIMER_HZ * 6) / 5 {
                        // Retransmit SYN with original ISN (self.seq - 1).
                        send_tcp_syn(
                            self.cfg.ip,
                            self.dst_ip,
                            self.dst_mac,
                            self.src_port,
                            self.port,
                            self.seq.wrapping_sub(1),
                        );
                        *last_syn = now;
                    }
                    if now.saturating_sub(self.started_at) >= self.timeout {
                        self.phase = phase;
                        return JobPoll::Done(Err(String::from("TCP connect timeout")));
                    }
                    JobPoll::Pending(format!("Connecting to {}:{}...", format_ip(self.dst_ip), self.port))
                }
            }
            HttpPhase::ReceiveBody => {
                pump_rx(32);
                let mut unmatched = Vec::new();
                for _ in 0..32 {
                    let Some(frame) = pop_tcp_frame() else {
                        break;
                    };
                    if let Some(chunk) = self.process_tcp_frame(&frame) {
                        self.last_activity = now;
                        if !chunk.is_empty() {
                            if self.raw.len() + chunk.len() > MAX_HTTP_BODY {
                                self.phase = phase;
                                return JobPoll::Done(Err(String::from("HTTP response exceeds 16 MiB")));
                            }
                            self.raw.extend_from_slice(&chunk);
                        }
                        if self.fin_acked || self.peer_rst {
                            break;
                        }
                    } else {
                        unmatched.push(frame);
                    }
                }
                if !unmatched.is_empty() {
                    NET.with(|s| {
                        for f in unmatched {
                            push_bounded(&mut s.tcp_rx, f);
                        }
                    });
                }
                self.maybe_retransmit(now);
                let complete = http_response_complete(&self.raw);
                if complete || self.fin_acked || self.peer_rst || now.saturating_sub(self.last_activity) >= self.timeout {
                    let buf = core::mem::take(&mut self.raw);
                    self.phase = phase;
                    return self.finish_http(&buf);
                }
                JobPoll::Pending(format!("Receiving ({} bytes)...", self.raw.len()))
            }
            HttpPhase::TlsExchange(session) => {
                pump_rx(32);
                let mut unmatched = Vec::new();
                for _ in 0..32 {
                    let Some(frame) = pop_tcp_frame() else {
                        break;
                    };
                    if let Some(chunk) = self.process_tcp_frame(&frame) {
                        self.last_activity = now;
                        if !chunk.is_empty() {
                            session.feed_tcp(&chunk);
                        }
                    } else {
                        unmatched.push(frame);
                    }
                }
                if !unmatched.is_empty() {
                    NET.with(|s| {
                        for f in unmatched {
                            push_bounded(&mut s.tcp_rx, f);
                        }
                    });
                }

                match session.step() {
                    Ok(tls::TlsStep::Pending(stage)) => {
                        let out = session.take_outgoing();
                        if !out.is_empty() {
                            self.send_segmented(&out);
                        }
                        self.maybe_retransmit(now);
                        let pt_len = session.plaintext().len();
                        let complete = http_response_complete(session.plaintext());
                        if complete || self.fin_acked || self.peer_rst || now.saturating_sub(self.last_activity) >= self.timeout {
                            let buf = Vec::from(session.plaintext());
                            self.phase = phase;
                            return self.finish_http(&buf);
                        }
                        if pt_len > 0 {
                            JobPoll::Pending(format!("HTTPS receiving ({} bytes)...", pt_len))
                        } else {
                            JobPoll::Pending(String::from(stage))
                        }
                    }
                    Ok(tls::TlsStep::Done) => {
                        let out = session.take_outgoing();
                        if !out.is_empty() {
                            self.send_segmented(&out);
                        }
                        let buf = Vec::from(session.plaintext());
                        self.phase = phase;
                        return self.finish_http(&buf);
                    }
                    Err(e) => {
                        self.phase = phase;
                        return JobPoll::Done(Err(e));
                    }
                }
            }
        };
        self.phase = phase;
        result
    }
}

fn parse_dns_a_reply(
    frame: &[u8],
    expected_src_ip: [u8; 4],
    expected_port: u16,
    expected_txid: u16,
) -> Option<[u8; 4]> {
    if frame.len() < 14 + 20 + 8 + 12 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    let frag = u16::from_be_bytes([ip[6], ip[7]]);
    if ihl < 20
        || ip[9] != IP_PROTO_UDP
        || (frag & 0x3FFF) != 0
        || total_len < ihl + 8 + 12
        || total_len > ip.len()
    {
        return None;
    }
    // Only accept a reply from the DNS server we actually queried.
    if ip[12..16] != expected_src_ip {
        return None;
    }
    let udp = &ip[ihl..total_len];
    if u16::from_be_bytes([udp[2], udp[3]]) != expected_port {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 + 12 || udp_len > udp.len() {
        return None;
    }
    let dns = &udp[8..udp_len];
    let rid = u16::from_be_bytes([dns[0], dns[1]]);
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    let ancount = u16::from_be_bytes([dns[6], dns[7]]);
    // QR must be set (response) with RCODE 0 (no error), matching our transaction ID.
    if rid != expected_txid || (flags & 0x8000) == 0 || (flags & 0x000F) != 0 || ancount == 0 {
        return None;
    }
    let mut p = 12usize;
    while p < dns.len() && dns[p] != 0 {
        p = p.saturating_add(1 + dns[p] as usize);
    }
    p = p.saturating_add(5);
    for _ in 0..ancount {
        if p + 12 > dns.len() {
            break;
        }
        if (dns[p] & 0xC0) == 0xC0 {
            p += 2;
        } else {
            while p < dns.len() && dns[p] != 0 {
                p += 1 + dns[p] as usize;
            }
            p += 1;
        }
        if p + 10 > dns.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns[p], dns[p + 1]]);
        let rdlen = u16::from_be_bytes([dns[p + 8], dns[p + 9]]) as usize;
        p += 10;
        if rtype == 1 && rdlen == 4 && p + 4 <= dns.len() {
            return Some([dns[p], dns[p + 1], dns[p + 2], dns[p + 3]]);
        }
        p += rdlen;
    }
    None
}
