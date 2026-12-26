//! Non-blocking zero-dependency network stack over the unified NIC manager:
//! Ethernet II, ARP, IPv4, ICMP (ping), UDP, DHCP client, DNS resolver, and TCP HTTP/1.0 GET.
//!
//! All interactive operations (`DhcpJob`, `PingJob`, `HttpJob`) advance via `.step()`
//! so the GUI remains 100% responsive with animated spinners and progress bars.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::interrupts::{TIMER_HZ, ticks};
use crate::{nic, serial};

const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV4: u16 = 0x0800;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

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
}

struct NetState {
    config: NetConfig,
    arp_cache: [([u8; 4], [u8; 6], bool); 16],
    arp_next: usize,
    ephemeral_port: u16,
    ping_seq: u16,
}

impl NetState {
    const fn new() -> Self {
        Self {
            config: NetConfig::empty(),
            arp_cache: [([0; 4], [0; 6], false); 16],
            arp_next: 0,
            ephemeral_port: 49152,
            ping_seq: 1,
        }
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
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    internet_checksum(&pseudo)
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
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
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

fn handle_background_frame(frame: &[u8]) {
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

        if proto == IP_PROTO_ICMP && dst_ip == my_ip && my_ip != [0; 4] {
            let icmp = &payload[ihl..];
            if icmp.len() >= 8 && icmp[0] == 8 {
                let mut reply = Vec::from(icmp);
                reply[0] = 0;
                reply[2] = 0;
                reply[3] = 0;
                let csum = internet_checksum(&reply);
                reply[2..4].copy_from_slice(&csum.to_be_bytes());
                let ip_pkt = build_ipv4_packet(my_ip, src_ip, IP_PROTO_ICMP, &reply);
                send_eth(src_mac, ETHERTYPE_IPV4, &ip_pkt);
            }
        }
    }
}

pub fn poll() {
    for _ in 0..8 {
        match nic::recv_frame() {
            Some(frame) => handle_background_frame(&frame),
            None => break,
        }
    }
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
        subnet: [255, 255, 255, 0],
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
    Done(Result<T, &'static str>),
}

enum DhcpPhase {
    WaitOffer,
    WaitAck { offer_gw: [u8; 4], offer_srv: [u8; 4] },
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
        for _ in 0..16 {
            let Some(frame) = nic::recv_frame() else {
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
                            offer_gw: rep.gateway,
                            offer_srv: rep.server_id,
                        };
                        self.started_at = now;
                        return JobPoll::Pending(String::from("DHCP: requesting lease..."));
                    }
                    DhcpPhase::WaitAck { offer_gw, offer_srv } if rep.msg_type == 5 => {
                        let cfg = NetConfig {
                            dhcp_ok: true,
                            ip: rep.yiaddr,
                            netmask: rep.subnet,
                            gateway: if rep.gateway != [0; 4] { rep.gateway } else { offer_gw },
                            dns: rep.dns,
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
            handle_background_frame(&frame);
        }

        if now.saturating_sub(self.started_at) >= self.timeout {
            return JobPoll::Done(Err(match self.phase {
                DhcpPhase::WaitOffer => "DHCP timeout (no OFFER)",
                DhcpPhase::WaitAck { .. } => "DHCP timeout (no ACK)",
            }));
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
                    return JobPoll::Done(Err("ARP failed"));
                }
                JobPoll::Pending(format!("Resolving {}...", format_ip(self.hop_ip)))
            }
            PingPhase::WaitReply { seq, sent_at } => {
                for _ in 0..16 {
                    let Some(frame) = nic::recv_frame() else {
                        break;
                    };
                    if frame.len() >= 14 + 20 + 8
                        && u16::from_be_bytes([frame[12], frame[13]]) == ETHERTYPE_IPV4
                    {
                        let ip = &frame[14..];
                        let ihl = ((ip[0] & 0x0F) as usize) * 4;
                        if ihl >= 20 && ip[9] == IP_PROTO_ICMP && ip.len() >= ihl + 8 {
                            let rep = &ip[ihl..];
                            let rep_id = u16::from_be_bytes([rep[4], rep[5]]);
                            let rep_seq = u16::from_be_bytes([rep[6], rep[7]]);
                            if rep[0] == 0 && rep_id == 0x1337 && rep_seq == seq {
                                let ms = (now.saturating_sub(sent_at) * 1000) / TIMER_HZ;
                                return JobPoll::Done(Ok(ms));
                            }
                        }
                    }
                    handle_background_frame(&frame);
                }
                if now.saturating_sub(sent_at) >= self.timeout {
                    return JobPoll::Done(Err("Ping timed out"));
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
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50);
    tcp.push(flags);
    tcp.extend_from_slice(&16384u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(payload);
    let csum = tcp_udp_checksum(src_ip, dst_ip, IP_PROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    let ip_pkt = build_ipv4_packet(src_ip, dst_ip, IP_PROTO_TCP, &tcp);
    send_eth(dst_mac, ETHERTYPE_IPV4, &ip_pkt)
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

fn parse_http_url(url: &str) -> Result<(String, u16, String), &'static str> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("Only http:// URLs supported")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "Invalid port")?),
        None => (host_port, 80),
    };
    if host.is_empty() {
        return Err("Empty host");
    }
    Ok((String::from(host), port, String::from(path)))
}

enum HttpPhase {
    ResolveDnsArp { dns_ip: [u8; 4], dns_hop: [u8; 4], last_arp: u64 },
    WaitDns { src_port: u16, txid: u16 },
    WaitArp { hop_ip: [u8; 4], last_arp: u64 },
    WaitSynAck,
    ReceiveBody,
}

pub struct HttpJob {
    cfg: NetConfig,
    host: String,
    port: u16,
    path: String,
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    src_port: u16,
    seq: u32,
    ack: u32,
    raw: Vec<u8>,
    phase: HttpPhase,
    started_at: u64,
    last_activity: u64,
    timeout: u64,
}

impl HttpJob {
    pub fn start(url: &str, timeout_ticks: u64) -> Result<Self, &'static str> {
        let cfg = config();
        if !cfg.dhcp_ok {
            return Err("Network offline (run DHCP)");
        }
        let (host, port, path) = parse_http_url(url)?;
        let now = ticks();
        let src_port = NET.with(|s| s.next_port());
        let seq = 0x1000_0000u32 ^ (now as u32);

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
            host,
            port,
            path,
            dst_ip,
            dst_mac: [0; 6],
            src_port,
            seq,
            ack: 0,
            raw: Vec::new(),
            phase,
            started_at: now,
            last_activity: now,
            timeout: timeout_ticks,
        })
    }

    pub fn step(&mut self) -> JobPoll<HttpResponse> {
        let now = ticks();
        match self.phase {
            HttpPhase::ResolveDnsArp {
                dns_ip,
                dns_hop,
                ref mut last_arp,
            } => {
                if let Some(mac) = NET.with(|s| s.lookup_arp(dns_hop)) {
                    let src_port = NET.with(|s| s.next_port());
                    let txid = 0xD15Cu16 ^ (now as u16);
                    let mut q = Vec::with_capacity(64);
                    q.extend_from_slice(&txid.to_be_bytes());
                    q.extend_from_slice(&0x0100u16.to_be_bytes());
                    q.extend_from_slice(&1u16.to_be_bytes());
                    q.extend_from_slice(&[0; 6]);
                    for label in self.host.split('.') {
                        if label.is_empty() || label.len() > 63 {
                            return JobPoll::Done(Err("Invalid host"));
                        }
                        q.push(label.len() as u8);
                        q.extend_from_slice(label.as_bytes());
                    }
                    q.push(0);
                    q.extend_from_slice(&1u16.to_be_bytes());
                    q.extend_from_slice(&1u16.to_be_bytes());
                    send_udp_raw(self.cfg.ip, dns_ip, mac, src_port, 53, &q);
                    self.phase = HttpPhase::WaitDns { src_port, txid };
                    self.started_at = now;
                    return JobPoll::Pending(format!("Resolving {}...", self.host));
                }
                if *last_arp == 0 || now.saturating_sub(*last_arp) >= TIMER_HZ / 3 {
                    send_arp_request(dns_hop, self.cfg.ip);
                    *last_arp = now.max(1);
                }
                poll();
                if now.saturating_sub(self.started_at) >= TIMER_HZ * 2 {
                    return JobPoll::Done(Err("DNS ARP failed"));
                }
                JobPoll::Pending(format!("Resolving DNS {}...", format_ip(dns_hop)))
            }
            HttpPhase::WaitDns { src_port, txid } => {
                for _ in 0..16 {
                    let Some(frame) = nic::recv_frame() else {
                        break;
                    };
                    if let Some(ip) = parse_dns_a_reply(&frame, src_port, txid) {
                        self.dst_ip = ip;
                        let hop_ip = next_hop(ip, self.cfg);
                        self.phase = HttpPhase::WaitArp { hop_ip, last_arp: 0 };
                        self.started_at = now;
                        return JobPoll::Pending(format!("Connecting to {}:{}...", format_ip(ip), self.port));
                    }
                    handle_background_frame(&frame);
                }
                if now.saturating_sub(self.started_at) >= TIMER_HZ * 2 {
                    return JobPoll::Done(Err("DNS timeout"));
                }
                JobPoll::Pending(format!("Resolving {}...", self.host))
            }
            HttpPhase::WaitArp {
                hop_ip,
                ref mut last_arp,
            } => {
                if let Some(mac) = NET.with(|s| s.lookup_arp(hop_ip)) {
                    self.dst_mac = mac;
                    send_tcp(
                        self.cfg.ip,
                        self.dst_ip,
                        self.dst_mac,
                        self.src_port,
                        self.port,
                        self.seq,
                        0,
                        TCP_SYN,
                        &[],
                    );
                    self.seq = self.seq.wrapping_add(1);
                    self.phase = HttpPhase::WaitSynAck;
                    self.started_at = now;
                    self.last_activity = now;
                    return JobPoll::Pending(format!(
                        "Connecting to {}:{}...",
                        format_ip(self.dst_ip),
                        self.port
                    ));
                }
                if *last_arp == 0 || now.saturating_sub(*last_arp) >= TIMER_HZ / 3 {
                    send_arp_request(hop_ip, self.cfg.ip);
                    *last_arp = now.max(1);
                }
                poll();
                if now.saturating_sub(self.started_at) >= TIMER_HZ * 2 {
                    return JobPoll::Done(Err("Gateway ARP failed"));
                }
                JobPoll::Pending(format!("Resolving {}...", format_ip(hop_ip)))
            }
            HttpPhase::WaitSynAck => {
                for _ in 0..16 {
                    let Some(frame) = nic::recv_frame() else {
                        break;
                    };
                    if let Some((rseq, _rack, flags, _)) =
                        parse_tcp_frame(&frame, self.dst_ip, self.port, self.src_port)
                    {
                        if (flags & TCP_RST) != 0 {
                            return JobPoll::Done(Err("Connection refused"));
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
                            let req = format!(
                                "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: RustOS\r\nConnection: close\r\n\r\n",
                                self.path, self.host
                            );
                            let bytes = req.as_bytes();
                            send_tcp(
                                self.cfg.ip,
                                self.dst_ip,
                                self.dst_mac,
                                self.src_port,
                                self.port,
                                self.seq,
                                self.ack,
                                TCP_PSH | TCP_ACK,
                                bytes,
                            );
                            self.seq = self.seq.wrapping_add(bytes.len() as u32);
                            self.phase = HttpPhase::ReceiveBody;
                            self.last_activity = now;
                            return JobPoll::Pending(format!("Waiting for {}...", self.path));
                        }
                    } else {
                        handle_background_frame(&frame);
                    }
                }
                if now.saturating_sub(self.started_at) >= self.timeout {
                    return JobPoll::Done(Err("TCP connect timeout"));
                }
                JobPoll::Pending(format!(
                    "Connecting to {}:{}...",
                    format_ip(self.dst_ip),
                    self.port
                ))
            }
            HttpPhase::ReceiveBody => {
                let mut finished = false;
                for _ in 0..24 {
                    let Some(frame) = nic::recv_frame() else {
                        break;
                    };
                    if let Some((rseq, _rack, flags, data)) =
                        parse_tcp_frame(&frame, self.dst_ip, self.port, self.src_port)
                    {
                        self.last_activity = now;
                        if !data.is_empty() && rseq == self.ack {
                            if self.raw.len() + data.len() <= 4 * 1024 * 1024 {
                                self.raw.extend_from_slice(&data);
                            }
                            self.ack = self.ack.wrapping_add(data.len() as u32);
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
                        if (flags & TCP_FIN) != 0 {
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
                            finished = true;
                            break;
                        }
                        if (flags & TCP_RST) != 0 {
                            finished = true;
                            break;
                        }
                    } else {
                        handle_background_frame(&frame);
                    }
                }

                if finished || now.saturating_sub(self.last_activity) >= self.timeout {
                    if self.raw.is_empty() {
                        return JobPoll::Done(Err("Empty HTTP response"));
                    }
                    let Some(sep) = self.raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        return JobPoll::Done(Err("Malformed HTTP response"));
                    };
                    let header_str = core::str::from_utf8(&self.raw[..sep]).unwrap_or("");
                    let status_line = header_str.lines().next().unwrap_or("");
                    let status_code = status_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    let body = Vec::from(&self.raw[sep + 4..]);
                    return JobPoll::Done(Ok(HttpResponse { status_code, body }));
                }

                JobPoll::Pending(format!("Receiving ({} bytes)...", self.raw.len()))
            }
        }
    }
}

fn parse_dns_a_reply(frame: &[u8], expected_port: u16, expected_txid: u16) -> Option<[u8; 4]> {
    if frame.len() < 14 + 20 + 8 + 12 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip[9] != IP_PROTO_UDP || ip.len() < ihl + 8 + 12 {
        return None;
    }
    let udp = &ip[ihl..];
    if u16::from_be_bytes([udp[2], udp[3]]) != expected_port {
        return None;
    }
    let dns = &udp[8..];
    let rid = u16::from_be_bytes([dns[0], dns[1]]);
    let ancount = u16::from_be_bytes([dns[6], dns[7]]);
    if rid != expected_txid || ancount == 0 {
        return None;
    }
    let mut p = 12;
    while p < dns.len() && dns[p] != 0 {
        p += 1 + dns[p] as usize;
    }
    p += 5;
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
