//! `ws2_32.dll` WinSock 2 stubs backed by the ring-3 socket syscalls.
//!
//! Each `SOCKET` is a `WinHandle::Socket` in the calling process's Win32 handle
//! table wrapping a ring-3 socket fd (`socket`/`bind`/`connect`/... syscalls).
//! Last-error state and a per-process scratch user page (transient kernel
//! sockaddrs, `inet_ntoa` strings, `hostent`/`addrinfo` results) live in
//! [`WsaState`] on the process leader task.

use alloc::string::String;
use alloc::vec::Vec;

use smoltcp::wire::Ipv4Address;

use crate::interrupts::{InterruptFrame, TIMER_HZ, ticks};
use crate::task;
use crate::win32::api::{self, Win32Action};
use crate::win32::fs::{self, WinHandle, WinSocket};
use crate::win32::stubs::StubDef;

/// First stub id owned by this module.
pub const WINSOCK_ID_BASE: u32 = 5000;

pub mod id {
    pub const WSASTARTUP: u32 = 5000;
    pub const WSACLEANUP: u32 = 5001;
    pub const WSAGETLASTERROR: u32 = 5002;
    pub const WSASETLASTERROR: u32 = 5003;
    pub const SOCKET: u32 = 5004;
    pub const BIND: u32 = 5005;
    pub const CONNECT: u32 = 5006;
    pub const LISTEN: u32 = 5007;
    pub const ACCEPT: u32 = 5008;
    pub const CLOSESOCKET: u32 = 5009;
    pub const SEND: u32 = 5010;
    pub const RECV: u32 = 5011;
    pub const SENDTO: u32 = 5012;
    pub const RECVFROM: u32 = 5013;
    pub const SHUTDOWN: u32 = 5014;
    pub const SETSOCKOPT: u32 = 5015;
    pub const GETSOCKOPT: u32 = 5016;
    pub const IOCTLSOCKET: u32 = 5017;
    pub const SELECT: u32 = 5018;
    pub const HTONS: u32 = 5019;
    pub const HTONL: u32 = 5020;
    pub const NTOHS: u32 = 5021;
    pub const NTOHL: u32 = 5022;
    pub const INET_ADDR: u32 = 5023;
    pub const INET_NTOA: u32 = 5024;
    pub const INET_NTOP: u32 = 5025;
    pub const GETHOSTBYNAME: u32 = 5026;
    pub const GETADDRINFO: u32 = 5027;
    pub const FREEADDRINFO: u32 = 5028;
    pub const WSAHTONS: u32 = 5029;
    pub const WSANTOHS: u32 = 5030;
    pub const INET_PTON: u32 = 5031;
    pub const WSASOCKETA: u32 = 5032;
}

pub const WINSOCK_STUBS: &[StubDef] = &[
    StubDef { dll: "ws2_32.dll", name: "WSAStartup", id: id::WSASTARTUP },
    StubDef { dll: "ws2_32.dll", name: "WSACleanup", id: id::WSACLEANUP },
    StubDef { dll: "ws2_32.dll", name: "WSAGetLastError", id: id::WSAGETLASTERROR },
    StubDef { dll: "ws2_32.dll", name: "WSASetLastError", id: id::WSASETLASTERROR },
    StubDef { dll: "ws2_32.dll", name: "socket", id: id::SOCKET },
    StubDef { dll: "ws2_32.dll", name: "WSASocketA", id: id::WSASOCKETA },
    StubDef { dll: "ws2_32.dll", name: "bind", id: id::BIND },
    StubDef { dll: "ws2_32.dll", name: "connect", id: id::CONNECT },
    StubDef { dll: "ws2_32.dll", name: "listen", id: id::LISTEN },
    StubDef { dll: "ws2_32.dll", name: "accept", id: id::ACCEPT },
    StubDef { dll: "ws2_32.dll", name: "closesocket", id: id::CLOSESOCKET },
    StubDef { dll: "ws2_32.dll", name: "send", id: id::SEND },
    StubDef { dll: "ws2_32.dll", name: "recv", id: id::RECV },
    StubDef { dll: "ws2_32.dll", name: "sendto", id: id::SENDTO },
    StubDef { dll: "ws2_32.dll", name: "recvfrom", id: id::RECVFROM },
    StubDef { dll: "ws2_32.dll", name: "shutdown", id: id::SHUTDOWN },
    StubDef { dll: "ws2_32.dll", name: "setsockopt", id: id::SETSOCKOPT },
    StubDef { dll: "ws2_32.dll", name: "getsockopt", id: id::GETSOCKOPT },
    StubDef { dll: "ws2_32.dll", name: "ioctlsocket", id: id::IOCTLSOCKET },
    StubDef { dll: "ws2_32.dll", name: "select", id: id::SELECT },
    StubDef { dll: "ws2_32.dll", name: "htons", id: id::HTONS },
    StubDef { dll: "ws2_32.dll", name: "htonl", id: id::HTONL },
    StubDef { dll: "ws2_32.dll", name: "ntohs", id: id::NTOHS },
    StubDef { dll: "ws2_32.dll", name: "ntohl", id: id::NTOHL },
    StubDef { dll: "ws2_32.dll", name: "inet_addr", id: id::INET_ADDR },
    StubDef { dll: "ws2_32.dll", name: "inet_ntoa", id: id::INET_NTOA },
    StubDef { dll: "ws2_32.dll", name: "InetNtopA", id: id::INET_NTOP },
    StubDef { dll: "ws2_32.dll", name: "InetNtop", id: id::INET_NTOP },
    StubDef { dll: "ws2_32.dll", name: "InetPtonA", id: id::INET_PTON },
    StubDef { dll: "ws2_32.dll", name: "InetPton", id: id::INET_PTON },
    StubDef { dll: "ws2_32.dll", name: "gethostbyname", id: id::GETHOSTBYNAME },
    StubDef { dll: "ws2_32.dll", name: "getaddrinfo", id: id::GETADDRINFO },
    StubDef { dll: "ws2_32.dll", name: "freeaddrinfo", id: id::FREEADDRINFO },
    StubDef { dll: "ws2_32.dll", name: "WSAHtons", id: id::WSAHTONS },
    StubDef { dll: "ws2_32.dll", name: "WSANtohs", id: id::WSANTOHS },
];

// --- WinSock error codes -----------------------------------------------------

const WSAEACCES: u32 = 10013;
const WSAEFAULT: u32 = 10014;
const WSAEINVAL: u32 = 10022;
const WSAEMFILE: u32 = 10024;
const WSAEWOULDBLOCK: u32 = 10035;
const WSAENOTSOCK: u32 = 10038;
const WSAENOPROTOOPT: u32 = 10042;
const WSAEPROTONOSUPPORT: u32 = 10043;
const WSAESOCKTNOSUPPORT: u32 = 10044;
const WSAEOPNOTSUPP: u32 = 10045;
const WSAEAFNOSUPPORT: u32 = 10047;
const WSAENOBUFS: u32 = 10055;
const WSAENOTCONN: u32 = 10057;
const WSAETIMEDOUT: u32 = 10060;
const WSAECONNREFUSED: u32 = 10061;
const WSAECONNRESET: u32 = 10054;
const WSAVERNOTSUPPORTED: u32 = 10092;
const WSANOTINITIALISED: u32 = 10093;
const WSAHOST_NOT_FOUND: u32 = 11001;

// --- protocol constants ------------------------------------------------------

const AF_INET: u32 = 2;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;
const SOL_SOCKET: u32 = 0xFFFF;
const SO_REUSEADDR: u32 = 4;
const SO_KEEPALIVE: u32 = 8;
const SO_SNDTIMEO: u32 = 0x1005;
const SO_RCVTIMEO: u32 = 0x1006;
const SO_ERROR: u32 = 0x1007;
const SO_TYPE: u32 = 0x1008;
const TCP_NODELAY: u32 = 1;
const FIONBIO: u32 = 0x8004_667E;

const SCRATCH_SOCKADDR: u64 = 0;
const SCRATCH_NTOA: u64 = 0x100;
const SCRATCH_HOSTENT: u64 = 0x200;
const SCRATCH_ADDRINFO: u64 = 0x400;

/// Per-process WinSock state stored on the process leader task.
pub struct WsaState {
    pub last_error: u32,
    pub refs: u32,
    /// User VA of a lazily mapped 4 KiB RW scratch page (0 = not mapped).
    pub scratch: u64,
}

impl WsaState {
    pub const fn new() -> Self {
        Self {
            last_error: 0,
            refs: 0,
            scratch: 0,
        }
    }
}

fn get_wsa_error() -> u32 {
    task::with_current_wsa(|w| w.last_error).unwrap_or(0)
}

fn set_wsa_error(e: u32) {
    task::with_current_wsa(|w| w.last_error = e);
}

fn fail(code: u32) -> u64 {
    set_wsa_error(code);
    u64::MAX
}

fn wsa_refs() -> u32 {
    task::with_current_wsa(|w| w.refs).unwrap_or(0)
}

fn net_capable() -> bool {
    task::current_caps() & crate::sandbox::CAP_NET != 0
}

fn ensure_scratch() -> Option<u64> {
    let cur = task::with_current_wsa(|w| w.scratch).unwrap_or(0);
    if cur != 0 && cur != u64::MAX {
        return Some(cur);
    }
    let p = task::mmap_current(0, 0x1000, task::PROT_WRITE);
    if p == u64::MAX {
        return None;
    }
    let stored = task::with_current_wsa(|w| {
        if w.scratch == 0 || w.scratch == u64::MAX {
            w.scratch = p;
        }
        w.scratch
    })
    .unwrap_or(0);
    if stored == 0 {
        let _ = task::munmap_current(p, 0x1000);
        None
    } else {
        Some(stored)
    }
}

fn read_u32_at(addr: u64) -> Option<u32> {
    api::rd_u32(addr)
}

fn read_u64_at(addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    if api::rd_bytes(addr, &mut b) {
        Some(u64::from_le_bytes(b))
    } else {
        None
    }
}

fn write_u16_at(addr: u64, v: u16) -> bool {
    api::wr_bytes(addr, &v.to_le_bytes())
}

fn write_u32_at(addr: u64, v: u32) -> bool {
    api::wr_u32(addr, v)
}

fn write_u64_at(addr: u64, v: u64) -> bool {
    api::wr_u64(addr, v)
}

/// Reads a WinSock `sockaddr_in` (16 bytes, port in network byte order).
fn read_sockaddr_in(addr: u64, len: u64) -> Option<([u8; 4], u16)> {
    if addr == 0 || len < 16 {
        return None;
    }
    let mut raw = [0u8; 16];
    if !api::rd_bytes(addr, &mut raw) {
        return None;
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family as u32 != AF_INET {
        return None;
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    Some(([raw[4], raw[5], raw[6], raw[7]], port))
}

fn write_sockaddr_in(addr: u64, ip: [u8; 4], port: u16) -> bool {
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip);
    api::wr_bytes(addr, &raw)
}

/// Writes the kernel 8-byte sockaddr (family LE, port host-order LE, IPv4) into
/// the scratch page and returns its user address.
fn kernel_sockaddr(ip: [u8; 4], port: u16) -> Option<u64> {
    let base = ensure_scratch()?;
    let mut raw = [0u8; 8];
    raw[0..2].copy_from_slice(&2u16.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_le_bytes());
    raw[4..8].copy_from_slice(&ip);
    if !api::wr_bytes(base + SCRATCH_SOCKADDR, &raw) {
        return None;
    }
    Some(base + SCRATCH_SOCKADDR)
}

fn read_kernel_sockaddr(addr: u64) -> Option<([u8; 4], u16)> {
    let mut raw = [0u8; 8];
    if !api::rd_bytes(addr, &mut raw) {
        return None;
    }
    let port = u16::from_le_bytes([raw[2], raw[3]]);
    Some(([raw[4], raw[5], raw[6], raw[7]], port))
}

fn handle_fd(h: u64) -> Option<u64> {
    fs::with_handle(h, |w| match w {
        WinHandle::Socket(s) => Some(s.fd),
        _ => None,
    })
    .flatten()
}

fn with_socket<R>(h: u64, f: impl FnOnce(&mut WinSocket) -> R) -> Option<R> {
    let slot = fs::handle_slot(h)?;
    task::with_current_win_handles(|t| match t[slot].as_mut() {
        Some(WinHandle::Socket(s)) => Some(f(s)),
        _ => None,
    })
    .flatten()
}

fn socket_nonblocking(h: u64) -> bool {
    with_socket(h, |s| s.nonblocking).unwrap_or(false)
}

fn install_socket(fd: u64, kind: u64) -> Option<u64> {
    fs::insert_handle(WinHandle::Socket(WinSocket {
        fd,
        kind,
        nonblocking: false,
        nodelay: false,
        reuseaddr: false,
        rcvtimeo_ms: 0,
    }))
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

fn parse_ipv4_str(s: &str) -> Option<[u8; 4]> {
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

fn format_ipv4(ip: [u8; 4]) -> String {
    alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn resolve_name(name: &str) -> Option<[u8; 4]> {
    if let Some(ip) = parse_ipv4_str(name) {
        return Some(ip);
    }
    crate::net::resolve_host(name, TIMER_HZ * 8)
}

fn parse_port_service(serv: &str) -> u16 {
    if let Ok(p) = serv.parse::<u16>() {
        return p;
    }
    match serv.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        "domain" => 53,
        "ftp" => 21,
        "smtp" => 25,
        _ => 0,
    }
}

fn dispatch_socket(af: u64, ty: u64, proto: u64) -> u64 {
    if af as u32 != AF_INET {
        return fail(WSAEAFNOSUPPORT);
    }
    if !net_capable() {
        return fail(WSAEACCES);
    }
    let sys_ty = match ty as u32 {
        SOCK_STREAM => 1u64,
        SOCK_DGRAM => 2u64,
        _ => return fail(WSAESOCKTNOSUPPORT),
    };
    let proto = proto as u32;
    let proto_ok = proto == 0
        || (sys_ty == 1 && proto == IPPROTO_TCP)
        || (sys_ty == 2 && proto == IPPROTO_UDP);
    if !proto_ok {
        return fail(WSAEPROTONOSUPPORT);
    }
    if wsa_refs() == 0 {
        return fail(WSANOTINITIALISED);
    }
    let fd = crate::syscall::sys_socket(2, sys_ty);
    if fd == u64::MAX {
        return fail(WSAENOBUFS);
    }
    match install_socket(fd, ty) {
        Some(h) => h,
        None => {
            let _ = task::close_current(fd);
            fail(WSAEMFILE)
        }
    }
}

fn dispatch_startup(version: u64, data_ptr: u64) -> u64 {
    let requested = version as u16;
    let major = requested >> 8;
    if major == 0 || major > 2 {
        set_wsa_error(WSAVERNOTSUPPORTED);
        return WSAVERNOTSUPPORTED as u64;
    }
    let mut b = [0u8; 408];
    b[0..2].copy_from_slice(&0x0202u16.to_le_bytes());
    b[2..4].copy_from_slice(&0x0202u16.to_le_bytes());
    b[4..6].copy_from_slice(&16u16.to_le_bytes());
    b[6..8].copy_from_slice(&1472u16.to_le_bytes());
    let desc = b"Rust OS WinSock 2.0";
    b[16..16 + desc.len()].copy_from_slice(desc);
    let status = b"Running";
    b[273..273 + status.len()].copy_from_slice(status);
    if data_ptr == 0 || !api::wr_bytes(data_ptr, &b) {
        set_wsa_error(WSAEFAULT);
        return WSAEFAULT as u64;
    }
    task::with_current_wsa(|w| w.refs = w.refs.saturating_add(1));
    0
}

fn dispatch_accept(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let addr_ptr = frame.rdx;
    let addrlen_ptr = frame.r8;
    let Some(fd) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    if !net_capable() {
        return fail(WSAEACCES);
    }
    let (new_fd, peer) = if socket_nonblocking(h) {
        let Some(idx) = task::socket_index_current(fd) else {
            return fail(WSAENOTSOCK);
        };
        crate::net::poll();
        let r = crate::net::sock_accept_poll(idx);
        if r == crate::net::SOCK_ACCEPT_PENDING {
            return fail(WSAEWOULDBLOCK);
        }
        if r < 0 {
            return fail(WSAEINVAL);
        }
        let new_idx = r as u32;
        let new_fd = task::socket_fd_from_index(new_idx);
        if new_fd == u64::MAX {
            crate::net::sock_close(new_idx);
            return fail(WSAENOBUFS);
        }
        let peer = crate::net::sock_peer(new_idx);
        (new_fd, peer)
    } else {
        let Some(scratch) = ensure_scratch() else {
            return fail(WSAENOBUFS);
        };
        let new_fd = crate::syscall::sys_accept(fd, scratch + SCRATCH_SOCKADDR);
        if new_fd == u64::MAX {
            return fail(WSAEINVAL);
        }
        let peer = read_kernel_sockaddr(scratch + SCRATCH_SOCKADDR).map(|(ip, port)| {
            (Ipv4Address::new(ip[0], ip[1], ip[2], ip[3]), port)
        });
        (new_fd, peer)
    };
    let Some(sock) = install_socket(new_fd, SOCK_STREAM as u64) else {
        let _ = task::close_current(new_fd);
        return fail(WSAEMFILE);
    };
    if addr_ptr != 0 {
        if let Some((ip, port)) = peer {
            write_sockaddr_in(addr_ptr, ip.octets(), port);
        }
    }
    if addrlen_ptr != 0 {
        let _ = write_u32_at(addrlen_ptr, 16);
    }
    sock
}

fn dispatch_connect(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let addr_ptr = frame.rdx;
    let namelen = frame.r8;
    let Some(fd) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    if !net_capable() {
        return fail(WSAEACCES);
    }
    let Some((ip, port)) = read_sockaddr_in(addr_ptr, namelen) else {
        return fail(WSAEINVAL);
    };
    if socket_nonblocking(h) {
        let Some(idx) = task::socket_index_current(fd) else {
            return fail(WSAENOTSOCK);
        };
        let r = crate::net::sock_connect(
            idx,
            Ipv4Address::new(ip[0], ip[1], ip[2], ip[3]),
            port,
        );
        return match r {
            crate::net::SOCK_OK => 0,
            crate::net::SOCK_PENDING => fail(WSAEWOULDBLOCK),
            _ => fail(WSAECONNREFUSED),
        };
    }
    let Some(ka) = kernel_sockaddr(ip, port) else {
        return fail(WSAEFAULT);
    };
    if crate::syscall::sys_connect(fd, ka) == 0 {
        0
    } else {
        fail(WSAECONNREFUSED)
    }
}

fn dispatch_recv(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let buf = frame.rdx;
    let len = frame.r8;
    let Some(fd) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    if !net_capable() {
        return fail(WSAEACCES);
    }
    if len == 0 {
        return 0;
    }
    if !socket_nonblocking(h) {
        let r = crate::syscall::sys_recv(fd, buf, len, 0, false);
        return if r == u64::MAX { fail(WSAETIMEDOUT) } else { r };
    }
    let Some(idx) = task::socket_index_current(fd) else {
        return fail(WSAENOTSOCK);
    };
    let want = (len as usize).min(4096);
    let mut tmp = [0u8; 4096];
    crate::net::poll();
    match crate::net::sock_recv(idx, &mut tmp[..want]) {
        crate::net::RecvOutcome::Data(n, _) => {
            if !api::wr_bytes(buf, &tmp[..n]) {
                return fail(WSAEFAULT);
            }
            n as u64
        }
        crate::net::RecvOutcome::Eof => 0,
        crate::net::RecvOutcome::Pending => fail(WSAEWOULDBLOCK),
        crate::net::RecvOutcome::Error => fail(WSAECONNRESET),
    }
}

fn dispatch_send(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let buf = frame.rdx;
    let len = frame.r8;
    let Some(fd) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    if !net_capable() {
        return fail(WSAEACCES);
    }
    if !socket_nonblocking(h) {
        let r = crate::syscall::sys_send(fd, buf, len, None);
        return if r == u64::MAX { fail(WSAECONNRESET) } else { r };
    }
    let Some(idx) = task::socket_index_current(fd) else {
        return fail(WSAENOTSOCK);
    };
    let want = (len as usize).min(4096);
    if want == 0 {
        return 0;
    }
    let mut tmp = [0u8; 4096];
    if !api::rd_bytes(buf, &mut tmp[..want]) {
        return fail(WSAEFAULT);
    }
    crate::net::poll();
    let n = crate::net::sock_send(idx, &tmp[..want]);
    if n > 0 {
        n as u64
    } else {
        fail(WSAEWOULDBLOCK)
    }
}

fn dispatch_sendto(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let buf = frame.rdx;
    let len = frame.r8;
    let to_addr = stack_arg(frame, 5);
    let to_len = stack_arg(frame, 6);
    let Some(fd) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    if !net_capable() {
        return fail(WSAEACCES);
    }
    let Some((ip, port)) = read_sockaddr_in(to_addr, to_len) else {
        return fail(WSAEINVAL);
    };
    let Some(ka) = kernel_sockaddr(ip, port) else {
        return fail(WSAEFAULT);
    };
    let r = crate::syscall::sys_sendto(fd, buf, len, ka);
    if r == u64::MAX {
        fail(WSAECONNRESET)
    } else {
        r
    }
}

fn dispatch_recvfrom(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let buf = frame.rdx;
    let len = frame.r8;
    let from_addr = stack_arg(frame, 5);
    let from_len_ptr = stack_arg(frame, 6);
    let Some(fd) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    if !net_capable() {
        return fail(WSAEACCES);
    }
    let Some(scratch) = ensure_scratch() else {
        return fail(WSAENOBUFS);
    };
    let r = crate::syscall::sys_recv(fd, buf, len, scratch + SCRATCH_SOCKADDR, true);
    if r == u64::MAX {
        return fail(WSAETIMEDOUT);
    }
    if from_addr != 0 {
        if let Some((ip, port)) = read_kernel_sockaddr(scratch + SCRATCH_SOCKADDR) {
            write_sockaddr_in(from_addr, ip, port);
        }
    }
    if from_len_ptr != 0 {
        let _ = write_u32_at(from_len_ptr, 16);
    }
    r
}

fn dispatch_setsockopt(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let level = frame.rdx as u32;
    let optname = frame.r8 as u32;
    let optval = frame.r9;
    let optlen = stack_arg(frame, 5);
    let Some(_) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    let _ = optlen;
    let val = read_u32_at(optval).unwrap_or(0);
    let res = with_socket(h, |s| match (level, optname) {
        (SOL_SOCKET, SO_REUSEADDR) | (SOL_SOCKET, SO_KEEPALIVE) => {
            s.reuseaddr = val != 0;
            Ok(())
        }
        (SOL_SOCKET, SO_RCVTIMEO) | (SOL_SOCKET, SO_SNDTIMEO) => {
            s.rcvtimeo_ms = val;
            Ok(())
        }
        (IPPROTO_TCP, TCP_NODELAY) => {
            s.nodelay = val != 0;
            Ok(())
        }
        _ => Err(WSAENOPROTOOPT),
    });
    match res {
        Some(Ok(())) => 0,
        Some(Err(e)) => fail(e),
        None => fail(WSAENOTSOCK),
    }
}

fn dispatch_getsockopt(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let level = frame.rdx as u32;
    let optname = frame.r8 as u32;
    let optval = frame.r9;
    let optlen_ptr = stack_arg(frame, 5);
    let Some(_) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    let value = with_socket(h, |s| match (level, optname) {
        (SOL_SOCKET, SO_REUSEADDR) | (SOL_SOCKET, SO_KEEPALIVE) => Some(s.reuseaddr as u32),
        (SOL_SOCKET, SO_RCVTIMEO) | (SOL_SOCKET, SO_SNDTIMEO) => Some(s.rcvtimeo_ms),
        (SOL_SOCKET, SO_TYPE) => Some(s.kind as u32),
        (SOL_SOCKET, SO_ERROR) => Some(0),
        (IPPROTO_TCP, TCP_NODELAY) => Some(s.nodelay as u32),
        _ => None,
    })
    .flatten();
    let Some(v) = value else {
        return fail(WSAENOPROTOOPT);
    };
    if optval == 0 || !write_u32_at(optval, v) {
        return fail(WSAEFAULT);
    }
    if optlen_ptr != 0 {
        let _ = write_u32_at(optlen_ptr, 4);
    }
    0
}

fn dispatch_ioctlsocket(frame: &InterruptFrame) -> u64 {
    let h = frame.r10;
    let cmd = frame.rdx as u32;
    let argp = frame.r8;
    let Some(_) = handle_fd(h) else {
        return fail(WSAENOTSOCK);
    };
    if cmd != FIONBIO && cmd != 0x667E {
        return fail(WSAEINVAL);
    }
    let Some(v) = read_u32_at(argp) else {
        return fail(WSAEFAULT);
    };
    match with_socket(h, |s| s.nonblocking = v != 0) {
        Some(_) => 0,
        None => fail(WSAENOTSOCK),
    }
}

fn read_fd_set(ptr: u64) -> Vec<u64> {
    let mut out = Vec::new();
    if ptr == 0 {
        return out;
    }
    let Some(count) = read_u32_at(ptr) else {
        return out;
    };
    let n = (count as usize).min(64);
    for i in 0..n {
        if let Some(h) = read_u64_at(ptr + 8 + (i as u64) * 8) {
            out.push(h);
        }
    }
    out
}

fn write_fd_set(ptr: u64, handles: &[u64]) {
    if ptr == 0 {
        return;
    }
    let _ = write_u32_at(ptr, handles.len() as u32);
    for (i, &h) in handles.iter().take(64).enumerate() {
        let _ = write_u64_at(ptr + 8 + (i as u64) * 8, h);
    }
}

fn socket_ready_read(h: u64) -> bool {
    let Some(fd) = handle_fd(h) else {
        return false;
    };
    let Some(idx) = task::socket_index_current(fd) else {
        return false;
    };
    crate::net::poll();
    crate::net::sock_readable(idx).unwrap_or(false)
}

fn socket_ready_write(h: u64) -> bool {
    let Some(fd) = handle_fd(h) else {
        return false;
    };
    let Some(idx) = task::socket_index_current(fd) else {
        return false;
    };
    crate::net::poll();
    crate::net::sock_writable(idx).unwrap_or(false)
}

fn dispatch_select(frame: &InterruptFrame) -> u64 {
    let read_ptr = frame.rdx;
    let write_ptr = frame.r8;
    let except_ptr = frame.r9;
    let timeout_ptr = stack_arg(frame, 5);
    let reads = read_fd_set(read_ptr);
    let writes = read_fd_set(write_ptr);
    let mut timeout_ms: u64 = 15_000;
    if timeout_ptr != 0 {
        let sec = read_u32_at(timeout_ptr).unwrap_or(0);
        let usec = read_u32_at(timeout_ptr + 4).unwrap_or(0);
        timeout_ms = (sec as u64) * 1000 + (usec as u64) / 1000;
    }
    let deadline = ticks().saturating_add((timeout_ms * TIMER_HZ + 999) / 1000);
    loop {
        let rready: Vec<u64> = reads.iter().copied().filter(|&h| socket_ready_read(h)).collect();
        let wready: Vec<u64> = writes.iter().copied().filter(|&h| socket_ready_write(h)).collect();
        let total = rready.len() + wready.len();
        let expired = timeout_ms == 0 || ticks() >= deadline;
        if total > 0 || expired {
            if read_ptr != 0 {
                write_fd_set(read_ptr, &rready);
            }
            if write_ptr != 0 {
                write_fd_set(write_ptr, &wready);
            }
            if except_ptr != 0 {
                write_fd_set(except_ptr, &[]);
            }
            return total as u64;
        }
        crate::net::poll();
        unsafe {
            core::arch::asm!("sti; hlt; cli", options(nomem, nostack));
        }
    }
}

fn dispatch_inet_ntop(frame: &InterruptFrame) -> u64 {
    let family = frame.r10 as u32;
    let addr_ptr = frame.rdx;
    let buf = frame.r8;
    let size = frame.r9;
    if family as u64 != AF_INET as u64 {
        set_wsa_error(WSAEAFNOSUPPORT);
        return 0;
    }
    let Some(v) = read_u32_at(addr_ptr) else {
        set_wsa_error(WSAEFAULT);
        return 0;
    };
    let text = format_ipv4(v.to_ne_bytes());
    let bytes = text.as_bytes();
    if buf == 0 || size <= bytes.len() as u64 {
        set_wsa_error(WSAEFAULT);
        return 0;
    }
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.extend_from_slice(bytes);
    out.push(0);
    if !api::wr_bytes(buf, &out) {
        set_wsa_error(WSAEFAULT);
        return 0;
    }
    buf
}

fn dispatch_inet_pton(frame: &InterruptFrame) -> u64 {
    let family = frame.r10 as u32;
    let text_ptr = frame.rdx;
    let out_ptr = frame.r8;
    if family != AF_INET {
        set_wsa_error(WSAEAFNOSUPPORT);
        return 0;
    }
    let Some(raw) = api::rd_cstr(text_ptr, 64) else {
        return 0;
    };
    let text = String::from_utf8_lossy(&raw);
    let Some(ip) = parse_ipv4_str(&text) else {
        return 0;
    };
    if !api::wr_bytes(out_ptr, &ip) {
        return 0;
    }
    1
}

fn dispatch_gethostbyname(frame: &InterruptFrame) -> u64 {
    let name_ptr = frame.r10;
    let Some(raw) = api::rd_cstr(name_ptr, 256) else {
        set_wsa_error(WSAEFAULT);
        return 0;
    };
    let name = String::from_utf8_lossy(&raw).into_owned();
    let Some(ip) = resolve_name(&name) else {
        set_wsa_error(WSAHOST_NOT_FOUND);
        return 0;
    };
    let Some(scratch) = ensure_scratch() else {
        set_wsa_error(WSAENOBUFS);
        return 0;
    };
    let base = scratch + SCRATCH_HOSTENT;
    let h_name = base + 0x80;
    let h_aliases = base + 0x60;
    let h_addr_list = base + 0x70;
    let h_addr = base + 0x90;
    let mut hostent = [0u8; 32];
    hostent[0..8].copy_from_slice(&h_name.to_le_bytes());
    hostent[8..16].copy_from_slice(&h_aliases.to_le_bytes());
    hostent[16..18].copy_from_slice(&2u16.to_le_bytes());
    hostent[18..20].copy_from_slice(&4u16.to_le_bytes());
    hostent[24..32].copy_from_slice(&h_addr_list.to_le_bytes());
    let mut aliases = [0u8; 16];
    aliases[0..8].copy_from_slice(&0u64.to_le_bytes());
    let mut addrs = [0u8; 16];
    addrs[0..8].copy_from_slice(&h_addr.to_le_bytes());
    let mut name_z = raw.clone();
    name_z.push(0);
    let ok = api::wr_bytes(base, &hostent)
        && api::wr_bytes(h_aliases, &aliases)
        && api::wr_bytes(h_addr_list, &addrs)
        && api::wr_bytes(h_addr, &ip)
        && api::wr_bytes(h_name, &name_z);
    if !ok {
        set_wsa_error(WSAEFAULT);
        return 0;
    }
    base
}

fn dispatch_getaddrinfo(frame: &InterruptFrame) -> u64 {
    let node_ptr = frame.r10;
    let serv_ptr = frame.rdx;
    let hints_ptr = frame.r8;
    let pp_result = frame.r9;
    if pp_result == 0 {
        return WSAEFAULT as u64;
    }
    let ip = if node_ptr == 0 {
        [0u8; 4]
    } else {
        let Some(raw) = api::rd_cstr(node_ptr, 256) else {
            return WSAEFAULT as u64;
        };
        let node = String::from_utf8_lossy(&raw).into_owned();
        if node.is_empty() {
            [0u8; 4]
        } else {
            match resolve_name(&node) {
                Some(ip) => ip,
                None => return WSAHOST_NOT_FOUND as u64,
            }
        }
    };
    let port = if serv_ptr == 0 {
        0
    } else {
        let Some(raw) = api::rd_cstr(serv_ptr, 64) else {
            return WSAEFAULT as u64;
        };
        parse_port_service(&String::from_utf8_lossy(&raw))
    };
    let mut family = 0u32;
    let mut socktype = 0u32;
    let mut protocol = 0u32;
    if hints_ptr != 0 {
        let mut hints = [0u8; 48];
        if !api::rd_bytes(hints_ptr, &mut hints) {
            return WSAEFAULT as u64;
        }
        family = u32::from_le_bytes([hints[4], hints[5], hints[6], hints[7]]);
        socktype = u32::from_le_bytes([hints[8], hints[9], hints[10], hints[11]]);
        protocol = u32::from_le_bytes([hints[12], hints[13], hints[14], hints[15]]);
    }
    if family != 0 && family != AF_INET {
        return WSAEAFNOSUPPORT as u64;
    }
    let socktype = match socktype {
        0 => SOCK_STREAM,
        SOCK_STREAM | SOCK_DGRAM => socktype,
        _ => return WSAESOCKTNOSUPPORT as u64,
    };
    let protocol = if protocol == 0 {
        if socktype == SOCK_DGRAM { IPPROTO_UDP } else { IPPROTO_TCP }
    } else {
        protocol
    };
    let Some(scratch) = ensure_scratch() else {
        return WSAENOBUFS as u64;
    };
    let ai = scratch + SCRATCH_ADDRINFO;
    let sa = ai + 0x40;
    let mut addr = [0u8; 16];
    addr[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    addr[2..4].copy_from_slice(&port.to_be_bytes());
    addr[4..8].copy_from_slice(&ip);
    let mut info = [0u8; 48];
    info[4..8].copy_from_slice(&AF_INET.to_le_bytes());
    info[8..12].copy_from_slice(&socktype.to_le_bytes());
    info[12..16].copy_from_slice(&protocol.to_le_bytes());
    info[16..24].copy_from_slice(&16u64.to_le_bytes());
    info[32..40].copy_from_slice(&sa.to_le_bytes());
    let ok = api::wr_bytes(ai, &info)
        && api::wr_bytes(sa, &addr)
        && write_u64_at(pp_result, ai);
    if !ok {
        return WSAEFAULT as u64;
    }
    0
}

/// Implements one `ws2_32.dll` call (Microsoft x64 argument order in the frame).
pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let ret: u64 = match stub_id {
        id::WSASTARTUP => dispatch_startup(a0, a1),
        id::WSACLEANUP => {
            let ok = task::with_current_wsa(|w| {
                if w.refs > 0 {
                    w.refs -= 1;
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
            if ok { 0 } else { fail(WSANOTINITIALISED) }
        }
        id::WSAGETLASTERROR => get_wsa_error() as u64,
        id::WSASETLASTERROR => {
            set_wsa_error(a0 as u32);
            0
        }
        id::SOCKET => dispatch_socket(a0, a1, a2),
        id::WSASOCKETA => dispatch_socket(a0, a1, a2),
        id::BIND => {
            let Some(fd) = handle_fd(a0) else { return Win32Action::Value(fail(WSAENOTSOCK)) };
            let Some((ip, port)) = read_sockaddr_in(a1, a2) else {
                return Win32Action::Value(fail(WSAEINVAL));
            };
            let Some(ka) = kernel_sockaddr(ip, port) else {
                return Win32Action::Value(fail(WSAEFAULT));
            };
            if crate::syscall::sys_bind(fd, ka) == 0 {
                0
            } else {
                fail(WSAEINVAL)
            }
        }
        id::CONNECT => dispatch_connect(frame),
        id::LISTEN => {
            let Some(fd) = handle_fd(a0) else { return Win32Action::Value(fail(WSAENOTSOCK)) };
            if crate::syscall::sys_listen(fd, a1) == 0 {
                0
            } else {
                fail(WSAEINVAL)
            }
        }
        id::ACCEPT => dispatch_accept(frame),
        id::CLOSESOCKET => {
            let Some(sock) = with_socket(a0, |s| s.fd) else {
                return Win32Action::Value(fail(WSAENOTSOCK));
            };
            let slot = match fs::handle_slot(a0) {
                Some(s) => s,
                None => return Win32Action::Value(fail(WSAENOTSOCK)),
            };
            let _ = task::with_current_win_handles(|t| {
                t[slot] = None;
            });
            if task::close_current(sock) == u64::MAX {
                fail(WSAENOTSOCK)
            } else {
                0
            }
        }
        id::SEND => dispatch_send(frame),
        id::RECV => dispatch_recv(frame),
        id::SENDTO => dispatch_sendto(frame),
        id::RECVFROM => dispatch_recvfrom(frame),
        id::SHUTDOWN => {
            let Some(fd) = handle_fd(a0) else { return Win32Action::Value(fail(WSAENOTSOCK)) };
            if crate::syscall::sys_shutdown(fd, a1) == 0 {
                0
            } else {
                fail(WSAENOTCONN)
            }
        }
        id::SETSOCKOPT => dispatch_setsockopt(frame),
        id::GETSOCKOPT => dispatch_getsockopt(frame),
        id::IOCTLSOCKET => dispatch_ioctlsocket(frame),
        id::SELECT => dispatch_select(frame),
        id::HTONS | id::NTOHS => (a0 as u16).swap_bytes() as u64,
        id::HTONL | id::NTOHL => (a0 as u32).swap_bytes() as u64,
        id::INET_ADDR => {
            let Some(raw) = api::rd_cstr(a0, 64) else {
                return Win32Action::Value(0xFFFF_FFFF);
            };
            match parse_ipv4_str(&String::from_utf8_lossy(&raw)) {
                Some(ip) => u32::from_ne_bytes(ip) as u64,
                None => 0xFFFF_FFFF,
            }
        }
        id::INET_NTOA => {
            let Some(scratch) = ensure_scratch() else {
                return Win32Action::Value(0);
            };
            let ip = (a0 as u32).to_ne_bytes();
            let text = format_ipv4(ip);
            let mut out = text.into_bytes();
            out.push(0);
            if api::wr_bytes(scratch + SCRATCH_NTOA, &out) {
                scratch + SCRATCH_NTOA
            } else {
                0
            }
        }
        id::INET_NTOP => dispatch_inet_ntop(frame),
        id::INET_PTON => dispatch_inet_pton(frame),
        id::GETHOSTBYNAME => dispatch_gethostbyname(frame),
        id::GETADDRINFO => dispatch_getaddrinfo(frame),
        id::FREEADDRINFO => 0,
        id::WSAHTONS | id::WSANTOHS => {
            let Some(_) = handle_fd(a0) else {
                return Win32Action::Value(fail(WSAENOTSOCK));
            };
            let v = (a1 as u16).swap_bytes();
            if a2 == 0 || !write_u16_at(a2, v) {
                fail(WSAEFAULT)
            } else {
                0
            }
        }
        _ => fail(WSAEOPNOTSUPP),
    };
    Win32Action::Value(ret)
}
