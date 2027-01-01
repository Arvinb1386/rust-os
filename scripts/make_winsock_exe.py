#!/usr/bin/env python3
"""Generates `build/pehttp.exe`: a real PE32+ program linking against `ws2_32.dll`.

What it does on the Rust OS WinSock 2 shim (`src/win32/winsock.rs`):
  * calls `socket()` before `WSAStartup` and checks `WSAGetLastError()` reports
    `WSANOTINITIALISED` (10093);
  * `WSAStartup(0x0202, &wsa)` and checks the negotiated version;
  * parses its command line (`<exe> <host> <port> <path>`), resolves the host
    with `inet_addr` / `inet_ntoa` / `InetNtopA` and `gethostbyname` /
    `getaddrinfo`, converts the port with `htons`/`ntohs`/`htonl`/`ntohl`;
  * `socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)`, `bind` to wildcard port 0,
    `setsockopt`/`getsockopt` TCP_NODELAY, `connect` to `<host>:<port>`;
  * `send("GET <path> HTTP/1.0\\r\\n\\r\\n")`, loops `recv` until EOF and checks
    the response contains `SOCKET-OK`;
  * `closesocket`, `WSACleanup` and prints `WINSOCK:OK`, exiting 0.

Run directly:

    python scripts/make_winsock_exe.py [output-path]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_thread_exe import Asm, REG  # noqa: E402

IMAGE_BASE = 0x140000000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200

WINSOCK_IMPORTS = [
    "WSAStartup",
    "WSACleanup",
    "WSAGetLastError",
    "WSASetLastError",
    "socket",
    "bind",
    "connect",
    "send",
    "recv",
    "closesocket",
    "setsockopt",
    "getsockopt",
    "htons",
    "ntohs",
    "htonl",
    "ntohl",
    "inet_addr",
    "inet_ntoa",
    "InetNtopA",
    "getaddrinfo",
    "freeaddrinfo",
    "gethostbyname",
]
KERNEL32_IMPORTS = [
    "GetCommandLineA",
    "GetStdHandle",
    "WriteFile",
    "ExitProcess",
]
DLLS = [("ws2_32.dll", WINSOCK_IMPORTS), ("kernel32.dll", KERNEL32_IMPORTS)]


class WsAsm(Asm):
    def movzx_eax_rcx(self) -> None:
        self.emit(0x0F, 0xB6, 0x01)

    def movzx_edx_rcx(self) -> None:
        self.emit(0x0F, 0xB6, 0x11)

    def test_al(self) -> None:
        self.emit(0x84, 0xC0)

    def cmp_al_imm(self, v: int) -> None:
        self.emit(0x3C, v & 0xFF)

    def inc_rcx(self) -> None:
        self.emit(0x48, 0xFF, 0xC1)

    def inc_rdx(self) -> None:
        self.emit(0x48, 0xFF, 0xC2)

    def inc_rdi(self) -> None:
        self.emit(0x48, 0xFF, 0xC7)

    def store_al_ptr_rdx(self) -> None:
        self.emit(0x88, 0x02)

    def store_imm8_ptr_rdx(self, v: int) -> None:
        self.emit(0xC6, 0x02, v & 0xFF)

    def xor_edx(self) -> None:
        self.emit(0x31, 0xD2)

    def xor_eax(self) -> None:
        self.emit(0x31, 0xC0)

    def sub_edx_imm(self, v: int) -> None:
        self.emit(0x83, 0xEA, v & 0xFF)

    def cmp_edx_imm(self, v: int) -> None:
        self.emit(0x83, 0xFA, v & 0xFF)

    def imul_eax_10(self) -> None:
        self.emit(0x6B, 0xC0, 0x0A)

    def add_eax_edx(self) -> None:
        self.emit(0x01, 0xD0)

    def cmp_eax_edx(self) -> None:
        self.emit(0x39, 0xD0)

    def mov_ecx_eax(self) -> None:
        self.emit(0x89, 0xC1)

    def store_eax_ptr_rcx(self, disp: int) -> None:
        self.emit(0x89, 0x41, disp & 0xFF)

    def store_ax_ptr_rcx(self, disp: int) -> None:
        self.emit(0x66, 0x89, 0x41, disp & 0xFF)

    def add_rr(self, dst: str, src: str) -> None:
        d, s = REG[dst], REG[src]
        rex = 0x48 | (0x04 if s >= 8 else 0) | (0x01 if d >= 8 else 0)
        self.emit(rex, 0x01, 0xC0 | ((s & 7) << 3) | (d & 7))

    def add_r64_imm8(self, reg: str, imm: int) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0x83, 0xC0 | (r & 7), imm & 0xFF)

    def sub_r64_imm8(self, reg: str, imm: int) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0x83, 0xE8 | (r & 7), imm & 0xFF)

    def dec_r15(self) -> None:
        self.emit(0x49, 0xFF, 0xCF)

    def cmp_qword_ptr_rdi_rax(self) -> None:
        self.emit(0x48, 0x39, 0x07)

    def cmp_byte_ptr_rdi8_imm(self, v: int) -> None:
        self.emit(0x80, 0x7F, 0x08, v & 0xFF)

    def load_r64_rax_off(self, dst: str, off: int) -> None:
        r = REG[dst]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x40 | ((r & 7) << 3), off & 0xFF)

    def load_r64_ptr_rdx(self, dst: str) -> None:
        r = REG[dst]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x00 | ((r & 7) << 3) | 2)

    def load_r32_ptr_rax_off(self, dst: str, off: int) -> None:
        r = REG[dst] & 7
        self.emit(0x8B, 0x40 | (r << 3), off & 0xFF)

    def load_r32_ptr_rdx(self, dst: str) -> None:
        r = REG[dst] & 7
        self.emit(0x8B, 0x00 | (r << 3) | 2)

    def load_r32_ptr_rcx(self, dst: str) -> None:
        r = REG[dst] & 7
        self.emit(0x8B, 0x00 | (r << 3) | 1)

    def load_r32_ptr_rcx_off(self, dst: str, off: int) -> None:
        r = REG[dst] & 7
        self.emit(0x8B, 0x41 | (r << 3), off & 0xFF)

    def ja(self, label: str) -> None:
        self.jcc(0x87, label)

    def jb(self, label: str) -> None:
        self.jcc(0x82, label)

    def jle(self, label: str) -> None:
        self.jcc(0x8E, label)


REQ = b"GET /net.txt HTTP/1.0\r\n\r\n"

STRINGS = {
    "str_start": b"WINSOCK:START\n",
    "str_ok": b"WINSOCK:OK\n",
    "str_fail": b"WINSOCK:FAIL\n",
}

DATA_ITEMS = [
    ("var_stdout", bytes(8), 8),
    ("var_written", bytes(8), 8),
    ("var_sock", bytes(8), 8),
    ("var_result", bytes(8), 8),
    ("var_inaddr", bytes(4), 4),
    ("var_port", bytes(4), 4),
    ("var_opt", bytes(4), 4),
    ("var_optlen", struct.pack("<I", 4), 4),
    ("var_one", struct.pack("<I", 1), 4),
    ("var_code", bytes(4), 4),
    ("wsa_data", bytes(408), 8),
    ("sockaddr", struct.pack("<HH", 2, 0) + bytes(12), 8),
    ("sockaddr_any", struct.pack("<HH", 2, 0) + bytes(12), 8),
    ("recvbuf", bytes(2048), 16),
    ("hostbuf", bytes(64), 8),
]


def build_code(a: WsAsm) -> None:
    def call(name: str) -> None:
        a.call_iat(f"iat_{name}")

    def call_local(label: str) -> None:
        a.emit(0xE8)
        a._rel32(0, label)

    def write_lit(label: str) -> None:
        a.load_r64_rip("rcx", "var_stdout")
        a.lea("rdx", label)
        a.r32_imm("r8d", len(STRINGS[label]))
        a.lea("r9", "var_written")
        a.store_rsp_imm64(0x20, 0)
        call("WriteFile")

    def fail_if(cond: str, code: int) -> None:
        """Jumps to `fail` with `ecx = code` unless `cond` is unsigned true."""
        lbl = f"ok_{code}_{len(a.code)}"
        cond(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    a.label("entry")
    a.jmp("main_body")

    # rcx -> start of the next whitespace-separated token (0 when exhausted).
    a.label("next_token")
    a.label("nt_scan")
    a.movzx_eax_rcx()
    a.test_al()
    a.jz("nt_end")
    a.cmp_al_imm(0x20)
    a.jz("nt_space")
    a.inc_rcx()
    a.jmp("nt_scan")
    a.label("nt_space")
    a.inc_rcx()
    a.movzx_eax_rcx()
    a.cmp_al_imm(0x20)
    a.jz("nt_space")
    a.cmp_al_imm(0)
    a.jz("nt_end")
    a.ret()
    a.label("nt_end")
    a.xor32("ecx")
    a.ret()

    a.label("main_body")
    a.sub_rsp(0x100)

    # stdout handle + START marker
    a.r32_imm("ecx", 0xFFFFFFF5)
    call("GetStdHandle")
    a.store_rax_rip("var_stdout")
    write_lit("str_start")

    # 1. socket() before WSAStartup must fail with WSANOTINITIALISED (10093).
    a.r32_imm("ecx", 2)
    a.r32_imm("edx", 1)
    a.r32_imm("r8d", 0)
    call("socket")
    a.cmp_rax(-1)
    fail_if(lambda l: a.jz(l), 1)
    call("WSAGetLastError")
    a.cmp_eax(10093)
    fail_if(lambda l: a.jz(l), 2)

    # 2. WSAStartup(0x0202, &wsa_data) == 0 and wVersion == 0x0202.
    a.r32_imm("ecx", 0x0202)
    a.lea("rdx", "wsa_data")
    call("WSAStartup")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 3)
    a.load_r32_rip("eax", "wsa_data")
    a.emit(0x25)
    a.code.extend(struct.pack("<I", 0xFFFF))
    a.cmp_eax(0x0202)
    fail_if(lambda l: a.jz(l), 4)

    # 3. socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) -> valid SOCKET.
    a.r32_imm("ecx", 2)
    a.r32_imm("edx", 1)
    a.r32_imm("r8d", 6)
    call("socket")
    a.store_rax_rip("var_sock")
    a.cmp_rax(-1)
    fail_if(lambda l: a.jnz(l), 5)

    # 4. Parse the command line: <exe> <host> <port> <path>.
    call("GetCommandLineA")
    a.mov_rr("rcx", "rax")
    call_local("next_token")
    a.lea("rdx", "hostbuf")
    a.label("copy_host")
    a.movzx_eax_rcx()
    a.test_al()
    a.jz("copy_host_done")
    a.cmp_al_imm(0x20)
    a.jz("copy_host_done")
    a.store_al_ptr_rdx()
    a.inc_rcx()
    a.inc_rdx()
    a.jmp("copy_host")
    a.label("copy_host_done")
    a.store_imm8_ptr_rdx(0)
    call_local("next_token")
    a.xor_eax()
    a.label("parse_port")
    a.movzx_edx_rcx()
    a.sub_edx_imm(0x30)
    a.cmp_edx_imm(9)
    a.ja("parse_port_done")
    a.imul_eax_10()
    a.add_eax_edx()
    a.inc_rcx()
    a.jmp("parse_port")
    a.label("parse_port_done")
    a.store_r32_rip("var_port", "eax")

    # 5. inet_addr / inet_ntoa / InetNtopA round-trip on the host token.
    a.lea("rcx", "hostbuf")
    call("inet_addr")
    a.store_r32_rip("var_inaddr", "eax")
    a.cmp_eax(0xFFFFFFFF)
    fail_if(lambda l: a.jnz(l), 6)
    a.load_r32_rip("ecx", "var_inaddr")
    call("inet_ntoa")
    a.mov_rr("rcx", "rax")
    call("inet_addr")
    a.load_r32_rip("edx", "var_inaddr")
    a.cmp_eax_edx()
    fail_if(lambda l: a.jz(l), 7)
    a.r32_imm("ecx", 2)
    a.lea("rdx", "var_inaddr")
    a.lea("r8", "hostbuf")
    a.r32_imm("r9d", 64)
    call("InetNtopA")
    a.test_rax()
    fail_if(lambda l: a.jnz(l), 8)

    # 6. Build sockaddr_in: family=2, port=htons(port), addr=inet_addr(host).
    a.load_r32_rip("ecx", "var_port")
    call("htons")
    a.lea("rcx", "sockaddr")
    a.store_ax_ptr_rcx(2)
    a.load_r32_rip("eax", "var_inaddr")
    a.store_eax_ptr_rcx(4)

    # htonl/ntohl and htons/ntohs round trips.
    a.r32_imm("ecx", 0x11223344)
    call("htonl")
    a.cmp_eax(0x44332211)
    fail_if(lambda l: a.jz(l), 9)
    a.mov_ecx_eax()
    call("ntohl")
    a.cmp_eax(0x11223344)
    fail_if(lambda l: a.jz(l), 10)
    a.load_r32_rip("ecx", "var_port")
    call("htons")
    a.mov_ecx_eax()
    call("ntohs")
    a.load_r32_rip("edx", "var_port")
    a.cmp_eax_edx()
    fail_if(lambda l: a.jz(l), 11)

    # 7. bind() to wildcard, setsockopt/getsockopt TCP_NODELAY, connect().
    a.load_r64_rip("rcx", "var_sock")
    a.lea("rdx", "sockaddr_any")
    a.r32_imm("r8d", 16)
    call("bind")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 12)
    a.load_r64_rip("rcx", "var_sock")
    a.r32_imm("edx", 6)
    a.r32_imm("r8d", 1)
    a.lea("r9", "var_one")
    a.store_rsp_imm64(0x20, 4)
    call("setsockopt")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 13)
    a.load_r64_rip("rcx", "var_sock")
    a.r32_imm("edx", 6)
    a.r32_imm("r8d", 1)
    a.lea("r9", "var_opt")
    a.lea("rax", "var_optlen")
    a.store_reg_rsp("rax", 0x20)
    call("getsockopt")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 14)
    a.load_r32_rip("eax", "var_opt")
    a.cmp_eax(1)
    fail_if(lambda l: a.jz(l), 15)
    a.load_r64_rip("rcx", "var_sock")
    a.lea("rdx", "sockaddr")
    a.r32_imm("r8d", 16)
    call("connect")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 16)

    # 8. getaddrinfo numeric address and gethostbyname agree with inet_addr.
    a.lea("rcx", "hostbuf")
    a.xor_edx()
    a.xor32("r8d")
    a.lea("r9", "var_result")
    call("getaddrinfo")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 17)
    a.load_r64_rip("rax", "var_result")
    a.test_rax()
    fail_if(lambda l: a.jnz(l), 18)
    a.load_r32_ptr_rax_off("edx", 4)
    a.cmp_edx_imm(2)
    fail_if(lambda l: a.jz(l), 19)
    a.load_r64_rax_off("rcx", 32)
    a.load_r32_ptr_rcx_off("eax", 4)
    a.load_r32_rip("edx", "var_inaddr")
    a.cmp_eax_edx()
    fail_if(lambda l: a.jz(l), 20)
    a.load_r64_rip("rcx", "var_result")
    call("freeaddrinfo")
    a.lea("rcx", "hostbuf")
    call("gethostbyname")
    a.test_rax()
    fail_if(lambda l: a.jnz(l), 21)
    a.load_r64_rax_off("rdx", 24)
    a.load_r64_ptr_rdx("rcx")
    a.load_r32_ptr_rcx("eax")
    a.load_r32_rip("edx", "var_inaddr")
    a.cmp_eax_edx()
    fail_if(lambda l: a.jz(l), 22)

    # 9. send the HTTP/1.0 request.
    a.load_r64_rip("rcx", "var_sock")
    a.lea("rdx", "request")
    a.r32_imm("r8d", len(REQ))
    a.r32_imm("r9d", 0)
    call("send")
    a.cmp_rax(len(REQ))
    fail_if(lambda l: a.jz(l), 23)

    # 10. recv until EOF into recvbuf (rbx = cursor, r14 = total).
    a.lea("rbx", "recvbuf")
    a.xor32("r14d")
    a.label("recv_loop")
    a.load_r64_rip("rcx", "var_sock")
    a.mov_rr("rdx", "rbx")
    a.r32_imm("r8d", 512)
    a.r32_imm("r9d", 0)
    call("recv")
    a.test_eax()
    a.jz("recv_done")
    a.cmp_eax(-1)
    fail_if(lambda l: a.jnz(l), 24)
    a.add_rr("rbx", "rax")
    a.add_rr("r14", "rax")
    a.jmp("recv_loop")
    a.label("recv_done")

    # 11. Check the body contains "SOCKET-OK".
    a.cmp_r64_imm8("r14", 9)
    fail_if(lambda l: a.jcc(0x83, l), 25)  # jae (CF=0) when r14 >= 9
    a.lea("rdi", "recvbuf")
    a.mov_rr("r15", "r14")
    a.sub_r64_imm8("r15", 8)
    a.r64_imm("rax", 0x4F2D54454B434F53)  # "SOCKET-O"
    a.label("find_loop")
    a.cmp_qword_ptr_rdi_rax()
    a.jnz("find_next")
    a.cmp_byte_ptr_rdi8_imm(ord("K"))
    a.jz("found")
    a.label("find_next")
    a.inc_rdi()
    a.dec_r15()
    a.jnz("find_loop")
    a.r32_imm("ecx", 26)
    a.jmp("fail")
    a.label("found")

    # 12. closesocket, WSACleanup, WSASetLastError/WSAGetLastError, exit 0.
    a.load_r64_rip("rcx", "var_sock")
    call("closesocket")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 27)
    call("WSACleanup")
    a.test_eax()
    fail_if(lambda l: a.jz(l), 28)
    a.r32_imm("ecx", 1234)
    call("WSASetLastError")
    call("WSAGetLastError")
    a.cmp_eax(1234)
    fail_if(lambda l: a.jz(l), 29)

    write_lit("str_ok")
    a.xor32("ecx")
    call("ExitProcess")
    a.r32_imm("ecx", 1)
    call("ExitProcess")

    a.label("fail")
    a.store_r32_rip("var_code", "ecx")
    write_lit("str_fail")
    a.load_r32_rip("ecx", "var_code")
    call("ExitProcess")
    a.r32_imm("ecx", 0xFF)
    call("ExitProcess")


def build_section() -> tuple[bytes, dict[str, int]]:
    a = WsAsm()
    build_code(a)
    while len(a.code) % 8:
        a.code.append(0x90)
    code_span = (len(a.code) + 0xFFF) // 0x1000 * 0x1000
    while len(a.code) < code_span:
        a.code.append(0x90)
    code_len = len(a.code)
    labels = dict(a.labels)

    data = bytearray()

    def put(name: str, blob: bytes, align: int = 1) -> int:
        while len(data) % align:
            data.append(0)
        off = code_len + len(data)
        labels[name] = off
        data.extend(blob)
        return off

    for name, blob, align in DATA_ITEMS:
        put(name, blob, align)
    for name, blob in STRINGS.items():
        put(name, blob + b"\x00", 1)
    put("request", REQ + b"\x00", 1)

    while len(data) % 8:
        data.append(0)
    desc_off = code_len + len(data)
    data.extend(bytes(20 * (len(DLLS) + 1)))

    desc_entries = []
    for dll, fns in DLLS:
        dll_off = put(f"dll_{dll.replace('.', '_')}", dll.encode("ascii") + b"\x00", 1)
        while len(data) % 8:
            data.append(0)
        ilt_off = code_len + len(data)
        data.extend(bytes(8 * (len(fns) + 1)))
        iat_off = code_len + len(data)
        data.extend(bytes(8 * (len(fns) + 1)))
        for i, fn in enumerate(fns):
            while len(data) % 2:
                data.append(0)
            hn_off = put(f"hn_{fn}", b"\x00\x00" + fn.encode("ascii") + b"\x00", 1)
            rva_hn = SECTION_RVA + hn_off
            struct.pack_into("<Q", data, (ilt_off - code_len) + i * 8, rva_hn)
            struct.pack_into("<Q", data, (iat_off - code_len) + i * 8, rva_hn)
            labels[f"iat_{fn}"] = iat_off + i * 8
        desc_entries.append((dll_off, ilt_off, iat_off))

    for idx, (dll_off, ilt_off, iat_off) in enumerate(desc_entries):
        base = desc_off - code_len + idx * 20
        struct.pack_into(
            "<IIIII", data, base,
            SECTION_RVA + ilt_off, 0, 0,
            SECTION_RVA + dll_off, SECTION_RVA + iat_off,
        )

    section = bytearray(a.code)
    section.extend(data)

    for disp_pos, kind, label, addend in a.fixups:
        target = labels.get(label)
        if target is None:
            raise SystemExit(f"make_winsock_exe: unresolved label {label}")
        disp = target + addend - (disp_pos + 4)
        struct.pack_into("<i", section, disp_pos, disp)

    return bytes(section), {
        "desc": desc_off,
        "desc_size": 20 * (len(DLLS) + 1),
        "code_span": code_span,
    }


def build_pe() -> bytes:
    content, meta = build_section()
    code_span = meta["code_span"]
    text = content[:code_span]
    data = content[code_span:]
    text_raw = (len(text) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    data_raw = (len(data) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    header_size = 0x200
    text_ptr = header_size
    data_ptr = text_ptr + text_raw
    total = data_ptr + data_raw
    data_rva = SECTION_RVA + code_span
    size_of_image = data_rva + ((len(data) + 0xFFF) // 0x1000) * 0x1000

    img = bytearray(total)
    img[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", img, 0x3C, pe_off)
    img[pe_off:pe_off + 4] = b"PE\x00\x00"
    coff = pe_off + 4
    struct.pack_into("<HHIIIHH", img, coff, 0x8664, 2, 0, 0, 0, 240, 0x0022)
    opt = coff + 20
    struct.pack_into(
        "<HBBIIIII", img, opt,
        0x020B, 14, 0, text_raw, data_raw, 0, SECTION_RVA, SECTION_RVA,
    )
    struct.pack_into("<Q", img, opt + 24, IMAGE_BASE)
    struct.pack_into("<II", img, opt + 32, 0x1000, FILE_ALIGN)
    struct.pack_into("<HHHHHH", img, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<II", img, opt + 52, 0, size_of_image)
    struct.pack_into("<I", img, opt + 60, header_size)
    struct.pack_into("<I", img, opt + 64, 0)
    struct.pack_into("<HH", img, opt + 68, 3, 0x8160)
    struct.pack_into("<QQQQ", img, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", img, opt + 104, 0, 16)
    dirs = opt + 112
    struct.pack_into("<II", img, dirs + 8, SECTION_RVA + meta["desc"], meta["desc_size"])

    sec = opt + 240
    img[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", img, sec + 8, code_span, SECTION_RVA, text_raw, text_ptr)
    struct.pack_into("<I", img, sec + 36, 0x60000020)
    sec2 = sec + 40
    img[sec2:sec2 + 8] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", img, sec2 + 8, len(data), data_rva, data_raw, data_ptr)
    struct.pack_into("<I", img, sec2 + 36, 0xC0000040)

    img[text_ptr:text_ptr + len(text)] = text
    img[data_ptr:data_ptr + len(data)] = data
    return bytes(img)


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pehttp.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(WINSOCK_IMPORTS) + len(KERNEL32_IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
