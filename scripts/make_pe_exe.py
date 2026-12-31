#!/usr/bin/env python3
"""Generates `build/pehello.exe`: a real PE32+ (Windows x86_64) console program.

The exe imports 16 functions from kernel32.dll and exercises them through the
Windows x64 ABI: it prints `PE:HELLO`, checks LastError round-tripping, ACP,
process id, heap alloc/free, VirtualAlloc/VirtualFree, GetModuleFileNameA and
GetCommandLineA, prints `PE:OK` and exits with code 42 via ExitProcess.

Code lives in an RX `.text` section and strings, data and import tables in a
separate RW `.data` section (W^X); the machine code is emitted by the tiny
encoder below so the build needs no assembler. Run directly:

    python scripts/make_pe_exe.py [output-path]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

IMAGE_BASE = 0x140000000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200

IMPORTS = [
    "GetStdHandle",
    "WriteFile",
    "ExitProcess",
    "GetCurrentProcessId",
    "SetLastError",
    "GetLastError",
    "GetACP",
    "GetTickCount64",
    "GetProcessHeap",
    "HeapAlloc",
    "HeapFree",
    "VirtualAlloc",
    "VirtualFree",
    "GetModuleFileNameA",
    "lstrlenA",
    "GetCommandLineA",
]

REG = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15,
    "eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7,
    "r8d": 8, "r9d": 9, "r10d": 10, "r11d": 11, "r12d": 12, "r13d": 13, "r14d": 14, "r15d": 15,
}


class Asm:
    def __init__(self) -> None:
        self.code = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []  # (disp_offset, label)

    def emit(self, *parts) -> None:
        for p in parts:
            if isinstance(p, int):
                self.code.append(p)
            else:
                self.code.extend(p)

    def label(self, name: str) -> None:
        self.labels[name] = len(self.code)

    def disp32(self, label: str) -> None:
        self.fixups.append((len(self.code), label))
        self.code.extend(b"\x00\x00\x00\x00")

    def r32_imm(self, reg: str, imm: int) -> None:
        r = REG[reg]
        if r < 8:
            self.code.append(0xB8 + r)
        else:
            self.emit(0x41, 0xB8 + (r - 8))
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def mov_rr(self, dst: str, src: str) -> None:
        d, s = REG[dst], REG[src]
        rex = 0x48 | (0x04 if s >= 8 else 0) | (0x01 if d >= 8 else 0)
        self.emit(rex, 0x89, 0xC0 | ((s & 7) << 3) | (d & 7))

    def sub_rsp(self, imm: int) -> None:
        self.emit(0x48, 0x83, 0xEC, imm)

    def xor32(self, reg: str) -> None:
        r = REG[reg] & 7
        rex = 0x40 | (0x01 if REG[reg] >= 8 else 0)
        self.emit(rex, 0x31, 0xC0 | (r << 3) | r)

    def call_iat(self, slot_label: str) -> None:
        self.emit(0xFF, 0x15)
        self.disp32(slot_label)

    def lea(self, reg: str, label: str) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8D, 0x05 | ((r & 7) << 3))
        self.disp32(label)

    def mov_qword_rsp_imm8(self, off: int, imm: int) -> None:
        self.emit(0x48, 0xC7, 0x44, 0x24, off)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def test_eax(self) -> None:
        self.emit(0x85, 0xC0)

    def test_rax(self) -> None:
        self.emit(0x48, 0x85, 0xC0)

    def cmp_eax(self, imm: int) -> None:
        self.emit(0x3D)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def jcc(self, op: int, label: str) -> None:
        self.emit(0x0F, op)
        self.disp32(label)

    def jz(self, label: str) -> None:
        self.jcc(0x84, label)

    def jne(self, label: str) -> None:
        self.jcc(0x85, label)

    def store_byte_rax(self, val: int) -> None:
        self.emit(0xC6, 0x00, val)


def build_code(a: Asm) -> None:
    a.sub_rsp(0x30)
    # HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE)
    a.r32_imm("ecx", 0xFFFFFFF5)
    a.call_iat("iat_GetStdHandle")
    a.mov_rr("r12", "rax")

    def write(handle: str, msg: str) -> None:
        a.mov_rr("rcx", handle)
        a.lea("rdx", msg)
        a.r32_imm("r8d", len(MESSAGES[msg]))
        a.lea("r9", "var_written")
        a.mov_qword_rsp_imm8(0x20, 0)  # lpOverlapped = NULL
        a.call_iat("iat_WriteFile")

    write("r12", "msg_hello")

    # GetCurrentProcessId() != 0
    a.call_iat("iat_GetCurrentProcessId")
    a.test_eax()
    a.jz("fail")

    # SetLastError(1234); GetLastError() == 1234
    a.r32_imm("ecx", 1234)
    a.call_iat("iat_SetLastError")
    a.call_iat("iat_GetLastError")
    a.cmp_eax(1234)
    a.jne("fail")

    # GetACP() == 1252
    a.call_iat("iat_GetACP")
    a.cmp_eax(1252)
    a.jne("fail")

    # GetTickCount64() (smoke the time path)
    a.call_iat("iat_GetTickCount64")

    # Heap: hHeap = GetProcessHeap(); p = HeapAlloc(hHeap, 0, 64); *p='A'; HeapFree
    a.call_iat("iat_GetProcessHeap")
    a.mov_rr("r13", "rax")
    a.mov_rr("rcx", "r13")
    a.xor32("edx")
    a.r32_imm("r8d", 64)
    a.call_iat("iat_HeapAlloc")
    a.test_rax()
    a.jz("fail")
    a.store_byte_rax(0x41)
    a.mov_rr("r14", "rax")
    a.mov_rr("rcx", "r13")
    a.xor32("edx")
    a.mov_rr("r8", "r14")
    a.call_iat("iat_HeapFree")
    a.test_eax()
    a.jz("fail")

    # VirtualAlloc(NULL, 4096, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE) -> write -> VirtualFree
    a.xor32("ecx")
    a.r32_imm("edx", 4096)
    a.r32_imm("r8d", 0x3000)
    a.r32_imm("r9d", 4)
    a.call_iat("iat_VirtualAlloc")
    a.test_rax()
    a.jz("fail")
    a.store_byte_rax(0x42)
    a.mov_rr("r15", "rax")
    a.mov_rr("rcx", "r15")
    a.xor32("edx")
    a.r32_imm("r8d", 0x8000)  # MEM_RELEASE
    a.call_iat("iat_VirtualFree")
    a.test_eax()
    a.jz("fail")

    # GetModuleFileNameA(NULL, path, 64) -> lstrlenA(path) > 0
    a.xor32("ecx")
    a.lea("rdx", "buf_path")
    a.r32_imm("r8d", 64)
    a.call_iat("iat_GetModuleFileNameA")
    a.test_eax()
    a.jz("fail")
    a.lea("rcx", "buf_path")
    a.call_iat("iat_lstrlenA")
    a.test_eax()
    a.jz("fail")

    # GetCommandLineA() != NULL and non-empty
    a.call_iat("iat_GetCommandLineA")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("rcx", "rax")
    a.call_iat("iat_lstrlenA")
    a.test_eax()
    a.jz("fail")

    write("r12", "msg_ok")
    a.r32_imm("ecx", 42)
    a.call_iat("iat_ExitProcess")

    a.label("fail")
    write("r12", "msg_fail")
    a.r32_imm("ecx", 1)
    a.call_iat("iat_ExitProcess")
    a.emit(0xCC)
    a.emit(0xF4)


MESSAGES = {
    "msg_hello": b"PE:HELLO\n",
    "msg_ok": b"PE:OK\n",
    "msg_fail": b"PE:FAIL\n",
}


def build_section() -> tuple[bytes, dict[str, int]]:
    a = Asm()
    build_code(a)
    while len(a.code) % 8:
        a.code.append(0x90)
    # Pad the code to a page boundary so the image splits cleanly into an RX
    # .text section and an RW .data section (W^X) with unchanged relative offsets.
    code_span = (len(a.code) + 0xFFF) // 0x1000 * 0x1000
    while len(a.code) < code_span:
        a.code.append(0x90)
    code_len = len(a.code)
    labels = dict(a.labels)

    data = bytearray()

    def put_label(name: str) -> None:
        labels[name] = code_len + len(data)

    def put(name: str, blob: bytes, align: int = 1) -> None:
        while len(data) % align:
            data.append(0)
        put_label(name)
        data.extend(blob)

    for name, blob in MESSAGES.items():
        put(name, blob)
    put("buf_path", bytes(64))
    put("var_written", bytes(8), align=8)

    # Import descriptor + tables.
    while len(data) % 8:
        data.append(0)
    desc_off = code_len + len(data)
    data.extend(bytes(40))  # descriptor (patched below)
    put("imp_dll_name", b"kernel32.dll\x00")
    while len(data) % 8:
        data.append(0)
    ilt_off = code_len + len(data)
    data.extend(bytes(8 * (len(IMPORTS) + 1)))
    iat_off = code_len + len(data)
    data.extend(bytes(8 * (len(IMPORTS) + 1)))
    for i, fn in enumerate(IMPORTS):
        while len(data) % 2:
            data.append(0)
        hn_off = code_len + len(data)
        data.extend(b"\x00\x00" + fn.encode("ascii") + b"\x00")
        rva_hn = SECTION_RVA + hn_off
        struct.pack_into("<Q", data, (ilt_off - code_len) + i * 8, rva_hn)
        struct.pack_into("<Q", data, (iat_off - code_len) + i * 8, rva_hn)
        labels[f"iat_{fn}"] = iat_off + i * 8

    desc_rva = SECTION_RVA + desc_off
    struct.pack_into("<IIIII", data, desc_off - code_len,
                     SECTION_RVA + ilt_off, 0, 0,
                     SECTION_RVA + labels["imp_dll_name"], SECTION_RVA + iat_off)

    section = bytearray(a.code)
    section.extend(data)

    # Resolve RIP-relative fixups (all relative to the end of each disp32).
    for disp_pos, label in a.fixups:
        target = labels[label]
        disp = target - (disp_pos + 4)
        struct.pack_into("<i", section, disp_pos, disp)

    return bytes(section), {"desc": desc_off, "section_span": len(section), "code_span": code_span}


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
    # DOS header
    img[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", img, 0x3C, pe_off)
    img[pe_off:pe_off + 4] = b"PE\x00\x00"
    coff = pe_off + 4
    struct.pack_into("<HHIIIHH", img, coff,
                     0x8664, 2, 0, 0, 0, 240, 0x0022)
    opt = coff + 20
    struct.pack_into("<HBBIIIII", img, opt,
                     0x020B, 14, 0, text_raw, data_raw, 0, SECTION_RVA, SECTION_RVA)
    struct.pack_into("<Q", img, opt + 24, IMAGE_BASE)
    struct.pack_into("<II", img, opt + 32, 0x1000, FILE_ALIGN)
    struct.pack_into("<HHHHHH", img, opt + 40,
                     6, 0, 0, 0, 6, 0)
    struct.pack_into("<II", img, opt + 52, 0, size_of_image)
    img[opt + 60:opt + 64] = struct.pack("<I", header_size)
    img[opt + 64:opt + 68] = struct.pack("<I", 0)
    struct.pack_into("<HH", img, opt + 68, 3, 0x8160)
    struct.pack_into("<QQQQ", img, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", img, opt + 104, 0, 16)
    dirs = opt + 112
    struct.pack_into("<II", img, dirs + 8, SECTION_RVA + meta["desc"], 40)

    sec = opt + 240
    img[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", img, sec + 8,
                     code_span, SECTION_RVA, text_raw, text_ptr)
    struct.pack_into("<I", img, sec + 36, 0x60000020)  # RX code
    sec2 = sec + 40
    img[sec2:sec2 + 8] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", img, sec2 + 8,
                     len(data), data_rva, data_raw, data_ptr)
    struct.pack_into("<I", img, sec2 + 36, 0xC0000040)  # RW initialized data

    img[text_ptr:text_ptr + len(text)] = text
    img[data_ptr:data_ptr + len(data)] = data
    return bytes(img)


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pehello.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
