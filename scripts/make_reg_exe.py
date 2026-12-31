#!/usr/bin/env python3
"""Generates `build/regtest.exe`: a real PE32+ program exercising `advapi32.dll`.

The exe imports the registry entry points from advapi32.dll (plus GetStdHandle,
WriteFile and ExitProcess from kernel32.dll) and drives the kernel registry through
the Windows x64 ABI: RegCreateKeyExA, RegSetValueExA (REG_SZ and REG_DWORD),
RegQueryValueExA (value round-trip, size and type checks, missing value ->
ERROR_FILE_NOT_FOUND), RegQueryInfoKeyA, RegEnumKeyExA, RegDeleteValueA,
RegDeleteKeyA and RegCloseKey. It prints the read-back string, the enumerated
subkeys of HKLM\\SOFTWARE, then `REG:OK` and exits with code 0 (or prints
`REG:FAIL` and exits 1).

Run directly:

    python scripts/make_reg_exe.py [output-path]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

IMAGE_BASE = 0x140000000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200

KERNEL32_IMPORTS = ["GetStdHandle", "WriteFile", "ExitProcess"]
ADVAPI32_IMPORTS = [
    "RegCreateKeyExA",
    "RegSetValueExA",
    "RegQueryValueExA",
    "RegQueryInfoKeyA",
    "RegEnumKeyExA",
    "RegDeleteValueA",
    "RegDeleteKeyA",
    "RegCloseKey",
]
IMPORTS = KERNEL32_IMPORTS + ADVAPI32_IMPORTS

REG = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15,
    "eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7,
    "r8d": 8, "r9d": 9, "r10d": 10, "r11d": 11, "r12d": 12, "r13d": 13, "r14d": 14, "r15d": 15,
}

HKEY_LOCAL_MACHINE = 0xFFFFFFFF80000002
KEY_ALL_ACCESS = 0xF003F
ERROR_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_NO_MORE_ITEMS = 259


class Asm:
    def __init__(self) -> None:
        self.code = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, int, str]] = []  # (pos, kind, label)

    def emit(self, *parts) -> None:
        for p in parts:
            if isinstance(p, int):
                self.code.append(p)
            else:
                self.code.extend(p)

    def label(self, name: str) -> None:
        self.labels[name] = len(self.code)

    def _rel32(self, kind: int, label: str) -> None:
        self.fixups.append((len(self.code), kind, label))
        self.code.extend(b"\x00\x00\x00\x00")

    def r32_imm(self, reg: str, imm: int) -> None:
        r = REG[reg]
        if r < 8:
            self.code.append(0xB8 + r)
        else:
            self.emit(0x41, 0xB8 + (r - 8))
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def r64_imm(self, reg: str, imm: int) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0xB8 + (r & 7))
        self.code.extend(struct.pack("<Q", imm & 0xFFFFFFFFFFFFFFFF))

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
        self._rel32(0, slot_label)

    def lea(self, reg: str, label: str) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8D, 0x05 | ((r & 7) << 3))
        self._rel32(0, label)

    def load_r64_rip(self, reg: str, label: str) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x05 | ((r & 7) << 3))
        self._rel32(0, label)

    def load_r32_rip(self, reg: str, label: str) -> None:
        r = REG[reg]
        if r >= 8:
            self.emit(0x44, 0x8B, 0x05 | ((r & 7) << 3))
        else:
            self.emit(0x8B, 0x05 | (r << 3))
        self._rel32(0, label)

    def store_r32_rip(self, label: str, reg: str) -> None:
        r = REG[reg]
        if r >= 8:
            self.emit(0x44, 0x89, 0x05 | ((r & 7) << 3))
        else:
            self.emit(0x89, 0x05 | (r << 3))
        self._rel32(0, label)

    def store_imm32_rip(self, label: str, imm: int) -> None:
        self.emit(0xC7, 0x05)
        self._rel32(1, label)  # RIP base is after the trailing imm32 (kind 1)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def store_rax_rsp(self, off: int) -> None:
        self.emit(0x48, 0x89, 0x44, 0x24, off)

    def mov_qword_rsp_imm8(self, off: int, imm: int) -> None:
        self.emit(0x48, 0xC7, 0x44, 0x24, off)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def test_eax(self) -> None:
        self.emit(0x85, 0xC0)

    def cmp_eax(self, imm: int) -> None:
        self.emit(0x3D)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def jcc(self, op: int, label: str) -> None:
        self.emit(0x0F, op)
        self._rel32(0, label)

    def jz(self, label: str) -> None:
        self.jcc(0x84, label)

    def jnz(self, label: str) -> None:
        self.jcc(0x85, label)

    def jb(self, label: str) -> None:
        self.jcc(0x82, label)

    def je(self, label: str) -> None:
        self.jcc(0x84, label)

    def inc_r64(self, reg: str) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0xFF, 0xC0 | (r & 7))

    def cmp_r64_imm8(self, reg: str, imm: int) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0x83, 0xF8 | (r & 7), imm & 0xFF)


def build_code(a: Asm) -> None:
    a.sub_rsp(0x60)
    # stdout handle
    a.r32_imm("ecx", 0xFFFFFFF5)
    a.call_iat("iat_GetStdHandle")
    a.mov_rr("r12", "rax")

    # --- RegCreateKeyExA(HKLM, "SOFTWARE\\Win32Test", 0, 0, 0, KEY_ALL_ACCESS, 0, &hkey, &disp)
    a.r64_imm("rcx", HKEY_LOCAL_MACHINE)
    a.lea("rdx", "key_win32test")
    a.xor32("r8d")
    a.xor32("r9d")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.mov_qword_rsp_imm8(0x28, KEY_ALL_ACCESS)
    a.mov_qword_rsp_imm8(0x30, 0)
    a.lea("rax", "var_hkey")
    a.store_rax_rsp(0x38)
    a.lea("rax", "var_disp")
    a.store_rax_rsp(0x40)
    a.call_iat("iat_RegCreateKeyExA")
    a.test_eax()
    a.store_imm32_rip("var_code", 66)
    a.jnz("fail")

    # --- RegSetValueExA(hkey, "Greeting", 0, REG_SZ=1, "hello-from-pe", 14)
    a.load_r64_rip("rcx", "var_hkey")
    a.lea("rdx", "val_greeting")
    a.xor32("r8d")
    a.r32_imm("r9d", 1)
    a.lea("rax", "msg_greeting")
    a.store_rax_rsp(0x20)
    a.mov_qword_rsp_imm8(0x28, 14)
    a.call_iat("iat_RegSetValueExA")
    a.test_eax()
    a.store_imm32_rip("var_code", 67)
    a.jnz("fail")

    # --- RegQueryValueExA(hkey, "Greeting", 0, &var_type, out_buf, &var_size)
    a.load_r64_rip("rcx", "var_hkey")
    a.lea("rdx", "val_greeting")
    a.xor32("r8d")
    a.lea("r9", "var_type")
    a.store_imm32_rip("var_size", 64)
    a.lea("rax", "out_buf")
    a.store_rax_rsp(0x20)
    a.lea("rax", "var_size")
    a.store_rax_rsp(0x28)
    a.call_iat("iat_RegQueryValueExA")
    a.test_eax()
    a.store_imm32_rip("var_code", 68)
    a.jnz("fail")
    a.load_r32_rip("eax", "var_type")
    a.cmp_eax(1)
    a.store_imm32_rip("var_code", 69)
    a.jnz("fail")
    a.load_r32_rip("eax", "var_size")
    a.cmp_eax(14)
    a.store_imm32_rip("var_code", 70)
    a.jnz("fail")

    def write(ptr_label: str, len: int) -> None:
        a.mov_rr("rcx", "r12")
        a.lea("rdx", ptr_label)
        a.r32_imm("r8d", len)
        a.lea("r9", "var_written")
        a.mov_qword_rsp_imm8(0x20, 0)
        a.call_iat("iat_WriteFile")

    write("out_buf", 13)
    write("msg_nl", 1)

    # --- DWORD round-trip: RegSetValueExA(hkey, "Number", 0, REG_DWORD=4, &dword_data, 4)
    a.store_imm32_rip("dword_data", 0x1234)
    a.load_r64_rip("rcx", "var_hkey")
    a.lea("rdx", "val_number")
    a.xor32("r8d")
    a.r32_imm("r9d", 4)
    a.lea("rax", "dword_data")
    a.store_rax_rsp(0x20)
    a.mov_qword_rsp_imm8(0x28, 4)
    a.call_iat("iat_RegSetValueExA")
    a.test_eax()
    a.store_imm32_rip("var_code", 71)
    a.jnz("fail")

    a.load_r64_rip("rcx", "var_hkey")
    a.lea("rdx", "val_number")
    a.xor32("r8d")
    a.lea("r9", "var_type")
    a.store_imm32_rip("var_size", 4)
    a.lea("rax", "var_dword")
    a.store_rax_rsp(0x20)
    a.lea("rax", "var_size")
    a.store_rax_rsp(0x28)
    a.call_iat("iat_RegQueryValueExA")
    a.test_eax()
    a.store_imm32_rip("var_code", 72)
    a.jnz("fail")
    a.load_r32_rip("eax", "var_type")
    a.cmp_eax(4)
    a.store_imm32_rip("var_code", 73)
    a.jnz("fail")
    a.load_r32_rip("eax", "var_dword")
    a.cmp_eax(0x1234)
    a.store_imm32_rip("var_code", 74)
    a.jnz("fail")

    # --- Missing value -> ERROR_FILE_NOT_FOUND
    a.load_r64_rip("rcx", "var_hkey")
    a.lea("rdx", "val_missing")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_imm32_rip("var_size", 16)
    a.mov_qword_rsp_imm8(0x20, 0)
    a.lea("rax", "var_size")
    a.store_rax_rsp(0x28)
    a.call_iat("iat_RegQueryValueExA")
    a.cmp_eax(ERROR_FILE_NOT_FOUND)
    a.store_imm32_rip("var_code", 75)
    a.jnz("fail")

    # --- RegQueryInfoKeyA(hkey, 0,0,0, &subkeys, &maxsub, 0, &values, &maxvalname, &maxval, 0, 0)
    a.load_r64_rip("rcx", "var_hkey")
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.lea("rax", "var_subkeys")
    a.store_rax_rsp(0x20)
    a.lea("rax", "var_maxsub")
    a.store_rax_rsp(0x28)
    a.mov_qword_rsp_imm8(0x30, 0)
    a.lea("rax", "var_values")
    a.store_rax_rsp(0x38)
    a.lea("rax", "var_maxname")
    a.store_rax_rsp(0x40)
    a.lea("rax", "var_maxval")
    a.store_rax_rsp(0x48)
    a.mov_qword_rsp_imm8(0x50, 0)
    a.mov_qword_rsp_imm8(0x58, 0)
    a.call_iat("iat_RegQueryInfoKeyA")
    a.test_eax()
    a.store_imm32_rip("var_code", 76)
    a.jnz("fail")
    a.load_r32_rip("eax", "var_values")
    a.cmp_eax(2)
    a.store_imm32_rip("var_code", 77)
    a.jnz("fail")

    # --- Open HKLM\SOFTWARE and enumerate its subkeys
    a.r64_imm("rcx", HKEY_LOCAL_MACHINE)
    a.lea("rdx", "key_software")
    a.xor32("r8d")
    a.xor32("r9d")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.mov_qword_rsp_imm8(0x28, KEY_ALL_ACCESS)
    a.mov_qword_rsp_imm8(0x30, 0)
    a.lea("rax", "var_sw")
    a.store_rax_rsp(0x38)
    a.mov_qword_rsp_imm8(0x40, 0)
    a.call_iat("iat_RegCreateKeyExA")
    a.test_eax()
    a.store_imm32_rip("var_code", 78)
    a.jnz("fail")

    a.xor32("r13d")
    a.label("enum_loop")
    a.load_r64_rip("rcx", "var_sw")
    a.mov_rr("rdx", "r13")
    a.lea("r8", "name_buf")
    a.lea("r9", "var_namelen")
    a.store_imm32_rip("var_namelen", 64)
    a.mov_qword_rsp_imm8(0x20, 0)
    a.mov_qword_rsp_imm8(0x28, 0)
    a.mov_qword_rsp_imm8(0x30, 0)
    a.mov_qword_rsp_imm8(0x38, 0)
    a.call_iat("iat_RegEnumKeyExA")
    a.cmp_eax(ERROR_NO_MORE_ITEMS)
    a.je("enum_done")
    a.test_eax()
    a.store_imm32_rip("var_code", 79)
    a.jnz("fail")
    a.mov_rr("rcx", "r12")
    a.lea("rdx", "name_buf")
    a.load_r32_rip("r8d", "var_namelen")
    a.lea("r9", "var_written")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_WriteFile")
    write("msg_nl", 1)
    a.inc_r64("r13")
    a.cmp_r64_imm8("r13", 32)
    a.jb("enum_loop")
    a.label("enum_done")

    # --- Cleanup: delete values, close handles, delete test key
    a.load_r64_rip("rcx", "var_hkey")
    a.lea("rdx", "val_greeting")
    a.call_iat("iat_RegDeleteValueA")
    a.test_eax()
    a.store_imm32_rip("var_code", 80)
    a.jnz("fail")

    a.load_r64_rip("rcx", "var_hkey")
    a.lea("rdx", "val_number")
    a.call_iat("iat_RegDeleteValueA")
    a.test_eax()
    a.store_imm32_rip("var_code", 81)
    a.jnz("fail")

    a.load_r64_rip("rcx", "var_hkey")
    a.call_iat("iat_RegCloseKey")
    a.test_eax()
    a.store_imm32_rip("var_code", 82)
    a.jnz("fail")

    a.load_r64_rip("rcx", "var_sw")
    a.call_iat("iat_RegCloseKey")
    a.test_eax()
    a.store_imm32_rip("var_code", 83)
    a.jnz("fail")

    a.r64_imm("rcx", HKEY_LOCAL_MACHINE)
    a.lea("rdx", "key_win32test")
    a.call_iat("iat_RegDeleteKeyA")
    a.test_eax()
    a.store_imm32_rip("var_code", 84)
    a.jnz("fail")

    write("msg_ok", 7)
    a.xor32("ecx")
    a.call_iat("iat_ExitProcess")
    a.emit(0xCC)

    a.label("fail")
    a.mov_rr("rcx", "r12")
    a.lea("rdx", "var_code")
    a.r32_imm("r8d", 1)
    a.lea("r9", "var_written")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_WriteFile")
    write("msg_fail", 9)
    a.r32_imm("ecx", 1)
    a.call_iat("iat_ExitProcess")
    a.emit(0xCC)
    a.emit(0xF4)


DATA_ITEMS: list[tuple[str, bytes, int]] = [
    ("key_win32test", b"SOFTWARE\\Win32Test\x00", 1),
    ("key_software", b"SOFTWARE\x00", 1),
    ("val_greeting", b"Greeting\x00", 1),
    ("val_number", b"Number\x00", 1),
    ("val_missing", b"NoSuchValue\x00", 1),
    ("msg_greeting", b"hello-from-pe\x00", 1),
    ("msg_nl", b"\n", 1),
    ("msg_ok", b"REG:OK\n", 1),
    ("msg_fail", b"REG:FAIL\n", 1),
    ("out_buf", bytes(64), 1),
    ("name_buf", bytes(64), 1),
    ("dword_data", bytes(8), 8),
    ("var_hkey", bytes(8), 8),
    ("var_sw", bytes(8), 8),
    ("var_written", bytes(8), 8),
    ("var_disp", bytes(8), 4),
    ("var_type", bytes(8), 4),
    ("var_size", bytes(8), 4),
    ("var_dword", bytes(8), 4),
    ("var_code", bytes(8), 4),
    ("var_namelen", bytes(8), 4),
    ("var_subkeys", bytes(8), 4),
    ("var_maxsub", bytes(8), 4),
    ("var_values", bytes(8), 4),
    ("var_maxname", bytes(8), 4),
    ("var_maxval", bytes(8), 4),
]

DLLS = [("kernel32.dll", KERNEL32_IMPORTS), ("advapi32.dll", ADVAPI32_IMPORTS)]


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

    def put(name: str, blob: bytes, align: int = 1) -> int:
        while len(data) % align:
            data.append(0)
        off = code_len + len(data)
        labels[name] = off
        data.extend(blob)
        return off

    for name, blob, align in DATA_ITEMS:
        put(name, blob, align)

    # Import descriptors: one per DLL plus a null terminator descriptor.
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
    desc_bytes = 20 * (len(DLLS) + 1)

    section = bytearray(a.code)
    section.extend(data)

    for disp_pos, kind, label in a.fixups:
        target = labels.get(label)
        if target is None:
            raise SystemExit(f"make_reg_exe: unresolved label {label}")
        disp = target - (disp_pos + (8 if kind == 1 else 4))
        struct.pack_into("<i", section, disp_pos, disp)

    return bytes(section), {"desc": desc_off, "desc_size": desc_bytes, "code_span": code_span}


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
    struct.pack_into("<HBBIIIII", img, opt,
                     0x020B, 14, 0, text_raw, data_raw, 0, SECTION_RVA, SECTION_RVA)
    struct.pack_into("<Q", img, opt + 24, IMAGE_BASE)
    struct.pack_into("<II", img, opt + 32, 0x1000, FILE_ALIGN)
    struct.pack_into("<HHHHHH", img, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<II", img, opt + 52, 0, size_of_image)
    img[opt + 60:opt + 64] = struct.pack("<I", header_size)
    img[opt + 64:opt + 68] = struct.pack("<I", 0)
    struct.pack_into("<HH", img, opt + 68, 3, 0x8160)
    struct.pack_into("<QQQQ", img, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", img, opt + 104, 0, 16)
    dirs = opt + 112
    struct.pack_into("<II", img, dirs + 8, SECTION_RVA + meta["desc"], meta["desc_size"])

    sec = opt + 240
    img[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", img, sec + 8, code_span, SECTION_RVA, text_raw, text_ptr)
    struct.pack_into("<I", img, sec + 36, 0x60000020)  # RX code
    sec2 = sec + 40
    img[sec2:sec2 + 8] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", img, sec2 + 8, len(data), data_rva, data_raw, data_ptr)
    struct.pack_into("<I", img, sec2 + 36, 0xC0000040)  # RW initialized data

    img[text_ptr:text_ptr + len(text)] = text
    img[data_ptr:data_ptr + len(data)] = data
    return bytes(img)


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "regtest.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
