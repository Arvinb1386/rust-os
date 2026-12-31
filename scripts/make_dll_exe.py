#!/usr/bin/env python3
"""Generates a real PE32+ (Windows x86_64) test DLL and a consumer EXE.

Outputs:
  * `hello.dll` (default `build/hello.dll`): a DLL exporting `Add(a, b)`,
    `Greet(buf)` (imports `lstrcpyA`/`lstrlenA` from kernel32.dll) and
    `GetValue()` (reads a value through an absolute pointer, so its `.reloc`
    table must be applied when the image is relocated). Its preferred image
    base is 0x140000000 -- the same base as the EXE -- so the loader must
    relocate it into a free range of the task's address space.
  * `dlltest.exe` (default `build/dlltest.exe`): loads `hello.dll` with
    `LoadLibraryA`, resolves exports with `GetProcAddress`, calls `Add(3, 4)`
    (expects 7), `Greet` (expects 9 and "H..." in the buffer) and `GetValue`
    (expects 1234), calls `FreeLibrary`, repeats with `LoadLibraryW`, checks
    that a missing DLL returns NULL with error 126, prints `DLL:OK` and exits 0
    (or prints `DLL:FAIL` and exits 1).

Usage:
    python scripts/make_dll_exe.py [dll-output] [exe-output]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_pe_exe import Asm, REG  # noqa: E402

SECTION_RVA = 0x1000
FILE_ALIGN = 0x200
SHARED_BASE = 0x140000000  # EXE and DLL both prefer this base -> DLL relocates


class AsmX(Asm):
    def call_reg(self, reg: str) -> None:
        r = REG[reg]
        rex = 0x40 | (0x01 if r >= 8 else 0)
        self.emit(rex, 0xFF, 0xD0 | (r & 7))

    def call_mem_rip(self, label: str) -> None:
        self.emit(0xFF, 0x15)
        self.disp32(label)

    def movzx_eax_byte_label(self, label: str) -> None:
        self.emit(0x0F, 0xB6, 0x05)
        self.disp32(label)

    def mov_rax_rip(self, label: str) -> None:
        self.emit(0x48, 0x8B, 0x05)
        self.disp32(label)

    def mov_eax_ptr_rax(self) -> None:
        self.emit(0x8B, 0x00)

    def lea_eax_rcx_rdx(self) -> None:
        self.emit(0x8D, 0x04, 0x11)

    def ret(self) -> None:
        self.emit(0xC3)

    def jmp(self, label: str) -> None:
        self.emit(0xE9)
        self.disp32(label)

    def add_rsp(self, imm: int) -> None:
        self.emit(0x48, 0x83, 0xC4, imm)

    def mov_eax_imm(self, imm: int) -> None:
        self.emit(0xB8)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))


class Data:
    """Accumulates an RW section after a page-aligned code section."""

    def __init__(self, code_len: int, code_labels: dict[str, int]) -> None:
        self.code_len = code_len
        self.labels = dict(code_labels)
        self.buf = bytearray()

    def off_rva(self, off: int) -> int:
        return SECTION_RVA + self.code_len + off

    def put(self, name: str | None, blob: bytes, align: int = 1) -> int:
        while len(self.buf) % align:
            self.buf.append(0)
        off = len(self.buf)
        if name:
            self.labels[name] = self.code_len + off
        self.buf.extend(blob)
        return off

    def reserve(self, size: int, align: int = 1) -> int:
        while len(self.buf) % align:
            self.buf.append(0)
        off = len(self.buf)
        self.buf.extend(bytes(size))
        return off

    def pack(self, off: int, fmt: str, *vals) -> None:
        struct.pack_into(fmt, self.buf, off, *vals)

    def label_off(self, name: str) -> int:
        return self.labels[name]

    def rva_of(self, name: str) -> int:
        return SECTION_RVA + self.labels[name]


def encode_relocs(code_len: int, abs_ptr_off: int) -> bytes:
    va_rva = SECTION_RVA + code_len + abs_ptr_off
    page_rva = va_rva & ~0xFFF
    entry = (10 << 12) | (va_rva & 0xFFF)  # IMAGE_REL_BASED_DIR64
    return struct.pack("<IIHH", page_rva, 12, entry, 0)


def build_headers(image_base: int, sections: list[dict], dirs: dict[int, tuple[int, int]], is_dll: bool, entry_rva: int) -> bytes:
    pe_off = 0x80
    opt = pe_off + 4 + 20
    header_size = 0x200
    sec_table = opt + 240
    total_header = max(header_size, sec_table + len(sections) * 40)
    header_size = (total_header + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN

    img = bytearray(header_size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, pe_off)
    img[pe_off:pe_off + 4] = b"PE\x00\x00"
    coff = pe_off + 4
    chars = 0x0022 | (0x2000 if is_dll else 0)
    struct.pack_into("<HHIIIHH", img, coff, 0x8664, len(sections), 0, 0, 0, 240, chars)
    text_raw = sections[0]["raw_size"]
    init_raw = sum(s["raw_size"] for s in sections[1:])
    struct.pack_into("<HBBIIIII", img, opt,
                     0x020B, 14, 0, text_raw, init_raw, 0, entry_rva, SECTION_RVA)
    struct.pack_into("<Q", img, opt + 24, image_base)
    struct.pack_into("<II", img, opt + 32, 0x1000, FILE_ALIGN)
    struct.pack_into("<HHHHHH", img, opt + 40, 6, 0, 0, 0, 6, 0)
    size_of_image = max(s["rva"] + ((s["vsize"] + 0xFFF) // 0x1000) * 0x1000 for s in sections)
    struct.pack_into("<II", img, opt + 52, 0, size_of_image)
    struct.pack_into("<I", img, opt + 60, header_size)
    struct.pack_into("<HH", img, opt + 68, 3, 0x8160)  # console subsystem
    struct.pack_into("<QQQQ", img, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", img, opt + 104, 0, 16)
    for idx, (rva, size) in dirs.items():
        struct.pack_into("<II", img, opt + 112 + idx * 8, rva, size)
    for i, s in enumerate(sections):
        sh = sec_table + i * 40
        name = s["name"].encode("ascii")[:8].ljust(8, b"\x00")
        img[sh:sh + 8] = name
        struct.pack_into("<IIII", img, sh + 8, s["vsize"], s["rva"], s["raw_size"], s["raw_ptr"])
        struct.pack_into("<I", img, sh + 36, s["chars"])
    return bytes(img)


def build_hello_dll() -> bytes:
    a = AsmX()

    def code(a: AsmX) -> None:
        a.label("DllMain")
        a.mov_eax_imm(1)
        a.ret()
        a.label("Add")
        a.lea_eax_rcx_rdx()
        a.ret()
        a.label("GetValue")
        a.mov_rax_rip("abs_ptr")
        a.mov_eax_ptr_rax()
        a.ret()
        a.label("Greet")
        a.sub_rsp(0x28)
        a.lea("rdx", "msg_hello")
        a.call_mem_rip("iat_lstrcpyA")
        a.mov_rr("rcx", "rax")
        a.call_mem_rip("iat_lstrlenA")
        a.add_rsp(0x28)
        a.ret()

    code(a)
    while len(a.code) % 8:
        a.code.append(0x90)
    code_span = (len(a.code) + 0xFFF) // 0x1000 * 0x1000
    while len(a.code) < code_span:
        a.code.append(0x90)
    code_len = len(a.code)
    d = Data(code_len, a.labels)

    d.put("msg_hello", b"HELLO:DLL\x00")
    d.put("dll_name", b"hello.dll\x00")
    for name in ("Add", "Greet", "GetValue"):
        d.put(f"str_{name}", name.encode("ascii") + b"\x00")
    d.put("value_slot", struct.pack("<I", 1234), align=8)
    value_slot_rva = d.rva_of("value_slot")
    abs_ptr_off = d.put("abs_ptr", struct.pack("<Q", SHARED_BASE + value_slot_rva), align=8)

    # Import table: kernel32!lstrcpyA, kernel32!lstrlenA.
    imports = ["lstrcpyA", "lstrlenA"]
    imp_off = d.reserve(40, align=8)
    d.put("imp_dll", b"kernel32.dll\x00")
    ilt_off = d.reserve(8 * (len(imports) + 1), align=8)
    iat_off = d.reserve(8 * (len(imports) + 1), align=8)
    for i, fn in enumerate(imports):
        hn = d.put(None, b"\x00\x00" + fn.encode("ascii") + b"\x00", align=2)
        rva_hn = d.off_rva(hn)
        d.pack(ilt_off + i * 8, "<Q", rva_hn)
        d.pack(iat_off + i * 8, "<Q", rva_hn)
        d.labels[f"iat_{fn}"] = code_len + iat_off + i * 8
    d.pack(imp_off, "<IIIII",
           d.off_rva(ilt_off), 0, 0, d.rva_of("imp_dll"), d.off_rva(iat_off))

    # Export directory (dll name string lives inside the directory range).
    exp_off = d.reserve(40, align=4)
    exp_name_off = d.put(None, b"hello.dll\x00")
    export_size = 40 + 10
    funcs_order = ["Add", "Greet", "GetValue"]
    funcs_off = d.reserve(4 * len(funcs_order), align=4)
    for i, fn in enumerate(funcs_order):
        d.pack(funcs_off + i * 4, "<I", SECTION_RVA + d.labels[fn])
    sorted_names = [("Add", 0), ("GetValue", 2), ("Greet", 1)]
    names_off = d.reserve(4 * len(sorted_names), align=4)
    ords_off = d.reserve(2 * len(sorted_names), align=2)
    for i, (fn, idx) in enumerate(sorted_names):
        d.pack(names_off + i * 4, "<I", d.rva_of(f"str_{fn}"))
        d.pack(ords_off + i * 2, "<H", idx)
    d.pack(exp_off, "<IIHHIIIIIII",
           0, 0, 0, 0, d.off_rva(exp_name_off), 1,
           len(funcs_order), len(sorted_names), d.off_rva(funcs_off),
           d.off_rva(names_off), d.off_rva(ords_off))

    for pos, label in a.fixups:
        target = d.labels[label]
        struct.pack_into("<i", a.code, pos, target - (pos + 4))

    text = bytes(a.code)
    data = bytes(d.buf)
    reloc = encode_relocs(d.code_len, abs_ptr_off)

    text_raw = (len(text) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    data_raw = (len(data) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    reloc_raw = (len(reloc) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    data_rva = SECTION_RVA + code_len
    reloc_rva = data_rva + ((len(data) + 0xFFF) // 0x1000) * 0x1000

    dirs = {
        0: (d.off_rva(exp_off), export_size),
        1: (d.off_rva(imp_off), 40),
        5: (reloc_rva, len(reloc)),
    }
    ptr = 0x200
    text_ptr = ptr
    data_ptr = ptr + text_raw
    reloc_ptr = data_ptr + data_raw
    sections = [
        {"name": ".text", "vsize": code_len, "rva": SECTION_RVA, "raw_size": text_raw, "raw_ptr": text_ptr, "chars": 0x60000020},
        {"name": ".data", "vsize": len(data), "rva": data_rva, "raw_size": data_raw, "raw_ptr": data_ptr, "chars": 0xC0000040},
        {"name": ".reloc", "vsize": len(reloc), "rva": reloc_rva, "raw_size": reloc_raw, "raw_ptr": reloc_ptr, "chars": 0x40000040},
    ]
    header = build_headers(SHARED_BASE, sections, dirs, is_dll=True,
                           entry_rva=SECTION_RVA + a.labels["DllMain"])
    img = bytearray(header)
    img.extend(b"\x00" * (reloc_ptr + reloc_raw - len(img)))
    img[text_ptr:text_ptr + len(text)] = text
    img[data_ptr:data_ptr + len(data)] = data
    img[reloc_ptr:reloc_ptr + len(reloc)] = reloc
    return bytes(img)


EXE_IMPORTS = [
    "GetStdHandle",
    "WriteFile",
    "ExitProcess",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "FreeLibrary",
    "GetLastError",
]

EXE_MESSAGES = {
    "msg_ok": b"DLL:OK\n",
    "msg_fail": b"DLL:FAIL\n",
    "m1": b"1\n", "m2": b"2\n", "m3": b"3\n", "m4": b"4\n",
    "m5": b"5\n", "m6": b"6\n", "m7": b"7\n", "m8": b"8\n",
}


def build_dlltest_exe() -> bytes:
    a = AsmX()

    def write(handle: str, msg: str) -> None:
        a.mov_rr("rcx", handle)
        a.lea("rdx", msg)
        a.r32_imm("r8d", len(EXE_MESSAGES[msg]))
        a.lea("r9", "var_written")
        a.mov_qword_rsp_imm8(0x20, 0)
        a.call_iat("iat_WriteFile")

    a.sub_rsp(0x30)
    a.r32_imm("ecx", 0xFFFFFFF5)
    a.call_iat("iat_GetStdHandle")
    a.mov_rr("r12", "rax")

    # h = LoadLibraryA("hello.dll")
    a.lea("rcx", "dll_name")
    a.call_iat("iat_LoadLibraryA")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r13", "rax")

    # Add(3, 4) == 7
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "fn_add")
    a.call_iat("iat_GetProcAddress")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r14", "rax")
    a.r32_imm("ecx", 3)
    a.r32_imm("edx", 4)
    a.call_reg("r14")
    a.cmp_eax(7)
    a.jne("fail")

    # Greet(buf) == 9 and buffer[0] == 'H'
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "fn_greet")
    a.call_iat("iat_GetProcAddress")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r14", "rax")
    a.lea("rcx", "buf_greet")
    a.call_reg("r14")
    a.cmp_eax(9)
    a.jne("fail")
    a.movzx_eax_byte_label("buf_greet")
    a.cmp_eax(0x48)
    a.jne("fail")

    # GetValue() == 1234 (via relocated absolute pointer)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "fn_getvalue")
    a.call_iat("iat_GetProcAddress")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r14", "rax")
    a.call_reg("r14")
    a.cmp_eax(1234)
    a.jne("fail")

    # FreeLibrary(h)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_FreeLibrary")
    a.test_eax()
    a.jz("fail")

    # LoadLibraryW(L"hello.dll") + GetProcAddress + FreeLibrary
    a.lea("rcx", "dll_wide")
    a.call_iat("iat_LoadLibraryW")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r13", "rax")
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "fn_getvalue")
    a.call_iat("iat_GetProcAddress")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r14", "rax")
    a.call_reg("r14")
    a.cmp_eax(1234)
    a.jne("fail")
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_FreeLibrary")
    a.test_eax()
    a.jz("fail")

    # LoadLibraryA("missing.dll") == NULL and GetLastError() == 126
    a.lea("rcx", "missing_name")
    a.call_iat("iat_LoadLibraryA")
    a.test_rax()
    a.jne("fail")
    a.call_iat("iat_GetLastError")
    a.cmp_eax(126)
    a.jne("fail")

    write("r12", "msg_ok")
    a.r32_imm("ecx", 0)
    a.call_iat("iat_ExitProcess")

    a.label("fail")
    write("r12", "msg_fail")
    a.r32_imm("ecx", 1)
    a.call_iat("iat_ExitProcess")
    a.emit(0xCC)
    a.emit(0xF4)

    while len(a.code) % 8:
        a.code.append(0x90)
    code_span = (len(a.code) + 0xFFF) // 0x1000 * 0x1000
    while len(a.code) < code_span:
        a.code.append(0x90)
    code_len = len(a.code)
    d = Data(code_len, a.labels)

    for name, blob in EXE_MESSAGES.items():
        d.put(name, blob)
    d.put("buf_greet", bytes(32))
    d.put("var_written", bytes(8), align=8)
    d.put("dll_name", b"hello.dll\x00")
    d.put("dll_wide", "hello.dll\x00".encode("utf-16-le"))
    d.put("missing_name", b"missing.dll\x00")
    for fn in ("Add", "Greet", "GetValue"):
        d.put(f"fn_{fn.lower()}", fn.encode("ascii") + b"\x00")

    desc_off = d.reserve(40, align=8)
    d.put("imp_dll", b"kernel32.dll\x00")
    ilt_off = d.reserve(8 * (len(EXE_IMPORTS) + 1), align=8)
    iat_off = d.reserve(8 * (len(EXE_IMPORTS) + 1), align=8)
    for i, fn in enumerate(EXE_IMPORTS):
        hn = d.put(None, b"\x00\x00" + fn.encode("ascii") + b"\x00", align=2)
        rva_hn = d.off_rva(hn)
        d.pack(ilt_off + i * 8, "<Q", rva_hn)
        d.pack(iat_off + i * 8, "<Q", rva_hn)
        d.labels[f"iat_{fn}"] = code_len + iat_off + i * 8
    d.pack(desc_off, "<IIIII",
           d.off_rva(ilt_off), 0, 0, d.rva_of("imp_dll"), d.off_rva(iat_off))

    for pos, label in a.fixups:
        target = d.labels[label]
        struct.pack_into("<i", a.code, pos, target - (pos + 4))

    text = bytes(a.code)
    data = bytes(d.buf)
    text_raw = (len(text) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    data_raw = (len(data) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    data_rva = SECTION_RVA + code_len
    dirs = {1: (d.off_rva(desc_off), 40)}
    ptr = 0x200
    text_ptr = ptr
    data_ptr = ptr + text_raw
    sections = [
        {"name": ".text", "vsize": code_len, "rva": SECTION_RVA, "raw_size": text_raw, "raw_ptr": text_ptr, "chars": 0x60000020},
        {"name": ".data", "vsize": len(data), "rva": data_rva, "raw_size": data_raw, "raw_ptr": data_ptr, "chars": 0xC0000040},
    ]
    header = build_headers(SHARED_BASE, sections, dirs, is_dll=False, entry_rva=SECTION_RVA)
    img = bytearray(header)
    img.extend(b"\x00" * (data_ptr + data_raw - len(img)))
    img[text_ptr:text_ptr + len(text)] = text
    img[data_ptr:data_ptr + len(data)] = data
    return bytes(img)


def main() -> int:
    dll_out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "hello.dll"
    exe_out = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "build" / "dlltest.exe"
    dll_out.parent.mkdir(parents=True, exist_ok=True)
    exe_out.parent.mkdir(parents=True, exist_ok=True)
    dll = build_hello_dll()
    exe = build_dlltest_exe()
    dll_out.write_bytes(dll)
    exe_out.write_bytes(exe)
    print(f"wrote {dll_out} ({len(dll)} bytes, exports=3)")
    print(f"wrote {exe_out} ({len(exe)} bytes, imports={len(EXE_IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
