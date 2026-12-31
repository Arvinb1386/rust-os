#!/usr/bin/env python3
"""Generates `build/pefile.exe`: a real PE32+ program exercising the Win32 file API.

Uses `kernel32.dll` CreateDirectoryA, CreateFileA/W, WriteFile, ReadFile,
SetFilePointer, GetFileSize, SetEndOfFile, FlushFileBuffers, CloseHandle,
DeleteFileA, RemoveDirectoryA, MoveFileA, GetFileAttributesA, FindFirstFileA,
FindNextFileA, FindClose, GetCurrentDirectoryA and SetCurrentDirectoryA against
the boot FAT32 volume. Prints `FS:OK` and exits 0 on success, or prints
`FS:FAIL` and exits with the failing check number.

Run directly:

    python scripts/make_file_exe.py [output-path]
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
    "GetLastError",
    "CreateDirectoryA",
    "RemoveDirectoryA",
    "CreateFileA",
    "CreateFileW",
    "ReadFile",
    "SetFilePointer",
    "GetFileSize",
    "SetEndOfFile",
    "FlushFileBuffers",
    "CloseHandle",
    "DeleteFileA",
    "MoveFileA",
    "GetFileAttributesA",
    "FindFirstFileA",
    "FindNextFileA",
    "FindClose",
    "GetCurrentDirectoryA",
    "SetCurrentDirectoryA",
]

REG = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15,
    "eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7,
    "r8d": 8, "r9d": 9, "r10d": 10, "r11d": 11, "r12d": 12, "r13d": 13, "r14d": 14, "r15d": 15,
}

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
GENERIC_RW = 0xC0000000
CREATE_NEW = 1
CREATE_ALWAYS = 2
OPEN_EXISTING = 3
OPEN_ALWAYS = 4
TRUNCATE_EXISTING = 5
FILE_BEGIN = 0
INVALID_HANDLE_VALUE = 0xFFFFFFFFFFFFFFFF

ERROR_FILE_NOT_FOUND = 2
ERROR_INVALID_HANDLE = 6
ERROR_NO_MORE_FILES = 18
ERROR_ALREADY_EXISTS = 183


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
        ext = 0x05 if REG[reg] >= 8 else 0  # REX.R + REX.B for both operands
        self.emit(0x40 | ext, 0x31, 0xC0 | (r << 3) | r)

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

    def store_rax_rip(self, label: str) -> None:
        self.emit(0x48, 0x89, 0x05)
        self._rel32(0, label)

    def store_imm32_rip(self, label: str, imm: int) -> None:
        self.emit(0xC7, 0x05)
        self._rel32(1, label)  # RIP base is after the trailing imm32
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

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

    def cmp_r64_imm8(self, reg: str, imm: int) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0x83, 0xF8 | (r & 7), imm & 0xFF)

    def jcc(self, op: int, label: str) -> None:
        self.emit(0x0F, op)
        self._rel32(0, label)

    def jz(self, label: str) -> None:
        self.jcc(0x84, label)

    def jnz(self, label: str) -> None:
        self.jcc(0x85, label)

    def je(self, label: str) -> None:
        self.jcc(0x84, label)


def build_code(a: Asm) -> None:
    a.sub_rsp(0x60)
    a.r32_imm("ecx", 0xFFFFFFF5)  # STD_OUTPUT_HANDLE (-11)
    a.call_iat("iat_GetStdHandle")
    a.mov_rr("r12", "rax")

    def write_stdout(label: str, length: int) -> None:
        a.mov_rr("rcx", "r12")
        a.lea("rdx", label)
        a.r32_imm("r8d", length)
        a.lea("r9", "var_written")
        a.mov_qword_rsp_imm8(0x20, 0)
        a.call_iat("iat_WriteFile")

    def fail_if_zero(code: int) -> None:
        a.test_eax()
        a.store_imm32_rip("var_code", code)
        a.jz("fail")

    def fail_if_nonzero(code: int) -> None:
        a.test_eax()
        a.store_imm32_rip("var_code", code)
        a.jnz("fail")

    def expect_eax(value: int, code: int) -> None:
        a.cmp_eax(value)
        a.store_imm32_rip("var_code", code)
        a.jnz("fail")

    def expect_last_error(value: int, code: int) -> None:
        a.call_iat("iat_GetLastError")
        a.cmp_eax(value)
        a.store_imm32_rip("var_code", code)
        a.jnz("fail")

    def expect_handle_ok(reg: str, code: int) -> None:
        a.cmp_r64_imm8(reg, 0xFF)  # INVALID_HANDLE_VALUE (-1)
        a.store_imm32_rip("var_code", code)
        a.je("fail")

    def expect_handle_invalid(reg: str, code: int) -> None:
        a.cmp_r64_imm8(reg, 0xFF)  # INVALID_HANDLE_VALUE (-1)
        a.store_imm32_rip("var_code", code)
        a.jnz("fail")

    def create_a(path_label: str, desired: int, disposition: int) -> None:
        a.lea("rcx", path_label)
        a.r32_imm("edx", desired)
        a.xor32("r8d")
        a.xor32("r9d")
        a.mov_qword_rsp_imm8(0x20, disposition)
        a.mov_qword_rsp_imm8(0x28, 0x80)
        a.mov_qword_rsp_imm8(0x30, 0)
        a.call_iat("iat_CreateFileA")

    # 1. CreateDirectoryA + duplicate error.
    a.lea("rcx", "path_dir")
    a.xor32("edx")
    a.call_iat("iat_CreateDirectoryA")
    fail_if_zero(1)
    a.lea("rcx", "path_dir")
    a.xor32("edx")
    a.call_iat("iat_CreateDirectoryA")
    fail_if_nonzero(2)
    expect_last_error(ERROR_ALREADY_EXISTS, 3)

    # 2. CreateFileA(CREATE_ALWAYS) + WriteFile.
    create_a("path_data", GENERIC_RW, CREATE_ALWAYS)
    a.mov_rr("r13", "rax")
    expect_handle_ok("r13", 4)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "msg_data")
    a.r32_imm("r8d", 11)
    a.lea("r9", "var_written")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_WriteFile")
    fail_if_zero(5)
    a.load_r32_rip("eax", "var_written")
    expect_eax(11, 6)

    # 3. GetFileSize -> 11.
    a.mov_rr("rcx", "r13")
    a.xor32("edx")
    a.call_iat("iat_GetFileSize")
    expect_eax(11, 7)

    # 4. SetFilePointer(FILE_BEGIN, 0) -> 0; ReadFile back.
    a.mov_rr("rcx", "r13")
    a.xor32("edx")
    a.xor32("r8d")
    a.r32_imm("r9d", FILE_BEGIN)
    a.call_iat("iat_SetFilePointer")
    expect_eax(0, 8)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "read_buf")
    a.r32_imm("r8d", 16)
    a.lea("r9", "var_read")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_ReadFile")
    fail_if_zero(9)
    a.load_r32_rip("eax", "var_read")
    expect_eax(11, 10)
    a.load_r32_rip("eax", "read_buf")
    expect_eax(0x6C6C6568, 11)  # "hell"

    # 5. Truncate to 5 bytes with SetEndOfFile, check size.
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 5)
    a.xor32("r8d")
    a.r32_imm("r9d", FILE_BEGIN)
    a.call_iat("iat_SetFilePointer")
    expect_eax(5, 12)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_SetEndOfFile")
    fail_if_zero(13)
    a.mov_rr("rcx", "r13")
    a.xor32("edx")
    a.call_iat("iat_GetFileSize")
    expect_eax(5, 14)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_FlushFileBuffers")
    fail_if_zero(15)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_CloseHandle")
    fail_if_zero(16)

    # 6. Reopen with OPEN_EXISTING read-only and read 5 bytes.
    create_a("path_data", GENERIC_READ, OPEN_EXISTING)
    a.mov_rr("r13", "rax")
    expect_handle_ok("r13", 17)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "read_buf")
    a.r32_imm("r8d", 16)
    a.lea("r9", "var_read")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_ReadFile")
    fail_if_zero(18)
    a.load_r32_rip("eax", "var_read")
    expect_eax(5, 19)
    a.load_r32_rip("eax", "read_buf")
    expect_eax(0x6C6C6568, 20)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_CloseHandle")
    fail_if_zero(21)

    # 7. CreateFileW opens the same file.
    a.lea("rcx", "wpath_data")
    a.r32_imm("edx", GENERIC_READ)
    a.xor32("r8d")
    a.xor32("r9d")
    a.mov_qword_rsp_imm8(0x20, OPEN_EXISTING)
    a.mov_qword_rsp_imm8(0x28, 0x80)
    a.mov_qword_rsp_imm8(0x30, 0)
    a.call_iat("iat_CreateFileW")
    a.mov_rr("r13", "rax")
    expect_handle_ok("r13", 22)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_CloseHandle")
    fail_if_zero(23)

    # 8. Wrong-handle error paths -> ERROR_INVALID_HANDLE.
    a.r32_imm("ecx", 0x7777)
    a.lea("rdx", "read_buf")
    a.r32_imm("r8d", 8)
    a.lea("r9", "var_read")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_ReadFile")
    fail_if_nonzero(24)
    expect_last_error(ERROR_INVALID_HANDLE, 25)
    a.r32_imm("ecx", 0x7777)
    a.call_iat("iat_CloseHandle")
    fail_if_nonzero(26)
    expect_last_error(ERROR_INVALID_HANDLE, 27)
    a.r32_imm("ecx", 0x7777)
    a.xor32("edx")
    a.xor32("r8d")
    a.r32_imm("r9d", FILE_BEGIN)
    a.call_iat("iat_SetFilePointer")
    expect_eax(0xFFFFFFFF, 28)
    expect_last_error(ERROR_INVALID_HANDLE, 29)

    # 9. Second file for directory enumeration.
    create_a("path_other", GENERIC_RW, CREATE_ALWAYS)
    a.mov_rr("r13", "rax")
    expect_handle_ok("r13", 30)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "msg_abc")
    a.r32_imm("r8d", 3)
    a.lea("r9", "var_written")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_WriteFile")
    fail_if_zero(31)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_CloseHandle")
    fail_if_zero(32)

    # 10. GetFileAttributesA.
    a.lea("rcx", "path_dir")
    a.call_iat("iat_GetFileAttributesA")
    expect_eax(0x10, 33)
    a.lea("rcx", "path_data")
    a.call_iat("iat_GetFileAttributesA")
    expect_eax(0x20, 34)

    # 11. FindFirstFileA/FindNextFileA/FindClose over C:\FSDIR\*.
    a.lea("rcx", "path_dir_star")
    a.lea("rdx", "find_attrs")
    a.call_iat("iat_FindFirstFileA")
    a.mov_rr("r14", "rax")
    expect_handle_ok("r14", 35)
    a.load_r32_rip("eax", "find_size_lo")
    expect_eax(5, 36)
    a.load_r32_rip("eax", "find_attrs")
    expect_eax(0x20, 37)
    a.load_r32_rip("eax", "find_name")
    expect_eax(0x41544144, 38)  # "DATA"
    a.mov_rr("rcx", "r14")
    a.lea("rdx", "find_attrs")
    a.call_iat("iat_FindNextFileA")
    fail_if_zero(39)
    a.load_r32_rip("eax", "find_size_lo")
    expect_eax(3, 40)
    a.load_r32_rip("eax", "find_name")
    expect_eax(0x4548544F, 41)  # "OTHE"
    a.mov_rr("rcx", "r14")
    a.lea("rdx", "find_attrs")
    a.call_iat("iat_FindNextFileA")
    fail_if_nonzero(42)
    expect_last_error(ERROR_NO_MORE_FILES, 43)
    a.mov_rr("rcx", "r14")
    a.call_iat("iat_FindClose")
    fail_if_zero(44)
    a.mov_rr("rcx", "r14")
    a.lea("rdx", "find_attrs")
    a.call_iat("iat_FindNextFileA")
    fail_if_nonzero(45)
    expect_last_error(ERROR_INVALID_HANDLE, 46)

    # 12. MoveFileA rename + attribute checks.
    a.lea("rcx", "path_data")
    a.lea("rdx", "path_renamed")
    a.call_iat("iat_MoveFileA")
    fail_if_zero(47)
    a.lea("rcx", "path_data")
    a.call_iat("iat_GetFileAttributesA")
    expect_eax(0xFFFFFFFF, 48)
    expect_last_error(ERROR_FILE_NOT_FOUND, 49)
    a.lea("rcx", "path_renamed")
    a.call_iat("iat_GetFileAttributesA")
    expect_eax(0x20, 50)

    # 13. Current directory + relative path file.
    a.lea("rcx", "path_dir")
    a.call_iat("iat_SetCurrentDirectoryA")
    fail_if_zero(51)
    a.r32_imm("ecx", 64)
    a.lea("rdx", "cwd_buf")
    a.call_iat("iat_GetCurrentDirectoryA")
    fail_if_zero(52)
    a.load_r32_rip("eax", "cwd_buf")
    expect_eax(0x465C3A43, 53)  # "C:\F"
    create_a("path_rel", GENERIC_WRITE, CREATE_ALWAYS)
    a.mov_rr("r13", "rax")
    expect_handle_ok("r13", 54)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "msg_xyz")
    a.r32_imm("r8d", 3)
    a.lea("r9", "var_written")
    a.mov_qword_rsp_imm8(0x20, 0)
    a.call_iat("iat_WriteFile")
    fail_if_zero(55)
    a.mov_rr("rcx", "r13")
    a.call_iat("iat_CloseHandle")
    fail_if_zero(56)
    a.lea("rcx", "path_rel")
    a.call_iat("iat_DeleteFileA")
    fail_if_zero(57)
    a.lea("rcx", "path_root")
    a.call_iat("iat_SetCurrentDirectoryA")
    fail_if_zero(58)

    # 14. Delete files, remove directory, missing file error.
    a.lea("rcx", "path_data")
    a.call_iat("iat_DeleteFileA")
    fail_if_nonzero(59)
    expect_last_error(ERROR_FILE_NOT_FOUND, 60)
    a.lea("rcx", "path_renamed")
    a.call_iat("iat_DeleteFileA")
    fail_if_zero(61)
    a.lea("rcx", "path_other")
    a.call_iat("iat_DeleteFileA")
    fail_if_zero(62)
    a.lea("rcx", "path_dir")
    a.call_iat("iat_RemoveDirectoryA")
    fail_if_zero(63)
    a.lea("rcx", "path_dir")
    a.call_iat("iat_RemoveDirectoryA")
    fail_if_nonzero(64)
    create_a("path_missing", GENERIC_READ, OPEN_EXISTING)
    a.mov_rr("r15", "rax")
    expect_handle_invalid("r15", 65)
    expect_last_error(ERROR_FILE_NOT_FOUND, 66)

    write_stdout("msg_ok", 6)
    a.xor32("ecx")
    a.call_iat("iat_ExitProcess")
    a.emit(0xCC)

    a.label("fail")
    write_stdout("msg_fail", 8)
    a.load_r32_rip("ecx", "var_code")
    a.call_iat("iat_ExitProcess")
    a.emit(0xCC)
    a.emit(0xF4)


DATA_ITEMS: list[tuple[str, bytes, int]] = [
    ("path_dir", b"C:\\FSDIR\x00", 1),
    ("path_data", b"C:\\FSDIR\\DATA.TXT\x00", 1),
    ("path_other", b"C:\\FSDIR\\OTHER.BIN\x00", 1),
    ("path_renamed", b"C:\\FSDIR\\RENAMED.TXT\x00", 1),
    ("path_dir_star", b"C:\\FSDIR\\*\x00", 1),
    ("path_rel", b"REL.TXT\x00", 1),
    ("path_root", b"C:\\\x00", 1),
    ("path_missing", b"C:\\NOPE.TXT\x00", 1),
    ("wpath_data", "C:\\FSDIR\\DATA.TXT".encode("utf-16le") + b"\x00\x00", 1),
    ("msg_data", b"hello-fat32", 1),
    ("msg_abc", b"abc", 1),
    ("msg_xyz", b"xyz", 1),
    ("msg_ok", b"FS:OK\n", 1),
    ("msg_fail", b"FS:FAIL\n", 1),
    ("read_buf", bytes(32), 8),
    ("cwd_buf", bytes(64), 8),
    ("find_attrs", bytes(4), 4),
    ("find_ctime", bytes(8), 4),
    ("find_atime", bytes(8), 4),
    ("find_wtime", bytes(8), 4),
    ("find_size_hi", bytes(4), 4),
    ("find_size_lo", bytes(4), 4),
    ("find_res0", bytes(4), 4),
    ("find_res1", bytes(4), 4),
    ("find_name", bytes(260), 4),
    ("find_alt", bytes(14), 4),
    ("find_pad", bytes(2), 2),
    ("var_written", bytes(8), 8),
    ("var_read", bytes(8), 8),
    ("var_code", bytes(8), 8),
]

DLLS = [("kernel32.dll", IMPORTS)]


def build_section() -> tuple[bytes, dict[str, int]]:
    a = Asm()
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
            raise SystemExit(f"make_file_exe: unresolved label {label}")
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
    struct.pack_into("<I", img, sec + 36, 0x60000020)
    sec2 = sec + 40
    img[sec2:sec2 + 8] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", img, sec2 + 8, len(data), data_rva, data_raw, data_ptr)
    struct.pack_into("<I", img, sec2 + 36, 0xC0000040)

    img[text_ptr:text_ptr + len(text)] = text
    img[data_ptr:data_ptr + len(data)] = data
    return bytes(img)


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pefile.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
