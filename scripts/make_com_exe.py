#!/usr/bin/env python3
"""Generates `build/pecom.exe`: a real PE32+ program linking against
`ole32.dll`, `oleaut32.dll`, `comctl32.dll` and `shell32.dll`.

What it checks on the Rust OS Win32 COM/shell shim (`src/win32/com.rs`):
  * `CoInitializeEx` returns S_OK then S_FALSE; `CoUninitialize`;
    `CoInitialize`/`CoUninitialize`;
  * `CLSIDFromString` / `StringFromGUID2` / `StringFromCLSID` / `IIDFromString`
    GUID round trips (including the too-small-buffer return of 0);
  * `SysAllocString` / `SysAllocStringLen` / `SysReAllocString` /
    `SysStringLen` / `SysStringByteLen` / `SysFreeString` real BSTRs;
  * VARIANT `VariantInit` / `VariantCopy` (deep BSTR copy) / `VariantClear`;
  * `CoTaskMemAlloc` / `CoTaskMemRealloc` / `CoTaskMemFree`;
  * `CoGetMalloc` and a COM vtable call into the returned `IMalloc`
    (`Alloc` -> `Free` -> `Release`);
  * `CoCreateInstance`: unknown class -> `REGDB_E_CLASSNOTREG`, built-in class
    with a bad IID -> `E_NOINTERFACE`, built-in class + `IID_IUnknown` -> S_OK;
  * `CoFileTimeNow`;
  * `CommandLineToArgvW` parses `<exe> one two` into argc=3, checks the token
    characters and argv[3] == NULL, then `LocalFree`s the block;
  * `SHGetFolderPathW`, `SHGetSpecialFolderPathW`, `SHGetKnownFolderPath`,
    `IsUserAnAdmin`, `ShellExecuteA/W`, `ShellExecuteExW`, `SHFileOperationW`;
  * `InitCommonControls` / `InitCommonControlsEx` return TRUE.

Prints `COM:<GROUP> ok` markers, `COM:OK` and exits 0 on success, or prints
`COM:FAIL` and exits with the failing check number.

Run directly:

    python scripts/make_com_exe.py [output-path]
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

OLE32_IMPORTS = [
    "CoInitialize",
    "CoInitializeEx",
    "CoUninitialize",
    "CoCreateInstance",
    "CoTaskMemAlloc",
    "CoTaskMemRealloc",
    "CoTaskMemFree",
    "CLSIDFromString",
    "IIDFromString",
    "StringFromCLSID",
    "StringFromGUID2",
    "CoGetMalloc",
    "CoFileTimeNow",
]
OLEAUT32_IMPORTS = [
    "SysAllocString",
    "SysAllocStringLen",
    "SysReAllocString",
    "SysFreeString",
    "SysStringLen",
    "SysStringByteLen",
    "VariantInit",
    "VariantClear",
    "VariantCopy",
]
COMCTL32_IMPORTS = ["InitCommonControls", "InitCommonControlsEx"]
SHELL32_IMPORTS = [
    "ShellExecuteA",
    "ShellExecuteW",
    "ShellExecuteExW",
    "SHGetFolderPathW",
    "SHGetSpecialFolderPathW",
    "SHGetKnownFolderPath",
    "CommandLineToArgvW",
    "IsUserAnAdmin",
    "SHFileOperationW",
]
KERNEL32_IMPORTS = ["GetStdHandle", "WriteFile", "ExitProcess", "LocalFree"]

DLLS = [
    ("ole32.dll", OLE32_IMPORTS),
    ("oleaut32.dll", OLEAUT32_IMPORTS),
    ("comctl32.dll", COMCTL32_IMPORTS),
    ("shell32.dll", SHELL32_IMPORTS),
    ("kernel32.dll", KERNEL32_IMPORTS),
]

HRESULT_S_OK = 0
HRESULT_S_FALSE = 1
HRESULT_E_NOINTERFACE = 0x80004002
HRESULT_REGDB_E_CLASSNOTREG = 0x80040154

CSIDL_PERSONAL = 0x05
CSIDL_APPDATA = 0x1A


class ComAsm(Asm):
    def mov_rax_ptr_rcx(self) -> None:
        """mov rax, qword ptr [rcx]."""
        self.emit(0x48, 0x8B, 0x01)

    def call_ptr_rax(self, disp: int) -> None:
        """call qword ptr [rax + disp]."""
        self.emit(0xFF, 0x50, disp & 0xFF)

    def load_r64_ptr_rcx(self, dst: str) -> None:
        """mov dst, qword ptr [rcx]."""
        r = REG[dst]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x01 | ((r & 7) << 3))

    def load_r64_ptr_rcx_off(self, dst: str, off: int) -> None:
        """mov dst, qword ptr [rcx + off]."""
        r = REG[dst]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x41 | ((r & 7) << 3), off & 0xFF)

    def load_r16_ptr_rax_eax(self) -> None:
        """movzx eax, word ptr [rax]."""
        self.emit(0x0F, 0xB7, 0x00)

    def ja(self, label: str) -> None:
        self.jcc(0x87, label)


STRINGS = {
    "str_start": b"COM:START\n",
    "str_co": b"COM:CO ok\n",
    "str_guid": b"COM:GUID ok\n",
    "str_bstr": b"COM:BSTR ok\n",
    "str_variant": b"COM:VARIANT ok\n",
    "str_malloc": b"COM:MALLOC ok\n",
    "str_imalloc": b"COM:IMALLOC ok\n",
    "str_cocreate": b"COM:COCREATE ok\n",
    "str_ftime": b"COM:FILETIME ok\n",
    "str_argv": b"COM:ARGV ok\n",
    "str_shell": b"COM:SHELL ok\n",
    "str_comctl": b"COM:COMMCTL ok\n",
    "str_ok": b"COM:OK\n",
    "str_fail": b"COM:FAIL\n",
}

WIDE_STRINGS = {
    "guid_str": "{11223344-5566-7788-99AA-BBCCDDEEFF00}",
    "builtin_clsid": "{B5A1E2C4-3D6F-4A7B-9C80-2E5F6A7B8C90}",
    "iid_unknown": "{00000000-0000-0000-C000-000000000046}",
    "iid_bad": "{12345678-1234-1234-1234-123456789ABC}",
    "unknown_clsid": "{00000000-0000-0000-0000-000000000001}",
    "bstr_src": "hello",
    "bstr_var": "var",
    "exec_file": "C:\\dummy.txt",
}

DATA_ITEMS = [
    ("var_stdout", bytes(8), 8),
    ("var_written", bytes(8), 8),
    ("var_code", bytes(4), 4),
    ("var_argc", bytes(4), 4),
    ("var_ptr", bytes(8), 8),
    ("var_ptr2", bytes(8), 8),
    ("var_ft", bytes(8), 8),
    ("guid1", bytes(16), 8),
    ("guid2", bytes(16), 8),
    ("guid_out", bytes(64), 8),
    ("var_src", bytes(24), 8),
    ("var_dst", bytes(24), 8),
    ("clsid_unknown", bytes(16), 8),
    ("clsid_builtin", bytes(16), 8),
    ("iid_ok", bytes(16), 8),
    ("iid_bad_guid", bytes(16), 8),
    ("folder_buf", bytes(520), 8),
    ("icce", struct.pack("<II", 8, 0x7FFF), 4),
    ("exec_info", bytes(64), 8),
    ("shfileop", bytes(64), 8),
]


def build_code(a: ComAsm) -> None:
    def call(name: str) -> None:
        a.call_iat(f"iat_{name}")

    def write_lit(label: str) -> None:
        a.load_r64_rip("rcx", "var_stdout")
        a.lea("rdx", label)
        a.r32_imm("r8d", len(STRINGS[label]))
        a.lea("r9", "var_written")
        a.store_rsp_imm64(0x20, 0)
        call("WriteFile")

    def fail_if(cond, code: int) -> None:
        """Fails with `code` unless `cond` (a jump-to-ok) is taken."""
        lbl = f"ok_{code}_{len(a.code)}"
        cond(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    def expect_eax(value: int, code: int) -> None:
        a.cmp_eax(value & 0xFFFFFFFF)
        fail_if(lambda l: a.jz(l), code)

    def expect_rax_nonzero(code: int) -> None:
        a.test_rax()
        fail_if(lambda l: a.jnz(l), code)

    def expect_rax_zero(code: int) -> None:
        a.test_rax()
        fail_if(lambda l: a.jz(l), code)

    a.label("entry")
    a.jmp("main_body")

    a.label("main_body")
    a.sub_rsp(0x100)

    a.r32_imm("ecx", 0xFFFFFFF5)
    call("GetStdHandle")
    a.store_rax_rip("var_stdout")
    write_lit("str_start")

    # 1. COM apartment init.
    a.xor32("ecx")
    a.r32_imm("edx", 2)  # COINIT_APARTMENTTHREADED
    call("CoInitializeEx")
    expect_eax(HRESULT_S_OK, 1)
    a.xor32("ecx")
    a.r32_imm("edx", 2)
    call("CoInitializeEx")
    expect_eax(HRESULT_S_FALSE, 2)
    call("CoUninitialize")
    call("CoUninitialize")
    a.xor32("ecx")
    call("CoInitialize")
    expect_eax(HRESULT_S_OK, 3)
    call("CoUninitialize")
    write_lit("str_co")

    # 2. GUID parse/format.
    a.lea("rcx", "guid_str")
    a.lea("rdx", "guid1")
    call("CLSIDFromString")
    expect_eax(HRESULT_S_OK, 10)
    a.load_r32_rip("eax", "guid1")
    expect_eax(0x11223344, 11)
    a.lea("rcx", "guid1")
    a.lea("rdx", "guid_out")
    a.r32_imm("r8d", 64)
    call("StringFromGUID2")
    expect_eax(39, 12)
    a.lea("rcx", "guid_out")
    a.lea("rdx", "guid2")
    call("CLSIDFromString")
    expect_eax(HRESULT_S_OK, 13)
    a.load_r64_rip("rax", "guid1")
    a.load_r64_rip("rdx", "guid2")
    a.cmp_rax_r64("rdx")
    fail_if(lambda l: a.jz(l), 14)
    a.load_r64_rip("rax", "guid1", 8)
    a.load_r64_rip("rdx", "guid2", 8)
    a.cmp_rax_r64("rdx")
    fail_if(lambda l: a.jz(l), 15)
    a.lea("rcx", "guid_str")
    a.lea("rdx", "guid2")
    call("IIDFromString")
    expect_eax(HRESULT_S_OK, 16)
    # Too-small buffer must return 0.
    a.lea("rcx", "guid1")
    a.lea("rdx", "guid_out")
    a.r32_imm("r8d", 10)
    call("StringFromGUID2")
    expect_eax(0, 17)
    # StringFromCLSID -> CoTaskMemAlloc'd string, freed with CoTaskMemFree.
    a.lea("rcx", "guid1")
    a.lea("rdx", "var_ptr")
    call("StringFromCLSID")
    expect_eax(HRESULT_S_OK, 18)
    a.load_r64_rip("rax", "var_ptr")
    expect_rax_nonzero(19)
    a.load_r64_rip("rcx", "var_ptr")
    a.lea("rdx", "guid2")
    call("CLSIDFromString")
    expect_eax(HRESULT_S_OK, 20)
    a.load_r64_rip("rax", "guid1")
    a.load_r64_rip("rdx", "guid2")
    a.cmp_rax_r64("rdx")
    fail_if(lambda l: a.jz(l), 21)
    a.load_r64_rip("rcx", "var_ptr")
    call("CoTaskMemFree")
    write_lit("str_guid")

    # 3. BSTRs.
    a.lea("rcx", "bstr_src")
    call("SysAllocString")
    a.store_rax_rip("var_ptr")
    expect_rax_nonzero(30)
    a.load_r64_rip("rcx", "var_ptr")
    call("SysStringLen")
    expect_eax(5, 31)
    a.load_r64_rip("rcx", "var_ptr")
    call("SysStringByteLen")
    expect_eax(10, 32)
    a.load_r64_rip("rax", "var_ptr")
    a.load_r16_ptr_rax_eax()
    expect_eax(ord("h"), 33)
    # SysAllocStringLen copies exactly N chars.
    a.lea("rcx", "bstr_src")
    a.r32_imm("edx", 3)
    call("SysAllocStringLen")
    a.store_rax_rip("var_ptr2")
    expect_rax_nonzero(34)
    a.load_r64_rip("rcx", "var_ptr2")
    call("SysStringLen")
    expect_eax(3, 35)
    # SysReAllocString replaces the old BSTR.
    a.lea("rcx", "var_ptr")
    a.lea("rdx", "bstr_var")
    call("SysReAllocString")
    expect_eax(1, 36)
    a.load_r64_rip("rcx", "var_ptr")
    call("SysStringLen")
    expect_eax(3, 37)
    a.load_r64_rip("rcx", "var_ptr")
    call("SysFreeString")
    a.load_r64_rip("rcx", "var_ptr2")
    call("SysFreeString")
    a.xor32("ecx")
    call("SysFreeString")
    write_lit("str_bstr")

    # 4. VARIANT copy/clear with a BSTR payload.
    a.lea("rcx", "var_src")
    call("VariantInit")
    a.lea("rcx", "var_dst")
    call("VariantInit")
    a.load_r32_rip("eax", "var_src")
    expect_eax(0, 40)
    a.lea("rcx", "bstr_var")
    call("SysAllocString")
    a.store_rax_rip("var_src", 8)
    a.r32_imm("eax", 8)  # VT_BSTR
    a.store_r32_rip("var_src", "eax")
    a.lea("rcx", "var_dst")
    a.lea("rdx", "var_src")
    call("VariantCopy")
    expect_eax(HRESULT_S_OK, 41)
    a.load_r32_rip("eax", "var_dst")
    expect_eax(8, 42)
    a.load_r64_rip("rax", "var_dst", 8)
    a.load_r64_rip("rdx", "var_src", 8)
    a.cmp_rax_r64("rdx")
    fail_if(lambda l: a.jnz(l), 43)  # deep copy: pointers must differ
    a.load_r64_rip("rcx", "var_dst", 8)
    call("SysStringLen")
    expect_eax(3, 44)
    a.lea("rcx", "var_dst")
    call("VariantClear")
    expect_eax(HRESULT_S_OK, 45)
    a.load_r32_rip("eax", "var_dst")
    expect_eax(0, 46)
    a.lea("rcx", "var_src")
    call("VariantClear")
    expect_eax(HRESULT_S_OK, 47)
    write_lit("str_variant")

    # 5. CoTaskMemAlloc / Realloc / Free.
    a.r32_imm("ecx", 64)
    call("CoTaskMemAlloc")
    a.store_rax_rip("var_ptr")
    expect_rax_nonzero(50)
    a.load_r64_rip("rcx", "var_ptr")
    a.r32_imm("edx", 256)
    call("CoTaskMemRealloc")
    a.store_rax_rip("var_ptr")
    expect_rax_nonzero(51)
    a.load_r64_rip("rcx", "var_ptr")
    call("CoTaskMemFree")
    write_lit("str_malloc")

    # 6. CoGetMalloc returns an IMalloc COM object we call through its vtable.
    a.r32_imm("ecx", 1)  # MEMCTX_TASK
    a.lea("rdx", "var_ptr")
    call("CoGetMalloc")
    expect_eax(HRESULT_S_OK, 55)
    a.load_r64_rip("rax", "var_ptr")
    expect_rax_nonzero(56)
    # vtable->Alloc(this, 64): [rax+0x18]
    a.load_r64_rip("rcx", "var_ptr")
    a.mov_rax_ptr_rcx()
    a.r32_imm("edx", 64)
    a.call_ptr_rax(0x18)
    a.store_rax_rip("var_ptr2")
    expect_rax_nonzero(57)
    # vtable->Free(this, ptr): [rax+0x28]
    a.load_r64_rip("rcx", "var_ptr")
    a.mov_rax_ptr_rcx()
    a.load_r64_rip("rdx", "var_ptr2")
    a.call_ptr_rax(0x28)
    # vtable->Release(this): [rax+0x10]
    a.load_r64_rip("rcx", "var_ptr")
    a.mov_rax_ptr_rcx()
    a.call_ptr_rax(0x10)
    a.test_eax()
    fail_if(lambda l: a.jz(l), 58)
    write_lit("str_imalloc")

    # 7. CoCreateInstance (COM must be initialized in this apartment again).
    a.xor32("ecx")
    a.r32_imm("edx", 2)
    call("CoInitializeEx")
    expect_eax(HRESULT_S_OK, 59)
    for code, src, dst in [
        (64, "unknown_clsid", "clsid_unknown"),
        (67, "builtin_clsid", "clsid_builtin"),
        (68, "iid_unknown", "iid_ok"),
        (69, "iid_bad", "iid_bad_guid"),
    ]:
        a.lea("rcx", src)
        a.lea("rdx", dst)
        call("CLSIDFromString")
        expect_eax(HRESULT_S_OK, code)

    def co_create(cls_label: str, iid_label: str) -> None:
        a.lea("rcx", cls_label)
        a.xor32("edx")
        a.r32_imm("r8d", 1)
        a.lea("r9", iid_label)
        a.lea("rax", "var_ptr")
        a.store_reg_rsp("rax", 0x20)
        call("CoCreateInstance")

    co_create("clsid_unknown", "iid_ok")
    expect_eax(HRESULT_REGDB_E_CLASSNOTREG, 60)
    co_create("clsid_builtin", "iid_bad_guid")
    expect_eax(HRESULT_E_NOINTERFACE, 61)
    co_create("clsid_builtin", "iid_ok")
    expect_eax(HRESULT_S_OK, 62)
    a.load_r64_rip("rax", "var_ptr")
    expect_rax_nonzero(63)
    a.load_r64_rip("rcx", "var_ptr")
    a.mov_rax_ptr_rcx()
    a.call_ptr_rax(0x10)
    call("CoUninitialize")
    write_lit("str_cocreate")

    # 8. CoFileTimeNow.
    a.lea("rcx", "var_ft")
    call("CoFileTimeNow")
    expect_eax(HRESULT_S_OK, 65)
    a.load_r64_rip("rax", "var_ft")
    expect_rax_nonzero(66)
    write_lit("str_ftime")

    # 9. CommandLineToArgvW(NULL) parses "<exe> one two".
    a.xor32("ecx")
    a.lea("rdx", "var_argc")
    call("CommandLineToArgvW")
    a.store_rax_rip("var_ptr")
    expect_rax_nonzero(70)
    a.load_r32_rip("eax", "var_argc")
    expect_eax(3, 71)
    a.load_r64_rip("rcx", "var_ptr")
    a.load_r64_ptr_rcx_off("rax", 8)
    a.load_r16_ptr_rax_eax()
    expect_eax(ord("o"), 72)
    a.load_r64_rip("rcx", "var_ptr")
    a.load_r64_ptr_rcx_off("rax", 16)
    a.load_r16_ptr_rax_eax()
    expect_eax(ord("t"), 73)
    a.load_r64_rip("rcx", "var_ptr")
    a.load_r64_ptr_rcx_off("rax", 24)
    expect_rax_zero(74)
    a.load_r64_rip("rcx", "var_ptr")
    call("LocalFree")
    expect_rax_zero(75)
    write_lit("str_argv")

    # 10. shell32 folder helpers.
    a.xor32("ecx")
    a.r32_imm("edx", CSIDL_APPDATA)
    a.xor32("r8d")
    a.xor32("r9d")
    a.lea("rax", "folder_buf")
    a.store_reg_rsp("rax", 0x20)
    call("SHGetFolderPathW")
    expect_eax(HRESULT_S_OK, 80)
    a.lea("rax", "folder_buf")
    a.load_r16_ptr_rax_eax()
    a.test_eax()
    fail_if(lambda l: a.jnz(l), 81)
    a.xor32("ecx")
    a.lea("rdx", "folder_buf")
    a.r32_imm("r8d", CSIDL_PERSONAL)
    a.xor32("r9d")
    call("SHGetSpecialFolderPathW")
    expect_eax(1, 82)
    a.lea("rcx", "guid1")
    a.xor32("edx")
    a.xor32("r8d")
    a.lea("r9", "var_ptr2")
    call("SHGetKnownFolderPath")
    expect_eax(HRESULT_S_OK, 83)
    a.load_r64_rip("rax", "var_ptr2")
    expect_rax_nonzero(84)
    a.load_r64_rip("rcx", "var_ptr2")
    call("CoTaskMemFree")
    call("IsUserAnAdmin")
    expect_eax(1, 85)
    # ShellExecuteW("C:\\dummy.txt") reports success (> 32).
    a.xor32("ecx")
    a.xor32("edx")
    a.lea("r8", "exec_file")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    a.store_rsp_imm64(0x28, 1)
    call("ShellExecuteW")
    a.cmp_eax(32)
    a.ja("shell_exec_ok")
    a.r32_imm("ecx", 86)
    a.jmp("fail")
    a.label("shell_exec_ok")
    # ShellExecuteA(NULL file) -> ERROR_FILE_NOT_FOUND (2).
    a.xor32("ecx")
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    a.store_rsp_imm64(0x28, 0)
    call("ShellExecuteA")
    expect_eax(2, 87)
    # ShellExecuteExW with a file path fills hInstApp.
    a.lea("rax", "exec_file")
    a.store_rax_rip("exec_info", 0x18)
    a.lea("rcx", "exec_info")
    call("ShellExecuteExW")
    expect_eax(1, 88)
    a.load_r64_rip("rax", "exec_info", 0x38)
    expect_rax_nonzero(89)
    a.lea("rcx", "shfileop")
    call("SHFileOperationW")
    expect_eax(0, 90)
    write_lit("str_shell")

    # 11. comctl32 no-op initialisation.
    call("InitCommonControls")
    a.lea("rcx", "icce")
    call("InitCommonControlsEx")
    expect_eax(1, 95)
    write_lit("str_comctl")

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
    a = ComAsm()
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
    for name, text in WIDE_STRINGS.items():
        put(name, text.encode("utf-16-le") + b"\x00\x00", 2)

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
            raise SystemExit(f"make_com_exe: unresolved label {label}")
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
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pecom.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    total_imports = sum(len(fns) for _, fns in DLLS)
    print(f"wrote {out} ({len(data)} bytes, imports={total_imports})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
