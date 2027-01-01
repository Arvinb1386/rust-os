#!/usr/bin/env python3
"""Generates `build/pecrt.exe`: a real PE32+ program linking against `msvcrt.dll`.

What it does on the Rust OS C runtime shim (`src/win32/crt.rs`):
  * heap: `malloc`/`memset`/`strcpy`/`strlen`/`strcmp`/`_msize`, plus
    `calloc`/`realloc`/`free`;
  * stdio: `snprintf` into a buffer, then `printf` and `fwrite` to
    `__acrt_iob_func(1)` (stdout);
  * files: `fopen`/`fwrite`/`fclose` a small file on C:, reopen it and
    `fread`/`fgets`/`fseek`/`ftell` the contents back;
  * `qsort` + `bsearch` with an in-executable `int` comparator (callback
    continuation);
  * conversion/misc: `atoi`/`strtol`/`_itoa`, ctype helpers, `rand`/`srand`,
    `abs`, `time`/`clock`, `_set_errno`/`_get_errno`, `exit`.

Prints `CRT:OK` and exits 0 on success, or `CRT:FAIL <check>` and exits with
the failing check number.

Run directly:

    python scripts/make_crt_exe.py [output-path]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_thread_exe import Asm  # noqa: E402

IMAGE_BASE = 0x140000000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200

IMPORTS = [
    "malloc",
    "calloc",
    "realloc",
    "free",
    "_msize",
    "memset",
    "memcpy",
    "strcpy",
    "strlen",
    "strcmp",
    "strncmp",
    "snprintf",
    "printf",
    "fwrite",
    "fread",
    "fopen",
    "fclose",
    "fseek",
    "ftell",
    "fgets",
    "__acrt_iob_func",
    "qsort",
    "bsearch",
    "atoi",
    "strtol",
    "_itoa",
    "toupper",
    "isdigit",
    "rand",
    "srand",
    "abs",
    "time",
    "clock",
    "_errno",
    "_set_errno",
    "_get_errno",
    "exit",
]
DLLS = [("msvcrt.dll", IMPORTS)]

F64_ONE_HALF = 0x3FF8000000000000


class CrtAsm(Asm):
    def mov_eax_ptr_rcx(self) -> None:
        self.emit(0x8B, 0x01)

    def mov_edx_ptr_rcx(self) -> None:
        self.emit(0x8B, 0x11)

    def sub_eax_ptr_rdx(self) -> None:
        self.emit(0x2B, 0x02)


STRINGS = {
    "str_start": b"CRT:START\n",
    "str_hello": b"hello",
    "str_fmt": b"n=%d s=%s x=%X f=%.2f",
    "str_abc": b"abc",
    "str_show": b"CRT:LINE %s\n",
    "str_misc_ok": b"dup!",
    "str_body": b"crt:file:data\n",
    "str_filefmt": b"CRT:FILE %s",
    "str_sortfmt": b"CRT:SORT %d %d %d %d %d\n",
    "str_misc": b"CRT:MISC ok\n",
    "str_ok": b"CRT:OK\n",
    "str_failfmt": b"CRT:FAIL %d\n",
    "str_num": b"123",
    "str_hex": b"1f",
    "str_neg7": b"-7",
    "str_path": b"C:\\CRTOUT.TXT",
    "str_mode_w": b"w",
    "str_mode_r": b"r",
}

DATA_ITEMS = [
    ("var_buf", bytes(8), 8),
    ("var_buf3", bytes(8), 8),
    ("var_file", bytes(8), 8),
    ("var_stdout", bytes(8), 8),
    ("var_written", bytes(8), 8),
    ("var_failcode", bytes(4), 4),
    ("var_key", struct.pack("<i", 3), 4),
    ("var_gen", bytes(4), 4),
    ("var_err", bytes(4), 4),
    ("var_zero", bytes(8), 8),
    ("var_buf2", bytes(64), 16),
    ("arr", struct.pack("<5i", 5, 3, 1, 4, 2), 16),
]


def build_code(a: CrtAsm) -> None:
    def call(name: str) -> None:
        a.call_iat(f"iat_{name}")

    def expect_eax(val: int, code: int) -> None:
        a.cmp_eax(val)
        lbl = f"ok_{code}_{len(a.code)}"
        a.jz(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    def expect_rax_nonzero(code: int) -> None:
        a.test_rax()
        lbl = f"ok_{code}_{len(a.code)}"
        a.jnz(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    def expect_rax_eq_r64(reg: str, code: int) -> None:
        a.cmp_rax_r64(reg)
        lbl = f"ok_{code}_{len(a.code)}"
        a.jz(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    def expect_rax_eq_imm(val: int, code: int) -> None:
        a.cmp_rax(val)
        lbl = f"ok_{code}_{len(a.code)}"
        a.jz(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    a.label("entry")
    a.jmp("main_body")

    # int comparator: return *(int*)rcx - *(int*)rdx
    a.label("cmp_int")
    a.mov_eax_ptr_rcx()
    a.sub_eax_ptr_rdx()
    a.ret()

    a.label("main_body")
    a.sub_rsp(0x100)

    # CRT:START
    a.lea("rcx", "str_start")
    call("printf")

    # 1. heap: malloc/memset/strcpy/strlen/_msize/strcmp
    a.r32_imm("ecx", 64)
    call("malloc")
    a.store_rax_rip("var_buf")
    expect_rax_nonzero(1)

    a.load_r64_rip("rcx", "var_buf")
    a.r32_imm("edx", 0x41)
    a.r32_imm("r8d", 8)
    call("memset")
    a.load_r64_rip("rcx", "var_buf")
    a.lea("rdx", "str_hello")
    call("strcpy")
    a.load_r64_rip("rcx", "var_buf")
    call("strlen")
    expect_eax(5, 2)
    a.load_r64_rip("rcx", "var_buf")
    call("_msize")
    expect_rax_eq_imm(64, 3)
    a.load_r64_rip("rcx", "var_buf")
    a.lea("rdx", "str_hello")
    call("strcmp")
    a.test_eax()
    a.jz("cmp_ok")
    a.r32_imm("ecx", 4)
    a.jmp("fail")
    a.label("cmp_ok")

    # calloc zeroes + realloc grows + free
    a.r32_imm("ecx", 8)
    a.r32_imm("edx", 4)
    call("calloc")
    a.store_rax_rip("var_buf3")
    expect_rax_nonzero(5)
    a.load_r64_rip("rcx", "var_buf3")
    a.mov_edx_ptr_rcx()
    a.emit(0x85, 0xD2)  # test edx, edx
    a.jz("calloc_ok")
    a.r32_imm("ecx", 6)
    a.jmp("fail")
    a.label("calloc_ok")
    a.load_r64_rip("rcx", "var_buf3")
    a.r32_imm("edx", 64)
    call("realloc")
    a.store_rax_rip("var_buf3")
    expect_rax_nonzero(7)
    a.load_r64_rip("rcx", "var_buf3")
    call("free")
    a.load_r64_rip("rcx", "var_buf")
    call("free")

    # 2. snprintf into var_buf2 + printf + fwrite to stdout
    a.lea("rcx", "var_buf2")
    a.r32_imm("edx", 64)
    a.lea("r8", "str_fmt")
    a.r32_imm("r9d", 42)
    a.lea("rax", "str_abc")
    a.store_reg_rsp("rax", 0x20)
    a.r64_imm("rax", 0xBEEF)
    a.store_reg_rsp("rax", 0x28)
    a.r64_imm("rax", F64_ONE_HALF)
    a.store_reg_rsp("rax", 0x30)
    call("snprintf")
    expect_eax(24, 8)

    a.lea("rcx", "str_show")
    a.lea("rdx", "var_buf2")
    call("printf")

    a.r32_imm("ecx", 1)
    call("__acrt_iob_func")
    a.store_rax_rip("var_stdout")
    expect_rax_nonzero(9)
    a.lea("rcx", "var_buf2")
    a.r32_imm("edx", 1)
    a.r32_imm("r8d", 24)
    a.load_r64_rip("r9", "var_stdout")
    call("fwrite")
    expect_eax(24, 10)

    # 3. fopen/fwrite/fclose, reopen, fread/fgets/fseek/ftell
    a.lea("rcx", "str_path")
    a.lea("rdx", "str_mode_w")
    call("fopen")
    a.store_rax_rip("var_file")
    expect_rax_nonzero(11)
    a.lea("rcx", "str_body")
    a.r32_imm("edx", 1)
    a.r32_imm("r8d", 14)
    a.load_r64_rip("r9", "var_file")
    call("fwrite")
    expect_eax(14, 12)
    a.load_r64_rip("rcx", "var_file")
    call("fclose")
    expect_eax(0, 13)

    a.lea("rcx", "str_path")
    a.lea("rdx", "str_mode_r")
    call("fopen")
    a.store_rax_rip("var_file")
    expect_rax_nonzero(14)
    a.lea("rcx", "var_buf2")
    a.r32_imm("edx", 1)
    a.r32_imm("r8d", 32)
    a.load_r64_rip("r9", "var_file")
    call("fread")
    expect_eax(14, 15)
    a.lea("rcx", "var_buf2")
    a.lea("rdx", "str_body")
    a.r32_imm("r8d", 14)
    call("strncmp")
    a.test_eax()
    a.jz("read_ok")
    a.r32_imm("ecx", 16)
    a.jmp("fail")
    a.label("read_ok")
    a.load_r64_rip("rcx", "var_file")
    call("ftell")
    expect_eax(14, 17)
    a.load_r64_rip("rcx", "var_file")
    a.xor32("edx")
    a.xor32("r8d")
    call("fseek")
    a.test_eax()
    a.jz("seek_ok")
    a.r32_imm("ecx", 18)
    a.jmp("fail")
    a.label("seek_ok")
    a.lea("rcx", "var_buf2")
    a.r32_imm("edx", 32)
    a.load_r64_rip("r8", "var_file")
    call("fgets")
    expect_rax_nonzero(19)
    a.load_r64_rip("rcx", "var_file")
    call("fclose")
    expect_eax(0, 20)

    a.lea("rcx", "str_filefmt")
    a.lea("rdx", "var_buf2")
    call("printf")

    # 4. qsort + bsearch on arr = [5,3,1,4,2]
    a.lea("rcx", "arr")
    a.r32_imm("edx", 5)
    a.r32_imm("r8d", 4)
    a.lea("r9", "cmp_int")
    call("qsort")

    expected = [1, 2, 3, 4, 5]
    for idx, val in enumerate(expected):
        a.load_r32_rip("eax", "arr", idx * 4)
        expect_eax(val, 21 + idx)

    a.lea("rcx", "var_key")
    a.lea("rdx", "arr")
    a.r32_imm("r8d", 5)
    a.r32_imm("r9d", 4)
    a.lea("rax", "cmp_int")
    a.store_reg_rsp("rax", 0x20)
    call("bsearch")
    a.lea("rdx", "arr")
    a.add_r64_imm32("rdx", 8)
    expect_rax_eq_r64("rdx", 26)

    a.lea("rcx", "str_sortfmt")
    a.load_r32_rip("edx", "arr", 0)
    a.load_r32_rip("r8d", "arr", 4)
    a.load_r32_rip("r9d", "arr", 8)
    a.load_r32_rip("eax", "arr", 12)
    a.store_reg_rsp("rax", 0x20)
    a.load_r32_rip("eax", "arr", 16)
    a.store_reg_rsp("rax", 0x28)
    call("printf")

    # 5. conversion, ctype, rand, abs, time/clock, errno
    a.lea("rcx", "str_num")
    call("atoi")
    expect_eax(123, 27)
    a.lea("rcx", "str_hex")
    a.xor32("edx")
    a.r32_imm("r8d", 16)
    call("strtol")
    expect_eax(0x1F, 28)

    a.r32_imm("ecx", -7)
    a.lea("rdx", "var_buf2")
    a.r32_imm("r8d", 10)
    call("_itoa")
    a.lea("rcx", "var_buf2")
    a.lea("rdx", "str_neg7")
    call("strcmp")
    a.test_eax()
    a.jz("itoa_ok")
    a.r32_imm("ecx", 29)
    a.jmp("fail")
    a.label("itoa_ok")

    a.r32_imm("ecx", ord("a"))
    call("toupper")
    expect_eax(ord("A"), 30)
    a.r32_imm("ecx", ord("5"))
    call("isdigit")
    a.test_eax()
    a.jnz("isd_ok")
    a.r32_imm("ecx", 31)
    a.jmp("fail")
    a.label("isd_ok")
    a.r32_imm("ecx", ord("x"))
    call("isdigit")
    a.test_eax()
    a.jz("isd2_ok")
    a.r32_imm("ecx", 32)
    a.jmp("fail")
    a.label("isd2_ok")

    a.r32_imm("ecx", 7)
    call("srand")
    call("rand")
    a.store_r32_rip("var_gen", "eax")
    call("rand")
    a.load_r32_rip("edx", "var_gen")
    a.cmp_rax_r64("rdx")
    a.jnz("rand_ok")
    a.r32_imm("ecx", 33)
    a.jmp("fail")
    a.label("rand_ok")
    a.cmp_rax(0x7FFF)
    a.jbe("rand_range_ok")
    a.r32_imm("ecx", 34)
    a.jmp("fail")
    a.label("rand_range_ok")

    a.r32_imm("ecx", -5)
    call("abs")
    expect_eax(5, 35)

    a.xor32("ecx")
    call("time")
    a.xor32("ecx")
    call("clock")

    call("_errno")
    a.store_rax_rip("var_zero")
    expect_rax_nonzero(36)
    a.r32_imm("ecx", 7)
    call("_set_errno")
    a.lea("rcx", "var_err")
    call("_get_errno")
    a.load_r32_rip("eax", "var_err")
    expect_eax(7, 37)

    a.lea("rcx", "str_misc")
    call("printf")

    # PASS
    a.lea("rcx", "str_ok")
    call("printf")
    a.xor32("ecx")
    call("exit")
    a.r32_imm("ecx", 1)
    call("exit")

    a.label("fail")
    a.store_r32_rip("var_failcode", "ecx")
    a.lea("rcx", "str_failfmt")
    a.load_r32_rip("edx", "var_failcode")
    call("printf")
    a.load_r32_rip("ecx", "var_failcode")
    call("exit")
    a.r32_imm("ecx", 0xFF)
    call("exit")


def build_section() -> tuple[bytes, dict[str, int]]:
    a = CrtAsm()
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
            raise SystemExit(f"make_crt_exe: unresolved label {label}")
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
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pecrt.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
