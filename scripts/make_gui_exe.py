#!/usr/bin/env python3
"""Generates `build/pegui.exe`: a real PE32+ (Windows x86_64) GUI program.

The exe imports `user32.dll` (RegisterClassA, CreateWindowExA, ShowWindow,
UpdateWindow, GetMessageA, TranslateMessage, DispatchMessageA, DefWindowProcA,
PostQuitMessage, DestroyWindow, BeginPaint, EndPaint, InvalidateRect,
SetWindowTextA, GetClientRect), `gdi32.dll` (CreateSolidBrush, SelectObject,
DeleteObject, FillRect, Rectangle, TextOutA, DrawTextA, SetTextColor, SetBkMode)
and `kernel32.dll` (GetStdHandle, WriteFile, ExitProcess).

It runs a classic Win32 message loop: registers a window class with a `WndProc`,
creates a 320x200 window titled "Win32 GUI", paints a background, an accent
rectangle and text in `WM_PAINT`, updates its title and invalidates on
`WM_LBUTTONDOWN`, reports keys (`WM_KEYDOWN` / `WM_CHAR`), destroys the window on
`WM_CLOSE`, and exits the message loop with `PostQuitMessage` on `WM_DESTROY`.
Console markers (`GUI:START`, `GUI:CLICK`, ... `GUI:EXIT`) are written to stdout
with `WriteFile` for the headless smoke test.

Run directly:

    python scripts/make_gui_exe.py [output-path]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

IMAGE_BASE = 0x140000000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200

DLL_IMPORTS = [
    ("kernel32.dll", ["GetStdHandle", "WriteFile", "ExitProcess"]),
    (
        "user32.dll",
        [
            "RegisterClassA",
            "CreateWindowExA",
            "ShowWindow",
            "UpdateWindow",
            "GetMessageA",
            "TranslateMessage",
            "DispatchMessageA",
            "DefWindowProcA",
            "PostQuitMessage",
            "DestroyWindow",
            "BeginPaint",
            "EndPaint",
            "InvalidateRect",
            "SetWindowTextA",
            "GetClientRect",
            "SendMessageA",
        ],
    ),
    (
        "gdi32.dll",
        [
            "CreateSolidBrush",
            "SelectObject",
            "DeleteObject",
            "FillRect",
            "Rectangle",
            "TextOutA",
            "DrawTextA",
            "SetTextColor",
            "SetBkMode",
        ],
    ),
]
IMPORTS = [fn for _, fns in DLL_IMPORTS for fn in fns]

REG = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15,
    "eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7,
    "r8d": 8, "r9d": 9, "r10d": 10, "r11d": 11, "r12d": 12, "r13d": 13, "r14d": 14, "r15d": 15,
}

WM_DESTROY = 0x0002
WM_SIZE = 0x0005
WM_PAINT = 0x000F
WM_CLOSE = 0x0010
WM_KEYDOWN = 0x0100
WM_CHAR = 0x0102
WM_LBUTTONDOWN = 0x0201
DT_CENTER = 0x0001
DT_VCENTER = 0x0004
DT_SINGLELINE = 0x0020
WS_OVERLAPPEDWINDOW = 0x00CF0000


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

    def push(self, reg: str) -> None:
        r = REG[reg]
        if r >= 8:
            self.emit(0x41, 0x50 + (r - 8))
        else:
            self.emit(0x50 + r)

    def pop(self, reg: str) -> None:
        r = REG[reg]
        if r >= 8:
            self.emit(0x41, 0x58 + (r - 8))
        else:
            self.emit(0x58 + r)

    def sub_rsp(self, imm: int) -> None:
        if imm <= 0x7F:
            self.emit(0x48, 0x83, 0xEC, imm)
        else:
            self.emit(0x48, 0x81, 0xEC)
            self.code.extend(struct.pack("<I", imm))

    def add_rsp(self, imm: int) -> None:
        if imm <= 0x7F:
            self.emit(0x48, 0x83, 0xC4, imm)
        else:
            self.emit(0x48, 0x81, 0xC4)
            self.code.extend(struct.pack("<I", imm))

    def xor32(self, reg: str) -> None:
        r = REG[reg] & 7
        ext = 0x05 if REG[reg] >= 8 else 0
        self.emit(0x40 | ext, 0x31, 0xC0 | (r << 3) | r)

    def call_iat(self, slot_label: str) -> None:
        self.emit(0xFF, 0x15)
        self.disp32(slot_label)

    def jmp_iat(self, slot_label: str) -> None:
        self.emit(0xFF, 0x25)
        self.disp32(slot_label)

    def lea(self, reg: str, label: str) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8D, 0x05 | ((r & 7) << 3))
        self.disp32(label)

    def load_r64_rip(self, reg: str, label: str) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x05 | ((r & 7) << 3))
        self.disp32(label)

    def store_rax_rip(self, label: str) -> None:
        self.emit(0x48, 0x89, 0x05)
        self.disp32(label)

    def store_imm32_rip(self, label: str, imm: int) -> None:
        self.emit(0xC7, 0x05)
        self.disp32(label)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def _modrm_rsp(self, reg_field: int, disp: int) -> None:
        if -128 <= disp <= 0x7F:
            self.emit(0x44 | ((reg_field & 7) << 3), 0x24)
            self.code.extend(struct.pack("<b", disp))
        else:
            self.emit(0x84 | ((reg_field & 7) << 3), 0x24)
            self.code.extend(struct.pack("<i", disp))

    def store_rsp_imm64(self, disp: int, imm: int) -> None:
        """mov qword ptr [rsp+disp], imm32 (sign-extended)."""
        self.emit(0x48, 0xC7)
        self._modrm_rsp(0, disp)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def store_rsp_imm32(self, disp: int, imm: int) -> None:
        """mov dword ptr [rsp+disp], imm32."""
        self.emit(0xC7)
        self._modrm_rsp(0, disp)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def store_reg_rsp(self, reg: str, disp: int) -> None:
        """mov qword ptr [rsp+disp], reg."""
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x89)
        self._modrm_rsp(r, disp)

    def lea_rsp(self, reg: str, disp: int) -> None:
        """lea reg, [rsp+disp]."""
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8D)
        self._modrm_rsp(r, disp)

    def test_eax(self) -> None:
        self.emit(0x85, 0xC0)

    def test_rax(self) -> None:
        self.emit(0x48, 0x85, 0xC0)

    def cmp_edx_imm(self, imm: int) -> None:
        self.emit(0x81, 0xFA)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def jcc(self, op: int, label: str) -> None:
        self.emit(0x0F, op)
        self.disp32(label)

    def jz(self, label: str) -> None:
        self.jcc(0x84, label)

    def jle(self, label: str) -> None:
        self.jcc(0x8E, label)

    def jmp(self, label: str) -> None:
        self.emit(0xE9)
        self.disp32(label)

    def ret(self) -> None:
        self.emit(0xC3)


MESSAGES = {
    "msg_start": b"GUI:START\n",
    "msg_click": b"GUI:CLICK\n",
    "msg_size": b"GUI:SIZE\n",
    "msg_keydown": b"GUI:KEYDOWN\n",
    "msg_char": b"GUI:CHAR\n",
    "msg_close": b"GUI:CLOSE\n",
    "msg_destroy": b"GUI:DESTROY\n",
    "msg_exit": b"GUI:EXIT\n",
    "msg_fail": b"GUI:FAIL\n",
    "str_class": b"RustGui32Class\x00",
    "str_window_title": b"Win32 GUI\x00",
    "str_clicked_title": b"Win32 GUI (clicked)\x00",
    "str_title": b"WIN32 GUI ON RUST OS\x00",
    "str_click": b"CLICK ME\x00",
}


def build_code(a: Asm) -> None:
    def write_marker(label: str) -> None:
        a.load_r64_rip("rcx", "var_stdout")
        a.lea("rdx", label)
        a.r32_imm("r8d", len(MESSAGES[label]))
        a.lea("r9", "var_written")
        a.store_rsp_imm64(0x20, 0)
        a.call_iat("iat_WriteFile")

    # --- entry point / message loop -----------------------------------------
    a.sub_rsp(0x140)
    a.r32_imm("ecx", 0xFFFFFFF5)  # STD_OUTPUT_HANDLE
    a.call_iat("iat_GetStdHandle")
    a.store_rax_rip("var_stdout")
    write_marker("msg_start")

    # WNDCLASSA at [rsp+0x80] (72 bytes).
    for off in range(0, 72, 8):
        a.store_rsp_imm64(0x80 + off, 0)
    a.store_rsp_imm32(0x80, 0x0003)  # CS_HREDRAW | CS_VREDRAW
    a.lea("rax", "wndproc")
    a.store_reg_rsp("rax", 0x88)  # lpfnWndProc
    a.lea("rax", "str_class")
    a.store_reg_rsp("rax", 0xC0)  # lpszClassName
    a.lea_rsp("rcx", 0x80)
    a.call_iat("iat_RegisterClassA")
    a.test_eax()
    a.jz("fail")

    # CreateWindowExA(0, class, title, WS_OVERLAPPEDWINDOW, 64, 64, 320, 200, 0,0,0,0)
    a.xor32("ecx")
    a.lea("rdx", "str_class")
    a.lea("r8", "str_window_title")
    a.r32_imm("r9d", WS_OVERLAPPEDWINDOW)
    a.store_rsp_imm64(0x20, 64)  # x
    a.store_rsp_imm64(0x28, 64)  # y
    a.store_rsp_imm64(0x30, 320)  # width
    a.store_rsp_imm64(0x38, 200)  # height
    a.store_rsp_imm64(0x40, 0)  # parent
    a.store_rsp_imm64(0x48, 0)  # menu
    a.store_rsp_imm64(0x50, 0)  # hInstance
    a.store_rsp_imm64(0x58, 0)  # lpParam
    a.call_iat("iat_CreateWindowExA")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r12", "rax")

    # ShowWindow(hwnd, SW_SHOW=5); UpdateWindow(hwnd)
    a.mov_rr("rcx", "r12")
    a.r32_imm("edx", 5)
    a.call_iat("iat_ShowWindow")
    a.mov_rr("rcx", "r12")
    a.call_iat("iat_UpdateWindow")
    # SendMessageA(hwnd, WM_SIZE, 0, 0): synchronous WndProc dispatch path.
    a.mov_rr("rcx", "r12")
    a.r32_imm("edx", WM_SIZE)
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_SendMessageA")

    # MSG lives at [rsp+0xD0].
    a.label("loop")
    a.lea_rsp("rcx", 0xD0)
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_GetMessageA")
    a.test_eax()
    a.jle("loop_done")
    a.lea_rsp("rcx", 0xD0)
    a.call_iat("iat_TranslateMessage")
    a.lea_rsp("rcx", 0xD0)
    a.call_iat("iat_DispatchMessageA")
    a.jmp("loop")

    a.label("loop_done")
    write_marker("msg_exit")
    a.xor32("ecx")
    a.call_iat("iat_ExitProcess")

    a.label("fail")
    write_marker("msg_fail")
    a.r32_imm("ecx", 1)
    a.call_iat("iat_ExitProcess")

    # --- window procedure(hwnd, msg, wparam, lparam) --------------------------
    a.label("wndproc")
    a.push("r12")
    a.push("r13")
    a.push("r14")
    a.push("r15")
    a.sub_rsp(0x128)
    a.mov_rr("r12", "rcx")

    a.cmp_edx_imm(WM_PAINT)
    a.jz("wp_paint")
    a.cmp_edx_imm(WM_SIZE)
    a.jz("wp_size")
    a.cmp_edx_imm(WM_LBUTTONDOWN)
    a.jz("wp_lbutton")
    a.cmp_edx_imm(WM_KEYDOWN)
    a.jz("wp_keydown")
    a.cmp_edx_imm(WM_CHAR)
    a.jz("wp_char")
    a.cmp_edx_imm(WM_CLOSE)
    a.jz("wp_close")
    a.cmp_edx_imm(WM_DESTROY)
    a.jz("wp_destroy")
    # default: tail-call DefWindowProcA(hwnd, msg, wparam, lparam)
    a.add_rsp(0x128)
    a.pop("r15")
    a.pop("r14")
    a.pop("r13")
    a.pop("r12")
    a.jmp_iat("iat_DefWindowProcA")

    # WM_PAINT: BeginPaint -> background fill -> accent block + rectangle ->
    # text -> EndPaint.
    a.label("wp_paint")
    a.mov_rr("rcx", "r12")
    a.lea_rsp("rdx", 0x80)
    a.call_iat("iat_BeginPaint")
    a.mov_rr("r13", "rax")  # HDC
    a.mov_rr("rcx", "r12")
    a.lea_rsp("rdx", 0xD0)  # RECT rc
    a.call_iat("iat_GetClientRect")
    # background brush (surface 0x1B2029 -> COLORREF 0x0029201B)
    a.r32_imm("ecx", 0x0029201B)
    a.call_iat("iat_CreateSolidBrush")
    a.mov_rr("r14", "rax")
    a.mov_rr("rcx", "r13")
    a.lea_rsp("rdx", 0xD0)
    a.mov_rr("r8", "r14")
    a.call_iat("iat_FillRect")
    a.mov_rr("rcx", "r14")
    a.call_iat("iat_DeleteObject")
    # accent brush (surface 0xE0A458 -> COLORREF 0x0058A4E0)
    a.r32_imm("ecx", 0x0058A4E0)
    a.call_iat("iat_CreateSolidBrush")
    a.mov_rr("r14", "rax")
    a.mov_rr("rcx", "r13")
    a.mov_rr("rdx", "r14")
    a.call_iat("iat_SelectObject")
    # Rectangle(hdc, 20, 60, 140, 110)
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 20)
    a.r32_imm("r8d", 60)
    a.r32_imm("r9d", 140)
    a.store_rsp_imm64(0x20, 110)
    a.call_iat("iat_Rectangle")
    # FillRect(hdc, &block(28,68,132,102), accent)
    a.store_rsp_imm32(0xE0, 28)
    a.store_rsp_imm32(0xE4, 68)
    a.store_rsp_imm32(0xE8, 132)
    a.store_rsp_imm32(0xEC, 102)
    a.mov_rr("rcx", "r13")
    a.lea_rsp("rdx", 0xE0)
    a.mov_rr("r8", "r14")
    a.call_iat("iat_FillRect")
    a.mov_rr("rcx", "r14")
    a.call_iat("iat_DeleteObject")
    # text setup
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 1)  # TRANSPARENT
    a.call_iat("iat_SetBkMode")
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 0x00FFFFFF)
    a.call_iat("iat_SetTextColor")
    # TextOutA(hdc, 16, 16, "WIN32 GUI ON RUST OS", 20)
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 16)
    a.r32_imm("r8d", 16)
    a.lea("r9", "str_title")
    a.store_rsp_imm64(0x20, len(MESSAGES["str_title"]) - 1)
    a.call_iat("iat_TextOutA")
    # DrawTextA(hdc, "CLICK ME", 8, &block, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "str_click")
    a.r32_imm("r8d", len(MESSAGES["str_click"]) - 1)
    a.lea_rsp("r9", 0xE0)
    a.store_rsp_imm64(0x20, DT_CENTER | DT_VCENTER | DT_SINGLELINE)
    a.call_iat("iat_DrawTextA")
    # EndPaint(hwnd, &ps)
    a.mov_rr("rcx", "r12")
    a.lea_rsp("rdx", 0x80)
    a.call_iat("iat_EndPaint")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_size")
    write_marker("msg_size")
    a.mov_rr("rcx", "r12")
    a.xor32("edx")
    a.r32_imm("r8d", 1)
    a.call_iat("iat_InvalidateRect")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_lbutton")
    write_marker("msg_click")
    a.mov_rr("rcx", "r12")
    a.lea("rdx", "str_clicked_title")
    a.call_iat("iat_SetWindowTextA")
    a.mov_rr("rcx", "r12")
    a.xor32("edx")
    a.r32_imm("r8d", 1)
    a.call_iat("iat_InvalidateRect")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_keydown")
    write_marker("msg_keydown")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_char")
    write_marker("msg_char")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_close")
    write_marker("msg_close")
    a.mov_rr("rcx", "r12")
    a.call_iat("iat_DestroyWindow")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_destroy")
    write_marker("msg_destroy")
    a.xor32("ecx")
    a.call_iat("iat_PostQuitMessage")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_ret")
    a.add_rsp(0x128)
    a.pop("r15")
    a.pop("r14")
    a.pop("r13")
    a.pop("r12")
    a.ret()


def build_section() -> tuple[bytes, dict]:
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

    def put_label(name: str) -> None:
        labels[name] = code_len + len(data)

    def put(name: str, blob: bytes, align: int = 1) -> None:
        while len(data) % align:
            data.append(0)
        put_label(name)
        data.extend(blob)

    for name, blob in MESSAGES.items():
        put(name, blob)
    put("var_written", bytes(8), align=8)
    put("var_stdout", bytes(8), align=8)

    # Import descriptors: one per DLL plus a zero terminator.
    while len(data) % 8:
        data.append(0)
    desc_off = code_len + len(data)
    data.extend(bytes(40 * (len(DLL_IMPORTS) + 1)))
    for idx, (dll, fns) in enumerate(DLL_IMPORTS):
        dll_label = f"imp_dll_{idx}"
        put(dll_label, dll.encode("ascii") + b"\x00")
        while len(data) % 8:
            data.append(0)
        ilt_off = code_len + len(data)
        data.extend(bytes(8 * (len(fns) + 1)))
        iat_off = code_len + len(data)
        data.extend(bytes(8 * (len(fns) + 1)))
        for j, fn in enumerate(fns):
            while len(data) % 2:
                data.append(0)
            hn_off = code_len + len(data)
            data.extend(b"\x00\x00" + fn.encode("ascii") + b"\x00")
            rva_hn = SECTION_RVA + hn_off
            struct.pack_into("<Q", data, (ilt_off - code_len) + j * 8, rva_hn)
            struct.pack_into("<Q", data, (iat_off - code_len) + j * 8, rva_hn)
            labels[f"iat_{fn}"] = iat_off + j * 8
        struct.pack_into(
            "<IIIII",
            data,
            (desc_off - code_len) + idx * 20,
            SECTION_RVA + ilt_off,
            0,
            0,
            SECTION_RVA + labels[dll_label],
            SECTION_RVA + iat_off,
        )

    section = bytearray(a.code)
    section.extend(data)
    for disp_pos, label in a.fixups:
        target = labels[label]
        disp = target - (disp_pos + 4)
        struct.pack_into("<i", section, disp_pos, disp)

    import_dir_size = 20 * (len(DLL_IMPORTS) + 1)
    return bytes(section), {
        "desc": desc_off,
        "import_size": import_dir_size,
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
        "<HBBIIIII",
        img,
        opt,
        0x020B,
        14,
        0,
        text_raw,
        data_raw,
        0,
        SECTION_RVA,
        SECTION_RVA,
    )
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
    struct.pack_into(
        "<II",
        img,
        dirs + 8,
        SECTION_RVA + meta["desc"],
        meta["import_size"],
    )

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
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pegui.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
