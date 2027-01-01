#!/usr/bin/env python3
"""Generates `build/peuictl.exe`: a real PE32+ (Windows x86_64) UI control app.

It exercises the Win32 common-control surface implemented by the kernel's
`user32.dll` / `gdi32.dll` shims:

* a top-level window with a menu bar (File -> New Item / About) built with
  `CreateMenu` / `CreatePopupMenu` / `AppendMenuA` / `AppendMenuW` / `SetMenu`,
* child controls created with `CreateWindowExA`: STATIC labels, an editable
  EDIT, a BUTTON, an auto-check BUTTON (checkbox) and a LISTBOX,
* the W (Unicode) message loop (`GetMessageW` / `TranslateMessage` /
  `DispatchMessageW`), `SendMessageW`/`SendMessageA` control messages
  (`LB_ADDSTRING`, `LB_GETCOUNT`, `LB_SETCURSEL`, `LB_GETCURSEL`, `BM_GETCHECK`,
  `WM_SETTEXT`), `GetWindowTextW` / `SetWindowTextW`, `TextOutW` / `DrawTextW`,
  `lstrlenW` / `lstrcpyW` / `lstrcmpW`,
* `MessageBoxW` with OK/Cancel buttons,
* `DialogBoxParamA` from an in-memory RT_DIALOG template with a STATIC and a
  default BUTTON, driven by a dialog procedure (`WM_INITDIALOG` / `WM_COMMAND`
  / `EndDialog`).

Console markers (`UI:...`) are written to stdout for the headless smoke test,
which drives the controls with synthetic mouse/keyboard events.

Run directly:

    python scripts/make_ui_exe.py [output-path]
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
    (
        "kernel32.dll",
        ["GetStdHandle", "WriteFile", "ExitProcess", "lstrlenW", "lstrcpyW", "lstrcmpW"],
    ),
    (
        "user32.dll",
        [
            "RegisterClassExA",
            "CreateWindowExA",
            "ShowWindow",
            "UpdateWindow",
            "GetMessageW",
            "TranslateMessage",
            "DispatchMessageW",
            "DefWindowProcW",
            "PostQuitMessage",
            "DestroyWindow",
            "BeginPaint",
            "EndPaint",
            "GetClientRect",
            "InvalidateRect",
            "SendMessageA",
            "SendMessageW",
            "GetWindowTextW",
            "SetWindowTextW",
            "MessageBoxW",
            "DialogBoxParamA",
            "EndDialog",
            "CreateMenu",
            "CreatePopupMenu",
            "AppendMenuA",
            "AppendMenuW",
            "SetMenu",
            "DestroyMenu",
        ],
    ),
    (
        "gdi32.dll",
        [
            "CreateSolidBrush",
            "FillRect",
            "DeleteObject",
            "SetBkMode",
            "SetTextColor",
            "TextOutW",
            "DrawTextW",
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
WM_PAINT = 0x000F
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_INITDIALOG = 0x0110
WM_SETTEXT = 0x000C
BN_CLICKED = 0
EN_CHANGE = 0x0300
LBN_SELCHANGE = 1
BM_GETCHECK = 0x00F0
LB_ADDSTRING = 0x0180
LB_SETCURSEL = 0x0186
LB_GETCURSEL = 0x0188
LB_GETCOUNT = 0x018B
DT_CENTER = 0x0001
DT_VCENTER = 0x0004
DT_SINGLELINE = 0x0020

WS_CHILD = 0x40000000
WS_VISIBLE = 0x10000000
WS_BORDER = 0x00800000
WS_VSCROLL = 0x00200000
WS_TABSTOP = 0x00010000
WS_OVERLAPPEDWINDOW = 0x00CF0000
BS_AUTOCHECKBOX = 0x00000003
MF_STRING = 0x0000
MF_POPUP = 0x0010
MF_SEPARATOR = 0x0800
MB_OKCANCEL = 0x00000001
IDOK = 1

# Control ids (child windows).
IDC_STATIC_NAME = 100
IDC_EDIT = 101
IDC_ADD = 102
IDC_LIST = 103
IDC_COUNT = 104
IDC_UPPER = 105
CMD_NEW = 201
CMD_ABOUT = 202

# Child geometry (client coordinates of the 420x260 main window).
RECT_EDIT = (52, 38, 150, 22)
RECT_BUTTON = (52, 70, 70, 24)
RECT_CHECK = (130, 70, 80, 24)
RECT_LIST = (12, 110, 220, 100)


class Asm:
    def __init__(self) -> None:
        self.code = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []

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

    def mov_r32(self, dst: str, src: str) -> None:
        d, s = REG[dst], REG[src]
        rex = 0x40 | (0x04 if s >= 8 else 0) | (0x01 if d >= 8 else 0)
        self.emit(rex, 0x89, 0xC0 | ((s & 7) << 3) | (d & 7))

    def movzx_eax_ax(self) -> None:
        self.emit(0x0F, 0xB7, 0xC0)

    def shr_r8d_imm(self, imm: int) -> None:
        self.emit(0x41, 0xC1, 0xE8, imm)

    def dec_eax(self) -> None:
        self.emit(0xFF, 0xC8)

    def add_rax_imm(self, imm: int) -> None:
        self.emit(0x48, 0x05)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_eax_imm(self, imm: int) -> None:
        self.emit(0x3D)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def dec_ecx(self) -> None:
        self.emit(0xFF, 0xC9)

    def test_ecx(self) -> None:
        self.emit(0x85, 0xC9)

    def mov_al_ptr_rdi(self) -> None:
        self.emit(0x8A, 0x07)

    def mov_ptr_rdi_al(self) -> None:
        self.emit(0x88, 0x07)

    def cmp_al_imm(self, imm: int) -> None:
        self.emit(0x3C, imm)

    def sub_al_imm(self, imm: int) -> None:
        self.emit(0x2C, imm)

    def inc_rdi(self) -> None:
        self.emit(0x48, 0xFF, 0xC7)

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
        ext = 0x45 if REG[reg] >= 8 else 0x40
        self.emit(ext, 0x31, 0xC0 | (r << 3) | r)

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
        self.emit(0x48, 0xC7)
        self._modrm_rsp(0, disp)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def store_rsp_imm32(self, disp: int, imm: int) -> None:
        self.emit(0xC7)
        self._modrm_rsp(0, disp)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def store_reg_rsp(self, reg: str, disp: int) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x89)
        self._modrm_rsp(r & 7, disp)

    def lea_rsp(self, reg: str, disp: int) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8D)
        self._modrm_rsp(r & 7, disp)

    def load_rsp(self, reg: str, disp: int) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B)
        self._modrm_rsp(r & 7, disp)

    def test_eax(self) -> None:
        self.emit(0x85, 0xC0)

    def test_rax(self) -> None:
        self.emit(0x48, 0x85, 0xC0)

    def cmp_edx_imm(self, imm: int) -> None:
        self.emit(0x81, 0xFA)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_r8_imm(self, imm: int) -> None:
        self.emit(0x41, 0x81, 0xF8)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def jcc(self, op: int, label: str) -> None:
        self.emit(0x0F, op)
        self.disp32(label)

    def jz(self, label: str) -> None:
        self.jcc(0x84, label)

    def jnz(self, label: str) -> None:
        self.jcc(0x85, label)

    def jl(self, label: str) -> None:
        self.jcc(0x8C, label)

    def jg(self, label: str) -> None:
        self.jcc(0x8F, label)

    def jle(self, label: str) -> None:
        self.jcc(0x8E, label)

    def jmp(self, label: str) -> None:
        self.emit(0xE9)
        self.disp32(label)

    def ret(self) -> None:
        self.emit(0xC3)


def wstr(s: str) -> bytes:
    return s.encode("utf-16-le") + b"\x00\x00"


MESSAGES = {
    "msg_start": b"UI:START\n",
    "msg_wstr": b"UI:WSTR OK\n",
    "msg_editchange": b"UI:EDITCHANGE\n",
    "msg_check": b"UI:CHECK\n",
    "msg_added1": b"UI:ADDED1\n",
    "msg_added2": b"UI:ADDED2\n",
    "msg_sel0": b"UI:SEL0\n",
    "msg_sel1": b"UI:SEL1\n",
    "msg_menu": b"UI:MENU\n",
    "msg_destroy": b"UI:DESTROY\n",
    "msg_exit": b"UI:EXIT\n",
    "msg_fail": b"UI:FAIL\n",
    "msg_dlginit": b"UI:DLGINIT\n",
    "msg_dlgcmd": b"UI:DLGCMD\n",
    "msg_dlgret": b"UI:DLGRET OK\n",
    "msg_msgbok": b"UI:MSGBOX OK\n",
    "msg_msgbad": b"UI:MSGBOX BAD\n",
    "msg_selerr": b"UI:SELERR\n",
    "msg_code103": b"UI:CODE103\n",
    "msg_cnt1": b"UI:CNT1\n",
    "msg_cntx": b"UI:CNTX\n",
}

STRINGS = {
    "str_class": b"RustUiCtl\x00",
    "str_title": b"Win32 UI\x00",
    "str_static": b"STATIC\x00",
    "str_button": b"BUTTON\x00",
    "str_edit": b"EDIT\x00",
    "str_listbox": b"LISTBOX\x00",
    "empty": b"\x00",
    "str_name": b"Name:\x00",
    "str_add": b"Add\x00",
    "str_upper": b"UPPER\x00",
    "str_count0": b"Count: 0\x00",
    "str_count1": b"Count: 1\x00",
    "str_count2": b"Count: 2\x00",
    "menu_file": b"File\x00",
    "menu_new": b"New Item\x00",
    "menu_about": b"About\x00",
    "menu_extra": b"Extra\x00",
}

WSTRINGS = {
    "w_title": wstr("UI TXT"),
    "w_hello": wstr("Hello"),
    "w_msgtext": wstr("Dialog body"),
    "w_msgcap": wstr("UI MsgBox"),
    "w_count1": wstr("Count: 1"),
    "w_count2": wstr("Count: 2"),
    "w_empty": wstr(""),
    "w_dlgtitle": wstr("UI Dialog"),
    "w_static_cls": wstr("Static"),
    "w_button_cls": wstr("Button"),
    "w_static_text": wstr("Dialog text"),
    "w_ok": wstr("OK"),
}


def build_dialog_template() -> bytes:
    """Classic DLGTEMPLATE (dialog units, scaled by the dialog manager)."""
    out = bytearray()
    style = 0x80000000 | 0x00C00000 | 0x00080000 | 0x10000000  # POPUP|CAPTION|SYSMENU|VISIBLE
    out += struct.pack("<IIHhhhh", style, 0x00010000, 2, 20, 20, 160, 70)
    out += struct.pack("<H", 0)  # menu
    out += struct.pack("<H", 0)  # class
    out += wstr("UI Dialog")
    # item 1: STATIC
    while len(out) % 4:
        out.append(0)
    out += struct.pack(
        "<IIhhhhH",
        WS_CHILD | WS_VISIBLE,
        0,
        10, 10, 100, 12,
        IDC_STATIC_NAME,
    )
    out += wstr("Static")
    out += wstr("Dialog text")
    out += struct.pack("<H", 0)
    # item 2: default BUTTON id 1 (IDOK)
    while len(out) % 4:
        out.append(0)
    out += struct.pack(
        "<IIhhhhH",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | 1,
        0,
        100, 40, 45, 14,
        IDOK,
    )
    out += wstr("Button")
    out += wstr("OK")
    out += struct.pack("<H", 0)
    return bytes(out)


def build_code(a: Asm) -> None:
    def write_marker(label: str) -> None:
        a.load_r64_rip("rcx", "var_stdout")
        a.lea("rdx", label)
        a.r32_imm("r8d", len(MESSAGES[label]))
        a.lea("r9", "var_written")
        a.store_rsp_imm64(0x20, 0)
        a.call_iat("iat_WriteFile")

    # --- entry point ---------------------------------------------------------
    a.sub_rsp(0x200)
    a.r32_imm("ecx", 0xFFFFFFF5)
    a.call_iat("iat_GetStdHandle")
    a.store_rax_rip("var_stdout")
    write_marker("msg_start")

    # wide string helpers: lstrcpyW / lstrlenW / lstrcmpW
    a.lea_rsp("rcx", 0x110)
    a.lea("rdx", "w_hello")
    a.call_iat("iat_lstrcpyW")
    a.lea_rsp("rcx", 0x110)
    a.call_iat("iat_lstrlenW")
    a.cmp_eax_imm(5)
    a.jnz("fail")
    a.lea_rsp("rcx", 0x110)
    a.lea("rdx", "w_hello")
    a.call_iat("iat_lstrcmpW")
    a.test_eax()
    a.jnz("fail")
    write_marker("msg_wstr")

    # WNDCLASSEX at [rsp+0x70]
    for off in range(0, 80, 8):
        a.store_rsp_imm64(0x70 + off, 0)
    a.store_rsp_imm32(0x70, 80)
    a.store_rsp_imm32(0x74, 0x0003)
    a.lea("rax", "wndproc")
    a.store_reg_rsp("rax", 0x78)
    a.lea("rax", "str_class")
    a.store_reg_rsp("rax", 0xB0)
    a.lea_rsp("rcx", 0x70)
    a.call_iat("iat_RegisterClassExA")
    a.test_eax()
    a.jz("fail")

    # CreateWindowExA(0, class, title, WS_OVERLAPPEDWINDOW, 40,20,420,260,0,0,0,0)
    a.xor32("ecx")
    a.lea("rdx", "str_class")
    a.lea("r8", "str_title")
    a.r32_imm("r9d", WS_OVERLAPPEDWINDOW)
    a.store_rsp_imm64(0x20, 40)
    a.store_rsp_imm64(0x28, 20)
    a.store_rsp_imm64(0x30, 420)
    a.store_rsp_imm64(0x38, 260)
    a.store_rsp_imm64(0x40, 0)
    a.store_rsp_imm64(0x48, 0)
    a.store_rsp_imm64(0x50, 0)
    a.store_rsp_imm64(0x58, 0)
    a.call_iat("iat_CreateWindowExA")
    a.test_rax()
    a.jz("fail")
    a.mov_rr("r12", "rax")
    a.store_rax_rip("g_hwnd")

    # menu: File -> New Item (201) / --- / About (202)
    a.call_iat("iat_CreateMenu")
    a.mov_rr("r13", "rax")
    a.call_iat("iat_CreatePopupMenu")
    a.mov_rr("r14", "rax")
    a.mov_rr("rcx", "r14")
    a.r32_imm("edx", MF_STRING)
    a.r32_imm("r8d", CMD_NEW)
    a.lea("r9", "menu_new")
    a.call_iat("iat_AppendMenuA")
    a.mov_rr("rcx", "r14")
    a.r32_imm("edx", MF_SEPARATOR)
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_AppendMenuA")
    a.mov_rr("rcx", "r14")
    a.r32_imm("edx", MF_STRING)
    a.r32_imm("r8d", CMD_ABOUT)
    a.lea("r9", "menu_about")
    a.call_iat("iat_AppendMenuA")
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", MF_POPUP)
    a.mov_rr("r8", "r14")
    a.lea("r9", "menu_file")
    a.call_iat("iat_AppendMenuA")
    a.mov_rr("rcx", "r12")
    a.mov_rr("rdx", "r13")
    a.call_iat("iat_SetMenu")
    # AppendMenuW on a detached popup, then destroy it
    a.call_iat("iat_CreatePopupMenu")
    a.mov_rr("r15", "rax")
    a.mov_rr("rcx", "r15")
    a.r32_imm("edx", MF_STRING)
    a.r32_imm("r8d", 300)
    a.lea("r9", "w_hello")
    a.call_iat("iat_AppendMenuW")
    a.mov_rr("rcx", "r15")
    a.call_iat("iat_DestroyMenu")

    def create_child(key: str, cls: str, text: str, style: int, rect: tuple[int, int, int, int], cid: int) -> None:
        a.xor32("ecx")
        a.lea("rdx", cls)
        a.lea("r8", text)
        a.r32_imm("r9d", style)
        a.store_rsp_imm64(0x20, rect[0])
        a.store_rsp_imm64(0x28, rect[1])
        a.store_rsp_imm64(0x30, rect[2])
        a.store_rsp_imm64(0x38, rect[3])
        a.store_rsp_imm64(0x40, 0)
        a.store_rsp_imm64(0x48, cid)  # hMenu = control id
        a.store_rsp_imm64(0x50, 0)
        a.store_rsp_imm64(0x58, 0)
        # patch parent: reload hwnd into a stack slot by writing it after setup
        a.load_r64_rip("rax", "g_hwnd")
        a.store_reg_rsp("rax", 0x40)
        a.call_iat("iat_CreateWindowExA")
        a.test_rax()
        a.jz("fail")
        a.store_rax_rip(key)

    create_child("g_static", "str_static", "str_name", WS_CHILD | WS_VISIBLE, (12, 40, 40, 20), IDC_STATIC_NAME)
    create_child(
        "g_edit",
        "str_edit",
        "empty",
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP,
        RECT_EDIT,
        IDC_EDIT,
    )
    create_child(
        "g_btn",
        "str_button",
        "str_add",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        RECT_BUTTON,
        IDC_ADD,
    )
    create_child(
        "g_check",
        "str_button",
        "str_upper",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        RECT_CHECK,
        IDC_UPPER,
    )
    create_child("g_label", "str_static", "str_count0", WS_CHILD | WS_VISIBLE, (230, 40, 90, 20), IDC_COUNT)
    create_child(
        "g_list",
        "str_listbox",
        "empty",
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL,
        RECT_LIST,
        IDC_LIST,
    )

    a.mov_rr("rcx", "r12")
    a.r32_imm("edx", 5)
    a.call_iat("iat_ShowWindow")
    a.mov_rr("rcx", "r12")
    a.call_iat("iat_UpdateWindow")

    # --- message loop (W) -----------------------------------------------------
    a.label("loop")
    a.lea_rsp("rcx", 0xD0)
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_GetMessageW")
    a.test_eax()
    a.jle("loop_done")
    a.lea_rsp("rcx", 0xD0)
    a.call_iat("iat_TranslateMessage")
    a.lea_rsp("rcx", 0xD0)
    a.call_iat("iat_DispatchMessageW")
    a.jmp("loop")

    # --- modal dialog from an in-memory template ------------------------------
    a.label("loop_done")
    a.xor32("ecx")
    a.lea("rdx", "dlg_template")
    a.xor32("r8d")
    a.lea("r9", "dlgproc")
    a.store_rsp_imm64(0x20, 42)
    a.call_iat("iat_DialogBoxParamA")
    a.cmp_eax_imm(100)
    a.jnz("fail")
    write_marker("msg_dlgret")

    write_marker("msg_exit")
    a.xor32("ecx")
    a.call_iat("iat_ExitProcess")

    a.label("fail")
    write_marker("msg_fail")
    a.r32_imm("ecx", 1)
    a.call_iat("iat_ExitProcess")

    # --- window procedure -----------------------------------------------------
    a.label("wndproc")
    a.push("r12")
    a.push("r13")
    a.push("r14")
    a.push("r15")
    a.sub_rsp(0x1C8)
    a.mov_rr("r12", "rcx")

    a.cmp_edx_imm(WM_PAINT)
    a.jz("wp_paint")
    a.cmp_edx_imm(WM_COMMAND)
    a.jz("wp_command")
    a.cmp_edx_imm(WM_CLOSE)
    a.jz("wp_close")
    a.cmp_edx_imm(WM_DESTROY)
    a.jz("wp_destroy")
    a.add_rsp(0x1C8)
    a.pop("r15")
    a.pop("r14")
    a.pop("r13")
    a.pop("r12")
    a.jmp_iat("iat_DefWindowProcW")

    a.label("wp_paint")
    a.mov_rr("rcx", "r12")
    a.lea_rsp("rdx", 0x80)
    a.call_iat("iat_BeginPaint")
    a.mov_rr("r13", "rax")
    a.mov_rr("rcx", "r12")
    a.lea_rsp("rdx", 0xD0)
    a.call_iat("iat_GetClientRect")
    a.r32_imm("ecx", 0x0029201B)
    a.call_iat("iat_CreateSolidBrush")
    a.mov_rr("r14", "rax")
    a.mov_rr("rcx", "r13")
    a.lea_rsp("rdx", 0xD0)
    a.mov_rr("r8", "r14")
    a.call_iat("iat_FillRect")
    a.mov_rr("rcx", "r14")
    a.call_iat("iat_DeleteObject")
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 1)
    a.call_iat("iat_SetBkMode")
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 0x00FFFFFF)
    a.call_iat("iat_SetTextColor")
    a.mov_rr("rcx", "r13")
    a.r32_imm("edx", 250)
    a.r32_imm("r8d", 76)
    a.lea("r9", "w_title")
    a.store_rsp_imm64(0x20, 6)
    a.call_iat("iat_TextOutW")
    # DrawTextW over a rect at [rsp+0xE0]
    a.store_rsp_imm32(0xE0, 250)
    a.store_rsp_imm32(0xE4, 110)
    a.store_rsp_imm32(0xE8, 410)
    a.store_rsp_imm32(0xEC, 140)
    a.mov_rr("rcx", "r13")
    a.lea("rdx", "w_title")
    a.r32_imm("r8d", 6)
    a.lea_rsp("r9", 0xE0)
    a.store_rsp_imm64(0x20, DT_CENTER | DT_VCENTER | DT_SINGLELINE)
    a.call_iat("iat_DrawTextW")
    a.mov_rr("rcx", "r12")
    a.lea_rsp("rdx", 0x80)
    a.call_iat("iat_EndPaint")
    a.xor32("eax")
    a.jmp("wp_ret")

    a.label("wp_command")
    a.mov_r32("eax", "r8d")
    a.movzx_eax_ax()
    a.mov_r32("r14d", "eax")  # id
    a.shr_r8d_imm(16)         # notification code
    a.cmp_eax_imm(IDC_EDIT)
    a.jz("id_edit")
    a.cmp_eax_imm(IDC_ADD)
    a.jz("id_add")
    a.cmp_eax_imm(IDC_LIST)
    a.jz("id_list")
    a.cmp_eax_imm(IDC_UPPER)
    a.jz("id_upper")
    a.cmp_eax_imm(CMD_NEW)
    a.jz("cmd_new")
    a.cmp_eax_imm(CMD_ABOUT)
    a.jz("cmd_about")
    a.jmp("wp_zero")

    a.label("id_edit")
    a.cmp_r8_imm(EN_CHANGE)
    a.jnz("wp_zero")
    write_marker("msg_editchange")
    a.jmp("wp_zero")

    a.label("id_upper")
    write_marker("msg_check")
    a.jmp("wp_zero")

    a.label("cmd_new")
    write_marker("msg_menu")
    a.jmp("wp_zero")

    a.label("id_list")
    a.cmp_r8_imm(LBN_SELCHANGE)
    a.jz("id_list_sel")
    write_marker("msg_code103")
    a.jmp("wp_zero")
    a.label("id_list_sel")
    a.load_r64_rip("rcx", "g_list")
    a.r32_imm("edx", LB_GETCURSEL)
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_SendMessageA")
    a.test_eax()
    a.jnz("sel_other")
    write_marker("msg_sel0")
    a.jmp("wp_zero")
    a.label("sel_other")
    a.cmp_eax_imm(1)
    a.jz("sel_one")
    write_marker("msg_selerr")
    a.jmp("wp_zero")
    a.label("sel_one")
    write_marker("msg_sel1")
    a.jmp("wp_zero")

    # button click: add the edit text to the listbox (uppercased if checked)
    a.label("id_add")
    a.cmp_r8_imm(BN_CLICKED)
    a.jnz("wp_zero")
    a.load_r64_rip("rcx", "g_edit")
    a.lea_rsp("rdx", 0x100)
    a.r32_imm("r8d", 64)
    a.call_iat("iat_GetWindowTextW")
    a.test_eax()
    a.jz("wp_zero")
    # checkbox state
    a.load_r64_rip("rcx", "g_check")
    a.r32_imm("edx", BM_GETCHECK)
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_SendMessageA")
    a.test_eax()
    a.jz("add_no_upper")
    # uppercase in place
    a.lea_rsp("rcx", 0x100)
    a.call_iat("iat_lstrlenW")
    a.mov_r32("ecx", "eax")
    a.lea_rsp("rdi", 0x100)
    a.test_ecx()
    a.jz("add_no_upper")
    a.label("upper_loop")
    a.mov_al_ptr_rdi()
    a.cmp_al_imm(0x61)
    a.jl("upper_next")
    a.cmp_al_imm(0x7A)
    a.jg("upper_next")
    a.sub_al_imm(0x20)
    a.mov_ptr_rdi_al()
    a.label("upper_next")
    a.inc_rdi()
    a.dec_ecx()
    a.test_ecx()
    a.jnz("upper_loop")
    a.label("add_no_upper")
    a.load_r64_rip("rcx", "g_list")
    a.r32_imm("edx", LB_ADDSTRING)
    a.xor32("r8d")
    a.lea_rsp("r9", 0x100)
    a.call_iat("iat_SendMessageW")
    a.load_r64_rip("rcx", "g_list")
    a.r32_imm("edx", LB_GETCOUNT)
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_SendMessageW")
    a.load_r64_rip("rcx", "g_list")
    a.r32_imm("edx", LB_GETCOUNT)
    a.xor32("r8d")
    a.xor32("r9d")
    a.call_iat("iat_SendMessageW")
    a.dec_eax()
    a.mov_r32("r8d", "eax")
    a.load_r64_rip("rcx", "g_list")
    a.r32_imm("edx", LB_SETCURSEL)
    a.xor32("r9d")
    a.call_iat("iat_SendMessageW")
    # increment add counter
    a.load_r64_rip("rax", "g_count")
    a.add_rax_imm(1)
    a.store_rax_rip("g_count")
    a.cmp_eax_imm(1)
    a.jnz("added_second")
    write_marker("msg_added1")
    a.load_r64_rip("rcx", "g_label")
    a.lea("rdx", "w_count1")
    a.call_iat("iat_SetWindowTextW")
    a.jmp("added_done")
    a.label("added_second")
    write_marker("msg_added2")
    a.load_r64_rip("rcx", "g_label")
    a.lea("rdx", "w_count2")
    a.call_iat("iat_SetWindowTextW")
    a.label("added_done")
    # clear edit text
    a.load_r64_rip("rcx", "g_edit")
    a.r32_imm("edx", WM_SETTEXT)
    a.xor32("r8d")
    a.lea("r9", "w_empty")
    a.call_iat("iat_SendMessageW")
    a.jmp("wp_zero")

    a.label("cmd_about")
    a.mov_rr("rcx", "r12")
    a.lea("rdx", "w_msgtext")
    a.lea("r8", "w_msgcap")
    a.r32_imm("r9d", MB_OKCANCEL)
    a.call_iat("iat_MessageBoxW")
    a.cmp_eax_imm(IDOK)
    a.jnz("msgbox_bad")
    write_marker("msg_msgbok")
    a.jmp("msgbox_done")
    a.label("msgbox_bad")
    write_marker("msg_msgbad")
    a.label("msgbox_done")
    a.mov_rr("rcx", "r12")
    a.call_iat("iat_DestroyWindow")
    a.jmp("wp_zero")

    a.label("wp_close")
    a.mov_rr("rcx", "r12")
    a.call_iat("iat_DestroyWindow")
    a.jmp("wp_zero")

    a.label("wp_destroy")
    write_marker("msg_destroy")
    a.xor32("ecx")
    a.call_iat("iat_PostQuitMessage")
    a.jmp("wp_zero")

    a.label("wp_zero")
    a.xor32("eax")
    a.label("wp_ret")
    a.add_rsp(0x1C8)
    a.pop("r15")
    a.pop("r14")
    a.pop("r13")
    a.pop("r12")
    a.ret()

    # --- dialog procedure -----------------------------------------------------
    a.label("dlgproc")
    a.push("r12")
    a.sub_rsp(0x28)
    a.mov_rr("r12", "rcx")
    a.cmp_edx_imm(WM_INITDIALOG)
    a.jz("dlg_init")
    a.cmp_edx_imm(WM_COMMAND)
    a.jz("dlg_cmd")
    a.cmp_edx_imm(WM_CLOSE)
    a.jz("dlg_close")
    a.jmp("dlg_zero")
    a.label("dlg_init")
    # write "UI:DLGINIT"
    a.load_r64_rip("rcx", "var_stdout")
    a.lea("rdx", "msg_dlginit")
    a.r32_imm("r8d", len(MESSAGES["msg_dlginit"]))
    a.lea("r9", "var_written")
    a.store_rsp_imm64(0x20, 0)
    a.call_iat("iat_WriteFile")
    a.r32_imm("eax", 1)
    a.jmp("dlg_ret")
    a.label("dlg_cmd")
    a.mov_r32("eax", "r8d")
    a.movzx_eax_ax()
    a.cmp_eax_imm(IDOK)
    a.jnz("dlg_zero")
    a.load_r64_rip("rcx", "var_stdout")
    a.lea("rdx", "msg_dlgcmd")
    a.r32_imm("r8d", len(MESSAGES["msg_dlgcmd"]))
    a.lea("r9", "var_written")
    a.store_rsp_imm64(0x20, 0)
    a.call_iat("iat_WriteFile")
    a.mov_rr("rcx", "r12")
    a.r32_imm("edx", 100)
    a.call_iat("iat_EndDialog")
    a.jmp("dlg_zero")
    a.label("dlg_close")
    a.mov_rr("rcx", "r12")
    a.r32_imm("edx", 2)
    a.call_iat("iat_EndDialog")
    a.label("dlg_zero")
    a.xor32("eax")
    a.label("dlg_ret")
    a.add_rsp(0x28)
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
    for name, blob in STRINGS.items():
        put(name, blob)
    for name, blob in WSTRINGS.items():
        put(name, blob, align=2)
    put("dlg_template", build_dialog_template(), align=4)
    for name in ("var_written", "var_stdout", "g_hwnd", "g_static", "g_edit", "g_btn", "g_check", "g_label", "g_list", "g_count"):
        put(name, bytes(8), align=8)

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
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "peuictl.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
