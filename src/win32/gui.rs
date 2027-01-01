//! Win32 GUI compatibility layer: `user32.dll` window/message/control/menu/
//! dialog stubs and `gdi32.dll` drawing stubs on top of the kernel ring-3
//! window API.
//!
//! Every Win32 GUI handle (HWND, HDC, HBRUSH, HMENU) lives in a small
//! kernel-side table owned by the calling task; top-level windows are backed by
//! a kernel window from [`crate::window`]:
//! - `RegisterClassA/W`/`RegisterClassExA/W` record a class (name, window
//!   procedure, background brush); `CreateWindowExA/W` allocates a kernel window
//!   and maps it to an HWND.
//! - Child controls (`STATIC`, `BUTTON` push/check, `EDIT`, `LISTBOX`) are
//!   HWNDs without a kernel window: they live in the parent's client area,
//!   are painted by the kernel chrome painter after every parent `EndPaint`
//!   (and on state changes), hit-test the mouse, take keyboard focus and post
//!   `WM_COMMAND` notifications (`BN_CLICKED`, `EN_CHANGE`, `LBN_SELCHANGE`) to
//!   their parent. `SendMessageA/W` and `SetWindowTextA/W` route the standard
//!   `WM_SETTEXT`/`WM_GETTEXT`/`WM_ENABLE`/`WM_SHOWWINDOW`, `BM_*`, `EM_*` and
//!   `LB_*` messages to the control procedure.
//! - Menus (`CreateMenu`/`CreatePopupMenu`/`AppendMenuA/W`/`SetMenu`/
//!   `TrackPopupMenu`/`EnableMenuItem`/`CheckMenuItem`/`DestroyMenu`) draw a
//!   menu bar on the top row of the window surface and a drop-down on click;
//!   picking an item posts `WM_COMMAND` with the item id to the owner.
//! - `DialogBoxParamA/W` builds a modal dialog from an in-memory `RT_DIALOG`
//!   template (header + child items; coordinates are dialog units scaled by
//!   the 9x18 font cell), calls the dialog procedure, and runs a kernel-side
//!   message pump driven by the hidden `!dialog_pump` stub so the dialog
//!   procedure is re-entered from the syscall return frame until `EndDialog`.
//!   `MessageBoxA/W` uses the same pump with kernel-drawn OK/OKCANCEL/YESNO
//!   buttons and returns the pressed button id. Limits: one modal depth per
//!   task, nested submenus are not shown, `COMBOBOX` and `InsertMenuItem` are
//!   not implemented.
//! - `GetMessageA/W` translates kernel `WinEvent`s (mouse, key, close, resize)
//!   into `WM_*` messages and blocks with `hlt` until one is available;
//!   `TranslateMessage` turns `WM_KEYDOWN` into a queued `WM_CHAR`, and
//!   `DispatchMessageA/W` redirects the syscall return frame into the
//!   window's user-mode `WndProc` via a `add rsp, 0x28; ret` stub gadget.
//! - `gdi32` DCs draw directly into the window's shared pixel surface
//!   (0x00RRGGBB per pixel) or into an in-memory DC buffer for `BitBlt`.
//!   `TextOutA/W`/`DrawTextA/W` render with the kernel's 9x18 bitmap font.
//! - The W variants convert between UTF-16LE and UTF-8 (surrogate pairs
//!   included) through `api::rd_wide`/`wr_wide`/`cmp_wide`.
//!
//! The tables are cleared when the owning task exits (`cleanup_task`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::asm;

use crate::interrupts::InterruptFrame;
use crate::task::{self, IrqLock};
use crate::window;
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::{self, StubDef};

pub const USER32_ID_BASE: u32 = 2000;
pub const GDI32_ID_BASE: u32 = 3000;

pub mod uid {
    pub const REGISTER_CLASS_A: u32 = 2000;
    pub const REGISTER_CLASS_W: u32 = 2001;
    pub const CREATE_WINDOW_EX_A: u32 = 2002;
    pub const CREATE_WINDOW_EX_W: u32 = 2003;
    pub const SHOW_WINDOW: u32 = 2004;
    pub const UPDATE_WINDOW: u32 = 2005;
    pub const DESTROY_WINDOW: u32 = 2006;
    pub const DEF_WINDOW_PROC_A: u32 = 2007;
    pub const DEF_WINDOW_PROC_W: u32 = 2008;
    pub const GET_MESSAGE_A: u32 = 2009;
    pub const GET_MESSAGE_W: u32 = 2010;
    pub const PEEK_MESSAGE_A: u32 = 2011;
    pub const PEEK_MESSAGE_W: u32 = 2012;
    pub const TRANSLATE_MESSAGE: u32 = 2013;
    pub const DISPATCH_MESSAGE_A: u32 = 2014;
    pub const DISPATCH_MESSAGE_W: u32 = 2015;
    pub const POST_QUIT_MESSAGE: u32 = 2016;
    pub const POST_MESSAGE_A: u32 = 2017;
    pub const POST_MESSAGE_W: u32 = 2018;
    pub const SEND_MESSAGE_A: u32 = 2019;
    pub const SEND_MESSAGE_W: u32 = 2020;
    pub const MESSAGE_BOX_A: u32 = 2021;
    pub const MESSAGE_BOX_W: u32 = 2022;
    pub const SET_WINDOW_TEXT_A: u32 = 2023;
    pub const SET_WINDOW_TEXT_W: u32 = 2024;
    pub const INVALIDATE_RECT: u32 = 2025;
    pub const BEGIN_PAINT: u32 = 2026;
    pub const END_PAINT: u32 = 2027;
    pub const GET_CLIENT_RECT: u32 = 2028;
    pub const GET_WINDOW_RECT: u32 = 2029;
    pub const SET_FOCUS: u32 = 2030;
    pub const GET_SYSTEM_METRICS: u32 = 2031;
    pub const LOAD_CURSOR_A: u32 = 2032;
    pub const LOAD_ICON_A: u32 = 2033;
    // Extended / Unicode surface
    pub const REGISTER_CLASS_EX_A: u32 = 2034;
    pub const REGISTER_CLASS_EX_W: u32 = 2035;
    pub const GET_WINDOW_TEXT_A: u32 = 2036;
    pub const GET_WINDOW_TEXT_W: u32 = 2037;
    pub const GET_WINDOW_TEXT_LENGTH_A: u32 = 2038;
    pub const GET_WINDOW_TEXT_LENGTH_W: u32 = 2039;
    // Menus
    pub const CREATE_MENU: u32 = 2040;
    pub const CREATE_POPUP_MENU: u32 = 2041;
    pub const APPEND_MENU_A: u32 = 2042;
    pub const APPEND_MENU_W: u32 = 2043;
    pub const SET_MENU: u32 = 2044;
    pub const GET_MENU: u32 = 2045;
    pub const TRACK_POPUP_MENU: u32 = 2046;
    pub const DESTROY_MENU: u32 = 2047;
    pub const ENABLE_MENU_ITEM: u32 = 2048;
    pub const CHECK_MENU_ITEM: u32 = 2049;
    pub const GET_SUB_MENU: u32 = 2050;
    pub const GET_MENU_ITEM_COUNT: u32 = 2051;
    // Dialogs
    pub const DIALOG_BOX_PARAM_A: u32 = 2052;
    pub const DIALOG_BOX_PARAM_W: u32 = 2053;
    pub const END_DIALOG: u32 = 2054;
    pub const GET_DLG_ITEM: u32 = 2055;
    pub const SET_DLG_ITEM_TEXT_A: u32 = 2056;
    pub const SET_DLG_ITEM_TEXT_W: u32 = 2057;
    pub const GET_DLG_ITEM_TEXT_A: u32 = 2058;
    pub const GET_DLG_ITEM_TEXT_W: u32 = 2059;
    pub const IS_DLG_BUTTON_CHECKED: u32 = 2060;
    pub const CHECK_DLG_BUTTON: u32 = 2061;
    /// Internal: modal dialog / message-box message pump (reserved slot).
    pub const DIALOG_PUMP: u32 = 2999;
    /// Internal: CreateWindowEx message-return step (reserved slot).
    pub const CREATE_STEP: u32 = 2998;
    /// Internal: Scintilla direct-call entry point (reserved slot).
    pub const SCI_DIRECT: u32 = 2997;
}

pub mod gid {
    pub const GET_DC: u32 = 3000;
    pub const RELEASE_DC: u32 = 3001;
    pub const CREATE_COMPATIBLE_DC: u32 = 3002;
    pub const CREATE_SOLID_BRUSH: u32 = 3003;
    pub const SELECT_OBJECT: u32 = 3004;
    pub const DELETE_OBJECT: u32 = 3005;
    pub const FILL_RECT: u32 = 3006;
    pub const RECTANGLE: u32 = 3007;
    pub const TEXT_OUT_A: u32 = 3008;
    pub const DRAW_TEXT_A: u32 = 3009;
    pub const SET_TEXT_COLOR: u32 = 3010;
    pub const SET_BK_MODE: u32 = 3011;
    pub const SET_BK_COLOR: u32 = 3012;
    pub const BIT_BLT: u32 = 3013;
    pub const GET_STOCK_OBJECT: u32 = 3014;
    pub const DELETE_DC: u32 = 3015;
    pub const TEXT_OUT_W: u32 = 3016;
    pub const DRAW_TEXT_W: u32 = 3017;
}

pub const USER32_STUBS: &[StubDef] = &[
    StubDef { dll: "user32.dll", name: "RegisterClassA", id: uid::REGISTER_CLASS_A },
    StubDef { dll: "user32.dll", name: "RegisterClassW", id: uid::REGISTER_CLASS_W },
    StubDef { dll: "user32.dll", name: "CreateWindowExA", id: uid::CREATE_WINDOW_EX_A },
    StubDef { dll: "user32.dll", name: "CreateWindowExW", id: uid::CREATE_WINDOW_EX_W },
    StubDef { dll: "user32.dll", name: "ShowWindow", id: uid::SHOW_WINDOW },
    StubDef { dll: "user32.dll", name: "UpdateWindow", id: uid::UPDATE_WINDOW },
    StubDef { dll: "user32.dll", name: "DestroyWindow", id: uid::DESTROY_WINDOW },
    StubDef { dll: "user32.dll", name: "DefWindowProcA", id: uid::DEF_WINDOW_PROC_A },
    StubDef { dll: "user32.dll", name: "DefWindowProcW", id: uid::DEF_WINDOW_PROC_W },
    StubDef { dll: "user32.dll", name: "GetMessageA", id: uid::GET_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "GetMessageW", id: uid::GET_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "PeekMessageA", id: uid::PEEK_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "PeekMessageW", id: uid::PEEK_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "TranslateMessage", id: uid::TRANSLATE_MESSAGE },
    StubDef { dll: "user32.dll", name: "DispatchMessageA", id: uid::DISPATCH_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "DispatchMessageW", id: uid::DISPATCH_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "PostQuitMessage", id: uid::POST_QUIT_MESSAGE },
    StubDef { dll: "user32.dll", name: "PostMessageA", id: uid::POST_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "PostMessageW", id: uid::POST_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "SendMessageA", id: uid::SEND_MESSAGE_A },
    StubDef { dll: "user32.dll", name: "SendMessageW", id: uid::SEND_MESSAGE_W },
    StubDef { dll: "user32.dll", name: "MessageBoxA", id: uid::MESSAGE_BOX_A },
    StubDef { dll: "user32.dll", name: "MessageBoxW", id: uid::MESSAGE_BOX_W },
    StubDef { dll: "user32.dll", name: "SetWindowTextA", id: uid::SET_WINDOW_TEXT_A },
    StubDef { dll: "user32.dll", name: "SetWindowTextW", id: uid::SET_WINDOW_TEXT_W },
    StubDef { dll: "user32.dll", name: "InvalidateRect", id: uid::INVALIDATE_RECT },
    StubDef { dll: "user32.dll", name: "BeginPaint", id: uid::BEGIN_PAINT },
    StubDef { dll: "user32.dll", name: "EndPaint", id: uid::END_PAINT },
    StubDef { dll: "user32.dll", name: "GetClientRect", id: uid::GET_CLIENT_RECT },
    StubDef { dll: "user32.dll", name: "GetWindowRect", id: uid::GET_WINDOW_RECT },
    StubDef { dll: "user32.dll", name: "SetFocus", id: uid::SET_FOCUS },
    StubDef { dll: "user32.dll", name: "GetSystemMetrics", id: uid::GET_SYSTEM_METRICS },
    StubDef { dll: "user32.dll", name: "LoadCursorA", id: uid::LOAD_CURSOR_A },
    StubDef { dll: "user32.dll", name: "LoadIconA", id: uid::LOAD_ICON_A },
    StubDef { dll: "user32.dll", name: "RegisterClassExA", id: uid::REGISTER_CLASS_EX_A },
    StubDef { dll: "user32.dll", name: "RegisterClassExW", id: uid::REGISTER_CLASS_EX_W },
    StubDef { dll: "user32.dll", name: "GetWindowTextA", id: uid::GET_WINDOW_TEXT_A },
    StubDef { dll: "user32.dll", name: "GetWindowTextW", id: uid::GET_WINDOW_TEXT_W },
    StubDef { dll: "user32.dll", name: "GetWindowTextLengthA", id: uid::GET_WINDOW_TEXT_LENGTH_A },
    StubDef { dll: "user32.dll", name: "GetWindowTextLengthW", id: uid::GET_WINDOW_TEXT_LENGTH_W },
    StubDef { dll: "user32.dll", name: "CreateMenu", id: uid::CREATE_MENU },
    StubDef { dll: "user32.dll", name: "CreatePopupMenu", id: uid::CREATE_POPUP_MENU },
    StubDef { dll: "user32.dll", name: "AppendMenuA", id: uid::APPEND_MENU_A },
    StubDef { dll: "user32.dll", name: "AppendMenuW", id: uid::APPEND_MENU_W },
    StubDef { dll: "user32.dll", name: "SetMenu", id: uid::SET_MENU },
    StubDef { dll: "user32.dll", name: "GetMenu", id: uid::GET_MENU },
    StubDef { dll: "user32.dll", name: "TrackPopupMenu", id: uid::TRACK_POPUP_MENU },
    StubDef { dll: "user32.dll", name: "DestroyMenu", id: uid::DESTROY_MENU },
    StubDef { dll: "user32.dll", name: "EnableMenuItem", id: uid::ENABLE_MENU_ITEM },
    StubDef { dll: "user32.dll", name: "CheckMenuItem", id: uid::CHECK_MENU_ITEM },
    StubDef { dll: "user32.dll", name: "GetSubMenu", id: uid::GET_SUB_MENU },
    StubDef { dll: "user32.dll", name: "GetMenuItemCount", id: uid::GET_MENU_ITEM_COUNT },
    StubDef { dll: "user32.dll", name: "DialogBoxParamA", id: uid::DIALOG_BOX_PARAM_A },
    StubDef { dll: "user32.dll", name: "DialogBoxParamW", id: uid::DIALOG_BOX_PARAM_W },
    StubDef { dll: "user32.dll", name: "EndDialog", id: uid::END_DIALOG },
    StubDef { dll: "user32.dll", name: "GetDlgItem", id: uid::GET_DLG_ITEM },
    StubDef { dll: "user32.dll", name: "SetDlgItemTextA", id: uid::SET_DLG_ITEM_TEXT_A },
    StubDef { dll: "user32.dll", name: "SetDlgItemTextW", id: uid::SET_DLG_ITEM_TEXT_W },
    StubDef { dll: "user32.dll", name: "GetDlgItemTextA", id: uid::GET_DLG_ITEM_TEXT_A },
    StubDef { dll: "user32.dll", name: "GetDlgItemTextW", id: uid::GET_DLG_ITEM_TEXT_W },
    StubDef { dll: "user32.dll", name: "IsDlgButtonChecked", id: uid::IS_DLG_BUTTON_CHECKED },
    StubDef { dll: "user32.dll", name: "CheckDlgButton", id: uid::CHECK_DLG_BUTTON },
    // Internal: modal dialog / message-box pump trampoline (reserved slot).
    StubDef { dll: "user32.dll", name: "!dialog_pump", id: uid::DIALOG_PUMP },
    // Internal: Scintilla direct-call entry point (`_pScintillaFunc`).
    StubDef { dll: "user32.dll", name: "!sci_direct", id: uid::SCI_DIRECT },
    // Reserved slot holding the `add rsp, 0x28; ret` gadget (see stubs.rs).
    StubDef {
        dll: "user32.dll",
        name: "!dispatch_ret",
        id: stubs::id::DISPATCH_RET_GADGET,
    },
];

pub const GDI32_STUBS: &[StubDef] = &[
    StubDef { dll: "gdi32.dll", name: "GetDC", id: gid::GET_DC },
    StubDef { dll: "gdi32.dll", name: "ReleaseDC", id: gid::RELEASE_DC },
    StubDef { dll: "gdi32.dll", name: "CreateCompatibleDC", id: gid::CREATE_COMPATIBLE_DC },
    StubDef { dll: "gdi32.dll", name: "CreateSolidBrush", id: gid::CREATE_SOLID_BRUSH },
    StubDef { dll: "gdi32.dll", name: "SelectObject", id: gid::SELECT_OBJECT },
    StubDef { dll: "gdi32.dll", name: "DeleteObject", id: gid::DELETE_OBJECT },
    StubDef { dll: "gdi32.dll", name: "FillRect", id: gid::FILL_RECT },
    StubDef { dll: "gdi32.dll", name: "Rectangle", id: gid::RECTANGLE },
    StubDef { dll: "gdi32.dll", name: "TextOutA", id: gid::TEXT_OUT_A },
    StubDef { dll: "gdi32.dll", name: "DrawTextA", id: gid::DRAW_TEXT_A },
    StubDef { dll: "gdi32.dll", name: "TextOutW", id: gid::TEXT_OUT_W },
    StubDef { dll: "gdi32.dll", name: "DrawTextW", id: gid::DRAW_TEXT_W },
    StubDef { dll: "gdi32.dll", name: "SetTextColor", id: gid::SET_TEXT_COLOR },
    StubDef { dll: "gdi32.dll", name: "SetBkMode", id: gid::SET_BK_MODE },
    StubDef { dll: "gdi32.dll", name: "SetBkColor", id: gid::SET_BK_COLOR },
    StubDef { dll: "gdi32.dll", name: "BitBlt", id: gid::BIT_BLT },
    StubDef { dll: "gdi32.dll", name: "GetStockObject", id: gid::GET_STOCK_OBJECT },
    StubDef { dll: "gdi32.dll", name: "DeleteDC", id: gid::DELETE_DC },
];

const MAX_CLASSES: usize = 16;
const MAX_GUI_WINDOWS: usize = 48;
const MAX_DCS: usize = 16;
const MAX_BRUSHES: usize = 16;
const MAX_QUEUES: usize = 8;
const MAX_POSTED: usize = 64;
const MAX_MENUS: usize = 16;
const MAX_DIALOGS: usize = 4;
const MAX_CTRL_TEXT: usize = 128;
const MAX_LIST_ITEMS: usize = 32;

const HWND_BASE: u64 = 0x0001_0000;
const HDC_BASE: u64 = 0x0002_0000;
const HBRUSH_BASE: u64 = 0x0003_0000;
const HMENU_BASE: u64 = 0x0004_0000;
const STOCK_BASE: u64 = 0x0000_5000;
const STOCK_END: u64 = 0x0000_5100;

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;

#[allow(dead_code)]
const WM_NULL: u32 = 0x0000;
const WM_CREATE: u32 = 0x0001;
const WM_NCCREATE: u32 = 0x0081;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
#[allow(dead_code)]
const WM_SETFOCUS: u32 = 0x0007;
#[allow(dead_code)]
const WM_KILLFOCUS: u32 = 0x0008;
const WM_ENABLE: u32 = 0x000A;
const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_SHOWWINDOW: u32 = 0x0018;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_COMMAND: u32 = 0x0111;
const WM_INITDIALOG: u32 = 0x0110;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;

const BN_CLICKED: u32 = 0;
const EN_CHANGE: u32 = 0x0300;
const LBN_SELCHANGE: u32 = 1;

const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const BM_GETSTATE: u32 = 0x00F2;
const BM_SETSTATE: u32 = 0x00F3;
const BM_CLICK: u32 = 0x00F5;
const EM_GETSEL: u32 = 0x00B0;
const EM_SETSEL: u32 = 0x00B1;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_GETLINE: u32 = 0x00C4;
const EM_LIMITTEXT: u32 = 0x00C5;
const EM_SETREADONLY: u32 = 0x00CF;
const LB_ADDSTRING: u32 = 0x0180;
const LB_INSERTSTRING: u32 = 0x0181;
const LB_DELETESTRING: u32 = 0x0182;
const LB_RESETCONTENT: u32 = 0x0184;
const LB_SETCURSEL: u32 = 0x0186;
const LB_GETCURSEL: u32 = 0x0188;
const LB_GETTEXT: u32 = 0x0189;
const LB_GETTEXTLEN: u32 = 0x018A;
const LB_GETCOUNT: u32 = 0x018B;
const LB_FINDSTRING: u32 = 0x018F;
const LB_SETTOPINDEX: u32 = 0x0197;
const LB_GETTOPINDEX: u32 = 0x018E;
const LB_ERR: i64 = -1;

const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_DISABLED: u32 = 0x0800_0000;
#[allow(dead_code)]
const WS_BORDER: u32 = 0x0080_0000;
#[allow(dead_code)]
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const BS_TYPEMASK: u32 = 0x0000_000F;
#[allow(dead_code)]
const BS_PUSHBUTTON: u32 = 0;
#[allow(dead_code)]
const BS_DEFPUSHBUTTON: u32 = 1;
const BS_CHECKBOX: u32 = 2;
const BS_AUTOCHECKBOX: u32 = 3;
const BS_AUTORADIOBUTTON: u32 = 9;
const ES_MULTILINE: u32 = 0x0004;
const ES_READONLY: u32 = 0x0800;

const MF_POPUP: u32 = 0x0010;
const MF_CHECKED: u32 = 0x0008;
const MF_ENABLED: u32 = 0x0000;
const MF_GRAYED: u32 = 0x0001;
const MF_DISABLED: u32 = 0x0002;
const MF_BYPOSITION: u32 = 0x0400;
const MF_SEPARATOR: u32 = 0x0800;

const MB_TYPEMASK: u32 = 0x0000_000F;
#[allow(dead_code)]
const MB_OK: u32 = 0;
const MB_OKCANCEL: u32 = 1;
const MB_YESNOCANCEL: u32 = 3;
const MB_YESNO: u32 = 4;
const IDCANCEL: u64 = 2;
const IDYES: u64 = 6;
const IDNO: u64 = 7;
const IDOK: u64 = 1;

const MK_LBUTTON: u64 = 0x0001;
const SIZE_MAXIMIZED: u64 = 2;

const TRANSPARENT: u32 = 1;
const OPAQUE: u32 = 2;

const SW_HIDE: u64 = 0;
#[allow(dead_code)]
const SW_SHOW: u64 = 5;
const DUMMY_CURSOR: u64 = 0x0000_0000_0000_6001;
const DUMMY_ICON: u64 = 0x0000_0000_0000_6002;

const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;

const GLYPH_W: i32 = crate::font::GLYPH_WIDTH as i32;
const GLYPH_H: i32 = crate::font::GLYPH_HEIGHT as i32;

// Control palette (0x00RRGGBB surface pixels).
const C_FACE: u32 = 0xD4D0C8;
const C_FACE_DOWN: u32 = 0xB4B0A8;
const C_LIGHT: u32 = 0xFFFFFF;
const C_SHADOW: u32 = 0x606870;
const C_BORDER: u32 = 0x303840;
const C_TEXT: u32 = 0x101418;
const C_DISABLED: u32 = 0x808488;
const C_EDIT_BG: u32 = 0xFFFFFF;
const C_EDIT_OFF: u32 = 0xE0E0DC;
const C_SEL_BG: u32 = 0x3A6EA5;
const C_SEL_FG: u32 = 0xFFFFFF;
const C_MENU_BG: u32 = 0xE8E6E0;

const MENU_BAR_H: i32 = GLYPH_H + 2;
const MENU_ITEM_H: i32 = GLYPH_H + 2;
const MENU_SEP_H: i32 = 8;

struct ClassDef {
    owner: u32,
    atom: u64,
    name: String,
    wndproc: u64,
    bg_brush: u64,
    #[allow(dead_code)]
    cursor: u64,
    #[allow(dead_code)]
    icon: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WKind {
    Top,
    Static,
    Button,
    Edit,
    ListBox,
    Dialog,
    MsgBox,
    /// Application-defined child window class: backed by a kernel window so it
    /// owns a pixel surface and its own WndProc.
    CustomChild,
    /// Scintilla editor control (kernel-implemented, see `crate::win32::sci`).
    SciChild,
    /// Recognised standard control the kernel does not draw itself (tab
    /// control, tooltips, status bar, list view, ...).
    Blank,
}

impl WKind {
    fn is_control(self) -> bool {
        matches!(
            self,
            WKind::Static | WKind::Button | WKind::Edit | WKind::ListBox | WKind::Blank
        )
    }
    fn is_top(self) -> bool {
        matches!(self, WKind::Top | WKind::Dialog | WKind::MsgBox)
    }
}

struct W32Window {
    hwnd: u64,
    owner: u32,
    wid: u32,
    wndproc: u64,
    kind: WKind,
    parent: u64,
    id: u32,
    style: u32,
    text: String,
    list: Vec<String>,
    sel: i32,
    checked: bool,
    pressed: bool,
    enabled: bool,
    rect: (i32, i32, i32, i32),
    visible: bool,
    destroyed: bool,
    paint_pending: bool,
    erase_pending: bool,
    focus_child: u64,
    menu: u64,
    menu_open: i32,
    menu_hover: i32,
    track_popup: Option<(u64, i32, i32)>,
}

#[derive(Clone)]
struct MenuItem {
    id: u32,
    text: String,
    submenu: u64,
    enabled: bool,
    checked: bool,
    sep: bool,
}

struct MenuObj {
    handle: u64,
    owner: u32,
    #[allow(dead_code)]
    popup: bool,
    items: Vec<MenuItem>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DlgKind {
    Dialog,
    MsgBox,
}

struct DialogState {
    owner: u32,
    hwnd: u64,
    dlgproc: u64,
    kind: DlgKind,
    result: i32,
    ended: bool,
}

#[derive(Clone, Copy)]
struct MsgData {
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
    time: u32,
    x: i32,
    y: i32,
}

struct PostedMsg {
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
    time: u32,
    x: i32,
    y: i32,
}

struct TaskQueue {
    owner: u32,
    posted: Vec<PostedMsg>,
    peeked: Option<MsgData>,
    quit: bool,
    quit_code: i32,
}

impl TaskQueue {
    fn new(owner: u32) -> Self {
        Self {
            owner,
            posted: Vec::new(),
            peeked: None,
            quit: false,
            quit_code: 0,
        }
    }
}

struct DcState {
    hdc: u64,
    owner: u32,
    #[allow(dead_code)]
    hwnd: u64,
    wid: u32,
    memory: bool,
    w: i32,
    h: i32,
    buf: Vec<u32>,
    brush: u64,
    text_color: u32,
    bk_color: u32,
    bk_mode: u32,
}

struct BrushObj {
    handle: u64,
    owner: u32,
    color: u32,
}

struct Gui {
    next_hwnd: u64,
    next_hdc: u64,
    next_brush: u64,
    next_atom: u64,
    next_menu: u64,
    classes: Vec<ClassDef>,
    windows: Vec<W32Window>,
    queues: Vec<TaskQueue>,
    dcs: Vec<DcState>,
    brushes: Vec<BrushObj>,
    menus: Vec<MenuObj>,
    dialogs: Vec<DialogState>,
    repaints: Vec<u64>,
}

impl Gui {
    const fn new() -> Self {
        Self {
            next_hwnd: 1,
            next_hdc: 1,
            next_brush: 1,
            next_atom: 1,
            next_menu: 1,
            classes: Vec::new(),
            windows: Vec::new(),
            queues: Vec::new(),
            dcs: Vec::new(),
            brushes: Vec::new(),
            menus: Vec::new(),
            dialogs: Vec::new(),
            repaints: Vec::new(),
        }
    }

    fn ensure_queue(&mut self, owner: u32) -> usize {
        if let Some(i) = self.queues.iter().position(|q| q.owner == owner) {
            return i;
        }
        if self.queues.len() >= MAX_QUEUES {
            self.queues.remove(0);
        }
        self.queues.push(TaskQueue::new(owner));
        self.queues.len() - 1
    }

    fn push_posted(&mut self, owner: u32, m: PostedMsg) {
        let qi = self.ensure_queue(owner);
        let q = &mut self.queues[qi];
        if q.posted.len() >= MAX_POSTED {
            q.posted.remove(0);
        }
        q.posted.push(m);
    }
}

static GUI: IrqLock<Gui> = IrqLock::new(Gui::new());

fn now_ms() -> u32 {
    (crate::interrupts::ticks() * 10) as u32
}

fn set_err(code: u32) {
    api::set_last_error(code);
}

fn truncate_title(s: &str) -> String {
    if s.len() <= window::MAX_TITLE_LEN {
        return String::from(s);
    }
    let mut end = window::MAX_TITLE_LEN;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}

fn ansi_string(addr: u64) -> Option<String> {
    if addr == 0 {
        return Some(String::new());
    }
    let raw = api::rd_cstr(addr, 1024)?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

fn wide_or_ansi(addr: u64, wide: bool) -> Option<String> {
    if wide {
        if addr == 0 {
            return Some(String::new());
        }
        api::rd_wide(addr, 512)
    } else {
        ansi_string(addr)
    }
}

fn le64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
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

fn colorref_to_pixel(c: u32) -> u32 {
    let r = c & 0xFF;
    let g = (c >> 8) & 0xFF;
    let b = (c >> 16) & 0xFF;
    (r << 16) | (g << 8) | b
}

fn pixel_to_colorref(p: u32) -> u32 {
    let r = (p >> 16) & 0xFF;
    let g = (p >> 8) & 0xFF;
    let b = p & 0xFF;
    (b << 16) | (g << 8) | r
}

fn blend(dst: u32, src: u32, a: u32) -> u32 {
    let inv = 255 - a;
    let r = (((src >> 16) & 0xFF) * a + ((dst >> 16) & 0xFF) * inv) / 255;
    let g = (((src >> 8) & 0xFF) * a + ((dst >> 8) & 0xFF) * inv) / 255;
    let b = ((src & 0xFF) * a + (dst & 0xFF) * inv) / 255;
    (r << 16) | (g << 8) | b
}

// --- window / class lookup ---------------------------------------------------

fn window_index(g: &Gui, hwnd: u64, owner: u32) -> Option<usize> {
    g.windows.iter().position(|w| w.hwnd == hwnd && w.owner == owner)
}

fn class_lookup(g: &Gui, owner: u32, class_arg: u64, wide: bool) -> Option<(String, u64, u64)> {
    if class_arg == 0 {
        return None;
    }
    if class_arg < 0x10000 {
        let c = g.classes.iter().find(|c| c.owner == owner && c.atom == class_arg)?;
        return Some((c.name.clone(), c.wndproc, c.bg_brush));
    }
    let name = if wide {
        api::rd_wide(class_arg, 128)?
    } else {
        ansi_string(class_arg)?
    };
    let c = g
        .classes
        .iter()
        .find(|c| c.owner == owner && c.name.eq_ignore_ascii_case(&name))?;
    Some((c.name.clone(), c.wndproc, c.bg_brush))
}

fn wndproc_of(g: &Gui, hwnd: u64, owner: u32) -> Option<u64> {
    let i = window_index(g, hwnd, owner)?;
    Some(g.windows[i].wndproc)
}

// --- message translation -----------------------------------------------------

fn pack_xy(x: i32, y: i32) -> u64 {
    let lo = (x as u32) & 0xFFFF;
    let hi = (y as u32) & 0xFFFF;
    ((hi as u64) << 16) | (lo as u64)
}

fn translate_event(ev: window::WinEvent, hwnd: u64, time: u32) -> Option<MsgData> {
    let mut m = MsgData {
        hwnd,
        msg: 0,
        wparam: 0,
        lparam: 0,
        time,
        x: ev.x,
        y: ev.y,
    };
    match ev.kind {
        window::EV_MOUSE_MOVE => {
            m.msg = WM_MOUSEMOVE;
            m.wparam = if ev.buttons & window::BTN_LEFT != 0 { MK_LBUTTON } else { 0 };
            m.lparam = pack_xy(ev.x, ev.y);
        }
        window::EV_MOUSE_DOWN => {
            m.msg = WM_LBUTTONDOWN;
            m.wparam = MK_LBUTTON;
            m.lparam = pack_xy(ev.x, ev.y);
        }
        window::EV_MOUSE_UP => {
            m.msg = WM_LBUTTONUP;
            m.wparam = 0;
            m.lparam = pack_xy(ev.x, ev.y);
        }
        window::EV_KEY_DOWN => {
            m.msg = WM_KEYDOWN;
            m.wparam = ev.key as u64;
            m.lparam = 1;
        }
        window::EV_KEY_UP => {
            m.msg = WM_KEYUP;
            m.wparam = ev.key as u64;
            m.lparam = 1;
        }
        window::EV_CLOSE => {
            m.msg = WM_CLOSE;
        }
        window::EV_RESIZE => {
            m.msg = WM_SIZE;
            m.wparam = if ev.key != 0 { SIZE_MAXIMIZED } else { 0 };
            let w = (ev.x as u32) & 0xFFFF;
            let h = (ev.y as u32) & 0xFFFF;
            m.lparam = ((h as u64) << 16) | (w as u64);
        }
        _ => return None,
    }
    Some(m)
}

enum Step {
    Msg(MsgData),
    Consumed,
    None,
}

/// Pulls the next available message for `pid` from the posted queue, the window
/// event queues or the pending-paint flags. Mouse/keyboard events are routed
/// through menus and child controls before becoming messages.
fn next_message(pid: u32, hwnd_filter: u64) -> Option<MsgData> {
    loop {
        let (step, repaint) = GUI.with(|g| next_message_step(g, pid, hwnd_filter));
        if let Some(h) = repaint {
            paint_chrome(pid, h, true);
        }
        match step {
            Step::Msg(m) => return Some(m),
            Step::Consumed => continue,
            Step::None => return None,
        }
    }
}

fn next_message_step(g: &mut Gui, pid: u32, hwnd_filter: u64) -> (Step, Option<u64>) {
    if let Some(qi) = g.queues.iter().position(|q| q.owner == pid) {
        if g.queues[qi].quit {
            g.queues[qi].quit = false;
            let code = g.queues[qi].quit_code;
            return (
                Step::Msg(MsgData {
                    hwnd: 0,
                    msg: WM_QUIT,
                    wparam: code as u32 as u64,
                    lparam: 0,
                    time: now_ms(),
                    x: 0,
                    y: 0,
                }),
                None,
            );
        }
        let pos = g.queues[qi].posted.iter().position(|m| {
            m.msg == WM_QUIT || hwnd_filter == 0 || m.hwnd == hwnd_filter
        });
        if let Some(pos) = pos {
            let m = g.queues[qi].posted.remove(pos);
            return (
                Step::Msg(MsgData {
                    hwnd: m.hwnd,
                    msg: m.msg,
                    wparam: m.wparam,
                    lparam: m.lparam,
                    time: m.time,
                    x: m.x,
                    y: m.y,
                }),
                None,
            );
        }
    }
    if let Some((thwnd, tid)) = crate::win32::extras::take_due_timer(pid, now_ms()) {
        return (
            Step::Msg(MsgData {
                hwnd: thwnd,
                msg: 0x0113,
                wparam: tid as u64,
                lparam: 0,
                time: now_ms(),
                x: 0,
                y: 0,
            }),
            None,
        );
    }
    let count = g.windows.len();
    for wi in 0..count {
        if g.windows[wi].owner != pid || g.windows[wi].destroyed || g.windows[wi].wid == 0 {
            continue;
        }
        if hwnd_filter != 0 && g.windows[wi].hwnd != hwnd_filter {
            continue;
        }
        let hwnd = g.windows[wi].hwnd;
        let wid = g.windows[wi].wid;
        let evs = window::pop_events(wid, pid, 1);
        let mut repaint = None;
        if let Some(ev) = evs.first().copied() {
            if ev.kind != window::EV_NONE {
                if ev.kind == window::EV_RESIZE {
                    g.windows[wi].paint_pending = true;
                    g.windows[wi].erase_pending = true;
                }
                let (step, rp) = route_event(g, pid, wi, ev);
                if rp {
                    repaint = Some(hwnd);
                }
                if !matches!(step, Step::None) {
                    return (step, repaint);
                }
            }
        }
        if g.windows[wi].paint_pending {
            g.windows[wi].paint_pending = false;
            return (
                Step::Msg(MsgData {
                    hwnd,
                    msg: WM_PAINT,
                    wparam: 0,
                    lparam: 0,
                    time: now_ms(),
                    x: 0,
                    y: 0,
                }),
                repaint,
            );
        }
        if repaint.is_some() {
            return (Step::Consumed, repaint);
        }
    }
    (Step::None, None)
}

fn write_msg(ptr: u64, m: &MsgData) -> bool {
    if ptr == 0 {
        return false;
    }
    let mut raw = [0u8; 48];
    raw[0..8].copy_from_slice(&m.hwnd.to_le_bytes());
    raw[8..12].copy_from_slice(&m.msg.to_le_bytes());
    raw[16..24].copy_from_slice(&m.wparam.to_le_bytes());
    raw[24..32].copy_from_slice(&m.lparam.to_le_bytes());
    raw[32..36].copy_from_slice(&m.time.to_le_bytes());
    raw[36..40].copy_from_slice(&m.x.to_le_bytes());
    raw[40..44].copy_from_slice(&m.y.to_le_bytes());
    api::wr_bytes(ptr, &raw)
}

fn read_msg(ptr: u64) -> Option<MsgData> {
    let mut raw = [0u8; 48];
    if !api::rd_bytes(ptr, &mut raw) {
        return None;
    }
    Some(MsgData {
        hwnd: le64(&raw, 0),
        msg: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        wparam: le64(&raw, 16),
        lparam: le64(&raw, 24),
        time: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
        x: i32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        y: i32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
    })
}

fn take_peeked(pid: u32) -> Option<MsgData> {
    GUI.with(|g| {
        let qi = g.queues.iter().position(|q| q.owner == pid)?;
        g.queues[qi].peeked.take()
    })
}

fn put_peeked(pid: u32, m: MsgData) {
    GUI.with(|g| {
        let qi = g.ensure_queue(pid);
        g.queues[qi].peeked = Some(m);
    });
}

/// Blocking (or non-blocking) message retrieval. Returns `(message, is_quit)`.
fn fetch_message(lpmsg: u64, hwnd_filter: u64, blocking: bool) -> Option<(MsgData, bool)> {
    let pid = task::current_id();
    if pid == 0 {
        return None;
    }
    loop {
        let msg = take_peeked(pid).or_else(|| next_message(pid, hwnd_filter));
        if let Some(m) = msg {
            let is_quit = m.msg == WM_QUIT;
            if write_msg(lpmsg, &m) {
                return Some((m, is_quit));
            }
            return None;
        }
        if !blocking {
            return None;
        }
        unsafe {
            asm!("sti; hlt; cli", options(nomem, nostack));
        }
    }
}

fn peek_message(lpmsg: u64, hwnd_filter: u64, remove: bool) -> bool {
    let pid = task::current_id();
    if pid == 0 || lpmsg == 0 {
        return false;
    }
    let found = if let Some(m) = take_peeked(pid) {
        Some(m)
    } else {
        next_message(pid, hwnd_filter)
    };
    let Some(m) = found else {
        return false;
    };
    if !remove {
        put_peeked(pid, m);
    }
    write_msg(lpmsg, &m)
}

// --- window procedure dispatch ----------------------------------------------

/// Redirects the syscall's user return frame into `wndproc(hwnd, msg, wparam,
/// lparam)`; the window procedure returns through the `add rsp, 0x28; ret`
/// gadget in the stub page, which lands back on the caller's return address.
fn redirect_to_wndproc(
    frame: &mut InterruptFrame,
    wndproc: u64,
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
) -> bool {
    if wndproc == 0 {
        return false;
    }
    let new_rsp = frame.rsp.wrapping_sub(0x30);
    if !api::wr_u64(new_rsp, stubs::DISPATCH_RET_GADGET) {
        return false;
    }
    frame.rsp = new_rsp;
    frame.rip = wndproc;
    frame.rcx = hwnd;
    frame.rdx = msg as u64;
    frame.r8 = wparam;
    frame.r9 = lparam;
    frame.rax = 0;
    true
}

// --- synchronous WM_NCCREATE / WM_CREATE delivery ----------------------------
//
// `CreateWindowEx` sends WM_NCCREATE and WM_CREATE to the new window's procedure
// before it returns. Applications build their child windows inside WM_CREATE
// (Notepad++ creates its Scintilla views and toolbars there), so the call has to
// be delivered synchronously: the kernel redirects the syscall's return frame
// into the window procedure and regains control through `CREATE_RET_TRAMPOLINE`
// once the procedure returns.

/// User VA of the CREATESTRUCT scratch blocks (one page per nesting depth).
const CS_SCRATCH_BASE: u64 = 0x0000_0000_6E81_0000;
const CS_SCRATCH_STRIDE: u64 = 0x1000;

#[derive(Clone, Copy)]
struct CreateSend {
    pid: u32,
    hwnd: u64,
    wndproc: u64,
    rsp0: u64,
    cs_va: u64,
    stage: u8,
}

static CREATE_SEND: IrqLock<Vec<CreateSend>> = IrqLock::new(Vec::new());

fn ensure_cs_scratch(va: u64) -> bool {
    let mapped = task::with_current_space(|sp| sp.translate(va).is_some()).unwrap_or(false);
    if mapped {
        return true;
    }
    task::mmap_current(va, CS_SCRATCH_STRIDE, task::PROT_WRITE) == va
}

/// Redirects the interrupt frame into `wndproc` for a create-time message; the
/// procedure returns into the create trampoline.
fn redirect_to_wndproc_tramp(
    frame: &mut InterruptFrame,
    rsp0: u64,
    wndproc: u64,
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
) -> bool {
    let tramp = stubs::create_ret_trampoline();
    if wndproc == 0 || tramp == 0 {
        return false;
    }
    let new_rsp = rsp0.wrapping_sub(0x30);
    if !api::wr_u64(new_rsp, tramp) {
        return false;
    }
    frame.rsp = new_rsp;
    frame.rip = wndproc;
    frame.rcx = hwnd;
    frame.rdx = msg as u64;
    frame.r8 = wparam;
    frame.r9 = lparam;
    frame.rax = 0;
    true
}

/// Returns from CreateWindowEx with `value` in `rax`.
fn finish_create(frame: &mut InterruptFrame, rsp0: u64, value: u64) {
    let mut b = [0u8; 8];
    let caller_ret = if api::rd_bytes(rsp0, &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    };
    frame.rip = caller_ret;
    frame.rsp = rsp0.wrapping_add(8);
    frame.rax = value;
}

/// Starts the WM_NCCREATE / WM_CREATE delivery for a freshly created window.
/// `cs` holds the raw field values: lpCreateParams, hInstance, hMenu,
/// hwndParent, x, y, cx, cy, style, lpszName, lpszClass, dwExStyle.
fn begin_create_send(
    frame: &mut InterruptFrame,
    pid: u32,
    hwnd: u64,
    wndproc: u64,
    cs: [u64; 12],
) -> bool {
    if wndproc == 0 {
        return false;
    }
    let depth = CREATE_SEND.with(|v| {
        let d = v.iter().filter(|s| s.pid == pid).count();
        if d >= 8 {
            return None;
        }
        Some(d)
    });
    let Some(depth) = depth else {
        return false;
    };
    let cs_va = CS_SCRATCH_BASE + (depth as u64) * CS_SCRATCH_STRIDE;
    if !ensure_cs_scratch(cs_va) {
        return false;
    }
    // CREATESTRUCTW on x64: lpCreateParams, hInstance, hMenu, hwndParent, cy, cx,
    // y, x, style, lpszName, lpszClass, dwExStyle.
    let words: [u64; 10] = [
        cs[0],
        cs[1],
        cs[2],
        cs[3],
        (cs[7] & 0xFFFF_FFFF) << 32 | (cs[6] & 0xFFFF_FFFF),
        (cs[5] & 0xFFFF_FFFF) << 32 | (cs[4] & 0xFFFF_FFFF),
        cs[8],
        cs[9],
        cs[10],
        cs[11],
    ];
    for (i, w) in words.iter().enumerate() {
        if !api::wr_u64(cs_va + (i * 8) as u64, *w) {
            return false;
        }
    }
    let rsp0 = frame.rsp;
    CREATE_SEND.with(|v| {
        v.push(CreateSend {
            pid,
            hwnd,
            wndproc,
            rsp0,
            cs_va,
            stage: 0,
        })
    });
    redirect_to_wndproc_tramp(frame, rsp0, wndproc, hwnd, WM_NCCREATE, 0, cs_va)
}

fn destroy_window_internal(pid: u32, hwnd: u64) -> bool {
    let found = GUI.with(|g| {
        let i = window_index(g, hwnd, pid)?;
        if g.windows[i].destroyed {
            return None;
        }
        g.windows[i].destroyed = true;
        g.windows[i].visible = false;
        g.windows[i].paint_pending = false;
        let wid = g.windows[i].wid;
        let kind = g.windows[i].kind;
        let is_top = kind.is_top();
        let mut extra_wids: Vec<u32> = Vec::new();
        if is_top || kind == WKind::CustomChild || kind == WKind::SciChild {
            // Destroy child controls along with their parent.
            for w in g.windows.iter_mut() {
                if w.parent == hwnd && !w.destroyed {
                    w.destroyed = true;
                    w.visible = false;
                    if w.wid != 0 {
                        extra_wids.push(w.wid);
                    }
                }
            }
        }
        if is_top || kind == WKind::CustomChild || kind == WKind::SciChild {
            g.push_posted(
                pid,
                PostedMsg {
                    hwnd,
                    msg: WM_DESTROY,
                    wparam: 0,
                    lparam: 0,
                    time: now_ms(),
                    x: 0,
                    y: 0,
                },
            );
        }
        let parent = g.windows[i].parent;
        g.repaints.push(if parent != 0 { parent } else { hwnd });
        Some((wid, extra_wids))
    });
    match found {
        Some((wid, extra_wids)) => {
            if wid != 0 {
                let _ = window::close_owned(wid as u64, pid);
            }
            for ew in extra_wids {
                let _ = window::close_owned(ew as u64, pid);
            }
            true
        }
        None => false,
    }
}

// --- task cleanup -------------------------------------------------------------

/// Drops every class, window, queue, DC, brush, menu and dialog owned by `pid`.
pub fn cleanup_task(pid: u32) {
    if pid == 0 {
        return;
    }
    CREATE_SEND.with(|v| v.retain(|s| s.pid != pid));
    crate::win32::sci::destroy_owner(pid);
    GUI.with(|g| {
        g.classes.retain(|c| c.owner != pid);
        g.windows.retain(|w| w.owner != pid);
        g.queues.retain(|q| q.owner != pid);
        g.dcs.retain(|d| d.owner != pid);
        g.brushes.retain(|b| b.owner != pid);
        g.menus.retain(|m| m.owner != pid);
        g.dialogs.retain(|d| d.owner != pid);
        g.repaints.clear();
    });
}

// --- controls / menus / dialogs / painting ------------------------------------

fn truncate_ctrl(s: &str, max: usize) -> String {
    if s.len() <= max {
        return String::from(s);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}

fn is_descendant(g: &Gui, hwnd: u64, parent: u64) -> bool {
    g.windows
        .iter()
        .any(|w| w.hwnd == hwnd && w.parent == parent && !w.destroyed)
}

fn child_hwnd_at(g: &Gui, parent: u64, x: i32, y: i32) -> Option<u64> {
    g.windows
        .iter()
        .rev()
        .find(|w| {
            w.parent == parent
                && !w.destroyed
                && w.visible
                && w.kind.is_control()
                && {
                    let (cx, cy, cw, ch) = w.rect;
                    x >= cx && x < cx + cw && y >= cy && y < cy + ch
                }
        })
        .map(|w| w.hwnd)
}

fn find_child(g: &Gui, pid: u32, parent: u64, id: u32) -> Option<usize> {
    g.windows
        .iter()
        .position(|w| w.owner == pid && w.parent == parent && !w.destroyed && w.id == id)
}

fn post_command(g: &mut Gui, owner: u32, parent: u64, id: u32, code: u32, child: u64) {
    if parent == 0 {
        return;
    }
    g.push_posted(
        owner,
        PostedMsg {
            hwnd: parent,
            msg: WM_COMMAND,
            wparam: ((code as u64) << 16) | (id as u64),
            lparam: child,
            time: now_ms(),
            x: 0,
            y: 0,
        },
    );
}

fn post_id_command(g: &mut Gui, owner: u32, hwnd: u64, id: u32) {
    g.push_posted(
        owner,
        PostedMsg {
            hwnd,
            msg: WM_COMMAND,
            wparam: id as u64,
            lparam: 0,
            time: now_ms(),
            x: 0,
            y: 0,
        },
    );
}

fn write_text_to(addr: u64, max: u64, text: &str, wide: bool) -> u64 {
    if addr == 0 {
        return 0;
    }
    if wide {
        let cap = if max == u64::MAX {
            api::wide_units(text) + 1
        } else {
            max as usize
        };
        let units = api::wide_units(text);
        let s: String = if units + 1 > cap {
            text.chars().take(cap.saturating_sub(1)).collect()
        } else {
            String::from(text)
        };
        if api::wr_wide(addr, cap, &s) {
            api::wide_units(&s) as u64
        } else {
            0
        }
    } else {
        let cap = if max == u64::MAX {
            text.len() + 1
        } else {
            max as usize
        };
        if api::wr_cstr(addr, cap, text) {
            text.len().min(cap.saturating_sub(1)) as u64
        } else {
            0
        }
    }
}

/// User address of the Scintilla direct-call stub (`SCI_GETDIRECTFUNCTION`).
fn sci_direct_address() -> u64 {
    || -> Option<u64> {
        let idx = USER32_STUBS.iter().position(|s| s.id == uid::SCI_DIRECT)?;
        Some(
            stubs::USER32_STUB_BASE
                + (idx / stubs::STUB_SLOTS_PER_PAGE) as u64 * 0x1000
                + (idx % stubs::STUB_SLOTS_PER_PAGE) as u64 * stubs::STUB_SLOT as u64,
        )
    }()
    .unwrap_or(0)
}

/// True when `hwnd` is the kernel-implemented Scintilla editor control.
fn is_sci_window(g: &Gui, hwnd: u64, pid: u32) -> bool {
    window_index(g, hwnd, pid)
        .map(|i| g.windows[i].kind == WKind::SciChild)
        .unwrap_or(false)
}

/// Window procedure of the Scintilla editor control (kernel side).
fn sci_window_proc(pid: u32, hwnd: u64, msg: u32, wparam: u64, lparam: u64, wide: bool) -> u64 {
    match msg {
        WM_CHAR => {
            crate::win32::sci::type_char(hwnd, wparam as u32);
            GUI.with(|g| {
                if let Some(i) = window_index(g, hwnd, pid) {
                    let parent = g.windows[i].parent;
                    g.repaints.push(parent);
                }
            });
            0
        }
        WM_SETTEXT => match wide_or_ansi(lparam, wide) {
            Some(t) => {
                let bytes = t.into_bytes();
                let mut z = bytes.clone();
                z.push(0);
                // SCI_SETTEXT expects a NUL-terminated buffer in user memory; the
                // wide/ansi string we just read is already in hand, so feed the
                // document directly through the message interface.
                let _ = z;
                crate::win32::sci::handle(pid, hwnd, crate::win32::sci::SCI_SETTEXT, 0, lparam, 0);
                1
            }
            None => 0,
        },
        WM_GETTEXT | WM_GETTEXTLENGTH => {
            crate::win32::sci::handle(pid, hwnd, crate::win32::sci::SCI_GETTEXT, wparam, lparam, 0)
                .unwrap_or(0)
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as u16 as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
            let rect = GUI.with(|g| window_index(g, hwnd, pid).map(|i| g.windows[i].rect));
            if let Some((rx, ry, _rw, _rh)) = rect {
                let line = ((y - ry - 2) / (GLYPH_H + 2)).max(0) as usize;
                let col = ((x - rx - 2) / GLYPH_W).max(0) as usize;
                let ls = crate::win32::sci::handle(
                    pid,
                    hwnd,
                    crate::win32::sci::SCI_POSITIONFROMLINE,
                    line as u64,
                    0,
                    0,
                )
                .unwrap_or(0) as usize;
                let _ = crate::win32::sci::handle(
                    pid,
                    hwnd,
                    crate::win32::sci::SCI_SETSEL,
                    (ls + col) as u64,
                    (ls + col) as u64,
                    0,
                );
            }
            0
        }
        _ => {
            if msg >= 0x0400 {
                crate::win32::sci::handle(pid, hwnd, msg, wparam, lparam, sci_direct_address())
                    .unwrap_or(0)
            } else {
                0
            }
        }
    }
}

/// Built-in handling of the common window messages for top-level windows,
/// dialogs and message boxes. Returns `Some(value)` when the message is
/// consumed without calling a user window procedure.
fn builtin_proc(pid: u32, hwnd: u64, msg: u32, wparam: u64, lparam: u64, wide: bool) -> Option<u64> {
    let wid = GUI.with(|g| window_index(g, hwnd, pid).map(|i| g.windows[i].wid))?;
    match msg {
        WM_SETTEXT => {
            let text = widestr(lparam, wide)?;
            let title = truncate_title(&text);
            Some(if window::set_title(wid as u64, pid, &title) { 1 } else { 0 })
        }
        WM_GETTEXT => {
            let title = window::info(wid).map(|i| i.title).unwrap_or_default();
            Some(write_text_to(lparam, wparam, &title, wide))
        }
        WM_GETTEXTLENGTH => {
            let title = window::info(wid).map(|i| i.title).unwrap_or_default();
            Some(if wide {
                api::wide_units(&title) as u64
            } else {
                title.len() as u64
            })
        }
        WM_ENABLE | WM_SHOWWINDOW => Some(0),
        // DefWindowProc accepts the non-client creation step.
        WM_NCCREATE => Some(1),
        _ => None,
    }
}

/// Runs the window procedure of a child control in kernel mode.
fn control_proc(g: &mut Gui, pid: u32, hwnd: u64, msg: u32, wparam: u64, lparam: u64, wide: bool) -> u64 {
    let Some(i) = window_index(g, hwnd, pid) else {
        return 0;
    };
    if !g.windows[i].kind.is_control() {
        return 0;
    }
    let kind = g.windows[i].kind;
    let style = g.windows[i].style;
    let id = g.windows[i].id;
    let parent = g.windows[i].parent;
    let owner = g.windows[i].owner;
    let enabled = g.windows[i].enabled;
    let mut repaint = false;
    let mut rc: u64 = 0;
    match msg {
        WM_LBUTTONDOWN => {
            if !enabled {
                return 0;
            }
            match kind {
                WKind::Button => {
                    g.windows[i].pressed = true;
                    repaint = true;
                }
                WKind::ListBox => {
                    let (cy, ch) = (g.windows[i].rect.1, g.windows[i].rect.3);
                    let my = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
                    if my >= cy && my < cy + ch {
                        let idx = (my - (cy + 2)) / (GLYPH_H + 2);
                        if idx >= 0
                            && (idx as usize) < g.windows[i].list.len()
                            && g.windows[i].sel != idx
                        {
                            g.windows[i].sel = idx;
                            post_command(g, owner, parent, id, LBN_SELCHANGE, hwnd);
                            repaint = true;
                        }
                    }
                }
                WKind::Edit => {
                    g.windows[i].sel = g.windows[i].text.chars().count() as i32;
                    repaint = true;
                }
                _ => {}
            }
        }
        WM_LBUTTONUP => {
            if kind == WKind::Button && g.windows[i].pressed {
                g.windows[i].pressed = false;
                repaint = true;
                if enabled {
                    let ty = style & BS_TYPEMASK;
                    if ty == BS_AUTOCHECKBOX || ty == BS_AUTORADIOBUTTON {
                        g.windows[i].checked = !g.windows[i].checked;
                    }
                    post_command(g, owner, parent, id, BN_CLICKED, hwnd);
                }
            }
        }
        WM_CHAR => {
            if kind == WKind::Edit && enabled {
                let ch = wparam as u32;
                let multiline = style & ES_MULTILINE != 0;
                let readonly = style & ES_READONLY != 0;
                let mut changed = false;
                if !readonly {
                    if ch == 0x08 {
                        if g.windows[i].text.pop().is_some() {
                            changed = true;
                        }
                    } else if ch == 0x0D {
                        if multiline && g.windows[i].text.len() < MAX_CTRL_TEXT {
                            g.windows[i].text.push('\n');
                            changed = true;
                        }
                    } else if ch >= 0x20 {
                        if let Some(c) = char::from_u32(ch)
                            && g.windows[i].text.len() + c.len_utf8() <= MAX_CTRL_TEXT
                        {
                            g.windows[i].text.push(c);
                            changed = true;
                        }
                    }
                }
                if changed {
                    post_command(g, owner, parent, id, EN_CHANGE, hwnd);
                    repaint = true;
                }
            }
            rc = 0;
        }
        WM_KEYDOWN => {
            if kind == WKind::Edit && wparam == 0x08 {
                // handled through the translated WM_CHAR as well
            }
            rc = 0;
        }
        WM_SETTEXT => {
            let Some(s) = widestr(lparam, wide) else {
                return 0;
            };
            let s = truncate_ctrl(&s, MAX_CTRL_TEXT);
            let changed = g.windows[i].text != s;
            g.windows[i].text = s;
            g.windows[i].sel = -1;
            if kind == WKind::Edit && changed {
                post_command(g, owner, parent, id, EN_CHANGE, hwnd);
            }
            repaint = true;
            rc = 1;
        }
        WM_GETTEXT => {
            let text = g.windows[i].text.clone();
            rc = write_text_to(lparam, wparam, &text, wide);
        }
        WM_GETTEXTLENGTH => {
            let text = g.windows[i].text.clone();
            rc = if wide {
                api::wide_units(&text) as u64
            } else {
                text.len() as u64
            };
        }
        WM_ENABLE => {
            g.windows[i].enabled = wparam != 0;
            repaint = true;
            rc = 1;
        }
        WM_SHOWWINDOW => {
            g.windows[i].visible = wparam != 0;
            repaint = true;
            rc = 0;
        }
        BM_SETCHECK => {
            let prev = g.windows[i].checked;
            g.windows[i].checked = wparam != 0;
            repaint = true;
            rc = if prev { 1 } else { 0 };
        }
        BM_GETCHECK => rc = if g.windows[i].checked { 1 } else { 0 },
        BM_SETSTATE => {
            g.windows[i].pressed = wparam != 0;
            repaint = true;
            rc = 0;
        }
        BM_GETSTATE => rc = if g.windows[i].pressed { 1 } else { 0 },
        BM_CLICK => {
            if kind == WKind::Button {
                let ty = style & BS_TYPEMASK;
                if enabled && (ty == BS_AUTOCHECKBOX || ty == BS_AUTORADIOBUTTON) {
                    g.windows[i].checked = !g.windows[i].checked;
                }
                if enabled {
                    post_command(g, owner, parent, id, BN_CLICKED, hwnd);
                }
                repaint = true;
            }
            rc = 0;
        }
        EM_SETSEL => {
            if kind == WKind::Edit {
                g.windows[i].sel = (wparam as i32).min(g.windows[i].text.chars().count() as i32);
            }
            rc = 0;
        }
        EM_GETSEL | EM_LIMITTEXT => rc = 0,
        EM_REPLACESEL => {
            if kind == WKind::Edit && enabled {
                if let Some(s) = widestr(lparam, wide) {
                    let cur = g.windows[i].text.clone();
                    g.windows[i].text = truncate_ctrl(&(cur + &s), MAX_CTRL_TEXT);
                    post_command(g, owner, parent, id, EN_CHANGE, hwnd);
                    repaint = true;
                }
            }
            rc = 1;
        }
        EM_SETREADONLY => {
            if wparam != 0 {
                g.windows[i].style |= ES_READONLY;
            } else {
                g.windows[i].style &= !ES_READONLY;
            }
            rc = 1;
        }
        EM_GETLINE => rc = 0,
        LB_ADDSTRING | LB_INSERTSTRING => {
            if kind == WKind::ListBox {
                let Some(s) = widestr(lparam, wide) else {
                    return LB_ERR as u64;
                };
                let s = truncate_ctrl(&s, MAX_CTRL_TEXT);
                if g.windows[i].list.len() >= MAX_LIST_ITEMS {
                    rc = LB_ERR as u64;
                } else {
                    let pos = if msg == LB_INSERTSTRING && (wparam as u32) != 0xFFFF_FFFF {
                        (wparam as usize).min(g.windows[i].list.len())
                    } else {
                        g.windows[i].list.len()
                    };
                    g.windows[i].list.insert(pos, s);
                    rc = pos as u64;
                    repaint = true;
                }
            }
        }
        LB_DELETESTRING => {
            if kind == WKind::ListBox {
                let idx = wparam as usize;
                if idx < g.windows[i].list.len() {
                    g.windows[i].list.remove(idx);
                    let sel = g.windows[i].sel;
                    if sel as usize == idx {
                        g.windows[i].sel = -1;
                    } else if sel > idx as i32 {
                        g.windows[i].sel = sel - 1;
                    }
                    repaint = true;
                    rc = g.windows[i].list.len() as u64;
                } else {
                    rc = LB_ERR as u64;
                }
            }
        }
        LB_RESETCONTENT => {
            if kind == WKind::ListBox {
                g.windows[i].list.clear();
                g.windows[i].sel = -1;
                repaint = true;
            }
            rc = 0;
        }
        LB_GETCOUNT => {
            rc = if kind == WKind::ListBox {
                g.windows[i].list.len() as u64
            } else {
                0
            }
        }
        LB_GETCURSEL => {
            rc = if kind == WKind::ListBox {
                g.windows[i].sel as i64 as u64
            } else {
                LB_ERR as u64
            }
        }
        LB_SETCURSEL => {
            if kind == WKind::ListBox {
                let idx = wparam as i64;
                let old = g.windows[i].sel;
                if idx >= 0 && (idx as usize) < g.windows[i].list.len() {
                    g.windows[i].sel = idx as i32;
                    rc = old as i64 as u64;
                } else {
                    g.windows[i].sel = -1;
                    rc = LB_ERR as u64;
                }
                repaint = true;
            }
        }
        LB_GETTEXT => {
            if kind == WKind::ListBox {
                let idx = wparam as usize;
                let text = g.windows[i].list.get(idx).cloned().unwrap_or_default();
                rc = write_text_to(lparam, u64::MAX, &text, wide);
            }
        }
        LB_GETTEXTLEN => {
            if kind == WKind::ListBox {
                let idx = wparam as usize;
                let len = g.windows[i]
                    .list
                    .get(idx)
                    .map(|s| if wide { api::wide_units(s) } else { s.len() })
                    .unwrap_or(0);
                rc = len as u64;
            }
        }
        LB_FINDSTRING => {
            if kind == WKind::ListBox {
                let Some(s) = widestr(lparam, wide) else {
                    return LB_ERR as u64;
                };
                rc = match g.windows[i].list.iter().position(|it| it.eq_ignore_ascii_case(&s)) {
                    Some(p) => p as u64,
                    None => LB_ERR as u64,
                };
            }
        }
        LB_SETTOPINDEX | LB_GETTOPINDEX => rc = 0,
        _ => rc = 0,
    }
    if repaint && parent != 0 {
        g.repaints.push(parent);
    }
    rc
}

// --- menu geometry -------------------------------------------------------------

fn menubar_width(text: &str) -> i32 {
    text.chars().count() as i32 * GLYPH_W + 12
}

fn popup_width(items: &[MenuItem]) -> i32 {
    let mut w = 64;
    for it in items {
        if it.sep {
            continue;
        }
        let iw = it.text.chars().count() as i32 * GLYPH_W + 30;
        if iw > w {
            w = iw;
        }
    }
    w
}

fn popup_height(items: &[MenuItem]) -> i32 {
    items
        .iter()
        .map(|it| if it.sep { MENU_SEP_H } else { MENU_ITEM_H })
        .sum::<i32>()
        + 4
}

fn popup_hit(items: &[MenuItem], ox: i32, oy: i32, x: i32, y: i32) -> Option<usize> {
    let w = popup_width(items);
    if x < ox || x >= ox + w {
        return None;
    }
    let mut yy = oy + 2;
    for (idx, it) in items.iter().enumerate() {
        let h = if it.sep { MENU_SEP_H } else { MENU_ITEM_H };
        if y >= yy && y < yy + h {
            return Some(idx);
        }
        yy += h;
    }
    None
}

/// Returns `(items, origin_x, origin_y)` of the popup currently open for the
/// window at index `wi` (either a menu-bar drop-down or a tracked popup).
fn popup_open_state(g: &Gui, wi: usize) -> Option<(Vec<MenuItem>, i32, i32)> {
    let w = &g.windows[wi];
    if w.menu_open >= 0 {
        let m = g.menus.iter().find(|m| m.handle == w.menu && m.owner == w.owner)?;
        let it = m.items.get(w.menu_open as usize)?;
        let sub = g
            .menus
            .iter()
            .find(|s| s.handle == it.submenu && s.owner == w.owner)?;
        let mut x = 0;
        for (i, b) in m.items.iter().enumerate() {
            if i == w.menu_open as usize {
                break;
            }
            x += menubar_width(&b.text);
        }
        return Some((sub.items.clone(), x, MENU_BAR_H));
    }
    if let Some((mh, px, py)) = w.track_popup {
        let m = g.menus.iter().find(|s| s.handle == mh && s.owner == w.owner)?;
        return Some((m.items.clone(), px, py));
    }
    None
}

fn close_popup(g: &mut Gui, wi: usize) {
    g.windows[wi].menu_open = -1;
    g.windows[wi].menu_hover = -1;
    g.windows[wi].track_popup = None;
}

fn menu_popup_event(g: &mut Gui, wi: usize, ev: window::WinEvent) -> (Step, bool) {
    let Some((items, ox, oy)) = popup_open_state(g, wi) else {
        close_popup(g, wi);
        return (Step::Consumed, false);
    };
    let w = popup_width(&items);
    let ph = popup_height(&items);
    match ev.kind {
        window::EV_MOUSE_MOVE => {
            let hov = if ev.x >= ox && ev.x < ox + w && ev.y >= oy && ev.y < oy + ph {
                match popup_hit(&items, ox, oy, ev.x, ev.y) {
                    Some(i) if !items[i].sep && items[i].enabled => i as i32,
                    _ => -1,
                }
            } else {
                -1
            };
            let changed = g.windows[wi].menu_hover != hov;
            g.windows[wi].menu_hover = hov;
            (Step::Consumed, changed)
        }
        window::EV_MOUSE_DOWN => {
            if let Some(idx) = popup_hit(&items, ox, oy, ev.x, ev.y) {
                let it = &items[idx];
                if !it.sep && it.enabled && it.submenu == 0 {
                    let id = it.id;
                    let hwnd = g.windows[wi].hwnd;
                    let owner = g.windows[wi].owner;
                    post_id_command(g, owner, hwnd, id);
                }
            }
            close_popup(g, wi);
            (Step::Consumed, true)
        }
        _ => (Step::Consumed, false),
    }
}

// --- event routing -------------------------------------------------------------

fn route_event(g: &mut Gui, pid: u32, wi: usize, ev: window::WinEvent) -> (Step, bool) {
    let hwnd = g.windows[wi].hwnd;
    let owner = g.windows[wi].owner;
    let kind = g.windows[wi].kind;
    if kind.is_control() {
        return (Step::None, false);
    }
    let is_mouse = matches!(
        ev.kind,
        window::EV_MOUSE_MOVE | window::EV_MOUSE_DOWN | window::EV_MOUSE_UP
    );
    if is_mouse {
        if g.windows[wi].menu_open >= 0 || g.windows[wi].track_popup.is_some() {
            return menu_popup_event(g, wi, ev);
        }
        if kind == WKind::Top
            && ev.kind == window::EV_MOUSE_DOWN
            && ev.y >= 0
            && ev.y < MENU_BAR_H
            && ev.x >= 0
        {
            let menu_h = g.windows[wi].menu;
            if menu_h != 0 {
                let hit = g
                    .menus
                    .iter()
                    .find(|m| m.handle == menu_h && m.owner == owner)
                    .and_then(|m| {
                        let mut x = 0;
                        let mut hit = None;
                        for (i, it) in m.items.iter().enumerate() {
                            let bw = menubar_width(&it.text);
                            if ev.x >= x && ev.x < x + bw {
                                hit = Some(i);
                                break;
                            }
                            x += bw;
                        }
                        hit
                    });
                if let Some(i) = hit {
                    g.windows[wi].menu_open = i as i32;
                    g.windows[wi].menu_hover = -1;
                }
                return (Step::Consumed, hit.is_some());
            }
        }
        if ev.y < MENU_BAR_H && g.windows[wi].menu != 0 {
            // Clicks on the menu bar strip (outside any item) are consumed.
            return (Step::Consumed, false);
        }
        if let Some(c) = child_hwnd_at(g, hwnd, ev.x, ev.y) {
            let mut repaint = false;
            if ev.kind == window::EV_MOUSE_DOWN {
                if let Some(ci) = window_index(g, c, owner) {
                    let ck = g.windows[ci].kind;
                    if (ck == WKind::Edit || ck == WKind::ListBox || ck == WKind::SciChild)
                        && g.windows[wi].focus_child != c
                    {
                        g.windows[wi].focus_child = c;
                        repaint = true;
                    }
                }
            }
            let m = translate_event(ev, c, now_ms());
            return (m.map(Step::Msg).unwrap_or(Step::None), repaint);
        }
        if ev.kind == window::EV_MOUSE_DOWN && g.windows[wi].focus_child != 0 {
            g.windows[wi].focus_child = 0;
            let m = translate_event(ev, hwnd, now_ms());
            return (m.map(Step::Msg).unwrap_or(Step::None), true);
        }
    }
    if matches!(ev.kind, window::EV_KEY_DOWN | window::EV_KEY_UP) {
        let target = if g.windows[wi].focus_child != 0 {
            g.windows[wi].focus_child
        } else {
            hwnd
        };
        let m = translate_event(ev, target, now_ms());
        return (m.map(Step::Msg).unwrap_or(Step::None), false);
    }
    let _ = pid;
    let m = translate_event(ev, hwnd, now_ms());
    (m.map(Step::Msg).unwrap_or(Step::None), false)
}

// --- painting ------------------------------------------------------------------

struct CtrlDraw {
    kind: WKind,
    rect: (i32, i32, i32, i32),
    text: String,
    items: Vec<String>,
    sel: i32,
    checked: bool,
    pressed: bool,
    enabled: bool,
    focused: bool,
    style: u32,
}

struct PopupDraw {
    items: Vec<MenuItem>,
    x: i32,
    y: i32,
    hover: i32,
}

struct MsgBoxDraw {
    text: String,
    buttons: Vec<(&'static str, u64, (i32, i32, i32, i32))>,
}

struct PaintJob {
    wid: u32,
    fill: bool,
    bar: Vec<(String, i32)>,
    bar_open: i32,
    popup: Option<PopupDraw>,
    controls: Vec<CtrlDraw>,
    sci: Option<crate::win32::sci::SciView>,
    msgbox: Option<MsgBoxDraw>,
}

fn msgbox_buttons(style: u32, w: i32, h: i32) -> Vec<(&'static str, u64, (i32, i32, i32, i32))> {
    let defs: &[(&'static str, u64)] = match style & MB_TYPEMASK {
        MB_OKCANCEL => &[("OK", IDOK), ("Cancel", IDCANCEL)],
        MB_YESNO => &[("Yes", IDYES), ("No", IDNO)],
        MB_YESNOCANCEL => &[("Yes", IDYES), ("No", IDNO), ("Cancel", IDCANCEL)],
        _ => &[("OK", IDOK)],
    };
    let mut widths = Vec::new();
    let mut total = 0;
    for (t, _) in defs {
        let bw = (t.chars().count() as i32 * GLYPH_W + 16).max(56);
        widths.push(bw);
        total += bw;
    }
    total += (defs.len() as i32 - 1) * 8;
    let mut x = (w - total) / 2;
    let y = h - 34;
    let mut out = Vec::new();
    for (i, (t, id)) in defs.iter().enumerate() {
        out.push((*t, *id, (x, y, widths[i], 24)));
        x += widths[i] + 8;
    }
    out
}

fn build_paint(g: &Gui, pid: u32, hwnd: u64) -> Option<PaintJob> {
    let i = window_index(g, hwnd, pid)?;
    let w = &g.windows[i];
    if w.destroyed {
        return None;
    }
    let mut job = PaintJob {
        wid: w.wid,
        fill: w.kind == WKind::Dialog || w.kind == WKind::MsgBox,
        bar: Vec::new(),
        bar_open: w.menu_open,
        popup: None,
        controls: Vec::new(),
        sci: None,
        msgbox: None,
    };
    if w.kind == WKind::Top && w.menu != 0 {
        if let Some(m) = g.menus.iter().find(|m| m.handle == w.menu && m.owner == pid) {
            let mut x = 0;
            for it in &m.items {
                job.bar.push((it.text.clone(), x));
                x += menubar_width(&it.text);
            }
        }
    }
    if w.menu_open >= 0 {
        if let Some(m) = g.menus.iter().find(|m| m.handle == w.menu && m.owner == pid) {
            if let Some(it) = m.items.get(w.menu_open as usize) {
                if let Some(sub) = g
                    .menus
                    .iter()
                    .find(|s| s.handle == it.submenu && s.owner == pid)
                {
                    let px = job
                        .bar
                        .get(w.menu_open as usize)
                        .map(|(_, x)| *x)
                        .unwrap_or(0);
                    job.popup = Some(PopupDraw {
                        items: sub.items.clone(),
                        x: px,
                        y: MENU_BAR_H,
                        hover: w.menu_hover,
                    });
                }
            }
        }
    }
    if let Some((mh, px, py)) = w.track_popup {
        if let Some(m) = g.menus.iter().find(|s| s.handle == mh && s.owner == pid) {
            job.popup = Some(PopupDraw {
                items: m.items.clone(),
                x: px,
                y: py,
                hover: w.menu_hover,
            });
        }
    }
    for c in g.windows.iter() {
        if c.parent != hwnd || c.destroyed || !c.visible || !c.kind.is_control() {
            continue;
        }
        job.controls.push(CtrlDraw {
            kind: c.kind,
            rect: c.rect,
            text: c.text.clone(),
            items: c.list.clone(),
            sel: c.sel,
            checked: c.checked,
            pressed: c.pressed,
            enabled: c.enabled,
            focused: w.focus_child == c.hwnd,
            style: c.style,
        });
    }
    for c in g.windows.iter() {
        if c.parent == hwnd && !c.destroyed && c.kind == WKind::SciChild && c.visible {
            job.sci = crate::win32::sci::view(c.hwnd, c.rect);
        }
    }
    if w.kind == WKind::MsgBox {
        if let Some(info) = window::info(w.wid) {
            job.msgbox = Some(MsgBoxDraw {
                text: w.text.clone(),
                buttons: msgbox_buttons(w.style, info.w, info.h),
            });
        }
    }
    Some(job)
}

/// Paints the editor area of the Scintilla control (text, caret).
fn draw_sci(t: &mut Target, sv: &crate::win32::sci::SciView) {
    let (tw, th) = t.size();
    let (rx, ry, rw, rh) = sv.rect;
    let x0 = rx.max(0);
    let y0 = ry.max(0);
    let x1 = (rx + rw).min(tw);
    let y1 = (ry + rh).min(th);
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    tgt_fill(t, x0, y0, x1, y1, sv.bg);
    let lh = GLYPH_H + 2;
    let mut caret_xy: Option<(i32, i32)> = None;
    let mut pos = 0usize;
    for (i, line) in sv.lines.iter().enumerate() {
        let ly = y0 + 2 + (i as i32) * lh;
        if ly + GLYPH_H >= y1 {
            break;
        }
        let text = String::from_utf8_lossy(line);
        let shown: String = text.chars().take(((x1 - x0 - 2) / GLYPH_W).max(0) as usize).collect();
        tgt_text(
            t,
            x0 + 2,
            ly,
            &shown,
            sv.fg,
            sv.bg,
            OPAQUE,
            (x0, y0, x1, y1),
        );
        let line_end = pos + line.len();
        if sv.caret >= pos && sv.caret <= line_end {
            let col = sv.caret - pos;
            caret_xy = Some((x0 + 2 + col as i32 * GLYPH_W, ly));
        }
        pos = line_end + 1;
    }
    if let Some((cx, cy)) = caret_xy {
        if cx >= x0 && cx < x1 && cy >= y0 && cy < y1 {
            tgt_fill(t, cx, cy, cx + 1, (cy + GLYPH_H).min(y1), sv.fg);
        }
    }
}

fn tgt_pixel(t: &Target, x: i32, y: i32) -> Option<u32> {
    let mut v = [0u32; 1];
    if t.read_row(x, y, &mut v) {
        Some(v[0])
    } else {
        None
    }
}

fn luminance(c: u32) -> u32 {
    ((c >> 16) & 0xFF) + ((c >> 8) & 0xFF) + (c & 0xFF)
}

fn tgt_line(t: &mut Target, x0: i32, y0: i32, x1: i32, y1: i32, thick: i32, color: u32) {
    let dx = (x1 - x0).abs();
    let dy = -((y1 - y0).abs());
    let sx = if x0 < x1 { 1 } else { -1 };
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    let (mut x, mut y) = (x0, y0);
    for _ in 0..512 {
        tgt_fill(t, x, y, x + thick, y + thick, color);
        if x == x1 && y == y1 {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            x += sx;
        }
        if e2 <= dx {
            err += dx;
            y += sy;
        }
    }
}

fn draw_button(t: &mut Target, rect: (i32, i32, i32, i32), text: &str, pressed: bool, enabled: bool) {
    let (x, y, w, h) = rect;
    let face = if pressed && enabled { C_FACE_DOWN } else { C_FACE };
    tgt_fill(t, x, y, x + w, y + h, face);
    let (tl, br) = if pressed { (C_SHADOW, C_LIGHT) } else { (C_LIGHT, C_SHADOW) };
    tgt_fill(t, x, y, x + w, y + 1, C_BORDER);
    tgt_fill(t, x, y, x + 1, y + h, C_BORDER);
    tgt_fill(t, x, y + h - 1, x + w, y + h, C_BORDER);
    tgt_fill(t, x + w - 1, y, x + w, y + h, C_BORDER);
    tgt_fill(t, x + 1, y + 1, x + w - 1, y + 2, tl);
    tgt_fill(t, x + 1, y + 1, x + 2, y + h - 1, tl);
    tgt_fill(t, x + 1, y + h - 2, x + w - 1, y + h - 1, br);
    tgt_fill(t, x + w - 2, y + 1, x + w - 1, y + h - 1, br);
    let fg = if enabled { C_TEXT } else { C_DISABLED };
    let tw = text.chars().count() as i32 * GLYPH_W;
    let tx = x + ((w - tw) / 2).max(2) + if pressed { 1 } else { 0 };
    let ty = y + ((h - GLYPH_H) / 2).max(1) + if pressed { 1 } else { 0 };
    tgt_text(t, tx, ty, text, fg, face, TRANSPARENT, (x + 1, y + 1, x + w - 1, y + h - 1));
}

fn draw_control(t: &mut Target, c: &CtrlDraw) {
    let (x, y, w, h) = c.rect;
    if w <= 0 || h <= 0 {
        return;
    }
    match c.kind {
        WKind::Static => {
            let bg = tgt_pixel(t, x + 2, y + h / 2).unwrap_or(0);
            let fg = if !c.enabled {
                C_DISABLED
            } else if luminance(bg) > 0x180 {
                C_TEXT
            } else {
                0xE8E8E8
            };
            let oy = y + ((h - GLYPH_H) / 2).max(0);
            tgt_text(t, x + 2, oy, &c.text, fg, bg, TRANSPARENT, (x, y, x + w, y + h));
        }
        WKind::Button => {
            let ty = c.style & BS_TYPEMASK;
            if ty == BS_CHECKBOX || ty == BS_AUTOCHECKBOX || ty == BS_AUTORADIOBUTTON {
                let bg = tgt_pixel(t, x + w - 2, y + 2).unwrap_or(C_FACE);
                let bx = x + 3;
                let by = y + (h - 13) / 2;
                tgt_fill(t, bx, by, bx + 13, by + 13, if c.enabled { C_EDIT_BG } else { C_EDIT_OFF });
                tgt_fill(t, bx, by, bx + 13, by + 1, C_SHADOW);
                tgt_fill(t, bx, by, bx + 1, by + 13, C_SHADOW);
                tgt_fill(t, bx, by + 12, bx + 13, by + 13, C_LIGHT);
                tgt_fill(t, bx + 12, by, bx + 13, by + 13, C_LIGHT);
                if c.checked {
                    tgt_line(t, bx + 3, by + 6, bx + 6, by + 9, 2, C_TEXT);
                    tgt_line(t, bx + 6, by + 9, bx + 11, by + 3, 2, C_TEXT);
                }
                let fg = if !c.enabled {
                    C_DISABLED
                } else if luminance(bg) > 0x180 {
                    C_TEXT
                } else {
                    0xE8E8E8
                };
                let oy = y + (h - GLYPH_H) / 2;
                tgt_text(t, bx + 17, oy, &c.text, fg, bg, TRANSPARENT, (x, y, x + w, y + h));
            } else {
                draw_button(t, c.rect, &c.text, c.pressed, c.enabled);
            }
        }
        WKind::Edit => {
            let bg = if c.enabled { C_EDIT_BG } else { C_EDIT_OFF };
            tgt_fill(t, x, y, x + w, y + h, bg);
            let edge = if c.focused && c.enabled { C_SEL_BG } else { C_SHADOW };
            tgt_fill(t, x, y, x + w, y + 1, edge);
            tgt_fill(t, x, y, x + 1, y + h, edge);
            tgt_fill(t, x, y + h - 1, x + w, y + h, edge);
            tgt_fill(t, x + w - 1, y, x + w, y + h, edge);
            let fg = if c.enabled { C_TEXT } else { C_DISABLED };
            let multiline = c.style & ES_MULTILINE != 0;
            let max_lines = ((h - 4) / GLYPH_H).max(1);
            let mut ty = y + 2;
            let mut caret_x = x + 3;
            let mut caret_y = y + 2;
            let lines: Vec<&str> = if multiline {
                c.text.split('\n').collect()
            } else {
                core::iter::once(c.text.as_str()).collect()
            };
            for (li, ln) in lines.iter().enumerate() {
                if li as i32 >= max_lines {
                    break;
                }
                tgt_text(
                    t,
                    x + 3,
                    ty,
                    ln,
                    fg,
                    bg,
                    OPAQUE,
                    (x + 2, y + 1, x + w - 1, y + h - 1),
                );
                caret_x = x + 3 + ln.chars().count() as i32 * GLYPH_W;
                caret_y = ty;
                ty += GLYPH_H;
            }
            if c.focused && c.enabled {
                tgt_fill(t, caret_x, caret_y, caret_x + 1, caret_y + GLYPH_H, C_TEXT);
            }
        }
        WKind::ListBox => {
            let bg = if c.enabled { C_EDIT_BG } else { C_EDIT_OFF };
            tgt_fill(t, x, y, x + w, y + h, bg);
            tgt_fill(t, x, y, x + w, y + 1, C_SHADOW);
            tgt_fill(t, x, y, x + 1, y + h, C_SHADOW);
            tgt_fill(t, x, y + h - 1, x + w, y + h, C_SHADOW);
            tgt_fill(t, x + w - 1, y, x + w, y + h, C_SHADOW);
            let row_h = GLYPH_H + 2;
            let mut ty = y + 2;
            for (idx, item) in c.items.iter().enumerate() {
                if ty + row_h > y + h - 1 {
                    break;
                }
                if idx as i32 == c.sel {
                    tgt_fill(t, x + 1, ty, x + w - 1, ty + row_h, C_SEL_BG);
                    tgt_text(
                        t,
                        x + 4,
                        ty + 1,
                        item,
                        C_SEL_FG,
                        C_SEL_BG,
                        OPAQUE,
                        (x + 1, ty, x + w - 1, ty + row_h),
                    );
                } else {
                    let fg = if c.enabled { C_TEXT } else { C_DISABLED };
                    tgt_text(
                        t,
                        x + 4,
                        ty + 1,
                        item,
                        fg,
                        bg,
                        OPAQUE,
                        (x + 1, ty, x + w - 1, ty + row_h),
                    );
                }
                ty += row_h;
            }
        }
        _ => {}
    }
}

fn draw_popup(t: &mut Target, p: &PopupDraw) {
    let w = popup_width(&p.items);
    let h = popup_height(&p.items);
    let (x, y) = (p.x, p.y);
    tgt_fill(t, x + 2, y + 2, x + w + 2, y + h + 2, C_SHADOW);
    tgt_fill(t, x, y, x + w, y + h, C_MENU_BG);
    tgt_fill(t, x, y, x + w, y + 1, C_BORDER);
    tgt_fill(t, x, y + h - 1, x + w, y + h, C_BORDER);
    tgt_fill(t, x, y, x + 1, y + h, C_BORDER);
    tgt_fill(t, x + w - 1, y, x + w, y + h, C_BORDER);
    let mut yy = y + 2;
    for (idx, it) in p.items.iter().enumerate() {
        if it.sep {
            tgt_fill(
                t,
                x + 4,
                yy + MENU_SEP_H / 2,
                x + w - 4,
                yy + MENU_SEP_H / 2 + 1,
                C_SHADOW,
            );
            yy += MENU_SEP_H;
            continue;
        }
        let fg = if !it.enabled { C_DISABLED } else { C_TEXT };
        if idx as i32 == p.hover && it.enabled {
            tgt_fill(t, x + 2, yy, x + w - 2, yy + MENU_ITEM_H, C_SEL_BG);
            tgt_text(
                t,
                x + 8,
                yy + 1,
                &it.text,
                C_SEL_FG,
                C_SEL_BG,
                OPAQUE,
                (x, yy, x + w, yy + MENU_ITEM_H),
            );
        } else {
            tgt_text(
                t,
                x + 8,
                yy + 1,
                &it.text,
                fg,
                C_MENU_BG,
                OPAQUE,
                (x, yy, x + w, yy + MENU_ITEM_H),
            );
        }
        if it.checked {
            tgt_fill(
                t,
                x + 3,
                yy + MENU_ITEM_H / 2 - 2,
                x + 6,
                yy + MENU_ITEM_H / 2 + 2,
                fg,
            );
        }
        yy += MENU_ITEM_H;
    }
}

fn draw_msgbox(t: &mut Target, mb: &MsgBoxDraw, w: i32) {
    tgt_text(t, 16, 20, &mb.text, C_TEXT, C_FACE, OPAQUE, (12, 12, w - 12, 72));
    for (text, _id, rect) in &mb.buttons {
        draw_button(t, *rect, text, false, true);
    }
}

fn render_paint(pid: u32, job: &PaintJob, present: bool) {
    if job.wid == 0 {
        return;
    }
    let Some((va, _len, sw, sh)) = window::surface_info(job.wid as u64, pid) else {
        return;
    };
    let mut t = Target::Window {
        va,
        w: sw as i32,
        h: sh as i32,
    };
    let (sw, sh) = (sw as i32, sh as i32);
    if job.fill {
        tgt_fill(&mut t, 0, 0, sw, sh, C_FACE);
    }
    if !job.bar.is_empty() {
        tgt_fill(&mut t, 0, 0, sw, MENU_BAR_H, C_MENU_BG);
        tgt_fill(&mut t, 0, MENU_BAR_H - 1, sw, MENU_BAR_H, C_SHADOW);
        for (idx, (text, x)) in job.bar.iter().enumerate() {
            let bw = menubar_width(text);
            if idx as i32 == job.bar_open {
                tgt_fill(&mut t, *x, 1, *x + bw, MENU_BAR_H - 1, C_SEL_BG);
                tgt_text(
                    &mut t,
                    *x + 6,
                    2,
                    text,
                    C_SEL_FG,
                    C_SEL_BG,
                    OPAQUE,
                    (0, 0, sw, sh),
                );
            } else {
                tgt_text(
                    &mut t,
                    *x + 6,
                    2,
                    text,
                    C_TEXT,
                    C_MENU_BG,
                    OPAQUE,
                    (0, 0, sw, sh),
                );
            }
        }
    }
    if let Some(p) = &job.popup {
        draw_popup(&mut t, p);
    }
    for c in &job.controls {
        draw_control(&mut t, c);
    }
    if let Some(sv) = &job.sci {
        draw_sci(&mut t, sv);
    }
    if let Some(mb) = &job.msgbox {
        draw_msgbox(&mut t, mb, sw);
    }
    if present {
        let _ = window::present(job.wid as u64, pid);
    }
}

/// Repaints the kernel-side chrome (menu bar, popup, child controls, message
/// box body) of `hwnd` on top of the application's own painting.
fn paint_chrome(pid: u32, hwnd: u64, present: bool) {
    let job = GUI.with(|g| build_paint(g, pid, hwnd));
    if let Some(job) = job {
        render_paint(pid, &job, present);
    }
}

fn flush_repaints() {
    let pid = task::current_id();
    loop {
        let list = GUI.with(|g| {
            if g.repaints.is_empty() {
                Vec::new()
            } else {
                core::mem::take(&mut g.repaints)
            }
        });
        if list.is_empty() {
            return;
        }
        for hwnd in list {
            paint_chrome(pid, hwnd, true);
        }
    }
}

// --- dialog templates ----------------------------------------------------------

enum SzOrOrd {
    None,
    Ord(u16),
    Str(String),
}

struct TplItem {
    style: u32,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    id: u32,
    class: SzOrOrd,
    title: String,
}

struct TplDialog {
    title: String,
    w: i32,
    h: i32,
    items: Vec<TplItem>,
}

fn tpl_u16(ptr: u64, off: usize) -> Option<u16> {
    let mut b = [0u8; 2];
    if api::rd_bytes(ptr + off as u64, &mut b) {
        Some(u16::from_le_bytes(b))
    } else {
        None
    }
}

fn tpl_str(ptr: u64, off: &mut usize) -> Option<String> {
    let mut units: Vec<u16> = Vec::new();
    for _ in 0..512 {
        let u = tpl_u16(ptr, *off)?;
        *off += 2;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let s: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect();
    Some(s)
}

fn tpl_sz_or_ord(ptr: u64, off: &mut usize) -> Option<SzOrOrd> {
    let u = tpl_u16(ptr, *off)?;
    if u == 0 {
        *off += 2;
        return Some(SzOrOrd::None);
    }
    if u == 0xFFFF {
        let ord = tpl_u16(ptr, *off + 2)?;
        *off += 4;
        return Some(SzOrOrd::Ord(ord));
    }
    Some(SzOrOrd::Str(tpl_str(ptr, off)?))
}

fn parse_dialog_template(ptr: u64) -> Option<TplDialog> {
    let mut hdr = [0u8; 18];
    if ptr == 0 || !api::rd_bytes(ptr, &mut hdr) {
        return None;
    }
    let cdit = u16::from_le_bytes([hdr[8], hdr[9]]) as usize;
    let cx = i16::from_le_bytes([hdr[14], hdr[15]]) as i32;
    let cy = i16::from_le_bytes([hdr[16], hdr[17]]) as i32;
    let mut off = 18usize;
    let _ = tpl_sz_or_ord(ptr, &mut off)?;
    let _ = tpl_sz_or_ord(ptr, &mut off)?;
    let title = match tpl_sz_or_ord(ptr, &mut off)? {
        SzOrOrd::Str(s) => s,
        _ => String::new(),
    };
    let mut items = Vec::new();
    for _ in 0..cdit.min(24) {
        off = (off + 3) & !3;
        let mut it = [0u8; 18];
        if !api::rd_bytes(ptr + off as u64, &mut it) {
            return None;
        }
        off += 18;
        let style = u32::from_le_bytes([it[0], it[1], it[2], it[3]]);
        let x = i16::from_le_bytes([it[8], it[9]]) as i32;
        let y = i16::from_le_bytes([it[10], it[11]]) as i32;
        let icx = i16::from_le_bytes([it[12], it[13]]) as i32;
        let icy = i16::from_le_bytes([it[14], it[15]]) as i32;
        let id = u16::from_le_bytes([it[16], it[17]]) as u32;
        let class = tpl_sz_or_ord(ptr, &mut off)?;
        let title = match tpl_sz_or_ord(ptr, &mut off)? {
            SzOrOrd::Str(s) => s,
            _ => String::new(),
        };
        let extra = tpl_u16(ptr, off)? as usize;
        off += 2 + extra;
        items.push(TplItem {
            style,
            x,
            y,
            cx: icx,
            cy: icy,
            id,
            class,
            title,
        });
    }
    Some(TplDialog {
        title,
        w: cx,
        h: cy,
        items,
    })
}

fn dlg_px(v: i32) -> i32 {
    v * GLYPH_W / 4
}

fn dlg_py(v: i32) -> i32 {
    v * GLYPH_H / 8
}

fn std_class_kind(sz: &SzOrOrd) -> Option<WKind> {
    match sz {
        SzOrOrd::Ord(0x80) => Some(WKind::Button),
        SzOrOrd::Ord(0x81) => Some(WKind::Edit),
        SzOrOrd::Ord(0x82) => Some(WKind::Static),
        SzOrOrd::Ord(0x83) => Some(WKind::ListBox),
        SzOrOrd::Str(s) => {
            if s.eq_ignore_ascii_case("button") {
                Some(WKind::Button)
            } else if s.eq_ignore_ascii_case("edit") {
                Some(WKind::Edit)
            } else if s.eq_ignore_ascii_case("static") {
                Some(WKind::Static)
            } else if s.eq_ignore_ascii_case("listbox") {
                Some(WKind::ListBox)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Creates a modeless dialog for `CreateDialogParam` / `CreateDialogIndirectParam`.
/// `tpl_ptr` is either a dialog-template pointer (`>= 0x10000`) or a resource id
/// (resource templates are not decoded yet, so those get an empty dialog).
pub(crate) fn create_dialog_ex(pid: u32, tpl_ptr: u64, dlgproc: u64) -> u64 {
    let tpl = if tpl_ptr >= 0x10000 {
        parse_dialog_template(tpl_ptr).unwrap_or(TplDialog {
            title: String::from("Dialog"),
            w: 240,
            h: 160,
            items: Vec::new(),
        })
    } else {
        TplDialog {
            title: String::from("Dialog"),
            w: 240,
            h: 160,
            items: Vec::new(),
        }
    };
    let Some(hwnd) = create_dialog(pid, &tpl, dlgproc) else {
        set_err(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    };
    GUI.with(|g| {
        if g.dialogs.len() >= MAX_DIALOGS {
            g.dialogs.remove(0);
        }
        g.dialogs.push(DialogState {
            owner: pid,
            hwnd,
            dlgproc,
            kind: DlgKind::Dialog,
            result: 0,
            ended: false,
        });
    });
    paint_chrome(pid, hwnd, true);
    hwnd
}

fn create_dialog(pid: u32, tpl: &TplDialog, dlgproc: u64) -> Option<u64> {
    let w = dlg_px(tpl.w).clamp(80, window::MAX_WIN_W as i32) as u32;
    let h = dlg_py(tpl.h).clamp(40, window::MAX_WIN_H as i32) as u32;
    let title = truncate_title(&tpl.title);
    let wid = window::create_current(&title, w, h);
    if wid == u64::MAX {
        return None;
    }
    let hwnd = GUI.with(|g| {
        if g.windows.len() >= MAX_GUI_WINDOWS {
            return 0;
        }
        let hwnd = HWND_BASE + g.next_hwnd;
        g.next_hwnd += 1;
        g.windows.push(W32Window {
            hwnd,
            owner: pid,
            wid: wid as u32,
            wndproc: dlgproc,
            kind: WKind::Dialog,
            parent: 0,
            id: 0,
            style: 0,
            text: title.clone(),
            list: Vec::new(),
            sel: -1,
            checked: false,
            pressed: false,
            enabled: true,
            rect: (0, 0, 0, 0),
            visible: true,
            destroyed: false,
            paint_pending: true,
            erase_pending: false,
            focus_child: 0,
            menu: 0,
            menu_open: -1,
            menu_hover: -1,
            track_popup: None,
        });
        let mut focus = 0u64;
        for it in &tpl.items {
            if g.windows.len() >= MAX_GUI_WINDOWS {
                break;
            }
            let Some(kind) = std_class_kind(&it.class) else {
                continue;
            };
            let ch = HWND_BASE + g.next_hwnd;
            g.next_hwnd += 1;
            let rect = (
                dlg_px(it.x),
                dlg_py(it.y),
                dlg_px(it.cx).max(8),
                dlg_py(it.cy).max(8),
            );
            let visible = it.style & WS_VISIBLE != 0;
            g.windows.push(W32Window {
                hwnd: ch,
                owner: pid,
                wid: 0,
                wndproc: 0,
                kind,
                parent: hwnd,
                id: it.id,
                style: it.style | WS_CHILD,
                text: truncate_ctrl(&it.title, MAX_CTRL_TEXT),
                list: Vec::new(),
                sel: -1,
                checked: false,
                pressed: false,
                enabled: it.style & WS_DISABLED == 0,
                rect,
                visible,
                destroyed: false,
                paint_pending: false,
                erase_pending: false,
                focus_child: 0,
                menu: 0,
                menu_open: -1,
                menu_hover: -1,
                track_popup: None,
            });
            if focus == 0 && visible && (it.style & WS_TABSTOP != 0 || kind == WKind::Edit) {
                focus = ch;
            }
        }
        if let Some(wi) = window_index(g, hwnd, pid) {
            g.windows[wi].focus_child = focus;
        }
        hwnd
    });
    if hwnd == 0 {
        let _ = window::close_owned(wid, pid);
        return None;
    }
    Some(hwnd)
}

fn pump_stub_addr() -> u64 {
    use crate::win32::stubs::{STUB_SLOT, STUB_SLOTS_PER_PAGE, USER32_STUB_BASE};
    USER32_STUBS
        .iter()
        .enumerate()
        .find(|(_, s)| s.id == uid::DIALOG_PUMP)
        .map(|(i, _)| {
            USER32_STUB_BASE
                + (i / STUB_SLOTS_PER_PAGE) as u64 * 0x1000
                + (i % STUB_SLOTS_PER_PAGE) as u64 * STUB_SLOT as u64
        })
        .unwrap_or(0)
}

/// Redirects the syscall return frame into a dialog procedure; when the
/// procedure returns, the `add rsp, 0x28; ret` gadget + pump trampoline resume
/// the kernel dialog pump with the caller's return address intact.
fn redirect_to_dlgproc(
    frame: &mut InterruptFrame,
    proc: u64,
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
) -> bool {
    let pump = pump_stub_addr();
    if proc == 0 || pump == 0 {
        return false;
    }
    let s = frame.rsp;
    let x = s.wrapping_sub(0x38);
    if !api::wr_u64(x, stubs::DISPATCH_RET_GADGET) {
        return false;
    }
    if !api::wr_u64(s.wrapping_sub(8), pump) {
        return false;
    }
    frame.rsp = x;
    frame.rip = proc;
    frame.rcx = hwnd;
    frame.rdx = msg as u64;
    frame.r8 = wparam;
    frame.r9 = lparam;
    frame.rax = 0;
    true
}

enum PumpTick {
    Redirect(u64, u64, u32, u64, u64),
    End(i32),
    Again,
    Wait,
}

fn msgbox_event(g: &mut Gui, pid: u32, wi: usize, ev: window::WinEvent) -> PumpTick {
    let hwnd = g.windows[wi].hwnd;
    if ev.kind == window::EV_MOUSE_DOWN {
        let style = g.windows[wi].style;
        let wid = g.windows[wi].wid;
        if let Some(info) = window::info(wid) {
            for (_t, id, rect) in msgbox_buttons(style, info.w, info.h) {
                let (x, y, w, h) = rect;
                if ev.x >= x && ev.x < x + w && ev.y >= y && ev.y < y + h {
                    if let Some(di) = g
                        .dialogs
                        .iter()
                        .rposition(|d| d.owner == pid && d.hwnd == hwnd)
                    {
                        g.dialogs[di].ended = true;
                        g.dialogs[di].result = id as i32;
                    }
                    return PumpTick::Again;
                }
            }
        }
    }
    if ev.kind == window::EV_CLOSE {
        if let Some(di) = g
            .dialogs
            .iter()
            .rposition(|d| d.owner == pid && d.hwnd == hwnd)
        {
            g.dialogs[di].ended = true;
            g.dialogs[di].result = IDCANCEL as i32;
        }
        return PumpTick::Again;
    }
    PumpTick::Wait
}

fn pump_step(g: &mut Gui, pid: u32) -> PumpTick {
    let Some(di) = g.dialogs.iter().rposition(|d| d.owner == pid) else {
        return PumpTick::End(0);
    };
    if g.dialogs[di].ended {
        let d = g.dialogs.remove(di);
        let hwnd = d.hwnd;
        if let Some(wi) = window_index(g, hwnd, pid) {
            let wid = g.windows[wi].wid;
            g.windows[wi].destroyed = true;
            g.windows[wi].visible = false;
            for w in g.windows.iter_mut() {
                if w.parent == hwnd {
                    w.destroyed = true;
                    w.visible = false;
                }
            }
            if wid != 0 {
                let _ = window::close_owned(wid as u64, pid);
            }
        }
        g.repaints.retain(|h| *h != hwnd);
        return PumpTick::End(d.result);
    }
    let dlg_hwnd = g.dialogs[di].hwnd;
    let dlgproc = g.dialogs[di].dlgproc;
    let kind = g.dialogs[di].kind;
    if let Some(qi) = g.queues.iter().position(|q| q.owner == pid) {
        let pos = g.queues[qi]
            .posted
            .iter()
            .position(|m| m.hwnd == dlg_hwnd || is_descendant(g, m.hwnd, dlg_hwnd));
        if let Some(pos) = pos {
            let m = g.queues[qi].posted.remove(pos);
            if m.hwnd != dlg_hwnd {
                control_proc(g, pid, m.hwnd, m.msg, m.wparam, m.lparam, true);
                return PumpTick::Again;
            }
            if dlgproc != 0 {
                return PumpTick::Redirect(dlgproc, m.hwnd, m.msg, m.wparam, m.lparam);
            }
            return PumpTick::Again;
        }
    }
    let Some(wi) = window_index(g, dlg_hwnd, pid) else {
        return PumpTick::Wait;
    };
    if g.windows[wi].destroyed {
        return PumpTick::Wait;
    }
    let wid = g.windows[wi].wid;
    let evs = window::pop_events(wid, pid, 1);
    if let Some(ev) = evs.first().copied() {
        if ev.kind != window::EV_NONE {
            if kind == DlgKind::MsgBox {
                let t = msgbox_event(g, pid, wi, ev);
                g.windows[wi].erase_pending = false;
                return t;
            }
            if ev.kind == window::EV_CLOSE {
                g.dialogs[di].ended = true;
                g.dialogs[di].result = IDCANCEL as i32;
                return PumpTick::Again;
            }
            let (step, rp) = route_event(g, pid, wi, ev);
            if rp {
                g.repaints.push(dlg_hwnd);
            }
            match step {
                Step::Msg(m) => {
                    if m.hwnd == dlg_hwnd {
                        if m.msg == WM_PAINT {
                            g.repaints.push(dlg_hwnd);
                            return PumpTick::Again;
                        }
                        if dlgproc != 0 {
                            return PumpTick::Redirect(dlgproc, m.hwnd, m.msg, m.wparam, m.lparam);
                        }
                    } else if is_descendant(g, m.hwnd, dlg_hwnd) {
                        control_proc(g, pid, m.hwnd, m.msg, m.wparam, m.lparam, true);
                    }
                    return PumpTick::Again;
                }
                Step::Consumed => return PumpTick::Again,
                Step::None => {}
            }
        }
    }
    if g.windows[wi].paint_pending {
        g.windows[wi].paint_pending = false;
        g.windows[wi].erase_pending = false;
        g.repaints.push(dlg_hwnd);
        return PumpTick::Again;
    }
    PumpTick::Wait
}

fn dialog_pump(pid: u32, frame: &mut InterruptFrame) -> Win32Action {
    loop {
        let tick = GUI.with(|g| pump_step(g, pid));
        flush_repaints();
        match tick {
            PumpTick::End(v) => return Win32Action::Value(v as i64 as u64),
            PumpTick::Redirect(proc, hwnd, msg, wp, lp) => {
                if redirect_to_dlgproc(frame, proc, hwnd, msg, wp, lp) {
                    return Win32Action::Redirect;
                }
            }
            PumpTick::Again => {}
            PumpTick::Wait => unsafe {
                asm!("sti; hlt; cli", options(nomem, nostack));
            },
        }
    }
}

// --- menu lookup helpers -------------------------------------------------------

fn menu_find_rec(g: &Gui, owner: u32, handle: u64, item: u32) -> Option<(usize, usize)> {
    let mi = g
        .menus
        .iter()
        .position(|m| m.owner == owner && m.handle == handle)?;
    for (ii, it) in g.menus[mi].items.iter().enumerate() {
        if !it.sep && it.submenu == 0 && it.id == item {
            return Some((mi, ii));
        }
    }
    for it in g.menus[mi].items.iter() {
        if it.submenu != 0 {
            if let Some(r) = menu_find_rec(g, owner, it.submenu, item) {
                return Some(r);
            }
        }
    }
    None
}

fn menu_find_item(g: &Gui, owner: u32, menu: u64, item: u32, by_pos: bool) -> Option<(usize, usize)> {
    if by_pos {
        let mi = g.menus.iter().position(|m| m.owner == owner && m.handle == menu)?;
        if (item as usize) < g.menus[mi].items.len() {
            return Some((mi, item as usize));
        }
        return None;
    }
    menu_find_rec(g, owner, menu, item)
}

fn menu_repaint(g: &mut Gui, pid: u32, _menu: u64) {
    let mut targets = Vec::new();
    for w in g.windows.iter() {
        if w.owner == pid && w.kind == WKind::Top && w.menu != 0 {
            targets.push(w.hwnd);
        }
    }
    for h in targets {
        g.repaints.push(h);
    }
}

// --- user32 dispatch ----------------------------------------------------------

pub fn dispatch_user(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let action = dispatch_user_inner(stub_id, frame);
    flush_repaints();
    action
}

fn dispatch_user_inner(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let pid = task::current_id();
    let ret: u64 = match stub_id {
        uid::REGISTER_CLASS_A
        | uid::REGISTER_CLASS_W
        | uid::REGISTER_CLASS_EX_A
        | uid::REGISTER_CLASS_EX_W => {
            let wide = matches!(stub_id, uid::REGISTER_CLASS_W | uid::REGISTER_CLASS_EX_W);
            register_class(pid, a0, wide)
        }
        uid::CREATE_WINDOW_EX_A | uid::CREATE_WINDOW_EX_W => {
            let wide = stub_id == uid::CREATE_WINDOW_EX_W;
            let (hwnd, wndproc) = create_window_ex(pid, frame, a0, a1, a2, a3, wide);
            if stubs::trace_enabled() {
                crate::serial::_print(core::format_args!(
                    "[W32] CreateWindowEx class_arg={:#x} style={:#x} -> hwnd={:#x}
",
                    a1, a3, hwnd
                ));
            }
            if hwnd == 0 {
                return Win32Action::Value(0);
            }
            let cs = [
                stack_arg(frame, 12),
                stack_arg(frame, 11),
                stack_arg(frame, 10),
                stack_arg(frame, 9),
                stack_arg(frame, 5),
                stack_arg(frame, 6),
                stack_arg(frame, 7),
                stack_arg(frame, 8),
                a3,
                a2,
                a1,
                a0,
            ];
            if wndproc != 0 && begin_create_send(frame, pid, hwnd, wndproc, cs) {
                return Win32Action::Redirect;
            }
            hwnd
        }
        uid::SCI_DIRECT => {
            let (ptr, msg, wparam, lparam) = (a0, a1 as u32, a2, a3);
            crate::win32::sci::handle(pid, ptr, msg, wparam, lparam, sci_direct_address())
                .unwrap_or(0)
        }
        uid::CREATE_STEP => {
            let ret_val = frame.r10;
            let cur = CREATE_SEND.with(|v| {
                let p = v.iter().rposition(|s| s.pid == pid)?;
                Some((v[p].hwnd, v[p].wndproc, v[p].rsp0, v[p].cs_va, v[p].stage))
            });
            let Some((hwnd, wndproc, rsp0, cs_va, stage)) = cur else {
                return Win32Action::Value(0);
            };
            if stage == 0 && ret_val != 0 {
                CREATE_SEND.with(|v| {
                    if let Some(p) = v.iter().rposition(|s| s.pid == pid) {
                        v[p].stage = 1;
                    }
                });
                if redirect_to_wndproc_tramp(frame, rsp0, wndproc, hwnd, WM_CREATE, 0, cs_va) {
                    return Win32Action::Redirect;
                }
            }
            CREATE_SEND.with(|v| {
                if let Some(p) = v.iter().rposition(|s| s.pid == pid) {
                    v.remove(p);
                }
            });
            let ok = stage == 1 && ret_val as u32 != 0xFFFF_FFFF;
            if !ok {
                destroy_window_internal(pid, hwnd);
            }
            finish_create(frame, rsp0, if ok { hwnd } else { 0 });
            return Win32Action::Redirect;
        }
        uid::SHOW_WINDOW => {
            let cmd = a1;
            let r = GUI.with(|g| {
                let Some(i) = window_index(g, a0, pid) else {
                    return None;
                };
                let prev = g.windows[i].visible;
                let vis = cmd != SW_HIDE;
                g.windows[i].visible = vis;
                if vis {
                    g.windows[i].paint_pending = true;
                }
                let parent = g.windows[i].parent;
                if parent != 0 {
                    g.repaints.push(parent);
                }
                Some((prev, g.windows[i].wid))
            });
            match r {
                Some((prev, wid)) => {
                    if wid != 0 {
                        let _ = window::set_visible(wid as u64, pid, cmd != SW_HIDE);
                    }
                    prev as u64
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::UPDATE_WINDOW => GUI.with(|g| {
            if let Some(i) = window_index(g, a0, pid) {
                g.windows[i].paint_pending = true;
                let parent = g.windows[i].parent;
                if parent != 0 {
                    g.repaints.push(parent);
                }
                1
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }),
        uid::DESTROY_WINDOW => {
            if destroy_window_internal(pid, a0) {
                1
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }
        uid::DEF_WINDOW_PROC_A | uid::DEF_WINDOW_PROC_W => {
            let wide = stub_id == uid::DEF_WINDOW_PROC_W;
            let msg = a1 as u32;
            if msg == WM_CLOSE {
                destroy_window_internal(pid, a0);
                0
            } else {
                builtin_proc(pid, a0, msg, a2, a3, wide).unwrap_or(0)
            }
        }
        uid::GET_MESSAGE_A | uid::GET_MESSAGE_W => match fetch_message(a0, a1, true) {
            Some((_, true)) => 0,
            Some((_, false)) => 1,
            None => u64::MAX,
        },
        uid::PEEK_MESSAGE_A | uid::PEEK_MESSAGE_W => {
            let remove = stack_arg(frame, 5) != 0;
            if peek_message(a0, a1, remove) { 1 } else { 0 }
        }
        uid::TRANSLATE_MESSAGE => {
            let Some(m) = read_msg(a0) else {
                return Win32Action::Value(0);
            };
            if m.msg == WM_KEYDOWN {
                let ch = m.wparam as u32;
                if (0x20..=0x7E).contains(&ch) || ch == 0x08 || ch == 0x0D {
                    GUI.with(|g| {
                        g.push_posted(
                            pid,
                            PostedMsg {
                                hwnd: m.hwnd,
                                msg: WM_CHAR,
                                wparam: ch as u64,
                                lparam: 1,
                                time: now_ms(),
                                x: 0,
                                y: 0,
                            },
                        );
                    });
                }
            }
            1
        }
        uid::DISPATCH_MESSAGE_A | uid::DISPATCH_MESSAGE_W => {
            let wide = stub_id == uid::DISPATCH_MESSAGE_W;
            let Some(m) = read_msg(a0) else {
                return Win32Action::Value(0);
            };
            if GUI.with(|g| is_sci_window(g, m.hwnd, pid)) {
                return Win32Action::Value(sci_window_proc(
                    pid, m.hwnd, m.msg, m.wparam, m.lparam, wide,
                ));
            }
            let ctrl = GUI.with(|g| {
                let i = window_index(g, m.hwnd, pid)?;
                if !g.windows[i].kind.is_control() {
                    return None;
                }
                Some(control_proc(g, pid, m.hwnd, m.msg, m.wparam, m.lparam, wide))
            });
            if let Some(v) = ctrl {
                return Win32Action::Value(v);
            }
            let proc = GUI.with(|g| wndproc_of(g, m.hwnd, pid).filter(|&p| p != 0));
            if let Some(proc) = proc
                && redirect_to_wndproc(frame, proc, m.hwnd, m.msg, m.wparam, m.lparam)
            {
                return Win32Action::Redirect;
            }
            0
        }
        uid::POST_QUIT_MESSAGE => {
            GUI.with(|g| {
                let qi = g.ensure_queue(pid);
                g.queues[qi].quit = true;
                g.queues[qi].quit_code = a0 as i32;
            });
            0
        }
        uid::POST_MESSAGE_A | uid::POST_MESSAGE_W => {
            let owner = if a0 == 0 {
                Some(pid)
            } else {
                GUI.with(|g| {
                    let i = window_index(g, a0, pid)?;
                    Some(g.windows[i].owner)
                })
            };
            let Some(owner) = owner else {
                set_err(ERROR_INVALID_HANDLE);
                return Win32Action::Value(0);
            };
            GUI.with(|g| {
                g.push_posted(
                    owner,
                    PostedMsg {
                        hwnd: a0,
                        msg: a1 as u32,
                        wparam: a2,
                        lparam: a3,
                        time: now_ms(),
                        x: 0,
                        y: 0,
                    },
                );
            });
            1
        }
        uid::SEND_MESSAGE_A | uid::SEND_MESSAGE_W => {
            let wide = stub_id == uid::SEND_MESSAGE_W;
            if GUI.with(|g| is_sci_window(g, a0, pid)) {
                return Win32Action::Value(sci_window_proc(pid, a0, a1 as u32, a2, a3, wide));
            }
            let ctrl = GUI.with(|g| {
                let i = window_index(g, a0, pid)?;
                if !g.windows[i].kind.is_control() {
                    return None;
                }
                Some(control_proc(g, pid, a0, a1 as u32, a2, a3, wide))
            });
            if let Some(v) = ctrl {
                return Win32Action::Value(v);
            }
            if let Some(v) = builtin_proc(pid, a0, a1 as u32, a2, a3, wide) {
                return Win32Action::Value(v);
            }
            let proc = GUI.with(|g| wndproc_of(g, a0, pid).filter(|&p| p != 0));
            if let Some(proc) = proc
                && redirect_to_wndproc(frame, proc, a0, a1 as u32, a2, a3)
            {
                return Win32Action::Redirect;
            }
            0
        }
        uid::MESSAGE_BOX_A | uid::MESSAGE_BOX_W => {
            let wide = stub_id == uid::MESSAGE_BOX_W;
            return message_box(pid, frame, a1, a2, a3 as u32, wide);
        }
        uid::SET_WINDOW_TEXT_A | uid::SET_WINDOW_TEXT_W => {
            let wide = stub_id == uid::SET_WINDOW_TEXT_W;
            let is_ctrl = GUI.with(|g| {
                window_index(g, a0, pid)
                    .map(|i| g.windows[i].kind.is_control())
                    .unwrap_or(false)
            });
            if is_ctrl {
                let v = GUI.with(|g| control_proc(g, pid, a0, WM_SETTEXT, 0, a1, wide));
                if v != 0 { 1 } else { 0 }
            } else {
                let Some(text) = wide_or_ansi(a1, wide) else {
                    set_err(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                };
                let title = truncate_title(&text);
                let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
                match wid {
                    Some(wid) => {
                        if window::set_title(wid as u64, pid, &title) {
                            1
                        } else {
                            set_err(ERROR_INVALID_PARAMETER);
                            0
                        }
                    }
                    None => {
                        set_err(ERROR_INVALID_HANDLE);
                        0
                    }
                }
            }
        }
        uid::GET_WINDOW_TEXT_A | uid::GET_WINDOW_TEXT_W => {
            let wide = stub_id == uid::GET_WINDOW_TEXT_W;
            let text = GUI.with(|g| {
                let i = window_index(g, a0, pid)?;
                if g.windows[i].kind.is_control() {
                    Some(g.windows[i].text.clone())
                } else {
                    None
                }
            });
            let text = match text {
                Some(t) => t,
                None => {
                    let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
                    match wid.and_then(|w| window::info(w)) {
                        Some(info) => info.title,
                        None => {
                            set_err(ERROR_INVALID_HANDLE);
                            return Win32Action::Value(0);
                        }
                    }
                }
            };
            write_text_to(a1, a2, &text, wide)
        }
        uid::GET_WINDOW_TEXT_LENGTH_A | uid::GET_WINDOW_TEXT_LENGTH_W => {
            let wide = stub_id == uid::GET_WINDOW_TEXT_LENGTH_W;
            let text = GUI.with(|g| {
                let i = window_index(g, a0, pid)?;
                if g.windows[i].kind.is_control() {
                    Some(g.windows[i].text.clone())
                } else {
                    None
                }
            });
            let text = match text {
                Some(t) => t,
                None => {
                    let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
                    match wid.and_then(|w| window::info(w)) {
                        Some(info) => info.title,
                        None => {
                            set_err(ERROR_INVALID_HANDLE);
                            return Win32Action::Value(0);
                        }
                    }
                }
            };
            if wide {
                api::wide_units(&text) as u64
            } else {
                text.len() as u64
            }
        }
        uid::INVALIDATE_RECT => GUI.with(|g| {
            if let Some(i) = window_index(g, a0, pid) {
                g.windows[i].paint_pending = true;
                g.windows[i].erase_pending = a2 != 0;
                let parent = g.windows[i].parent;
                if parent != 0 {
                    g.repaints.push(parent);
                }
                1
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }),
        uid::BEGIN_PAINT => begin_paint(pid, a0, a1),
        uid::END_PAINT => end_paint(pid, a0, a1),
        uid::GET_CLIENT_RECT => {
            let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
            match wid.and_then(|w| window::info(w)) {
                Some(info) => {
                    let mut raw = [0u8; 16];
                    raw[0..4].copy_from_slice(&0i32.to_le_bytes());
                    raw[4..8].copy_from_slice(&0i32.to_le_bytes());
                    raw[8..12].copy_from_slice(&info.w.to_le_bytes());
                    raw[12..16].copy_from_slice(&info.h.to_le_bytes());
                    if api::wr_bytes(a1, &raw) { 1 } else { 0 }
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::GET_WINDOW_RECT => {
            let wid = GUI.with(|g| window_index(g, a0, pid).map(|i| g.windows[i].wid));
            match wid.and_then(|w| window::info(w)) {
                Some(info) => {
                    let mut raw = [0u8; 16];
                    raw[0..4].copy_from_slice(&info.x.to_le_bytes());
                    raw[4..8].copy_from_slice(&info.y.to_le_bytes());
                    raw[8..12].copy_from_slice(&(info.x + info.w).to_le_bytes());
                    raw[12..16]
                        .copy_from_slice(&(info.y + crate::ui::theme::TITLEBAR_H + info.h).to_le_bytes());
                    if api::wr_bytes(a1, &raw) { 1 } else { 0 }
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::SET_FOCUS => {
            let r = GUI.with(|g| {
                let i = window_index(g, a0, pid)?;
                if g.windows[i].kind.is_control() {
                    let parent = g.windows[i].parent;
                    let pi = window_index(g, parent, pid)?;
                    let old = g.windows[pi].focus_child;
                    g.windows[pi].focus_child = a0;
                    g.repaints.push(parent);
                    Some(old)
                } else {
                    Some(0)
                }
            });
            match r {
                Some(old) => old,
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::GET_SYSTEM_METRICS => {
            let (sw, sh) = window::screen_size();
            let v: i32 = match a0 as u32 {
                0 => sw,
                1 => sh,
                2 | 10 => 16,
                3 | 9 => 16,
                4 => crate::ui::theme::TITLEBAR_H,
                5 | 6 => 1,
                7 | 8 => 3,
                11 | 12 | 13 | 14 => 32,
                15 => 20,
                16 => sw,
                17 => sh - crate::ui::theme::TITLEBAR_H,
                _ => 0,
            };
            v as i32 as u64
        }
        uid::LOAD_CURSOR_A => DUMMY_CURSOR,
        uid::LOAD_ICON_A => DUMMY_ICON,
        // --- menus ---
        uid::CREATE_MENU | uid::CREATE_POPUP_MENU => GUI.with(|g| {
            if g.menus.len() >= MAX_MENUS {
                set_err(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
            let handle = HMENU_BASE + g.next_menu;
            g.next_menu += 1;
            g.menus.push(MenuObj {
                handle,
                owner: pid,
                popup: stub_id == uid::CREATE_POPUP_MENU,
                items: Vec::new(),
            });
            handle
        }),
        uid::DESTROY_MENU => GUI.with(|g| {
            if let Some(i) = g.menus.iter().position(|m| m.handle == a0 && m.owner == pid) {
                g.menus.remove(i);
                1
            } else {
                0
            }
        }),
        uid::APPEND_MENU_A | uid::APPEND_MENU_W => {
            let wide = stub_id == uid::APPEND_MENU_W;
            let flags = a1 as u32;
            let text = widestr(a3, wide).unwrap_or_default();
            GUI.with(|g| {
                let Some(mi) = g.menus.iter().position(|m| m.handle == a0 && m.owner == pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                if g.menus[mi].items.len() >= 32 {
                    return 0;
                }
                let item = if flags & MF_SEPARATOR != 0 {
                    MenuItem {
                        id: 0,
                        text: String::new(),
                        submenu: 0,
                        enabled: false,
                        checked: false,
                        sep: true,
                    }
                } else if flags & MF_POPUP != 0 {
                    if !g.menus.iter().any(|m| m.handle == a2 && m.owner == pid) {
                        set_err(ERROR_INVALID_HANDLE);
                        return 0;
                    }
                    MenuItem {
                        id: 0,
                        text,
                        submenu: a2,
                        enabled: flags & (MF_GRAYED | MF_DISABLED) == 0,
                        checked: flags & MF_CHECKED != 0,
                        sep: false,
                    }
                } else {
                    MenuItem {
                        id: a2 as u32,
                        text,
                        submenu: 0,
                        enabled: flags & (MF_GRAYED | MF_DISABLED) == 0,
                        checked: flags & MF_CHECKED != 0,
                        sep: false,
                    }
                };
                g.menus[mi].items.push(item);
                1
            })
        }
        uid::SET_MENU => {
            let menu = a1;
            let ok = GUI.with(|g| {
                let Some(i) = window_index(g, a0, pid) else {
                    return false;
                };
                if menu == 0 {
                    g.windows[i].menu = 0;
                    g.windows[i].menu_open = -1;
                } else if g.menus.iter().any(|m| m.handle == menu && m.owner == pid) {
                    g.windows[i].menu = menu;
                } else {
                    return false;
                }
                g.repaints.push(a0);
                true
            });
            if ok {
                1
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }
        uid::GET_MENU => GUI.with(|g| {
            window_index(g, a0, pid)
                .map(|i| g.windows[i].menu)
                .unwrap_or(0)
        }),
        uid::TRACK_POPUP_MENU => {
            let hmenu = a0;
            let x = a2 as i32;
            let y = a3 as i32;
            let hwnd = stack_arg(frame, 6);
            let ok = GUI.with(|g| {
                let Some(i) = window_index(g, hwnd, pid) else {
                    return false;
                };
                if !g.menus.iter().any(|m| m.handle == hmenu && m.owner == pid) {
                    return false;
                }
                g.windows[i].track_popup = Some((hmenu, x, y));
                g.windows[i].menu_hover = -1;
                g.repaints.push(hwnd);
                true
            });
            if ok { 1 } else { 0 }
        }
        uid::ENABLE_MENU_ITEM | uid::CHECK_MENU_ITEM => {
            let item = a1 as u32;
            let flags = a2 as u32;
            GUI.with(|g| {
                let by_pos = flags & MF_BYPOSITION != 0;
                let Some((mi, ii)) = menu_find_item(g, pid, a0, item, by_pos) else {
                    return u64::MAX;
                };
                let old = if stub_id == uid::ENABLE_MENU_ITEM {
                    let old = if g.menus[mi].items[ii].enabled { MF_ENABLED } else { MF_GRAYED };
                    g.menus[mi].items[ii].enabled = flags & (MF_GRAYED | MF_DISABLED) == 0;
                    old as u64
                } else {
                    let old = if g.menus[mi].items[ii].checked { MF_CHECKED } else { 0 };
                    g.menus[mi].items[ii].checked = flags & MF_CHECKED != 0;
                    old as u64
                };
                menu_repaint(g, pid, a0);
                old
            })
        }
        uid::GET_SUB_MENU => GUI.with(|g| {
            g.menus
                .iter()
                .find(|m| m.handle == a0 && m.owner == pid)
                .and_then(|m| m.items.get(a1 as usize))
                .map(|it| it.submenu)
                .unwrap_or(0)
        }),
        uid::GET_MENU_ITEM_COUNT => GUI.with(|g| {
            match g.menus.iter().find(|m| m.handle == a0 && m.owner == pid) {
                Some(m) => m.items.len() as u64,
                None => u64::MAX,
            }
        }),
        // --- dialogs ---
        uid::DIALOG_BOX_PARAM_A | uid::DIALOG_BOX_PARAM_W => {
            let lparam = stack_arg(frame, 5);
            let dlgproc = a3;
            if dlgproc == 0 || a1 < 0x10000 {
                set_err(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(u64::MAX);
            }
            let Some(tpl) = parse_dialog_template(a1) else {
                set_err(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(u64::MAX);
            };
            let Some(hwnd) = create_dialog(pid, &tpl, dlgproc) else {
                set_err(ERROR_NOT_ENOUGH_MEMORY);
                return Win32Action::Value(u64::MAX);
            };
            GUI.with(|g| {
                if g.dialogs.len() >= MAX_DIALOGS {
                    g.dialogs.remove(0);
                }
                g.dialogs.push(DialogState {
                    owner: pid,
                    hwnd,
                    dlgproc,
                    kind: DlgKind::Dialog,
                    result: 0,
                    ended: false,
                });
            });
            paint_chrome(pid, hwnd, true);
            flush_repaints();
            if redirect_to_dlgproc(frame, dlgproc, hwnd, WM_INITDIALOG, 0, lparam) {
                return Win32Action::Redirect;
            }
            0
        }
        uid::END_DIALOG => {
            let res = a1 as i32;
            let wid = GUI.with(|g| {
                let idx = g
                    .dialogs
                    .iter()
                    .rposition(|d| d.owner == pid && d.hwnd == a0)?;
                g.dialogs[idx].ended = true;
                g.dialogs[idx].result = res;
                let hwnd = g.dialogs[idx].hwnd;
                let wi = window_index(g, hwnd, pid)?;
                let wid = g.windows[wi].wid;
                g.windows[wi].destroyed = true;
                g.windows[wi].visible = false;
                for w in g.windows.iter_mut() {
                    if w.parent == hwnd {
                        w.destroyed = true;
                        w.visible = false;
                    }
                }
                Some(wid)
            });
            match wid {
                Some(wid) => {
                    if wid != 0 {
                        let _ = window::close_owned(wid as u64, pid);
                    }
                    1
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::GET_DLG_ITEM => GUI.with(|g| {
            find_child(g, pid, a0, a1 as u32)
                .map(|i| g.windows[i].hwnd)
                .unwrap_or(0)
        }),
        uid::SET_DLG_ITEM_TEXT_A | uid::SET_DLG_ITEM_TEXT_W => {
            let wide = stub_id == uid::SET_DLG_ITEM_TEXT_W;
            let child = GUI.with(|g| {
                find_child(g, pid, a0, a1 as u32).map(|i| g.windows[i].hwnd)
            });
            match child {
                Some(ch) => {
                    let v = GUI.with(|g| control_proc(g, pid, ch, WM_SETTEXT, 0, a2, wide));
                    if v != 0 { 1 } else { 0 }
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::GET_DLG_ITEM_TEXT_A | uid::GET_DLG_ITEM_TEXT_W => {
            let wide = stub_id == uid::GET_DLG_ITEM_TEXT_W;
            let text = GUI.with(|g| {
                find_child(g, pid, a0, a1 as u32).map(|i| g.windows[i].text.clone())
            });
            match text {
                Some(t) => write_text_to(a2, a3, &t, wide),
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        uid::IS_DLG_BUTTON_CHECKED => GUI.with(|g| {
            match find_child(g, pid, a0, a1 as u32) {
                Some(i) => {
                    if g.windows[i].checked { 1 } else { 0 }
                }
                None => 0,
            }
        }),
        uid::CHECK_DLG_BUTTON => {
            let state = a2 != 0;
            GUI.with(|g| {
                let Some(i) = find_child(g, pid, a0, a1 as u32) else {
                    return 0;
                };
                g.windows[i].checked = state;
                let parent = g.windows[i].parent;
                g.repaints.push(parent);
                1
            })
        }
        uid::DIALOG_PUMP => return dialog_pump(pid, frame),
        _ => {
            set_err(ERROR_INVALID_PARAMETER);
            u64::MAX
        }
    };
    Win32Action::Value(ret)
}


fn message_box(pid: u32, frame: &mut InterruptFrame, text_ptr: u64, caption_ptr: u64, utype: u32, wide: bool) -> Win32Action {
    let text = wide_or_ansi(text_ptr, wide).unwrap_or_default();
    let caption = wide_or_ansi(caption_ptr, wide).unwrap_or_default();
    if stubs::trace_enabled() {
        crate::serial::_print(core::format_args!(
            "[W32] MessageBox caption={:?} text={:?}
",
            caption.chars().take(40).collect::<String>(),
            text.chars().take(90).collect::<String>()
        ));
        crate::win32::seh::trace_callers(frame, 6);
    }
    let caption = if caption.is_empty() {
        String::from("MessageBox")
    } else {
        caption
    };
    let chars = text.chars().count() as i32;
    let w = (chars * GLYPH_W + 48).clamp(200, 420) as u32;
    let h = 120u32;
    let title = truncate_title(&caption);
    let wid = window::create_current(&title, w, h);
    if wid == u64::MAX {
        set_err(ERROR_NOT_ENOUGH_MEMORY);
        return Win32Action::Value(IDCANCEL);
    }
    let hwnd = GUI.with(|g| {
        if g.windows.len() >= MAX_GUI_WINDOWS {
            return 0;
        }
        let hwnd = HWND_BASE + g.next_hwnd;
        g.next_hwnd += 1;
        g.windows.push(W32Window {
            hwnd,
            owner: pid,
            wid: wid as u32,
            wndproc: 0,
            kind: WKind::MsgBox,
            parent: 0,
            id: 0,
            style: utype,
            text,
            list: Vec::new(),
            sel: -1,
            checked: false,
            pressed: false,
            enabled: true,
            rect: (0, 0, 0, 0),
            visible: true,
            destroyed: false,
            paint_pending: true,
            erase_pending: false,
            focus_child: 0,
            menu: 0,
            menu_open: -1,
            menu_hover: -1,
            track_popup: None,
        });
        if g.dialogs.len() >= MAX_DIALOGS {
            g.dialogs.remove(0);
        }
        g.dialogs.push(DialogState {
            owner: pid,
            hwnd,
            dlgproc: 0,
            kind: DlgKind::MsgBox,
            result: IDOK as i32,
            ended: false,
        });
        hwnd
    });
    if hwnd == 0 {
        let _ = window::close_owned(wid, pid);
        return Win32Action::Value(0);
    }
    paint_chrome(pid, hwnd, true);
    flush_repaints();
    let pump = pump_stub_addr();
    if pump == 0 {
        return Win32Action::Value(IDOK);
    }
    frame.rip = pump;
    frame.rax = 0;
    Win32Action::Redirect
}


fn register_class(pid: u32, ptr: u64, wide: bool) -> u64 {
    let mut raw = [0u8; 72];
    if ptr == 0 || !api::rd_bytes(ptr, &mut raw) {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let wndproc = le64(&raw, 8);
    let hicon = le64(&raw, 32);
    let hcursor = le64(&raw, 40);
    let bg = le64(&raw, 48);
    let name_ptr = le64(&raw, 64);
    let Some(name) = widestr(name_ptr, wide) else {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if name.is_empty() {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    }
    GUI.with(|g| {
        if let Some(atom) = g
            .classes
            .iter()
            .find(|c| c.owner == pid && c.name.eq_ignore_ascii_case(&name))
            .map(|c| c.atom)
        {
            set_err(ERROR_CLASS_ALREADY_EXISTS);
            return atom;
        }
        if g.classes.len() >= MAX_CLASSES {
            set_err(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let atom = g.next_atom;
        g.next_atom += 1;
        g.classes.push(ClassDef {
            owner: pid,
            atom,
            name,
            wndproc,
            bg_brush: bg,
            cursor: hcursor,
            icon: hicon,
        });
        atom
    })
}

fn widestr(ptr: u64, wide: bool) -> Option<String> {
    if ptr == 0 {
        return Some(String::new());
    }
    if wide {
        api::rd_wide(ptr, 256)
    } else {
        ansi_string(ptr)
    }
}

fn class_arg_name(pid: u32, class_arg: u64, wide: bool) -> Option<String> {
    if class_arg == 0 {
        return None;
    }
    if class_arg < 0x10000 {
        return GUI.with(|g| {
            g.classes
                .iter()
                .find(|c| c.owner == pid && c.atom == class_arg)
                .map(|c| c.name.clone())
        });
    }
    widestr(class_arg, wide)
}

fn standard_class_kind(name: &str) -> Option<WKind> {
    const BLANK: &[&str] = &[
        "SysTabControl32",
        "ToolbarWindow32",
        "ReBarWindow32",
        "tooltips_class32",
        "SysListView32",
        "SysHeader32",
        "SysTreeView32",
        "SysAnimate32",
        "SysLink",
        "SysMonthCal32",
        "SysDateTimePick32",
        "SysIPAddress32",
        "SysPager",
        "msctls_statusbar32",
        "msctls_progress32",
        "msctls_trackbar32",
        "msctls_updown32",
        "msctls_hotkey32",
        "msctls_balloon",
        "ComboBox",
        "ComboBoxEx32",
        "RichEdit20W",
        "RICHEDIT50W",
        "RichEdit",
        "DirectUIHWND",
        "ScrollBar",
    ];
    if name.eq_ignore_ascii_case("static") {
        Some(WKind::Static)
    } else if name.eq_ignore_ascii_case("button") {
        Some(WKind::Button)
    } else if name.eq_ignore_ascii_case("edit") {
        Some(WKind::Edit)
    } else if name.eq_ignore_ascii_case("listbox") {
        Some(WKind::ListBox)
    } else if BLANK.iter().any(|n| n.eq_ignore_ascii_case(name)) {
        Some(WKind::Blank)
    } else {
        None
    }
}

/// A window can own child windows unless it is a built-in control.
fn can_parent(g: &Gui, hwnd: u64, pid: u32) -> bool {
    window_index(g, hwnd, pid)
        .map(|i| !g.windows[i].kind.is_control() && !g.windows[i].destroyed)
        .unwrap_or(false)
}

/// Creates a Scintilla editor child window (kernel-implemented control, no
/// kernel window of its own: the compositor paints it inside its parent).
fn create_sci_child(
    pid: u32,
    frame: &InterruptFrame,
    style: u32,
    parent: u64,
    id: u32,
) -> (u64, u64) {
    let parent_ok = GUI.with(|g| can_parent(g, parent, pid));
    if !parent_ok {
        set_err(ERROR_INVALID_HANDLE);
        return (0, 0);
    }
    let x = stack_arg(frame, 5) as i32;
    let y = stack_arg(frame, 6) as i32;
    let w = stack_arg(frame, 7) as i32;
    let h = stack_arg(frame, 8) as i32;
    let hwnd = GUI.with(|g| {
        if g.windows.len() >= MAX_GUI_WINDOWS {
            set_err(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let hwnd = HWND_BASE + g.next_hwnd;
        g.next_hwnd += 1;
        g.windows.push(W32Window {
            hwnd,
            owner: pid,
            wid: 0,
            wndproc: 0,
            kind: WKind::SciChild,
            parent,
            id,
            style,
            text: String::new(),
            list: Vec::new(),
            sel: -1,
            checked: false,
            pressed: false,
            enabled: true,
            rect: (x, y, w, h),
            visible: style & WS_VISIBLE != 0,
            destroyed: false,
            paint_pending: false,
            erase_pending: false,
            focus_child: 0,
            menu: 0,
            menu_open: -1,
            menu_hover: -1,
            track_popup: None,
        });
        if let Some(pi) = window_index(g, parent, pid) {
            g.windows[pi].paint_pending = true;
            g.repaints.push(parent);
        }
        hwnd
    });
    if hwnd == 0 {
        return (0, 0);
    }
    crate::win32::sci::create(hwnd, pid);
    (hwnd, 0)
}

fn create_window_ex(
    pid: u32,
    frame: &InterruptFrame,
    _exstyle: u64,
    class_arg: u64,
    title_ptr: u64,
    style: u64,
    wide: bool,
) -> (u64, u64) {
    if task::current_caps() & crate::sandbox::CAP_GUI == 0 {
        set_err(ERROR_ACCESS_DENIED);
        return (0, 0);
    }
    let style = style as u32;
    let Some(class_name) = class_arg_name(pid, class_arg, wide) else {
        set_err(ERROR_CLASS_DOES_NOT_EXIST);
        return (0, 0);
    };
    let parent = stack_arg(frame, 9);
    let id_or_menu = stack_arg(frame, 10);
    let is_child = style & WS_CHILD != 0
        || (parent != 0
            && GUI.with(|g| {
                window_index(g, parent, pid)
                    .map(|i| g.windows[i].kind.is_top())
                    .unwrap_or(false)
            }));
    if is_child {
        let Some(kind) = standard_class_kind(&class_name) else {
            // Application-defined child class (e.g. the editor's "Scintilla"):
            // create a kernel window so it has a surface, receives WM_PAINT and
            // input events, and `GetDC(child)` works.
            let custom = GUI.with(|g| class_lookup(g, pid, class_arg, wide));
            let Some((cn, wndproc, _bg)) = custom else {
                if stubs::trace_enabled() {
                    crate::serial::_print(core::format_args!(
                        "[W32] child class not found: arg={:#x} name={}
",
                        class_arg, class_name
                    ));
                }
                set_err(ERROR_CLASS_DOES_NOT_EXIST);
                return (0, 0);
            };
            if cn.eq_ignore_ascii_case("Scintilla") {
                return create_sci_child(pid, frame, style, parent, id_or_menu as u32);
            }
            let parent_ok = GUI.with(|g| can_parent(g, parent, pid));
            if !parent_ok {
                set_err(ERROR_INVALID_HANDLE);
                return (0, 0);
            }
            let title = match widestr(title_ptr, wide) {
                Some(t) => truncate_title(&t),
                None => String::new(),
            };
            let x = stack_arg(frame, 5) as i32;
            let y = stack_arg(frame, 6) as i32;
            let mut w = stack_arg(frame, 7) as i32;
            let mut h = stack_arg(frame, 8) as i32;
            if w <= 0 {
                w = 320;
            }
            if h <= 0 {
                h = 200;
            }
            let vis = style & WS_VISIBLE != 0;
            let hwnd = GUI.with(|g| {
                if g.windows.len() >= MAX_GUI_WINDOWS {
                    set_err(ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
                let hwnd = HWND_BASE + g.next_hwnd;
                g.next_hwnd += 1;
                g.windows.push(W32Window {
                    hwnd,
                    owner: pid,
                    wid: 0,
                    wndproc,
                    kind: WKind::CustomChild,
                    parent,
                    id: id_or_menu as u32,
                    style,
                    text: title,
                    list: Vec::new(),
                    sel: -1,
                    checked: false,
                    pressed: false,
                    enabled: style & WS_DISABLED == 0,
                    rect: (x, y, w, h),
                    visible: vis,
                    destroyed: false,
                    paint_pending: true,
                    erase_pending: true,
                    focus_child: 0,
                    menu: 0,
                    menu_open: -1,
                    menu_hover: -1,
                    track_popup: None,
                });
                hwnd
            });
            if hwnd == 0 {
                return (0, 0);
            }
            return (hwnd, wndproc);
        };
        let parent_ok = GUI.with(|g| can_parent(g, parent, pid));
        if !parent_ok {
            set_err(ERROR_INVALID_HANDLE);
            return (0, 0);
        }
        let title = match widestr(title_ptr, wide) {
            Some(t) => truncate_ctrl(&t, MAX_CTRL_TEXT),
            None => String::new(),
        };
        let x = stack_arg(frame, 5) as i32;
        let y = stack_arg(frame, 6) as i32;
        let mut w = stack_arg(frame, 7) as i32;
        let mut h = stack_arg(frame, 8) as i32;
        if w <= 0 {
            w = 80;
        }
        if h <= 0 {
            h = 20;
        }
        return GUI.with(|g| {
            if g.windows.len() >= MAX_GUI_WINDOWS {
                set_err(ERROR_NOT_ENOUGH_MEMORY);
                return (0, 0);
            }
            let hwnd = HWND_BASE + g.next_hwnd;
            g.next_hwnd += 1;
            g.windows.push(W32Window {
                hwnd,
                owner: pid,
                wid: 0,
                wndproc: 0,
                kind,
                parent,
                id: id_or_menu as u32,
                style,
                text: title,
                list: Vec::new(),
                sel: -1,
                checked: false,
                pressed: false,
                enabled: style & WS_DISABLED == 0,
                rect: (x, y, w, h),
                visible: style & WS_VISIBLE != 0,
                destroyed: false,
                paint_pending: false,
                erase_pending: false,
                focus_child: 0,
                menu: 0,
                menu_open: -1,
                menu_hover: -1,
                track_popup: None,
            });
            if let Some(pi) = window_index(g, parent, pid) {
                g.windows[pi].paint_pending = true;
            }
            g.repaints.push(parent);
            (hwnd, 0)
        });
    }
    let Some((_class_name, wndproc, _bg)) = GUI.with(|g| class_lookup(g, pid, class_arg, wide)) else {
        set_err(ERROR_CLASS_DOES_NOT_EXIST);
        return (0, 0);
    };
    let title = match widestr(title_ptr, wide) {
        Some(t) => truncate_title(&t),
        None => String::new(),
    };
    let mut w = stack_arg(frame, 7) as u32 as i32;
    let mut h = stack_arg(frame, 8) as u32 as i32;
    if w <= 0 || w == 0x8000_0000u32 as i32 {
        w = 320;
    }
    if h <= 0 || h == 0x8000_0000u32 as i32 {
        h = 200;
    }
    let w = w.clamp(8, window::MAX_WIN_W as i32) as u32;
    let h = h.clamp(8, window::MAX_WIN_H as i32) as u32;
    let wid = window::create_current(&title, w, h);
    if wid == u64::MAX {
        set_err(ERROR_NOT_ENOUGH_MEMORY);
        return (0, 0);
    }
    let menu = id_or_menu;
    let hwnd = GUI.with(|g| {
        if g.windows.len() >= MAX_GUI_WINDOWS {
            set_err(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let has_menu = menu >= HMENU_BASE
            && g.menus.iter().any(|m| m.handle == menu && m.owner == pid);
        let hwnd = HWND_BASE + g.next_hwnd;
        g.next_hwnd += 1;
        g.windows.push(W32Window {
            hwnd,
            owner: pid,
            wid: wid as u32,
            wndproc,
            kind: WKind::Top,
            parent: 0,
            id: 0,
            style,
            text: title.clone(),
            list: Vec::new(),
            sel: -1,
            checked: false,
            pressed: false,
            enabled: true,
            rect: (0, 0, 0, 0),
            visible: true,
            destroyed: false,
            paint_pending: true,
            erase_pending: true,
            focus_child: 0,
            menu: if has_menu { menu } else { 0 },
            menu_open: -1,
            menu_hover: -1,
            track_popup: None,
        });
        hwnd
    });
    (hwnd, wndproc)
}

fn begin_paint(pid: u32, hwnd: u64, lp_paint: u64) -> u64 {
    let info = GUI.with(|g| {
        let i = window_index(g, hwnd, pid)?;
        if g.windows[i].destroyed {
            return None;
        }
        g.windows[i].paint_pending = false;
        let erase = g.windows[i].erase_pending;
        g.windows[i].erase_pending = false;
        let wid = g.windows[i].wid;
        Some((wid, erase))
    });
    let Some((wid, erase)) = info else {
        set_err(ERROR_INVALID_HANDLE);
        return 0;
    };
    let Some(win_info) = window::info(wid) else {
        set_err(ERROR_INVALID_HANDLE);
        return 0;
    };
    let (w, h) = (win_info.w, win_info.h);
    let hdc = GUI.with(|g| {
        if g.dcs.len() >= MAX_DCS {
            return 0;
        }
        let hdc = HDC_BASE + g.next_hdc;
        g.next_hdc += 1;
        g.dcs.push(DcState {
            hdc,
            owner: pid,
            hwnd,
            wid,
            memory: false,
            w,
            h,
            buf: Vec::new(),
            brush: 0,
            text_color: 0x00FF_FFFF,
            bk_color: 0,
            bk_mode: OPAQUE,
        });
        hdc
    });
    if hdc == 0 {
        set_err(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    let mut ps = [0u8; 72];
    ps[0..8].copy_from_slice(&hdc.to_le_bytes());
    ps[8..12].copy_from_slice(&(if erase { 1u32 } else { 0 }).to_le_bytes());
    ps[12..16].copy_from_slice(&0i32.to_le_bytes());
    ps[16..20].copy_from_slice(&0i32.to_le_bytes());
    ps[20..24].copy_from_slice(&w.to_le_bytes());
    ps[24..28].copy_from_slice(&h.to_le_bytes());
    let _ = api::wr_bytes(lp_paint, &ps);
    hdc
}

fn end_paint(pid: u32, hwnd: u64, lp_paint: u64) -> u64 {
    let mut raw = [0u8; 8];
    if lp_paint == 0 || !api::rd_bytes(lp_paint, &mut raw) {
        set_err(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let hdc = u64::from_le_bytes(raw);
    let wid = GUI.with(|g| {
        let i = g.dcs.iter().position(|d| d.hdc == hdc && d.owner == pid)?;
        let wid = g.dcs[i].wid;
        g.dcs.remove(i);
        Some(wid)
    });
    match wid {
        Some(wid) => {
            if hwnd != 0 {
                paint_chrome(pid, hwnd, false);
            }
            let _ = window::present(wid as u64, pid);
            1
        }
        None => {
            set_err(ERROR_INVALID_HANDLE);
            0
        }
    }
}

// --- gdi32 dispatch -----------------------------------------------------------

/// Borrowed drawing destination: the shared window surface or an in-memory DC.
enum Target<'a> {
    Window { va: u64, w: i32, h: i32 },
    Buffer { buf: &'a mut Vec<u32>, w: i32, h: i32 },
}

impl<'a> Target<'a> {
    fn size(&self) -> (i32, i32) {
        match self {
            Target::Window { w, h, .. } => (*w, *h),
            Target::Buffer { w, h, .. } => (*w, *h),
        }
    }

    fn read_row(&self, x: i32, y: i32, out: &mut [u32]) -> bool {
        let (w, h) = self.size();
        if y < 0 || y >= h || x < 0 || x + out.len() as i32 > w {
            return false;
        }
        match self {
            Target::Window { va, w: tw, .. } => {
                let off = (y as u64 * *tw as u64 + x as u64) * 4;
                let mut raw = vec![0u8; out.len() * 4];
                if !task::copy_from_current(*va + off, &mut raw) {
                    return false;
                }
                for (i, v) in out.iter_mut().enumerate() {
                    *v = u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
                }
                true
            }
            Target::Buffer { buf, w: tw, .. } => {
                let base = y as usize * *tw as usize + x as usize;
                let src = buf.as_slice();
                for (i, v) in out.iter_mut().enumerate() {
                    *v = src[base + i];
                }
                true
            }
        }
    }

    fn write_row(&mut self, x: i32, y: i32, row: &[u32]) -> bool {
        let (w, h) = self.size();
        if y < 0 || y >= h || x < 0 || x + row.len() as i32 > w {
            return false;
        }
        match self {
            Target::Window { va, w: tw, .. } => {
                let off = (y as u64 * *tw as u64 + x as u64) * 4;
                let mut raw = vec![0u8; row.len() * 4];
                for (i, v) in row.iter().enumerate() {
                    raw[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
                task::copy_to_current(*va + off, &raw)
            }
            Target::Buffer { buf, w: tw, .. } => {
                let base = y as usize * *tw as usize + x as usize;
                let dst = buf.as_mut_slice();
                dst[base..base + row.len()].copy_from_slice(row);
                true
            }
        }
    }
}

fn dc_size(g: &Gui, idx: usize, pid: u32) -> Option<(i32, i32)> {
    let dc = g.dcs.get(idx)?;
    if dc.owner != pid {
        return None;
    }
    if dc.memory {
        Some((dc.w, dc.h))
    } else {
        let info = window::info(dc.wid)?;
        Some((info.w, info.h))
    }
}

fn with_target<R>(
    g: &mut Gui,
    idx: usize,
    pid: u32,
    f: impl FnOnce(&mut Target) -> R,
) -> Option<R> {
    let dc = g.dcs.get(idx)?;
    if dc.owner != pid {
        return None;
    }
    if dc.memory {
        let (w, h) = (g.dcs[idx].w, g.dcs[idx].h);
        let mut t = Target::Buffer {
            buf: &mut g.dcs[idx].buf,
            w,
            h,
        };
        Some(f(&mut t))
    } else {
        let wid = g.dcs[idx].wid;
        let (va, _len, sw, sh) = window::surface_info(wid as u64, pid)?;
        let mut t = Target::Window {
            va,
            w: sw as i32,
            h: sh as i32,
        };
        Some(f(&mut t))
    }
}

fn dc_index(g: &Gui, hdc: u64, pid: u32) -> Option<usize> {
    g.dcs.iter().position(|d| d.hdc == hdc && d.owner == pid)
}

fn brush_color(g: &Gui, handle: u64) -> Option<u32> {
    if (STOCK_BASE..STOCK_END).contains(&handle) {
        return match handle - STOCK_BASE {
            0 => Some(0x00FF_FFFF),
            1 => Some(0x00C0_C0C0),
            2 => Some(0x0080_8080),
            3 => Some(0x0040_4040),
            4 => Some(0x0000_0000),
            5 => None,
            _ => Some(0x0000_0000),
        };
    }
    g.brushes
        .iter()
        .find(|b| b.handle == handle)
        .map(|b| b.color)
}

fn tgt_fill(t: &mut Target, x0: i32, y0: i32, x1: i32, y1: i32, color: u32) {
    let (w, h) = t.size();
    let x0 = x0.max(0);
    let y0 = y0.max(0);
    let x1 = x1.min(w);
    let y1 = y1.min(h);
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let row = vec![color; (x1 - x0) as usize];
    for y in y0..y1 {
        let _ = t.write_row(x0, y, &row);
    }
}

fn tgt_text(
    t: &mut Target,
    x: i32,
    y: i32,
    text: &str,
    color: u32,
    bk: u32,
    bk_mode: u32,
    clip: (i32, i32, i32, i32),
) {
    let (tw, th) = t.size();
    let (cl, ct, cr, cb) = clip;
    let mut px = x;
    for ch in text.chars() {
        let g = crate::font::glyph(ch);
        for gy in 0..GLYPH_H {
            let py = y + gy;
            if py < 0 || py >= th || py < ct || py >= cb {
                continue;
            }
            let gx0 = px.max(0).max(cl);
            let gx1 = (px + GLYPH_W).min(tw).min(cr);
            if gx0 >= gx1 {
                continue;
            }
            let len = (gx1 - gx0) as usize;
            let mut row = vec![0u32; len];
            if !t.read_row(gx0, py, &mut row) {
                continue;
            }
            for (i, v) in row.iter_mut().enumerate() {
                let gxx = gx0 + i as i32 - px;
                if gxx < 0 || gxx >= GLYPH_W {
                    continue;
                }
                let a = g[gy as usize * crate::font::GLYPH_WIDTH + gxx as usize] as u32;
                if a == 0 {
                    if bk_mode == OPAQUE {
                        *v = bk;
                    }
                } else {
                    let base = if bk_mode == OPAQUE { bk } else { *v };
                    *v = blend(base, color, a);
                }
            }
            let _ = t.write_row(gx0, py, &row);
        }
        px += GLYPH_W;
    }
}

fn text_dimensions(text: &str) -> (i32, i32) {
    (text.chars().count() as i32 * GLYPH_W, GLYPH_H)
}

pub fn dispatch_gdi(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let pid = task::current_id();
    let ret: u64 = match stub_id {
        gid::GET_DC => {
            let info = GUI.with(|g| {
                let i = window_index(g, a0, pid)?;
                let wid = g.windows[i].wid;
                Some((a0, wid))
            });
            match info {
                Some((hwnd, wid)) => {
                    let Some(win_info) = window::info(wid) else {
                        set_err(ERROR_INVALID_HANDLE);
                        return Win32Action::Value(0);
                    };
                    GUI.with(|g| {
                        if g.dcs.len() >= MAX_DCS {
                            return 0;
                        }
                        let hdc = HDC_BASE + g.next_hdc;
                        g.next_hdc += 1;
                        g.dcs.push(DcState {
                            hdc,
                            owner: pid,
                            hwnd,
                            wid,
                            memory: false,
                            w: win_info.w,
                            h: win_info.h,
                            buf: Vec::new(),
                            brush: 0,
                            text_color: 0x00FF_FFFF,
                            bk_color: 0,
                            bk_mode: OPAQUE,
                        });
                        hdc
                    })
                }
                None => {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            }
        }
        gid::RELEASE_DC | gid::DELETE_DC => {
            let hdc = if stub_id == gid::DELETE_DC { a0 } else { a1 };
            GUI.with(|g| {
                if let Some(i) = dc_index(g, hdc, pid) {
                    g.dcs.remove(i);
                    1
                } else {
                    set_err(ERROR_INVALID_HANDLE);
                    0
                }
            })
        }
        gid::CREATE_COMPATIBLE_DC => {
            let mut dims = (64i32, 64i32);
            GUI.with(|g| {
                if let Some(i) = dc_index(g, a0, pid)
                    && let Some((w, h)) = dc_size(g, i, pid)
                {
                    dims = (w, h);
                }
            });
            let (w, h) = (dims.0.clamp(8, 1280), dims.1.clamp(8, 1024));
            GUI.with(|g| {
                if g.dcs.len() >= MAX_DCS {
                    set_err(ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
                let hdc = HDC_BASE + g.next_hdc;
                g.next_hdc += 1;
                g.dcs.push(DcState {
                    hdc,
                    owner: pid,
                    hwnd: 0,
                    wid: 0,
                    memory: true,
                    w,
                    h,
                    buf: vec![0u32; (w as usize) * (h as usize)],
                    brush: 0,
                    text_color: 0x00FF_FFFF,
                    bk_color: 0,
                    bk_mode: OPAQUE,
                });
                hdc
            })
        }
        gid::CREATE_SOLID_BRUSH => GUI.with(|g| {
            if g.brushes.len() >= MAX_BRUSHES {
                set_err(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
            let handle = HBRUSH_BASE + g.next_brush;
            g.next_brush += 1;
            g.brushes.push(BrushObj {
                handle,
                owner: pid,
                color: colorref_to_pixel(a0 as u32),
            });
            handle
        }),
        gid::SELECT_OBJECT => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            if a1 == 0 {
                return 0;
            }
            let old = g.dcs[i].brush;
            g.dcs[i].brush = a1;
            old
        }),
        gid::DELETE_OBJECT => GUI.with(|g| {
            if let Some(i) = g
                .brushes
                .iter()
                .position(|b| b.handle == a0 && b.owner == pid)
            {
                g.brushes.remove(i);
                1
            } else if (STOCK_BASE..STOCK_END).contains(&a0) {
                0
            } else {
                set_err(ERROR_INVALID_HANDLE);
                0
            }
        }),
        gid::FILL_RECT => {
            let mut raw = [0u8; 16];
            if a1 == 0 || !api::rd_bytes(a1, &mut raw) {
                set_err(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let left = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let top = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let right = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let bottom = i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let color = match brush_color(g, a2) {
                    Some(c) => c,
                    None => return 1,
                };
                match with_target(g, idx, pid, |t| tgt_fill(t, left, top, right, bottom, color)) {
                    Some(_) => 1,
                    None => 0,
                }
            })
        }
        gid::RECTANGLE => {
            let bottom = stack_arg(frame, 5) as i32;
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let brush = g.dcs[idx].brush;
                let color = brush_color(g, brush).unwrap_or(0x0000_0000);
                let (l, t, r, b) = (a1 as i32, a2 as i32, a3 as i32, bottom);
                if r <= l || b <= t {
                    return 1;
                }
                match with_target(g, idx, pid, |tgt| {
                    tgt_fill(tgt, l, t, r, t + 1, color);
                    tgt_fill(tgt, l, b - 1, r, b, color);
                    tgt_fill(tgt, l, t, l + 1, b, color);
                    tgt_fill(tgt, r - 1, t, r, b, color);
                }) {
                    Some(_) => 1,
                    None => 0,
                }
            })
        }
        gid::TEXT_OUT_A | gid::TEXT_OUT_W => {
            let wide = stub_id == gid::TEXT_OUT_W;
            let cch = stack_arg(frame, 5) as i32;
            let text = match widestr(a3, wide) {
                Some(s) => s,
                None => {
                    set_err(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                }
            };
            let text: String = if cch >= 0 {
                text.chars().take(cch as usize).collect()
            } else {
                text
            };
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let (color, bk, mode) = (g.dcs[idx].text_color, g.dcs[idx].bk_color, g.dcs[idx].bk_mode);
                let clip = match with_target(g, idx, pid, |t| t.size()) {
                    Some((w, h)) => (0, 0, w, h),
                    None => return 0,
                };
                match with_target(g, idx, pid, |t| {
                    tgt_text(t, a1 as i32, a2 as i32, &text, color, bk, mode, clip)
                }) {
                    Some(_) => 1,
                    None => 0,
                }
            })
        }
        gid::DRAW_TEXT_A | gid::DRAW_TEXT_W => {
            let wide = stub_id == gid::DRAW_TEXT_W;
            let cch = a2 as i32;
            let format = stack_arg(frame, 5) as u32;
            let mut raw = [0u8; 16];
            if a3 == 0 || !api::rd_bytes(a3, &mut raw) {
                set_err(ERROR_INVALID_PARAMETER);
                return Win32Action::Value(0);
            }
            let l = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let t = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let r = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let b = i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            let text = match widestr(a1, wide) {
                Some(s) => s,
                None => {
                    set_err(ERROR_INVALID_PARAMETER);
                    return Win32Action::Value(0);
                }
            };
            let text: String = if cch >= 0 {
                text.chars().take(cch as usize).collect()
            } else {
                text
            };
            let (tw, th) = text_dimensions(&text);
            let mut x = l;
            let mut y = t;
            if format & DT_CENTER != 0 {
                x = l + ((r - l) - tw) / 2;
            } else if format & DT_RIGHT != 0 {
                x = r - tw;
            }
            if format & DT_VCENTER != 0 {
                y = t + ((b - t) - th) / 2;
            }
            GUI.with(|g| {
                let Some(idx) = dc_index(g, a0, pid) else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let (color, bk, mode) = (g.dcs[idx].text_color, g.dcs[idx].bk_color, g.dcs[idx].bk_mode);
                match with_target(g, idx, pid, |tgt| {
                    tgt_text(tgt, x, y, &text, color, bk, mode, (l, t, r, b))
                }) {
                    Some(_) => th as u64,
                    None => 0,
                }
            })
        }
        gid::SET_TEXT_COLOR => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            let old = g.dcs[i].text_color;
            g.dcs[i].text_color = colorref_to_pixel(a1 as u32);
            pixel_to_colorref(old) as u64
        }),
        gid::SET_BK_MODE => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            let old = g.dcs[i].bk_mode;
            g.dcs[i].bk_mode = if a1 as u32 == TRANSPARENT { TRANSPARENT } else { OPAQUE };
            old as u64
        }),
        gid::SET_BK_COLOR => GUI.with(|g| {
            let Some(i) = dc_index(g, a0, pid) else {
                set_err(ERROR_INVALID_HANDLE);
                return 0;
            };
            let old = g.dcs[i].bk_color;
            g.dcs[i].bk_color = colorref_to_pixel(a1 as u32);
            pixel_to_colorref(old) as u64
        }),
        gid::BIT_BLT => {
            let cy = stack_arg(frame, 5) as i32;
            let src_hdc = stack_arg(frame, 6);
            let sx = stack_arg(frame, 7) as i32;
            let sy = stack_arg(frame, 8) as i32;
            let dx = a1 as i32;
            let dy = a2 as i32;
            let cx = a3 as i32;
            GUI.with(|g| {
                let (Some(dst_idx), Some(src_idx)) =
                    (dc_index(g, a0, pid), dc_index(g, src_hdc, pid))
                else {
                    set_err(ERROR_INVALID_HANDLE);
                    return 0;
                };
                let (Some((sw, sh)), Some((dw, dh))) =
                    (dc_size(g, src_idx, pid), dc_size(g, dst_idx, pid))
                else {
                    return 0;
                };
                let (mut sx, mut sy, mut dx, mut dy) = (sx, sy, dx, dy);
                let (mut cw, mut ch) = (cx, cy);
                if sx < 0 {
                    dx -= sx;
                    cw += sx;
                    sx = 0;
                }
                if sy < 0 {
                    dy -= sy;
                    ch += sy;
                    sy = 0;
                }
                if dx < 0 {
                    sx -= dx;
                    cw += dx;
                    dx = 0;
                }
                if dy < 0 {
                    sy -= dy;
                    ch += dy;
                    dy = 0;
                }
                cw = cw.min(sw - sx).min(dw - dx);
                ch = ch.min(sh - sy).min(dh - dy);
                if cw <= 0 || ch <= 0 {
                    return 1;
                }
                let mut pixels = Vec::with_capacity((cw as usize) * (ch as usize));
                let ok = with_target(g, src_idx, pid, |t| {
                    for row in 0..ch {
                        let mut line = vec![0u32; cw as usize];
                        if !t.read_row(sx, sy + row, &mut line) {
                            return false;
                        }
                        pixels.extend_from_slice(&line);
                    }
                    true
                });
                if ok != Some(true) {
                    return 0;
                }
                let ok2 = with_target(g, dst_idx, pid, |t| {
                    for row in 0..ch {
                        let start = (row as usize) * (cw as usize);
                        if !t.write_row(dx, dy + row, &pixels[start..start + cw as usize]) {
                            return false;
                        }
                    }
                    true
                });
                if ok2 == Some(true) { 1 } else { 0 }
            })
        }
        gid::GET_STOCK_OBJECT => {
            let idx = a0 as u32 as u64;
            if idx < (STOCK_END - STOCK_BASE) {
                STOCK_BASE + idx
            } else {
                set_err(ERROR_INVALID_PARAMETER);
                0
            }
        }
        _ => {
            set_err(ERROR_INVALID_PARAMETER);
            u64::MAX
        }
    };
    Win32Action::Value(ret)
}

// --- helpers for the extra Win32 DLL surface (`src/win32/extras.rs`) ---------

pub(crate) struct ExtraWin {
    pub hwnd: u64,
    pub parent: u64,
    pub wid: u32,
    pub style: u32,
    pub visible: bool,
    pub enabled: bool,
    pub is_control: bool,
    pub text: String,
    pub wndproc: u64,
    pub id: u32,
    pub rect: (i32, i32, i32, i32),
}

fn extra_win_of(w: &W32Window) -> ExtraWin {
    ExtraWin {
        hwnd: w.hwnd,
        parent: w.parent,
        wid: w.wid,
        style: w.style,
        visible: w.visible && !w.destroyed,
        enabled: w.enabled,
        is_control: w.kind.is_control(),
        text: w.text.clone(),
        wndproc: w.wndproc,
        id: w.id,
        rect: w.rect,
    }
}

pub(super) fn extra_win(pid: u32, hwnd: u64) -> Option<ExtraWin> {
    GUI.with(|g| {
        let i = window_index(g, hwnd, pid)?;
        if g.windows[i].destroyed {
            return None;
        }
        Some(extra_win_of(&g.windows[i]))
    })
}

pub(crate) fn extra_wins(pid: u32) -> Vec<ExtraWin> {
    GUI.with(|g| {
        g.windows
            .iter()
            .filter(|w| w.owner == pid && !w.destroyed)
            .map(extra_win_of)
            .collect()
    })
}

pub(super) fn extra_set_style(pid: u32, hwnd: u64, style: u32) -> bool {
    GUI.with(|g| {
        if let Some(i) = window_index(g, hwnd, pid) {
            g.windows[i].style = style;
            true
        } else {
            false
        }
    })
}

pub(super) fn extra_set_rect(pid: u32, hwnd: u64, rect: (i32, i32, i32, i32)) -> bool {
    GUI.with(|g| {
        if let Some(i) = window_index(g, hwnd, pid) {
            g.windows[i].rect = rect;
            let parent = g.windows[i].parent;
            if parent != 0 {
                g.repaints.push(parent);
            }
            true
        } else {
            false
        }
    })
}

pub(super) fn extra_focus(pid: u32) -> u64 {
    GUI.with(|g| {
        g.windows
            .iter()
            .find(|w| w.owner == pid && !w.destroyed && w.focus_child != 0)
            .map(|w| w.focus_child)
            .unwrap_or(0)
    })
}

pub(super) fn extra_set_focus(pid: u32, hwnd: u64) -> u64 {
    let r = GUI.with(|g| {
        let i = window_index(g, hwnd, pid)?;
        if g.windows[i].kind.is_control() {
            let parent = g.windows[i].parent;
            if let Some(pi) = window_index(g, parent, pid) {
                let old = g.windows[pi].focus_child;
                g.windows[pi].focus_child = hwnd;
                g.repaints.push(parent);
                return Some(old);
            }
        }
        Some(0)
    });
    r.unwrap_or(0)
}

pub(super) fn extra_class_name(pid: u32, hwnd: u64) -> String {
    GUI.with(|g| {
        let Some(i) = window_index(g, hwnd, pid) else {
            return String::new();
        };
        let w = &g.windows[i];
        match w.kind {
            WKind::Static => String::from("Static"),
            WKind::Button => String::from("Button"),
            WKind::Edit => String::from("Edit"),
            WKind::ListBox => String::from("ListBox"),
            WKind::Dialog => String::from("#32770"),
            WKind::MsgBox => String::from("#32770"),
            WKind::SciChild => String::from("Scintilla"),
            WKind::Blank => String::from("SysTabControl32"),
            WKind::Top | WKind::CustomChild => g
                .classes
                .iter()
                .find(|c| c.owner == pid && c.wndproc == w.wndproc)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| String::from("Window")),
        }
    })
}

pub(super) fn extra_text_out(hdc: u64, x: i32, y: i32, text: &str) -> bool {
    let pid = task::current_id();
    GUI.with(|g| {
        let Some(idx) = dc_index(g, hdc, pid) else {
            return false;
        };
        let (color, bk, mode) = (g.dcs[idx].text_color, g.dcs[idx].bk_color, g.dcs[idx].bk_mode);
        let clip = match with_target(g, idx, pid, |t| t.size()) {
            Some((w, h)) => (0, 0, w, h),
            None => return false,
        };
        with_target(g, idx, pid, |t| {
            tgt_text(t, x, y, text, color, bk, mode, clip)
        })
        .is_some()
    })
}

pub(super) fn extra_draw_text(hdc: u64, text: &str, rect: (i32, i32, i32, i32), format: u32) -> i32 {
    let pid = task::current_id();
    let (l, t, r, b) = rect;
    let (tw, th) = text_dimensions(text);
    let mut x = l;
    let mut y = t;
    if format & DT_CENTER != 0 {
        x = l + ((r - l) - tw) / 2;
    } else if format & DT_RIGHT != 0 {
        x = r - tw;
    }
    if format & DT_VCENTER != 0 {
        y = t + ((b - t) - th) / 2;
    }
    GUI.with(|g| {
        let Some(idx) = dc_index(g, hdc, pid) else {
            return 0;
        };
        let (color, bk, mode) = (g.dcs[idx].text_color, g.dcs[idx].bk_color, g.dcs[idx].bk_mode);
        match with_target(g, idx, pid, |tgt| {
            tgt_text(tgt, x, y, text, color, bk, mode, (l, t, r, b))
        }) {
            Some(_) => th,
            None => 0,
        }
    })
}

pub(super) fn extra_measure_text(text: &str) -> (i32, i32) {
    text_dimensions(text)
}

pub(super) fn extra_repaint_window(pid: u32, hwnd: u64) {
    GUI.with(|g| {
        if let Some(i) = window_index(g, hwnd, pid) {
            g.windows[i].paint_pending = true;
            let parent = g.windows[i].parent;
            if parent != 0 {
                g.repaints.push(parent);
            } else {
                g.repaints.push(hwnd);
            }
        }
    });
    flush_repaints();
}

pub(super) fn extra_win_class_has_proc(pid: u32, class_name: &str) -> bool {
    GUI.with(|g| {
        g.classes
            .iter()
            .any(|c| c.owner == pid && c.name.eq_ignore_ascii_case(class_name))
    })
}

/// Creates an in-memory DC sized to the screen, used for `GetDC(NULL)`.
pub(super) fn extra_screen_dc() -> u64 {
    let pid = task::current_id();
    let (sw, sh) = window::screen_size();
    let (w, h) = (sw.clamp(8, 1280), sh.clamp(8, 1024));
    GUI.with(|g| {
        if g.dcs.len() >= MAX_DCS {
            return 0;
        }
        let hdc = HDC_BASE + g.next_hdc;
        g.next_hdc += 1;
        g.dcs.push(DcState {
            hdc,
            owner: pid,
            hwnd: 0,
            wid: 0,
            memory: true,
            w,
            h,
            buf: vec![0u32; (w as usize) * (h as usize)],
            brush: 0,
            text_color: 0x00FF_FFFF,
            bk_color: 0,
            bk_mode: OPAQUE,
        });
        hdc
    })
}
