//! `msvcrt.dll` C runtime stubs: stdio, heap, strings, conversion and misc.
//!
//! Each stub shares the trampoline mechanism of `kernel32.dll` (see `stubs.rs`)
//! on the stub pages at `stubs::CRT_STUB_BASE`. Formatting and string work run
//! kernel-side against the calling task's address space through `api::rd_bytes` /
//! `api::wr_bytes`; files go through the Win32 handle table in `fs.rs`.
//!
//! Functions that call back into user code (`qsort` / `bsearch`) use a
//! continuation trampoline: the comparator returns into a stub that re-enters the
//! kernel with its `eax` result, and the kernel resumes the sort state machine.

use alloc::format;
use alloc::vec::Vec;

use crate::interrupts::{InterruptFrame, TIMER_HZ};
use crate::rtc;
use crate::task;
use crate::vmm;
use crate::win32::api::{self, Win32Action};
use crate::win32::fs;
use crate::win32::stubs::StubDef;

/// First stub id owned by this module (`dispatch` receives `stub_id >= this`).
pub const CRT_ID_BASE: u32 = 4000;

pub mod id {
    // stdio
    pub const PRINTF: u32 = 4000;
    pub const SPRINTF: u32 = 4001;
    pub const SNPRINTF: u32 = 4002;
    pub const VSNPRINTF: u32 = 4003;
    pub const VSPRINTF: u32 = 4004;
    pub const PUTS: u32 = 4005;
    pub const PUTCHAR: u32 = 4006;
    pub const FPUTS: u32 = 4007;
    pub const FPUTC: u32 = 4008;
    pub const FFLUSH: u32 = 4009;
    pub const FGETS: u32 = 4010;
    pub const FOPEN: u32 = 4011;
    pub const FCLOSE: u32 = 4012;
    pub const FREAD: u32 = 4013;
    pub const FWRITE: u32 = 4014;
    pub const FSEEK: u32 = 4015;
    pub const FTELL: u32 = 4016;
    pub const ACRT_IOB_FUNC: u32 = 4017;
    pub const FGETC: u32 = 4018;
    // memory
    pub const MALLOC: u32 = 4020;
    pub const CALLOC: u32 = 4021;
    pub const REALLOC: u32 = 4022;
    pub const FREE: u32 = 4023;
    pub const MSIZE: u32 = 4024;
    // strings
    pub const STRLEN: u32 = 4030;
    pub const STRNLEN: u32 = 4031;
    pub const STRCPY: u32 = 4032;
    pub const STRNCPY: u32 = 4033;
    pub const STRCAT: u32 = 4034;
    pub const STRNCAT: u32 = 4035;
    pub const STRCMP: u32 = 4036;
    pub const STRNCMP: u32 = 4037;
    pub const STRCHR: u32 = 4038;
    pub const STRRCHR: u32 = 4039;
    pub const STRSTR: u32 = 4040;
    pub const STRDUP: u32 = 4041;
    pub const STRTOK: u32 = 4042;
    pub const STRTOK_S: u32 = 4043;
    pub const MEMCPY: u32 = 4044;
    pub const MEMMOVE: u32 = 4045;
    pub const MEMSET: u32 = 4046;
    pub const MEMCMP: u32 = 4047;
    pub const MEMCHR: u32 = 4048;
    pub const STRICMP: u32 = 4049;
    pub const STRNICMP: u32 = 4050;
    // conversion
    pub const ATOI: u32 = 4060;
    pub const ATOL: u32 = 4061;
    pub const ATOLL: u32 = 4062;
    pub const ATOI64: u32 = 4063;
    pub const STRTOL: u32 = 4064;
    pub const STRTOUL: u32 = 4065;
    pub const STRTOLL: u32 = 4066;
    pub const STRTOULL: u32 = 4067;
    pub const ITOA: u32 = 4068;
    pub const I64TOA: u32 = 4069;
    // misc
    pub const QSORT: u32 = 4080;
    pub const BSEARCH: u32 = 4081;
    pub const RAND: u32 = 4082;
    pub const SRAND: u32 = 4083;
    pub const ABS: u32 = 4084;
    pub const LABS: u32 = 4085;
    pub const LLABS: u32 = 4086;
    pub const ISSPACE: u32 = 4087;
    pub const ISDIGIT: u32 = 4088;
    pub const ISALPHA: u32 = 4089;
    pub const ISALNUM: u32 = 4090;
    pub const ISUPPER: u32 = 4091;
    pub const ISLOWER: u32 = 4092;
    pub const ISXDIGIT: u32 = 4093;
    pub const ISPUNCT: u32 = 4094;
    pub const ISPRINT: u32 = 4095;
    pub const ISGRAPH: u32 = 4096;
    pub const ISCNTRL: u32 = 4097;
    pub const TOUPPER: u32 = 4098;
    pub const TOLOWER: u32 = 4099;
    pub const EXIT: u32 = 4100;
    pub const EXIT_FAST: u32 = 4101;
    pub const ABORT: u32 = 4102;
    pub const GETENV: u32 = 4103;
    pub const SYSTEM: u32 = 4104;
    pub const TIME: u32 = 4105;
    pub const CLOCK: u32 = 4106;
    pub const ERRNO: u32 = 4107;
    pub const SET_ERRNO: u32 = 4108;
    pub const GET_ERRNO: u32 = 4109;
    /// Callback-return trampoline dispatch id (qsort / bsearch comparator).
    pub const CALLBACK_STEP: u32 = 4110;
}

pub const CRT_STUBS: &[StubDef] = &[
    // stdio
    StubDef { dll: "msvcrt.dll", name: "printf", id: id::PRINTF },
    StubDef { dll: "msvcrt.dll", name: "sprintf", id: id::SPRINTF },
    StubDef { dll: "msvcrt.dll", name: "snprintf", id: id::SNPRINTF },
    StubDef { dll: "msvcrt.dll", name: "_snprintf", id: id::SNPRINTF },
    StubDef { dll: "msvcrt.dll", name: "vsnprintf", id: id::VSNPRINTF },
    StubDef { dll: "msvcrt.dll", name: "_vsnprintf", id: id::VSNPRINTF },
    StubDef { dll: "msvcrt.dll", name: "vsprintf", id: id::VSPRINTF },
    StubDef { dll: "msvcrt.dll", name: "puts", id: id::PUTS },
    StubDef { dll: "msvcrt.dll", name: "putchar", id: id::PUTCHAR },
    StubDef { dll: "msvcrt.dll", name: "fputs", id: id::FPUTS },
    StubDef { dll: "msvcrt.dll", name: "fputc", id: id::FPUTC },
    StubDef { dll: "msvcrt.dll", name: "fflush", id: id::FFLUSH },
    StubDef { dll: "msvcrt.dll", name: "fgets", id: id::FGETS },
    StubDef { dll: "msvcrt.dll", name: "fopen", id: id::FOPEN },
    StubDef { dll: "msvcrt.dll", name: "fclose", id: id::FCLOSE },
    StubDef { dll: "msvcrt.dll", name: "fread", id: id::FREAD },
    StubDef { dll: "msvcrt.dll", name: "fwrite", id: id::FWRITE },
    StubDef { dll: "msvcrt.dll", name: "fseek", id: id::FSEEK },
    StubDef { dll: "msvcrt.dll", name: "ftell", id: id::FTELL },
    StubDef { dll: "msvcrt.dll", name: "__acrt_iob_func", id: id::ACRT_IOB_FUNC },
    StubDef { dll: "msvcrt.dll", name: "fgetc", id: id::FGETC },
    StubDef { dll: "msvcrt.dll", name: "getc", id: id::FGETC },
    // memory
    StubDef { dll: "msvcrt.dll", name: "malloc", id: id::MALLOC },
    StubDef { dll: "msvcrt.dll", name: "calloc", id: id::CALLOC },
    StubDef { dll: "msvcrt.dll", name: "realloc", id: id::REALLOC },
    StubDef { dll: "msvcrt.dll", name: "free", id: id::FREE },
    StubDef { dll: "msvcrt.dll", name: "_msize", id: id::MSIZE },
    // strings
    StubDef { dll: "msvcrt.dll", name: "strlen", id: id::STRLEN },
    StubDef { dll: "msvcrt.dll", name: "strnlen", id: id::STRNLEN },
    StubDef { dll: "msvcrt.dll", name: "strcpy", id: id::STRCPY },
    StubDef { dll: "msvcrt.dll", name: "strncpy", id: id::STRNCPY },
    StubDef { dll: "msvcrt.dll", name: "strcat", id: id::STRCAT },
    StubDef { dll: "msvcrt.dll", name: "strncat", id: id::STRNCAT },
    StubDef { dll: "msvcrt.dll", name: "strcmp", id: id::STRCMP },
    StubDef { dll: "msvcrt.dll", name: "strncmp", id: id::STRNCMP },
    StubDef { dll: "msvcrt.dll", name: "strchr", id: id::STRCHR },
    StubDef { dll: "msvcrt.dll", name: "strrchr", id: id::STRRCHR },
    StubDef { dll: "msvcrt.dll", name: "strstr", id: id::STRSTR },
    StubDef { dll: "msvcrt.dll", name: "strdup", id: id::STRDUP },
    StubDef { dll: "msvcrt.dll", name: "_strdup", id: id::STRDUP },
    StubDef { dll: "msvcrt.dll", name: "strtok", id: id::STRTOK },
    StubDef { dll: "msvcrt.dll", name: "strtok_s", id: id::STRTOK_S },
    StubDef { dll: "msvcrt.dll", name: "memcpy", id: id::MEMCPY },
    StubDef { dll: "msvcrt.dll", name: "memmove", id: id::MEMMOVE },
    StubDef { dll: "msvcrt.dll", name: "memset", id: id::MEMSET },
    StubDef { dll: "msvcrt.dll", name: "memcmp", id: id::MEMCMP },
    StubDef { dll: "msvcrt.dll", name: "memchr", id: id::MEMCHR },
    StubDef { dll: "msvcrt.dll", name: "_stricmp", id: id::STRICMP },
    StubDef { dll: "msvcrt.dll", name: "strcasecmp", id: id::STRICMP },
    StubDef { dll: "msvcrt.dll", name: "_strnicmp", id: id::STRNICMP },
    // conversion
    StubDef { dll: "msvcrt.dll", name: "atoi", id: id::ATOI },
    StubDef { dll: "msvcrt.dll", name: "atol", id: id::ATOL },
    StubDef { dll: "msvcrt.dll", name: "atoll", id: id::ATOLL },
    StubDef { dll: "msvcrt.dll", name: "_atoi64", id: id::ATOI64 },
    StubDef { dll: "msvcrt.dll", name: "strtol", id: id::STRTOL },
    StubDef { dll: "msvcrt.dll", name: "strtoul", id: id::STRTOUL },
    StubDef { dll: "msvcrt.dll", name: "strtoll", id: id::STRTOLL },
    StubDef { dll: "msvcrt.dll", name: "strtoull", id: id::STRTOULL },
    StubDef { dll: "msvcrt.dll", name: "_itoa", id: id::ITOA },
    StubDef { dll: "msvcrt.dll", name: "_i64toa", id: id::I64TOA },
    // misc
    StubDef { dll: "msvcrt.dll", name: "qsort", id: id::QSORT },
    StubDef { dll: "msvcrt.dll", name: "bsearch", id: id::BSEARCH },
    StubDef { dll: "msvcrt.dll", name: "rand", id: id::RAND },
    StubDef { dll: "msvcrt.dll", name: "srand", id: id::SRAND },
    StubDef { dll: "msvcrt.dll", name: "abs", id: id::ABS },
    StubDef { dll: "msvcrt.dll", name: "labs", id: id::LABS },
    StubDef { dll: "msvcrt.dll", name: "llabs", id: id::LLABS },
    StubDef { dll: "msvcrt.dll", name: "isspace", id: id::ISSPACE },
    StubDef { dll: "msvcrt.dll", name: "isdigit", id: id::ISDIGIT },
    StubDef { dll: "msvcrt.dll", name: "isalpha", id: id::ISALPHA },
    StubDef { dll: "msvcrt.dll", name: "isalnum", id: id::ISALNUM },
    StubDef { dll: "msvcrt.dll", name: "isupper", id: id::ISUPPER },
    StubDef { dll: "msvcrt.dll", name: "islower", id: id::ISLOWER },
    StubDef { dll: "msvcrt.dll", name: "isxdigit", id: id::ISXDIGIT },
    StubDef { dll: "msvcrt.dll", name: "ispunct", id: id::ISPUNCT },
    StubDef { dll: "msvcrt.dll", name: "isprint", id: id::ISPRINT },
    StubDef { dll: "msvcrt.dll", name: "isgraph", id: id::ISGRAPH },
    StubDef { dll: "msvcrt.dll", name: "iscntrl", id: id::ISCNTRL },
    StubDef { dll: "msvcrt.dll", name: "toupper", id: id::TOUPPER },
    StubDef { dll: "msvcrt.dll", name: "tolower", id: id::TOLOWER },
    StubDef { dll: "msvcrt.dll", name: "exit", id: id::EXIT },
    StubDef { dll: "msvcrt.dll", name: "_exit", id: id::EXIT_FAST },
    StubDef { dll: "msvcrt.dll", name: "_Exit", id: id::EXIT_FAST },
    StubDef { dll: "msvcrt.dll", name: "abort", id: id::ABORT },
    StubDef { dll: "msvcrt.dll", name: "getenv", id: id::GETENV },
    StubDef { dll: "msvcrt.dll", name: "system", id: id::SYSTEM },
    StubDef { dll: "msvcrt.dll", name: "time", id: id::TIME },
    StubDef { dll: "msvcrt.dll", name: "_time64", id: id::TIME },
    StubDef { dll: "msvcrt.dll", name: "clock", id: id::CLOCK },
    StubDef { dll: "msvcrt.dll", name: "_errno", id: id::ERRNO },
    StubDef { dll: "msvcrt.dll", name: "__errno", id: id::ERRNO },
    StubDef { dll: "msvcrt.dll", name: "_set_errno", id: id::SET_ERRNO },
    StubDef { dll: "msvcrt.dll", name: "_get_errno", id: id::GET_ERRNO },
    // Internal: callback-return trampoline (never looked up by name).
    StubDef { dll: "internal", name: "__callback_ret", id: crate::win32::stubs::id::CALLBACK_RET_TRAMPOLINE },
];

const ENOENT: u32 = 2;
const ENOMEM: u32 = 12;
const EINVAL: u32 = 22;
const ENOSYS: u32 = 38;

const CRT_STDIN: u64 = 0x3000_0000;
const CRT_STDOUT: u64 = 0x3000_0004;
const CRT_STDERR: u64 = 0x3000_0008;
const CRT_FILE_TAG: u64 = 0x4000_0000;

const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;

const ENV: &[(&str, &str)] = &[
    ("SystemRoot", "C:\\RustOS"),
    ("SystemDrive", "C:"),
    ("PATH", "C:\\bin;C:\\RustOS\\bin"),
    ("OS", "Windows_NT"),
    ("COMPUTERNAME", "RUSTOS"),
];

fn arg(frame: &InterruptFrame, idx: usize) -> u64 {
    match idx {
        1 => frame.r10,
        2 => frame.rdx,
        3 => frame.r8,
        4 => frame.r9,
        n => {
            let off = 0x28 + (n - 5) * 8;
            let mut b = [0u8; 8];
            if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
                u64::from_le_bytes(b)
            } else {
                0
            }
        }
    }
}

fn cstr(addr: u64) -> Vec<u8> {
    api::rd_cstr(addr, 1 << 20).unwrap_or_default()
}

fn read_n(addr: u64, n: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(n.min(4096));
    let mut tmp = [0u8; 512];
    let mut done = 0;
    while done < n {
        let k = (n - done).min(tmp.len());
        if !api::rd_bytes(addr + done as u64, &mut tmp[..k]) {
            return None;
        }
        out.extend_from_slice(&tmp[..k]);
        done += k;
    }
    Some(out)
}

fn rd_u64(addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    if api::rd_bytes(addr, &mut b) {
        Some(u64::from_le_bytes(b))
    } else {
        None
    }
}

fn write_n(addr: u64, data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    api::wr_bytes(addr, data)
}

// --- per-task errno -------------------------------------------------------------

const MAX_ERRNO_SLOTS: usize = 32;
static ERRNO_PAGES: task::IrqLock<[(u32, u64); MAX_ERRNO_SLOTS]> =
    task::IrqLock::new([(0, 0); MAX_ERRNO_SLOTS]);

fn errno_page() -> u64 {
    let pid = task::current_id();
    if pid == 0 {
        return 0;
    }
    let hit = ERRNO_PAGES.with(|t| {
        t.iter()
            .find(|(p, _)| *p == pid)
            .map(|(_, a)| *a)
    });
    if let Some(a) = hit {
        return a;
    }
    let page = task::mmap_current(0, vmm::PAGE, task::PROT_WRITE);
    if page == u64::MAX {
        return 0;
    }
    ERRNO_PAGES.with(|t| {
        for slot in t.iter_mut() {
            if slot.0 == 0 || slot.0 == pid {
                *slot = (pid, page);
                return;
            }
        }
        t[0] = (pid, page);
    });
    page
}

fn set_errno(v: u32) {
    let p = errno_page();
    if p != 0 {
        let _ = api::wr_u32(p, v);
    }
}

fn get_errno() -> u32 {
    let p = errno_page();
    if p == 0 {
        0
    } else {
        api::rd_u32(p).unwrap_or(0)
    }
}

// --- formatting -----------------------------------------------------------------

struct FmtArgs<'a> {
    frame: &'a InterruptFrame,
    next: usize,
    va: Option<u64>,
}

impl FmtArgs<'_> {
    fn get(&mut self) -> u64 {
        if let Some(p) = self.va {
            let mut b = [0u8; 8];
            if api::rd_bytes(p, &mut b) {
                self.va = Some(p.wrapping_add(8));
                return u64::from_le_bytes(b);
            }
            return 0;
        }
        let v = arg(self.frame, self.next);
        self.next += 1;
        v
    }
}

fn push_n(out: &mut Vec<u8>, b: u8, n: usize) {
    for _ in 0..n {
        out.push(b);
    }
}

fn emit_padded(out: &mut Vec<u8>, body: &[u8], width: usize, left: bool, pad: u8) {
    if body.len() >= width {
        out.extend_from_slice(body);
        return;
    }
    let fill = width - body.len();
    if left {
        out.extend_from_slice(body);
        push_n(out, pad, fill);
    } else {
        push_n(out, pad, fill);
        out.extend_from_slice(body);
    }
}

fn emit_number(out: &mut Vec<u8>, prefix: &[u8], digits: &[u8], width: usize, left: bool, zero: bool) {
    let total = prefix.len() + digits.len();
    if total >= width {
        out.extend_from_slice(prefix);
        out.extend_from_slice(digits);
        return;
    }
    let fill = width - total;
    if left {
        out.extend_from_slice(prefix);
        out.extend_from_slice(digits);
        push_n(out, b' ', fill);
    } else if zero {
        out.extend_from_slice(prefix);
        push_n(out, b'0', fill);
        out.extend_from_slice(digits);
    } else {
        push_n(out, b' ', fill);
        out.extend_from_slice(prefix);
        out.extend_from_slice(digits);
    }
}

fn digits_base(mut v: u64, base: u64, upper: bool, min_digits: usize, zero_value_empty: bool) -> Vec<u8> {
    let mut tmp = Vec::new();
    if v == 0 && zero_value_empty {
        return tmp;
    }
    if v == 0 {
        tmp.push(b'0');
    }
    let hex = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    while v != 0 {
        let d = (v % base) as usize;
        tmp.push(hex[d]);
        v /= base;
    }
    while tmp.len() < min_digits {
        tmp.push(b'0');
    }
    tmp.reverse();
    tmp
}

fn format_bytes(fmt: &[u8], out: &mut Vec<u8>, args: &mut FmtArgs) {
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() {
            break;
        }
        if fmt[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        let (mut left, mut plus, mut space, mut alt, mut zero) = (false, false, false, false, false);
        while i < fmt.len() {
            match fmt[i] {
                b'-' => left = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => alt = true,
                b'0' => zero = true,
                _ => break,
            }
            i += 1;
        }
        let mut width = 0usize;
        if i < fmt.len() && fmt[i] == b'*' {
            i += 1;
            let w = args.get() as i32;
            if w < 0 {
                left = true;
                width = w.unsigned_abs() as usize;
            } else {
                width = w as usize;
            }
        } else {
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                width = width.saturating_mul(10).saturating_add((fmt[i] - b'0') as usize);
                i += 1;
            }
        }
        let mut prec: Option<usize> = None;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                i += 1;
                let v = args.get() as i32;
                if v >= 0 {
                    prec = Some(v as usize);
                }
            } else {
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p.saturating_mul(10).saturating_add((fmt[i] - b'0') as usize);
                    i += 1;
                }
                prec = Some(p);
            }
        }
        let mut wide = false;
        if i < fmt.len() {
            match fmt[i] {
                b'l' => {
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'l' {
                        i += 1;
                        wide = true;
                    }
                }
                b'h' => {
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'h' {
                        i += 1;
                    }
                }
                b'z' | b'j' | b't' => {
                    wide = true;
                    i += 1;
                }
                b'I' => {
                    if i + 2 < fmt.len() && fmt[i + 1] == b'6' && fmt[i + 2] == b'4' {
                        wide = true;
                        i += 3;
                    } else if i + 2 < fmt.len() && fmt[i + 1] == b'3' && fmt[i + 2] == b'2' {
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                _ => {}
            }
        }
        if i >= fmt.len() {
            break;
        }
        let spec = fmt[i];
        i += 1;
        match spec {
            b'd' | b'i' => {
                let raw = args.get();
                let v = if wide { raw as i64 } else { raw as i32 as i64 };
                let neg = v < 0;
                let mag = if neg { (v as u64).wrapping_neg() } else { v as u64 };
                let min_digits = prec.unwrap_or(0);
                let digits = digits_base(mag, 10, false, min_digits, prec == Some(0) && mag == 0);
                let prefix: &[u8] = if neg {
                    b"-"
                } else if plus {
                    b"+"
                } else if space {
                    b" "
                } else {
                    b""
                };
                let zero_ok = zero && prec.is_none();
                emit_number(out, prefix, &digits, width, left, zero_ok);
            }
            b'u' | b'x' | b'X' | b'o' => {
                let raw = args.get();
                let v = if wide { raw } else { raw as u32 as u64 };
                let (base, upper) = match spec {
                    b'u' => (10, false),
                    b'o' => (8, false),
                    b'X' => (16, true),
                    _ => (16, false),
                };
                let min_digits = prec.unwrap_or(0);
                let digits = digits_base(v, base, upper, min_digits, prec == Some(0) && v == 0);
                let prefix: &[u8] = if alt && v != 0 {
                    match spec {
                        b'x' => b"0x",
                        b'X' => b"0X",
                        b'o' => b"0",
                        _ => b"",
                    }
                } else {
                    b""
                };
                let zero_ok = zero && prec.is_none();
                emit_number(out, prefix, &digits, width, left, zero_ok);
            }
            b'p' => {
                let v = args.get();
                let digits = digits_base(v, 16, false, 0, false);
                emit_number(out, b"0x", &digits, width, left, zero);
            }
            b'c' => {
                let ch = (args.get() & 0xFF) as u8;
                emit_padded(out, &[ch], width, left, b' ');
            }
            b's' => {
                let ptr = args.get();
                if ptr == 0 {
                    let body: &[u8] = b"(null)";
                    let body = match prec {
                        Some(p) if p < body.len() => &body[..p],
                        _ => body,
                    };
                    emit_padded(out, body, width, left, b' ');
                } else {
                    let s = cstr(ptr);
                    let body = match prec {
                        Some(p) if p < s.len() => &s[..p],
                        _ => &s[..],
                    };
                    emit_padded(out, body, width, left, b' ');
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                let bits = args.get();
                let v = f64::from_bits(bits);
                let p = prec.unwrap_or(6);
                let s = match spec {
                    b'e' | b'E' => {
                        let t = format!("{:.*e}", p, v);
                        if spec == b'E' {
                            t.replace('e', "E")
                        } else {
                            t
                        }
                    }
                    _ => format!("{:.*}", p, v),
                };
                let bytes = s.as_bytes();
                let (sign, rest): (&[u8], &[u8]) = if bytes.first() == Some(&b'-') {
                    (b"-", &bytes[1..])
                } else if plus {
                    (b"+", bytes)
                } else if space {
                    (b" ", bytes)
                } else {
                    (b"", bytes)
                };
                emit_number(out, sign, rest, width, left, zero);
            }
            other => {
                out.push(b'%');
                out.push(other);
            }
        }
    }
}

fn format_with(frame: &InterruptFrame, fmt_addr: u64, first_vararg: usize, va: Option<u64>) -> Vec<u8> {
    let fmt = cstr(fmt_addr);
    let mut out = Vec::new();
    let mut args = FmtArgs {
        frame,
        next: first_vararg,
        va,
    };
    format_bytes(&fmt, &mut out, &mut args);
    out
}

fn buf_write(dst: u64, cap: usize, data: &[u8]) -> u64 {
    if dst != 0 && cap > 0 {
        let n = data.len().min(cap - 1);
        if n > 0 {
            let _ = api::wr_bytes(dst, &data[..n]);
        }
        let _ = api::wr_bytes(dst + n as u64, &[0u8]);
    }
    data.len() as u64
}

fn buf_write_unbounded(dst: u64, data: &[u8]) -> u64 {
    if dst != 0 {
        if !data.is_empty() {
            let _ = api::wr_bytes(dst, data);
        }
        let _ = api::wr_bytes(dst + data.len() as u64, &[0u8]);
    }
    data.len() as u64
}

// --- stream handles -------------------------------------------------------------

fn std_file(i: u32) -> u64 {
    match i {
        0 => CRT_STDIN,
        1 => CRT_STDOUT,
        2 => CRT_STDERR,
        _ => 0,
    }
}

fn file_handle(fp: u64) -> Option<u64> {
    match fp {
        CRT_STDIN => Some(0),
        CRT_STDOUT => Some(1),
        CRT_STDERR => Some(2),
        v if (v & 0xFFFF_0000) == CRT_FILE_TAG => Some(v & 0xFFFF),
        _ => None,
    }
}

fn open_stream(path: &str, mode: &str) -> u64 {
    let plus = mode.contains('+');
    let m0 = mode.as_bytes().first().copied().unwrap_or(b'r');
    let (writable, disposition, append) = match m0 {
        b'r' => (plus, OPEN_EXISTING, false),
        b'w' => (true, CREATE_ALWAYS, false),
        b'a' => (true, OPEN_ALWAYS, true),
        _ => return 0,
    };
    let h = fs::crt_open(path, writable, disposition);
    if h == u64::MAX {
        set_errno(ENOENT);
        return 0;
    }
    if append && fs::crt_seek(h, 0, 2).is_none() {
        let _ = fs::crt_close(h);
        return 0;
    }
    CRT_FILE_TAG | (h & 0xFFFF)
}

// --- qsort / bsearch continuation -----------------------------------------------

#[derive(Clone)]
struct SortState {
    pid: u32,
    kind: u8,
    buf: u64,
    n: usize,
    width: usize,
    cmp: u64,
    rsp0: u64,
    i: usize,
    j: usize,
    key: u64,
    lo: usize,
    hi: usize,
    mid: usize,
}

static SORT: task::IrqLock<Vec<SortState>> = task::IrqLock::new(Vec::new());

fn call_cmp(frame: &mut InterruptFrame, st: &SortState, a: u64, b: u64) -> bool {
    let tramp = crate::win32::stubs::callback_ret_trampoline();
    if tramp == 0 {
        return false;
    }
    let new_rsp = st.rsp0.wrapping_sub(0x40);
    if !api::wr_u64(new_rsp, tramp) {
        return false;
    }
    frame.rsp = new_rsp;
    frame.rip = st.cmp;
    frame.rcx = a;
    frame.rdx = b;
    frame.rax = 0;
    true
}

fn finish_sort(frame: &mut InterruptFrame, st: &SortState, ret_val: u64) -> Win32Action {
    let mut b = [0u8; 8];
    let caller_ret = if api::rd_bytes(st.rsp0, &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    };
    frame.rip = caller_ret;
    frame.rsp = st.rsp0.wrapping_add(8);
    frame.rax = ret_val;
    Win32Action::Redirect
}

fn swap_elems(a: u64, b: u64, width: usize) {
    let Some(da) = read_n(a, width) else {
        return;
    };
    let Some(db) = read_n(b, width) else {
        return;
    };
    let _ = api::wr_bytes(a, &db);
    let _ = api::wr_bytes(b, &da);
}

fn sort_step(frame: &mut InterruptFrame) -> Win32Action {
    let result = frame.r10 as u32 as i32 as i64;
    let pid = task::current_id();
    let taken = SORT.with(|t| {
        t.iter()
            .rposition(|s| s.pid == pid)
            .map(|i| t.remove(i))
    });
    let Some(mut st) = taken else {
        return Win32Action::Value(0);
    };
    if st.kind == 1 {
        let mut swapped = false;
        if result > 0 {
            let a = st.buf + ((st.j - 1) * st.width) as u64;
            let b = st.buf + (st.j * st.width) as u64;
            swap_elems(a, b, st.width);
            swapped = true;
        }
        if swapped && st.j > 1 {
            st.j -= 1;
            let a = st.buf + ((st.j - 1) * st.width) as u64;
            let b = st.buf + (st.j * st.width) as u64;
            if call_cmp(frame, &st, a, b) {
                SORT.with(|t| t.push(st));
                return Win32Action::Redirect;
            }
        }
        st.i += 1;
        if st.i < st.n {
            st.j = st.i;
            let a = st.buf + ((st.j - 1) * st.width) as u64;
            let b = st.buf + (st.j * st.width) as u64;
            if call_cmp(frame, &st, a, b) {
                SORT.with(|t| t.push(st));
                return Win32Action::Redirect;
            }
        }
        finish_sort(frame, &st, 0)
    } else {
        if result == 0 {
            let hit = st.buf + (st.mid * st.width) as u64;
            return finish_sort(frame, &st, hit);
        }
        if result < 0 {
            st.hi = st.mid;
        } else {
            st.lo = st.mid + 1;
        }
        if st.lo < st.hi {
            st.mid = st.lo + (st.hi - st.lo) / 2;
            let elem = st.buf + (st.mid * st.width) as u64;
            if call_cmp(frame, &st, st.key, elem) {
                SORT.with(|t| t.push(st));
                return Win32Action::Redirect;
            }
        }
        finish_sort(frame, &st, 0)
    }
}

/// Drops per-task CRT state (pending sort/bsearch, errno page cache entry).
pub fn cleanup_task(pid: u32) {
    if pid == 0 {
        return;
    }
    SORT.with(|t| t.retain(|s| s.pid != pid));
    ERRNO_PAGES.with(|t| {
        for slot in t.iter_mut() {
            if slot.0 == pid {
                *slot = (0, 0);
            }
        }
    });
}

// --- string / memory helpers ----------------------------------------------------

fn cstr_len(addr: u64, max: usize) -> usize {
    let mut len = 0usize;
    let mut tmp = [0u8; 512];
    while len < max {
        let k = (max - len).min(tmp.len());
        if !api::rd_bytes(addr + len as u64, &mut tmp[..k]) {
            break;
        }
        if let Some(pos) = tmp[..k].iter().position(|&b| b == 0) {
            return len + pos;
        }
        len += k;
    }
    len
}

fn cmp_bytes(a: &[u8], b: &[u8], n: Option<usize>, icase: bool) -> i64 {
    let lim = match n {
        Some(x) => x.min(a.len().max(b.len())),
        None => a.len().max(b.len()).saturating_add(1),
    };
    let mut i = 0usize;
    while i < lim {
        let (ca, cb) = if i < a.len() && i < b.len() {
            (a[i], b[i])
        } else if i < a.len() {
            (a[i], 0)
        } else if i < b.len() {
            (0, b[i])
        } else {
            break;
        };
        let (x, y) = if icase {
            (ca.to_ascii_lowercase(), cb.to_ascii_lowercase())
        } else {
            (ca, cb)
        };
        if x != y {
            return x as i64 - y as i64;
        }
        if ca == 0 || cb == 0 {
            break;
        }
        i += 1;
    }
    0
}

fn mem_copy(dst: u64, src: u64, n: usize) -> u64 {
    if dst == 0 || src == 0 || n == 0 {
        return dst;
    }
    let Some(data) = read_n(src, n) else {
        return dst;
    };
    let _ = api::wr_bytes(dst, &data);
    dst
}

fn mem_fill(dst: u64, val: u8, n: usize) -> u64 {
    if dst == 0 || n == 0 {
        return dst;
    }
    let chunk = [val; 512];
    let mut done = 0;
    while done < n {
        let k = (n - done).min(chunk.len());
        if !api::wr_bytes(dst + done as u64, &chunk[..k]) {
            break;
        }
        done += k;
    }
    dst
}

// --- integer parsing ------------------------------------------------------------

struct ParsedInt {
    neg: bool,
    magnitude: u128,
    consumed: usize,
}

fn parse_int(s: &[u8], base_in: u32) -> ParsedInt {
    let mut i = 0usize;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t' || s[i] == b'\n' || s[i] == b'\r' || s[i] == 0x0B || s[i] == 0x0C) {
        i += 1;
    }
    let start_sign = i;
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut base = base_in;
    if base == 0 {
        if i + 1 < s.len() && s[i] == b'0' && (s[i + 1] == b'x' || s[i + 1] == b'X') {
            base = 16;
            i += 2;
        } else if i < s.len() && s[i] == b'0' {
            base = 8;
        } else {
            base = 10;
        }
    } else if base == 16 && i + 1 < s.len() && s[i] == b'0' && (s[i + 1] == b'x' || s[i + 1] == b'X') {
        i += 2;
    }
    if !(2..=36).contains(&base) {
        base = 10;
    }
    let digits_start = i;
    let mut mag: u128 = 0;
    while i < s.len() {
        let c = s[i];
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 10,
            b'A'..=b'Z' => (c - b'A') as u32 + 10,
            _ => break,
        };
        if d >= base {
            break;
        }
        if mag <= (u64::MAX as u128) / base as u128 {
            mag = mag * base as u128 + d as u128;
        }
        i += 1;
    }
    if i == digits_start {
        // No digits: nothing consumed beyond a lone sign/prefix allowance.
        return ParsedInt {
            neg: false,
            magnitude: 0,
            consumed: start_sign,
        };
    }
    ParsedInt {
        neg,
        magnitude: mag,
        consumed: i,
    }
}

fn parse_value(p: &ParsedInt, signed: bool) -> u64 {
    if !signed {
        if p.neg {
            (p.magnitude as u64).wrapping_neg()
        } else {
            p.magnitude.min(u64::MAX as u128) as u64
        }
    } else if p.neg {
        if p.magnitude >= (1u128 << 63) {
            i64::MIN as u64
        } else {
            (-(p.magnitude as i64)) as u64
        }
    } else if p.magnitude > i64::MAX as u128 {
        i64::MAX as u64
    } else {
        p.magnitude as u64
    }
}

// --- ctype ----------------------------------------------------------------------

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}
fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}
fn is_alpha(c: u8) -> bool {
    c.is_ascii_alphabetic()
}
fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}
fn is_upper(c: u8) -> bool {
    c.is_ascii_uppercase()
}
fn is_lower(c: u8) -> bool {
    c.is_ascii_lowercase()
}
fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}
fn is_punct(c: u8) -> bool {
    c.is_ascii_punctuation()
}
fn is_print(c: u8) -> bool {
    (0x20..=0x7E).contains(&c)
}
fn is_graph(c: u8) -> bool {
    (0x21..=0x7E).contains(&c)
}
fn is_cntrl(c: u8) -> bool {
    c < 0x20 || c == 0x7F
}

// --- dispatch -------------------------------------------------------------------

/// Implements one `msvcrt.dll` call. Returns `None` for ids owned by other modules.
pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Option<Win32Action> {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let ret: u64 = match stub_id {
        // stdio ------------------------------------------------------------
        id::PRINTF => {
            let data = format_with(frame, a0, 2, None);
            api::write_console_bytes(&data);
            data.len() as u64
        }
        id::SPRINTF => {
            let data = format_with(frame, a1, 3, None);
            buf_write_unbounded(a0, &data)
        }
        id::SNPRINTF => {
            let data = format_with(frame, a2, 4, None);
            buf_write(a0, a1 as usize, &data)
        }
        id::VSNPRINTF => {
            let data = format_with(frame, a2, 0, Some(a3));
            buf_write(a0, a1 as usize, &data)
        }
        id::VSPRINTF => {
            let data = format_with(frame, a1, 0, Some(a2));
            buf_write_unbounded(a0, &data)
        }
        id::PUTS => {
            let mut data = cstr(a0);
            data.push(b'\n');
            fs::crt_write(1, &data).map(|_| 1).unwrap_or(u64::MAX)
        }
        id::PUTCHAR => {
            let c = (a0 & 0xFF) as u8;
            fs::crt_write(1, &[c]);
            c as u64
        }
        id::FPUTS => {
            let data = cstr(a0);
            match file_handle(a1).and_then(|h| fs::crt_write(h, &data)) {
                Some(_) => 0,
                None => u64::MAX,
            }
        }
        id::FPUTC => {
            let c = (a0 & 0xFF) as u8;
            match file_handle(a1).and_then(|h| fs::crt_write(h, &[c])) {
                Some(_) => c as u64,
                None => u64::MAX,
            }
        }
        id::FFLUSH => {
            if a0 == 0 {
                return Some(Win32Action::Value(0));
            }
            match file_handle(a0) {
                Some(h) if fs::crt_flush(h) => 0,
                _ => u64::MAX,
            }
        }
        id::FGETS => {
            let n = a1 as usize;
            if n == 0 || a0 == 0 {
                return Some(Win32Action::Value(0));
            }
            let Some(h) = file_handle(a2) else {
                return Some(Win32Action::Value(0));
            };
            let mut out = Vec::new();
            while out.len() < n - 1 {
                match fs::crt_read(h, 1) {
                    Some(chunk) if !chunk.is_empty() => {
                        out.push(chunk[0]);
                        if chunk[0] == b'\n' {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if out.is_empty() {
                0
            } else {
                out.push(0);
                if api::wr_bytes(a0, &out) { a0 } else { 0 }
            }
        }
        id::FOPEN => {
            let path = cstr(a0);
            let mode = cstr(a1);
            let path = alloc::string::String::from_utf8_lossy(&path).into_owned();
            let mode = alloc::string::String::from_utf8_lossy(&mode).into_owned();
            open_stream(&path, &mode)
        }
        id::FCLOSE => match file_handle(a0) {
            Some(h) if fs::crt_close(h) => 0,
            _ => u64::MAX,
        },
        id::FREAD => {
            let size = a1 as usize;
            let count = a2 as usize;
            let Some(h) = file_handle(a3) else {
                return Some(Win32Action::Value(0));
            };
            let total = size.saturating_mul(count);
            if total == 0 {
                return Some(Win32Action::Value(0));
            }
            let Some(data) = fs::crt_read(h, total) else {
                return Some(Win32Action::Value(0));
            };
            if !data.is_empty() && !api::wr_bytes(a0, &data) {
                return Some(Win32Action::Value(0));
            }
            if size == 0 { 0 } else { (data.len() / size) as u64 }
        }
        id::FWRITE => {
            let size = a1 as usize;
            let count = a2 as usize;
            let Some(h) = file_handle(a3) else {
                return Some(Win32Action::Value(0));
            };
            let total = size.saturating_mul(count);
            if total == 0 {
                return Some(Win32Action::Value(0));
            }
            let Some(data) = read_n(a0, total) else {
                return Some(Win32Action::Value(0));
            };
            match fs::crt_write(h, &data) {
                Some(n) if size > 0 => (n / size) as u64,
                _ => 0,
            }
        }
        id::FSEEK => {
            let Some(h) = file_handle(a0) else {
                return Some(Win32Action::Value(u64::MAX));
            };
            match fs::crt_seek(h, a1 as i64, a2 as u32) {
                Some(_) => 0,
                None => u64::MAX,
            }
        }
        id::FTELL => {
            let Some(h) = file_handle(a0) else {
                return Some(Win32Action::Value(u64::MAX));
            };
            fs::crt_tell(h).unwrap_or(u64::MAX)
        }
        id::ACRT_IOB_FUNC => {
            let f = std_file(a0 as u32);
            if f == 0 {
                set_errno(EINVAL);
            }
            f
        }
        id::FGETC => {
            let Some(h) = file_handle(a0) else {
                return Some(Win32Action::Value(u64::MAX));
            };
            match fs::crt_read(h, 1) {
                Some(c) if !c.is_empty() => c[0] as u64,
                _ => u64::MAX,
            }
        }
        // memory -----------------------------------------------------------
        id::MALLOC => {
            let p = api::heap_alloc(a0.max(1));
            if p == 0 {
                set_errno(ENOMEM);
            }
            p
        }
        id::CALLOC => {
            let total = (a0 as usize).saturating_mul(a1 as usize);
            let p = api::heap_alloc((total as u64).max(1));
            if p == 0 {
                set_errno(ENOMEM);
            }
            p
        }
        id::REALLOC => {
            if a0 == 0 {
                let p = api::heap_alloc(a1.max(1));
                if p == 0 {
                    set_errno(ENOMEM);
                }
                p
            } else if a1 == 0 {
                api::heap_free(a0);
                0
            } else {
                let new_ptr = api::heap_alloc(a1);
                if new_ptr == 0 {
                    set_errno(ENOMEM);
                    return Some(Win32Action::Value(0));
                }
                let old_size = api::heap_alloc_size(a0).unwrap_or(0);
                let copy = old_size.min(a1);
                if copy > 0 {
                    mem_copy(new_ptr, a0, copy as usize);
                }
                api::heap_free(a0);
                new_ptr
            }
        }
        id::FREE => {
            api::heap_free(a0);
            0
        }
        id::MSIZE => api::heap_alloc_size(a0).unwrap_or(0),
        // strings ----------------------------------------------------------
        id::STRLEN => cstr_len(a0, 1 << 20) as u64,
        id::STRNLEN => {
            let max = a1 as usize;
            if a0 == 0 {
                0
            } else {
                cstr_len(a0, max) as u64
            }
        }
        id::STRCPY => {
            let mut s = cstr(a1);
            s.push(0);
            if a0 != 0 && api::wr_bytes(a0, &s) { a0 } else { 0 }
        }
        id::STRNCPY => {
            let n = a2 as usize;
            let mut s = cstr(a1);
            if s.len() > n {
                s.truncate(n);
            }
            let mut out = s;
            while out.len() < n {
                out.push(0);
            }
            if a0 != 0 && write_n(a0, &out) { a0 } else { 0 }
        }
        id::STRCAT => {
            let mut dst = cstr(a0);
            let src = cstr(a1);
            let base = dst.len();
            dst.extend_from_slice(&src);
            dst.push(0);
            if a0 != 0 && api::wr_bytes(a0 + base as u64, &dst[base..]) { a0 } else { 0 }
        }
        id::STRNCAT => {
            let n = a2 as usize;
            let mut dst = cstr(a0);
            let sr = cstr(a1);
            let take = sr.len().min(n);
            let base = dst.len();
            dst.extend_from_slice(&sr[..take]);
            dst.push(0);
            if a0 != 0 && api::wr_bytes(a0 + base as u64, &dst[base..]) { a0 } else { 0 }
        }
        id::STRCMP => (cmp_bytes(&cstr(a0), &cstr(a1), None, false) as i32 as i64) as u64,
        id::STRNCMP => (cmp_bytes(&cstr(a0), &cstr(a1), Some(a2 as usize), false) as i32 as i64) as u64,
        id::STRICMP => (cmp_bytes(&cstr(a0), &cstr(a1), None, true) as i32 as i64) as u64,
        id::STRNICMP => (cmp_bytes(&cstr(a0), &cstr(a1), Some(a2 as usize), true) as i32 as i64) as u64,
        id::STRCHR => {
            let s = cstr(a0);
            let c = (a1 & 0xFF) as u8;
            let mut found = 0u64;
            for (i, &b) in s.iter().enumerate() {
                if b == c {
                    found = a0 + i as u64;
                    break;
                }
            }
            if found == 0 && c == 0 {
                found = a0 + s.len() as u64;
            }
            found
        }
        id::STRRCHR => {
            let s = cstr(a0);
            let c = (a1 & 0xFF) as u8;
            let mut found = 0u64;
            for (i, &b) in s.iter().enumerate() {
                if b == c {
                    found = a0 + i as u64;
                }
            }
            if found == 0 && c == 0 {
                found = a0 + s.len() as u64;
            }
            found
        }
        id::STRSTR => {
            let hay = cstr(a0);
            let needle = cstr(a1);
            if needle.is_empty() {
                return Some(Win32Action::Value(a0));
            }
            if needle.len() > hay.len() {
                0
            } else {
                let mut found = 0u64;
                for i in 0..=(hay.len() - needle.len()) {
                    if &hay[i..i + needle.len()] == needle.as_slice() {
                        found = a0 + i as u64;
                        break;
                    }
                }
                found
            }
        }
        id::STRDUP => {
            let mut s = cstr(a0);
            let len = s.len();
            s.push(0);
            let p = api::heap_alloc((len + 1) as u64);
            if p == 0 {
                set_errno(ENOMEM);
                return Some(Win32Action::Value(0));
            }
            let _ = api::wr_bytes(p, &s);
            p
        }
        id::STRTOK => {
            let cur = if a0 != 0 {
                a0
            } else {
                STRTOK_SAVE.with(|s| *s)
            };
            if cur == 0 {
                return Some(Win32Action::Value(0));
            }
            let s = cstr(cur);
            let delim = cstr(a1);
            let mut start = 0usize;
            while start < s.len() && delim.contains(&s[start]) {
                start += 1;
            }
            if start >= s.len() {
                STRTOK_SAVE.with(|st| *st = 0);
                return Some(Win32Action::Value(0));
            }
            let mut end = start;
            while end < s.len() && !delim.contains(&s[end]) {
                end += 1;
            }
            let next = if end < s.len() {
                let _ = api::wr_bytes(cur + end as u64, &[0u8]);
                cur + end as u64 + 1
            } else {
                0
            };
            STRTOK_SAVE.with(|st| *st = next);
            cur + start as u64
        }
        id::STRTOK_S => {
            let cur = if a0 != 0 {
                a0
            } else {
                rd_u64(a2).unwrap_or(0)
            };
            if cur == 0 {
                return Some(Win32Action::Value(0));
            }
            let s = cstr(cur);
            let delim = cstr(a1);
            let mut start = 0usize;
            while start < s.len() && delim.contains(&s[start]) {
                start += 1;
            }
            if start >= s.len() {
                if a2 != 0 {
                    let _ = api::wr_u64(a2, 0);
                }
                return Some(Win32Action::Value(0));
            }
            let mut end = start;
            while end < s.len() && !delim.contains(&s[end]) {
                end += 1;
            }
            let next = if end < s.len() {
                let _ = api::wr_bytes(cur + end as u64, &[0u8]);
                cur + end as u64 + 1
            } else {
                0
            };
            if a2 != 0 {
                let _ = api::wr_u64(a2, next);
            }
            cur + start as u64
        }
        id::MEMCPY | id::MEMMOVE => mem_copy(a0, a1, a2 as usize),
        id::MEMSET => mem_fill(a0, (a1 & 0xFF) as u8, a2 as usize),
        id::MEMCMP => {
            let n = a2 as usize;
            let (Some(x), Some(y)) = (read_n(a0, n), read_n(a1, n)) else {
                return Some(Win32Action::Value(0));
            };
            let mut r = 0i64;
            for i in 0..n {
                if x[i] != y[i] {
                    r = x[i] as i64 - y[i] as i64;
                    break;
                }
            }
            (r as i32 as i64) as u64
        }
        id::MEMCHR => {
            let n = a2 as usize;
            let c = (a1 & 0xFF) as u8;
            let Some(data) = read_n(a0, n) else {
                return Some(Win32Action::Value(0));
            };
            let mut found = 0u64;
            for (i, &b) in data.iter().enumerate() {
                if b == c {
                    found = a0 + i as u64;
                    break;
                }
            }
            found
        }
        // conversion -------------------------------------------------------
        id::ATOI => {
            let p = parse_int(&cstr(a0), 10);
            (parse_value(&p, true) as i32 as i64) as u64
        }
        id::ATOL => {
            let p = parse_int(&cstr(a0), 10);
            (parse_value(&p, true) as i32 as i64) as u64
        }
        id::ATOLL | id::ATOI64 => {
            let p = parse_int(&cstr(a0), 10);
            parse_value(&p, true)
        }
        id::STRTOL => {
            let s = cstr(a0);
            let p = parse_int(&s, a2 as u32);
            if a1 != 0 {
                let _ = api::wr_u64(a1, a0 + p.consumed as u64);
            }
            (parse_value(&p, true) as i32 as i64) as u64
        }
        id::STRTOUL => {
            let s = cstr(a0);
            let p = parse_int(&s, a2 as u32);
            if a1 != 0 {
                let _ = api::wr_u64(a1, a0 + p.consumed as u64);
            }
            parse_value(&p, false) as u32 as u64
        }
        id::STRTOLL => {
            let s = cstr(a0);
            let p = parse_int(&s, a2 as u32);
            if a1 != 0 {
                let _ = api::wr_u64(a1, a0 + p.consumed as u64);
            }
            parse_value(&p, true)
        }
        id::STRTOULL => {
            let s = cstr(a0);
            let p = parse_int(&s, a2 as u32);
            if a1 != 0 {
                let _ = api::wr_u64(a1, a0 + p.consumed as u64);
            }
            parse_value(&p, false)
        }
        id::ITOA => {
            let v = a0 as i32 as i64;
            itoa_to_buf(v, a1, a2 as u32);
            a1
        }
        id::I64TOA => {
            let v = a0 as i64;
            itoa_to_buf(v, a1, a2 as u32);
            a1
        }
        // misc -------------------------------------------------------------
        id::QSORT => {
            let n = a1 as usize;
            let width = a2 as usize;
            if n <= 1 || width == 0 || a3 == 0 {
                return Some(Win32Action::Value(0));
            }
            let st = SortState {
                pid: task::current_id(),
                kind: 1,
                buf: a0,
                n,
                width,
                cmp: a3,
                rsp0: frame.rsp,
                i: 1,
                j: 1,
                key: 0,
                lo: 0,
                hi: 0,
                mid: 0,
            };
            if call_cmp(frame, &st, a0, a0 + width as u64) {
                SORT.with(|t| t.push(st));
                return Some(Win32Action::Redirect);
            }
            return Some(Win32Action::Value(0));
        }
        id::BSEARCH => {
            let key = a0;
            let base = a1;
            let n = a2 as usize;
            let width = a3 as usize;
            let cmp = arg(frame, 5);
            if n == 0 || width == 0 || cmp == 0 {
                return Some(Win32Action::Value(0));
            }
            let mid = n / 2;
            let st = SortState {
                pid: task::current_id(),
                kind: 2,
                buf: base,
                n,
                width,
                cmp,
                rsp0: frame.rsp,
                i: 0,
                j: 0,
                key,
                lo: 0,
                hi: n,
                mid,
            };
            if call_cmp(frame, &st, key, base + (mid * width) as u64) {
                SORT.with(|t| t.push(st));
                return Some(Win32Action::Redirect);
            }
            return Some(Win32Action::Value(0));
        }
        id::CALLBACK_STEP => return Some(sort_step(frame)),
        id::RAND => {
            RAND_STATE.with(|s| {
                let mut x = *s;
                if x == 0 {
                    x = 0x1234_5679;
                }
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *s = x;
                ((x >> 16) & 0x7FFF) as u64
            })
        }
        id::SRAND => {
            let s = a0 as u32;
            RAND_STATE.with(|st| *st = if s == 0 { 1 } else { s });
            0
        }
        id::ABS => ((a0 as i32).wrapping_abs() as i64) as u64,
        id::LABS | id::LLABS => (a0 as i64).wrapping_abs() as u64,
        id::ISSPACE => is_space((a0 & 0xFF) as u8) as u64,
        id::ISDIGIT => is_digit((a0 & 0xFF) as u8) as u64,
        id::ISALPHA => is_alpha((a0 & 0xFF) as u8) as u64,
        id::ISALNUM => is_alnum((a0 & 0xFF) as u8) as u64,
        id::ISUPPER => is_upper((a0 & 0xFF) as u8) as u64,
        id::ISLOWER => is_lower((a0 & 0xFF) as u8) as u64,
        id::ISXDIGIT => is_xdigit((a0 & 0xFF) as u8) as u64,
        id::ISPUNCT => is_punct((a0 & 0xFF) as u8) as u64,
        id::ISPRINT => is_print((a0 & 0xFF) as u8) as u64,
        id::ISGRAPH => is_graph((a0 & 0xFF) as u8) as u64,
        id::ISCNTRL => is_cntrl((a0 & 0xFF) as u8) as u64,
        id::TOUPPER => {
            let c = (a0 & 0xFF) as u8;
            c.to_ascii_uppercase() as u64
        }
        id::TOLOWER => {
            let c = (a0 & 0xFF) as u8;
            c.to_ascii_lowercase() as u64
        }
        id::EXIT => return Some(Win32Action::Exit(a0 as i32 as i64)),
        id::EXIT_FAST => return Some(Win32Action::Exit(a0 as i32 as i64)),
        id::ABORT => return Some(Win32Action::Exit(3)),
        id::GETENV => {
            let name = cstr(a0);
            let name = alloc::string::String::from_utf8_lossy(&name).into_owned();
            let Some((_, val)) = ENV.iter().find(|(k, _)| k.eq_ignore_ascii_case(&name)) else {
                return Some(Win32Action::Value(0));
            };
            let bytes = val.as_bytes();
            let p = api::heap_alloc(bytes.len() as u64 + 1);
            if p == 0 {
                set_errno(ENOMEM);
                return Some(Win32Action::Value(0));
            }
            let mut buf = bytes.to_vec();
            buf.push(0);
            let _ = api::wr_bytes(p, &buf);
            p
        }
        id::SYSTEM => {
            set_errno(ENOSYS);
            u64::MAX
        }
        id::TIME => {
            let unix = rtc::unix_timestamp();
            if a0 != 0 {
                let _ = api::wr_u64(a0, unix);
            }
            unix
        }
        id::CLOCK => {
            let ms = crate::interrupts::ticks().saturating_mul(1000) / TIMER_HZ;
            ms
        }
        id::ERRNO => errno_page(),
        id::SET_ERRNO => {
            set_errno(a0 as u32);
            0
        }
        id::GET_ERRNO => {
            if a0 != 0 {
                let _ = api::wr_u32(a0, get_errno());
            }
            0
        }
        _ => return None,
    };
    Some(Win32Action::Value(ret))
}

static RAND_STATE: task::IrqLock<u32> = task::IrqLock::new(1);
static STRTOK_SAVE: task::IrqLock<u64> = task::IrqLock::new(0);

fn itoa_to_buf(v: i64, buf: u64, base: u32) {
    if buf == 0 {
        return;
    }
    let mut base = base;
    if !(2..=36).contains(&base) {
        base = 10;
    }
    let neg = v < 0;
    let mut mag = if neg { (v as u64).wrapping_neg() } else { v as u64 };
    let mut tmp = Vec::new();
    if mag == 0 {
        tmp.push(b'0');
    }
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    while mag != 0 {
        let d = (mag % base as u64) as usize;
        tmp.push(digits[d]);
        mag /= base as u64;
    }
    if neg {
        tmp.push(b'-');
    }
    tmp.reverse();
    tmp.push(0);
    let _ = api::wr_bytes(buf, &tmp);
}
