#!/usr/bin/env python3
"""Generates `build/pethreads.exe`: a real PE32+ program exercising Win32 threads,
TLS/FLS, synchronization and the SEH imports.

What it does on the Rust OS Win32 shim:
  * `TlsAlloc`/`TlsSetValue`/`TlsGetValue` and `FlsAlloc`/`FlsSetValue`/
    `FlsGetValue` in the main thread;
  * reads its own PE TLS-directory slot (`AddressOfIndex` patched by the loader)
    and verifies the static TLS template (`0xC0FFEE12`) in every thread;
  * `CreateEventA` (manual reset) with `WaitForSingleObject` timeout/signal/reset
    and `WaitForMultipleObjects` (wait-any on two thread handles);
  * 4 worker threads: each sets its own TLS/FLS values, checks per-thread
    isolation, bumps a shared counter under a `CRITICAL_SECTION` (plus an
    `InterlockedIncrement` counter) and returns `0x40 + index`; worker 4 calls
    `ExitThread(77)` instead of returning;
  * a 5th thread created with `CREATE_SUSPENDED`: `GetExitCodeThread` reports
    `STILL_ACTIVE`, `ResumeThread` starts it, its exit code is `0x45`;
  * `GetExitCodeThread`/`CloseHandle` on every thread handle;
  * `RtlCaptureContext` (CONTEXT flags), `RtlLookupFunctionEntry` (leaf),
    `RtlAddFunctionTable`/`RtlDeleteFunctionTable`,
    `AddVectoredExceptionHandler`/`RemoveVectoredExceptionHandler`.

Prints `THREADS:OK` and exits 0 on success, or prints `THREADS:FAIL` and exits
with the failing check number.

Run directly:

    python scripts/make_thread_exe.py [output-path]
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
    "CreateThread",
    "ExitThread",
    "ResumeThread",
    "GetExitCodeThread",
    "WaitForSingleObject",
    "WaitForMultipleObjects",
    "CloseHandle",
    "TlsAlloc",
    "TlsFree",
    "TlsGetValue",
    "TlsSetValue",
    "FlsAlloc",
    "FlsFree",
    "FlsGetValue",
    "FlsSetValue",
    "InitializeCriticalSection",
    "EnterCriticalSection",
    "LeaveCriticalSection",
    "CreateEventA",
    "SetEvent",
    "ResetEvent",
    "InterlockedIncrement",
    "RtlCaptureContext",
    "RtlLookupFunctionEntry",
    "RtlAddFunctionTable",
    "RtlDeleteFunctionTable",
    "AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler",
]
DLLS = [("kernel32.dll", IMPORTS)]

TLS_MAGIC = 0xC0FFEE12
WAIT_TIMEOUT = 0x102
STILL_ACTIVE = 259
CREATE_SUSPENDED = 0x4
INFINITE = 0xFFFFFFFF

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
        self.fixups: list[tuple[int, int, str, int]] = []  # (pos, kind, label, addend)

    def emit(self, *parts) -> None:
        for p in parts:
            if isinstance(p, int):
                self.code.append(p)
            else:
                self.code.extend(p)

    def label(self, name: str) -> None:
        self.labels[name] = len(self.code)

    def _rel32(self, kind: int, label: str, addend: int = 0) -> None:
        self.fixups.append((len(self.code), kind, label, addend))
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
        self._rel32(0, slot_label)

    def lea(self, reg: str, label: str, addend: int = 0) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8D, 0x05 | ((r & 7) << 3))
        self._rel32(0, label, addend)

    def load_r64_rip(self, reg: str, label: str, addend: int = 0) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x05 | ((r & 7) << 3))
        self._rel32(0, label, addend)

    def load_r32_rip(self, reg: str, label: str, addend: int = 0) -> None:
        r = REG[reg]
        if r >= 8:
            self.emit(0x44, 0x8B, 0x05 | ((r & 7) << 3))
        else:
            self.emit(0x8B, 0x05 | (r << 3))
        self._rel32(0, label, addend)

    def store_rax_rip(self, label: str, addend: int = 0) -> None:
        self.emit(0x48, 0x89, 0x05)
        self._rel32(0, label, addend)

    def store_reg_rip(self, label: str, reg: str, addend: int = 0) -> None:
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x89, 0x05 | ((r & 7) << 3))
        self._rel32(0, label, addend)

    def store_r32_rip(self, label: str, reg: str, addend: int = 0) -> None:
        r = REG[reg]
        if r >= 8:
            self.emit(0x44, 0x89, 0x05 | ((r & 7) << 3))
        else:
            self.emit(0x89, 0x05 | (r << 3))
        self._rel32(0, label, addend)

    def store_rsp_imm64(self, disp: int, imm: int) -> None:
        """mov qword ptr [rsp+disp], imm32 (sign-extended)."""
        self.emit(0x48, 0xC7, 0x44, 0x24, disp)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def store_reg_rsp(self, reg: str, disp: int) -> None:
        """mov qword ptr [rsp+disp], reg."""
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x89, 0x44 | ((r & 7) << 3), 0x24, disp)

    def inc_rax(self) -> None:
        self.emit(0x48, 0xFF, 0xC0)

    def add_r64_imm32(self, reg: str, imm: int) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0x81, 0xC0 | (r & 7))
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def add_eax_imm8(self, imm: int) -> None:
        self.emit(0x83, 0xC0, imm & 0xFF)

    def load_dword_rax_edx(self) -> None:
        """mov edx, dword ptr [rax]."""
        self.emit(0x8B, 0x10)

    def test_eax(self) -> None:
        self.emit(0x85, 0xC0)

    def test_rax(self) -> None:
        self.emit(0x48, 0x85, 0xC0)

    def cmp_eax(self, imm: int) -> None:
        self.emit(0x3D)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_edx_imm(self, imm: int) -> None:
        self.emit(0x81, 0xFA)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_rax(self, imm: int) -> None:
        self.emit(0x48, 0x3D)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_rax_r64(self, src: str) -> None:
        """cmp rax, src."""
        s = REG[src]
        rex = 0x48 | (0x04 if s >= 8 else 0)
        self.emit(rex, 0x39, 0xC0 | ((s & 7) << 3))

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

    def jbe(self, label: str) -> None:
        self.jcc(0x86, label)

    def jmp(self, label: str) -> None:
        self.emit(0xE9)
        self._rel32(0, label)

    def ret(self) -> None:
        self.emit(0xC3)


MESSAGES = {
    "str_ok": b"THREADS:OK\n",
    "str_fail": b"THREADS:FAIL\n",
}

# Data items: (name, blob, align)
DATA_ITEMS = [
    ("var_stdout", bytes(8), 8),
    ("var_written", bytes(8), 8),
    ("var_counter", bytes(8), 8),
    ("var_atomic", bytes(8), 8),
    ("var_event", bytes(8), 8),
    ("var_h0", bytes(8), 8),
    ("var_h1", bytes(8), 8),
    ("var_h2", bytes(8), 8),
    ("var_h3", bytes(8), 8),
    ("var_h5", bytes(8), 8),
    ("var_tid0", bytes(8), 8),
    ("var_tid1", bytes(8), 8),
    ("var_tid2", bytes(8), 8),
    ("var_tid3", bytes(8), 8),
    ("var_tid5", bytes(8), 8),
    ("var_tlsslot", struct.pack("<I", 0xFFFFFFFF), 4),
    ("var_flsslot", struct.pack("<I", 0xFFFFFFFF), 4),
    ("var_tls_index", bytes(4), 4),
    ("var_failcode", bytes(4), 4),
    ("var_ec0", bytes(4), 4),
    ("var_ec1", bytes(4), 4),
    ("var_ec2", bytes(4), 4),
    ("var_ec3", bytes(4), 4),
    ("var_ec5", bytes(4), 4),
    ("var_lookup_base", bytes(8), 8),
    ("var_veh", bytes(8), 8),
    ("var_cs", bytes(40), 8),
    ("var_context", bytes(0x4D0), 16),
    ("var_ft", bytes(16), 8),
    ("tls_raw", struct.pack("<IIII", TLS_MAGIC, 0x11223344, 0x55667788, 0x99AABBCC), 16),
    ("tls_dir", bytes(40), 8),
]


def build_code(a: Asm) -> None:
    def call(name: str) -> None:
        a.call_iat(f"iat_{name}")

    # Entry point must sit at the start of .text: jump over the worker routine.
    a.label("entry")
    a.jmp("main_body")

    def expect_eax(val: int, code: int) -> None:
        a.cmp_eax(val)
        lbl = f"ok_{code}_{len(a.code)}"
        a.jz(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    def expect_not_eax(val: int, code: int) -> None:
        a.cmp_eax(val)
        lbl = f"ok_{code}_{len(a.code)}"
        a.jnz(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    def expect_rax_zero(code: int) -> None:
        a.test_rax()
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

    # ---------------- worker thread(rcx = 1..5) ----------------
    a.label("worker")
    a.push("r12")
    a.sub_rsp(0x20)
    a.mov_rr("r12", "rcx")

    # TlsSetValue(slot, arg) / TlsGetValue(slot) == arg
    a.load_r32_rip("ecx", "var_tlsslot")
    a.mov_rr("rdx", "r12")
    call("TlsSetValue")
    a.test_eax()
    a.jz("wf1")
    a.load_r32_rip("ecx", "var_tlsslot")
    call("TlsGetValue")
    a.cmp_rax_r64("r12")
    a.jnz("wf2")

    # FlsSetValue(flsslot, arg + 0x100) / FlsGetValue == arg + 0x100
    a.load_r32_rip("ecx", "var_flsslot")
    a.mov_rr("rdx", "r12")
    a.add_r64_imm32("rdx", 0x100)
    call("FlsSetValue")
    a.test_eax()
    a.jz("wf3")
    a.load_r32_rip("ecx", "var_flsslot")
    call("FlsGetValue")
    a.mov_rr("rdx", "r12")
    a.add_r64_imm32("rdx", 0x100)
    a.cmp_rax_r64("rdx")
    a.jnz("wf4")

    # Static TLS block (loader patched): TlsGetValue(var_tls_index)[0] == magic
    a.load_r32_rip("ecx", "var_tls_index")
    call("TlsGetValue")
    a.test_rax()
    a.jz("wf5")
    a.load_dword_rax_edx()
    a.cmp_edx_imm(TLS_MAGIC)
    a.jnz("wf6")

    # Critical section around a shared counter.
    a.lea("rcx", "var_cs")
    call("EnterCriticalSection")
    a.load_r64_rip("rax", "var_counter")
    a.inc_rax()
    a.store_rax_rip("var_counter")
    a.lea("rcx", "var_cs")
    call("LeaveCriticalSection")

    # Locked increment on a second counter.
    a.lea("rcx", "var_atomic")
    call("InterlockedIncrement")

    # Worker 4 exits explicitly with code 77.
    a.cmp_r64_imm8("r12", 4)
    a.jnz("worker_ret")
    a.r32_imm("ecx", 77)
    call("ExitThread")
    a.label("wf1")
    a.r32_imm("eax", 0xF1)
    a.jmp("worker_done")
    a.label("wf2")
    a.r32_imm("eax", 0xF2)
    a.jmp("worker_done")
    a.label("wf3")
    a.r32_imm("eax", 0xF3)
    a.jmp("worker_done")
    a.label("wf4")
    a.r32_imm("eax", 0xF4)
    a.jmp("worker_done")
    a.label("wf5")
    a.r32_imm("eax", 0xF5)
    a.jmp("worker_done")
    a.label("wf6")
    a.r32_imm("eax", 0xF6)
    a.jmp("worker_done")
    a.label("worker_ret")
    a.mov_rr("rax", "r12")
    a.add_eax_imm8(0x40)
    a.label("worker_done")
    a.add_rsp(0x20)
    a.pop("r12")
    a.ret()

    # ---------------- main ----------------
    a.label("main_body")
    a.sub_rsp(0x100)
    a.r32_imm("ecx", 0xFFFFFFF5)
    call("GetStdHandle")
    a.store_rax_rip("var_stdout")

    # 1. TlsAlloc + set/get
    call("TlsAlloc")
    a.store_r32_rip("var_tlsslot", "eax")
    expect_not_eax(0xFFFFFFFF, 1)

    # 2. FlsAlloc
    a.xor32("ecx")
    call("FlsAlloc")
    a.store_r32_rip("var_flsslot", "eax")
    expect_not_eax(0xFFFFFFFF, 2)

    a.load_r32_rip("ecx", "var_tlsslot")
    a.r32_imm("edx", 0x1111)
    call("TlsSetValue")
    a.test_eax()
    a.jz("fail_3_entry")
    a.load_r32_rip("ecx", "var_tlsslot")
    call("TlsGetValue")
    a.cmp_rax(0x1111)
    a.jz("tl_ok")
    a.r32_imm("ecx", 3)
    a.jmp("fail")
    a.label("tl_ok")

    a.load_r32_rip("ecx", "var_flsslot")
    a.r32_imm("edx", 0x2222)
    call("FlsSetValue")
    a.test_eax()
    a.jz("fail_4_entry")
    a.load_r32_rip("ecx", "var_flsslot")
    call("FlsGetValue")
    a.cmp_rax(0x2222)
    a.jz("fl_ok")
    a.r32_imm("ecx", 4)
    a.jmp("fail")
    a.label("fl_ok")
    a.jmp("tls_done")
    a.label("fail_3_entry")
    a.r32_imm("ecx", 3)
    a.jmp("fail")
    a.label("fail_4_entry")
    a.r32_imm("ecx", 4)
    a.jmp("fail")
    a.label("tls_done")

    # 3. Static TLS on the main thread.
    a.load_r32_rip("ecx", "var_tls_index")
    call("TlsGetValue")
    a.test_rax()
    a.jz("stls_fail")
    a.load_dword_rax_edx()
    a.cmp_edx_imm(TLS_MAGIC)
    a.jz("stls_ok")
    a.label("stls_fail")
    a.r32_imm("ecx", 5)
    a.jmp("fail")
    a.label("stls_ok")

    # 4. Critical section init + event create.
    a.lea("rcx", "var_cs")
    call("InitializeCriticalSection")

    a.xor32("ecx")
    a.r32_imm("edx", 1)  # manual reset
    a.xor32("r8d")       # initially unsignaled
    a.xor32("r9d")
    call("CreateEventA")
    a.test_rax()
    a.jz("ev_fail")
    a.store_rax_rip("var_event")
    a.jmp("ev_ok")
    a.label("ev_fail")
    a.r32_imm("ecx", 6)
    a.jmp("fail")
    a.label("ev_ok")

    # WaitForSingleObject(event, 0) -> WAIT_TIMEOUT
    a.load_r64_rip("rcx", "var_event")
    a.xor32("edx")
    call("WaitForSingleObject")
    expect_eax(WAIT_TIMEOUT, 7)

    # SetEvent -> wait 1000ms -> WAIT_OBJECT_0
    a.load_r64_rip("rcx", "var_event")
    call("SetEvent")
    a.test_eax()
    a.jz("se_fail")
    a.jmp("se_ok")
    a.label("se_fail")
    a.r32_imm("ecx", 8)
    a.jmp("fail")
    a.label("se_ok")
    a.load_r64_rip("rcx", "var_event")
    a.r32_imm("edx", 1000)
    call("WaitForSingleObject")
    expect_eax(0, 9)

    # ResetEvent -> wait 0 -> WAIT_TIMEOUT
    a.load_r64_rip("rcx", "var_event")
    call("ResetEvent")
    a.load_r64_rip("rcx", "var_event")
    a.xor32("edx")
    call("WaitForSingleObject")
    expect_eax(WAIT_TIMEOUT, 10)
    a.load_r64_rip("rcx", "var_event")
    call("CloseHandle")

    # 5. Create 4 worker threads.
    # CreateThread(lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter,
    #              dwCreationFlags, lpThreadId): start in r8, param in r9.
    for idx in range(4):
        a.xor32("ecx")
        a.xor32("edx")
        a.lea("r8", "worker")
        a.r32_imm("r9d", idx + 1)
        a.store_rsp_imm64(0x20, 0)
        a.store_rsp_imm64(0x28, 0)
        a.lea("rax", f"var_tid{idx}")
        a.store_reg_rsp("rax", 0x28)
        call("CreateThread")
        a.test_rax()
        a.jz("ct_fail")
        a.store_rax_rip(f"var_h{idx}")
        a.jmp(f"ct_ok{idx}")
        a.label("ct_fail")
        a.r32_imm("ecx", 11)
        a.jmp("fail")
        a.label(f"ct_ok{idx}")

    # 6. Suspended thread: STILL_ACTIVE -> ResumeThread -> join -> exit 0x45.
    a.xor32("ecx")
    a.xor32("edx")
    a.lea("r8", "worker")
    a.r32_imm("r9d", 5)
    a.store_rsp_imm64(0x20, CREATE_SUSPENDED)
    a.store_rsp_imm64(0x28, 0)
    a.lea("rax", "var_tid5")
    a.store_reg_rsp("rax", 0x28)
    call("CreateThread")
    a.test_rax()
    a.jz("sus_fail")
    a.store_rax_rip("var_h5")
    a.jmp("sus_ok")
    a.label("sus_fail")
    a.r32_imm("ecx", 12)
    a.jmp("fail")
    a.label("sus_ok")

    a.load_r64_rip("rcx", "var_h5")
    a.lea("rdx", "var_ec5")
    call("GetExitCodeThread")
    a.test_eax()
    a.jz("ec_fail")
    a.load_r32_rip("eax", "var_ec5")
    expect_eax(STILL_ACTIVE, 13)
    a.jmp("ec_ok")
    a.label("ec_fail")
    a.r32_imm("ecx", 14)
    a.jmp("fail")
    a.label("ec_ok")

    a.load_r64_rip("rcx", "var_h5")
    call("ResumeThread")
    expect_eax(1, 15)  # previous suspend count was 1
    a.load_r64_rip("rcx", "var_h5")
    a.r32_imm("edx", INFINITE)
    call("WaitForSingleObject")
    expect_eax(0, 16)
    a.load_r64_rip("rcx", "var_h5")
    a.lea("rdx", "var_ec5")
    call("GetExitCodeThread")
    a.test_eax()
    a.jz("ec5_fail")
    a.load_r32_rip("eax", "var_ec5")
    a.cmp_eax(0x45)
    a.jz("ec5_good")
    a.mov_rr("ecx", "rax")
    a.jmp("fail")
    a.label("ec5_good")
    a.jmp("ec5_ok")
    a.label("ec5_fail")
    a.r32_imm("ecx", 18)
    a.jmp("fail")
    a.label("ec5_ok")
    a.load_r64_rip("rcx", "var_h5")
    call("CloseHandle")

    # 7. WaitForMultipleObjects on handles 2 and 3 (wait-any), then join all.
    a.r32_imm("ecx", 2)
    a.lea("rdx", "var_h2")
    a.xor32("r8d")
    a.r32_imm("r9d", INFINITE)
    call("WaitForMultipleObjects")
    a.test_eax()
    a.jz("wm_ok")
    expect_eax(1, 19)
    a.label("wm_ok")

    for idx in range(4):
        a.load_r64_rip("rcx", f"var_h{idx}")
        a.r32_imm("edx", INFINITE)
        call("WaitForSingleObject")
        expect_eax(0, 20 + idx)

    # 8. Exit codes.
    expected = [0x41, 0x42, 0x43, 77]
    for idx in range(4):
        a.load_r64_rip("rcx", f"var_h{idx}")
        a.lea("rdx", f"var_ec{idx}")
        call("GetExitCodeThread")
        a.test_eax()
        a.jz(f"ecx_fail{idx}")
        a.load_r32_rip("eax", f"var_ec{idx}")
        expect_eax(expected[idx], 25 + idx)
        a.jmp(f"ecx_ok{idx}")
        a.label(f"ecx_fail{idx}")
        a.r32_imm("ecx", 24)
        a.jmp("fail")
        a.label(f"ecx_ok{idx}")

    for idx in range(4):
        a.load_r64_rip("rcx", f"var_h{idx}")
        call("CloseHandle")

    # 9. Shared counters: 4 workers + the suspended one = 5.
    a.load_r64_rip("rax", "var_counter")
    a.cmp_rax(5)
    a.jz("cnt_ok")
    a.r32_imm("ecx", 30)
    a.jmp("fail")
    a.label("cnt_ok")
    a.load_r32_rip("eax", "var_atomic")
    expect_eax(5, 31)

    # 10. Main thread's TLS/FLS values survived the workers.
    a.load_r32_rip("ecx", "var_tlsslot")
    call("TlsGetValue")
    a.cmp_rax(0x1111)
    a.jz("mtls_ok")
    a.r32_imm("ecx", 32)
    a.jmp("fail")
    a.label("mtls_ok")
    a.load_r32_rip("ecx", "var_flsslot")
    call("FlsGetValue")
    a.cmp_rax(0x2222)
    a.jz("mfls_ok")
    a.r32_imm("ecx", 33)
    a.jmp("fail")
    a.label("mfls_ok")

    # 11. SEH imports behave sanely.
    a.lea("rcx", "var_context")
    call("RtlCaptureContext")
    a.load_r32_rip("eax", "var_context", 0x30)
    expect_eax(0x0010000B, 34)

    a.lea("rcx", "var_ft")
    a.r32_imm("edx", 1)
    a.r64_imm("r8", IMAGE_BASE)
    call("RtlAddFunctionTable")
    expect_eax(1, 35)
    a.lea("rcx", "var_ft")
    call("RtlDeleteFunctionTable")
    expect_eax(1, 36)

    a.lea("rcx", "worker")
    a.lea("rdx", "var_lookup_base")
    a.xor32("r8d")
    call("RtlLookupFunctionEntry")
    expect_rax_zero(37)
    a.load_r64_rip("rax", "var_lookup_base")
    a.cmp_rax(0)
    a.jz("lf_ok")
    a.r32_imm("ecx", 38)
    a.jmp("fail")
    a.label("lf_ok")

    a.r32_imm("ecx", 1)
    a.lea("rdx", "veh_handler")
    call("AddVectoredExceptionHandler")
    a.test_rax()
    a.jz("veh_fail")
    a.store_rax_rip("var_veh")
    a.mov_rr("rcx", "rax")
    call("RemoveVectoredExceptionHandler")
    expect_eax(1, 39)
    a.jmp("veh_ok")
    a.label("veh_fail")
    a.r32_imm("ecx", 40)
    a.jmp("fail")
    a.label("veh_ok")

    # 12. Free TLS/FLS slots.
    a.load_r32_rip("ecx", "var_tlsslot")
    call("TlsFree")
    expect_eax(1, 41)
    a.load_r32_rip("ecx", "var_flsslot")
    call("FlsFree")
    expect_eax(1, 42)

    # PASS
    a.load_r64_rip("rcx", "var_stdout")
    a.lea("rdx", "str_ok")
    a.r32_imm("r8d", len(MESSAGES["str_ok"]))
    a.lea("r9", "var_written")
    a.store_rsp_imm64(0x20, 0)
    call("WriteFile")
    a.xor32("ecx")
    call("ExitProcess")

    # FAIL: print marker, exit with the failing check code.
    a.label("fail")
    a.store_r32_rip("var_failcode", "ecx")
    a.load_r64_rip("rcx", "var_stdout")
    a.lea("rdx", "str_fail")
    a.r32_imm("r8d", len(MESSAGES["str_fail"]))
    a.lea("r9", "var_written")
    a.store_rsp_imm64(0x20, 0)
    call("WriteFile")
    a.load_r32_rip("ecx", "var_failcode")
    call("ExitProcess")

    # Vectored handler stub (never called: faults terminate the process).
    a.label("veh_handler")
    a.xor32("eax")
    a.ret()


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
    for name, blob in MESSAGES.items():
        put(name, blob, 1)

    # Patch the TLS directory with absolute virtual addresses.
    tls_dir_off = labels["tls_dir"] - code_len
    raw_va = IMAGE_BASE + SECTION_RVA + labels["tls_raw"]
    index_va = IMAGE_BASE + SECTION_RVA + labels["var_tls_index"]
    struct.pack_into(
        "<QQQQII", data, tls_dir_off,
        raw_va, raw_va + 16, index_va, 0, 16, 0,
    )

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
            raise SystemExit(f"make_thread_exe: unresolved label {label}")
        disp = target + addend - (disp_pos + 4)
        struct.pack_into("<i", section, disp_pos, disp)

    return bytes(section), {
        "desc": desc_off,
        "desc_size": 20 * (len(DLLS) + 1),
        "code_span": code_span,
        "tls_off": labels["tls_dir"],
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
    img[opt + 60:opt + 64] = struct.pack("<I", header_size)
    img[opt + 64:opt + 68] = struct.pack("<I", 0)
    struct.pack_into("<HH", img, opt + 68, 3, 0x8160)
    struct.pack_into("<QQQQ", img, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", img, opt + 104, 0, 16)
    dirs = opt + 112
    struct.pack_into("<II", img, dirs + 8, SECTION_RVA + meta["desc"], meta["desc_size"])
    struct.pack_into("<II", img, dirs + 9 * 8, SECTION_RVA + meta["tls_off"], 40)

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
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pethreads.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
