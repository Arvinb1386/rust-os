#!/usr/bin/env python3
"""Generates `build/peseh.exe`: a real PE32+ program exercising x64 structured
exception handling end to end.

It carries a real `.pdata` exception directory (`RUNTIME_FUNCTION` entries) and
`.xdata` `UNWIND_INFO` records (prolog unwind codes + `C_SCOPE_TABLE` data or a
custom language handler) and runs:

  T1  access violation inside a `__try` guarded region -> the scope filter
      returns EXCEPTION_EXECUTE_HANDLER and the `__except` block runs (the
      vectored handler was called first and returned CONTINUE_SEARCH);
  T2  nested frames: `outer` calls `inner`; `inner`'s filter returns
      CONTINUE_SEARCH so the walk unwinds `inner` and `outer`'s scope catches
      (proves `RtlVirtualUnwind` restores the caller frame / return address);
  T3  a vectored handler that fixes `ContextRecord->Rip` and returns
      EXCEPTION_CONTINUE_EXECUTION: execution resumes at the recovery label;
  T4  `RaiseException(0xE0000001)` inside a guarded region -> scope handler;
  T5  a custom language handler (not `__C_specific_handler`) that catches the
      fault and transfers control with `RtlUnwindEx`.

With the argument `zz` the program instead ends with an unhandled access
violation (the kernel must kill only this task).

Prints `SEH:OK` and exits 0 on success, or `SEH:FAIL` and exits with the failing
check number.

    python scripts/make_seh_exe.py [output-path]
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
    "GetCommandLineA",
    "AddVectoredExceptionHandler",
    "RaiseException",
    "RaiseFailFastException",
    "RtlUnwindEx",
    "RtlVirtualUnwind",
    "RtlCaptureContext",
    "RtlLookupFunctionEntry",
    "__C_specific_handler",
]
DLLS = [("kernel32.dll", IMPORTS)]

EXC_ACCESS_VIOLATION = 0xC0000005
EXC_RAISED = 0xE0000001
EXC_VEH = 0xE0000002
EXC_FAILFAST = 0xC0000409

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

    def inc_r64(self, reg: str) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0xFF, 0xC0 | (r & 7))

    def _modrm(self, reg_field: int, base: str, disp: int) -> bytes:
        b = REG[base] & 7
        if b == 4:  # rsp / r12 need a SIB byte
            if disp == 0:
                return bytes([(reg_field << 3) | 4, 0x24])
            if -0x80 <= disp <= 0x7F:
                return bytes([0x40 | (reg_field << 3) | 4, 0x24, disp & 0xFF])
            return bytes([0x80 | (reg_field << 3) | 4, 0x24]) + struct.pack("<i", disp)
        if disp == 0 and b != 5:
            return bytes([(reg_field << 3) | b])
        if -0x80 <= disp <= 0x7F:
            return bytes([0x40 | (reg_field << 3) | b, disp & 0xFF])
        return bytes([0x80 | (reg_field << 3) | b]) + struct.pack("<i", disp)

    def _rex(self, wide: bool, reg: int, base: str) -> list[int]:
        v = 0x40 | (0x08 if wide else 0) | (0x04 if reg >= 8 else 0) | (0x01 if REG[base] >= 8 else 0)
        if v == 0x40 and not wide:
            return []
        return [v if wide else v | 0x40]

    def mov_r64_mem(self, dst: str, base: str, disp: int = 0) -> None:
        """mov r64, [base+disp]."""
        r = REG[dst]
        self.emit(self._rex(True, r, base), 0x8B, self._modrm(r & 7, base, disp))

    def mov_r32_mem(self, dst: str, base: str, disp: int = 0) -> None:
        """mov r32, [base+disp]."""
        r = REG[dst]
        rex = self._rex(False, r, base)
        if rex:
            self.emit(rex)
        self.emit(0x8B, self._modrm(r & 7, base, disp))

    def mov_mem_r64(self, base: str, disp: int, src: str) -> None:
        """mov [base+disp], r64."""
        r = REG[src]
        self.emit(self._rex(True, r, base), 0x89, self._modrm(r & 7, base, disp))

    def mov_mem_r32(self, base: str, disp: int, src: str) -> None:
        """mov [base+disp], r32."""
        r = REG[src]
        rex = self._rex(False, r, base)
        if rex:
            self.emit(rex)
        self.emit(0x89, self._modrm(r & 7, base, disp))

    def movzx_eax_mem(self, base: str, disp: int = 0) -> None:
        """movzx eax, byte ptr [base+disp]."""
        rex = self._rex(False, 0, base)
        if rex:
            self.emit(rex)
        self.emit(0x0F, 0xB6, self._modrm(0, base, disp))

    def cmp_eax(self, imm: int) -> None:
        self.emit(0x3D)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_rr(self, a_reg: str, b_reg: str) -> None:
        """cmp a_reg, b_reg (64-bit)."""
        d, src = REG[a_reg], REG[b_reg]
        rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if d >= 8 else 0)
        self.emit(rex, 0x39, 0xC0 | ((src & 7) << 3) | (d & 7))

    def cmp_r64_imm8(self, reg: str, imm: int) -> None:
        r = REG[reg]
        self.emit(0x48 | (0x01 if r >= 8 else 0), 0x83, 0xF8 | (r & 7), imm & 0xFF)

    def test_eax(self) -> None:
        self.emit(0x85, 0xC0)

    def test_rax(self) -> None:
        self.emit(0x48, 0x85, 0xC0)

    def jcc(self, op: int, label: str) -> None:
        self.emit(0x0F, op)
        self._rel32(0, label)

    def jz(self, label: str) -> None:
        self.jcc(0x84, label)

    def jnz(self, label: str) -> None:
        self.jcc(0x85, label)

    def jmp(self, label: str) -> None:
        self.emit(0xE9)
        self._rel32(0, label)

    def call(self, label: str) -> None:
        self.emit(0xE8)
        self._rel32(0, label)

    def call_iat(self, slot_label: str) -> None:
        self.emit(0xFF, 0x15)
        self._rel32(0, slot_label)

    def jmp_iat(self, slot_label: str) -> None:
        self.emit(0xFF, 0x25)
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

    def store_imm32_rip(self, label: str, imm: int) -> None:
        """mov dword ptr [rip+label], imm32 (RIP is relative to the imm32 end)."""
        self.emit(0xC7, 0x05)
        self._rel32(0, label, -4)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def inc_mem32_rip(self, label: str) -> None:
        """inc dword ptr [rip+label]."""
        self.emit(0xFF, 0x05)
        self._rel32(0, label)

    def store_rsp_imm64(self, disp: int, imm: int) -> None:
        """mov qword ptr [rsp+disp], imm32."""
        self.emit(0x48, 0xC7, 0x44, 0x24, disp)
        self.code.extend(struct.pack("<I", imm & 0xFFFFFFFF))

    def store_reg_rsp(self, reg: str, disp: int) -> None:
        """mov qword ptr [rsp+disp], reg."""
        r = REG[reg]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x89, 0x44 | ((r & 7) << 3), 0x24, disp)

    def ret(self) -> None:
        self.emit(0xC3)


MESSAGES = {
    "str_ok": b"SEH:OK\n",
    "str_fail": b"SEH:FAIL\n",
}

DATA_ITEMS = [
    ("var_stdout", bytes(8), 8),
    ("var_written", bytes(8), 8),
    ("var_veh", bytes(8), 8),
    ("var_veh_target", bytes(8), 8),
    ("var_lookup_base", bytes(8), 8),
    ("var_veh_count", bytes(4), 4),
    ("var_filter_count", bytes(4), 4),
    ("var_caught", bytes(4), 4),
    ("var_guarded_seen", bytes(4), 4),
    ("var_nested", bytes(4), 4),
    ("var_raised", bytes(4), 4),
    ("var_lang", bytes(4), 4),
    ("var_veh_stage", bytes(4), 4),
    ("var_ff", bytes(4), 4),
    ("var_failcode", bytes(4), 4),
    ("var_unwind_base", bytes(8), 8),
    ("var_fe", bytes(8), 8),
    ("var_handler_ret", bytes(8), 8),
    ("var_handler_data", bytes(8), 8),
    ("var_establisher", bytes(8), 8),
    ("var_est_capture", bytes(8), 8),
    ("var_context", bytes(0x4D0), 16),
]

# Functions with RUNTIME_FUNCTION entries: name -> (begin label, end label, kind).
# `kind` selects the UNWIND_INFO handler: "c" = __C_specific_handler thunk with a
# scope table, "lang" = the custom language handler.
FUNCTIONS = [
    ("guarded", "guarded", "guarded_end", "c", "scope_guarded"),
    ("inner", "inner", "inner_end", "c", "scope_inner"),
    ("outer", "outer", "outer_end", "c", "scope_outer"),
    ("raise_guarded", "raise_guarded", "raise_end", "c", "scope_raise"),
    ("lang_guarded", "lang_guarded", "lang_end", "lang", None),
    ("unwind_probe", "unwind_probe", "unwind_probe_end", "c", "scope_probe"),
    ("ff_guarded", "ff_guarded", "ff_end", "c", "scope_ff"),
]

# Scope tables: name -> list of (begin label, end label, filter label, target label)
SCOPES = {
    "scope_guarded": [("guard_begin", "guard_end", "filter_av", "guarded_except")],
    "scope_inner": [("inner_begin", "inner_end", "filter_never", "inner")],
    "scope_outer": [("outer_begin", "outer_end", "filter_av", "outer_except")],
    "scope_raise": [("raise_begin", "raise_end", "filter_raise", "raise_except")],
    "scope_probe": [("unwind_probe", "unwind_probe_end", "filter_never", "unwind_probe")],
    "scope_ff": [("ff_begin", "ff_end", "filter_ff", "ff_except")],
}

# UNWIND_INFO prolog descriptions: (prolog size, [(code_offset, op, opinfo), ...]).
# UWOP_PUSH_NONVOL = 0 (OpInfo = register), UWOP_ALLOC_SMALL = 2
# (OpInfo = (size - 8) / 8). Codes are stored in descending code-offset order.
PROLOG_PUSH_RBX_SUB_30 = (5, [(5, 2, 5), (1, 0, 3)])
PROLOG_SUB_28 = (4, [(4, 2, 4)])
PROLOG_PUSH_RBX_SUB_50 = (5, [(5, 2, 9), (1, 0, 3)])


def build_code(a: Asm) -> None:
    def call(name: str) -> None:
        a.call_iat(f"iat_{name}")

    # Entry point sits at the start of .text.
    a.label("entry")
    a.jmp("main_body")

    # ---- filter_av: EXCEPTION_POINTERS* -> EXCEPTION_EXECUTE_HANDLER on AV ----
    a.label("filter_av")
    a.mov_r64_mem("rax", "rcx", 0)  # ExceptionRecord
    a.mov_r32_mem("eax", "rax", 0)  # ExceptionCode
    a.inc_mem32_rip("var_filter_count")
    a.cmp_eax(EXC_ACCESS_VIOLATION)
    a.jnz("filter_av_no")
    a.r32_imm("eax", 1)
    a.ret()
    a.label("filter_av_no")
    a.xor32("eax")
    a.ret()

    # ---- filter_raise: matches RaiseException(0xE0000001) -------------------
    a.label("filter_raise")
    a.mov_r64_mem("rax", "rcx", 0)
    a.mov_r32_mem("eax", "rax", 0)
    a.inc_mem32_rip("var_filter_count")
    a.cmp_eax(EXC_RAISED)
    a.jnz("filter_raise_no")
    a.r32_imm("eax", 1)
    a.ret()
    a.label("filter_raise_no")
    a.xor32("eax")
    a.ret()

    # ---- filter_never: always CONTINUE_SEARCH --------------------------------
    a.label("filter_never")
    a.inc_mem32_rip("var_filter_count")
    a.xor32("eax")
    a.ret()

    # ---- filter_ff: matches STATUS_STACK_BUFFER_OVERRUN (fail-fast) ---------
    a.label("filter_ff")
    a.mov_r64_mem("rax", "rcx", 0)
    a.mov_r32_mem("eax", "rax", 0)
    a.inc_mem32_rip("var_filter_count")
    a.cmp_eax(EXC_FAILFAST)
    a.jnz("filter_ff_no")
    a.r32_imm("eax", 1)
    a.ret()
    a.label("filter_ff_no")
    a.xor32("eax")
    a.ret()

    # ---- veh_handler(EXCEPTION_POINTERS*) ------------------------------------
    # Counts its invocations; for EXC_VEH it rewrites ContextRecord->Rip to the
    # recovery label and returns EXCEPTION_CONTINUE_EXECUTION.
    a.label("veh_handler")
    a.push("rbx")
    a.push("rsi")
    a.sub_rsp(0x28)
    a.mov_rr("rbx", "rcx")
    a.inc_mem32_rip("var_veh_count")
    a.mov_r64_mem("rax", "rbx", 0)
    a.mov_r32_mem("eax", "rax", 0)
    a.cmp_eax(EXC_VEH)
    a.jnz("veh_search")
    a.mov_r64_mem("rsi", "rbx", 8)  # ContextRecord
    a.load_r64_rip("rax", "var_veh_target")
    a.mov_mem_r64("rsi", 0xF8, "rax")  # Rip
    a.r32_imm("eax", 0xFFFFFFFF)  # EXCEPTION_CONTINUE_EXECUTION
    a.jmp("veh_ret")
    a.label("veh_search")
    a.xor32("eax")
    a.label("veh_ret")
    a.add_rsp(0x28)
    a.pop("rsi")
    a.pop("rbx")
    a.ret()

    # ---- lang_handler: custom language handler that catches AV via RtlUnwindEx
    # lang_handler(ExceptionRecord, EstablisherFrame, ContextRecord, Dispatcher)
    a.label("lang_handler")
    a.push("rbx")
    a.push("rsi")
    a.push("rdi")
    a.sub_rsp(0x30)
    a.mov_rr("rbx", "rcx")
    a.mov_rr("rsi", "rdx")
    a.mov_rr("rdi", "r8")
    a.mov_r32_mem("eax", "rbx", 0)
    a.cmp_eax(EXC_ACCESS_VIOLATION)
    a.jnz("lang_search")
    a.mov_rr("rcx", "rsi")  # TargetFrame
    a.lea("rdx", "lang_block")  # TargetIp
    a.mov_rr("r8", "rbx")  # ExceptionRecord
    a.xor32("r9d")  # ReturnValue
    a.store_reg_rsp("rdi", 0x20)  # ContextRecord (arg5)
    a.store_rsp_imm64(0x28, 0)  # HistoryTable (arg6)
    call("RtlUnwindEx")
    a.label("lang_search")
    a.r32_imm("eax", 1)  # ExceptionContinueSearch
    a.add_rsp(0x30)
    a.pop("rdi")
    a.pop("rsi")
    a.pop("rbx")
    a.ret()

    # ---- thunk_c: jump through the IAT to __C_specific_handler --------------
    a.label("thunk_c")
    a.jmp_iat("iat___C_specific_handler")

    # ---- inner: has a scope whose filter always continues the search --------
    a.label("inner")
    a.sub_rsp(0x28)
    a.label("inner_begin")
    a.xor32("eax")
    a.mov_r64_mem("rax", "rax", 0)  # access violation
    a.label("inner_end")
    a.add_rsp(0x28)
    a.ret()

    # ---- outer: calls inner; its scope catches the AV ----------------------
    a.label("outer")
    a.push("rbx")
    a.sub_rsp(0x30)
    a.label("outer_begin")
    a.call("inner")
    a.emit(0x90)  # keeps the call's return address inside the scope range
    a.label("outer_end")
    a.store_imm32_rip("var_nested", 0xBAD)
    a.jmp("outer_ret")
    a.label("outer_except")
    a.store_imm32_rip("var_nested", 1)
    a.label("outer_ret")
    a.add_rsp(0x30)
    a.pop("rbx")
    a.ret()

    # ---- guarded: a __try/__except region around an access violation -------
    a.label("guarded")
    a.push("rbx")
    a.sub_rsp(0x30)
    a.load_r32_rip("ebx", "var_guarded_seen")
    a.inc_r64("rbx")
    a.store_r32_rip("var_guarded_seen", "ebx")
    a.label("guard_begin")
    a.xor32("eax")
    a.mov_r64_mem("rax", "rax", 0)  # access violation
    a.label("guard_end")
    a.store_imm32_rip("var_caught", 0xBAD)
    a.jmp("guarded_ret")
    a.label("guarded_except")
    a.store_imm32_rip("var_caught", 1)
    a.label("guarded_ret")
    a.label("guarded_end")
    a.add_rsp(0x30)
    a.pop("rbx")
    a.ret()

    # ---- raise_guarded: RaiseException inside a guarded region -------------
    a.label("raise_guarded")
    a.push("rbx")
    a.sub_rsp(0x30)
    a.label("raise_begin")
    a.r32_imm("ecx", EXC_RAISED)
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    call("RaiseException")
    a.emit(0x90)  # keeps the call's return address inside the scope range
    a.label("raise_end")
    a.store_imm32_rip("var_raised", 0xBAD)
    a.jmp("raise_ret")
    a.label("raise_except")
    a.store_imm32_rip("var_raised", 1)
    a.label("raise_ret")
    a.add_rsp(0x30)
    a.pop("rbx")
    a.ret()

    # ---- lang_guarded: handler is lang_handler, not __C_specific_handler ---
    a.label("lang_guarded")
    a.push("rbx")
    a.sub_rsp(0x30)
    a.label("lang_begin")
    a.xor32("eax")
    a.mov_r64_mem("rax", "rax", 0)
    a.label("lang_end")
    a.store_imm32_rip("var_lang", 0xBAD)
    a.jmp("lang_ret")
    a.label("lang_block")
    a.store_imm32_rip("var_lang", 1)
    a.label("lang_ret")
    a.add_rsp(0x30)
    a.pop("rbx")
    a.ret()

    # ---- unwind_probe: calls RtlCaptureContext + RtlLookupFunctionEntry +
    # RtlVirtualUnwind directly and checks the unwound context / out-params ---
    a.label("unwind_probe")
    a.push("rbx")
    a.sub_rsp(0x50)
    a.lea("rcx", "var_context")
    call("RtlCaptureContext")
    a.load_r64_rip("rax", "var_context", 0x98)
    a.store_rax_rip("var_est_capture")
    # RtlLookupFunctionEntry(Context.Rip, &ImageBase, NULL)
    a.load_r64_rip("rcx", "var_context", 0xF8)
    a.lea("rdx", "var_unwind_base")
    a.xor32("r8d")
    call("RtlLookupFunctionEntry")
    a.store_rax_rip("var_fe")
    # RtlVirtualUnwind(UNW_FLAG_EHANDLER, ImageBase, ControlPc, FunctionEntry,
    #                  &Context, &HandlerData, &EstablisherFrame, NULL)
    a.r32_imm("ecx", 1)
    a.load_r64_rip("rdx", "var_unwind_base")
    a.load_r64_rip("r8", "var_context", 0xF8)
    a.load_r64_rip("r9", "var_fe")
    a.lea("rax", "var_context")
    a.store_reg_rsp("rax", 0x20)
    a.lea("rax", "var_handler_data")
    a.store_reg_rsp("rax", 0x28)
    a.lea("rax", "var_establisher")
    a.store_reg_rsp("rax", 0x30)
    a.store_rsp_imm64(0x38, 0)
    call("RtlVirtualUnwind")
    a.store_rax_rip("var_handler_ret")
    a.label("unwind_probe_end")
    a.add_rsp(0x50)
    a.pop("rbx")
    a.ret()

    # ---- ff_guarded: RaiseFailFastException inside a guarded region --------
    a.label("ff_guarded")
    a.push("rbx")
    a.sub_rsp(0x30)
    a.label("ff_begin")
    a.xor32("ecx")
    a.xor32("edx")
    a.xor32("r8d")
    call("RaiseFailFastException")
    a.emit(0x90)  # keeps the call's return address inside the scope range
    a.label("ff_end")
    a.store_imm32_rip("var_ff", 0xBAD)
    a.jmp("ff_ret")
    a.label("ff_except")
    a.store_imm32_rip("var_ff", 1)
    a.label("ff_ret")
    a.add_rsp(0x30)
    a.pop("rbx")
    a.ret()

    # ---- veh_fix: VEH redirects the raised exception into veh_recover ------
    a.label("veh_fix")
    a.push("rbx")
    a.sub_rsp(0x20)
    a.lea("rax", "veh_recover")
    a.store_rax_rip("var_veh_target")
    a.store_imm32_rip("var_veh_stage", 1)
    a.r32_imm("ecx", EXC_VEH)
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    call("RaiseException")
    a.store_imm32_rip("var_veh_stage", 0xBAD)
    a.label("veh_recover")
    a.add_rsp(0x20)
    a.pop("rbx")
    a.ret()

    # ---- main ---------------------------------------------------------------
    def check_var(name: str, expected: int, code: int) -> None:
        a.load_r32_rip("eax", name)
        a.cmp_eax(expected)
        ok = f"ok_{code}_{len(a.code)}"
        a.jz(ok)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(ok)

    def check_reg_nonzero(reg: str, code: int) -> None:
        if reg in ("rax", "rbx", "rcx", "rdx"):
            a.test_rax()
        else:
            a.test_eax()
        ok = f"ok_{code}_{len(a.code)}"
        a.jnz(ok)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(ok)

    a.label("main_body")
    a.sub_rsp(0x28)
    a.r32_imm("ecx", 0xFFFFFFF5)  # STD_OUTPUT_HANDLE
    call("GetStdHandle")
    a.store_rax_rip("var_stdout")

    # T0: RtlLookupFunctionEntry finds `guarded` in .pdata.
    a.lea("rcx", "guard_begin")
    a.lea("rdx", "var_lookup_base")
    a.xor32("r8d")
    call("RtlLookupFunctionEntry")
    check_reg_nonzero("rax", 50)
    a.load_r64_rip("rax", "var_lookup_base")
    check_reg_nonzero("rax", 51)

    # VEH (first = TRUE) registered before any exception.
    a.r32_imm("ecx", 1)
    a.lea("rdx", "veh_handler")
    call("AddVectoredExceptionHandler")
    a.store_rax_rip("var_veh")
    check_reg_nonzero("rax", 52)

    # T1: guarded access violation, VEH first (continue search), scope catches.
    a.call("guarded")
    check_var("var_veh_count", 1, 53)
    check_var("var_caught", 1, 54)
    check_var("var_guarded_seen", 1, 55)

    # T2: nested frames, inner filter continues the search, outer catches.
    a.call("outer")
    check_var("var_nested", 1, 56)
    check_var("var_filter_count", 3, 57)
    check_var("var_veh_count", 2, 58)

    # T3: VEH fixes ContextRecord->Rip, returns CONTINUE_EXECUTION.
    a.call("veh_fix")
    check_var("var_veh_stage", 1, 59)
    check_var("var_veh_count", 3, 60)

    # T4: RaiseException inside a guarded region is caught by its scope.
    a.call("raise_guarded")
    check_var("var_raised", 1, 61)
    check_var("var_filter_count", 4, 62)
    check_var("var_veh_count", 4, 63)

    # T5: custom language handler + RtlUnwindEx.
    a.call("lang_guarded")
    check_var("var_lang", 1, 64)
    check_var("var_veh_count", 5, 65)

    # T6: direct RtlVirtualUnwind: handler + HandlerData/EstablisherFrame
    # out-params and the unwound context (RSP = establisher + 0x50 + 8 + 8).
    a.call("unwind_probe")
    a.load_r64_rip("rax", "var_handler_ret")
    check_reg_nonzero("rax", 66)
    a.load_r64_rip("rcx", "var_handler_data")
    a.mov_r32_mem("eax", "rcx", 0)
    check_reg_nonzero("rax", 67)
    a.load_r64_rip("rax", "var_establisher")
    a.load_r64_rip("rdx", "var_est_capture")
    a.cmp_rr("rax", "rdx")
    a.jz("ok_68")
    a.r32_imm("ecx", 68)
    a.jmp("fail")
    a.label("ok_68")
    a.load_r64_rip("rax", "var_establisher")
    a.emit(0x48, 0x05)  # add rax, 0x60
    a.code.extend(struct.pack("<I", 0x60))
    a.load_r64_rip("rdx", "var_context", 0x98)
    a.cmp_rr("rax", "rdx")
    a.jz("ok_69")
    a.r32_imm("ecx", 69)
    a.jmp("fail")
    a.label("ok_69")
    check_var("var_veh_count", 5, 70)

    # T7: RaiseFailFastException inside a guarded region is caught by its scope.
    a.call("ff_guarded")
    check_var("var_ff", 1, 71)
    check_var("var_veh_count", 6, 72)
    check_var("var_filter_count", 5, 73)

    # `zz` argument: end with an unhandled access violation.
    call("GetCommandLineA")
    a.mov_rr("rcx", "rax")
    a.label("arg_scan")
    a.movzx_eax_mem("rcx", 0)
    a.test_eax()
    a.jz("arg_done")
    a.cmp_eax(0x7A)
    a.jz("arg_hit")
    a.inc_r64("rcx")
    a.jmp("arg_scan")
    a.label("arg_hit")
    a.xor32("eax")
    a.mov_r64_mem("rax", "rax", 0)
    a.label("arg_done")

    # PASS
    a.load_r64_rip("rcx", "var_stdout")
    a.lea("rdx", "str_ok")
    a.r32_imm("r8d", len(MESSAGES["str_ok"]))
    a.lea("r9", "var_written")
    a.store_rsp_imm64(0x20, 0)
    call("WriteFile")
    a.xor32("ecx")
    call("ExitProcess")

    # FAIL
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


def unwind_info(prolog: int, ops: list[tuple[int, int, int]], flags: int, handler_rva: int, data: bytes) -> bytes:
    out = bytearray()
    out += bytes([1 | (flags << 3), prolog, len(ops), 0])
    for off, op, info in ops:
        # UNWIND_CODE: CodeOffset byte, then UnwindOp:4 | OpInfo:4.
        out += struct.pack("<H", (off & 0xFF) | ((op & 0xF) << 8) | ((info & 0xF) << 12))
    if len(ops) % 2:
        out += b"\x00\x00"
    if handler_rva is not None:
        out += struct.pack("<I", handler_rva)
    out += data
    while len(out) % 4:
        out += b"\x00"
    return bytes(out)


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

    def put(name: str, blob: bytes, align: int = 1) -> int:
        while len(data) % align:
            data.append(0)
        off = code_len + len(data)
        labels[name] = off
        data.extend(blob)
        return off

    def rva(label: str) -> int:
        return SECTION_RVA + labels[label]

    for name, blob, align in DATA_ITEMS:
        put(name, blob, align)
    for name, blob in MESSAGES.items():
        put(name, blob, 1)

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

    # UNWIND_INFO records, with the C_SCOPE_TABLE inlined after the handler RVA.
    for name, begin, end, kind, scope in FUNCTIONS:
        if name == "inner":
            prolog, ops = PROLOG_SUB_28
        elif name == "unwind_probe":
            prolog, ops = PROLOG_PUSH_RBX_SUB_50
        else:
            prolog, ops = PROLOG_PUSH_RBX_SUB_30
        handler_label = "thunk_c" if kind == "c" else "lang_handler"
        scope_data = b""
        if scope is not None:
            records = SCOPES[scope]
            blob = bytearray(struct.pack("<I", len(records)))
            for s_begin, s_end, filt, target in records:
                blob += struct.pack("<IIII", rva(s_begin), rva(s_end), rva(filt), rva(target))
            scope_data = bytes(blob)
        info = unwind_info(prolog, ops, 1, rva(handler_label), scope_data)
        put(f"xdata_{name}", info, 4)

    while len(data) % 4:
        data.append(0)

    # .pdata: RUNTIME_FUNCTION entries sorted by BeginAddress.
    entries = []
    for name, begin, end, kind, scope in FUNCTIONS:
        entries.append((rva(begin), rva(end), rva(f"xdata_{name}")))
    entries.sort()
    pdata = bytearray()
    for b, e, u in entries:
        pdata += struct.pack("<III", b, e, u)
    put("pdata", bytes(pdata), 4)

    section = bytearray(a.code)
    section.extend(data)
    for disp_pos, kind, label, addend in a.fixups:
        target = labels.get(label)
        if target is None:
            raise SystemExit(f"make_seh_exe: unresolved label {label}")
        disp = target + addend - (disp_pos + 4)
        struct.pack_into("<i", section, disp_pos, disp)

    return bytes(section), {
        "desc": desc_off,
        "desc_size": 20 * (len(DLLS) + 1),
        "code_span": code_span,
        "pdata_off": labels["pdata"],
        "pdata_size": len(pdata),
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
    # IMAGE_DIRECTORY_ENTRY_EXCEPTION (index 3) -> .pdata in .data.
    struct.pack_into(
        "<II", img, dirs + 3 * 8,
        data_rva + (meta["pdata_off"] - code_span), meta["pdata_size"],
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
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "peseh.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes, imports={len(IMPORTS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
