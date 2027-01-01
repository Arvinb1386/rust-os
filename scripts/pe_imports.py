#!/usr/bin/env python3
"""Parse PE32+ import tables and diff against the Rust OS Win32 stub tables.

Usage:
  python scripts/pe_imports.py [--exe build/notepadpp/extracted/notepad++.exe]
                               [--out docs/notepadpp-imports.md]
"""
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_EXE = os.path.join(ROOT, "build", "notepadpp", "extracted", "notepad++.exe")
OUT = os.path.join(ROOT, "docs", "notepadpp-imports.md")


def u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


def cstr(data, off):
    end = data.index(b"\0", off)
    return data[off:end].decode("ascii", "replace")


def parse_imports(path):
    """Returns {dll_lower: [name or '#ordinal']}."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"MZ":
        return None
    pe = u32(data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        return None
    nsec = u16(data, pe + 6)
    opt_size = u16(data, pe + 20)
    opt = pe + 24
    magic = u16(data, opt)
    if magic != 0x20B:  # PE32+
        return None
    # Data directories start at opt + 112 for PE32+.
    dirs = opt + 112
    imp_rva = u32(data, dirs + 8)
    imp_size = u32(data, dirs + 12)
    secs = []
    sec_off = opt + opt_size
    for i in range(nsec):
        o = sec_off + i * 40
        va = u32(data, o + 12)
        vsize = u32(data, o + 8)
        rawsize = u32(data, o + 16)
        rawptr = u32(data, o + 20)
        secs.append((va, max(vsize, rawsize), rawptr))

    def rva_to_off(rva):
        for va, size, raw in secs:
            if va <= rva < va + size:
                return raw + (rva - va)
        return None

    out = {}
    if imp_rva == 0:
        return out
    off = rva_to_off(imp_rva)
    if off is None:
        return out
    while True:
        orig = u32(data, off)
        name_rva = u32(data, off + 12)
        first = u32(data, off + 16)
        if orig == 0 and name_rva == 0 and first == 0:
            break
        dll = cstr(data, rva_to_off(name_rva)).lower()
        funcs = []
        thunk_rva = orig or first
        toff = rva_to_off(thunk_rva)
        while True:
            e = u64(data, toff)
            if e == 0:
                break
            if e & (1 << 63):
                funcs.append("#%d" % (e & 0xFFFF))
            else:
                funcs.append(cstr(data, rva_to_off(e & 0xFFFFFFFF) + 2))
            toff += 8
        out.setdefault(dll, []).extend(funcs)
        off += 20
    return out


def rust_stub_table():
    """Returns {dll_lower: set(names)} from src/win32/*.rs StubDef entries."""
    table = {}
    src = os.path.join(ROOT, "src", "win32")
    pat = re.compile(r'StubDef\s*\{\s*dll:\s*"([^"]+)",\s*name:\s*"([^"]+)"')
    pat2 = re.compile(r'sd\("([^"]+)",\s*"([^"]+)",\s*[a-zA-Z0-9_:]+\),')
    for fn in os.listdir(src):
        if not fn.endswith(".rs"):
            continue
        with open(os.path.join(src, fn), encoding="utf-8") as f:
            text = f.read()
        for dll, name in pat.findall(text) + pat2.findall(text):
            table.setdefault(dll.lower(), set()).add(name)
    return table


# By-ordinal imports resolved through stubs::ordinal_lookup in the kernel.
ORDINALS = {
    ("comctl32.dll", 17): "InitCommonControls",
    ("comctl32.dll", 345): "#345",
    ("comctl32.dll", 381): "#381",
    ("comctl32.dll", 410): "SetWindowSubclass",
    ("comctl32.dll", 411): "GetWindowSubclass",
    ("comctl32.dll", 412): "RemoveWindowSubclass",
    ("comctl32.dll", 413): "DefSubclassProc",
    ("oleaut32.dll", 4): "SysAllocStringLen",
    ("oleaut32.dll", 6): "SysFreeString",
    ("shell32.dll", 165): "SHAddFromPropSheetExtArray",
}


def ordinal_resolved(dll, func, table):
    if not func.startswith("#"):
        return None
    n = int(func[1:])
    name = ORDINALS.get((dll, n))
    if name is None:
        return False
    return name == "#%d" % n or name in table.get(dll, set())


def rust_builtin_dlls():
    table = rust_stub_table()
    path = os.path.join(ROOT, "src", "win32", "dll.rs")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    names = set(re.findall(r'"([a-z0-9_]+\.dll)"\s*=>\s*Some', text))
    names |= set(table.keys())
    return names


def main():
    exe = DEFAULT_EXE
    out_path = OUT
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--exe":
            exe = args[i + 1]; i += 2
        elif args[i] == "--out":
            out_path = args[i + 1]; i += 2
        else:
            i += 1
    if not os.path.isfile(exe):
        print(f"missing {exe}; run scripts/fetch_notepadpp.py first")
        return 1
    imports = parse_imports(exe)
    stubs = rust_stub_table()
    builtins = rust_builtin_dlls()
    lines = []
    total_fns = 0
    missing_total = 0
    dll_rows = []
    for dll in sorted(imports):
        funcs = imports[dll]
        have = stubs.get(dll, set())
        missing = []
        for f in funcs:
            if f.startswith("#"):
                if ordinal_resolved(dll, f, stubs) is not True:
                    missing.append(f)
            elif f not in have:
                missing.append(f)
        total_fns += len(funcs)
        missing_total += len(missing)
        dll_rows.append((dll, len(funcs), len(missing), dll in builtins))
    lines.append("# Notepad++ x64 portable — PE import inventory")
    lines.append("")
    lines.append(f"Binary: `{os.path.relpath(exe, ROOT).replace(os.sep, '/')}`")
    lines.append("")
    lines.append("| DLL | functions | missing | builtin |")
    lines.append("|---|---:|---:|---|")
    for dll, n, miss, is_builtin in dll_rows:
        lines.append(f"| {dll} | {n} | {miss} | {'yes' if is_builtin else 'no'} |")
    lines.append("")
    lines.append(f"Total imports: {total_fns}; missing/unimplemented: {missing_total}")
    lines.append("")
    for dll in sorted(imports):
        funcs = imports[dll]
        have = stubs.get(dll, set())
        missing = sorted(
            set(
                f
                for f in funcs
                if (ordinal_resolved(dll, f, stubs) is not True)
                if f.startswith("#") or f not in have
            )
        )
        implemented = sorted(set(f for f in funcs if not f.startswith("#") and f in have))
        ords = sorted(set(f for f in funcs if f.startswith("#")))
        lines.append(f"## {dll}")
        lines.append("")
        lines.append(f"- imported: {len(funcs)}, implemented: {len(implemented)}, missing: {len(missing)}")
        if ords:
            om = ", ".join(
                f"`{o}` -> `{ORDINALS.get((dll, int(o[1:])), '?')}`" for o in ords
            )
            lines.append(f"- by ordinal: {om}")
        lines.append("- missing: " + (", ".join(f"`{m}`" for m in missing) if missing else "(none)"))
        lines.append("")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"imports: {total_fns} functions across {len(imports)} DLLs; missing {missing_total}")
    for dll, n, miss, is_builtin in dll_rows:
        if miss:
            print(f"  {dll}: {miss}/{n} missing (builtin={'yes' if is_builtin else 'no'})")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
