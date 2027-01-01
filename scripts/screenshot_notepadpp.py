#!/usr/bin/env python3
"""Boots Rust OS headless, runs only the Notepad++ check and grabs a QEMU
desktop screenshot (`screendump`) once the Notepad++ window is on screen.

Usage: python scripts/screenshot_notepadpp.py [--mode uefi|bios] [--out PATH]

The guest is started with `smoke_only=notepadpp smoke_hold=20` so the app stays
on screen long enough to capture it. The screenshot is written as PNG (QEMU
produces PPM).
"""
from __future__ import annotations

import argparse
import shutil
import socket
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"


def ppm_to_png(ppm: Path, png: Path) -> None:
    raw = ppm.read_bytes()
    # P6\n<w> <h>\n<maxval>\n<data>
    parts = []
    idx = 0
    header = []
    while len(header) < 4:
        while raw[idx : idx + 1].isspace():
            idx += 1
        if raw[idx : idx + 1] == b"#":
            while raw[idx : idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while not raw[idx : idx + 1].isspace():
            idx += 1
        header.append(raw[start:idx])
    idx += 1
    assert header[0] == b"P6", header[0]
    w, h, maxval = int(header[1]), int(header[2]), int(header[3])
    assert maxval == 255
    px = raw[idx:]
    stride = w * 3
    rows = b"".join(b"\x00" + px[y * stride : (y + 1) * stride] for y in range(h))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    out = b"\x89PNG\r\n\x1a\n"
    out += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    out += chunk(b"IDAT", zlib.compress(rows, 6))
    out += chunk(b"IEND", b"")
    png.write_bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="uefi", choices=["uefi", "bios"])
    ap.add_argument("--iso", default=None)
    ap.add_argument("--out", default=str(BUILD / "notepadpp-screenshot.png"))
    ap.add_argument("--port", type=int, default=4599)
    ap.add_argument("--hold", type=int, default=20)
    args = ap.parse_args()

    sys.path.insert(0, str(ROOT / "scripts"))
    import smoke_test as st  # noqa: E402

    qemu = st.find_qemu(None)
    st.setup_toolchain_path()
    st.require_tool("xorriso", "install xorriso")
    iso_root = st.build_iso_root(True, st.FAST_PROFILE)
    version = st.read_version()
    smoke_cmdline = (
        "smoke=1 smoke_manifest=http://10.0.2.2:1/latest.json smoke_seed=1 "
        f"smoke_only=notepadpp smoke_hold={args.hold}"
    )
    iso = st.make_smoke_iso(iso_root, smoke_cmdline, version, args.mode)
    disk = st.make_smoke_disk(iso_root, args.mode)
    serial = BUILD / f"shot-serial-{args.mode}.log"
    if serial.exists():
        serial.unlink()
    cmd = [
        qemu,
        "-M", "q35",
        "-m", "512M",
        "-smp", "1",
        "-rtc", "base=utc",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{args.port},server=on,wait=off",
        "-no-reboot",
        "-serial", f"file:{serial.relative_to(ROOT).as_posix()}",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-audiodev", "none,id=audio0",
        "-device", "AC97,audiodev=audio0",
        "-device", "qemu-xhci",
        "-device", "usb-kbd",
        "-accel", "tcg",
        "-cpu", "max",
    ]
    if args.mode == "uefi":
        code, vars_src = st.find_ovmf(None, None)
        vars_copy = BUILD / f"OVMF_VARS_shot-{args.mode}.fd"
        shutil.copyfile(vars_src, vars_copy)
        cmd += [
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={Path(code).as_posix()}",
            "-drive", f"if=pflash,unit=1,format=raw,file={vars_copy.relative_to(ROOT).as_posix()}",
        ]
    else:
        cmd += ["-boot", "order=d"]
    cmd += ["-cdrom", iso.relative_to(ROOT).as_posix()]

    cmd += [
        "-drive", f"file={disk.relative_to(ROOT).as_posix()},format=raw,if=none,id=shotdisk",
        "-device", "ide-hd,drive=shotdisk,bus=ide.0",
    ]

    print("$ " + " ".join(cmd), flush=True)
    log = open(BUILD / "shot-qemu.log", "wb")
    proc = subprocess.Popen(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 180
        found = False
        while time.time() < deadline:
            if serial.exists() and "notepadpp HOLD" in serial.read_text(errors="ignore"):
                found = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.3)
        if not found:
            print("Notepad++ window never appeared; see", serial, file=sys.stderr)
            return 1
        time.sleep(1.0)
        sock = socket.create_connection(("127.0.0.1", args.port), timeout=10)
        f = sock.makefile("rwb", buffering=0)
        time.sleep(0.3)
        ppm = BUILD / "notepadpp-screenshot.ppm"
        f.write(f'screendump "{ppm.relative_to(ROOT).as_posix()}"\n'.encode())
        time.sleep(2.0)
        f.write(b"quit\n")
        time.sleep(0.5)
        sock.close()
        for _ in range(30):
            if ppm.exists() and ppm.stat().st_size > 1000:
                break
            time.sleep(0.3)
        if not ppm.exists():
            print("screendump produced no file", file=sys.stderr)
            return 1
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        ppm_to_png(ppm, out)
        print("screenshot:", out)
        return 0
    finally:
        try:
            proc.kill()
            proc.wait(timeout=10)
        except Exception:
            pass
        log.close()


if __name__ == "__main__":
    raise SystemExit(main())
