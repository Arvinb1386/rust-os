#!/usr/bin/env python3
"""Boots the real Rust OS desktop (ring-3 shell + compositor) with a service
entry that launches Notepad++, then captures QEMU screendumps of the desktop.

Usage: python scripts/desktop_notepadpp.py [--out-dir renders] [--wait 30]

The disk image gets `/apps/notepadpp` (staged from the cached portable zip) and
an `/etc/services` that starts `notepadpp` next to `idle`.  Screenshots are
written as PNG.
"""
from __future__ import annotations

import argparse
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
WORK = BUILD / "desktop-notepadpp"
REL = "build/desktop-notepadpp"
SERVICES = "idle /bin/idle\nnotepadpp /apps/notepadpp/notepad++.exe\n"

sys.path.insert(0, str(ROOT / "scripts"))
import smoke_test as st  # noqa: E402
import sign_binary  # noqa: E402


def make_disk(bins_dir: Path, disk: Path) -> None:
    mformat = st.require_tool("mformat", "mtools")
    mmd = st.require_tool("mmd", "mtools")
    mcopy = st.require_tool("mcopy", "mtools")
    total = 96 * 1024 * 1024
    start_lba = 2048
    part_sectors = total // 512 - start_lba
    with open(disk, "wb") as f:
        f.truncate(total)
        mbr = bytearray(512)
        mbr[0x1BE:0x1CE] = struct.pack(
            "<B3sB3sII", 0x80, b"\xfe\xff\xff", 0x0C, b"\xfe\xff\xff", start_lba, part_sectors
        )
        mbr[0x1FE:0x200] = b"\x55\xaa"
        f.seek(0)
        f.write(mbr)
    addr = f"{disk.relative_to(ROOT).as_posix()}@@{start_lba * 512}"
    subprocess.run([mformat, "-i", addr, "-F", "::"], cwd=ROOT, check=True)
    subprocess.run([mmd, "-i", addr, "::/bin"], cwd=ROOT, check=True)
    for b in st.USER_BINS:
        subprocess.run([mcopy, "-i", addr, str(bins_dir / b), f"::/bin/{b}"], cwd=ROOT, check=True)
    svc = WORK / "services"
    svc.write_text(SERVICES, encoding="ascii", newline="\n")
    subprocess.run([mmd, "-i", addr, "::/etc"], cwd=ROOT, check=True)
    subprocess.run([mcopy, "-i", addr, str(svc), "::/etc/services"], cwd=ROOT, check=True)
    # Notepad++ portable tree (signed with the dev key for verified boot).
    cache = st.NOTEPADPP_CACHE
    staged = WORK / "npp"
    if staged.exists():
        shutil.rmtree(staged)
    shutil.copytree(cache, staged)
    sign_binary.ensure_signed(staged / "notepad++.exe")
    subprocess.run([mmd, "-i", addr, "::/apps"], cwd=ROOT, check=True)
    subprocess.run([mcopy, "-i", addr, "-s", str(staged), "::/apps/notepadpp"], cwd=ROOT, check=True)


def make_iso(iso: Path) -> None:
    root = WORK / "iso_root"
    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(ROOT / "build" / "iso_root", root)
    conf = root / "boot" / "limine" / "limine.conf"
    text = conf.read_text(encoding="utf-8")
    text = text.replace("cmdline: setup=1", "cmdline: ")
    conf.write_text(text, encoding="utf-8", newline="\n")
    xorriso = st.require_tool("xorriso", "xorriso")
    subprocess.run(
        [
            xorriso, "-as", "mkisofs", "-R", "-r", "-J",
            "-b", "boot/limine/limine-bios-cd.bin",
            "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table", "-hfsplus",
            "-apm-block-size", "2048",
            "--efi-boot", "boot/limine/limine-uefi-cd.bin",
            "-efi-boot-part", "--efi-boot-image", "--protective-msdos-label",
            root.relative_to(ROOT).as_posix(), "-o", iso.relative_to(ROOT).as_posix(),
        ],
        cwd=ROOT,
        check=True,
    )


def ppm_to_png(ppm: Path, png: Path) -> None:
    import zlib

    raw = ppm.read_bytes()
    header = []
    idx = 0
    while len(header) < 4:
        while raw[idx : idx + 1].isspace():
            idx += 1
        start = idx
        while not raw[idx : idx + 1].isspace():
            idx += 1
        header.append(raw[start:idx])
    idx += 1
    assert header[0] == b"P6"
    w, h = int(header[1]), int(header[2])
    px = raw[idx:]
    stride = w * 3
    rows = b"".join(b"\x00" + px[y * stride : (y + 1) * stride] for y in range(h))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    out = b"\x89PNG\r\n\x1a\n"
    out += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    out += chunk(b"IDAT", zlib.compress(rows, 6))
    out += chunk(b"IEND", b"")
    png.write_bytes(out)


class Mon:
    def __init__(self, port: int):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        time.sleep(0.5)
        self._drain()

    def _drain(self) -> None:
        self.s.settimeout(0.2)
        try:
            while self.s.recv(65536):
                pass
        except (socket.timeout, ConnectionResetError, OSError):
            pass
        self.s.settimeout(10)

    def cmd(self, line: str, wait: float = 0.35) -> None:
        try:
            self.s.sendall((line + "\n").encode())
        except OSError:
            return
        time.sleep(wait)
        self._drain()

    def shot(self, rel_ppm: str) -> None:
        self.cmd(f'screendump "{rel_ppm}"', 0.8)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="build/desktop-notepadpp")
    ap.add_argument("--wait", type=float, default=25.0)
    ap.add_argument("--shots", type=int, default=3)
    ap.add_argument("--interval", type=float, default=4.0)
    args = ap.parse_args()

    st.setup_toolchain_path()
    WORK.mkdir(parents=True, exist_ok=True)
    if not st.NOTEPADPP_CACHE.joinpath("notepad++.exe").is_file():
        print("Notepad++ not cached: run scripts/fetch_notepadpp.py", file=sys.stderr)
        return 1
    iso = WORK / "desktop.iso"
    disk = WORK / "desktop-disk.img"
    serial = WORK / "serial.log"
    if serial.exists():
        serial.unlink()
    make_disk(ROOT / "build" / "iso_root" / "boot" / "bin", disk)
    make_iso(iso)
    port = st.free_port()
    qemu = st.find_qemu(None)
    code, vars_src = st.find_ovmf(None, None)
    vars_copy = WORK / "OVMF_VARS.fd"
    shutil.copyfile(vars_src, vars_copy)
    with open(WORK / "qemu.log", "wb") as qf:
        proc = subprocess.Popen(
            [
                qemu, "-M", "q35", "-m", "512M", "-smp", "1", "-rtc", "base=utc",
                "-display", "none", "-monitor", f"tcp:127.0.0.1:{port},server,nowait",
                "-no-reboot", "-serial", f"file:{REL}/serial.log",
                "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
                "-audiodev", "none,id=audio0", "-device", "AC97,audiodev=audio0",
                "-device", "qemu-xhci", "-device", "usb-kbd",
                "-accel", "tcg", "-cpu", "max",
                "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={Path(code).as_posix()}",
                "-drive", f"if=pflash,unit=1,format=raw,file={vars_copy.relative_to(ROOT).as_posix()}",
                "-cdrom", iso.relative_to(ROOT).as_posix(),
                "-drive", f"file={disk.relative_to(ROOT).as_posix()},format=raw,if=none,id=deskdisk",
                "-device", "ide-hd,drive=deskdisk,bus=ide.0",
            ],
            cwd=ROOT,
            stdout=qf,
            stderr=subprocess.STDOUT,
        )

    def text() -> str:
        return serial.read_text(encoding="utf-8", errors="replace") if serial.exists() else ""

    mon = None
    try:
        for _ in range(int(args.wait * 2)):
            time.sleep(0.5)
            if "Launching desktop" in text() or "GUI" in text():
                break
        time.sleep(6.0)
        mon = Mon(port)
        for i in range(args.shots):
            mon.shot(f"{REL}/shot{i}.ppm")
            time.sleep(args.interval)
        mon.cmd("quit", 0.3)
    finally:
        if mon:
            try:
                mon.cmd("quit", 0.3)
            except Exception:
                pass
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for i in range(args.shots):
        ppm = WORK / f"shot{i}.ppm"
        if ppm.exists():
            out = out_dir / f"notepadpp-desktop-{i}.png"
            ppm_to_png(ppm, out)
            print("render:", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
