#!/usr/bin/env python3
"""Cross-platform Setup ISO builder (mirrors the Makefile `iso` target).

Builds the kernel and ring-3 userland, lays out build/iso_root, installs the
Limine BIOS stages and packs build/rust-os-v<VERSION>.iso with xorriso.
Linux CI keeps using `make iso`; on Windows (no GNU make toolchain) run:

    python scripts/build_iso.py

For a local iteration loop add `--fast`, which builds with the `release-fast`
cargo profile (thin LTO, 16 codegen units) instead of `release`:

    python scripts/build_iso.py --fast

Tool discovery:
  * xorriso / mformat / mmd / mcopy are looked up on PATH, then in
    $RUSTOS_TOOLS/bin (default ~/rustos-tools/bin).
  * limine/limine.exe is used on Windows, limine/limine elsewhere.
  * Cargo uses the host toolchain on Linux and the gnu toolchain
    (`+stable-x86_64-pc-windows-gnu`) on Windows when rustup has it installed.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
ISO_ROOT = BUILD / "iso_root"
LIMINE_DIR = ROOT / "limine"
RELEASE_PROFILE = "release"
FAST_PROFILE = "release-fast"
USERLAND_DIR = ROOT / "userland"


def kernel_elf(profile: str) -> Path:
    return ROOT / "target" / "x86_64-unknown-none" / profile / "kernel"


def userland_elf_dir(profile: str) -> Path:
    return USERLAND_DIR / "target" / "x86_64-unknown-none" / profile
USERLAND_BINS = ["sh", "hello", "echo", "cat", "ls", "crash", "rm", "cp", "touch", "init", "svc", "idle", "wget", "beep", "reg", "sandbox", "vault", "sysfuzz", "guihello"]
PE_BINS = ["pehello.exe", "regtest.exe", "pefile.exe", "pegui.exe", "dlltest.exe", "pethreads.exe", "pecrt.exe", "pehttp.exe", "pecom.exe", "pecrypto.exe", "peuictl.exe", "peseh.exe"]
DLL_BINS = ["hello.dll"]
MODULE_BINS = USERLAND_BINS + PE_BINS + DLL_BINS
USERLAND_RUSTFLAGS = (
    "-C relocation-model=static -C link-arg=-Tlinker.ld -C link-arg=-nostdlib "
    "-C link-arg=-z -C link-arg=max-page-size=0x1000"
)
MBR_TEMPLATE = "build/limine_mbr_tpl.img"
MBR_PART_START = 2048
MBR_PART_SECTORS = 63488

LIMINE_CONF = """timeout: 0

/Rust OS v{version} Setup
    protocol: limine
    path: boot():/boot/kernel
    cmdline: setup=1
    module_path: boot():/EFI/BOOT/BOOTX64.EFI
    module_string: bootx64.efi
    module_path: boot():/boot/limine/limine-bios.sys
    module_string: limine-bios.sys
    module_path: boot():/boot/limine/limine-hdd-boot.bin
    module_string: limine-hdd-boot.bin
""" + "".join(
    f"    module_path: boot():/boot/bin/{b}\n    module_string: user:{b}\n"
    for b in MODULE_BINS
)

IS_WINDOWS = os.name == "nt"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sign_binary  # noqa: E402


def die(msg: str, code: int = 2) -> "NoReturn":  # noqa: F821
    print(f"build_iso: {msg}", file=sys.stderr)
    raise SystemExit(code)


def setup_env() -> None:
    """Puts the local Windows toolchain directory (if any) on PATH."""
    if not IS_WINDOWS:
        return
    tools = Path(os.environ.get("RUSTOS_TOOLS", Path.home() / "rustos-tools"))
    local_bin = tools / "bin"
    if local_bin.is_dir():
        os.environ["PATH"] = f"{local_bin}{os.pathsep}{os.environ.get('PATH', '')}"


def require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        die(f"'{name}' not found on PATH (Windows: add ~/rustos-tools/bin to PATH; Linux: apt-get install xorriso mtools)")
    return path


def run(cmd: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    print("$ " + " ".join(str(c) for c in cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def read_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        die("could not read version from Cargo.toml")
    return m.group(1)


def cargo_cmd(args: list[str]) -> list[str]:
    cargo = shutil.which("cargo") or "cargo"
    if IS_WINDOWS:
        toolchain = os.environ.get("RUSTOS_CARGO_TOOLCHAIN", "stable-x86_64-pc-windows-gnu")
        if toolchain:
            probe = subprocess.run(
                [cargo, f"+{toolchain}", "--version"], capture_output=True, text=True
            )
            if probe.returncode == 0:
                return [cargo, f"+{toolchain}", *args]
            # Plain cargo picks the MSVC toolchain where Git's link.exe can shadow
            # the real linker; only fall back to it when the gnu toolchain is absent.
            print(f"build_iso: cargo toolchain '{toolchain}' not available, using default cargo", flush=True)
    return [cargo, *args]


def limine_host_tool() -> Path:
    exe = LIMINE_DIR / ("limine.exe" if IS_WINDOWS else "limine")
    if not exe.is_file():
        alt = LIMINE_DIR / ("limine" if IS_WINDOWS else "limine.exe")
        if alt.is_file():
            return alt
        die(f"{exe} not found; clone limine v11.x-binary into limine/ (Windows also needs limine.exe)")
    return exe


def build_kernel_and_userland(profile: str) -> None:
    run(cargo_cmd(["build", "--profile", profile]))
    env = os.environ.copy()
    env["RUSTFLAGS"] = USERLAND_RUSTFLAGS
    run(cargo_cmd(["build", "--profile", profile]), cwd=USERLAND_DIR, env=env)


def install_limine_bios_mbr(limine: Path) -> None:
    template = ROOT / MBR_TEMPLATE
    template.parent.mkdir(parents=True, exist_ok=True)
    with open(template, "wb") as f:
        f.truncate(32 * 1024 * 1024)
        f.seek(0x1BE)
        f.write(
            struct.pack(
                "<B3sB3sII",
                0x80,
                b"\xfe\xff\xff",
                0x0C,
                b"\xfe\xff\xff",
                MBR_PART_START,
                MBR_PART_SECTORS,
            )
        )
        f.seek(0x1FE)
        f.write(b"\x55\xaa")
    try:
        mformat = require_tool("mformat")
        # mtools' image@@offset addressing does not like Windows drive letters;
        # MBR_TEMPLATE is relative to ROOT so no drive prefix appears.
        run([mformat, "-i", f"{MBR_TEMPLATE}@@{MBR_PART_START * 512}", "-F", "::"])
        run([str(limine), "bios-install", MBR_TEMPLATE])
        hdd = ISO_ROOT / "boot" / "limine" / "limine-hdd-boot.bin"
        hdd.write_bytes(template.read_bytes()[: 64 * 512])
    finally:
        template.unlink(missing_ok=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Build the Rust OS Setup ISO.")
    ap.add_argument(
        "--fast",
        action="store_true",
        help="build with the release-fast cargo profile (thin LTO, parallel codegen) "
             "for local iteration; the release profile stays the default",
    )
    return ap.parse_args(argv)


def main() -> int:
    args = parse_args()
    setup_env()
    if IS_WINDOWS and platform.machine() not in ("AMD64", "x86_64"):
        die(f"unsupported Windows architecture: {platform.machine()}")

    profile = FAST_PROFILE if args.fast else RELEASE_PROFILE
    kernel_elf_path = kernel_elf(profile)
    userland_elf_path = userland_elf_dir(profile)

    version = read_version()
    iso_name = f"build/rust-os-v{version}.iso"
    print(f"Rust OS v{version} -> {iso_name} (profile: {profile})", flush=True)

    xorriso = require_tool("xorriso")
    limine = limine_host_tool()

    build_kernel_and_userland(profile)

    if not kernel_elf_path.is_file():
        die(f"kernel ELF missing at {kernel_elf_path}")
    missing = [b for b in USERLAND_BINS if not (userland_elf_path / b).is_file()]
    if missing:
        die(f"userland binaries missing: {', '.join(missing)}")

    # Verified boot: sign the kernel and every userland binary with the dev key.
    sign_binary.check_keys()
    sign_binary.ensure_signed(kernel_elf_path)
    for b in USERLAND_BINS:
        sign_binary.ensure_signed(userland_elf_path / b)

    if ISO_ROOT.exists():
        shutil.rmtree(ISO_ROOT)
    for sub in ("boot/limine", "EFI/BOOT", "boot/bin"):
        (ISO_ROOT / sub).mkdir(parents=True, exist_ok=True)

    shutil.copyfile(kernel_elf_path, ISO_ROOT / "boot" / "kernel")
    for b in USERLAND_BINS:
        shutil.copyfile(userland_elf_path / b, ISO_ROOT / "boot" / "bin" / b)
    run([sys.executable, str(ROOT / "scripts" / "make_pe_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pehello.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_reg_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "regtest.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_file_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pefile.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_gui_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pegui.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_dll_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "hello.dll"),
         str(ISO_ROOT / "boot" / "bin" / "dlltest.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_thread_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pethreads.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_crt_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pecrt.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_winsock_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pehttp.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_com_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pecom.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_crypto_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "pecrypto.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_ui_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "peuictl.exe")])
    run([sys.executable, str(ROOT / "scripts" / "make_seh_exe.py"),
         str(ISO_ROOT / "boot" / "bin" / "peseh.exe")])
    for b in PE_BINS + DLL_BINS:
        sign_binary.ensure_signed(ISO_ROOT / "boot" / "bin" / b)

    install_limine_bios_mbr(limine)

    (ISO_ROOT / "boot" / "limine" / "limine.conf").write_text(
        LIMINE_CONF.format(version=version), encoding="utf-8", newline="\n"
    )
    for name in ("limine-bios.sys", "limine-bios-cd.bin", "limine-uefi-cd.bin"):
        shutil.copyfile(LIMINE_DIR / name, ISO_ROOT / "boot" / "limine" / name)
    for name in ("BOOTX64.EFI", "BOOTIA32.EFI"):
        shutil.copyfile(LIMINE_DIR / name, ISO_ROOT / "EFI" / "BOOT" / name)

    iso_path = ROOT / iso_name
    iso_path.unlink(missing_ok=True)
    run(
        [
            xorriso, "-as", "mkisofs", "-R", "-r", "-J",
            "-b", "boot/limine/limine-bios-cd.bin",
            "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table", "-hfsplus",
            "-apm-block-size", "2048",
            "--efi-boot", "boot/limine/limine-uefi-cd.bin",
            "-efi-boot-part", "--efi-boot-image", "--protective-msdos-label",
            "build/iso_root", "-o", iso_name,
        ]
    )
    run([str(limine), "bios-install", iso_name])
    print(f"Built Setup ISO: {iso_name}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
