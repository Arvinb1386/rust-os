#!/usr/bin/env python3
"""Headless QEMU smoke test for Rust OS.

What it does
------------
1. (unless --skip-build) runs `make iso` to build build/iso_root and the Setup ISO.
2. Copies build/iso_root to build/smoke_iso_root, extends the Limine `cmdline:`
   with `smoke=1 smoke_manifest=<url>` and packs build/rust-os-v<VERSION>-smoke.iso.
3. Unless --manifest-url is given, starts scripts/update_server.py on a free port
   offering a synthetic newer release (version 99.0.0) built from the kernel ELF,
   so DHCP, HTTP, SHA-256 verification and ELF staging are tested offline.
4. Boots the smoke ISO in QEMU (UEFI via OVMF, or BIOS) with an emulated NIC on
   QEMU user networking (gateway 10.0.2.2), capturing COM1 to build/smoke-serial.log.
5. Checks the `SMOKE:` markers printed by src/selftest.rs and exits non-zero if
   any check failed or the VM timed out.

Exit codes: 0 = pass, 1 = smoke-test failure, 2 = setup/tooling problem.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
KERNEL_ELF = ROOT / "target" / "x86_64-unknown-none" / "release" / "kernel"
UPDATE_SERVER = ROOT / "scripts" / "update_server.py"
LOCAL_TEST_VERSION = "99.0.0"

# Ring-3 programs installed on the smoke disk (/bin/*) and the text file read by
# the shell checks (src/selftest.rs, `run_shell`).
USER_BINS = ["sh", "hello", "echo", "cat", "ls", "crash", "init", "svc", "idle", "wget", "beep", "reg", "sandbox", "touch", "vault", "sysfuzz", "guihello", "pehello.exe", "regtest.exe", "pefile.exe", "pegui.exe", "dlltest.exe", "pethreads.exe", "pecrt.exe", "pehttp.exe"]
SMOKE_DLLS = ["hello.dll"]
SMOKE_DISK_MIB = 64
SMOKE_PART_START = 2048  # LBA, 1 MiB
SMOKE_HELLO_TEXT = "HELLO:FROM:FAT32\n"
# Service table read by /bin/init in the init self-test: one service exits normally
# (/bin/hello) and one faults (/bin/crash), so init must start both and restart them.
SMOKE_SERVICES_TEXT = (
    "# smoke test service table: name path [args...]\n"
    "hello /bin/hello\n"
    "crasher /bin/crash\n"
)

NIC_DEVICES = {
    "e1000": "e1000",
    "pcnet": "pcnet",
    "rtl8139": "rtl8139",
    "virtio": "virtio-net-pci",
}

OVMF_PAIRS = [
    ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
    ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
    ("/usr/share/ovmf/OVMF_CODE.fd", "/usr/share/ovmf/OVMF_VARS.fd"),
    ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
    ("/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"),
    ("/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd", "/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd"),
]

TOOLS_DIR = Path(os.environ.get("RUSTOS_TOOLS", Path.home() / "rustos-tools"))
IS_WINDOWS = os.name == "nt"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sign_binary  # noqa: E402


def setup_toolchain_path() -> None:
    """Windows: prepend the local toolchain bin dir (xorriso, mtools) to PATH."""
    if not IS_WINDOWS:
        return
    local_bin = TOOLS_DIR / "bin"
    if local_bin.is_dir():
        os.environ["PATH"] = f"{local_bin}{os.pathsep}{os.environ.get('PATH', '')}"


def limine_host_tool() -> Path:
    exe = ROOT / "limine" / ("limine.exe" if IS_WINDOWS else "limine")
    if not exe.is_file():
        alt = ROOT / "limine" / ("limine" if IS_WINDOWS else "limine.exe")
        if alt.is_file():
            return alt
        die(
            f"limine host tool not found at {exe} "
            "(clone limine v11.x-binary into limine/; Windows needs limine.exe)", 2
        )
    return exe


def windows_ovmf_pairs() -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    ovmf_dir = TOOLS_DIR / "ovmf"
    if ovmf_dir.is_dir():
        direct = (ovmf_dir / "OVMF_CODE.fd", ovmf_dir / "OVMF_VARS.fd")
        if direct[0].is_file() and direct[1].is_file():
            pairs.append((str(direct[0]), str(direct[1])))
        for bin_dir in sorted(ovmf_dir.glob("*/x64")):
            code = bin_dir / "code.fd"
            vars_path = bin_dir / "vars.fd"
            if code.is_file() and vars_path.is_file():
                pairs.append((str(code), str(vars_path)))
            code_upper = bin_dir / "OVMF_CODE.fd"
            vars_upper = bin_dir / "OVMF_VARS.fd"
            if code_upper.is_file() and vars_upper.is_file():
                pairs.append((str(code_upper), str(vars_upper)))
    return pairs


def die(msg: str, code: int = 2) -> "NoReturn":  # noqa: F821
    print(f"smoke_test: {msg}", file=sys.stderr)
    raise SystemExit(code)


def run_checked(cmd: list[str], **kwargs) -> None:
    print("$ " + " ".join(str(c) for c in cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True, **kwargs)


def read_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        die("could not read version from Cargo.toml")
    return m.group(1)


def require_tool(name: str, hint: str) -> str:
    path = shutil.which(name)
    if not path:
        die(f"'{name}' not found on PATH ({hint})")
    return path


def build_iso_root(skip_build: bool) -> Path:
    if not skip_build:
        if IS_WINDOWS:
            run_checked([sys.executable, str(ROOT / "scripts" / "build_iso.py")])
        else:
            require_tool("make", "install make or build the ISO first and pass --skip-build")
            run_checked(["make", "iso"])
    iso_root = BUILD / "iso_root"
    if not (iso_root / "boot" / "kernel").is_file():
        die("build/iso_root is missing; run without --skip-build (needs make iso tooling)")
    return iso_root


def make_smoke_disk(iso_root: Path) -> Path:
    """Builds build/smoke-disk.img: a raw 64 MiB disk with an MBR (one active FAT32 LBA
    partition at LBA 2048) whose filesystem holds /bin/{sh,hello,echo,cat,ls,crash}
    copied from build/iso_root/boot/bin plus /hello.txt and /etc/services. The kernel
    mounts it as the boot volume, so the shell/init checks load and run real ELFs from
    FAT32."""
    bins_dir = iso_root / "boot" / "bin"
    missing = [b for b in USER_BINS if not (bins_dir / b).is_file()]
    if missing:
        die(
            f"userland binaries missing from build/iso_root/boot/bin: {', '.join(missing)} "
            "(rebuild with 'make iso')"
        )
    # Verified boot: make sure the kernel and every binary on the smoke disk carry
    # a valid signature (older --skip-build iso_roots are re-signed in place).
    sign_binary.check_keys()
    sign_binary.ensure_signed(iso_root / "boot" / "kernel")
    for b in USER_BINS + SMOKE_DLLS:
        sign_binary.ensure_signed(bins_dir / b)
    mformat = require_tool("mformat", "install mtools (Ubuntu: apt-get install mtools)")
    mmd = require_tool("mmd", "install mtools")
    mcopy = require_tool("mcopy", "install mtools")

    disk = BUILD / "smoke-disk.img"
    if disk.exists():
        disk.unlink()
    total_sectors = SMOKE_DISK_MIB * 1024 * 1024 // 512
    part_sectors = total_sectors - SMOKE_PART_START
    with open(disk, "wb") as f:
        f.truncate(SMOKE_DISK_MIB * 1024 * 1024)
        mbr = bytearray(512)
        # Partition 1: bootable, type 0x0C (FAT32 LBA), LBA 2048 .. end of disk.
        mbr[0x1BE:0x1CE] = struct.pack(
            "<B3sB3sII", 0x80, b"\xfe\xff\xff", 0x0C, b"\xfe\xff\xff",
            SMOKE_PART_START, part_sectors,
        )
        mbr[0x1FE:0x200] = b"\x55\xaa"
        f.seek(0)
        f.write(mbr)

    # mtools address: disk image + byte offset of the partition (1 MiB).
    # Relative POSIX path keeps Windows drive letters out of mtools' parsing.
    addr = f"{disk.relative_to(ROOT).as_posix()}@@{SMOKE_PART_START * 512}"
    run_checked([mformat, "-i", addr, "-F", "::"])
    run_checked([mmd, "-i", addr, "::/bin"])
    for b in USER_BINS:
        run_checked([mcopy, "-i", addr, str(bins_dir / b), f"::/bin/{b}"])
    if SMOKE_DLLS:
        run_checked([mmd, "-i", addr, "::/system32"])
        for b in SMOKE_DLLS:
            run_checked([mcopy, "-i", addr, str(bins_dir / b), f"::/system32/{b}"])
    hello = BUILD / "smoke-hello.txt"
    hello.write_text(SMOKE_HELLO_TEXT, encoding="ascii", newline="\n")
    run_checked([mcopy, "-i", addr, str(hello), "::/hello.txt"])
    run_checked([mmd, "-i", addr, "::/etc"])
    services = BUILD / "smoke-services.conf"
    services.write_text(SMOKE_SERVICES_TEXT, encoding="ascii", newline="\n")
    run_checked([mcopy, "-i", addr, str(services), "::/etc/services"])
    print(f"smoke disk: {disk.relative_to(ROOT)} ({SMOKE_DISK_MIB} MiB, FAT32 @ LBA {SMOKE_PART_START})")
    return disk


def make_smoke_iso(iso_root: Path, cmdline_extra: str, version: str) -> Path:
    smoke_root = BUILD / "smoke_iso_root"
    if smoke_root.exists():
        shutil.rmtree(smoke_root)
    shutil.copytree(iso_root, smoke_root)

    conf_path = smoke_root / "boot" / "limine" / "limine.conf"
    if not conf_path.is_file():
        die("limine.conf not found in build/iso_root; rebuild with 'make iso'")
    out_lines = []
    replaced = False
    for line in conf_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("cmdline:"):
            base = stripped.split(":", 1)[1].strip()
            out_lines.append(f"    cmdline: {base} {cmdline_extra}".rstrip())
            replaced = True
        else:
            out_lines.append(line)
    if not replaced:
        die("no 'cmdline:' entry in limine.conf to extend")
    conf_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    limine = limine_host_tool()

    iso = BUILD / f"rust-os-v{version}-smoke.iso"
    if iso.exists():
        iso.unlink()
    run_checked(
        [
            "xorriso", "-as", "mkisofs", "-R", "-r", "-J",
            "-b", "boot/limine/limine-bios-cd.bin",
            "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table",
            "-hfsplus", "-apm-block-size", "2048",
            "--efi-boot", "boot/limine/limine-uefi-cd.bin",
            "-efi-boot-part", "--efi-boot-image", "--protective-msdos-label",
            "build/smoke_iso_root", "-o", str(iso),
        ]
    )
    run_checked([str(limine), "bios-install", str(iso)])
    return iso


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_update_server(kernel: Path) -> tuple[subprocess.Popen, int]:
    if not kernel.is_file():
        die(f"kernel ELF not found at {kernel}; build it first (cargo build --release)")
    port = free_port()
    log_path = BUILD / "smoke-update-server.log"
    log_file = open(log_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, str(UPDATE_SERVER), str(port), LOCAL_TEST_VERSION, str(kernel)],
        cwd=ROOT,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            die(f"update_server.py exited early; see {log_path}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                print(f"local update server: http://127.0.0.1:{port}/latest.json (guest sees 10.0.2.2:{port})")
                return proc, port
        except OSError:
            time.sleep(0.2)
    proc.kill()
    die(f"update_server.py did not start listening on port {port}")


def stop_process(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def find_ovmf(code_override: str | None, vars_override: str | None) -> tuple[str, str]:
    if code_override and vars_override:
        return code_override, vars_override
    candidates = list(OVMF_PAIRS) + windows_ovmf_pairs()
    if code_override:
        candidates = [(code_override, vars_override)] if vars_override else []
    for code, vars_path in candidates:
        if os.path.isfile(code) and os.path.isfile(vars_path):
            return code, vars_path
    die(
        "OVMF firmware not found for --mode uefi. Install the 'ovmf' package "
        "(Ubuntu: /usr/share/OVMF/OVMF_CODE_4M.fd + OVMF_VARS_4M.fd), unpack "
        "ovmf-prebuilt under ~/rustos-tools/ovmf, or pass --ovmf-code/--ovmf-vars, "
        "or use --mode bios."
    )


def find_qemu(explicit: str | None) -> str:
    if explicit:
        return explicit
    on_path = shutil.which("qemu-system-x86_64") or shutil.which("qemu-system-x86_64.exe")
    if on_path:
        return on_path
    for candidate in (
        TOOLS_DIR / "qemu" / "qemu-system-x86_64.exe",
        TOOLS_DIR / "qemu" / "qemu-system-x86_64",
        Path("C:/Program Files/qemu/qemu-system-x86_64.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    die("qemu-system-x86_64 not found on PATH (install qemu-system-x86 or pass --qemu)")


def build_qemu_cmd(args: argparse.Namespace, iso: Path, serial_rel: str, disk: Path) -> list[str]:
    qemu = find_qemu(args.qemu)

    cmd = [
        qemu,
        "-M", "q35",
        "-m", "512M",
        "-smp", "1",
        "-rtc", "base=utc",
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
        "-serial", f"file:{serial_rel}",
        "-netdev", "user,id=net0",
        "-device", f"{NIC_DEVICES[args.nic]},netdev=net0",
        # Intel 82801AA AC'97 audio controller (PCI 8086:2415) for the audio self-test.
        # The timer-driven `none` backend advances playback even on headless runners
        # with no sound card (where the default ALSA/SDL backend fails to open).
        "-audiodev", "none,id=audio0",
        "-device", "AC97,audiodev=audio0",
        # USB xHCI controller with a HID boot keyboard for the xHCI self-test.
        "-device", "qemu-xhci",
        "-device", "usb-kbd",
    ]
    kvm = Path("/dev/kvm")
    if kvm.exists() and os.access(kvm, os.W_OK):
        cmd += ["-accel", "kvm", "-cpu", "host"]
    else:
        # GitHub-hosted runners have no nested virtualization: software emulation it is.
        cmd += ["-accel", "tcg", "-cpu", "max"]

    if args.mode == "uefi":
        code, vars_src = find_ovmf(args.ovmf_code, args.ovmf_vars)
        vars_copy = BUILD / "OVMF_VARS_smoke.fd"
        shutil.copyfile(vars_src, vars_copy)
        cmd += [
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={Path(code).as_posix()}",
            "-drive", f"if=pflash,unit=1,format=raw,file={vars_copy.relative_to(ROOT).as_posix()}",
        ]
    else:
        # SeaBIOS tries hard disks before the CD-ROM by default, and the smoke disk
        # has an active MBR partition (with no boot code), so make the CD-ROM first.
        cmd += ["-boot", "order=d"]

    cmd += ["-cdrom", iso.relative_to(ROOT).as_posix()]
    # Boot volume for the shell checks: a SATA/IDE hard disk on the q35 AHCI controller.
    cmd += [
        "-drive", f"file={disk.relative_to(ROOT).as_posix()},format=raw,if=none,id=smokedisk",
        "-device", "ide-hd,drive=smokedisk,bus=ide.0",
    ]
    return cmd


def run_qemu(cmd: list[str], qemu_log: Path, timeout: int) -> bool:
    """Runs QEMU until the guest powers off; returns True when it had to be killed."""
    print("$ " + " ".join(cmd), flush=True)
    with open(qemu_log, "wb") as log_file:
        proc = subprocess.Popen(cmd, cwd=ROOT, stdout=log_file, stderr=subprocess.STDOUT)
        try:
            proc.wait(timeout=timeout)
            return False
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            return True


def analyze(
    log_text: str,
    expect_download: bool,
    expect_browser: bool = False,
    expect_js: bool = False,
    expected_seed: int | None = None,
) -> tuple[list[str], list[str]]:
    smoke_lines = [ln.strip() for ln in log_text.splitlines() if "SMOKE:" in ln]
    problems: list[str] = []

    if "KERNEL PANIC" in log_text:
        problems.append("kernel panic detected in serial log")
    if not any("SMOKE: START" in ln for ln in smoke_lines):
        problems.append("missing 'SMOKE: START' (smoke ISO did not reach the self-test)")
    if "[ OK ] verified boot: kernel signature ok" not in log_text:
        problems.append("missing '[ OK ] verified boot: kernel signature ok' in boot log")

    for name in ("vmm", "task", "signing", "shell", "sandbox", "vault", "fuzz", "aslr", "wx", "cpu", "exe", "win32_fs", "init", "text_render", "ui_widgets", "gui_app", "win32_gui", "win32_crt", "audio", "dhcp", "ping", "update_check"):
        if not any(f"SMOKE: {name} PASS" in ln for ln in smoke_lines):
            problems.append(f"missing 'SMOKE: {name} PASS'")
    fuzz_line = next((ln for ln in smoke_lines if "SMOKE: fuzz PASS" in ln), None)
    if fuzz_line is not None:
        fm = re.search(r"SMOKE: fuzz PASS iterations=(\d+) seed=(\d+)", fuzz_line)
        if not fm:
            problems.append("malformed 'SMOKE: fuzz PASS' line (expected 'iterations=N seed=S ...')")
        else:
            if int(fm.group(1)) < 2000:
                problems.append(f"fuzz iterations too low: iterations={fm.group(1)} (expected >= 2000)")
            if expected_seed is not None and int(fm.group(2)) != expected_seed:
                problems.append(f"fuzz seed mismatch: seed={fm.group(2)} expected={expected_seed}")
    if expect_download and not any("SMOKE: update_download PASS" in ln for ln in smoke_lines):
        problems.append("missing 'SMOKE: update_download PASS' (local server offers a newer version)")
    if expect_download and not any("SMOKE: socket PASS" in ln for ln in smoke_lines):
        problems.append("missing 'SMOKE: socket PASS' (ring-3 socket check against the local server)")
    if expect_download and not any("SMOKE: win32_winsock PASS" in ln for ln in smoke_lines):
        problems.append("missing 'SMOKE: win32_winsock PASS' (ws2_32.dll check against the local server)")
    if not any("SMOKE: js PASS" in ln for ln in smoke_lines):
        problems.append("missing 'SMOKE: js PASS' (built-in JavaScript engine check)")
    if expect_browser and not any("SMOKE: browser PASS" in ln for ln in smoke_lines):
        problems.append("missing 'SMOKE: browser PASS' (--browser-url was requested)")
    if expect_js and not any("SMOKE: js_net PASS" in ln for ln in smoke_lines):
        problems.append("missing 'SMOKE: js_net PASS' (--js-test was requested)")

    for ln in smoke_lines:
        if ln.startswith("SMOKE: DONE"):
            continue
        if " FAIL " in f" {ln} ":
            problems.append(f"kernel reported failure: {ln}")

    m = re.search(r"SMOKE: DONE pass=(\d+) fail=(\d+)", log_text)
    if not m:
        problems.append("missing 'SMOKE: DONE' (self-test did not finish)")
    else:
        passed, failed = int(m.group(1)), int(m.group(2))
        if failed != 0:
            problems.append(f"kernel reported fail={failed}")
        minimum = (8 if expect_download else 7) + (1 if expect_browser else 0) + (1 if expect_js else 0)
        if passed < minimum:
            problems.append(f"kernel reported only pass={passed} (expected >= {minimum})")

    return smoke_lines, list(dict.fromkeys(problems))


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Boot the Rust OS smoke ISO in QEMU and check the SMOKE: serial markers.",
    )
    ap.add_argument("--mode", choices=["uefi", "bios"], default="uefi", help="firmware mode (default: uefi)")
    ap.add_argument("--nic", choices=sorted(NIC_DEVICES), default="e1000", help="emulated NIC (default: e1000)")
    ap.add_argument("--manifest-url", default=None, help="test this manifest URL instead of the local offline update server")
    ap.add_argument("--browser-url", default=None, help="also fetch and parse this URL with the browser engine (smoke_browser=)")
    ap.add_argument("--js-test", action="store_true", help="also run the browser JavaScript page check against the local server (smoke_js=)")
    ap.add_argument("--timeout", type=int, default=240, help="seconds to wait for the VM to power off (default: 240)")
    ap.add_argument("--fuzz-seed", type=int, default=None, help="seed for the syscall fuzz self-test (default: fresh random)")
    ap.add_argument("--skip-build", action="store_true", help="reuse the existing build/iso_root instead of running 'make iso'")
    ap.add_argument("--qemu", default=None, help="path to qemu-system-x86_64")
    ap.add_argument("--ovmf-code", default=None, help="path to OVMF CODE firmware")
    ap.add_argument("--ovmf-vars", default=None, help="path to OVMF VARS template")
    args = ap.parse_args()

    setup_toolchain_path()
    BUILD.mkdir(exist_ok=True)
    version = read_version()
    # xorriso is needed to repack the smoke ISO in every mode.
    require_tool("xorriso", "install xorriso (Ubuntu: apt-get install xorriso mtools)")
    iso_root = build_iso_root(args.skip_build)

    server_proc: subprocess.Popen | None = None
    try:
        expect_download = args.manifest_url is None
        if args.js_test and not expect_download:
            ap.error("--js-test uses the local update server; do not pass --manifest-url")
        if expect_download:
            server_proc, port = start_update_server(KERNEL_ELF)
            manifest_url = f"http://10.0.2.2:{port}/latest.json"
        else:
            manifest_url = args.manifest_url

        fuzz_seed = args.fuzz_seed if args.fuzz_seed is not None else secrets.randbits(63)
        smoke_cmdline = f"smoke=1 smoke_manifest={manifest_url} smoke_seed={fuzz_seed}"
        if expect_download:
            smoke_cmdline += f" smoke_net=http://10.0.2.2:{port}/net.txt"
        if args.browser_url:
            smoke_cmdline += f" smoke_browser={args.browser_url}"
        if args.js_test:
            smoke_cmdline += f" smoke_js=http://10.0.2.2:{port}/js-test.html"
        iso = make_smoke_iso(iso_root, smoke_cmdline, version)

        serial_rel = "build/smoke-serial.log"
        serial_log = ROOT / serial_rel
        qemu_log = BUILD / "smoke-qemu.log"
        for stale in (serial_log, qemu_log):
            if stale.exists():
                stale.unlink()

        disk = make_smoke_disk(iso_root)
        cmd = build_qemu_cmd(args, iso, serial_rel, disk)
        timed_out = run_qemu(cmd, qemu_log, args.timeout)

        text = serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.exists() else ""
        smoke_lines, problems = analyze(
            text, expect_download, args.browser_url is not None, args.js_test, expected_seed=fuzz_seed
        )
        if timed_out:
            problems.insert(0, f"QEMU did not power off within {args.timeout}s (killed)")

        print()
        browser_note = f" / browser={args.browser_url}" if args.browser_url else ""
        js_note = " / js-test" if args.js_test else ""
        print(f"=== {version} / {args.mode} / nic={args.nic} / manifest={manifest_url} / fuzz_seed={fuzz_seed}{browser_note}{js_note} ===")
        for ln in smoke_lines:
            print("  " + ln)
        if problems:
            print()
            print("SMOKE TEST FAILED:")
            for p in problems:
                print("  - " + p)
            print(f"--- last lines of {serial_rel} ---")
            for ln in text.splitlines()[-30:]:
                print("  " + ln)
            print(f"--- last lines of {qemu_log.relative_to(ROOT)} ---")
            try:
                qtext = qemu_log.read_text(encoding="utf-8", errors="replace").splitlines()
                for ln in qtext[-15:]:
                    print("  " + ln)
            except OSError:
                pass
            return 1

        print()
        print(f"SMOKE TEST PASSED ({args.mode}, nic={args.nic})")
        return 0
    finally:
        stop_process(server_proc)


if __name__ == "__main__":
    sys.exit(main())
