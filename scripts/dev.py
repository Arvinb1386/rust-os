#!/usr/bin/env python3
"""Local dev-loop helper for Rust OS (stdlib only, Windows + Linux).

    python scripts/dev.py check             cargo check kernel + userland, then build_iso.py --fast
    python scripts/dev.py build             full local build: build_iso.py --fast
    python scripts/dev.py test [ARGS...]    smoke_test.py --mode both --skip-build [ARGS...]
    python scripts/dev.py all [ARGS...]     check -> build -> test
    python scripts/dev.py pycheck           py_compile every scripts/*.py

`test` forwards its arguments to scripts/smoke_test.py, e.g.

    python scripts/dev.py test --only win32_gui     # only the Win32 GUI check in the guest
    python scripts/dev.py test --quick              # skip the fuzz + JS-engine checks
    python scripts/dev.py test --only '!slow'       # everything except the slow/network checks

Every step prints the command it runs and the first failing step exits non-zero.
"""

from __future__ import annotations

import argparse
import os
import py_compile
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
BUILD_ISO = SCRIPTS / "build_iso.py"
SMOKE_TEST = SCRIPTS / "smoke_test.py"
USERLAND = ROOT / "userland"
FAST_PROFILE = "release-fast"

sys.path.insert(0, str(SCRIPTS))
import build_iso  # noqa: E402


def step(title: str) -> None:
    print(f"\n== {title} ==", flush=True)


def run(cmd: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> int:
    print("$ " + " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, cwd=cwd, env=env).returncode


def cargo_check() -> int:
    step("check: cargo check (kernel)")
    rc = run(build_iso.cargo_cmd(["check", "--profile", FAST_PROFILE]))
    if rc != 0:
        return rc
    step("check: cargo check (userland)")
    env = os.environ.copy()
    env["RUSTFLAGS"] = build_iso.USERLAND_RUSTFLAGS
    return run(build_iso.cargo_cmd(["check", "--profile", FAST_PROFILE]), cwd=USERLAND, env=env)


def build_fast() -> int:
    step("build: build_iso.py --fast")
    return run([sys.executable, str(BUILD_ISO), "--fast"])


def smoke(extra: list[str]) -> int:
    step("test: smoke_test.py --mode both --skip-build")
    cmd = [sys.executable, str(SMOKE_TEST)]
    has_mode = any(a == "--mode" or a.startswith("--mode=") for a in extra)
    if not has_mode:
        cmd += ["--mode", "both"]
    if "--skip-build" not in extra:
        cmd.append("--skip-build")
    return run(cmd + extra)


def cmd_check(_: argparse.Namespace) -> int:
    return cargo_check() or build_fast()


def cmd_build(_: argparse.Namespace) -> int:
    return build_fast()


def cmd_test(args: argparse.Namespace) -> int:
    return smoke(forwarded(args))


def cmd_all(args: argparse.Namespace) -> int:
    rc = cargo_check()
    if rc != 0:
        return rc
    rc = build_fast()
    if rc != 0:
        return rc
    return smoke(forwarded(args))


def forwarded(args: argparse.Namespace) -> list[str]:
    extra = list(getattr(args, "extra", []) or [])
    if extra and extra[0] == "--":
        extra = extra[1:]
    return extra


def cmd_pycheck(_: argparse.Namespace) -> int:
    step("pycheck: py_compile scripts/*.py")
    files = sorted(SCRIPTS.glob("*.py"))
    failures = 0
    for path in files:
        try:
            py_compile.compile(str(path), doraise=True)
            print(f"  ok   {path.name}")
        except py_compile.PyCompileError as exc:
            failures += 1
            print(f"  FAIL {path.name}: {exc}", flush=True)
    if failures:
        print(f"pycheck: {failures} of {len(files)} files failed to compile", file=sys.stderr)
        return 1
    print(f"pycheck: {len(files)} files compile")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Rust OS local dev loop: check, build, test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="cargo check kernel + userland, then build_iso.py --fast")
    sub.add_parser("build", help="full local build via build_iso.py --fast")
    sub.add_parser("test", help="smoke_test.py --mode both --skip-build (extra args are forwarded)")
    sub.add_parser("all", help="check -> build -> test (extra args are forwarded to test)")
    sub.add_parser("pycheck", help="py_compile every scripts/*.py")
    return ap


def main(argv: list[str] | None = None) -> int:
    # parse_known_args so `test`/`all` forward every unknown flag to smoke_test.py.
    args, extra = build_parser().parse_known_args(argv)
    args.extra = extra
    handlers = {
        "check": cmd_check,
        "build": cmd_build,
        "test": cmd_test,
        "all": cmd_all,
        "pycheck": cmd_pycheck,
    }
    rc = handlers[args.command](args)
    if rc != 0:
        print(f"dev: {args.command} failed (exit {rc})", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
