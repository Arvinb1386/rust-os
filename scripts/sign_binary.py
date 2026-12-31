#!/usr/bin/env python3
"""Ed25519 code signing for Rust OS kernel and userland images.

A signed image is the original payload followed by a fixed 72-byte trailer:

    <payload bytes> <64-byte Ed25519 signature> <8-byte magic "RUSTOSIG">

The signature covers every byte before the trailer. The kernel verifies both
its own Limine-loaded image and every userland binary (ELF or PE) against the
Ed25519 public key baked into src/verify.rs before executing it. Any existing
trailer is stripped before signing, so signing is idempotent.

The Ed25519 implementation below is the pure-Python RFC 8032 reference
construction (hashlib only, no third-party modules), so the build works on
Windows and Linux without extra packages.

Usage:
    python scripts/sign_binary.py sign <file> [<file> ...] [--key PATH]
    python scripts/sign_binary.py verify <file> [<file> ...]
    python scripts/sign_binary.py ensure <file> [<file> ...]   # sign only if needed
    python scripts/sign_binary.py keygen <seed-path> [--force]
    python scripts/sign_binary.py pubkey [--key PATH]
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY_DIR = ROOT / "keys"
DEFAULT_KEY = KEY_DIR / "dev.ed25519"
DEFAULT_PUB = KEY_DIR / "dev.ed25519.pub"
KERNEL_VERIFY_SRC = ROOT / "src" / "verify.rs"

MAGIC = b"RUSTOSIG"
SIG_LEN = 64
TRAILER_LEN = SIG_LEN + len(MAGIC)

# --- Ed25519 (RFC 8032) over a Curve25519 Edwards curve, pure Python ---
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


_D = -121665 * _inv(121666) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = x * _I % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = 4 * _inv(5) % _Q
_B = (_xrecover(_BY), _BY)


def _edwards_add(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    denom = _D * x1 * x2 * y1 * y2 % _Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + denom) % _Q
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - denom) % _Q
    return (x3, y3)


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    acc = (0, 1)
    while e > 0:
        if e & 1:
            acc = _edwards_add(acc, p)
        p = _edwards_add(p, p)
        e >>= 1
    return acc


def _encode_point(p: tuple[int, int]) -> bytes:
    x, y = p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode_point(b: bytes) -> tuple[int, int] | None:
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign_bit = b[31] >> 7
    if y >= _Q:
        return None
    x = _xrecover(y)
    if (y * y - x * x - 1 - _D * x * x * y * y) % _Q != 0:
        return None
    if (x & 1) != sign_bit:
        x = _Q - x
    return (x, y)


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    a = _clamp(hashlib.sha512(seed).digest())
    return _encode_point(_scalarmult(_B, a))


def sign_message(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    prefix = h[32:]
    pub = _encode_point(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def verify_message(pub: bytes, message: bytes, signature: bytes) -> bool:
    if len(pub) != 32 or len(signature) != SIG_LEN:
        return False
    point_a = _decode_point(pub)
    point_r = _decode_point(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + pub + message).digest(), "little") % _L
    lhs = _encode_point(_scalarmult(_B, s))
    rhs = _encode_point(_edwards_add(point_r, _scalarmult(point_a, k)))
    return lhs == rhs


# --- Key files & image trailer helpers ---


def load_seed(path: Path = DEFAULT_KEY) -> bytes:
    text = path.read_text(encoding="ascii").strip()
    if len(text) != 64:
        raise SystemExit(f"sign_binary: {path} must contain a 64-hex-char Ed25519 seed")
    return bytes.fromhex(text)


def load_pubkey(path: Path = DEFAULT_PUB) -> bytes:
    text = path.read_text(encoding="ascii").strip()
    if len(text) != 64:
        raise SystemExit(f"sign_binary: {path} must contain a 64-hex-char Ed25519 public key")
    return bytes.fromhex(text)


def kernel_pubkey_from_source() -> bytes | None:
    """Reads the PUBLIC_KEY array baked into src/verify.rs (None if not found)."""
    if not KERNEL_VERIFY_SRC.is_file():
        return None
    text = KERNEL_VERIFY_SRC.read_text(encoding="utf-8")
    m = re.search(r"PUBLIC_KEY\s*:\s*\[u8;\s*32\]\s*=\s*\[([^\]]*)\]", text, re.S)
    if not m:
        return None
    values = re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))
    if len(values) != 32:
        return None
    return bytes(int(v, 16) for v in values)


def check_keys() -> bytes:
    """Returns the public key for DEFAULT_KEY and fails if the key files or the
    kernel's baked PUBLIC_KEY disagree."""
    seed = load_seed(DEFAULT_KEY)
    derived = public_key(seed)
    if DEFAULT_PUB.is_file() and load_pubkey(DEFAULT_PUB) != derived:
        raise SystemExit(f"sign_binary: {DEFAULT_PUB} does not match {DEFAULT_KEY}")
    kernel_pub = kernel_pubkey_from_source()
    if kernel_pub is not None and kernel_pub != derived:
        raise SystemExit(
            "sign_binary: src/verify.rs PUBLIC_KEY does not match keys/dev.ed25519 "
            "(update the kernel key or regenerate the keypair)"
        )
    return derived


def strip_trailer(data: bytes) -> bytes:
    if len(data) >= TRAILER_LEN and data[-len(MAGIC):] == MAGIC:
        return data[:-TRAILER_LEN]
    return data


def sign_bytes(payload: bytes, seed: bytes) -> bytes:
    payload = strip_trailer(payload)
    return payload + sign_message(seed, payload) + MAGIC


def verify_bytes(data: bytes, pub: bytes) -> tuple[bool, str]:
    if len(data) <= TRAILER_LEN:
        return False, "unsigned"
    if data[-len(MAGIC):] != MAGIC:
        return False, "unsigned"
    payload = data[:-TRAILER_LEN]
    sig = data[-TRAILER_LEN:-len(MAGIC)]
    if verify_message(pub, payload, sig):
        return True, "ok"
    return False, "bad-signature"


def sign_file(path: Path, key: Path = DEFAULT_KEY) -> None:
    check_keys()
    data = path.read_bytes()
    signed = sign_bytes(data, load_seed(key))
    if signed != data:
        path.write_bytes(signed)


def verify_file(path: Path, pub: bytes | None = None) -> tuple[bool, str]:
    key = pub if pub is not None else check_keys()
    return verify_bytes(path.read_bytes(), key)


def ensure_signed(path: Path, key: Path = DEFAULT_KEY) -> None:
    """Signs `path` in place unless it already carries a valid signature."""
    pub = check_keys()
    if verify_bytes(path.read_bytes(), pub)[0]:
        return
    path.write_bytes(sign_bytes(path.read_bytes(), load_seed(key)))


def main() -> int:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    cmd = args[0]
    key = DEFAULT_KEY
    files: list[str] = []
    rest = args[1:]
    while rest:
        a = rest.pop(0)
        if a == "--key":
            key = Path(rest.pop(0))
        elif a == "--force":
            continue
        else:
            files.append(a)

    if cmd == "keygen":
        pub = check_keys() if False else None
        seed = os.urandom(32)
        out = Path(files[0]) if files else DEFAULT_KEY
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(seed.hex() + "\n", encoding="ascii")
        pub_path = out.with_suffix(out.suffix + ".pub")
        pub_path.write_text(public_key(seed).hex() + "\n", encoding="ascii")
        print(f"wrote {out} and {pub_path} ({public_key(seed).hex()})")
        return 0
    if cmd == "pubkey":
        seed_path = key if key != DEFAULT_KEY else DEFAULT_KEY
        print(public_key(load_seed(seed_path)).hex())
        return 0
    if cmd in ("sign", "ensure", "verify"):
        if not files:
            print(f"sign_binary: {cmd} needs at least one file", file=sys.stderr)
            return 2
        pub = check_keys()
        for f in files:
            p = Path(f)
            if cmd == "sign":
                sign_file(p, key)
                print(f"signed {p} ({p.stat().st_size} bytes)")
            elif cmd == "ensure":
                already = verify_file(p, pub)[0]
                ensure_signed(p, key)
                print(f"ok {p}" if already else f"signed {p} ({p.stat().st_size} bytes)")
            else:
                ok, reason = verify_file(p, pub)
                print(f"{'OK' if ok else 'FAIL'} {p} {reason}")
                if not ok:
                    return 1
        return 0
    print(f"sign_binary: unknown command '{cmd}'", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
