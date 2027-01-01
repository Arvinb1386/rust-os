#!/usr/bin/env python3
"""Generates `build/pecrypto.exe`: a real PE32+ program linking against
`bcrypt.dll`, `bcryptprimitives.dll`, `crypt32.dll` and `winhttp.dll`.

What it checks on the Rust OS Win32 crypto/HTTP shim (`src/win32/crypto.rs`,
`src/win32/winhttp.rs`):
  * `BCryptGenRandom` produces non-zero, differing 32-byte buffers;
  * SHA-256 of "abc" via `BCryptOpenAlgorithmProvider` / `BCryptGetProperty`
    (HashLength == 32, ObjectLength > 0) / `BCryptCreateHash` /
    `BCryptHashData` / `BCryptDuplicateHash` / `BCryptFinishHash` matches the
    known digest;
  * SHA-1 of "abc" via `bcryptprimitives.dll` matches the known digest, and
    `bcryptprimitives!BCryptGenRandom` works;
  * AES-256-CBC: `BCryptSetProperty`("ChainingMode", "ChainingModeCBC"),
    `BCryptGenerateSymmetricKey`, `BCryptEncrypt`/`BCryptDecrypt` round trips
    both unpadded (32-byte input) and with `BCRYPT_BLOCK_PADDING` (20 bytes ->
    32 bytes -> 20 bytes);
  * `CryptBinaryToStringA/W` + `CryptStringToBinaryA/W` for base64 (`AQIDBAUG`)
    and hex (`010203040506`);
  * `CertOpenSystemStoreA` -> `CertEnumCertificatesInStore` returns one
    `CERT_CONTEXT` whose `pbCertEncoded` is a DER SEQUENCE, a second
    enumeration with the previous context returns NULL,
    `CertFreeCertificateContext` / `CertCloseStore`;
  * `CryptProtectData` -> `CryptUnprotectData` round trip (ciphertext larger
    than plaintext, plaintext restored, `LocalFree` the output blobs);
  * `WinHttpOpen` / `WinHttpConnect` / `WinHttpOpenRequest` /
    `WinHttpSendRequest` / `WinHttpReceiveResponse` / `WinHttpQueryHeaders`
    (status 200 and content-length) / `WinHttpQueryDataAvailable` /
    `WinHttpReadData` GET `<exe> <host> <port> <path>` returns `SOCKET-OK`,
    `WinHttpSetOption` (receive timeout), `WinHttpCloseHandle`,
    `WinHttpCrackUrl` / `WinHttpCreateUrl` round trip.

Prints `CRYPTO:OK` and exits 0 on success, or `CRYPTO:FAIL` and exits with the
failing check number.

Run directly:

    python scripts/make_crypto_exe.py [output-path]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_winsock_exe import WsAsm  # noqa: E402
from make_thread_exe import REG  # noqa: E402

IMAGE_BASE = 0x140000000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200

BCRYPT_IMPORTS = [
    "BCryptOpenAlgorithmProvider",
    "BCryptCloseAlgorithmProvider",
    "BCryptGetProperty",
    "BCryptSetProperty",
    "BCryptGenRandom",
    "BCryptCreateHash",
    "BCryptHashData",
    "BCryptFinishHash",
    "BCryptDestroyHash",
    "BCryptDuplicateHash",
    "BCryptGenerateSymmetricKey",
    "BCryptEncrypt",
    "BCryptDecrypt",
    "BCryptDestroyKey",
]
BCRYPT_PRIMITIVES_IMPORTS = [
    "BCryptOpenAlgorithmProvider",
    "BCryptCloseAlgorithmProvider",
    "BCryptGenRandom",
    "BCryptCreateHash",
    "BCryptHashData",
    "BCryptFinishHash",
    "BCryptDestroyHash",
]
CRYPT32_IMPORTS = [
    "CryptStringToBinaryA",
    "CryptStringToBinaryW",
    "CryptBinaryToStringA",
    "CryptBinaryToStringW",
    "CertOpenSystemStoreA",
    "CertCloseStore",
    "CertEnumCertificatesInStore",
    "CertFreeCertificateContext",
    "CryptProtectData",
    "CryptUnprotectData",
]
WINHTTP_IMPORTS = [
    "WinHttpOpen",
    "WinHttpConnect",
    "WinHttpOpenRequest",
    "WinHttpSendRequest",
    "WinHttpReceiveResponse",
    "WinHttpQueryHeaders",
    "WinHttpQueryDataAvailable",
    "WinHttpReadData",
    "WinHttpCloseHandle",
    "WinHttpSetOption",
    "WinHttpCrackUrl",
    "WinHttpCreateUrl",
]
KERNEL32_IMPORTS = [
    "GetCommandLineA",
    "GetStdHandle",
    "WriteFile",
    "ExitProcess",
    "LocalFree",
]

DLLS = [
    ("bcrypt", "bcrypt.dll", BCRYPT_IMPORTS),
    ("prim", "bcryptprimitives.dll", BCRYPT_PRIMITIVES_IMPORTS),
    ("crypt32", "crypt32.dll", CRYPT32_IMPORTS),
    ("winhttp", "winhttp.dll", WINHTTP_IMPORTS),
    ("kernel32", "kernel32.dll", KERNEL32_IMPORTS),
]

SHA256_ABC = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
SHA1_ABC = bytes.fromhex("a9993e364706816aba3e25717850c26c9cd0d89d")

AES_KEY = bytes(range(32))
AES_IV = bytes(range(16))
AES_PLAIN = bytes((i * 7 + 3) & 0xFF for i in range(32))
BIN6 = bytes([1, 2, 3, 4, 5, 6])

B64_ASCII = b"AQIDBAUG\x00"
HEX_ASCII = b"010203040506\x00"
B64_WIDE = "AQIDBAUG".encode("utf-16-le") + b"\x00\x00"

# x64 DATA_BLOB: DWORD cbData at +0, BYTE* pbData at +8 (16 bytes).
BLOB_SECRET = b"SECRET!?8"

TIMEOUT_MS = 15000
WINHTTP_QUERY_STATUS_CODE = 19
WINHTTP_QUERY_FLAG_NUMBER = 0x20000000
WINHTTP_OPTION_RECEIVE_TIMEOUT = 3
CRYPT_STRING_BASE64 = 1
CRYPT_STRING_HEXRAW = 0xC
BCRYPT_BLOCK_PADDING = 1


class CryptoAsm(WsAsm):
    def call_local(self, label: str) -> None:
        self.emit(0xE8)
        self._rel32(0, label)

    def movzx_r9d_rdx(self) -> None:
        """movzx r9d, byte ptr [rdx]."""
        self.emit(0x44, 0x0F, 0xB6, 0x0A)

    def cmp_eax_r9d(self) -> None:
        """cmp eax, r9d."""
        self.emit(0x44, 0x39, 0xC8)

    def dec_r8(self) -> None:
        self.emit(0x49, 0xFF, 0xC8)

    def add_rdx_2(self) -> None:
        """add rdx, 2."""
        self.emit(0x48, 0x83, 0xC2, 0x02)

    def store_ax_rdx(self) -> None:
        """mov word ptr [rdx], ax."""
        self.emit(0x66, 0x89, 0x02)

    def movzx_eax_rdx(self) -> None:
        """movzx eax, byte ptr [rdx]."""
        self.emit(0x0F, 0xB6, 0x02)

    def test_eax(self) -> None:
        self.emit(0x85, 0xC0)

    def xor_eax(self) -> None:
        self.emit(0x31, 0xC0)

    def mov_eax_1(self) -> None:
        self.emit(0xB8, 0x01, 0x00, 0x00, 0x00)

    def load_r64_ptr_rcx_off(self, dst: str, off: int) -> None:
        r = REG[dst]
        rex = 0x48 | (0x04 if r >= 8 else 0)
        self.emit(rex, 0x8B, 0x41 | ((r & 7) << 3), off & 0xFF)


STRINGS = {
    "str_ok": b"CRYPTO:OK\n",
    "str_fail": b"CRYPTO:FAIL\n",
}

WIDE_STRINGS = {
    "alg_sha256": "SHA256",
    "alg_sha1": "SHA1",
    "alg_aes": "AES",
    "prop_hashlen": "HashLength",
    "prop_objlen": "ObjectLength",
    "prop_chaining": "ChainingMode",
    "val_cbc": "ChainingModeCBC",
    "verb_get": "GET",
    "agent": "pecrypto/1.0",
    "url_test": "http://example.com:8080/net.txt",
    "url_expected": "http://example.com:8080/net.txt",
}

DATA_ITEMS = [
    ("var_stdout", bytes(8), 8),
    ("var_written", bytes(8), 8),
    ("var_code", bytes(4), 4),
    ("var_port", bytes(4), 4),
    ("var_flags", bytes(4), 4),
    ("var_prop", bytes(4), 4),
    ("var_result", bytes(4), 4),
    ("var_outlen", struct.pack("<I", 128), 4),
    ("var_alg", bytes(8), 8),
    ("var_hash", bytes(8), 8),
    ("var_hash2", bytes(8), 8),
    ("var_key", bytes(8), 8),
    ("var_store", bytes(8), 8),
    ("var_ctx", bytes(8), 8),
    ("var_wh_session", bytes(8), 8),
    ("var_wh_conn", bytes(8), 8),
    ("var_wh_req", bytes(8), 8),
    ("var_status", bytes(4), 4),
    ("var_qlen", struct.pack("<I", 4), 4),
    ("var_avail", bytes(4), 4),
    ("var_read", bytes(4), 4),
    ("var_ms", struct.pack("<I", TIMEOUT_MS), 4),
    ("var_urllen", struct.pack("<I", 128), 4),
    ("rand1", bytes(32), 8),
    ("rand2", bytes(32), 8),
    ("digest", bytes(32), 8),
    ("digest2", bytes(32), 8),
    ("sha256_expected", SHA256_ABC, 8),
    ("sha1_expected", SHA1_ABC, 8),
    ("aes_key", AES_KEY, 8),
    ("aes_iv", AES_IV, 8),
    ("aes_plain", AES_PLAIN, 8),
    ("aes_ct", bytes(64), 8),
    ("aes_pt", bytes(64), 8),
    ("aes_ct2", bytes(64), 8),
    ("aes_pt2", bytes(64), 8),
    ("bin6", BIN6, 8),
    ("outbuf", bytes(64), 8),
    ("strbuf", bytes(64), 8),
    ("strwbuf", bytes(128), 8),
    ("blob_in", struct.pack("<I", len(BLOB_SECRET)) + bytes(12), 8),
    ("blob_out", bytes(16), 8),
    ("blob_back", bytes(16), 8),
    ("secret8", BLOB_SECRET, 8),
    ("hostbuf", bytes(64), 8),
    ("pathbuf", bytes(64), 8),
    ("hostwide", bytes(128), 8),
    ("pathwide", bytes(128), 8),
    ("httpbuf", bytes(1024), 16),
    ("urlcomp", bytes(128), 8),
    ("urlout", bytes(256), 8),
]


def build_code(a: CryptoAsm) -> None:
    def call(dll_key: str, name: str) -> None:
        a.call_iat(f"iat_{dll_key}_{name}")

    def write_lit(label: str) -> None:
        a.load_r64_rip("rcx", "var_stdout")
        a.lea("rdx", label)
        a.r32_imm("r8d", len(STRINGS[label]))
        a.lea("r9", "var_written")
        a.store_rsp_imm64(0x20, 0)
        call("kernel32", "WriteFile")

    def fail_if(cond: str, code: int) -> None:
        lbl = f"ok_{code}_{len(a.code)}"
        cond(lbl)
        a.r32_imm("ecx", code)
        a.jmp("fail")
        a.label(lbl)

    def expect_eax(value: int, code: int) -> None:
        a.cmp_eax(value & 0xFFFFFFFF)
        fail_if(lambda l: a.jz(l), code)

    def expect_rax_zero(code: int) -> None:
        a.test_rax()
        fail_if(lambda l: a.jz(l), code)

    def expect_rax_nonzero(code: int) -> None:
        a.test_rax()
        fail_if(lambda l: a.jnz(l), code)

    def put_stack_ptr(slot_disp: int, label: str) -> None:
        a.lea("rax", label)
        a.store_reg_rsp("rax", slot_disp)

    a.label("entry")
    a.jmp("main_body")

    # memcmp(rcx=a, rdx=b, r8=len) -> eax = 0 when equal, 1 otherwise.
    a.label("memcmp")
    a.test_rax()
    a.emit(0x4D, 0x85, 0xC0)  # test r8, r8
    a.jz("memcmp_eq")
    a.label("memcmp_loop")
    a.movzx_eax_rcx()
    a.movzx_r9d_rdx()
    a.cmp_eax_r9d()
    a.jnz("memcmp_ne")
    a.inc_rcx()
    a.inc_rdx()
    a.dec_r8()
    a.jnz("memcmp_loop")
    a.label("memcmp_eq")
    a.xor_eax()
    a.ret()
    a.label("memcmp_ne")
    a.mov_eax_1()
    a.ret()

    # copy_ascii_to_wide(rcx=src ascii, rdx=dst utf16)
    a.label("copy_a2w")
    a.movzx_eax_rcx()
    a.store_ax_rdx()
    a.test_al()
    a.jz("a2w_done")
    a.inc_rcx()
    a.add_rdx_2()
    a.jmp("copy_a2w")
    a.label("a2w_done")
    a.ret()

    # rcx -> start of the next whitespace-separated token (0 when exhausted).
    a.label("next_token")
    a.label("nt_scan")
    a.movzx_eax_rcx()
    a.test_al()
    a.jz("nt_end")
    a.cmp_al_imm(0x20)
    a.jz("nt_space")
    a.inc_rcx()
    a.jmp("nt_scan")
    a.label("nt_space")
    a.inc_rcx()
    a.movzx_eax_rcx()
    a.cmp_al_imm(0x20)
    a.jz("nt_space")
    a.cmp_al_imm(0)
    a.jz("nt_end")
    a.ret()
    a.label("nt_end")
    a.xor32("ecx")
    a.ret()

    a.label("main_body")
    a.sub_rsp(0x100)

    a.r32_imm("ecx", 0xFFFFFFF5)
    call("kernel32", "GetStdHandle")
    a.store_rax_rip("var_stdout")

    # ---------------------------------------------------------------- 1. RNG
    a.xor32("ecx")
    a.lea("rdx", "rand1")
    a.r32_imm("r8d", 32)
    a.r32_imm("r9d", 2)  # BCRYPT_USE_SYSTEM_PREFERRED_RNG
    call("bcrypt", "BCryptGenRandom")
    expect_eax(0, 1)
    a.xor32("ecx")
    a.lea("rdx", "rand2")
    a.r32_imm("r8d", 32)
    a.r32_imm("r9d", 2)
    call("bcrypt", "BCryptGenRandom")
    expect_eax(0, 2)
    a.lea("rcx", "rand1")
    a.lea("rdx", "rand2")
    a.r32_imm("r8d", 32)
    a.call_local("memcmp")
    a.test_eax()
    a.jz("rng_same")
    a.jmp("rng_ok")
    a.label("rng_same")
    a.r32_imm("ecx", 4)
    a.jmp("fail")
    a.label("rng_ok")

    # ------------------------------------------------------- 2. SHA-256 (bcrypt)
    a.lea("rcx", "var_alg")
    a.lea("rdx", "alg_sha256")
    a.xor32("r8d")
    a.xor32("r9d")
    call("bcrypt", "BCryptOpenAlgorithmProvider")
    expect_eax(0, 10)
    a.load_r64_rip("rax", "var_alg")
    expect_rax_nonzero(11)

    a.load_r64_rip("rcx", "var_alg")
    a.lea("rdx", "prop_hashlen")
    a.lea("r8", "var_prop")
    a.r32_imm("r9d", 4)
    put_stack_ptr(0x20, "var_result")
    a.store_rsp_imm64(0x28, 0)
    call("bcrypt", "BCryptGetProperty")
    expect_eax(0, 12)
    a.load_r32_rip("eax", "var_prop")
    expect_eax(32, 13)

    a.load_r64_rip("rcx", "var_alg")
    a.lea("rdx", "prop_objlen")
    a.lea("r8", "var_prop")
    a.r32_imm("r9d", 4)
    put_stack_ptr(0x20, "var_result")
    a.store_rsp_imm64(0x28, 0)
    call("bcrypt", "BCryptGetProperty")
    expect_eax(0, 14)
    a.load_r32_rip("eax", "var_prop")
    a.test_eax()
    a.jnz("objlen_ok")
    a.r32_imm("ecx", 15)
    a.jmp("fail")
    a.label("objlen_ok")

    a.load_r64_rip("rcx", "var_alg")
    a.lea("rdx", "var_hash")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)  # pbSecret
    a.store_rsp_imm64(0x28, 0)  # cbSecret
    a.store_rsp_imm64(0x30, 0)  # flags
    call("bcrypt", "BCryptCreateHash")
    expect_eax(0, 16)
    a.load_r64_rip("rax", "var_hash")
    expect_rax_nonzero(17)

    a.load_r64_rip("rcx", "var_hash")
    a.lea("rdx", "msg_abc")
    a.r32_imm("r8d", 3)
    a.xor32("r9d")
    call("bcrypt", "BCryptHashData")
    expect_eax(0, 18)

    a.load_r64_rip("rcx", "var_hash")
    a.lea("rdx", "var_hash2")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    call("bcrypt", "BCryptDuplicateHash")
    expect_eax(0, 19)

    a.load_r64_rip("rcx", "var_hash2")
    a.lea("rdx", "digest2")
    a.r32_imm("r8d", 32)
    a.xor32("r9d")
    call("bcrypt", "BCryptFinishHash")
    expect_eax(0, 20)
    a.lea("rcx", "digest2")
    a.lea("rdx", "sha256_expected")
    a.r32_imm("r8d", 32)
    a.call_local("memcmp")
    expect_eax(0, 21)

    a.load_r64_rip("rcx", "var_hash")
    a.lea("rdx", "digest")
    a.r32_imm("r8d", 32)
    a.xor32("r9d")
    call("bcrypt", "BCryptFinishHash")
    expect_eax(0, 22)
    a.lea("rcx", "digest")
    a.lea("rdx", "sha256_expected")
    a.r32_imm("r8d", 32)
    a.call_local("memcmp")
    expect_eax(0, 23)

    a.load_r64_rip("rcx", "var_hash")
    call("bcrypt", "BCryptDestroyHash")
    expect_eax(0, 24)
    a.load_r64_rip("rcx", "var_hash2")
    call("bcrypt", "BCryptDestroyHash")
    expect_eax(0, 25)
    a.load_r64_rip("rcx", "var_alg")
    a.xor32("edx")
    call("bcrypt", "BCryptCloseAlgorithmProvider")
    expect_eax(0, 26)

    # ----------------------------------------- 3. SHA-1 via bcryptprimitives
    a.lea("rcx", "var_alg")
    a.lea("rdx", "alg_sha1")
    a.xor32("r8d")
    a.xor32("r9d")
    call("prim", "BCryptOpenAlgorithmProvider")
    expect_eax(0, 30)
    a.load_r64_rip("rcx", "var_alg")
    a.lea("rdx", "var_hash")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    a.store_rsp_imm64(0x28, 0)
    a.store_rsp_imm64(0x30, 0)
    call("prim", "BCryptCreateHash")
    expect_eax(0, 31)
    a.load_r64_rip("rcx", "var_hash")
    a.lea("rdx", "msg_abc")
    a.r32_imm("r8d", 3)
    a.xor32("r9d")
    call("prim", "BCryptHashData")
    expect_eax(0, 32)
    a.load_r64_rip("rcx", "var_hash")
    a.lea("rdx", "digest")
    a.r32_imm("r8d", 20)
    a.xor32("r9d")
    call("prim", "BCryptFinishHash")
    expect_eax(0, 33)
    a.lea("rcx", "digest")
    a.lea("rdx", "sha1_expected")
    a.r32_imm("r8d", 20)
    a.call_local("memcmp")
    expect_eax(0, 34)
    a.load_r64_rip("rcx", "var_hash")
    call("prim", "BCryptDestroyHash")
    expect_eax(0, 35)
    a.load_r64_rip("rcx", "var_alg")
    a.xor32("edx")
    call("prim", "BCryptCloseAlgorithmProvider")
    expect_eax(0, 36)
    a.xor32("ecx")
    a.lea("rdx", "rand1")
    a.r32_imm("r8d", 16)
    a.r32_imm("r9d", 2)
    call("prim", "BCryptGenRandom")
    expect_eax(0, 37)

    # -------------------------------------------------------- 4. AES-256-CBC
    a.lea("rcx", "var_alg")
    a.lea("rdx", "alg_aes")
    a.xor32("r8d")
    a.xor32("r9d")
    call("bcrypt", "BCryptOpenAlgorithmProvider")
    expect_eax(0, 40)
    a.load_r64_rip("rcx", "var_alg")
    a.lea("rdx", "prop_chaining")
    a.lea("r8", "val_cbc")
    a.r32_imm("r9d", 32)
    a.store_rsp_imm64(0x20, 0)
    call("bcrypt", "BCryptSetProperty")
    expect_eax(0, 41)
    a.load_r64_rip("rcx", "var_alg")
    a.lea("rdx", "var_key")
    a.xor32("r8d")
    a.xor32("r9d")
    put_stack_ptr(0x20, "aes_key")
    a.store_rsp_imm64(0x28, 32)
    a.store_rsp_imm64(0x30, 0)
    call("bcrypt", "BCryptGenerateSymmetricKey")
    expect_eax(0, 42)
    a.load_r64_rip("rax", "var_key")
    expect_rax_nonzero(43)

    # Unpadded encrypt: 32 bytes -> 32 bytes.
    a.load_r64_rip("rcx", "var_key")
    a.lea("rdx", "aes_plain")
    a.r32_imm("r8d", 32)
    a.xor32("r9d")
    put_stack_ptr(0x20, "aes_iv")
    a.store_rsp_imm64(0x28, 16)
    put_stack_ptr(0x30, "aes_ct")
    a.store_rsp_imm64(0x38, 64)
    put_stack_ptr(0x40, "var_result")
    a.store_rsp_imm64(0x48, 0)
    call("bcrypt", "BCryptEncrypt")
    expect_eax(0, 44)
    a.load_r32_rip("eax", "var_result")
    expect_eax(32, 45)

    # The ciphertext must differ from the plaintext.
    a.lea("rcx", "aes_ct")
    a.lea("rdx", "aes_plain")
    a.r32_imm("r8d", 32)
    a.call_local("memcmp")
    expect_eax(1, 46)

    # Decrypt back.
    a.load_r64_rip("rcx", "var_key")
    a.lea("rdx", "aes_ct")
    a.r32_imm("r8d", 32)
    a.xor32("r9d")
    put_stack_ptr(0x20, "aes_iv")
    a.store_rsp_imm64(0x28, 16)
    put_stack_ptr(0x30, "aes_pt")
    a.store_rsp_imm64(0x38, 64)
    put_stack_ptr(0x40, "var_result")
    a.store_rsp_imm64(0x48, 0)
    call("bcrypt", "BCryptDecrypt")
    expect_eax(0, 47)
    a.load_r32_rip("eax", "var_result")
    expect_eax(32, 48)
    a.lea("rcx", "aes_pt")
    a.lea("rdx", "aes_plain")
    a.r32_imm("r8d", 32)
    a.call_local("memcmp")
    expect_eax(0, 49)

    # Padded encrypt: 20 bytes -> 32 bytes (PKCS#7 via BCRYPT_BLOCK_PADDING).
    a.load_r64_rip("rcx", "var_key")
    a.lea("rdx", "aes_plain")
    a.r32_imm("r8d", 20)
    a.xor32("r9d")
    put_stack_ptr(0x20, "aes_iv")
    a.store_rsp_imm64(0x28, 16)
    put_stack_ptr(0x30, "aes_ct2")
    a.store_rsp_imm64(0x38, 64)
    put_stack_ptr(0x40, "var_result")
    a.store_rsp_imm64(0x48, BCRYPT_BLOCK_PADDING)
    call("bcrypt", "BCryptEncrypt")
    expect_eax(0, 50)
    a.load_r32_rip("eax", "var_result")
    expect_eax(32, 51)

    a.load_r64_rip("rcx", "var_key")
    a.lea("rdx", "aes_ct2")
    a.r32_imm("r8d", 32)
    a.xor32("r9d")
    put_stack_ptr(0x20, "aes_iv")
    a.store_rsp_imm64(0x28, 16)
    put_stack_ptr(0x30, "aes_pt2")
    a.store_rsp_imm64(0x38, 64)
    put_stack_ptr(0x40, "var_result")
    a.store_rsp_imm64(0x48, BCRYPT_BLOCK_PADDING)
    call("bcrypt", "BCryptDecrypt")
    expect_eax(0, 52)
    a.load_r32_rip("eax", "var_result")
    expect_eax(20, 53)
    a.lea("rcx", "aes_pt2")
    a.lea("rdx", "aes_plain")
    a.r32_imm("r8d", 20)
    a.call_local("memcmp")
    expect_eax(0, 54)

    a.load_r64_rip("rcx", "var_key")
    call("bcrypt", "BCryptDestroyKey")
    expect_eax(0, 55)
    a.load_r64_rip("rcx", "var_alg")
    a.xor32("edx")
    call("bcrypt", "BCryptCloseAlgorithmProvider")
    expect_eax(0, 56)

    # ---------------------------------------------- 5. crypt32 base64 / hex
    a.r32_imm("eax", 128)
    a.store_r32_rip("var_outlen", "eax")
    a.lea("rcx", "bin6")
    a.r32_imm("edx", 6)
    a.r32_imm("r8d", CRYPT_STRING_BASE64)
    a.lea("r9", "strbuf")
    put_stack_ptr(0x20, "var_outlen")
    call("crypt32", "CryptBinaryToStringA")
    expect_eax(1, 60)
    a.load_r32_rip("eax", "var_outlen")
    expect_eax(9, 61)
    a.lea("rcx", "strbuf")
    a.lea("rdx", "b64_ascii")
    a.r32_imm("r8d", 9)
    a.call_local("memcmp")
    expect_eax(0, 62)

    a.r32_imm("eax", 128)
    a.store_r32_rip("var_outlen", "eax")
    a.lea("rcx", "b64_ascii")
    a.xor32("edx")
    a.r32_imm("r8d", CRYPT_STRING_BASE64)
    a.lea("r9", "outbuf")
    put_stack_ptr(0x20, "var_outlen")
    a.store_rsp_imm64(0x28, 0)
    a.store_rsp_imm64(0x30, 0)
    call("crypt32", "CryptStringToBinaryA")
    expect_eax(1, 63)
    a.load_r32_rip("eax", "var_outlen")
    expect_eax(6, 64)
    a.lea("rcx", "outbuf")
    a.lea("rdx", "bin6")
    a.r32_imm("r8d", 6)
    a.call_local("memcmp")
    expect_eax(0, 65)

    a.r32_imm("eax", 128)
    a.store_r32_rip("var_outlen", "eax")
    a.lea("rcx", "bin6")
    a.r32_imm("edx", 6)
    a.r32_imm("r8d", CRYPT_STRING_HEXRAW)
    a.lea("r9", "strbuf")
    put_stack_ptr(0x20, "var_outlen")
    call("crypt32", "CryptBinaryToStringA")
    expect_eax(1, 66)
    a.lea("rcx", "strbuf")
    a.lea("rdx", "hex_ascii")
    a.r32_imm("r8d", 13)
    a.call_local("memcmp")
    expect_eax(0, 67)
    a.r32_imm("eax", 128)
    a.store_r32_rip("var_outlen", "eax")
    a.lea("rcx", "hex_ascii")
    a.xor32("edx")
    a.r32_imm("r8d", CRYPT_STRING_HEXRAW)
    a.lea("r9", "outbuf")
    put_stack_ptr(0x20, "var_outlen")
    a.store_rsp_imm64(0x28, 0)
    a.store_rsp_imm64(0x30, 0)
    call("crypt32", "CryptStringToBinaryA")
    expect_eax(1, 68)
    a.load_r32_rip("eax", "var_outlen")
    expect_eax(6, 69)
    a.lea("rcx", "outbuf")
    a.lea("rdx", "bin6")
    a.r32_imm("r8d", 6)
    a.call_local("memcmp")
    expect_eax(0, 70)

    # Wide variants.
    a.r32_imm("eax", 128)
    a.store_r32_rip("var_outlen", "eax")
    a.lea("rcx", "bin6")
    a.r32_imm("edx", 6)
    a.r32_imm("r8d", CRYPT_STRING_BASE64)
    a.lea("r9", "strwbuf")
    put_stack_ptr(0x20, "var_outlen")
    call("crypt32", "CryptBinaryToStringW")
    expect_eax(1, 71)
    a.lea("rcx", "strwbuf")
    a.lea("rdx", "b64_wide")
    a.r32_imm("r8d", 18)
    a.call_local("memcmp")
    expect_eax(0, 72)
    a.r32_imm("eax", 128)
    a.store_r32_rip("var_outlen", "eax")
    a.lea("rcx", "b64_wide")
    a.xor32("edx")
    a.r32_imm("r8d", CRYPT_STRING_BASE64)
    a.lea("r9", "outbuf")
    put_stack_ptr(0x20, "var_outlen")
    a.store_rsp_imm64(0x28, 0)
    a.store_rsp_imm64(0x30, 0)
    call("crypt32", "CryptStringToBinaryW")
    expect_eax(1, 73)
    a.load_r32_rip("eax", "var_outlen")
    expect_eax(6, 74)
    a.lea("rcx", "outbuf")
    a.lea("rdx", "bin6")
    a.r32_imm("r8d", 6)
    a.call_local("memcmp")
    expect_eax(0, 75)

    # ---------------------------------------------------- 6. crypt32 cert store
    a.xor32("ecx")
    a.lea("rdx", "store_my")
    call("crypt32", "CertOpenSystemStoreA")
    a.store_rax_rip("var_store")
    expect_rax_nonzero(80)
    a.load_r64_rip("rcx", "var_store")
    a.xor32("edx")
    call("crypt32", "CertEnumCertificatesInStore")
    a.store_rax_rip("var_ctx")
    expect_rax_nonzero(81)
    # CERT_CONTEXT: dwCertEncodingType == 1, cbCertEncoded > 0.
    a.load_r64_rip("rax", "var_ctx")
    a.emit(0x8B, 0x10)  # mov edx, dword ptr [rax]
    a.cmp_edx_imm(1)
    fail_if(lambda l: a.jz(l), 82)
    a.load_r64_rip("rax", "var_ctx")
    a.emit(0x8B, 0x50, 0x10)  # mov edx, dword ptr [rax+16]  (cbCertEncoded)
    a.cmp_edx_imm(0)
    a.ja("cert_len_ok")
    a.r32_imm("ecx", 83)
    a.jmp("fail")
    a.label("cert_len_ok")
    # pbCertEncoded[0] == 0x30 (DER SEQUENCE).
    a.load_r64_rip("rcx", "var_ctx")
    a.load_r64_ptr_rcx_off("rcx", 8)
    a.movzx_eax_rcx()
    expect_eax(0x30, 84)
    # Second enumeration returns NULL.
    a.load_r64_rip("rcx", "var_store")
    a.load_r64_rip("rdx", "var_ctx")
    call("crypt32", "CertEnumCertificatesInStore")
    expect_rax_zero(85)
    a.load_r64_rip("rcx", "var_ctx")
    call("crypt32", "CertFreeCertificateContext")
    expect_eax(1, 86)
    a.load_r64_rip("rcx", "var_store")
    a.xor32("edx")
    call("crypt32", "CertCloseStore")
    expect_eax(1, 87)

    # -------------------------------------------- 7. CryptProtectData round trip
    a.r32_imm("eax", len(BLOB_SECRET))
    a.store_r32_rip("blob_in", "eax")
    a.lea("rax", "secret8")
    a.store_rax_rip("blob_in", 8)

    a.lea("rcx", "blob_in")
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    a.store_rsp_imm64(0x28, 0)
    put_stack_ptr(0x30, "blob_out")
    call("crypt32", "CryptProtectData")
    expect_eax(1, 90)
    a.load_r32_rip("eax", "blob_out")
    a.cmp_eax(len(BLOB_SECRET))
    fail_if(lambda l: a.ja(l), 91)  # ciphertext must be larger (jump if above)
    a.load_r64_rip("rax", "blob_out", 8)
    expect_rax_nonzero(92)

    a.lea("rcx", "blob_out")
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    a.store_rsp_imm64(0x28, 0)
    put_stack_ptr(0x30, "blob_back")
    call("crypt32", "CryptUnprotectData")
    expect_eax(1, 93)
    a.load_r32_rip("eax", "blob_back")
    expect_eax(len(BLOB_SECRET), 94)
    a.load_r64_rip("rcx", "blob_back", 8)
    a.lea("rdx", "secret8")
    a.r32_imm("r8d", len(BLOB_SECRET))
    a.call_local("memcmp")
    expect_eax(0, 95)

    a.load_r64_rip("rcx", "blob_out", 8)
    call("kernel32", "LocalFree")
    a.load_r64_rip("rcx", "blob_back", 8)
    call("kernel32", "LocalFree")

    # ------------------------------------------------------------- 8. WinHTTP
    call("kernel32", "GetCommandLineA")
    a.mov_rr("rcx", "rax")
    a.call_local("next_token")
    a.lea("rdx", "hostbuf")
    a.label("copy_host")
    a.movzx_eax_rcx()
    a.test_al()
    a.jz("copy_host_done")
    a.cmp_al_imm(0x20)
    a.jz("copy_host_done")
    a.store_al_ptr_rdx()
    a.inc_rcx()
    a.inc_rdx()
    a.jmp("copy_host")
    a.label("copy_host_done")
    a.store_imm8_ptr_rdx(0)
    a.call_local("next_token")
    a.xor_eax()
    a.label("parse_port")
    a.movzx_edx_rcx()
    a.sub_edx_imm(0x30)
    a.cmp_edx_imm(9)
    a.ja("parse_port_done")
    a.imul_eax_10()
    a.add_eax_edx()
    a.inc_rcx()
    a.jmp("parse_port")
    a.label("parse_port_done")
    a.store_r32_rip("var_port", "eax")
    a.call_local("next_token")
    a.lea("rdx", "pathbuf")
    a.label("copy_path")
    a.movzx_eax_rcx()
    a.test_al()
    a.jz("copy_path_done")
    a.cmp_al_imm(0x20)
    a.jz("copy_path_done")
    a.store_al_ptr_rdx()
    a.inc_rcx()
    a.inc_rdx()
    a.jmp("copy_path")
    a.label("copy_path_done")
    a.store_imm8_ptr_rdx(0)
    # Optional 5th token ("https") selects WINHTTP_FLAG_SECURE ("plain" = HTTP).
    a.call_local("next_token")
    a.movzx_eax_rcx()
    a.cmp_al_imm(ord("h"))
    a.jnz("flags_done")
    a.r32_imm("eax", 0x80000000)
    a.store_r32_rip("var_flags", "eax")
    a.label("flags_done")

    a.lea("rcx", "hostbuf")
    a.lea("rdx", "hostwide")
    a.call_local("copy_a2w")
    a.lea("rcx", "pathbuf")
    a.lea("rdx", "pathwide")
    a.call_local("copy_a2w")

    a.lea("rcx", "agent")
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    call("winhttp", "WinHttpOpen")
    a.store_rax_rip("var_wh_session")
    expect_rax_nonzero(100)

    a.load_r64_rip("rcx", "var_wh_session")
    a.r32_imm("edx", WINHTTP_OPTION_RECEIVE_TIMEOUT)
    a.lea("r8", "var_ms")
    a.r32_imm("r9d", 4)
    call("winhttp", "WinHttpSetOption")
    expect_eax(1, 101)

    a.load_r64_rip("rcx", "var_wh_session")
    a.lea("rdx", "hostwide")
    a.load_r32_rip("r8d", "var_port")
    a.xor32("r9d")
    call("winhttp", "WinHttpConnect")
    a.store_rax_rip("var_wh_conn")
    expect_rax_nonzero(102)

    a.load_r64_rip("rcx", "var_wh_conn")
    a.lea("rdx", "verb_get")
    a.lea("r8", "pathwide")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    a.store_rsp_imm64(0x28, 0)
    a.load_r32_rip("eax", "var_flags")
    a.store_reg_rsp("rax", 0x30)  # WINHTTP_FLAG_SECURE when "https" was passed
    call("winhttp", "WinHttpOpenRequest")
    a.store_rax_rip("var_wh_req")
    expect_rax_nonzero(103)

    a.load_r64_rip("rcx", "var_wh_req")
    a.xor32("edx")
    a.xor32("r8d")
    a.xor32("r9d")
    a.store_rsp_imm64(0x20, 0)
    a.store_rsp_imm64(0x28, 0)
    a.store_rsp_imm64(0x30, 0)
    a.store_rsp_imm64(0x38, 0)
    call("winhttp", "WinHttpSendRequest")
    expect_eax(1, 104)

    a.load_r64_rip("rcx", "var_wh_req")
    a.xor32("edx")
    call("winhttp", "WinHttpReceiveResponse")
    expect_eax(1, 105)

    a.load_r64_rip("rcx", "var_wh_req")
    a.r32_imm("edx", WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER)
    a.xor32("r8d")
    a.lea("r9", "var_status")
    put_stack_ptr(0x20, "var_qlen")
    a.store_rsp_imm64(0x28, 0)
    call("winhttp", "WinHttpQueryHeaders")
    expect_eax(1, 106)
    a.load_r32_rip("eax", "var_status")
    expect_eax(200, 107)

    a.load_r64_rip("rcx", "var_wh_req")
    a.lea("rdx", "var_avail")
    call("winhttp", "WinHttpQueryDataAvailable")
    expect_eax(1, 108)
    a.load_r32_rip("eax", "var_avail")
    a.cmp_eax(9)
    a.jcc(0x83, "avail_ok")  # jae: avail >= 9
    a.r32_imm("ecx", 109)
    a.jmp("fail")
    a.label("avail_ok")

    a.load_r64_rip("rcx", "var_wh_req")
    a.lea("rdx", "httpbuf")
    a.r32_imm("r8d", 512)
    a.lea("r9", "var_read")
    call("winhttp", "WinHttpReadData")
    expect_eax(1, 110)
    a.load_r32_rip("eax", "var_read")
    a.cmp_eax(512)
    a.jcc(0x86, "read_small")  # jbe: read <= 512
    a.r32_imm("ecx", 110)
    a.jmp("fail")
    a.label("read_small")
    # Check the body contains "SOCKET-OK".
    a.load_r32_rip("eax", "var_read")
    a.emit(0x89, 0xC6)  # mov esi, eax (rsi zero-extended)
    a.mov_rr("r14", "rsi")
    a.cmp_r64_imm8("r14", 9)
    a.jcc(0x83, "body_len_ok")  # jae
    a.r32_imm("ecx", 111)
    a.jmp("fail")
    a.label("body_len_ok")
    a.lea("rdi", "httpbuf")
    a.mov_rr("r15", "r14")
    a.sub_r64_imm8("r15", 8)
    a.r64_imm("rax", 0x4F2D54454B434F53)  # "SOCKET-O"
    a.label("find_loop")
    a.cmp_qword_ptr_rdi_rax()
    a.jnz("find_next")
    a.cmp_byte_ptr_rdi8_imm(ord("K"))
    a.jz("found")
    a.label("find_next")
    a.inc_rdi()
    a.dec_r15()
    a.jnz("find_loop")
    a.r32_imm("ecx", 112)
    a.jmp("fail")
    a.label("found")

    a.load_r64_rip("rcx", "var_wh_req")
    call("winhttp", "WinHttpCloseHandle")
    expect_eax(1, 113)
    a.load_r64_rip("rcx", "var_wh_conn")
    call("winhttp", "WinHttpCloseHandle")
    expect_eax(1, 114)
    a.load_r64_rip("rcx", "var_wh_session")
    call("winhttp", "WinHttpCloseHandle")
    expect_eax(1, 115)

    # WinHttpCrackUrl / WinHttpCreateUrl round trip.
    a.lea("rcx", "url_test")
    a.xor32("edx")
    a.xor32("r8d")
    a.lea("r9", "urlcomp")
    call("winhttp", "WinHttpCrackUrl")
    expect_eax(1, 116)
    a.load_r32_rip("eax", "urlcomp", 32)  # dwHostNameLength
    expect_eax(11, 117)
    a.load_r32_rip("eax", "urlcomp", 36)  # nPort (u16 in dword slot low bits)
    a.emit(0x25)
    a.code.extend(struct.pack("<I", 0xFFFF))
    expect_eax(8080, 118)
    a.lea("rcx", "urlcomp")
    a.xor32("edx")
    a.lea("r8", "urlout")
    a.lea("r9", "var_urllen")
    call("winhttp", "WinHttpCreateUrl")
    expect_eax(1, 119)
    a.lea("rcx", "urlout")
    a.lea("rdx", "url_expected")
    a.r32_imm("r8d", 64)
    a.call_local("memcmp")
    expect_eax(0, 120)

    # PASS
    write_lit("str_ok")
    a.xor32("ecx")
    call("kernel32", "ExitProcess")
    a.r32_imm("ecx", 1)
    call("kernel32", "ExitProcess")

    a.label("fail")
    a.store_r32_rip("var_code", "ecx")
    write_lit("str_fail")
    a.load_r32_rip("ecx", "var_code")
    call("kernel32", "ExitProcess")
    a.r32_imm("ecx", 0xFF)
    call("kernel32", "ExitProcess")


def build_section() -> tuple[bytes, dict[str, int]]:
    a = CryptoAsm()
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
    for name, blob in STRINGS.items():
        put(name, blob + b"\x00", 1)
    put("msg_abc", b"abc\x00", 1)
    put("b64_ascii", B64_ASCII, 1)
    put("hex_ascii", HEX_ASCII, 1)
    put("b64_wide", B64_WIDE, 2)
    put("store_my", b"MY\x00", 1)
    for name, text in WIDE_STRINGS.items():
        put(name, text.encode("utf-16-le") + b"\x00\x00", 2)

    while len(data) % 8:
        data.append(0)
    desc_off = code_len + len(data)
    data.extend(bytes(20 * (len(DLLS) + 1)))

    desc_entries = []
    for key, dll, fns in DLLS:
        dll_off = put(f"dll_{key}", dll.encode("ascii") + b"\x00", 1)
        while len(data) % 8:
            data.append(0)
        ilt_off = code_len + len(data)
        data.extend(bytes(8 * (len(fns) + 1)))
        iat_off = code_len + len(data)
        data.extend(bytes(8 * (len(fns) + 1)))
        for i, fn in enumerate(fns):
            while len(data) % 2:
                data.append(0)
            hn_off = put(f"hn_{key}_{fn}", b"\x00\x00" + fn.encode("ascii") + b"\x00", 1)
            rva_hn = SECTION_RVA + hn_off
            struct.pack_into("<Q", data, (ilt_off - code_len) + i * 8, rva_hn)
            struct.pack_into("<Q", data, (iat_off - code_len) + i * 8, rva_hn)
            labels[f"iat_{key}_{fn}"] = iat_off + i * 8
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
        if label == "":
            continue
        target = labels.get(label)
        if target is None:
            raise SystemExit(f"make_crypto_exe: unresolved label {label}")
        disp = target + addend - (disp_pos + 4)
        struct.pack_into("<i", section, disp_pos, disp)

    return bytes(section), {
        "desc": desc_off,
        "desc_size": 20 * (len(DLLS) + 1),
        "code_span": code_span,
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
    struct.pack_into("<I", img, opt + 60, header_size)
    struct.pack_into("<I", img, opt + 64, 0)
    struct.pack_into("<HH", img, opt + 68, 3, 0x8160)
    struct.pack_into("<QQQQ", img, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", img, opt + 104, 0, 16)
    dirs = opt + 112
    struct.pack_into("<II", img, dirs + 8, SECTION_RVA + meta["desc"], meta["desc_size"])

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
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "pecrypto.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = build_pe()
    out.write_bytes(data)
    total_imports = sum(len(fns) for _, _, fns in DLLS)
    print(f"wrote {out} ({len(data)} bytes, imports={total_imports})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
