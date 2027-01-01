//! `bcrypt.dll` / `bcryptprimitives.dll` (Windows CNG) and `crypt32.dll` basics.
//!
//! Real cryptography is implemented in the kernel with the RustCrypto crates
//! already used by the vault/TLS stack:
//!   * SHA-256 via `sha2`, SHA-1 and MD5 as small local implementations,
//!   * HMAC over any of those (keyed inner/outer pad state),
//!   * AES-128/192/256 in CBC mode (with PKCS#7 padding) via the `aes` crate,
//!   * system randomness from the kernel RNG (`crate::rng`),
//!   * `CryptProtectData` uses ChaCha20-Poly1305 with a random machine key kept
//!     in the kernel registry (`HKLM\SOFTWARE\RustOS\CryptProtect\MachineKey`).
//!
//! Objects handed to userland (algorithm providers, hash objects, keys, cert
//! stores, certificate contexts) are opaque tagged handles; per-process state
//! lives in [`CryptoState`] on the process leader task.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes192, Aes256};
use chacha20poly1305::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest, Sha256};

use crate::interrupts::InterruptFrame;
use crate::registry;
use crate::rng;
use crate::task;
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::StubDef;

/// First stub id owned by this module (bcrypt + bcryptprimitives + crypt32).
pub const CRYPTO_ID_BASE: u32 = 8000;

pub mod id {
    // --- bcrypt / bcryptprimitives ---
    pub const BCRYPT_OPEN_ALGORITHM_PROVIDER: u32 = 8000;
    pub const BCRYPT_CLOSE_ALGORITHM_PROVIDER: u32 = 8001;
    pub const BCRYPT_GET_PROPERTY: u32 = 8002;
    pub const BCRYPT_SET_PROPERTY: u32 = 8003;
    pub const BCRYPT_GEN_RANDOM: u32 = 8004;
    pub const BCRYPT_CREATE_HASH: u32 = 8005;
    pub const BCRYPT_HASH_DATA: u32 = 8006;
    pub const BCRYPT_FINISH_HASH: u32 = 8007;
    pub const BCRYPT_DESTROY_HASH: u32 = 8008;
    pub const BCRYPT_DUPLICATE_HASH: u32 = 8009;
    pub const BCRYPT_GENERATE_SYMMETRIC_KEY: u32 = 8010;
    pub const BCRYPT_ENCRYPT: u32 = 8011;
    pub const BCRYPT_DECRYPT: u32 = 8012;
    pub const BCRYPT_DESTROY_KEY: u32 = 8013;
    pub const BCRYPT_GENERATE_RANDOM: u32 = 8014;
    // --- crypt32 ---
    pub const CRYPT_STRING_TO_BINARY_A: u32 = 8300;
    pub const CRYPT_STRING_TO_BINARY_W: u32 = 8301;
    pub const CRYPT_BINARY_TO_STRING_A: u32 = 8302;
    pub const CRYPT_BINARY_TO_STRING_W: u32 = 8303;
    pub const CERT_OPEN_STORE: u32 = 8304;
    pub const CERT_OPEN_SYSTEM_STORE_A: u32 = 8305;
    pub const CERT_OPEN_SYSTEM_STORE_W: u32 = 8306;
    pub const CERT_CLOSE_STORE: u32 = 8307;
    pub const CERT_ENUM_CERTIFICATES_IN_STORE: u32 = 8308;
    pub const CERT_FREE_CERTIFICATE_CONTEXT: u32 = 8309;
    pub const CRYPT_PROTECT_DATA: u32 = 8310;
    pub const CRYPT_UNPROTECT_DATA: u32 = 8311;
    pub const CRYPT_QUERY_OBJECT: u32 = 8312;
    pub const CRYPT_MSG_GET_PARAM: u32 = 8313;
}

pub const BCRYPT_STUBS: &[StubDef] = &[
    StubDef { dll: "bcrypt.dll", name: "BCryptOpenAlgorithmProvider", id: id::BCRYPT_OPEN_ALGORITHM_PROVIDER },
    StubDef { dll: "bcrypt.dll", name: "BCryptCloseAlgorithmProvider", id: id::BCRYPT_CLOSE_ALGORITHM_PROVIDER },
    StubDef { dll: "bcrypt.dll", name: "BCryptGetProperty", id: id::BCRYPT_GET_PROPERTY },
    StubDef { dll: "bcrypt.dll", name: "BCryptSetProperty", id: id::BCRYPT_SET_PROPERTY },
    StubDef { dll: "bcrypt.dll", name: "BCryptGenRandom", id: id::BCRYPT_GEN_RANDOM },
    StubDef { dll: "bcrypt.dll", name: "BCryptCreateHash", id: id::BCRYPT_CREATE_HASH },
    StubDef { dll: "bcrypt.dll", name: "BCryptHashData", id: id::BCRYPT_HASH_DATA },
    StubDef { dll: "bcrypt.dll", name: "BCryptFinishHash", id: id::BCRYPT_FINISH_HASH },
    StubDef { dll: "bcrypt.dll", name: "BCryptDestroyHash", id: id::BCRYPT_DESTROY_HASH },
    StubDef { dll: "bcrypt.dll", name: "BCryptDuplicateHash", id: id::BCRYPT_DUPLICATE_HASH },
    StubDef { dll: "bcrypt.dll", name: "BCryptGenerateSymmetricKey", id: id::BCRYPT_GENERATE_SYMMETRIC_KEY },
    StubDef { dll: "bcrypt.dll", name: "BCryptEncrypt", id: id::BCRYPT_ENCRYPT },
    StubDef { dll: "bcrypt.dll", name: "BCryptDecrypt", id: id::BCRYPT_DECRYPT },
    StubDef { dll: "bcrypt.dll", name: "BCryptDestroyKey", id: id::BCRYPT_DESTROY_KEY },
    StubDef { dll: "bcrypt.dll", name: "BCryptGenerateRandom", id: id::BCRYPT_GENERATE_RANDOM },
];

/// `bcryptprimitives.dll` exports the same CNG primitives (plus internal
/// Rtl* entropy helpers); the hashing / RNG / key entry points share ids.
pub const BCRYPT_PRIMITIVES_STUBS: &[StubDef] = &[
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptOpenAlgorithmProvider", id: id::BCRYPT_OPEN_ALGORITHM_PROVIDER },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptCloseAlgorithmProvider", id: id::BCRYPT_CLOSE_ALGORITHM_PROVIDER },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptGetProperty", id: id::BCRYPT_GET_PROPERTY },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptSetProperty", id: id::BCRYPT_SET_PROPERTY },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptGenRandom", id: id::BCRYPT_GEN_RANDOM },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptCreateHash", id: id::BCRYPT_CREATE_HASH },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptHashData", id: id::BCRYPT_HASH_DATA },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptFinishHash", id: id::BCRYPT_FINISH_HASH },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptDestroyHash", id: id::BCRYPT_DESTROY_HASH },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptDuplicateHash", id: id::BCRYPT_DUPLICATE_HASH },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptGenerateSymmetricKey", id: id::BCRYPT_GENERATE_SYMMETRIC_KEY },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptEncrypt", id: id::BCRYPT_ENCRYPT },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptDecrypt", id: id::BCRYPT_DECRYPT },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptDestroyKey", id: id::BCRYPT_DESTROY_KEY },
    StubDef { dll: "bcryptprimitives.dll", name: "BCryptGenerateRandom", id: id::BCRYPT_GENERATE_RANDOM },
];

pub const CRYPT32_STUBS: &[StubDef] = &[
    StubDef { dll: "crypt32.dll", name: "CryptStringToBinaryA", id: id::CRYPT_STRING_TO_BINARY_A },
    StubDef { dll: "crypt32.dll", name: "CryptStringToBinaryW", id: id::CRYPT_STRING_TO_BINARY_W },
    StubDef { dll: "crypt32.dll", name: "CryptBinaryToStringA", id: id::CRYPT_BINARY_TO_STRING_A },
    StubDef { dll: "crypt32.dll", name: "CryptBinaryToStringW", id: id::CRYPT_BINARY_TO_STRING_W },
    StubDef { dll: "crypt32.dll", name: "CertOpenStore", id: id::CERT_OPEN_STORE },
    StubDef { dll: "crypt32.dll", name: "CertOpenSystemStoreA", id: id::CERT_OPEN_SYSTEM_STORE_A },
    StubDef { dll: "crypt32.dll", name: "CertOpenSystemStoreW", id: id::CERT_OPEN_SYSTEM_STORE_W },
    StubDef { dll: "crypt32.dll", name: "CertCloseStore", id: id::CERT_CLOSE_STORE },
    StubDef { dll: "crypt32.dll", name: "CertEnumCertificatesInStore", id: id::CERT_ENUM_CERTIFICATES_IN_STORE },
    StubDef { dll: "crypt32.dll", name: "CertFreeCertificateContext", id: id::CERT_FREE_CERTIFICATE_CONTEXT },
    StubDef { dll: "crypt32.dll", name: "CryptProtectData", id: id::CRYPT_PROTECT_DATA },
    StubDef { dll: "crypt32.dll", name: "CryptUnprotectData", id: id::CRYPT_UNPROTECT_DATA },
    StubDef { dll: "crypt32.dll", name: "CryptQueryObject", id: id::CRYPT_QUERY_OBJECT },
    StubDef { dll: "crypt32.dll", name: "CryptMsgGetParam", id: id::CRYPT_MSG_GET_PARAM },
];

// --- NTSTATUS / Win32 error codes -------------------------------------------

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
const STATUS_NO_MEMORY: u64 = 0xC000_0017;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xC000_0023;
const STATUS_NOT_SUPPORTED: u64 = 0xC000_00BB;
const STATUS_DATA_ERROR: u64 = 0xC000_003E;
const STATUS_NOT_FOUND: u64 = 0xC000_0225;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_INVALID_DATA: u32 = 13;

// --- bcrypt flags -----------------------------------------------------------

const BCRYPT_ALG_HANDLE_HMAC_FLAG: u32 = 0x0000_0008;
const BCRYPT_BLOCK_PADDING: u32 = 0x0000_0001;

// --- crypt32 constants ------------------------------------------------------

const CRYPT_STRING_BASE64: u32 = 0x0000_0001;
const CRYPT_STRING_HEX: u32 = 0x0000_0004;
const CRYPT_STRING_HEXRAW: u32 = 0x0000_000C;
const CRYPT_STRING_NOCR: u32 = 0x8000_0000;

const CERT_STORE_HANDLE: u64 = 0x0000_0000_000C_0001;
const X509_ASN_ENCODING: u32 = 0x0000_0001;
/// Self-signed DER certificate of the built-in "Rust OS Root Authority".
const ROOT_CERT_DER: &[u8] = include_bytes!("rustos_root.der");

// ============================================================================
// Hash implementations
// ============================================================================

#[derive(Clone)]
struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    len: usize,
    total: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0],
            buf: [0u8; 64],
            len: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.len > 0 {
            let take = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 64 {
                let block = self.buf;
                compress_sha1(&mut self.h, &block);
                self.len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            compress_sha1(&mut self.h, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.len = data.len();
        }
    }

    fn finalize(mut self) -> Vec<u8> {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.len != 56 {
            self.update(&[0]);
        }
        self.update(&bitlen.to_be_bytes());
        let mut out = Vec::with_capacity(20);
        for w in self.h {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn compress_sha1(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
    for i in 0..80 {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(w[i]);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
}

const MD5_K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613,
    0xfd46_9501, 0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193,
    0xa679_438e, 0x49b4_0821, 0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d,
    0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8, 0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
    0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a, 0xfffa_3942, 0x8771_f681, 0x6d9d_6122,
    0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, 0x289b_7ec6, 0xeaa1_27fa,
    0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665, 0xf429_2244,
    0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb,
    0xeb86_d391,
];

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

#[derive(Clone)]
struct Md5 {
    h: [u32; 4],
    buf: [u8; 64],
    len: usize,
    total: u64,
}

impl Md5 {
    fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buf: [0u8; 64],
            len: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.len > 0 {
            let take = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 64 {
                let block = self.buf;
                compress_md5(&mut self.h, &block);
                self.len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            compress_md5(&mut self.h, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.len = data.len();
        }
    }

    fn finalize(mut self) -> Vec<u8> {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.len != 56 {
            self.update(&[0]);
        }
        self.update(&bitlen.to_le_bytes());
        let mut out = Vec::with_capacity(16);
        for w in self.h {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

fn compress_md5(h: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (i, slot) in m.iter_mut().enumerate() {
        *slot = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
    for i in 0..64 {
        let (f, g) = match i {
            0..=15 => ((b & c) | ((!b) & d), i),
            16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
            32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | (!d)), (7 * i) % 16),
        };
        let f2 = f
            .wrapping_add(a)
            .wrapping_add(MD5_K[i])
            .wrapping_add(m[g]);
        a = d;
        d = c;
        c = b;
        b = b.wrapping_add(f2.rotate_left(MD5_S[i]));
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AlgId {
    Sha1,
    Sha256,
    Md5,
    Aes,
    Rng,
}

impl AlgId {
    fn digest_len(self) -> usize {
        match self {
            AlgId::Sha1 => 20,
            AlgId::Sha256 => 32,
            AlgId::Md5 => 16,
            _ => 0,
        }
    }

    fn block_len(self) -> usize {
        match self {
            AlgId::Aes => 16,
            AlgId::Rng => 0,
            _ => 64,
        }
    }

    fn name(self) -> &'static str {
        match self {
            AlgId::Sha1 => "SHA1",
            AlgId::Sha256 => "SHA256",
            AlgId::Md5 => "MD5",
            AlgId::Aes => "AES",
            AlgId::Rng => "RNG",
        }
    }
}

#[derive(Clone)]
enum HashCore {
    Sha1(Sha1),
    Sha256(Sha256),
    Md5(Md5),
}

impl HashCore {
    fn new(alg: AlgId) -> Self {
        match alg {
            AlgId::Sha1 => HashCore::Sha1(Sha1::new()),
            AlgId::Md5 => HashCore::Md5(Md5::new()),
            _ => HashCore::Sha256(Sha256::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            HashCore::Sha1(s) => s.update(data),
            HashCore::Sha256(s) => Digest::update(s, data),
            HashCore::Md5(s) => s.update(data),
        }
    }

    fn finalize(self) -> Vec<u8> {
        match self {
            HashCore::Sha1(s) => s.finalize(),
            HashCore::Sha256(s) => s.finalize().to_vec(),
            HashCore::Md5(s) => s.finalize(),
        }
    }
}

fn parse_alg(name: &str) -> Option<(AlgId, bool)> {
    let upper = name.to_ascii_uppercase();
    let mut s: &str = &upper;
    let mut hmac = false;
    if let Some(rest) = s.strip_prefix("HMAC-") {
        hmac = true;
        s = rest;
    }
    let alg = match s {
        "SHA256" | "SHA-256" | "SHA2" => AlgId::Sha256,
        "SHA1" | "SHA-1" => AlgId::Sha1,
        "MD5" => AlgId::Md5,
        "AES" => AlgId::Aes,
        "RNG" => AlgId::Rng,
        _ => return None,
    };
    Some((alg, hmac))
}

// ============================================================================
// AES-256-CBC helpers
// ============================================================================

fn cbc_encrypt<C: BlockCipherEncrypt + AesKeyInit>(cipher: &C, iv: &mut [u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ iv[i];
        }
        let mut arr = Array::clone_from_slice(&block);
        cipher.encrypt_block(&mut arr);
        iv.copy_from_slice(&arr[..]);
        out.extend_from_slice(&arr[..]);
    }
    out
}

fn cbc_decrypt<C: BlockCipherDecrypt + AesKeyInit>(cipher: &C, iv: &mut [u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut arr = Array::clone_from_slice(chunk);
        cipher.decrypt_block(&mut arr);
        for i in 0..16 {
            out.push(arr[i] ^ iv[i]);
        }
        iv.copy_from_slice(chunk);
    }
    out
}

fn aes_encrypt_cbc(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % 16 != 0 {
        return None;
    }
    let mut iv = *iv;
    match key.len() {
        16 => {
            let c = Aes128::new(&Array::clone_from_slice(key));
            Some(cbc_encrypt(&c, &mut iv, data))
        }
        24 => {
            let c = Aes192::new(&Array::clone_from_slice(key));
            Some(cbc_encrypt(&c, &mut iv, data))
        }
        32 => {
            let c = Aes256::new(&Array::clone_from_slice(key));
            Some(cbc_encrypt(&c, &mut iv, data))
        }
        _ => None,
    }
}

fn aes_decrypt_cbc(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % 16 != 0 {
        return None;
    }
    let mut iv = *iv;
    match key.len() {
        16 => {
            let c = Aes128::new(&Array::clone_from_slice(key));
            Some(cbc_decrypt(&c, &mut iv, data))
        }
        24 => {
            let c = Aes192::new(&Array::clone_from_slice(key));
            Some(cbc_decrypt(&c, &mut iv, data))
        }
        32 => {
            let c = Aes256::new(&Array::clone_from_slice(key));
            Some(cbc_decrypt(&c, &mut iv, data))
        }
        _ => None,
    }
}

// ============================================================================
// Per-process state
// ============================================================================

const MAX_OBJECTS: usize = 8;

const PROVIDER_TAG: u64 = 0xB1;
const HASH_TAG: u64 = 0xB2;
const KEY_TAG: u64 = 0xB3;

fn make_handle(tag: u64, idx: usize) -> u64 {
    (tag << 16) | (idx as u64) + 1
}

fn split_handle(h: u64) -> Option<(u64, usize)> {
    let tag = h >> 16;
    if tag != PROVIDER_TAG && tag != HASH_TAG && tag != KEY_TAG {
        return None;
    }
    let low = (h & 0xFFFF) as usize;
    if low == 0 {
        return None;
    }
    Some((tag, low - 1))
}

struct BcryptProvider {
    alg: AlgId,
    hmac: bool,
    cbc: bool,
}

struct BcryptHash {
    alg: AlgId,
    hmac: bool,
    core: HashCore,
    opad: Vec<u8>,
}

struct BcryptKey {
    key: Vec<u8>,
    cbc: bool,
}

pub struct CryptoState {
    providers: [Option<BcryptProvider>; MAX_OBJECTS],
    hashes: [Option<BcryptHash>; MAX_OBJECTS],
    keys: [Option<BcryptKey>; MAX_OBJECTS],
    /// Lazily mapped user page holding the enumerated CERT_CONTEXT + DER bytes.
    scratch: u64,
}

impl CryptoState {
    pub const fn new() -> Self {
        Self {
            providers: [const { None }; MAX_OBJECTS],
            hashes: [const { None }; MAX_OBJECTS],
            keys: [const { None }; MAX_OBJECTS],
            scratch: 0,
        }
    }
}

fn with_state<R>(f: impl FnOnce(&mut CryptoState) -> R) -> Option<R> {
    task::with_current_crypto(f)
}

// --- argument helpers -------------------------------------------------------

fn stack_arg(frame: &InterruptFrame, idx: usize) -> u64 {
    let off = 0x28 + (idx - 5) * 8;
    let mut b = [0u8; 8];
    if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
        u64::from_le_bytes(b)
    } else {
        0
    }
}

fn read_wide(ptr: u64) -> Option<String> {
    if ptr == 0 {
        return None;
    }
    api::rd_wide(ptr, 128)
}

fn wide_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2 + 2);
    for ch in s.encode_utf16() {
        out.extend_from_slice(&ch.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn write_out(ptr: u64, cap: u64, data: &[u8]) -> bool {
    if ptr == 0 {
        return false;
    }
    if cap < data.len() as u64 {
        return false;
    }
    api::wr_bytes(ptr, data)
}

// ============================================================================
// bcrypt implementation
// ============================================================================

fn open_algorithm_provider(ph_alg: u64, alg_name: &str) -> u64 {
    if ph_alg == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((alg, hmac)) = parse_alg(alg_name) else {
        return STATUS_NOT_SUPPORTED;
    };
    let out = with_state(|st| {
        let Some(idx) = st.providers.iter().position(|p| p.is_none()) else {
            return None;
        };
        st.providers[idx] = Some(BcryptProvider {
            alg,
            hmac,
            cbc: alg == AlgId::Aes,
        });
        Some(make_handle(PROVIDER_TAG, idx))
    })
    .flatten();
    let Some(h) = out else {
        return STATUS_NO_MEMORY;
    };
    if !api::wr_u64(ph_alg, h) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn close_algorithm_provider(h: u64, _flags: u32) -> u64 {
    let Some((tag, idx)) = split_handle(h) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != PROVIDER_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let ok = with_state(|st| {
        if idx < MAX_OBJECTS && st.providers[idx].is_some() {
            st.providers[idx] = None;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if ok { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER }
}

fn get_property(h: u64, prop: &str, out_ptr: u64, out_cap: u64, result_ptr: u64) -> u64 {
    let Some((tag, idx)) = split_handle(h) else {
        return STATUS_INVALID_PARAMETER;
    };
    enum Val {
        U32(u32),
        Str(&'static str),
    }
    let val = with_state(|st| match tag {
        PROVIDER_TAG => {
            let p = st.providers.get(idx).and_then(|p| p.as_ref())?;
            match prop {
                "ObjectLength" => Some(Val::U32(512)),
                "HashLength" => Some(Val::U32(p.alg.digest_len() as u32)),
                "BlockLength" => Some(Val::U32(p.alg.block_len() as u32)),
                "AlgorithmName" => Some(Val::Str(p.alg.name())),
                "ChainingMode" => Some(Val::Str("ChainingModeCBC")),
                _ => None,
            }
        }
        HASH_TAG => {
            let hsh = st.hashes.get(idx).and_then(|p| p.as_ref())?;
            match prop {
                "ObjectLength" => Some(Val::U32(512)),
                "HashLength" => Some(Val::U32(hsh.alg.digest_len() as u32)),
                "BlockLength" => Some(Val::U32(hsh.alg.block_len() as u32)),
                "AlgorithmName" => Some(Val::Str(hsh.alg.name())),
                _ => None,
            }
        }
        KEY_TAG => {
            let k = st.keys.get(idx).and_then(|p| p.as_ref())?;
            match prop {
                "ObjectLength" => Some(Val::U32(512)),
                "BlockLength" => Some(Val::U32(16)),
                "KeyLength" => Some(Val::U32((k.key.len() * 8) as u32)),
                "ChainingMode" => Some(Val::Str("ChainingModeCBC")),
                "AlgorithmName" => Some(Val::Str("AES")),
                _ => None,
            }
        }
        _ => None,
    })
    .flatten();
    let Some(val) = val else {
        return STATUS_NOT_SUPPORTED;
    };
    let bytes = match val {
        Val::U32(v) => v.to_le_bytes().to_vec(),
        Val::Str(s) => wide_bytes(s),
    };
    if result_ptr != 0 {
        let _ = api::wr_u32(result_ptr, bytes.len() as u32);
    }
    if out_ptr == 0 {
        return if out_cap == 0 { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER };
    }
    if out_cap < bytes.len() as u64 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !api::wr_bytes(out_ptr, &bytes) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn set_property(h: u64, prop: &str, input: &[u8]) -> u64 {
    let Some((tag, idx)) = split_handle(h) else {
        return STATUS_INVALID_PARAMETER;
    };
    // Input is a NUL-terminated wide string for ChainingMode.
    let as_str = {
        let mut s = String::new();
        for pair in input.chunks(2) {
            if pair.len() < 2 {
                break;
            }
            let ch = u16::from_le_bytes([pair[0], pair[1]]);
            if ch == 0 {
                break;
            }
            s.push(char::from_u32(ch as u32).unwrap_or('?'));
        }
        s
    };
    if prop == "ChainingMode" {
        let ok = with_state(|st| match tag {
            PROVIDER_TAG => {
                if let Some(p) = st.providers.get_mut(idx).and_then(|p| p.as_mut()) {
                    if as_str.eq_ignore_ascii_case("ChainingModeCBC") {
                        p.cbc = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            KEY_TAG => {
                if let Some(k) = st.keys.get_mut(idx).and_then(|k| k.as_mut()) {
                    if as_str.eq_ignore_ascii_case("ChainingModeCBC") {
                        k.cbc = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            _ => false,
        })
        .unwrap_or(false);
        return if ok { STATUS_SUCCESS } else { STATUS_NOT_SUPPORTED };
    }
    STATUS_NOT_SUPPORTED
}

fn gen_random(buf_ptr: u64, len: u32) -> u64 {
    if len == 0 {
        return STATUS_SUCCESS;
    }
    if buf_ptr == 0 || len > 16 * 1024 * 1024 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut data = vec![0u8; len as usize];
    rng::fill_bytes(&mut data);
    if !api::wr_bytes(buf_ptr, &data) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn create_hash(h_alg: u64, ph_hash: u64, secret: &[u8], flags: u32) -> u64 {
    if ph_hash == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((tag, pidx)) = split_handle(h_alg) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != PROVIDER_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(prov) = with_state(|st| {
        st.providers
            .get(pidx)
            .and_then(|p| p.as_ref())
            .map(|p| (p.alg, p.hmac))
    })
    .flatten() else {
        return STATUS_INVALID_PARAMETER;
    };
    let (alg, prov_hmac) = prov;
    if alg.digest_len() == 0 {
        return STATUS_NOT_SUPPORTED;
    }
    let hmac = prov_hmac || (flags & BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0 || !secret.is_empty();
    let (core, opad) = if hmac {
        let mut key_block = [0u8; 64];
        if secret.len() > 64 {
            let mut tmp = HashCore::new(alg);
            tmp.update(secret);
            let d = tmp.finalize();
            key_block[..d.len()].copy_from_slice(&d);
        } else {
            key_block[..secret.len()].copy_from_slice(secret);
        }
        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        for i in 0..64 {
            ipad[i] = key_block[i] ^ 0x36;
            opad[i] = key_block[i] ^ 0x5c;
        }
        let mut core = HashCore::new(alg);
        core.update(&ipad);
        (core, opad.to_vec())
    } else {
        (HashCore::new(alg), Vec::new())
    };
    let h = with_state(|st| {
        let idx = st.hashes.iter().position(|p| p.is_none())?;
        st.hashes[idx] = Some(BcryptHash {
            alg,
            hmac,
            core,
            opad,
        });
        Some(make_handle(HASH_TAG, idx))
    })
    .flatten();
    let Some(h) = h else {
        return STATUS_NO_MEMORY;
    };
    if !api::wr_u64(ph_hash, h) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn hash_data(h_hash: u64, data_ptr: u64, len: u32) -> u64 {
    let Some((tag, idx)) = split_handle(h_hash) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != HASH_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        return STATUS_SUCCESS;
    }
    if data_ptr == 0 || len > 16 * 1024 * 1024 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut data = vec![0u8; len as usize];
    if !api::rd_bytes(data_ptr, &mut data) {
        return STATUS_INVALID_PARAMETER;
    }
    let ok = with_state(|st| {
        if let Some(h) = st.hashes.get_mut(idx).and_then(|h| h.as_mut()) {
            h.core.update(&data);
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if ok { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER }
}

fn finish_hash(h_hash: u64, out_ptr: u64, out_cap: u32) -> u64 {
    let Some((tag, idx)) = split_handle(h_hash) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != HASH_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let digest = with_state(|st| {
        let h = st.hashes.get(idx).and_then(|h| h.as_ref())?;
        let inner = h.core.clone().finalize();
        Some(if h.hmac {
            let mut outer = HashCore::new(h.alg);
            outer.update(&h.opad);
            outer.update(&inner);
            outer.finalize()
        } else {
            inner
        })
    })
    .flatten();
    let Some(digest) = digest else {
        return STATUS_INVALID_PARAMETER;
    };
    if out_ptr == 0 || out_cap < digest.len() as u32 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !api::wr_bytes(out_ptr, &digest) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn destroy_hash(h_hash: u64) -> u64 {
    let Some((tag, idx)) = split_handle(h_hash) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != HASH_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let ok = with_state(|st| {
        if idx < MAX_OBJECTS && st.hashes[idx].is_some() {
            st.hashes[idx] = None;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if ok { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER }
}

fn duplicate_hash(h_hash: u64, ph_new: u64) -> u64 {
    if ph_new == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((tag, idx)) = split_handle(h_hash) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != HASH_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let new_h = with_state(|st| {
        let copy = st.hashes.get(idx).and_then(|h| h.as_ref()).map(|h| BcryptHash {
            alg: h.alg,
            hmac: h.hmac,
            core: h.core.clone(),
            opad: h.opad.clone(),
        });
        let Some(copy) = copy else {
            return None;
        };
        let new_idx = st.hashes.iter().position(|p| p.is_none())?;
        st.hashes[new_idx] = Some(copy);
        Some(make_handle(HASH_TAG, new_idx))
    })
    .flatten();
    let Some(h) = new_h else {
        return STATUS_NO_MEMORY;
    };
    if !api::wr_u64(ph_new, h) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn generate_symmetric_key(h_alg: u64, ph_key: u64, secret: &[u8]) -> u64 {
    if ph_key == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((tag, pidx)) = split_handle(h_alg) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != PROVIDER_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(prov) = with_state(|st| {
        st.providers
            .get(pidx)
            .and_then(|p| p.as_ref())
            .map(|p| (p.alg, p.cbc))
    })
    .flatten() else {
        return STATUS_INVALID_PARAMETER;
    };
    let (alg, cbc) = prov;
    if alg != AlgId::Aes {
        return STATUS_NOT_SUPPORTED;
    }
    if secret.len() != 16 && secret.len() != 24 && secret.len() != 32 {
        return STATUS_INVALID_PARAMETER;
    }
    let h = with_state(|st| {
        let idx = st.keys.iter().position(|p| p.is_none())?;
        st.keys[idx] = Some(BcryptKey {
            key: secret.to_vec(),
            cbc,
        });
        Some(make_handle(KEY_TAG, idx))
    })
    .flatten();
    let Some(h) = h else {
        return STATUS_NO_MEMORY;
    };
    if !api::wr_u64(ph_key, h) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn destroy_key(h_key: u64) -> u64 {
    let Some((tag, idx)) = split_handle(h_key) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != KEY_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let ok = with_state(|st| {
        if idx < MAX_OBJECTS && st.keys[idx].is_some() {
            st.keys[idx] = None;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if ok { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER }
}

fn crypt_data(frame: &InterruptFrame, encrypt: bool) -> u64 {
    let h_key = frame.r10;
    let input_ptr = frame.rdx;
    let input_len = frame.r8 as u32 as usize;
    let iv_ptr = stack_arg(frame, 5);
    let iv_len = stack_arg(frame, 6) as u32 as usize;
    let out_ptr = stack_arg(frame, 7);
    let out_cap = stack_arg(frame, 8) as u32 as usize;
    let result_ptr = stack_arg(frame, 9);
    let flags = stack_arg(frame, 10) as u32;

    let Some((tag, idx)) = split_handle(h_key) else {
        return STATUS_INVALID_PARAMETER;
    };
    if tag != KEY_TAG {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(key) = with_state(|st| {
        st.keys
            .get(idx)
            .and_then(|k| k.as_ref())
            .map(|k| k.key.clone())
    })
    .flatten() else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut iv = [0u8; 16];
    if iv_ptr != 0 && iv_len != 0 {
        if iv_len != 16 || !api::rd_bytes(iv_ptr, &mut iv) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if input_len > 16 * 1024 * 1024 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut input = vec![0u8; input_len];
    if input_len > 0 && (input_ptr == 0 || !api::rd_bytes(input_ptr, &mut input)) {
        return STATUS_INVALID_PARAMETER;
    }
    let padded = (flags & BCRYPT_BLOCK_PADDING) != 0;
    let output = if encrypt {
        let mut data = input;
        if padded {
            let pad = 16 - (data.len() % 16);
            data.resize(data.len() + pad, pad as u8);
        } else if data.len() % 16 != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        match aes_encrypt_cbc(&key, &iv, &data) {
            Some(v) => v,
            None => return STATUS_INVALID_PARAMETER,
        }
    } else {
        if input.len() % 16 != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(mut data) = aes_decrypt_cbc(&key, &iv, &input) else {
            return STATUS_INVALID_PARAMETER;
        };
        if padded {
            if data.is_empty() {
                return STATUS_DATA_ERROR;
            }
            let pad = *data.last().unwrap() as usize;
            if pad == 0 || pad > 16 || pad > data.len() {
                return STATUS_DATA_ERROR;
            }
            if data[data.len() - pad..].iter().any(|&b| b as usize != pad) {
                return STATUS_DATA_ERROR;
            }
            data.truncate(data.len() - pad);
        }
        data
    };
    if result_ptr != 0 {
        let _ = api::wr_u32(result_ptr, output.len() as u32);
    }
    if output.len() > out_cap {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !output.is_empty() && (out_ptr == 0 || !api::wr_bytes(out_ptr, &output)) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

// ============================================================================
// crypt32 implementation
// ============================================================================

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize]);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize]);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[((n >> 6) & 63) as usize]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[(n & 63) as usize]
        } else {
            b'='
        });
    }
    out
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut quad = [0u8; 4];
    let mut qn = 0usize;
    let mut pad = 0usize;
    for &c in s {
        if c == b'\r' || c == b'\n' || c == b' ' || c == b'\t' {
            continue;
        }
        if c == b'=' {
            if qn < 2 {
                return None;
            }
            pad += 1;
            quad[qn] = 0;
            qn += 1;
        } else {
            let v = b64_value(c)?;
            if pad > 0 {
                return None;
            }
            quad[qn] = v;
            qn += 1;
        }
        if qn == 4 {
            let n = ((quad[0] as u32) << 18)
                | ((quad[1] as u32) << 12)
                | ((quad[2] as u32) << 6)
                | (quad[3] as u32);
            out.push((n >> 16) as u8);
            if pad < 2 {
                out.push((n >> 8) as u8);
            }
            if pad < 1 {
                out.push(n as u8);
            }
            qn = 0;
            pad = 0;
        }
    }
    if qn != 0 {
        return None;
    }
    Some(out)
}

fn hex_encode(data: &[u8], upper: bool) -> Vec<u8> {
    const LO: &[u8; 16] = b"0123456789abcdef";
    const UP: &[u8; 16] = b"0123456789ABCDEF";
    let tab = if upper { UP } else { LO };
    let mut out = Vec::with_capacity(data.len() * 2);
    for &b in data {
        out.push(tab[(b >> 4) as usize]);
        out.push(tab[(b & 15) as usize]);
    }
    out
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut hi: Option<u8> = None;
    for &c in s {
        if c == b' ' || c == b',' || c == b'\r' || c == b'\n' || c == b'\t' {
            continue;
        }
        let Some(v) = hex_nibble(c) else {
            return None;
        };
        match hi {
            None => hi = Some(v),
            Some(h) => {
                out.push((h << 4) | v);
                hi = None;
            }
        }
    }
    if hi.is_some() {
        return None;
    }
    Some(out)
}

/// Encodes `data` according to the CRYPT_STRING_* flags (base64 or hex).
fn encode_with_flags(data: &[u8], flags: u32) -> Option<Vec<u8>> {
    let kind = flags & !CRYPT_STRING_NOCR & 0xFFFF_FFFF;
    match kind {
        CRYPT_STRING_BASE64 => Some(b64_encode(data)),
        CRYPT_STRING_HEXRAW => Some(hex_encode(data, true)),
        CRYPT_STRING_HEX => Some(hex_encode(data, false)),
        _ => None,
    }
}

fn decode_with_flags(data: &[u8], flags: u32) -> Option<Vec<u8>> {
    let kind = flags & !CRYPT_STRING_NOCR;
    match kind {
        CRYPT_STRING_BASE64 => b64_decode(data),
        CRYPT_STRING_HEXRAW | CRYPT_STRING_HEX => hex_decode(data),
        _ => None,
    }
}

/// Turns a UTF-16 string buffer into ASCII bytes (base64 / hex are ASCII).
fn utf16_to_ascii(ptr: u64, cch: u64) -> Option<Vec<u8>> {
    if ptr == 0 {
        return None;
    }
    let mut out = Vec::new();
    let max = if cch == 0 { 1 << 20 } else { cch as usize };
    for i in 0..max {
        let mut b = [0u8; 2];
        if !api::rd_bytes(ptr + (i as u64) * 2, &mut b) {
            return None;
        }
        let ch = u16::from_le_bytes(b);
        if ch == 0 {
            if cch == 0 {
                break;
            }
            return None;
        }
        if ch > 0x7F {
            return None;
        }
        out.push(ch as u8);
        if cch != 0 && out.len() as u64 >= cch {
            break;
        }
    }
    Some(out)
}

fn read_ascii_or_wide(wide: bool, ptr: u64, len: u64) -> Option<Vec<u8>> {
    if wide {
        utf16_to_ascii(ptr, len)
    } else {
        if ptr == 0 {
            return None;
        }
        if len != 0 {
            let mut v = vec![0u8; len as usize];
            if !api::rd_bytes(ptr, &mut v) {
                return None;
            }
            Some(v)
        } else {
            api::rd_cstr(ptr, 1 << 20).filter(|v| !v.contains(&0))
        }
    }
}

fn crypt_string_to_binary(wide: bool, frame: &InterruptFrame) -> u64 {
    let str_ptr = frame.r10;
    let cch = frame.rdx;
    let flags = frame.r8 as u32;
    let bin_ptr = frame.r9;
    let bin_len_ptr = stack_arg(frame, 5);
    let Some(text) = read_ascii_or_wide(wide, str_ptr, cch) else {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(decoded) = decode_with_flags(&text, flags) else {
        api::set_last_error(ERROR_INVALID_DATA);
        return 0;
    };
    if bin_len_ptr == 0 {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let needed = decoded.len() as u32;
    if bin_ptr == 0 {
        let _ = api::wr_u32(bin_len_ptr, needed);
        return 1;
    }
    let cap = api::rd_u32(bin_len_ptr).unwrap_or(0);
    if cap < needed {
        let _ = api::wr_u32(bin_len_ptr, needed);
        api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if !api::wr_bytes(bin_ptr, &decoded) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let _ = api::wr_u32(bin_len_ptr, needed);
    1
}

fn crypt_binary_to_string(wide: bool, frame: &InterruptFrame) -> u64 {
    let bin_ptr = frame.r10;
    let bin_len = frame.rdx as u32 as usize;
    let flags = frame.r8 as u32;
    let out_ptr = frame.r9;
    let out_len_ptr = stack_arg(frame, 5);
    if out_len_ptr == 0 {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if bin_len > 0 && bin_ptr == 0 {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut data = vec![0u8; bin_len];
    if bin_len > 0 && !api::rd_bytes(bin_ptr, &mut data) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(encoded) = encode_with_flags(&data, flags) else {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let out_bytes = if wide {
        let mut v = Vec::with_capacity(encoded.len() * 2 + 2);
        for ch in encoded {
            v.extend_from_slice(&(ch as u16).to_le_bytes());
        }
        v.extend_from_slice(&[0, 0]);
        v
    } else {
        let mut v = encoded;
        v.push(0);
        v
    };
    let unit = if wide { 2 } else { 1 };
    let needed_units = (out_bytes.len() / unit) as u32;
    if out_ptr == 0 {
        let _ = api::wr_u32(out_len_ptr, needed_units);
        return 1;
    }
    let cap_units = api::rd_u32(out_len_ptr).unwrap_or(0);
    if cap_units < needed_units {
        let _ = api::wr_u32(out_len_ptr, needed_units);
        api::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if !api::wr_bytes(out_ptr, &out_bytes) {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let _ = api::wr_u32(out_len_ptr, needed_units);
    1
}

fn ensure_scratch() -> Option<u64> {
    let cur = with_state(|st| st.scratch).unwrap_or(0);
    if cur != 0 && cur != u64::MAX {
        return Some(cur);
    }
    let p = task::mmap_current(0, 0x1000, task::PROT_WRITE);
    if p == u64::MAX {
        return None;
    }
    let stored = with_state(|st| {
        if st.scratch == 0 || st.scratch == u64::MAX {
            st.scratch = p;
        }
        st.scratch
    })
    .unwrap_or(0);
    if stored == 0 {
        let _ = task::munmap_current(p, 0x1000);
        None
    } else {
        Some(stored)
    }
}

fn open_store() -> u64 {
    CERT_STORE_HANDLE
}

fn close_store(h: u64) -> u64 {
    if h == CERT_STORE_HANDLE { 1 } else { 0 }
}

fn enum_certificates(h_store: u64, prev: u64) -> u64 {
    if h_store != CERT_STORE_HANDLE || prev != 0 {
        return 0;
    }
    let Some(page) = ensure_scratch() else {
        return 0;
    };
    let cert_off = 0x100u64;
    if !api::wr_bytes(page + cert_off, ROOT_CERT_DER) {
        return 0;
    }
    let mut ctx = [0u8; 40];
    ctx[0..4].copy_from_slice(&X509_ASN_ENCODING.to_le_bytes());
    ctx[8..16].copy_from_slice(&(page + cert_off).to_le_bytes());
    ctx[16..20].copy_from_slice(&(ROOT_CERT_DER.len() as u32).to_le_bytes());
    ctx[24..32].copy_from_slice(&0u64.to_le_bytes());
    ctx[32..40].copy_from_slice(&h_store.to_le_bytes());
    if !api::wr_bytes(page, &ctx) {
        return 0;
    }
    page
}

const PROTECT_MAGIC: &[u8; 4] = b"RP01";
const PROTECT_KEY_PATH: &str = "HKLM\\SOFTWARE\\RustOS\\CryptProtect";
const PROTECT_KEY_NAME: &str = "MachineKey";

fn protect_key() -> Option<[u8; 32]> {
    if let Ok(registry::Value::Binary(b)) = registry::get_value(PROTECT_KEY_PATH, PROTECT_KEY_NAME) {
        if b.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            return Some(k);
        }
    }
    let mut k = [0u8; 32];
    rng::fill_bytes(&mut k);
    let _ = registry::create_key(PROTECT_KEY_PATH);
    let _ = registry::set_value(
        PROTECT_KEY_PATH,
        PROTECT_KEY_NAME,
        registry::Value::Binary(k.to_vec()),
    );
    Some(k)
}

fn read_blob(ptr: u64) -> Option<Vec<u8>> {
    if ptr == 0 {
        return None;
    }
    let len = api::rd_u32(ptr)? as usize;
    let data_ptr = api::rd_bytes(ptr + 8, &mut [0u8; 8]).then(|| {
        let mut b = [0u8; 8];
        api::rd_bytes(ptr + 8, &mut b);
        u64::from_le_bytes(b)
    })?;
    if len > 16 * 1024 * 1024 {
        return None;
    }
    if len == 0 {
        return Some(Vec::new());
    }
    if data_ptr == 0 {
        return None;
    }
    let mut data = vec![0u8; len];
    if !api::rd_bytes(data_ptr, &mut data) {
        return None;
    }
    Some(data)
}

fn write_blob(ptr: u64, data: &[u8]) -> bool {
    if ptr == 0 {
        return false;
    }
    let private = api::heap_alloc(data.len().max(1) as u64);
    if private == 0 {
        return false;
    }
    if !data.is_empty() && !api::wr_bytes(private, data) {
        return false;
    }
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    hdr[8..16].copy_from_slice(&private.to_le_bytes());
    api::wr_bytes(ptr, &hdr)
}

fn crypt_protect(frame: &InterruptFrame, protect: bool) -> u64 {
    let in_blob = frame.r10;
    let entropy_blob = frame.r8;
    let flags = stack_arg(frame, 6) as u32;
    let out_blob = stack_arg(frame, 7);
    let Some(input) = read_blob(in_blob) else {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let aad = if entropy_blob != 0 {
        read_blob(entropy_blob).unwrap_or_default()
    } else {
        Vec::new()
    };
    let Some(key) = protect_key() else {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Ok(cipher) = <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(&key) else {
        api::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let result = if protect {
        let mut nonce = [0u8; 12];
        rng::fill_bytes(&mut nonce);
        match cipher.encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &input, aad: &aad },
        ) {
            Ok(ct) => {
                let mut out = Vec::with_capacity(4 + 12 + ct.len());
                out.extend_from_slice(PROTECT_MAGIC);
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            Err(_) => Err(()),
        }
    } else {
        if input.len() < 4 + 12 + 16 || &input[..4] != PROTECT_MAGIC {
            Err(())
        } else {
            let nonce = &input[4..16];
            cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload { msg: &input[16..], aad: &aad },
                )
                .map_err(|_| ())
        }
    };
    let _ = flags; // machine/user scope share the machine key
    match result {
        Ok(data) => {
            if write_blob(out_blob, &data) {
                1
            } else {
                api::set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
        Err(()) => {
            api::set_last_error(ERROR_INVALID_DATA);
            0
        }
    }
}

// ============================================================================
// Dispatch
// ============================================================================

pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a0 = frame.r10;
    let a1 = frame.rdx;
    let a2 = frame.r8;
    let a3 = frame.r9;
    let v: u64 = match stub_id {
        id::BCRYPT_OPEN_ALGORITHM_PROVIDER => {
            let Some(name) = read_wide(a1) else {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            };
            open_algorithm_provider(a0, &name)
        }
        id::BCRYPT_CLOSE_ALGORITHM_PROVIDER => close_algorithm_provider(a0, a1 as u32),
        id::BCRYPT_GET_PROPERTY => {
            let Some(prop) = read_wide(a1) else {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            };
            get_property(a0, &prop, a2, a3, stack_arg(frame, 5))
        }
        id::BCRYPT_SET_PROPERTY => {
            let Some(prop) = read_wide(a1) else {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            };
            let len = a3 as u32 as usize;
            if len > 256 {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            }
            let mut buf = vec![0u8; len];
            if len > 0 && (a2 == 0 || !api::rd_bytes(a2, &mut buf)) {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            }
            set_property(a0, &prop, &buf)
        }
        id::BCRYPT_GEN_RANDOM | id::BCRYPT_GENERATE_RANDOM => gen_random(a1, a2 as u32),
        id::BCRYPT_CREATE_HASH => {
            let secret_ptr = stack_arg(frame, 5);
            let secret_len = stack_arg(frame, 6) as u32 as usize;
            let flags = stack_arg(frame, 7) as u32;
            if secret_len > 1024 {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            }
            let mut secret = vec![0u8; secret_len];
            if secret_len > 0 && (secret_ptr == 0 || !api::rd_bytes(secret_ptr, &mut secret)) {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            }
            create_hash(a0, a1, &secret, flags)
        }
        id::BCRYPT_HASH_DATA => hash_data(a0, a1, a2 as u32),
        id::BCRYPT_FINISH_HASH => finish_hash(a0, a1, a2 as u32),
        id::BCRYPT_DESTROY_HASH => destroy_hash(a0),
        id::BCRYPT_DUPLICATE_HASH => duplicate_hash(a0, a1),
        id::BCRYPT_GENERATE_SYMMETRIC_KEY => {
            let secret_ptr = stack_arg(frame, 5);
            let secret_len = stack_arg(frame, 6) as u32 as usize;
            if secret_len > 1024 {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            }
            let mut secret = vec![0u8; secret_len];
            if secret_len > 0 && (secret_ptr == 0 || !api::rd_bytes(secret_ptr, &mut secret)) {
                return Win32Action::Value(STATUS_INVALID_PARAMETER);
            }
            generate_symmetric_key(a0, a1, &secret)
        }
        id::BCRYPT_ENCRYPT => crypt_data(frame, true),
        id::BCRYPT_DECRYPT => crypt_data(frame, false),
        id::BCRYPT_DESTROY_KEY => destroy_key(a0),
        // --- crypt32 ---
        id::CRYPT_STRING_TO_BINARY_A => crypt_string_to_binary(false, frame),
        id::CRYPT_STRING_TO_BINARY_W => crypt_string_to_binary(true, frame),
        id::CRYPT_BINARY_TO_STRING_A => crypt_binary_to_string(false, frame),
        id::CRYPT_BINARY_TO_STRING_W => crypt_binary_to_string(true, frame),
        id::CERT_OPEN_STORE => open_store(),
        id::CERT_OPEN_SYSTEM_STORE_A | id::CERT_OPEN_SYSTEM_STORE_W => open_store(),
        id::CERT_CLOSE_STORE => close_store(a0),
        id::CERT_ENUM_CERTIFICATES_IN_STORE => enum_certificates(a0, a1),
        id::CERT_FREE_CERTIFICATE_CONTEXT => {
            if a0 != 0 { 1 } else { 0 }
        }
        id::CRYPT_PROTECT_DATA => crypt_protect(frame, true),
        id::CRYPT_UNPROTECT_DATA => crypt_protect(frame, false),
        id::CRYPT_QUERY_OBJECT => {
            api::set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
        id::CRYPT_MSG_GET_PARAM => {
            api::set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
        _ => STATUS_NOT_FOUND,
    };
    Win32Action::Value(v)
}
