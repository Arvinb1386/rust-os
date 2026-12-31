//! Encryption at rest for an on-disk vault.
//!
//! The boot FAT32 volume stays unencrypted (Limine and the kernel read
//! `/boot/kernel` and `/bin/*` from it), so the encrypted data lives in a single
//! container file `/vault.dat`:
//!
//! ```text
//! offset size  field
//! 0      4     magic "RVLT"
//! 4      2     format version (u16 LE, currently 1)
//! 6      1     KDF id (1 = PBKDF2-HMAC-SHA256)
//! 7      1     AEAD id (1 = ChaCha20-Poly1305)
//! 8      4     KDF iteration count (u32 LE)
//! 12     16    KDF salt
//! 28     12    AEAD nonce (fresh on every write)
//! 40     8     reserved (zero)
//! 48     ..    ciphertext of the inner store followed by the 16-byte Poly1305 tag
//! ```
//!
//! The 48-byte header is passed as AEAD associated data, so any edit to the magic,
//! version, KDF parameters, salt or nonce fails decryption. The inner store is a
//! compact list of named blobs (see [`serialize_store`]) and is only ever written
//! back encrypted; no plaintext is persisted.
//!
//! The passphrase key is PBKDF2-HMAC-SHA256 over a 128-bit random salt. Unlocked
//! state (key + entries) lives in kernel memory until [`lock`] wipes it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::program;
use crate::rng;
use crate::task::IrqLock;

pub const VAULT_PATH: &str = "/vault.dat";

/// Default PBKDF2 iteration count (OWASP-grade counts are host-scale; this keeps
/// boot smoke tests fast enough while costing ~100k HMACs per guess).
pub const DEFAULT_ITERATIONS: u32 = 100_000;
pub const MIN_ITERATIONS: u32 = 1_000;
pub const MAX_ITERATIONS: u32 = 10_000_000;

pub const MAX_ENTRIES: usize = 64;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_DATA_LEN: usize = 96 * 1024;
pub const MAX_STORE_LEN: usize = 128 * 1024;

const MAGIC: [u8; 4] = *b"RVLT";
const FORMAT_VERSION: u16 = 1;
const KDF_PBKDF2_SHA256: u8 = 1;
const AEAD_CHACHA20_POLY1305: u8 = 1;
const STORE_MAGIC: [u8; 4] = *b"VST1";
pub const HEADER_LEN: usize = 48;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// `(salt, nonce, iterations)` decoded from the on-disk header.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub iterations: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl VaultHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&MAGIC);
        h[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        h[6] = KDF_PBKDF2_SHA256;
        h[7] = AEAD_CHACHA20_POLY1305;
        h[8..12].copy_from_slice(&self.iterations.to_le_bytes());
        h[12..28].copy_from_slice(&self.salt);
        h[28..40].copy_from_slice(&self.nonce);
        h
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < HEADER_LEN {
            return Err("bad-format");
        }
        if bytes[0..4] != MAGIC {
            return Err("bad-magic");
        }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != FORMAT_VERSION {
            return Err("bad-version");
        }
        if bytes[6] != KDF_PBKDF2_SHA256 || bytes[7] != AEAD_CHACHA20_POLY1305 {
            return Err("bad-algorithm");
        }
        let iterations = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if iterations == 0 || iterations > MAX_ITERATIONS {
            return Err("bad-iterations");
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[12..28]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[28..40]);
        if bytes[40..48].iter().any(|&b| b != 0) {
            return Err("bad-reserved");
        }
        Ok(Self {
            iterations,
            salt,
            nonce,
        })
    }
}

// --- Crypto primitives -------------------------------------------------------

fn hmac_sha256(base: &Hmac<Sha256>, data: &[u8]) -> [u8; 32] {
    let mut mac = base.clone();
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

/// PBKDF2-HMAC-SHA256 deriving a single 32-byte block.
pub fn derive_key(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; KEY_LEN] {
    let Ok(base) = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(passphrase) else {
        return [0u8; KEY_LEN];
    };
    let mut first = Vec::with_capacity(salt.len() + 4);
    first.extend_from_slice(salt);
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(&base, &first);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(&base, &u);
        for i in 0..KEY_LEN {
            out[i] ^= u[i];
        }
    }
    out
}

/// ChaCha20-Poly1305 seal; returns ciphertext || 16-byte tag.
pub fn aead_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| "bad-key")?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "encrypt-failed")
}

/// ChaCha20-Poly1305 open; any tag mismatch (wrong key or modified bytes) fails.
pub fn aead_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ciphertext.len() < TAG_LEN {
        return Err("bad-passphrase");
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| "bad-key")?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "bad-passphrase")
}

// --- Inner store -------------------------------------------------------------

fn serialize_store(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&STORE_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (name, data) in entries {
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn parse_store(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, &'static str> {
    if bytes.len() < 8 || bytes[0..4] != STORE_MAGIC {
        return Err("bad-store");
    }
    let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if count > MAX_ENTRIES {
        return Err("bad-store");
    }
    let mut off = 8usize;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 6 > bytes.len() {
            return Err("bad-store");
        }
        let name_len = u16::from_le_bytes([bytes[off], bytes[off + 1]]) as usize;
        let data_len =
            u32::from_le_bytes([bytes[off + 2], bytes[off + 3], bytes[off + 4], bytes[off + 5]])
                as usize;
        off += 6;
        if name_len == 0 || name_len > MAX_NAME_LEN || data_len > MAX_DATA_LEN {
            return Err("bad-store");
        }
        if off + name_len + data_len > bytes.len() {
            return Err("bad-store");
        }
        let name = String::from(
            core::str::from_utf8(&bytes[off..off + name_len]).map_err(|_| "bad-store")?,
        );
        off += name_len;
        let data = bytes[off..off + data_len].to_vec();
        off += data_len;
        entries.push((name, data));
    }
    if off != bytes.len() {
        return Err("bad-store");
    }
    Ok(entries)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.bytes().any(|b| b == 0 || b == b'\n' || b == b'\t' || b == b'/')
}

// --- Unlocked session --------------------------------------------------------

struct Session {
    header: VaultHeader,
    key: [u8; KEY_LEN],
    entries: Vec<(String, Vec<u8>)>,
}

static SESSION: IrqLock<Option<Session>> = IrqLock::new(None);

pub fn is_unlocked() -> bool {
    SESSION.with(|s| s.is_some())
}

fn snapshot() -> Result<(VaultHeader, [u8; KEY_LEN], Vec<(String, Vec<u8>)>), &'static str> {
    SESSION.with(|s| match s {
        Some(sess) => Ok((sess.header.clone(), sess.key, sess.entries.clone())),
        None => Err("locked"),
    })
}

fn persist(
    key: &[u8; KEY_LEN],
    header: &VaultHeader,
    entries: Vec<(String, Vec<u8>)>,
) -> Result<VaultHeader, &'static str> {
    let store = serialize_store(&entries);
    if store.len() > MAX_STORE_LEN {
        return Err("vault-full");
    }
    let mut nonce = [0u8; NONCE_LEN];
    rng::fill_bytes(&mut nonce);
    let new_header = VaultHeader {
        iterations: header.iterations,
        salt: header.salt,
        nonce,
    };
    let hdr_bytes = new_header.encode();
    let ciphertext = aead_seal(key, &nonce, &hdr_bytes, &store)?;
    let mut file = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    file.extend_from_slice(&hdr_bytes);
    file.extend_from_slice(&ciphertext);
    program::write_file(VAULT_PATH, &file)?;
    Ok(new_header)
}

// --- Public operations -------------------------------------------------------

/// Creates an empty encrypted vault at `/vault.dat` (fails when one exists).
pub fn create(passphrase: &str, iterations: u32) -> Result<(), &'static str> {
    if passphrase.is_empty() {
        return Err("empty-passphrase");
    }
    if iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS {
        return Err("bad-iterations");
    }
    if is_unlocked() {
        return Err("already-unlocked");
    }
    if program::read_file(VAULT_PATH).is_ok() {
        return Err("exists");
    }
    let mut salt = [0u8; SALT_LEN];
    rng::fill_bytes(&mut salt);
    let header = VaultHeader {
        iterations,
        salt,
        nonce: [0u8; NONCE_LEN],
    };
    let key = derive_key(passphrase.as_bytes(), &salt, iterations);
    persist(&key, &header, Vec::new())?;
    Ok(())
}

/// Derives the key and authenticates/decrypts `/vault.dat`, keeping it unlocked.
pub fn unlock(passphrase: &str) -> Result<(), &'static str> {
    if passphrase.is_empty() {
        return Err("bad-passphrase");
    }
    if is_unlocked() {
        return Err("already-unlocked");
    }
    let file = program::read_file(VAULT_PATH)?;
    if file.len() < HEADER_LEN + TAG_LEN {
        return Err("bad-format");
    }
    let header = VaultHeader::decode(&file[..HEADER_LEN])?;
    let key = derive_key(passphrase.as_bytes(), &header.salt, header.iterations);
    let store = aead_open(&key, &header.nonce, &file[..HEADER_LEN], &file[HEADER_LEN..])?;
    let entries = parse_store(&store)?;
    SESSION.with(|s| {
        *s = Some(Session {
            header,
            key,
            entries,
        });
    });
    Ok(())
}

/// Locks the vault and wipes the cached key and plaintext entries.
pub fn lock() -> Result<(), &'static str> {
    SESSION.with(|s| {
        if let Some(mut sess) = s.take() {
            for b in sess.key.iter_mut() {
                *b = 0;
            }
            for (_, data) in sess.entries.iter_mut() {
                for b in data.iter_mut() {
                    *b = 0;
                }
            }
        }
    });
    Ok(())
}

/// Lists unlocked entries as `name<TAB>size` lines.
pub fn list_entries() -> Result<String, &'static str> {
    let (_, _, entries) = snapshot()?;
    let mut out = String::new();
    for (name, data) in entries {
        out.push_str(&format!("{}\t{}\n", name, data.len()));
    }
    Ok(out)
}

pub fn read_entry(name: &str) -> Result<Vec<u8>, &'static str> {
    if !valid_name(name) {
        return Err("bad-name");
    }
    let (_, _, entries) = snapshot()?;
    entries
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, data)| data)
        .ok_or("not-found")
}

pub fn write_entry(name: &str, data: &[u8]) -> Result<(), &'static str> {
    if !valid_name(name) {
        return Err("bad-name");
    }
    if data.len() > MAX_DATA_LEN {
        return Err("too-large");
    }
    let (header, key, mut entries) = snapshot()?;
    if let Some(slot) = entries.iter_mut().find(|(n, _)| n == name) {
        slot.1 = data.to_vec();
    } else {
        if entries.len() >= MAX_ENTRIES {
            return Err("too-many-entries");
        }
        entries.push((String::from(name), data.to_vec()));
    }
    let new_header = persist(&key, &header, entries.clone())?;
    SESSION.with(|s| {
        if let Some(sess) = s {
            if sess.key == key {
                sess.header = new_header;
                sess.entries = entries;
            }
        }
    });
    Ok(())
}

pub fn delete_entry(name: &str) -> Result<(), &'static str> {
    if !valid_name(name) {
        return Err("bad-name");
    }
    let (header, key, mut entries) = snapshot()?;
    let Some(pos) = entries.iter().position(|(n, _)| n == name) else {
        return Err("not-found");
    };
    entries.remove(pos);
    let new_header = persist(&key, &header, entries.clone())?;
    SESSION.with(|s| {
        if let Some(sess) = s {
            if sess.key == key {
                sess.header = new_header;
                sess.entries = entries;
            }
        }
    });
    Ok(())
}
