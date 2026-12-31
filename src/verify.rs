//! Verified boot: Ed25519 image signatures for the kernel and userland programs.
//!
//! Signed images carry a fixed 72-byte trailer:
//! `<payload> <64-byte Ed25519 signature> <8-byte magic "RUSTOSIG">`.
//! The signature covers every byte before the trailer and is produced at build
//! time by `scripts/sign_binary.py` with the development key committed at
//! `keys/dev.ed25519`. The matching public key is baked in below; see
//! `docs/verified-boot.md` for the trust model and its limits.

use ed25519_dalek::{Signature, VerifyingKey};
use spin::Once;

pub const KEY_ALGO: &str = "ed25519";
pub const TRAILER_MAGIC: &[u8; 8] = b"RUSTOSIG";
pub const TRAILER_LEN: usize = 72;

/// Development Ed25519 public key (32 bytes), matching `keys/dev.ed25519`.
/// `scripts/sign_binary.py` refuses to sign if the key pair and this constant diverge.
pub const PUBLIC_KEY: [u8; 32] = [
    0x20, 0x52, 0x02, 0x19, 0x25, 0x47, 0x1d, 0xff, 0x3b, 0x67, 0xea, 0x11, 0xc6, 0x2b, 0x4a, 0x46,
    0xe9, 0x74, 0x15, 0x83, 0x05, 0xa1, 0x07, 0xd0, 0x17, 0xf4, 0x56, 0x19, 0x38, 0x91, 0xbd, 0xaf,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Image is too small to carry a signature trailer.
    TooSmall,
    /// No signature trailer is present.
    Unsigned,
    /// The baked public key is not a valid Ed25519 point.
    BadKey,
    /// A signature is present but does not verify over the payload.
    BadSignature,
}

impl VerifyError {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyError::TooSmall => "unsigned-binary",
            VerifyError::Unsigned => "unsigned-binary",
            VerifyError::BadKey => "bad-signature-key",
            VerifyError::BadSignature => "bad-signature",
        }
    }
}

/// Verifies that `image` ends with a valid trailer signed by `PUBLIC_KEY`.
pub fn verify_image(image: &[u8]) -> Result<(), VerifyError> {
    if image.len() <= TRAILER_LEN {
        return Err(VerifyError::TooSmall);
    }
    let payload_len = image.len() - TRAILER_LEN;
    let trailer = &image[payload_len..];
    if &trailer[64..72] != TRAILER_MAGIC {
        return Err(VerifyError::Unsigned);
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&trailer[..64]);
    let key = VerifyingKey::from_bytes(&PUBLIC_KEY).map_err(|_| VerifyError::BadKey)?;
    let sig = Signature::from_bytes(&sig_bytes);
    key.verify_strict(&image[..payload_len], &sig)
        .map_err(|_| VerifyError::BadSignature)
}

/// Returns the payload (unsigned image bytes) when the trailer is well formed.
pub fn signed_payload_len(image: &[u8]) -> Option<usize> {
    if image.len() > TRAILER_LEN && &image[image.len() - 8..] == TRAILER_MAGIC {
        Some(image.len() - TRAILER_LEN)
    } else {
        None
    }
}

static KERNEL_IMAGE: Once<&'static [u8]> = Once::new();

/// Records the Limine-loaded kernel file bytes for the boot self-check.
pub fn record_kernel_image(bytes: &'static [u8]) {
    KERNEL_IMAGE.call_once(|| bytes);
}

/// The Limine-loaded kernel file bytes (including the signature trailer).
pub fn kernel_image() -> Option<&'static [u8]> {
    KERNEL_IMAGE.get().copied()
}
