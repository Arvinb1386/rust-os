# Verified boot & binary signing

Rust OS authenticates the kernel image and every userland program with Ed25519
signatures before executing them. This gives a kernel-to-userland chain of trust
that starts in the kernel's baked public key.

## Scheme

- Algorithm: Ed25519 (RFC 8032). The kernel verifies with `ed25519-dalek`
  (`default-features = false`, `alloc`, no_std) and uses `verify_strict`.
- Signature trailer appended to a signed image:

  ```
  <payload bytes> <64-byte Ed25519 signature> <8-byte magic "RUSTOSIG">
  ```

  The signature covers every byte before the 72-byte trailer. ELF and PE loaders
  ignore the trailing bytes, so the same file is both runnable and verifiable.
  Signing is idempotent: an existing trailer is stripped before re-signing.
- Signing script: `scripts/sign_binary.py` (pure Python, RFC 8032 reference
  implementation with `hashlib` only — no extra packages). Commands:
  `sign`, `verify`, `ensure` (sign only when needed), `keygen`, `pubkey`.

## Key handling and trust model

- Development key pair committed for this hobby OS:
  - `keys/dev.ed25519` — 32-byte private seed (hex)
  - `keys/dev.ed25519.pub` — 32-byte public key (hex)
- The public key is baked into the kernel as `PUBLIC_KEY` in `src/verify.rs`.
  `scripts/sign_binary.py` refuses to sign if the key files and the kernel
  constant disagree.
- Trust anchor: the kernel's embedded public key. Anything signed by the
  matching private key is trusted (all userland binaries share this one key;
  there is no per-program policy, revocation list, or key rotation).
- Because the dev private key is in the repository, anyone with repository
  access can sign images. Replace the key pair and the `PUBLIC_KEY` constant
  with your own secret key for a real deployment.

## What is verified

1. **Kernel image (boot-time, strict).** Limine loads the kernel ELF; the file
   request (`ExecutableFileRequest`) exposes the full image bytes including the
   trailer. `main.rs` verifies the signature right after serial/logger init and
   logs `[ OK ] verified boot: kernel signature ok`. If the signature is missing
   or invalid the kernel prints `[FAIL] verified boot: kernel image rejected`
   and panics (halts) — the OS refuses to boot an unauthenticated kernel.
2. **Userland programs (spawn/exec).** `program::spawn_path_named` and
   `program::exec_path` verify the bytes read from the boot FAT32 volume before
   loading any ELF or PE image. Unsigned images fail with `unsigned-binary`;
   tampered images fail with `bad-signature`, and the task is never created.
   This check is strict by default; there is no bypass token.
3. **Build.** `scripts/build_iso.py`, the `Makefile` `iso` target, and the
   smoke disk in `scripts/smoke_test.py` sign the kernel ELF and all userland
   ELF/PE binaries (`pehello.exe`, `regtest.exe`).
4. **Self-test.** The headless smoke suite runs `SMOKE: signing PASS ...`
   covering: the running kernel signature verifies; a signed `/bin/hello`
   verifies and runs in ring 3; a byte-flipped ELF and PE are rejected
   (`bad-signature`), and a trailer-stripped ELF is rejected
   (`unsigned-binary`) at spawn time.

## Limits

- **No UEFI Secure Boot chain.** Limine (`BOOTX64.EFI`), the firmware, and the
  kernel loader are not covered by this work. Without signing Limine with
  firmware-trusted keys (and enrolling those keys in the UEFI db), there is no
  authenticated path from firmware to the bootloader. A bootkit replacing
  `BOOTX64.EFI` or Limine could run arbitrary code before the kernel's own
  signature check; the kernel check protects the kernel image that Limine
  hands it, not the bootloader itself.
- The kernel cannot detect a bootloader that lies about the image bytes it
  loaded (e.g. maps a different kernel body while passing a valid signed file),
  since the verification uses the same `ExecutableFileRequest` bytes Limine
  used to load the ELF.
- The OTA updater still verifies downloads by SHA-256 from the manifest; it does
  not check the Ed25519 signature of an updated kernel/userland payload.
- Only the boot-volume program path (`/bin/*` from FAT32) is verified; selftests
  that build synthetic ELF/PE images in memory and call the loaders directly are
  test harnesses, not user-facing program execution.
