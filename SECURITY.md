# Security Policy

Rust OS is a `no_std` x86_64 hobby operating system (kernel, ring-3 userland,
boot/signing, vault encryption, sandbox, networking). We welcome reports about
security bugs in any of those components.

## Reporting a vulnerability

**Please do not open a public issue, discussion, or pull request for a security
vulnerability.**

Report privately through GitHub's private vulnerability reporting / security
advisories for this repository:

1. Open <https://github.com/Arvinb1386/rust-os/security/advisories/new>
   (repository **Security** tab -> **Report a vulnerability**).
2. Describe the issue with enough detail to reproduce it:

   - affected commit on `main` (or release version) and component
     (e.g. `src/syscall.rs`, `src/vmm.rs`, `src/disk_crypto.rs`, `src/sandbox.rs`,
     `src/verify.rs`, userland tool),
   - impact and attack surface (ring 3 program, malformed ELF/PE, malicious disk
     image, network packet, BIOS/UEFI boot path, ...),
   - reproduction steps: QEMU command or smoke-test mode, exact syscall number
     and arguments, and for fuzz findings the deterministic seed
     (`SMOKE: fuzz PASS ... seed=N` or `/bin/sysfuzz <seed> <iterations>`),
   - a proposed fix or patch if you already have one (attach as a `.patch`).
3. If you cannot use GitHub advisories, contact the maintainer
   ([@Arvinb1386](https://github.com/Arvinb1386)) privately to agree on a
   private channel before sharing details.

Please include only the minimum proof-of-concept needed to demonstrate the bug;
do not attach weaponized payloads.

## What is in scope

- Kernel memory safety and privilege boundary: user/kernel page-table checks
  (`src/vmm.rs`, `src/task/`), syscall argument validation (`src/syscall.rs`),
  ring-3 -> ring-0 escalation, SMEP/SMAP/W^X enforcement, ASLR/KASLR bypasses.
- Capability sandbox escapes and audit gaps (`src/sandbox.rs`).
- Verified boot and image parsing: ELF/PE loaders, signature verification
  (`src/verify.rs`, `src/program.rs`, `src/elf.rs`, `src/pe.rs`), key handling.
- Encrypted vault: AEAD/KDF handling, key material exposure, tamper detection
  (`src/disk_crypto.rs`).
- Network stack and socket API (smoltcp integration, `src/net.rs`,
  socket syscalls 23..32), browser/JS engine memory safety, TLS/updater trust.
- File system / persistence (FAT32, VFS, journal, registry) on attacker-controlled
  images.
- Userland tools and libraries shipped in the Setup ISO (`/bin/*`).
- Denial of service that panics the kernel or corrupts state from ring 3.

## Out of scope

- Issues that require physical access, QEMU monitor access, or booting a
  kernel you built yourself (the development signing key is intentionally
  public in `keys/`; see `docs/verified-boot.md`).
- Missing hardening features already listed as known limitations in the README
  and docs, unless they demonstrate a concrete boundary crossing.
- Bugs in third-party dependencies (report upstream; tell us if Rust OS must
  update).
- Social engineering, spam, or automated scanner output without a proof of
  concept.

## Supported versions

Security fixes land on `main` first and, when applicable, on the latest
published release line. Older tags are not maintained unless stated in the
advisory.

## Response expectations

| Stage | Target |
|-------|--------|
| Acknowledge report | within 3 business days |
| Initial triage + severity | within 7 business days |
| Fix or mitigation on `main` | critical/high: as soon as possible (typically 7-14 days); medium: next minor release; low: batched |
| Advisory published | after a fix is available or the disclosure deadline passes |

These are best-effort targets for a small volunteer project, not a commercial SLA.

## Disclosure policy

- We follow coordinated disclosure. The default embargo is **90 days** from the
  acknowledgement date, or earlier once a fixed build is published.
- We will keep the reporter updated on triage and fix progress, and credit the
  reporter in the advisory and `CHANGELOG.md` unless they ask to stay anonymous.
- If a vulnerability is being actively exploited or publicly known, we may
  shorten the embargo and publish a mitigation advisory early.

## Fuzzing and continuous testing

Syscall fuzzing runs on every push in CI and in the local smoke test: a fresh
random seed is passed via the kernel cmdline (`smoke_seed=<n>`) and the kernel
prints `SMOKE: fuzz PASS iterations=N seed=...`. Replay a crash with:

```bash
python scripts/smoke_test.py --mode uefi --fuzz-seed <seed>
# or in the shell: /bin/sysfuzz <seed> <iterations>
```

See [docs/security-process.md](docs/security-process.md) for the internal
triage, fix, and backport workflow.
