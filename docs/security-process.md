# Security process

This document describes how a vulnerability report is triaged, fixed, tested,
and disclosed for Rust OS. The public-facing policy is [SECURITY.md](../SECURITY.md).

## Roles

| Role | Who | Responsibility |
|------|-----|----------------|
| Security maintainer | repository owner (Arvin Bagherian / `@Arvinb1386`) | Owns the private advisory, sets severity, approves disclosure and releases. |
| Fix author | maintainer or a delegated crew thread | Writes the fix + regression test on a branch and opens a PR. |
| Reviewer | maintainer (or a second crew thread when delegated) | Verifies the reproducer is fixed, reviews the diff, confirms smoke tests pass. |

There is no security team or paid bounty. Reports go through GitHub private
vulnerability reporting (security advisories) so details stay private until
coordinated disclosure.

## Labels

Create these labels in the repository (GitHub -> Issues -> Labels):

| Label | Meaning |
|-------|---------|
| `security` | Any security remediation or advisory tracking issue. |
| `needs-triage` | Report not yet reproduced / assigned a severity. |
| `severity:critical` | Ring-3 -> ring-0 escape, boot/verified-boot bypass, key/plaintext leak with remote or local attacker, vault compromise. |
| `severity:high` | Kernel panic/DoS or memory corruption from ring 3 or untrusted input; sandbox escape; signature bypass under realistic inputs. |
| `severity:medium` | Information leak, capability-check gap with limited impact, missing validation with no demonstrated crash, updater/TLS weakness. |
| `severity:low` | Hardening gaps, defense-in-depth issues, obscurity-only problems. |
| `fixed-on-main` | Fix merged to `main`, advisory awaiting release/publication. |
| `backport` | Fix needs to be cherry-picked to a published release line. |

A remediation tracking issue uses the "Security fix" issue template under
`.github/ISSUE_TEMPLATE/security-fix.md`. **Never** put exploit details in a
public issue or PR description; link the private advisory instead.

## Severity

Use the following rough scale (CVSS-like, adjusted for a local hobby OS):

- **Critical**: ring-3 to ring-0 privilege escalation, verified-boot signature
  bypass, remote/network code execution, vault key or plaintext disclosure.
- **High**: kernel panic or memory corruption reachable from ring 3, sandbox
  escape, PE/ELF loader corruption from a signed or user-supplied image.
- **Medium**: out-of-bounds read / information leak, capability filter gap,
  updater manifest/TLS weakness, filesystem corruption on untrusted images.
- **Low**: missing argument validation with only graceful rejection, logging or
  hardening gaps with no proven impact.

## Triage flow (target: 7 days)

1. **Receipt**: the maintainer drafts a GitHub security advisory. Reply to the
   reporter within 3 business days to confirm receipt.
2. **Reproduce**: check out `main` into the local checkout (Windows: `D:\rust os\rust-os`,
   gnu cargo toolchain) and reproduce with QEMU locally:
   - kernel self-tests: `python scripts/build_iso.py`, then
     `python scripts/smoke_test.py --mode uefi --skip-build` and `--mode bios --skip-build`;
   - syscall fuzz finding: replay with `--fuzz-seed <seed>` (the seed is in the
     `SMOKE: fuzz PASS ... seed=N` line) or `/bin/sysfuzz <seed> <iterations>`;
   - ring-3 payload: use `/bin/sandbox -c <caps> ...` to check capability
     boundaries and capture the serial log `build/smoke-serial.log`.
3. **Classify**: assign one `severity:*` label and open a private advisory
   linked tracking issue (labels `security`, `needs-triage` -> severity).
   Record affected commits/versions and the attack surface.
4. **Owner**: the maintainer either fixes it directly, or dispatches a crew
   thread with the advisory link, reproducer, and required tests. Do not open a
   public PR that discloses details before the advisory is published: keep the
   fix in a private branch/fork or land a minimal non-descriptive commit.

## Fix flow (fix -> test -> changelog)

1. **Fix** the root cause on a branch from `main` (no release-version bump in
   the fix commit unless the maintainer asks for a release).
2. **Regression test**: every security fix must add or extend an automated
   check:
   - kernel: a `SMOKE:` self-test in `src/selftest/` (or extend an existing one)
     that fails before the fix and passes after;
   - fuzz-found bug: a deterministic seed in the smoke/self-test path or a
     boundary case in `src/selftest/fuzz.rs` / `userland/src/bin/sysfuzz.rs`;
   - userland/tool bug: a `/bin/sh -c` check in the relevant self-test.
3. **Verify locally** (CI is advisory; never wait on GitHub Actions):
   - `cd "D:\rust os\rust-os"` with the gnu cargo toolchain
     (`cargo +stable-x86_64-pc-windows-gnu build --release`);
   - `python scripts/build_iso.py`;
   - `python scripts/smoke_test.py --mode uefi --skip-build` and
     `python scripts/smoke_test.py --mode bios --skip-build`, both ending in
     `SMOKE: DONE pass=N fail=0` including `SMOKE: fuzz PASS iterations=... seed=...`;
   - if the result is security-relevant, re-run the reproducer seed and confirm
     the old failure now returns a sane error (`u64::MAX`, `ERR_CAP_DENIED`, ...).
4. **Changelog**: add an entry under the next (`Unreleased`) section in
   `CHANGELOG.md` with a `### Security` heading: short description, affected
   component, advisory reference, and credit (unless anonymous). Keep exploit
   details out until disclosure.
5. **Review and merge**: reviewer confirms the diff is minimal, the regression
   test fails without the fix, and UEFI + BIOS smoke runs are green. Merge to
   `main` (fast-forward or merge commit; no force pushes).

## Backport flow

- Supported lines: `main` plus the latest tagged release if the maintainer
  decides it is affected and users need an update.
- For a published tag, cherry-pick the fix onto a `security/<tag>` branch,
  build with `python scripts/build_iso.py`, and run the UEFI + BIOS smoke tests
  before tagging a patch release. Only the maintainer cuts releases and updates
  `releases/latest.json` / tags; a security fix alone does not bump versions.
- If a release line cannot be patched, state that in the advisory and mark the
  affected versions as unsupported.

## Disclosure and advisory

1. Publish the GitHub security advisory with: affected versions, fixed version
   or commit, severity, impact, workaround/mitigation, and credit.
2. Update the tracking issue to `fixed-on-main` (and close after release), and
   announce the advisory in the release notes.
3. Default embargo: 90 days from acknowledgement, or earlier once a fixed build
   is available and the maintainer agrees with the reporter.

## Continuous fuzzing

- Every push/PR smoke run receives a fresh random fuzz seed
  (`--fuzz-seed` / `smoke_seed=` on the kernel cmdline) and must report
  `SMOKE: fuzz PASS iterations=N seed=S ...`. The seed is printed in the smoke
  summary and stored in the uploaded smoke logs, so a failure can be replayed
  locally with `--fuzz-seed S`.
- The kernel-side fuzzer drives the syscall dispatcher directly (capability-gated
  syscalls must return `ERR_CAP_DENIED`, unknown numbers `ENOSYS`, and no frame
  leaks); `/bin/sysfuzz` performs raw ring-3 syscalls from a child task so a bug
  only kills the child and the parent reports `SMOKE: fuzz FAIL ...`.
- If a fuzz failure is found: triage it like any report (severity by impact),
  keep the failing seed as a permanent regression seed in the self-test, and
  follow the fix/test/changelog flow above.
