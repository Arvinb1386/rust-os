---
name: Security fix
about: Track remediation of a privately reported vulnerability (no exploit details in public issues)
title: "security: "
labels: security, needs-triage
---

<!--
Do NOT include exploit details, proof-of-concept payloads, or reproduction
steps for an unfixed vulnerability here. Put them in the private GitHub security
advisory and link it below. Public issues are only for remediation tracking and
the changelog entry.
-->

## Advisory

- Private advisory: <!-- link to the GitHub security advisory -->
- Severity: <!-- critical / high / medium / low -->
- Affected component / versions / commits:

## Root cause

<!-- One or two sentences, no exploit details for unfixed issues. -->

## Fix

- Branch / PR:
- Summary of the change:

## Tests

- [ ] Regression test added (SMOKE self-test or `/bin/sysfuzz` seed)
- [ ] Reproducer seed / command recorded:
- [ ] `python scripts/build_iso.py`
- [ ] UEFI smoke: `SMOKE: DONE ... fail=0` (includes `SMOKE: fuzz PASS iterations=... seed=...`)
- [ ] BIOS smoke: `SMOKE: DONE ... fail=0`
- [ ] `CHANGELOG.md` `### Security` entry added

## Backport / disclosure

- [ ] Backport needed (which release line / tag):
- [ ] Advisory published / reporter credited:
