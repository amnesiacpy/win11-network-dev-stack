# Release QC Report — v1.0.0

**Release date:** 2026-12-25 (UTC)  
**Artifact:** public-safe successor to the private `network-dev-stack.ps1`  
**Build runtime:** Windows PowerShell 5.1.26100.10248 on Windows 11 family
workstation, non-elevated sandbox, no third-party PowerShell modules  
**Version:** 1.0.0

## Executive result

The sanitized successor is ready for public release as source and as an
audit-first/plan-first tool. **35 checks passed, 0 failed, and 1 native-HKCU
layer was skipped because the sandbox denied registry writes.** The always-on
conformance layer uses a test-only registry emulator; it proves control flow
and evidence behavior, not the Windows registry driver. No real HKLM,
firewall, HypervisorPlatform, or restart action was performed during release
QC.

## Result matrix

| Area | Tag | Result | Evidence / limitation |
|---|---|---|---|
| Private source review | `[PASS]` | All 52 lines mapped; material findings F-01 through F-14 recorded | `docs/01-source-audit.md` |
| Production script syntax | `[PASS]` | 3,492 tokens, 0 parse errors | PowerShell 5.1 language parser |
| Test fixture syntax | `[PASS]` | 0 parse errors | Parser in self-test |
| Product-boundary checks | `[PASS]` | No legacy 32768 netsh value, no undocumented EnableRouterDiscovery, documented firewall maximum and NetBT path present | Static assertions in self-test/validator |
| Static package/evidence validation | `[PASS]` | Required files, parsers, synthetic JSONL schema, ignore guards | `scripts/validate-package.ps1` |
| Redaction scan | `[PASS]` | Zero generic findings; private literal scan also run with no printed values | `scripts/check-redaction.ps1`; actual count below |
| Audit default — emulator sandbox | `[PASS]` | Exit 0; four seeded drifts and one compliant control detected; no `CHANGED`; mock state unchanged | Child process against unique temporary state |
| Apply `-WhatIf` — emulator sandbox | `[PASS]` | Exit 0; four `WHATIF`; no `CHANGED`; state unchanged | No native mutation |
| Apply logic — emulator sandbox | `[PASS]` | Exit 0; four `CHANGED`; all five DWORDs correct type/value; unrelated value preserved; wrong hive stays absent; evidence records prior/read-back | Test-only command resolver, not live registry |
| Idempotence — emulator sandbox | `[PASS]` | Second Apply exit 0; zero `CHANGED`; five compliant controls | Same isolated state |
| No-overwrite behavior | `[PASS]` | Existing sentinel file produced non-zero exit and remained byte-for-byte unchanged | Both in-memory conformance and native-layer setup |
| Native HKCU Apply/read-back | `[SKIP]` | Sandbox denied creating/writing the unique HKCU test key | Must not be reported as passed; rerun outside restricted sandbox or in CI |
| Live HKLM registry writes | `[NOT RUN]` | Would change real network-stack parameters | Deliberately excluded from build sandbox |
| Live firewall logging change | `[NOT RUN]` | Requires elevation and is high impact | Cmdlet documented; read-back logic reviewed; not live-tested here |
| Enable HypervisorPlatform | `[NOT RUN]` | Would change optional Windows feature and may require restart | Deliberately excluded; opt-in production path only |
| Post-reboot persistence | `[NOT RUN]` | Sandbox did not reboot or wait for persisted effective state | No claim of post-reboot active state |
| PowerShell 7 | `[NOT RUN]` | v1.0 validated under Windows PowerShell 5.1 only | Stated in README and contract |
| Remote GitHub Actions run | `[NOT RUN]` at publication of this report | Workflow added; external runner not executed at release-QC time | Check repository Actions tab for later status |

## Commands executed

From the repository root in a non-elevated Windows PowerShell 5.1 child
process:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-NetworkDevStack.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\validate-package.ps1
```

The self-test printed the detailed `[PASS][static]`, `[PASS][mock]`, and
`[SKIP][native]` lines and ended:

```text
SELFTEST passed=35 failed=0 skipped=1
```

The native skip was an access-denied error on the unique
`HKCU\Software\NetworkDevStackSelfTest-<random>` key. The harness removed its
temporary files/keys in `finally`; no runtime evidence was written into the
repository.

## Redaction verification

The generic detector reports zero findings. Release QC also supplied a
temporary external literal-pattern file (not committed) for the local account
and host identifiers and scanned every tracked text artifact with zero
findings. No actual identifier is reproduced in this report. API tokens,
private keys, browser data, vault files, and unrelated desktop files were
neither read nor staged.

## Defects corrected or excluded

1. **F-01:** removed hard-coded local profile path.
2. **F-04:** corrected firewall max size to documented 32,767 KB.
3. **F-05:** moved NoNameReleaseOnDemand to documented NetBT key.
4. **F-06:** omitted undocumented EnableRouterDiscovery instead of inventing
   support for it.
5. **F-07:** HypervisorPlatform is explicit opt-in, no automatic restart.
6. **F-08:** removed hard-coded claims about local WSL/WSLg/Dev Mode state.
7. **F-02/F-09/F-10:** failures now become `ERROR` and exit 1; registry
   changes are verified by read-back; prior state is logged.

## Residual limitations and operator action

- Run the native layer outside the restricted sandbox, or wait for a remote
  CI run, before describing live registry cmdlet behavior as tested.
- Before production Apply, use a private backup/export, an authorized change
  window, and an elevated PowerShell. Review the generated plan and evidence.
- Execution policy bypass in the documented command is process-scoped and is
  not a security boundary. Use trusted code and `-NoProfile`.
- Firewall logs and JSONL evidence are sensitive metadata; protect and rotate
  them. Audit under non-elevation may legitimately report unavailable probes.
- No automatic rollback, network reset, DNS flush, or reboot is implemented.
- This is narrow hardening evidence, not a complete security certification or
  an anonymity claim.

## Post-publication change rule

If code, tests, schema, or workflow changes, bump the appropriate version,
run the complete local validation again, and append a new dated QC section or
superseding report. Mark this report `[STALE]` for that new artifact; do not
silently reuse its counts.
