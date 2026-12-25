# Release QC Report — v1.0.1

**Release date:** 2026-12-25 (UTC)  
**Artifact:** public-safe successor to the private `network-dev-stack.ps1`  
**Local runtime:** Windows PowerShell 5.1.26100.10248 on Windows 11 family
workstation, non-elevated restricted sandbox, no third-party PowerShell modules  
**Remote runtime:** GitHub Actions `windows-latest`, Windows PowerShell 5.1,
run 2 on code commit `4bad016`  
**Package version:** 1.0.1

## Executive result

The sanitized successor is ready for public release as source and as an
audit-first/plan-first tool.

- **Local restricted sandbox:** 35 checks passed, 0 failed, 1 native-HKCU
  layer skipped because the sandbox denied registry writes.
- **GitHub Actions `windows-latest`:** **65 passed, 0 failed, 0 skipped** in
  the v1.0.1 conformance run. The hosted runner permitted the real HKCU
  registry layer, so native `New-ItemProperty` DWORD writes, read-back,
  idempotence, unrelated-value preservation, and no-overwrite behavior were
  exercised there. Package validation and redaction also passed.
- **Still `[NOT RUN]`:** real HKLM writes, real firewall logging changes,
  enabling HypervisorPlatform, restart/persistence, PowerShell 7. The hosted
  runner's HKCU test key is isolated test data, not a claim of production
  Apply validation.

## Result matrix

| Area | Tag | Result | Evidence / limitation |
|---|---|---|---|
| Private source review | `[PASS]` | All 52 lines mapped; material findings F-01 through F-14 recorded | `docs/01-source-audit.md` |
| Production script syntax | `[PASS]` | 3,492 tokens, 0 parse errors | PowerShell 5.1 parser, local and CI |
| Test fixture syntax | `[PASS]` | 0 parse errors | Parser in self-test |
| Product-boundary checks | `[PASS]` | No legacy 32768 netsh value, no undocumented EnableRouterDiscovery, documented firewall maximum and NetBT path present | Self-test and validator, local + CI |
| Static package/evidence validation | `[PASS]` | Required files, parsers, synthetic JSONL schema, ignore guards | Local validator and CI "Validate package and redaction" step |
| Redaction scan | `[PASS]` | 24 files scanned, zero findings; local QC additionally used temporary private literal patterns with no values printed | Local `check-redaction.ps1`; CI generic scan |
| Audit default — emulator sandbox | `[PASS]` | Exit 0; four seeded registry drifts and one compliant registry control; no `CHANGED`; mock state unchanged | Local child process, unique temporary state |
| Apply `-WhatIf` — emulator sandbox | `[PASS]` | Exit 0; four registry `WHATIF`; no `CHANGED`; state unchanged | Local, no native mutation |
| Apply logic — emulator sandbox | `[PASS]` | Exit 0; four `CHANGED`; all five DWORDs correct; unrelated value preserved; wrong hive absent; prior/read-back evidence | Test-only registry command resolver |
| Idempotence — emulator sandbox | `[PASS]` | Second Apply exit 0; zero `CHANGED`; five compliant registry controls | Local isolated state |
| Native HKCU lifecycle | `[PASS]` | Real DWORD creation/overwrite/read-back, unrelated value preserved, wrong hive absent, second Apply zero changes, sentinel file refused unchanged | GitHub Actions run 2, `windows-latest`, Windows PowerShell 5.1 |
| Native HKCU lifecycle in build sandbox | `[SKIP]` | Local restricted sandbox denied creating the unique HKCU test key | Reported as `[SKIP]`; superseded for this check by hosted CI evidence |
| Live HKLM registry writes | `[NOT RUN]` | Would change real network-stack parameters | Deliberately excluded from both test contexts |
| Live firewall logging change | `[NOT RUN]` | Requires elevation and high impact | Cmdlet documented; read-back logic reviewed; not live-tested |
| Enable HypervisorPlatform | `[NOT RUN]` | Would change optional Windows feature and may require restart | Deliberately excluded; opt-in production path only |
| Post-reboot persistence | `[NOT RUN]` | No reboot or wait for effective post-restart state | No claim of post-reboot active state |
| PowerShell 7 | `[NOT RUN]` | Validated under Windows PowerShell 5.1 only | Stated in README and contract |
| Remote GitHub Actions result | `[PASS]` | Workflow `evidence-first-ci` run 2, code commit `4bad016`, conclusion success; both test and validation steps success | <https://github.com/amnesiacpy/win11-network-dev-stack/actions/runs/51827581445> |

## Commands executed

Local restricted sandbox, from repository root in a non-elevated Windows
PowerShell 5.1 child process:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-NetworkDevStack.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\validate-package.ps1
```

Local summary:

```text
SELFTEST passed=35 failed=0 skipped=1
[PASS] Redaction: filesScanned=24 findings=0 (private literal patterns loaded: 2)
PACKAGE VALIDATION PASSED
```

The local native skip was an access-denied error on the unique
`HKCU\Software\NetworkDevStackSelfTest-<random>` key. The harness removes its
temporary files/key in `finally`; no runtime evidence is written into the
repository.

GitHub Actions run 2 (`windows-latest`) executed the same self-test and
validator from the committed tree. The observed CI logs ended:

```text
SELFTEST passed=65 failed=0 skipped=0
[PASS] Redaction: filesScanned=24 findings=0 (no private pattern file loaded; generic detectors only)
PACKAGE VALIDATION PASSED
```

Both workflow steps, "Parse and sandbox-test" and "Validate package and
redaction", concluded success. Node.js 20 deprecation notices for
`actions/checkout@v4` were warnings only; they did not affect the test.

## CI-discovered test defect corrected in v1.0.1

The first hosted run on v1.0.0 (`a93ba3b`) reported **63 passed, 2 failed**.
The two failures were the emulator and native assertions "Audit detects four
seeded drifts — observed=7". Root cause: the test counted **all** outcomes
named `DRIFT`, while an elevated hosted runner could read the real firewall
logging state and correctly emitted three additional `firewall.drift` rows.
Four seeded registry drifts + three real firewall profile drifts = seven. The
production audit was truthful; the assertion was too broad.

Version 1.0.1 scopes those assertions to `registry.drift` and
`registry.compliant` events. No production control, write path, value, CLI
contract, or evidence schema changed. Local tests stayed 35 passed / 0 failed
/ 1 skip; the rerun on `4bad016` produced 65 passed / 0 failed / 0 skipped.
This is also recorded in `CHANGELOG.md`.

## Redaction verification

The generic detector reports zero findings across 24 text files. Release QC
also supplied a temporary external literal-pattern file (not committed) for
the local account and host identifiers and scanned every tracked text artifact
with zero findings. No actual identifier is reproduced in this report. The
hosted generic scan independently reported 24 files and zero findings without
a private pattern file. API tokens, private keys, browser data, vault files,
and unrelated desktop files were neither read nor committed.

## Defects corrected or excluded in the product

1. **F-01:** removed hard-coded local profile path.
2. **F-04:** corrected firewall max size to documented 32,767 KB.
3. **F-05:** moved NoNameReleaseOnDemand to documented NetBT key.
4. **F-06:** omitted undocumented EnableRouterDiscovery instead of inventing
   support for it.
5. **F-07:** HypervisorPlatform is explicit opt-in, no automatic restart.
6. **F-08:** removed hard-coded claims about local WSL/WSLg/Dev Mode state.
7. **F-02/F-09/F-10:** failures now become `ERROR` and exit 1; registry
   changes are verified by read-back; prior state is logged.
8. **Test hardening v1.0.1:** count structured registry events rather than
   global same-named outcomes that can include real firewall drift.

## Residual limitations and operator action

- Hosted CI exercised real native HKCU registry cmdlets in an isolated test
  key. It did not write real HKLM, alter the real firewall, enable
  HypervisorPlatform, reboot, or test post-reboot persistence.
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
run local validation again, and record a new dated QC result or superseding
report. Documentation-only commits after `4bad016` do not change the tested
code/tests; check the repository Actions tab for their workflow conclusion.
Do not silently reuse these counts for a different artifact.
