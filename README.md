# Windows 11 Network & Dev-Stack Hardening — v1.0.1 Evidence-First Field Package

**Status:** Public-safe release-QC edition — 25 December 2026  
**Subject:** private 52-line `network-dev-stack.ps1` baseline  
**Package version:** v1.0.1  
**Author / maintainer:** [@amnesiacpy](https://github.com/amnesiacpy)  
**Release QC:** [35 local sandbox checks passed; 65/65 remote Windows CI checks passed; live privileged changes not run](QC-REPORT.md)

> **Audit by default. Change only when asked. Verify every write by reading it back.**

## What this repository is

This is the sanitized, evidence-first successor to a private Windows network
and development-VM hardening script. It turns a flat sequence of privileged
commands into a reviewable control plane:

- **five documented registry DWORD controls** across `Tcpip\Parameters` and
  `NetBT\Parameters`, with data-driven values and per-control error handling;
- **Windows Firewall dropped-connection logging** with the documented
  `32,767 KB` maximum, verified on every profile after Apply;
- **opt-in `HypervisorPlatform` enablement**, never automatic, never followed
  by a restart;
- **read-only environment observations** for Developer Mode, IPv4 DNS, LLMNR
  policy, Cloudflare WARP service state, network categories, and CBS
  pending-reboot state;
- **machine-readable `nds.evidence.v1` JSON Lines**, with UTC timestamps, run
  ID, level, event, component, outcome, message, and structured data;
- **an isolated conformance test and release validator** so claims can be
  reproduced instead of asserted.

It does **not** contain the private source file's local path, any runtime
evidence, machine inventory, registry export, credential, or personal
identifier. It is not a complete Windows security baseline and does not claim
to make a device anonymous or compliant with any external benchmark.

## Why this is not a one-line repackaging

The source audit found four material issues that a cosmetic redaction would
have preserved. They are documented line by line in
[the source audit](docs/01-source-audit.md) and summarized here:

| ID | Finding in the private baseline | Correction in v1.0 |
|---|---|---|
| F-01 | A literal local profile path tied the script to one machine's desktop | Caller-selected `-LogPath`; default is a new UTC-stamped file in the current directory |
| F-04 | Firewall log maximum was `32768 KB`; Microsoft documents `1–32767 KB` | `Set-NetFirewallProfile -LogMaxSizeKilobytes 32767` with read-back |
| F-05 | `NoNameReleaseOnDemand` was written under `Tcpip\Parameters`; Microsoft documents `NetBT\Parameters` | NetBT policy has its own target path |
| F-06 | `EnableRouterDiscovery` was written but is not documented in the reviewed Microsoft references | Not carried; recorded as `[UNVERIFIED]`, not silently invented |

Two further safety corrections are structural: the source had no dry run,
enabled `HypervisorPlatform` automatically, and asserted WSL/Hypervisor/Dev
Mode inventory in a hard-coded log string. Version 1.0 adds `-WhatIf`, makes
feature enablement opt-in, and observes those states instead of claiming them.

## Non-negotiable operating rules

1. **No real identifiers belong in Git.** Public artifacts use placeholders.
   Runtime evidence can contain host metadata: keep it gitignored and private.
2. **Evidence tags are mandatory.** Use `[PASS]`, `[NOT RUN]`, `[SKIP]`,
   `[UNVERIFIED]`, `[STALE]`, `[INFERENCE]`, and `[CARRIED]` as defined in
   [the evidence convention](docs/06-evidence-tagging.md). Emulator results
   are never called live Windows results.
3. **Audit before Apply.** Read the generated JSONL, review drift, export a
   private restore point, then run only in an authorized change window.
4. **Apply requires elevation.** Without it, the script records a
   `preflight.elevation` failure and makes no changes. Audit is read-mostly
   and reports unavailable probes as `UNAVAILABLE` rather than fabricating
   observations.
5. **No silent overwrite.** The evidence destination is opened with
   `FileMode.CreateNew`; an existing file causes a non-zero exit.
6. **No automatic reboot or network reset.** A restart is reported when the
   optional feature requests it.

## Requirements

- Windows 11 for the intended target; the commands are Windows PowerShell
  5.1-compatible.
- Windows PowerShell 5.1 (`powershell.exe`) on the validated path.
  PowerShell 7 is not claimed as tested in v1.0.
- An elevated session for Apply when any HKLM target, firewall logging, or
  the optional feature is selected. Reading some inventory under Audit may
  still return access denied; that is recorded as `UNAVAILABLE`.
- No third-party PowerShell modules are required to run the production script.

## Quick start

```powershell
git clone https://github.com/amnesiacpy/win11-network-dev-stack.git
cd win11-network-dev-stack

# 1. Read-only baseline. Creates a new private evidence file.
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\NetworkDevStack.ps1 `
  -Mode Audit -LogPath .\evidence\audit.jsonl

# 2. Inspect the evidence. Never commit it.
Get-Content .\evidence\audit.jsonl | ForEach-Object { $_ | ConvertFrom-Json } |
  Format-Table timestamp, component, outcome, message -AutoSize

# 3. Review a plan for the high-impact actions without performing them.
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\NetworkDevStack.ps1 `
  -Mode Apply -WhatIf -LogPath .\evidence\plan.jsonl

# 4. From an elevated PowerShell, after review and a private restore point:
#    firewall logging + five registry controls; HypervisorPlatform stays off.
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\NetworkDevStack.ps1 `
  -Mode Apply -LogPath .\evidence\apply.jsonl

# Optional, explicit opt-in. May require a restart; the script does not restart.
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\NetworkDevStack.ps1 `
  -Mode Apply -EnableHypervisorPlatform -LogPath .\evidence\apply-whvp.jsonl
```

`evidence\` and `*.jsonl` are gitignored. The quick start writes only to the
path you choose. A failed control produces a `FAILED` record and exit code 1.

## CLI at a glance

| Parameter | Default | Meaning |
|---|---|---|
| `-Mode` | `Audit` | `Audit` reads/reports only. `Apply` performs selected writes with `ShouldProcess` and verification. |
| `-LogPath` | `.\network-dev-stack-<UTC>.jsonl` | New evidence file. Parent directories are created. Existing paths are refused. |
| `-EnableHypervisorPlatform` | off | In Apply, explicitly opt in to enabling the optional feature. Audit only reports drift if requested. |
| `-SkipFirewallLogging` | off | Exclude firewall logging from the run. Intended for narrow registry-only changes and isolated tests. |
| `-TcpParametersPath` | HKLM TCP/IP path | Override for an explicitly supported hive or a test adapter. |
| `-NetBtParametersPath` | HKLM NetBT path | Override for an explicitly supported hive or a test adapter. |
| `-WhatIf` | off | Standard PowerShell plan mode. No writes; selected actions appear as `WHATIF` evidence. |
| `-Confirm` | PowerShell preference | Standard confirmation behavior. `ConfirmImpact` is `Medium`. |

Full contract: [CLI and evidence schema](docs/03-cli-and-evidence-contract.md).

## Control summary

| Surface | Control | Intended value | Apply verification |
|---|---|---|---|
| Tcpip | `DisableIPSourceRouting` | DWORD `2` | Read-back: exists, kind `DWord`, value equals `2` |
| Tcpip | `EnableICMPRedirect` | DWORD `0` | Read-back: exists, kind `DWord`, value equals `0` |
| Tcpip | `EnableDeadGWDetect` | DWORD `0` | Read-back: exists, kind `DWord`, value equals `0` |
| Tcpip | `PerformRouterDiscovery` | DWORD `0` | Read-back: exists, kind `DWord`, value equals `0` |
| NetBT | `NoNameReleaseOnDemand` | DWORD `1` | Read-back: exists, kind `DWord`, value equals `1` |
| Firewall | `LogBlocked` / `LogMaxSizeKilobytes` on every profile | `True` / `32767` | `Get-NetFirewallProfile` returns every profile compliant |
| Optional feature | `HypervisorPlatform` | enabled, opt-in only | Enable result and post-state logged; `RestartNeeded` reported, no restart |

Rationale, impact, scope, and references for every row:
[control catalog](docs/02-control-catalog.md).

## Tests and release validation

```powershell
# Isolated self-test: emulator conformance plus best-effort native HKCU layer.
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-NetworkDevStack.ps1

# Offline package, schema, parser, and redaction validation.
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\validate-package.ps1
```

The self-test's always-on layer runs the candidate in a disposable child
PowerShell process against `MockRegistry:\` via a test-only command resolver.
It exercises Audit, `-WhatIf`, Apply, read-back, DWORD typing, preservation of
unrelated data, idempotence, and no-overwrite behavior. A second layer tries a
unique HKCU key with real registry cmdlets. When a sandbox denies registry
writes, that layer prints `[SKIP]`; it is not counted as a pass.

The restricted build sandbox produced **35 passes, 0 failures, 1 skip**
(native HKCU write denied). GitHub Actions `windows-latest` then ran the same
tests under Windows PowerShell 5.1 and produced **65 passes, 0 failures, 0
skips**, including the real HKCU registry lifecycle; package validation and
redaction also passed. Neither context wrote HKLM, changed the real firewall,
enabled the optional feature, or rebooted. Those remain `[NOT RUN]`, not
implied successes. See [QC-REPORT.md](QC-REPORT.md) and the
[publication gate](PUBLICATION_GATE.md).

## Repository map

| Path | Purpose |
|---|---|
| `src/NetworkDevStack.ps1` | Production entry point; Audit default, Apply with `ShouldProcess`, typed evidence |
| `tests/Test-NetworkDevStack.ps1` | Static, emulator-conformance, and best-effort native HKCU checks |
| `tests/fixtures/MockRegistryInvoker.ps1` | Test-only command resolver; never imported by production |
| `scripts/check-redaction.ps1` | Generic identifier/token scan plus optional private literal patterns |
| `scripts/validate-package.ps1` | Required files, parser, product boundaries, example schema, redaction |
| `scripts/redaction-patterns.example.txt` | Placeholder-only local pattern template |
| `examples/audit-session.example.jsonl` | Synthetic evidence only; no real observation |
| `docs/01-source-audit.md` | Line-by-line audit of the private 52-line source |
| `docs/02-control-catalog.md` | Control rationale, impact, verification, references |
| `docs/03-cli-and-evidence-contract.md` | Modes, exit semantics, record schema, outcome vocabulary |
| `docs/04-rollback-and-recovery.md` | Private restore points, manual reversal, partial-failure handling |
| `docs/05-redaction-register.md` | Placeholder-only treatment register |
| `docs/06-evidence-tagging.md` | Evidence tags and truthful release language |
| `docs/07-threat-model-and-limits.md` | Trust boundaries, what this does not protect against |
| `QC-REPORT.md` | What was tested, results, skipped work, residual limitations |
| `PUBLICATION_GATE.md` | Blocking conditions and release checklist |
| `.github/workflows/ci.yml` | Windows PowerShell 5.1 conformance and package validation |

## Relationship to the earlier public packages

This package follows the public-safety discipline of
[win11-opsec-field-manual](https://github.com/amnesiacpy/win11-opsec-field-manual),
[cloudflare-home-opsec-manual](https://github.com/amnesiacpy/cloudflare-home-opsec-manual),
and
[fedora44-dnf-metadata-forensics](https://github.com/amnesiacpy/fedora44-dnf-metadata-forensics):
placeholders only, explicit evidence tags, correction ledgers, and a
publication gate. It is an independent code package, not a replacement for
those manuals.

## License

Documentation: CC BY-SA 4.0. Scripts and tooling: MIT.
See [LICENSE.md](LICENSE.md).
