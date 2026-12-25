# CLI and Evidence Contract — `nds.evidence.v1`

**Contract version:** 1.0.0 (schema `nds.evidence.v1`)  
**Implementation:** `src/NetworkDevStack.ps1`  
**Compatibility:** Windows PowerShell 5.1 on Windows 11 is the validated
runtime. PowerShell 7 is not claimed as tested in v1.0.

## Invocation

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\NetworkDevStack.ps1 [parameters]
```

`-NoProfile` avoids inheriting profile functions or output. `-ExecutionPolicy
Bypass` is process-scoped here; execution policy is not a security boundary.
An organization may use a signed copy and its own policy instead.

## Parameters

| Parameter | Type | Default | Contract |
|---|---|---|---|
| `-Mode` | `Audit` or `Apply` | `Audit` | Audit performs no configuration writes. Apply performs selected writes only through `ShouldProcess`, then verifies |
| `-LogPath` | string | `.\network-dev-stack-<UTC yyyyMMddTHHmmssZ>.jsonl` | Resolved by PowerShell provider; parent directories created; existing file refused atomically |
| `-EnableHypervisorPlatform` | switch | false | Opt-in for Apply. With Audit, requests a drift report if the feature is not already enabled; never writes |
| `-SkipFirewallLogging` | switch | false | Omits firewall logging from the run. Does not skip registry or optional feature selection |
| `-TcpParametersPath` | registry provider path | `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` | Four DWORD controls are read/written here |
| `-NetBtParametersPath` | registry provider path | `HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters` | `NoNameReleaseOnDemand` is read/written here |
| `-WhatIf` | common switch | false | Plan only. Apply selects no writes and emits `WHATIF` for actions that would be attempted |
| `-Confirm` | common switch | PowerShell preference | `ConfirmImpact=Medium`. Use `-Confirm:$false` only for an already-authorized non-interactive change window |
| `-Verbose`, `-Debug` | common | off | Do not alter evidence outcomes; avoid sharing verbose transcripts because they may expose host details |

The two path overrides exist for explicitly supported custom layouts and for
the test-only emulator. They are not a sandbox boundary. Passing a real HKLM
path still changes the real registry when elevated; passing a different hive
does not make a high-impact firewall/feature operation harmless.

## Mode and elevation contract

| Mode | Elevation | Behavior |
|---|---|---|
| Audit | optional | Reads as permitted. Inaccessible probes become `WARN`/`UNAVAILABLE`; drift alone does not make exit non-zero |
| Apply `-WhatIf` | not required solely for plan | Emits `WHATIF` for selected writes; performs no configuration writes |
| Apply real | required for HKLM, firewall logging, or HypervisorPlatform | If elevation is absent, records `ERROR`/`FAILED` at `preflight.elevation` and attempts nothing |
| Apply real, test-only HKCU paths, `-SkipFirewallLogging`, no feature | not required by preflight | Permitted for the isolated real-HKCU test layer when the host allows it |

`Test-RequiresElevation` is based on selected targets. With default paths and
firewall logging enabled, Apply always requires elevation. Skipping firewall
and redirecting both hives to a non-HKLM test key is the only non-elevated
Apply path.

## Exit semantics

| Exit | Meaning |
|---:|---|
| `0` | Run reached completion with zero `ERROR` records. Audit drift and audit `UNAVAILABLE` warnings do not by themselves cause exit 1 |
| `1` | At least one `ERROR` record, including elevation preflight failure, failed control, failed read-back, or fatal setup error |
| Other non-zero | PowerShell parameter binding or host failure before the script's contract applies |

An evidence path that already exists is refused before opening. The resulting
run has a failure and non-zero exit; the existing file is not modified. A
failed control does not roll back earlier successful controls in the same
run. Review every row before retrying.

## JSON Lines framing

- UTF-8 without BOM.
- One JSON object per line, compact serialization, terminal newline.
- Written with `StreamWriter.AutoFlush = true` and flushed/disposed in
  `finally`.
- A run has one 32-hex-character `runId`, a single `mode`, and monotonically
  increasing write order (wall-clock UTC timestamps are informational).
- `run.started` is first; `run.completed` is last on normally initialized
  runs. The final record's `data.countsBeforeCompletion` excludes the
  completion row itself.

## Record schema

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Always `nds.evidence.v1` |
| `timestamp` | string | UTC `yyyy-MM-ddTHH:mm:ss.fffZ` |
| `runId` | string | Lowercase 32-hex GUID without hyphens |
| `mode` | string | `Audit` or `Apply` (including a `-WhatIf` run) |
| `level` | string | `INFO`, `WARN`, or `ERROR`; only `ERROR` increments failure count |
| `event` | string | Stable dotted event name such as `registry.changed` |
| `component` | string | `run`, `preflight`, `features`, `environment`, `registry`, or `firewall` |
| `outcome` | string | Controlled vocabulary below |
| `message` | string | Human-readable explanation; never a place to put secrets |
| `data` | object | Event-specific structured fields; `{}` when none |

### Outcomes

| Outcome | Meaning | Counts as failure? |
|---|---|---|
| `STARTED` | Run header | No |
| `OBSERVED` | Read-only observation or mode announcement | No |
| `COMPLIANT` | Target already matches policy | No |
| `DRIFT` | Audit found non-compliance or absence | No |
| `CHANGED` | Apply action accepted by `ShouldProcess` and submitted; registry is read-back verified | No |
| `WHATIF` | Action would be attempted, but plan mode prevented it | No |
| `SKIPPED` | Explicitly excluded, e.g. firewall skipped or optional feature not opted in | No |
| `UNAVAILABLE` | A read-only probe could not run, usually sandbox/elevation/WMI access | No; level is `WARN` |
| `FAILED` | A selected action or prerequisite errored | **Yes**, level `ERROR` |
| `COMPLETED` | Terminal summary row | No |

The final status is `FAILED` if any `ERROR` was emitted; otherwise
`COMPLETED`. The `COMPLETED` outcome on the terminal row is the run-finished
event, not a claim that every control was compliant.

## Event families

| Event prefix | What it establishes |
|---|---|
| `run.*` | Lifecycle, selected mode, final status/error count |
| `preflight.*` | Elevation prerequisite |
| `feature.*` | Optional feature observation, opt-in/skip, compliance, drift, enable result or failure |
| `environment.*` | Read-only host metadata observations |
| `registry.*` | Compliant, drift, changed, what-if, failed; `registry.changed.data` contains prior existence/value/kind and verified new value/kind |
| `firewall.*` | Observed profile rows, compliant, drift, skipped, changed, what-if, unavailable, failed |

Example changed registry data:

```json
{
  "path": "<TCP_PARAMETERS_PATH>",
  "name": "EnableDeadGWDetect",
  "existed": false,
  "prior": null,
  "priorKind": null,
  "new": 0,
  "kind": "DWord",
  "expected": 0
}
```

The synthetic session in
[`examples/audit-session.example.jsonl`](../examples/audit-session.example.jsonl)
is illustrative only. It is not copied from a real host.

## Verification rules

1. Registry: after `New-ItemProperty`, re-open the key and require existence,
   `GetValueKind` equal to `DWord`, and exact numeric equality. Otherwise
   record `FAILED`.
2. Firewall: after `Set-NetFirewallProfile -All`, re-query profiles. Require at
   least one row and every row to have `LogBlocked=True` and
   `LogMaxSizeKilobytes=32767`; otherwise record `FAILED`.
3. Optional feature: record the returned `RestartNeeded` and post-state.
   This is an enable-submitted result, not proof the feature is running after
   reboot.
4. Read-only probes are not upgraded to asserted facts. Their failures remain
   `UNAVAILABLE`.

## Privacy contract for evidence

Evidence is private operational telemetry. It can contain:

- DNS server addresses and interface aliases;
- network profile category names;
- installed-service state and optional-feature inventory;
- registry prior values and standardized error messages.

The repository ignores `*.jsonl` and `evidence/`. Only the synthetic example
is force-included by a narrow `.gitignore` negation. Never attach a real
evidence file to a public issue, discussion, gist, or release. Redact or
summarize privately; placeholders such as `<DNS_SERVER>` and
`<INTERFACE_ALIAS>` are acceptable public substitutes.
