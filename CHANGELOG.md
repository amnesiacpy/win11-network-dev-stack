# Changelog

All notable changes are recorded here. Dates are UTC. Versions follow
[Semantic Versioning](https://semver.org/) for the command-line and evidence
contracts.

## [1.0.1] - 2026-12-25

### Fixed

- Test isolation on elevated Windows runners: audit drift/compliance assertions
  now count `registry.drift` and `registry.compliant` events rather than every
  outcome with the same name. On GitHub's elevated `windows-latest` runner the
  audit could also observe real firewall logging drift (three profiles), which
  made a global `DRIFT` count equal seven instead of the four seeded registry
  drifts. Production behavior was correct; the test assertion was too broad.

### Changed

- `run.started.data.version` and the synthetic example now report `1.0.1`.
- No control value, CLI parameter, evidence schema, or Apply behavior changed.

### Verification

- Local sandbox: 35 passed, 0 failed, 1 native-HKCU layer skipped (access
  denied in restricted sandbox).
- GitHub Actions `windows-latest`, Windows PowerShell 5.1: v1.0.0 run observed
  63 passed / 2 failed due only to the overbroad test assertion above; native
  HKCU Apply/read-back/idempotence checks themselves passed.
- v1.0.1 CI rerun on code commit `4bad016`: **65 passed, 0 failed, 0 skipped**;
  "Parse and sandbox-test" and "Validate package and redaction" both succeeded.

## [1.0.0] - 2026-12-25

### Added

- Audit-first successor to the private 52-line `network-dev-stack.ps1`.
- Five documented DWORD controls across `Tcpip\Parameters` and
  `NetBT\Parameters`.
- Optional, explicit `-EnableHypervisorPlatform` opt-in for Apply mode.
- Dropped-connection firewall logging with the documented 32,767 KB maximum.
- JSON Lines `nds.evidence.v1` records with run ID, UTC timestamp, component,
  outcome, message, and structured data.
- Read-back verification for registry and firewall changes.
- No-overwrite evidence-file creation using `FileMode.CreateNew`.
- Isolated self-test with a test-only registry emulator, plus a best-effort
  real HKCU layer that reports `[SKIP]` when a sandbox denies registry writes.
- Static package validator, generic redaction checker, synthetic evidence
  example, and Windows CI workflow.
- Source-line audit, control catalog, CLI/evidence contract, rollback guide,
  redaction register, evidence tagging convention, and release QC report.

### Changed from the private source

- Removed the hard-coded local profile path; logging is caller-selected.
- Replaced `$ErrorActionPreference = 'Continue'` with typed, terminating error
  handling per control and a non-zero exit when any control fails.
- Corrected the firewall log-size off-by-one from 32,768 KB to 32,767 KB.
- Moved `NoNameReleaseOnDemand` to the documented `NetBT\Parameters` hive.
- Did not carry the undocumented `EnableRouterDiscovery` value.
- Made the high-impact optional feature opt-in instead of automatic.
- Removed hard-coded claims about the host's WSL, Hypervisor, and Dev Mode
  inventory; the successor observes and logs evidence instead.

### Verification

- Local sandbox: 35 checks passed, 0 failed, 1 native-HKCU layer skipped due
  sandbox registry-write denial. See `QC-REPORT.md`.
- Live HKLM, firewall, optional-feature enable, reboot, and PowerShell 7
  execution were not run in the build sandbox and are not claimed as passed.
