# Changelog

All notable changes are recorded here. Dates are UTC. Versions follow
[Semantic Versioning](https://semver.org/) for the command-line and evidence
contracts.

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
