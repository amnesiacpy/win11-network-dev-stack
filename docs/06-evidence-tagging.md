# Evidence-Tagging and Release-Language Convention

Words such as “operational,” “verified,” and “working” require a scope. This
project uses the following tags consistently in the README, changelog, QC
report, publication gate, and pull requests.

| Tag | Meaning | Example |
|---|---|---|
| `[PASS]` | A named check ran in a named environment and met its stated assertion | Parser returned 0 errors; 35 emulator-conformance checks passed |
| `[NOT RUN]` | The named high-impact or unavailable check was deliberately not executed | Live HKLM rewrite; enabling HypervisorPlatform; reboot |
| `[SKIP]` | A test/layer exists but the environment prevented it; not counted as passed | Native HKCU layer denied by build sandbox |
| `[UNVERIFIED]` | A claim or value provenance could not be established from reviewed sources | Private source's `EnableRouterDiscovery` value |
| `[STALE]` | Was true for an earlier state/version and must not be reused as current | A pre-fix QC count after code changes |
| `[INFERENCE]` | A reasoned interpretation from documentation or source, not a direct measurement | Expected operational impact on legacy routed networks |
| `[CARRIED]` | Intentionally inherited from the prior private baseline after review, with attribution to that lineage | Original intent to set four TCP/IP values |

## Mapping to test output

- `[PASS][mock] ...` is a real test against a **test-only registry command
  emulator** in a child process. It establishes control flow and evidence
  logic, not native registry driver behavior.
- `[PASS][native-hkcu] ...` is a real registry cmdlet run against a unique
  disposable HKCU key. If the sandbox denies the seed write, the layer prints
  `[SKIP]` and no native claim is made.
- `SELFTEST passed=... failed=... skipped=...` is the machine-readable summary
  of the test process.
- A local run with skipped native writes cannot be reported as “all live
  Apply behavior tested.”

## Forbidden overclaims

Do not write any of these unless the corresponding evidence actually exists:

- “Live Apply was verified on this host” based only on emulator tests.
- “HypervisorPlatform is active after reboot” based only on an enable call.
- “The firewall log size is 32,768 KB” — this is outside documented range.
- “The device is hardened/compliant/anonymous” — the package is a narrow set
  of controls, not a certification or anonymity system.
- “This fixes eBPF/kernel exploitation” or any unrelated security outcome.
- “All tests passed” when a layer printed `[SKIP]`; write the counts instead.

## Versioning statements

For a release, state the package version, date, commit, PowerShell/runtime,
what ran, what was skipped, and what remains unexecuted. When code or tests
change after a QC result, mark the old result `[STALE]`, bump the version
according to impact, and regenerate the report.
