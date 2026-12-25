# Publication Gate

**Decision:** RELEASE APPROVED for the sanitized v1.0.1 code and documentation.
**Date:** 2026-12-25.

This gate applies to the repository as published. It does not authorize
publication of runtime evidence, registry exports, or the private source file.

## Blocking conditions

All of these must remain true for the public repository:

1. No real local account name, machine name, email address, DNS server, IP
   address, Wi-Fi profile, or absolute user-profile path is committed.
2. No generated evidence file is tracked. Only synthetic, reviewed example
   rows under `examples/` may be committed.
3. No private key, token, recovery code, browser profile, WSL image, or vault
   file is committed or moved into the repository directory.
4. Production code does not contain the superseded 32,768 KB firewall value,
   the mislocated NetBT value under `Tcpip\Parameters`, or the undocumented
   `EnableRouterDiscovery` value.
5. The QC report distinguishes `[PASS]` from `[NOT RUN]` and `[SKIP]`.
   Emulator tests are never described as live Windows configuration tests.
6. Any later change to code, workflow, or evidence schema updates its version,
   tests, changelog, and QC record in the same change set.

## Release checklist

| Gate | State | Evidence |
|---|---|---|
| Private identifier redaction | `[PASS]` | `scripts/check-redaction.ps1`, manual path review |
| Source syntax | `[PASS]` | Parser: 0 errors; 3,492 tokens on the original generation |
| Local emulator/conformance sandbox | `[PASS]` | 35 passed, 0 failed, 1 native layer skipped |
| Native HKCU writes | `[PASS]` in hosted CI; `[SKIP]` in local sandbox | GitHub Actions run 2 on `4bad016`: 65 passed, 0 failed, 0 skipped including real registry lifecycle |
| Live HKLM / firewall / feature enable | `[NOT RUN]` | High-impact host mutations excluded from build sandbox |
| Evidence examples parse | `[PASS]` | `scripts/validate-package.ps1` |
| Remote CI | `[PASS]` | `evidence-first-ci` run 2 on `4bad016`: both workflow steps succeeded; generic redaction 24 files / 0 findings |

The sanitized code is approved for publication. Apply-mode production use
needs a separate, authorized change window and operator validation.
