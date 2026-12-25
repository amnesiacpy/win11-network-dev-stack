# Threat Model, Trust Boundaries, and Limits

## Purpose

Reduce accidental, unreviewed, or unverifiable changes to a small set of
Windows networking and dev-stack settings. The package is an auditable change
tool, not an endpoint security product, anonymity tool, benchmark
certification, or exploit framework.

## Assets and trust boundaries

| Asset | Boundary | Concern |
|---|---|---|
| TCP/IP and NetBT registry configuration | Elevated process → HKLM | Wrong key/value, masked failures, accidental drift without recovery data |
| Firewall logging policy | Elevated process → WMI/NetSecurity | Invalid size, partial per-profile state, false success |
| HypervisorPlatform optional feature | Elevated process → servicing stack | Unconsented attack-surface change, restart surprise |
| Runtime evidence | Process → local filesystem → operator | Leakage of interface aliases, DNS servers, host inventory, or registry prior state |
| Source repository | Local Git → public GitHub | Hard-coded local path, tokens, runtime logs, real exports, overclaims |

The operator is trusted to select a safe target, provide elevation only when
authorized, protect the evidence directory, and review the plan. The script is
not a security boundary against a malicious administrator or compromised
PowerShell host.

## In-scope failure modes and mitigations

| Failure mode | Mitigation | Residual risk |
|---|---|---|
| Copy-paste mutation without review | Audit default, `-WhatIf`, `ShouldProcess` | Operator can still run Apply without reading output |
| Private source path exposed in a public package | Parameterized path; generic redaction scan; `.gitignore` | Other private details in prose require manual review |
| Error hidden by `Continue` | Per-control catch, `ERROR` count, non-zero exit | Some OS changes apply only after reboot; script cannot test that |
| Invalid firewall size | Documented 32,767 KB maximum plus read-back | Windows build/WMI anomalies not covered by this sandbox |
| Wrong NetBT hive | Separate documented key path and tests | Third-party policy may override or legacy stacks may differ |
| Unsupported value treated as real | Omitted, documented as `[UNVERIFIED]` | Environment-specific undocumented values remain out of scope |
| Silent overwrite/merge of evidence | Atomic create-new file, refusal on existing path, one run per file | Disk-full or abruptly killed process can truncate its own new file |
| Evidence leakage through Git | Gitignore rules, private warning, synthetic example only | `git add -f`, screenshots, issue attachments, sync clients can bypass |
| Unconsented hypervisor enable/restart | Opt-in switch, Apply only, `ShouldProcess`, no automatic reboot | Servicing may prompt or schedule restart outside this script |
| Second Apply overwriting prior state | Compliant values skipped; evidence retains prior for changes | No automatic restore; operator must keep private evidence/export |

## Out of scope

- Guaranteeing effective Group Policy state or resolving GPO/local conflict.
- Network-wide hardening, firewall rule creation, IDS/IPS, EDR, patch
  management, BYOVD/driver attacks, privilege escalation, exploitation, or
  rootkit detection.
- VPN/Tor routing, anonymity, anti-forensics, or evading access controls.
- Benchmark certification (CIS, Microsoft Security Baselines, DISA STIG, or
  any other scheme). References are explanatory, not an audit endorsement.
- Protecting a host whose PowerShell executable, modules, environment, or
  administrator account is already compromised. Execution policy is not a
  security boundary; run trusted, reviewed code with `-NoProfile`.
- Atomic multi-control transactions. Each control is independent. A later
  failure leaves earlier changes in place.
- Data-at-rest protection or backups for private exports and evidence. Those
  are operator responsibilities described in the rollback guide.

## Privilege and least-action guidance

1. Run Audit first, ideally non-elevated, and accept that some probes will be
   `UNAVAILABLE`.
2. Review only the controls you actually need. Use `-SkipFirewallLogging` to
   exclude firewall logging; leave HypervisorPlatform off unless required.
3. Use an authorized elevated change window for Apply. Do not disable
   execution-policy controls machine-wide merely to run the documented
   process-scoped command.
4. Store evidence/private backups with access limited to the operator,
   excluded from Git and public sync.
5. Re-run Audit to a new path after reboot to observe persisted state.

## Claims discipline

The package is **evidence-first**: claims about a run come from its JSONL
outcomes; claims about code come from reproducible tests; claims about
external behavior cite documentation and are labeled `[INFERENCE]` where not
directly measured. The security value is not just the five DWORDs and one
logging policy. It is that the tool is explicit, reviewable, non-destructive
by default, verifiable after writes, and honest about what remains untested.
