# Security Policy

## Supported versions

Security fixes are applied to the latest tagged release. Version 1.0.x is the
initial supported line.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository:

<https://github.com/amnesiacpy/win11-network-dev-stack/security/advisories/new>

Do not open a public issue containing a vulnerability detail, a real registry
export, a runtime evidence log, a hostname, a username, an IP address, or any
credential. Include the affected version, the smallest synthetic
reproduction, and the impact you can substantiate. Please allow time for
validation before public disclosure.

## Security scope and operator responsibilities

- **Audit is the default.** Audit mode must not write configuration. It writes
  only the caller-selected evidence file.
- **Apply is privileged and consequential.** It changes TCP/IP and NetBT
  registry settings, Windows Firewall logging, and, only when asked, the
  `HypervisorPlatform` optional feature. Use a tested snapshot or VM first.
- **Evidence is not public-safe by default.** JSONL rows can contain interface
  aliases, DNS server addresses, network categories, service information, and
  registry prior values. Keep evidence private and review before sharing.
- **No anonymity claim.** This is a host-hardening utility. It does not route
  traffic, provide anonymity, or certify a device as compliant with any
  external benchmark.
- **No automatic restart.** A pending reboot can be reported. Network resets,
  DNS cache flushes, and restarts are intentionally outside this script.
- **Not a substitute for change control.** Read `docs/04-rollback-and-recovery.md`
  and export a private restore point before first use in a production image.

## Supply chain

The production script uses only Windows PowerShell built-in cmdlets and the
Windows registry provider. The CI workflow uses the standard
`actions/checkout` action and no third-party runtime actions. Dependencies are
not vendored. Review workflow changes before trusting future runs.
