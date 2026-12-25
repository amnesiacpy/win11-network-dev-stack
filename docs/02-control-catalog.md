# Control Catalog

This catalog is the normative description of what Apply may change. Audit
reads the same surfaces but never writes them. References point to Microsoft
documentation reviewed on 2026-12-25. Older MSS guidance is used for the
semantics of legacy DoS-mitigation values; modern GPO names and defaults can
differ by Windows edition and policy.

## TCP/IP registry controls

Default key:
`HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`

| Value name | Type | Policy | Documented meaning | Operational impact to validate |
|---|---|---|---|---|
| `DisableIPSourceRouting` | `REG_DWORD` | `2` | Highest protection: source routing is completely disabled; source-routed packets are dropped | Applications or network paths that depend on IPv4 source routing will fail. This is the intended hardening effect |
| `EnableICMPRedirect` | `REG_DWORD` | `0` | Disables ICMP redirects overriding routes | Legitimate ICMP redirect optimization is ignored. Microsoft's old MSS note discusses RRAS/OSPF auto-system-boundary-router scenarios; validate routed/server roles |
| `EnableDeadGWDetect` | `REG_DWORD` | `0` | Disables automatic dead-gateway detection/failover | Windows will not automatically switch to a backup gateway after connection difficulty |
| `PerformRouterDiscovery` | `REG_DWORD` | `0` | Disables IRDP default-gateway discovery | Hosts relying on IRDP rather than configured/DHCP gateways may lose automatic gateway discovery |

All four are written with `New-ItemProperty -PropertyType DWord -Force`.
Compliance requires that the value exists, its registry kind is `DWord`, and
its integer value equals policy. A value with the right number but wrong type
is drift. After Apply, each value is read again; mismatch raises an error.

### Why these values are in this package

They are the documented subset of the original script's intended TCP/IP
hardening. The package does not claim they are sufficient alone against IP
spoofing, on-path attacks, or denial of service. They supplement, not replace,
segmentation, firewall policy, routing hygiene, patch management, and
endpoint protections.

### Microsoft references

- Additional Registry Entries (Windows Server 2008 / Vista):
  <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd349797(v=ws.10)>
  — `DisableIPSourceRouting` values, `PerformRouterDiscovery` values and
  impact, `NoNameReleaseOnDemand` section and its NetBT location.
- Additional Registry Entries (Windows Server 2003 / Vista):
  <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-vista/cc766102(v=ws.10)>
  — `EnableDeadGWDetect`, `EnableICMPRedirect`, and source-routing semantics.
- ADMX_MSS-legacy policy CSP (lists Windows 11 applicability):
  <https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-mss-legacy>

## NetBT registry control

Default key:
`HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters`

| Value name | Type | Policy | Documented meaning | Scope caveat |
|---|---|---|---|---|
| `NoNameReleaseOnDemand` | `REG_DWORD` | `1` | Ignore NetBIOS name-release requests except from WINS servers | Microsoft's older MSS text calls this “only recommended for servers” and lists enabled as the default. On many clients this is a no-op; legacy WINS/NetBIOS environments must be validated |

The private source placed this value under `Tcpip\Parameters`; Microsoft's
description places it under `NetBT\Parameters`. Version 1.0 follows the
documented location and never writes the value to the wrong Tcpip key. The
test asserts the value is absent from the Tcpip test hive after Apply.

This package does not disable NetBIOS, LLMNR, or mDNS. It only carries the
original script's intended name-release protection at its documented path.

## Windows Firewall logging policy

**Apply action:**

```powershell
Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 32767
```

**Intended effect:** every profile (Domain, Private, Public) logs blocked
connections and permits a maximum log size of 32,767 KB. The script does not
enable `LogAllowed`, change firewall state, modify rules, or change the log
path.

**Why 32,767:** Microsoft documents the acceptable range as `1` through
`32,767 KB` for both `Set-NetFirewallProfile -LogMaxSizeKilobytes` and
`netsh advfirewall ... logging maxfilesize`. The private source used 32,768,
one above the documented maximum. The successor uses the native cmdlet and
verifies all profiles through `Get-NetFirewallProfile`.

**Privacy and disk impact:** firewall logs can record source and destination
addresses and ports, protocol, and timing. They are security telemetry but
also host metadata. Restrict access to the firewall log directory, plan for
rotation/retention, and do not publish log contents. The maximum is a cap,
not a reservation; actual growth depends on traffic and policy.

**Audit limitation:** `Get-NetFirewallProfile` may require elevation or WMI
access. Audit records `firewall.unavailable` as `WARN`/`UNAVAILABLE` and exits
0 when that probe cannot run. Apply records a preflight warning but treats a
failed set or failed read-back as `ERROR`/`FAILED`.

**References:**

- `Set-NetFirewallProfile`:
  <https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile>
- `netsh advfirewall`:
  <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-advfirewall>
- Configure Windows Firewall logging:
  <https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging>

## Opt-in optional feature: HypervisorPlatform

**Action, only with `-Mode Apply -EnableHypervisorPlatform`:**

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart
```

**Purpose:** expose the Windows Hypervisor Platform API for third-party
virtualization stacks that require it. It is not a universal prerequisite for
every development stack and was not automatically re-enabled by the successor.

**Consent and blast radius:** enabling a Windows optional feature changes
operating-system components, can require a restart, and can change the
virtualization/hypervisor attack surface and compatibility with other
hypervisors. The successor requires the explicit switch, Apply mode, an
elevated session, and `ShouldProcess` approval. It never restarts the
computer, enables WSL, installs a distribution, or edits `.wslconfig`.

**Verification limitation:** success of the enable API and resulting
`RestartNeeded`/`InstallState` are logged. Running state after a reboot is not
measured or asserted by this package.

## Read-only observations

These never configure anything:

| Probe | Evidence event | Possible truthful outcomes |
|---|---|---|
| Developer Mode `AllowDevelopmentWithoutDevLicense` | `environment.devmode` | `OBSERVED` with value, or `WARN`/`UNAVAILABLE` |
| IPv4 DNS servers per interface | `environment.dns` | `OBSERVED` rows, or `WARN`/`UNAVAILABLE` |
| LLMNR policy `EnableMulticast` | `environment.llmnr` | `OBSERVED` configured value, or not configured/not readable |
| Cloudflare WARP service | `environment.warp` | `OBSERVED` status/start type, or not installed |
| Network connection profiles | `environment.network_profile` | `OBSERVED` rows, or `WARN`/`UNAVAILABLE` |
| Optional features: HypervisorPlatform, VirtualMachinePlatform, Microsoft-Windows-Subsystem-Linux | `feature.observed` | `OBSERVED` install state rows, or `WARN`/`UNAVAILABLE` |
| CBS `RebootPending` key children | `environment.reboot_pending` | `OBSERVED` key present boolean and child count; not a complete reboot determination |

Runtime observations stay in the private evidence file. They are intentionally
not reproduced in repository documentation or tests.

## Explicitly not carried

| Private-source item | Reason |
|---|---|
| `EnableRouterDiscovery` value under Tcpip\Parameters | No established meaning found in reviewed Microsoft references; marked `[UNVERIFIED]` and omitted rather than promoted |
| Firewall `maxfilesize 32768` | Outside documented valid range |
| Hard-coded Dev Mode/WSL/WSLg/`.wslconfig`/DNS/firewall assertions | Not evidence from the run; removed |
| Fixed local desktop log overwrite | Unsafe evidence handling and private path |
| Automatic HypervisorPlatform enablement | High-impact side effect without explicit opt-in |
