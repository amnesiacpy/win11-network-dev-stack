# Source Audit — Private `network-dev-stack.ps1` (52 Lines)

**Audit date:** 2026-12-25  
**Source state:** private local PowerShell script, 4,139 bytes, 52 lines  
**Public treatment:** the private file is not republished. This register records
its behavior, defects, and disposition without reproducing local identifiers.

## Method

1. Read the complete source and mapped every executable line or contiguous
   comment/blank line to a finding ID and successor behavior. `[CARRIED]`
2. Parsed the successor with the Windows PowerShell 5.1 language parser.
   `[PASS]`
3. Compared the questionable controls with primary Microsoft documentation.
   `[INFERENCE]` where modern effect is not directly measured.
4. Ran the successor's isolated self-test and validator. `[PASS]` for the
   local sandbox scope only; live privileged mutations remain `[NOT RUN]`.

## Material findings

| ID | Severity | Finding | Disposition |
|---|---|---|---|
| F-01 | High — privacy / portability | Line 2 hard-coded one local account's desktop path | Removed; `-LogPath`, default current directory, no embedded profile |
| F-02 | Medium — reliability | Line 1 `Continue` allowed failed controls to be followed by later actions and a successful-looking end | `Stop` plus per-control catch; any `ERROR` increment ends with exit 1 |
| F-03 | Medium — evidence / privacy | Fixed plain-text log was overwritten; local-time prefix only; no run ID, schema, outcome, or prior state | `nds.evidence.v1` JSON Lines; UTC; run ID; create-new file; gitignored |
| F-04 | High — correctness | Firewall max log size `32768` exceeds Microsoft's documented `1–32767 KB` range | Uses `Set-NetFirewallProfile -LogMaxSizeKilobytes 32767`; read-back checks every profile |
| F-05 | High — correctness | `NoNameReleaseOnDemand` was written under `Tcpip\Parameters`; Microsoft documents `NetBT\Parameters` | Separate NetBT target path and data-driven policy |
| F-06 | Medium — unsupported claim | `EnableRouterDiscovery` was written but not found in the reviewed Microsoft references | Not carried; marked `[UNVERIFIED]`, not misrepresented as a valid control |
| F-07 | High — consent / blast radius | `HypervisorPlatform` was enabled on every run without a dry run or opt-in | `-EnableHypervisorPlatform` opt-in; Apply only; `ShouldProcess`; no restart |
| F-08 | Medium — truthfulness | Line 49 asserted Dev Mode, WSL2, WSLg, `.wslconfig`, NAT, DNS tunneling, and firewall state as a hard-coded string | Removed; only observed values are logged, and unavailable probes say so |
| F-09 | Medium — recovery | Registry errors were logged then ignored; no prior values recorded for reversal | Prior/existence/kind captured in evidence; `FAILED` exits non-zero; private restore point required |
| F-10 | Medium — verification | `netsh` exit codes were logged but not enforced; settings were not read back | Native cmdlet with terminating errors; post-change state compared to policy |
| F-11 | Medium — privilege | No elevation preflight or distinction between audit unavailability and failed apply | Elevation check for Apply; Audit `UNAVAILABLE` is a warning, Apply `FAILED` is an error |
| F-12 | Low — idempotence | Values were rewritten unconditionally; no compliant/already-equal state | Compliant values are reported and skipped; second Apply emits no `CHANGED` |
| F-13 | Low — observability | Raw `Format-List`/`Format-Table` strings replaced whitespace and were logged as prose | Structured observations with stable field names |
| F-14 | Medium — privacy | Log listed DNS servers, interface aliases, WARP status, and network profile names with no handling warning | Still intentionally observed for diagnostics, now JSONL, gitignored, explicitly private |

## Line-by-line register

Blank lines and decorative headers are included so the original 52-line
mapping is complete. “Successor” refers to `src/NetworkDevStack.ps1`.

| Line | Original behavior | Assessment | Disposition in v1.0 |
|---:|---|---|---|
| 1 | Set `$ErrorActionPreference = 'Continue'` | F-02: masks failures | `Stop`; controlled per-control catch records `FAILED` |
| 2 | Assigned a literal local desktop path | F-01: personal path and non-portable | Removed; no profile path is embedded |
| 3 | Joined desktop path with fixed log filename | F-01/F-03 | Caller `-LogPath`; UTC default name in current directory |
| 4 | Function `L` timestamped text, appended, wrote output | F-03: plain text, local time, no schema; logging failure could disrupt | Replaced by `Write-Evidence`; UTC, run ID, JSONL, auto-flush |
| 5 | `Set-Content` overwrote the fixed log with a dated banner | F-03: destroys prior evidence, non-atomic race | `FileMode.CreateNew`; refuses existing paths |
| 6 | Opened outer `try` after file I/O | Errors in lines 1–5 escaped the catch | Outer `try` covers path resolution and log creation |
| 7 | Comment: TCP/IP registry section | Documentation only | Replaced by data-driven `$script:TcpPolicy` |
| 8 | Hard-coded TCP/IP `Parameters` registry path | Correct documented target for four controls | Same default in `-TcpParametersPath` |
| 9 | Ordered list began | Maintainability: values, names, and actions coupled | Policy entries carry name, value, rationale |
| 10 | `DisableIPSourceRouting = 2` | Supported by Microsoft MSS guidance (highest protection) | Carried as DWORD 2 in `$script:TcpPolicy` |
| 11 | `EnableICMPRedirect = 0` | Supported by Microsoft MSS guidance | Carried as DWORD 0 |
| 12 | `EnableDeadGWDetect = 0` | Supported by Microsoft MSS guidance | Carried as DWORD 0 |
| 13 | `EnableRouterDiscovery = 0` | F-06: value not established in reviewed Microsoft sources | Omitted; unverified provenance recorded here |
| 14 | `PerformRouterDiscovery = 0` | Supported by Microsoft MSS guidance | Carried as DWORD 0 |
| 15 | `NoNameReleaseOnDemand = 1` inside TCP/IP list | F-05: wrong subkey per Microsoft documentation; default is often already 1 | Moved to `$script:NetBtPolicy` under NetBT path |
| 16 | Closed ordered hashtable | Syntax only | Replaced by two policy arrays |
| 17 | `foreach` over keys | Correct iteration intent | `Invoke-RegistryPolicy` loops typed entries |
| 18 | `Set-ItemProperty -Type DWord -Force`; log SET; catch log FAILED | F-09/F-12: no pre-state, no read-back; failure did not fail run; catch inside loop | `ShouldProcess`; `New-ItemProperty`; immediate read-back and type/value check; errors become `ERROR`/`FAILED` |
| 19 | Caught per-value error and logged message | F-02: error only logged; continued to completion | Catch records structured failure; final exit 1 |
| 20 | `Get-ItemProperty` piped through `Format-List`, whitespace-collapsed into log | F-13: human formatting as evidence, no per-value comparison | Removed; per-control read-back is the evidence |
| 21 | Blank line | None | Not applicable |
| 22 | Logged firewall logging-size header | Comment-like prose | Replaced by `firewall.*` events |
| 23 | `netsh advfirewall set allprofiles logging maxfilesize 32768` | F-04: documented maximum is 32767 KB | `Set-NetFirewallProfile -All -LogMaxSizeKilobytes 32767` |
| 24 | Logged netsh maxfilesize exit code and collapsed output | F-10: only logged; stdout not reliable structured evidence | Terminating cmdlet error plus verified state; raw output not logged |
| 25 | `netsh ... logging droppedconnections enable` | Action intended, but no ShouldProcess, dry run, or read-back | Same policy intent via `-LogBlocked True` on all profiles |
| 26 | Logged droppedconnections exit code only | F-10 | Read-back requires `logBlocked=True` on every profile |
| 27 | Formatted firewall profiles with `Format-Table`, whitespace-collapsed to log | F-13: display text, not stable fields | Structured `firewall.observed` rows per profile |
| 28 | Blank line | None | Not applicable |
| 29 | Logged DNS/LLMNR/WARP header | Prose | Replaced by individual `environment.*` events |
| 30 | Enumerated IPv4 DNS servers and logged alias plus addresses | Useful diagnostics; host metadata (F-14) | `environment.dns` structured rows; runtime log explicitly private |
| 31 | Read LLMNR policy `EnableMulticast` and logged it | Read-only, safe observation | `environment.llmnr`; absence is reported as not configured/readable |
| 32 | Read `CloudflareWARP` service into `$wsvc` | Read-only observation, optional product | `Get-Service -ErrorAction SilentlyContinue`; structured status or not installed |
| 33 | If service existed, logged status/start type | Safe presence-aware diagnostic | `environment.warp` carries `status` and `startType` |
| 34 | Enumerated network connection profiles, logged alias/category | Host metadata (F-14) | `environment.network_profile`; unavailable is `UNAVAILABLE` |
| 35 | Blank line | None | Not applicable |
| 36 | Logged Dev Mode / virtualization "before" header | Prose | Replaced by `environment.devmode` and `feature.observed` |
| 37 | Read Developer Mode `AllowDevelopmentWithoutDevLicense` and logged it | Read-only; missing value logged blank | Structured observation with explicit read-failure handling |
| 38 | `Get-CimInstance Win32_OptionalFeature` filtered to three feature names | Read-only inventory intent | `Get-OptionalFeatureRows` uses same class and names |
| 39 | Logged each feature's name and state before | Useful evidence | `feature.observed` carries feature and numeric `installState` |
| 40 | Blank line | None | Not applicable |
| 41 | Logged HypervisorPlatform enable section | Prose | Replaced by opt-in `Invoke-OptionalFeaturePolicy` |
| 42 | Opened `try` and called `Enable-WindowsOptionalFeature` | F-07: enabled automatically without consent | Entire action requires `-EnableHypervisorPlatform`, Apply, elevation preflight, `ShouldProcess` |
| 43 | `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart` | Same repair mechanism retained, but high impact and potentially reboot-requiring | Same documented cmdlet/arguments; opt-in and error-terminating |
| 44 | Logged `RestartNeeded` | Good signal | Evidence records `restartNeeded`, prior and post state; no restart is performed |
| 45 | Caught enable failure and logged message | F-02: continued and ended as if successful | Structured `ERROR`/`FAILED`; final exit 1 |
| 46 | Enumerated optional features again after enable | Useful before/after intent | Post-change state queried for HypervisorPlatform; no unsupported certainty that it is active before reboot |
| 47 | Logged each feature state after | Useful evidence | `feature.enable_submitted` carries `priorState`, `restartNeeded`, `postState` |
| 48 | Counted children of CBS `RebootPending`, logged count | Read-only heuristic; not a full pending-reboot determination | `environment.reboot_pending` records `keyPresent` and `childCount`; documented as one signal |
| 49 | Logged hard-coded claims about Dev Mode, WSL2 Ubuntu, WSLg, `.wslconfig`, NAT, DNS tunneling, firewall | F-08: not derived from observations; could be stale or false; fingerprints local setup | Removed entirely; no such claim is carried |
| 50 | Logged that registry/hypervisor changes need reboot and no reset was performed | Operational note with some truth, but unconditional and prose-only | Restart guidance moved to documentation; enable event reports actual `RestartNeeded`; script never resets network/DNS |
| 51 | Logged `DONE.` even after per-control caught failures | F-02: misleading terminal status | `run.completed` records `status` (`COMPLETED` or `FAILED`) and error count; exit reflects failures |
| 52 | Outer catch logged `ERROR: message` only | F-02: errors did not produce non-zero process exit | Outer catch emits `run.fatal`; error counter controls non-zero exit |

## Defects deliberately not “fixed” by invention

- The original `EnableRouterDiscovery` value is not replaced with a guessed
  alternative beyond retaining documented `PerformRouterDiscovery`.
- The script does not invent a “secure default” for values outside its scope.
- The original line 49 environment description is not evidence. The successor
  logs only what a probe returned, and marks inaccessible probes
  `UNAVAILABLE`.
- Audit does not claim an effective GPO-computed baseline. It reports local
  registry/logging observations; Group Policy can override or repolicy them.

## Evidence boundary

This audit establishes source-level defects and the correctness of the
successor's control flow in the tested sandbox. It does **not** establish that
the private script was ever executed, that its values were effective on that
host, or that Apply mode was run against the real HKLM/firewall/optional
feature surfaces during release QC.
