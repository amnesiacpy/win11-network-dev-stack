# Restore Points, Rollback, and Partial-Failure Recovery

**Important:** Version 1.0 verifies changes but does not implement automatic
rollback. This is deliberate: registry defaults differ by Windows build,
vendor image, and policy, and an automatic “restore” could overwrite a
legitimately managed value or make a partial state worse. Prepare a private
restore point before authorized Apply use.

## 1. Before Apply — private evidence and export

Use an elevated PowerShell and a private directory outside Git. Replace
`<PRIVATE_BACKUP_DIR>` with a protected local path; do not commit exports.

```powershell
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$backup = '<PRIVATE_BACKUP_DIR>'
New-Item -ItemType Directory -Path $backup -Force | Out-Null

# Raw registry export of the two targeted subkeys.
reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' "$backup\tcpip-$stamp.reg" /y
reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' "$backup\netbt-$stamp.reg" /y

# Private firewall logging state.
Get-NetFirewallProfile | Select-Object Name, Enabled, LogBlocked, LogAllowed, LogMaxSizeKilobytes, LogFileName |
  ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$backup\firewall-logging-$stamp.json" -Encoding UTF8

# Read-only feature state.
Get-CimInstance Win32_OptionalFeature -Filter "Name='HypervisorPlatform'" |
  Select-Object Name, InstallState | ConvertTo-Json | Set-Content -LiteralPath "$backup\hypervisor-$stamp.json" -Encoding UTF8
```

The registry exports and JSON files can contain host-identifying information.
Protect them like the system configuration itself. Store them outside any
repository or sync folder you do not control.

## 2. Use the script's own evidence

Run Audit first and apply with a fresh log:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\NetworkDevStack.ps1 `
  -Mode Audit -LogPath '<PRIVATE_BACKUP_DIR>\nds-audit.jsonl'
```

Each `registry.changed` record includes:

- `data.existed`: whether the value existed before this run;
- `data.prior` and `data.priorKind`: previous data and type;
- `data.new`, `data.kind`, `data.expected`: read-back result.

This is an audit trail, not an executable rollback script. Do not publish it.

## 3. Manual registry restoration

For each `registry.changed` row, inspect prior state while elevated:

### Value existed before with kind `DWord`

Restore the recorded prior integer with the correct type:

```powershell
$path = '<RECORDED_REGISTRY_PATH>'   # e.g. the targeted Tcpip or NetBT key
$name = '<RECORDED_VALUE_NAME>'
$prior = <RECORDED_PRIOR_INTEGER>
New-ItemProperty -Path $path -Name $name -Value $prior -PropertyType DWord -Force
```

### Value did not exist before (`existed=false`)

Remove only that value from the targeted key:

```powershell
$path = '<RECORDED_REGISTRY_PATH>'
$name = '<RECORDED_VALUE_NAME>'
Remove-ItemProperty -Path $path -Name $name -ErrorAction Stop
```

Do not delete either parent key. Never restore an entire `.reg` export from a
different Windows build or over a machine with later legitimate changes.
Restart or follow Windows guidance before expecting boot-time network
behavior to revert.

## 4. Firewall logging restoration

Version 1.0 captures prior per-profile `logBlocked` and `logMaxKb` values in a
successful firewall change's `data.prior` when the pre-change read worked.
Restore each profile explicitly. Example pattern:

```powershell
$profileName = '<DOMAIN_OR_PRIVATE_OR_PUBLIC>'
$priorBlocked = <RECORDED_TRUE_OR_FALSE>       # e.g. $false
$priorMaxKb = <RECORDED_PRIOR_INTEGER>        # from private backup or evidence
Set-NetFirewallProfile -Name $profileName -LogBlocked $priorBlocked -LogMaxSizeKilobytes $priorMaxKb
```

If the pre-change snapshot was unavailable, use the private export from
section 1. A `.wfw` policy export plus `netsh advfirewall import` is broader
than logging and can overwrite unrelated firewall policy; do not use a full
import for a logging-only revert without reviewing that consequence.

## 5. Optional feature restoration

If HypervisorPlatform was enabled only for a test and you decide to remove it:

```powershell
Disable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart
```

This is also high impact and may require restart. It can affect virtualization
software that depends on the feature. Version 1.0 does not perform this
disable automatically.

## 6. Partial failure or interrupted run

1. Do not rerun Apply blindly. The failed command may have partially changed
   state, and earlier actions may already have succeeded.
2. Preserve the private JSONL. Inspect the terminal `run.completed` status and
   every `ERROR` row by `event`, `component`, `message`, and `data.errorType`.
3. Re-run **Audit to a new log path** to observe the settled state. A new
   evidence file is required because existing paths are refused.
4. Compare current state with policy and with the private backup.
5. Revert only the specific values/profiles you can establish were changed,
   or complete the authorized change deliberately.
6. Validate network connectivity and the affected virtualization feature in a
   controlled window. This script does not reset networking, flush DNS, or
   restart the machine for you.

## 7. Evidence handling during recovery

- Do not overwrite or edit the original JSONL to “clean it up.” Preserve it
  privately and create a short placeholder-only incident summary separately.
- Do not paste raw error messages containing interface aliases, DNS servers,
  or registry data into public threads.
- If a private backup is synced to removable media or cloud storage, protect
  it with appropriate encryption and access controls. Repository hygiene is
  not a backup strategy.
