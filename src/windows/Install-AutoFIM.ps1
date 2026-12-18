<#
 AutoFIM v2 - Windows installer (run in an elevated PowerShell).
 STATUS: implemented, NOT validated end-to-end against a Wazuh Windows agent in
 this study. Component logic (policy, root selection, transactional config
 update) was exercised on Windows 11/NTFS with a mock agent only.

 Fixes for problems seen with the original v1 PowerShell prototype:
  * code lives in an admin-only directory (no user-writable script run as SYSTEM)
  * the daemon is long-running (one start at boot) instead of a task that
    restarts WazuhSvc every minute
  * ossec.conf is replaced atomically from a temp file in the same directory,
    after a lock is taken, so the agent never reads a half-written file
  * restarts are change-aware, rate-limited (--min-restart-interval) and
    verified via the service status + ossec.log ready marker, with rollback
  * the Windows real-time limit syscheck.max_fd_win_rt (default 256) is
    respected through the policy "budget" field
#>
param(
  [string]$Python = "C:\Program Files\Python312\python.exe",
  [string]$Policy = "$PSScriptRoot\..\..\configs\policy.windows.example.json"
)
$ErrorActionPreference = "Stop"
$dest = "C:\Program Files\AutoFIM"
$state = "C:\ProgramData\AutoFIM"
New-Item -ItemType Directory -Force $dest, $state | Out-Null
Copy-Item -Recurse -Force "$PSScriptRoot\..\autofim" $dest
Copy-Item -Force $Policy "$state\policy.json"
# Admin/SYSTEM-only ACLs
foreach ($p in @($dest, $state)) {
  icacls $p /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
}
& $Python -c "import watchdog" ; if ($LASTEXITCODE -ne 0) { throw "pip install watchdog first" }
$conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
Copy-Item $conf "$state\ossec.conf.pre-autofim.$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
$args = "-I -m autofim run --policy `"$state\policy.json`" --conf `"$conf`" --state `"$state`" " +
        "--agent windows --mode hybrid --debounce 2 --max-delay 10 --min-restart-interval 60 " +
        "--reconcile 300 --auto-insert-markers --bridge-log `"$state\bridge.json`" " +
        "--audit-log `"$state\audit.jsonl`" --metrics `"$state\metrics.jsonl`""
$action = New-ScheduledTaskAction -Execute $Python -Argument $args -WorkingDirectory $dest
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
$env:PYTHONPATH = $dest
Register-ScheduledTask -TaskName "AutoFIM" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
[Environment]::SetEnvironmentVariable("PYTHONPATH", $dest, "Machine")
Start-ScheduledTask -TaskName "AutoFIM"
Write-Host "AutoFIM task registered. Logs: $state\audit.jsonl"
