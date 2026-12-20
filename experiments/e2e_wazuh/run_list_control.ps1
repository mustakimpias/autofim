# E15: maintained-list control for Q1. Starts the two instances it needs and stops them again.
param([string]$Out = 'list_control', [int]$N = 20, [string]$Order = 'list,autofim,autofim,list', [string]$Prefix = 'r')
$env:WSL_UTF8 = '1'
$root = '/mnt/e/AutoFIM-Research/AutoFIM'; $o = "$root/datasets/raw/$Out"; $win = "E:\AutoFIM-Research\AutoFIM\datasets\raw\$Out"
if (Test-Path $win) { Write-Output "ABORT: $win exists"; exit 2 }
$keep = foreach ($vm in 'autofim-mgr','autofim-agent') { Start-Process -PassThru -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $vm -u root -- sleep infinity"; Start-Sleep 20 }
# syscheck starts only once the agent has reached its manager
$ok = $false
foreach ($try in 1..20) {
  $st = wsl -d autofim-agent -u root -- bash -c "systemctl is-active wazuh-agent; grep '^status' /var/ossec/var/run/wazuh-agentd.state"
  if (($st -contains 'active') -and ($st -match "status='connected'")) { $ok = $true; break }
  Start-Sleep 10
}
if (-not $ok) { Write-Output "ABORT: agent not connected: $st"; $keep | ForEach-Object { Stop-Process -Id $_.Id -ErrorAction SilentlyContinue }; wsl -t autofim-agent | Out-Null; wsl -t autofim-mgr | Out-Null; exit 3 }
New-Item -ItemType Directory $win | Out-Null
$load = Start-Job -ArgumentList "$win\host_load.csv" { param($f) 't,cpu' | Out-File $f -Encoding ascii; while ($true) { "$([DateTimeOffset]::Now.ToUnixTimeSeconds()),$((Get-CimInstance Win32_Processor).LoadPercentage)" | Out-File $f -Append -Encoding ascii; Start-Sleep 15 } }
$sums = 'md5sum /var/ossec/etc/ossec.conf /etc/autofim/policy.json /opt/autofim/autofim/*.py; systemctl is-active wazuh-agent autofim'
wsl -d autofim-agent -u root -- bash -c $sums | Out-File "$win\state_before.txt" -Encoding ascii
$off = [int64](wsl -d autofim-mgr -u root -- stat -c %s /var/ossec/logs/alerts/alerts.json)
$day = (wsl -d autofim-mgr -u root -- date +%F)
wsl -d autofim-agent -u root -- bash -c "cd $root/experiments/e2e_wazuh && PYTHONDONTWRITEBYTECODE=1 python3 list_control.py --code $root/evaluated_code/2026-12-15/autofim --out $o --n $N --order $Order --prefix $Prefix"
Write-Output "agent exit=$LASTEXITCODE"
Start-Sleep 15
if ((wsl -d autofim-mgr -u root -- date +%F) -ne $day) { Write-Output 'WARNING: the manager log rotated at midnight; copy the archive too' }
wsl -d autofim-mgr -u root -- bash -c "tail -c +$($off + 1) /var/ossec/logs/alerts/alerts.json | grep -F '/lab/ctl' > $o/manager_alerts.json; wc -l $o/manager_alerts.json"
wsl -d autofim-agent -u root -- bash -c $sums | Out-File "$win\state_after.txt" -Encoding ascii
if (Compare-Object (Get-Content "$win\state_before.txt") (Get-Content "$win\state_after.txt")) { Write-Output 'WARNING: agent state differs from before' } else { Write-Output 'agent state restored' }
Stop-Job $load; Remove-Job $load
$keep | ForEach-Object { Stop-Process -Id $_.Id -ErrorAction SilentlyContinue }
wsl -t autofim-agent | Out-Null; wsl -t autofim-mgr | Out-Null
Write-Output 'E15 DONE'
