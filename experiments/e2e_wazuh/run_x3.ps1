# X3: authorization change with negative controls and randomized labels (~30 min).
$env:WSL_UTF8 = 1
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh'
foreach ($n in 'autofim-mgr','autofim-agent') { Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 5
Write-Output ("[{0}] prep" -f (Get-Date -Format HH:mm:ss))
wsl -d autofim-agent -u root -- bash "$d/x_campaign_agent.sh" prep 2>&1 | Select-Object -Last 2
if ($LASTEXITCODE -ne 0) { Write-Output 'ABORT: prep failed'; exit 2 }
wsl -d autofim-agent -u root -- bash -c "systemctl stop autofim 2>/dev/null; echo stopped" 2>&1 | Out-Null
Write-Output ("[{0}] x3 run ..." -f (Get-Date -Format HH:mm:ss))
wsl -d autofim-agent -u root -- bash -c "python3 /opt/autofim-src/experiments/e2e_wazuh/x3_run.py --out /root/x3_out --trials 4 --settle 12" 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 4
$rc = $LASTEXITCODE
Write-Output ("[{0}] x3 exit={1}" -f (Get-Date -Format HH:mm:ss), $rc)
if ($rc -ne 0) { Write-Output 'ABORT: x3 run failed (outputs not copied)'; exit 2 }
Start-Sleep 30
# Literal paths: wsl.exe runs the command through the distro's outer shell, which
# expanded a `$D variable to an empty string (outputs were not copied on 2026-12-17).
wsl -d autofim-agent -u root -- bash -c 'mkdir -p /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/x3_wsl && cp /root/x3_out/* /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/x3_wsl/ && cp /var/ossec/logs/ossec.log /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/x3_wsl/agent_ossec.log' 2>&1 | Out-Null
wsl -d autofim-mgr -u root -- bash -c "cp /var/ossec/logs/alerts/alerts.json /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/x3_wsl/manager_alerts.json" 2>&1 | Out-Null
Write-Output 'X3 DONE'
