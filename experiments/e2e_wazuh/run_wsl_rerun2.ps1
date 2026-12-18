# Bridge-dependent re-run (rules already loaded on the manager).
$env:WSL_UTF8 = 1
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh'
foreach ($n in 'autofim-mgr','autofim-agent') { Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 5
Write-Output ("[{0}] rerun ..." -f (Get-Date -Format HH:mm:ss))
wsl -d autofim-agent -u root -- bash "$d/wsl_campaign_agent.sh" rerun 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -and $_ -notmatch 'NativeCommandError|CategoryInfo|At line|^\+' } | Select-Object -Last 6
Write-Output ("[{0}] rerun exit={1}" -f (Get-Date -Format HH:mm:ss), $LASTEXITCODE)
wsl -d autofim-mgr -u root -- bash -c "cp /var/ossec/logs/alerts/alerts.json /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/e2e_wsl_rerun/manager_alerts.json && grep -c 100500 /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/e2e_wsl_rerun/manager_alerts.json"
Write-Output 'RERUN DONE'
