# Wildcard arm with a correctly applied 300 s syscheck frequency (~12 min),
# then the readiness-marker regression check, then manager alert collection.
$env:WSL_UTF8 = 1
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh'
foreach ($n in 'autofim-mgr','autofim-agent') { Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 5
foreach ($step in 'wildcard300','healthcheck') {
    Write-Output ("[{0}] {1} ..." -f (Get-Date -Format HH:mm:ss), $step)
    wsl -d autofim-agent -u root -- bash "$d/wsl_campaign_agent.sh" $step 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -and $_ -notmatch 'NativeCommandError|CategoryInfo|At line|^\+' } | Select-Object -Last 8
    Write-Output ("[{0}] {1} exit={2}" -f (Get-Date -Format HH:mm:ss), $step, $LASTEXITCODE)
}
wsl -d autofim-mgr -u root -- bash -c "cp /var/ossec/logs/alerts/alerts.json /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/e2e_wsl_wild300/manager_alerts.json"
Write-Output 'WILD DONE'
