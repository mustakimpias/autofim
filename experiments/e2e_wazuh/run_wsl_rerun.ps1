# Bridge-dependent re-run (about 20 minutes): load the corrected bridge rules on
# the manager, then repeat the AutoFIM arm and E5b with fresh directory names.
$env:WSL_UTF8 = 1
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh'
function Step($name, $distro, $script, $arg) {
    Write-Output ("[{0}] {1} ..." -f (Get-Date -Format HH:mm:ss), $name)
    wsl -d $distro -u root -- bash "$d/$script" @arg 2>&1 | ForEach-Object { "$_" } |
        Where-Object { $_ -and $_ -notmatch 'NativeCommandError|CategoryInfo|At line|^\+' } | Select-Object -Last 6
    Write-Output ("[{0}] {1} exit={2}" -f (Get-Date -Format HH:mm:ss), $name, $LASTEXITCODE)
}
foreach ($n in 'autofim-mgr','autofim-agent') { Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 5
Step 'manager: load bridge rules' 'autofim-mgr'   'wsl_campaign_mgr.sh'   @('rules')
Start-Sleep 30
wsl -d autofim-mgr -u root -- /var/ossec/bin/agent_control -l 2>&1 | ForEach-Object { "$_" } | Select-String 'autofim-agent'
Step 'rerun AutoFIM arm + E5b'    'autofim-agent' 'wsl_campaign_agent.sh' @('rerun')
wsl -d autofim-mgr -u root -- bash -c "cp /var/ossec/logs/alerts/alerts.json /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/e2e_wsl_rerun/manager_alerts.json"
Write-Output 'RERUN DONE'
