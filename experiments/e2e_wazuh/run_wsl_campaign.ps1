# Runs the whole WSL2 end-to-end campaign from Windows (about 50 minutes).
$env:WSL_UTF8 = 1
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh'
function Step($name, $distro, $script, $arg) {
    Write-Output ("[{0}] {1} ..." -f (Get-Date -Format HH:mm:ss), $name)
    $out = wsl -d $distro -u root -- bash "$d/$script" @arg 2>&1 | ForEach-Object { "$_" }
    $out | Where-Object { $_ -and $_ -notmatch 'NativeCommandError|CategoryInfo|At line|^\+' } | Select-Object -Last 6
    Write-Output ("[{0}] {1} exit={2}" -f (Get-Date -Format HH:mm:ss), $name, $LASTEXITCODE)
}
# keep both instances alive for the whole campaign
foreach ($n in 'autofim-mgr','autofim-agent') { Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 5
Step 'manager: bridge rules'   'autofim-mgr'   'wsl_campaign_mgr.sh'   @('rules')
Step 'agent: refresh sources'  'autofim-agent' 'wsl_agent_setup.sh'    @('all','300')
Start-Sleep 20
Step 'E1 native arms'          'autofim-agent' 'wsl_campaign_agent.sh' @('native')
Step 'E3 latency'              'autofim-agent' 'wsl_campaign_agent.sh' @('e3')
Step 'E5 plain restarts'       'autofim-agent' 'wsl_campaign_agent.sh' @('e5')
Step 'install AutoFIM service' 'autofim-agent' 'wsl_campaign_agent.sh' @('install_autofim')
Step 'E1 AutoFIM arm'          'autofim-agent' 'wsl_campaign_agent.sh' @('autofim')
Step 'E5b AutoFIM restarts'    'autofim-agent' 'wsl_campaign_agent.sh' @('e5b')
Start-Sleep 30
Step 'collect agent'           'autofim-agent' 'wsl_campaign_agent.sh' @('collect')
Step 'collect manager'         'autofim-mgr'   'wsl_campaign_mgr.sh'   @('collect')
Write-Output 'CAMPAIGN DONE'
