# X2: detection coverage under reconfiguration (plant-before-coverage + restart window). ~45 min.
$env:WSL_UTF8 = 1
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh'
function Step($name, $distro, $script, $arg) {
  Write-Output ("[{0}] {1} ..." -f (Get-Date -Format HH:mm:ss), $name)
  wsl -d $distro -u root -- bash "$d/$script" @arg 2>&1 | ForEach-Object { "$_" } |
    Where-Object { $_ -and $_ -notmatch 'NativeCommandError|CategoryInfo|At line|^\+' } | Select-Object -Last 5
  $rc = $LASTEXITCODE
  Write-Output ("[{0}] {1} exit={2}" -f (Get-Date -Format HH:mm:ss), $name, $rc)
  if ($rc -ne 0) { Write-Output "ABORT: step '$name' failed; no further measurements"; exit 2 }
}
foreach ($n in 'autofim-mgr','autofim-agent') { Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 5
Step 'prep user'        'autofim-agent' 'x_campaign_agent.sh' @('prep')
Step 'mgr bridge rules' 'autofim-mgr'   'x_mgr.sh'            @('rules')
Step 'static F=43200'   'autofim-agent' 'x_campaign_agent.sh' @('static','43200')
Step 'A1 recursive'     'autofim-agent' 'x_campaign_agent.sh' @('a1','recursive')
Step 'A1 wildcard'      'autofim-agent' 'x_campaign_agent.sh' @('a1','wildcard')
Step 'A1 explicit list' 'autofim-agent' 'x_campaign_agent.sh' @('a1','explicit')
Step 'AutoFIM up'       'autofim-agent' 'x_campaign_agent.sh' @('autofim_up')
Step 'A1 autofim+bridge' 'autofim-agent' 'x_campaign_agent.sh' @('a1','autofim')
Step 'A2 restart window' 'autofim-agent' 'x_campaign_agent.sh' @('a2','a2')
Step 'collect agent'    'autofim-agent' 'x_campaign_agent.sh' @('collect')
Step 'collect manager'  'autofim-mgr'   'x_mgr.sh'            @('collect')
Write-Output 'X2 DONE'
