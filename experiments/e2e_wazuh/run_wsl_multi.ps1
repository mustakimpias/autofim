# Multi-agent end-to-end experiment: N = 1, 2, 4, 8 agents run the AutoFIM
# workload simultaneously against one manager (~50 minutes).
$env:WSL_UTF8 = 1
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh'
$repo = 'C:\Users\HP\Documents\AutoFIM-Research\AutoFIM'
$agents = @('autofim-agent') + (2..8 | ForEach-Object { "autofim-agent$_" })
foreach ($n in @('autofim-mgr') + $agents) { Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 20
foreach ($n in $agents) { wsl -d $n -u root -- bash -c "cp $d/e2e_run.py /opt/autofim-src/experiments/e2e_wazuh/e2e_run.py; systemctl is-active autofim >/dev/null || systemctl restart autofim" 2>&1 | Out-Null }
foreach ($N in 1,2,4,8) {
    Write-Output ("[{0}] level N={1} ..." -f (Get-Date -Format HH:mm:ss), $N)
    New-Item -ItemType Directory -Force "$repo\datasets\raw\e2e_multi\N$N" | Out-Null
    $mgr = Start-Process -PassThru -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d autofim-mgr -u root -- python3 $d/mgr_sampler.py /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/e2e_multi/N$N/manager_resources.csv 660"
    $procs = foreach ($a in $agents[0..($N-1)]) { Start-Process -PassThru -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $a -u root -- bash $d/wsl_multi_agent.sh $N $a" }
    $procs | Wait-Process
    $mgr | Wait-Process -Timeout 120 -ErrorAction SilentlyContinue
    Write-Output ("[{0}] level N={1} exit codes: {2}" -f (Get-Date -Format HH:mm:ss), $N, (($procs | ForEach-Object { $_.ExitCode }) -join ','))
    Start-Sleep 30
}
wsl -d autofim-mgr -u root -- bash -c "cp /var/ossec/logs/alerts/alerts.json /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/e2e_multi/manager_alerts.json; /var/ossec/bin/agent_control -l > /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/e2e_multi/agents.txt"
Write-Output 'MULTI DONE'
