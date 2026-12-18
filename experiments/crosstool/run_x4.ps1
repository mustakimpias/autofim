# X4: cross-tool scope semantics (osquery, auditbeat, auditd, tetragon). Runs in
# the lab instance autofim-agent8 with its Wazuh agent stopped. Run on an IDLE host.
#   -Install : download + verify + install the tools (needs the user's approval)
# Steps: preflight -> harness self-test (mock arm) -> 3 trials of all arms -> copy out.
param([switch]$Install)
$env:WSL_UTF8 = 1
$n = 'autofim-agent8'
$d = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/crosstool'
$out = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/x4_wsl'
Start-Process -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity"
Start-Sleep 5
function Log($m) { Write-Output ("[{0}] {1}" -f (Get-Date -Format HH:mm:ss), $m) }
wsl -d $n -u root -- bash -c "systemctl stop wazuh-agent autofim 2>/dev/null; mkdir -p $out; echo ok" | Out-Null
if ($Install) {
  Log 'install'
  wsl -d $n -u root -- bash -c "tr -d '\r' < $d/x4_install.sh > /root/x4_install.sh && bash /root/x4_install.sh" 2>&1 | Tee-Object -FilePath "$PSScriptRoot\..\..\datasets\raw\x4_install.log" | Select-Object -Last 8
}
Log 'preflight'
wsl -d $n -u root -- bash -c "tr -d '\r' < $d/x4_preflight.sh | bash | tee $out/preflight.txt; cp /var/lib/x4/versions.txt $out/ 2>/dev/null"
Log 'self-test (mock arm)'
wsl -d $n -u root -- bash -c "python3 $d/x4_run.py --out /root/x4_selftest --arms mock --trials 1 && mkdir -p $out/selftest && cp /root/x4_selftest/* $out/selftest/" 2>&1 | Select-Object -Last 3
Log 'main (3 trials, randomized arm order)'
wsl -d $n -u root -- bash -c "python3 $d/x4_run.py --out /root/x4_out --trials 3" 2>&1 | ForEach-Object { "$_" }
wsl -d $n -u root -- bash "$d/x4_copy.sh" "$out"
wsl -d $n -u root -- bash -c "systemctl start wazuh-agent 2>/dev/null; echo restored" | Out-Null
Log 'X4 DONE'
