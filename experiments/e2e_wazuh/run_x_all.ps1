# Clean re-run of X2 (plant-before-coverage + reconfiguration window), X3
# (authorization change, negative controls, randomized labels) and X4 (cross-tool).
# Run on an IDLE host. Stops at the first failed phase.
$ErrorActionPreference = 'Continue'
$d = 'C:\Users\HP\Documents\AutoFIM-Research\AutoFIM\experiments\e2e_wazuh'
Write-Output ("=== X_ALL start {0}" -f (Get-Date))
& powershell -NoProfile -ExecutionPolicy Bypass -File "$d\run_x2.ps1"
if ($LASTEXITCODE -ne 0) { Write-Output ("=== X_ALL ABORTED in X2 {0}" -f (Get-Date)); exit 2 }
Write-Output ("=== X2 finished {0}; starting X3" -f (Get-Date))
& powershell -NoProfile -ExecutionPolicy Bypass -File "$d\run_x3.ps1"
if ($LASTEXITCODE -ne 0) { Write-Output ("=== X_ALL ABORTED in X3 {0}" -f (Get-Date)); exit 2 }
Write-Output ("=== X3 finished {0}; starting X4" -f (Get-Date))
& powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Users\HP\Documents\AutoFIM-Research\AutoFIM\experiments\crosstool\run_x4.ps1" -Install
Write-Output ("=== X_ALL done {0} (x4 exit={1})" -f (Get-Date), $LASTEXITCODE)
