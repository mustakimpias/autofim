# Run elevated on the HOST: forward the sandbox network's host address to the
# WSL manager on 127.0.0.1 and allow it only from the sandbox subnet.
# Usage: host_portproxy.ps1 add|remove
param([string]$Action = 'add')
$log = 'C:\Users\HP\Documents\AutoFIM-Research\AutoFIM\logs\portproxy.log'
$addr = '172.28.208.1'
if ($Action -eq 'add') {
    foreach ($p in 1514, 1515) { netsh interface portproxy add v4tov4 listenaddress=$addr listenport=$p connectaddress=127.0.0.1 connectport=$p | Out-Null }
    New-NetFirewallRule -Name 'AutoFIM-Lab-PortProxy' -DisplayName 'AutoFIM lab: Wazuh 1514-1515 from sandbox network' -Direction Inbound -Protocol TCP -LocalAddress $addr -LocalPort 1514,1515 -RemoteAddress 172.28.208.0/20 -Action Allow -Profile Any | Out-Null
} else {
    foreach ($p in 1514, 1515) { netsh interface portproxy delete v4tov4 listenaddress=$addr listenport=$p | Out-Null }
    Remove-NetFirewallRule -Name 'AutoFIM-Lab-PortProxy' -ErrorAction SilentlyContinue
    Remove-NetFirewallHyperVRule -Name 'AutoFIM-Lab-Wazuh' -ErrorAction SilentlyContinue
}
(netsh interface portproxy show v4tov4 | Out-String) | Set-Content $log
Get-NetFirewallRule -Name 'AutoFIM-Lab-PortProxy' -ErrorAction SilentlyContinue | Format-List Name, Enabled, Direction, Action | Out-String | Add-Content $log
Add-Content $log "DONE $Action"
