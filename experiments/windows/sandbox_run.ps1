# Runs inside Windows Sandbox at logon (sandbox account is an administrator).
# Installs the Wazuh 4.14.1 agent and portable Python, then runs win_e2e.py.
$ErrorActionPreference = 'Continue'
$repo = 'C:\autofim_repo'; $out = 'C:\lab_out'
function Status($m) { Add-Content "$out\status.txt" ("{0} {1}" -f (Get-Date -Format HH:mm:ss), $m) }
Status 'sandbox started'
$ip = (Get-Content "$repo\lab_windows\config\manager_ip.txt" -Raw).Trim()
$mode = if (Test-Path "$repo\lab_windows\config\mode.txt") { (Get-Content "$repo\lab_windows\config\mode.txt" -Raw).Trim() } else { 'run' }
if ($mode -eq 'diag') {
    ipconfig /all | Out-File "$out\diag_ipconfig.txt"
    route print -4 | Out-File "$out\diag_route.txt"
    $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop
    $cands = @('172.28.208.1','192.168.1.43','192.168.1.1', $gw) + ((Get-Content "$repo\lab_windows\config\candidates.txt" -ErrorAction SilentlyContinue) -split "\s+" | Where-Object { $_ })
    foreach ($c in ($cands | Select-Object -Unique)) { foreach ($port in 1514,1515) { $r = Test-NetConnection -ComputerName $c -Port $port -WarningAction SilentlyContinue; Add-Content "$out\diag_reach.txt" ("{0}:{1} tcp={2} ping={3}" -f $c, $port, $r.TcpTestSucceeded, $r.PingSucceeded) } }
    Status 'DIAG DONE'; exit 0
}
Copy-Item -Recurse -Force "$repo\src" 'C:\autofim_src\src'
Copy-Item -Recurse -Force "$repo\experiments" 'C:\autofim_src\experiments'
# portable Python + watchdog
Expand-Archive -Force "$repo\lab_windows\downloads\python-3.12.10-embed-amd64.zip" 'C:\py'
$whl = Get-ChildItem "$repo\lab_windows\downloads\wheels\watchdog-*.whl" | Select-Object -First 1
Copy-Item $whl.FullName 'C:\py\watchdog.zip'; Expand-Archive -Force 'C:\py\watchdog.zip' 'C:\py\pkgs'
Set-Content 'C:\py\python312._pth' "python312.zip`r`n.`r`nC:\py\pkgs`r`nC:\autofim_src\src`r`nC:\autofim_src\experiments\e2e_wazuh`r`nimport site"
& C:\py\python.exe -c "import watchdog, autofim; print('python ok')" *>> "$out\status.txt"
# Wazuh agent
Status "installing agent, manager $ip"
# This Windows build ships without VBScript, which the Wazuh MSI's custom actions
# need (error 2738).  Add the VBScript feature-on-demand inside the sandbox only.
Status 'adding VBScript capability (Windows Update)'
$cap = Add-WindowsCapability -Online -Name 'VBSCRIPT~~~~' -ErrorAction SilentlyContinue
Status ("VBScript capability: " + (Get-WindowsCapability -Online -Name 'VBSCRIPT~~~~').State)
Copy-Item "$repo\lab_windows\downloads\wazuh-agent-4.14.1-1.msi" 'C:\wazuh-agent.msi'
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i C:\wazuh-agent.msi /qn /l*v C:\lab_out\msi_install.log WAZUH_MANAGER=$ip WAZUH_AGENT_NAME=win-sandbox"
Status "msiexec exit code $($p.ExitCode)"
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
if (-not (Test-Path $conf)) {
    # The MSI's custom actions need VBScript, which this Windows build lacks
    # (error 2738).  Fall back: administrative extraction (no custom actions),
    # then do what the custom actions do by hand.
    Status 'MSI failed (VBScript missing?) - falling back to administrative extraction'
    Start-Process msiexec.exe -Wait -ArgumentList "/a C:\wazuh-agent.msi /qn TARGETDIR=C:\wazuh_extract /l*v C:\lab_out\msi_extract.log"
    $exe = Get-ChildItem C:\wazuh_extract -Recurse -Filter wazuh-agent.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    Get-ChildItem C:\wazuh_extract -Recurse -Depth 3 | Select-Object -First 60 FullName | Out-String | Set-Content C:\lab_out\extract_listing.txt
    if (-not $exe) { Status 'extraction produced no wazuh-agent.exe'; Status 'SANDBOX DONE'; exit 1 }
    $dst = 'C:\Program Files (x86)\ossec-agent'
    New-Item -ItemType Directory -Force $dst | Out-Null
    Copy-Item -Recurse -Force (Join-Path $exe.DirectoryName '*') $dst
    if (-not (Test-Path $conf)) {
        $tmpl = Get-ChildItem $dst -Filter '*ossec*.conf*' | Select-Object -First 1
        if ($tmpl) { Copy-Item $tmpl.FullName $conf }
    }
    $c = Get-Content $conf -Raw
    $c = [regex]::Replace($c, '<address>[^<]*</address>', "<address>$ip</address>")
    Set-Content -Path $conf -Value $c -Encoding ASCII
    foreach ($d in 'logs','queue\diff','queue\fim\db','queue\syscollector\db','tmp','rids','incoming','bookmarks','wodles') { New-Item -ItemType Directory -Force (Join-Path $dst $d) | Out-Null }
    & "$dst\agent-auth.exe" -m $ip -A win-sandbox *>> C:\lab_out\agent_auth.txt
    & "$dst\wazuh-agent.exe" install-service *>> C:\lab_out\install_service.txt
    Status ("manual install: conf={0} keys={1} service={2}" -f (Test-Path $conf), (Test-Path "$dst\client.keys"), [bool](Get-Service WazuhSvc -ErrorAction SilentlyContinue))
}
if (-not (Test-Path $conf)) { Status 'AGENT NOT INSTALLED'; Status 'SANDBOX DONE'; exit 1 }
$c = Get-Content $conf -Raw
$c = $c.Replace('</ossec_config>', "  <localfile>`r`n    <log_format>json</log_format>`r`n    <location>C:\autofim_state\bridge.json</location>`r`n    <only-future-events>no</only-future-events>`r`n  </localfile>`r`n</ossec_config>")
Set-Content -Path $conf -Value $c -Encoding ASCII
New-Item -ItemType Directory -Force 'C:\autofim_state' | Out-Null
Start-Service WazuhSvc
Start-Sleep 40
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'Connected to the server|ERROR' | Select-Object -Last 5 | ForEach-Object { Status $_.Line }
& C:\py\python.exe C:\autofim_src\experiments\windows\win_e2e.py *> "$out\win_e2e.out"
Copy-Item 'C:\Program Files (x86)\ossec-agent\ossec.log' "$out\agent_ossec.log"
Copy-Item $conf "$out\agent_ossec.conf"
(Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber | Out-String) | Set-Content "$out\sandbox_os.txt"
Status 'SANDBOX DONE'
