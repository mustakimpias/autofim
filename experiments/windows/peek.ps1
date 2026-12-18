# Copy the agent's current log and config out of the sandbox for inspection.
Copy-Item 'C:\Program Files (x86)\ossec-agent\ossec.log' 'C:\lab_out\peek_ossec.log' -Force
Copy-Item 'C:\Program Files (x86)\ossec-agent\ossec.conf' 'C:\lab_out\peek_ossec.conf' -Force
(Get-Service WazuhSvc | Out-String) | Set-Content 'C:\lab_out\peek_service.txt'
# compare key material without exposing it: hash of the 009 key line, and crypto settings
$k = Get-Content 'C:\Program Files (x86)\ossec-agent\client.keys' -ErrorAction SilentlyContinue
$sha = [System.Security.Cryptography.SHA256]::Create()
$h = if ($k) { [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes(($k | Select-Object -First 1).Trim()))).Replace('-','').Substring(0,16) } else { 'none' }
Set-Content 'C:\lab_out\peek_keys.txt' ("lines={0} first_id={1} sha16={2}" -f @($k).Count, (($k | Select-Object -First 1) -split ' ')[0], $h)
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Pattern 'crypto' | ForEach-Object { Add-Content 'C:\lab_out\peek_keys.txt' $_.Line.Trim() }
Get-ChildItem 'C:\Program Files (x86)\ossec-agent' -Filter '*.keys*' | ForEach-Object { Add-Content 'C:\lab_out\peek_keys.txt' ("file " + $_.Name + " " + $_.Length) }
