# E14: live check of the released code. Starts the two instances it needs and stops them again.
$env:WSL_UTF8 = '1'
$root = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM'; $out = "$root/datasets/raw/final_wsl"
$keep = foreach ($n in 'autofim-mgr','autofim-agent') { Start-Process -PassThru -WindowStyle Hidden -FilePath wsl.exe -ArgumentList "-d $n -u root -- sleep infinity" }
Start-Sleep 30
$off = [int64](wsl -d autofim-mgr -u root -- stat -c %s /var/ossec/logs/alerts/alerts.json)
wsl -d autofim-agent -u root -- md5sum /var/ossec/etc/ossec.conf /etc/autofim/policy.json /opt/autofim/autofim/roots.py /opt/autofim/autofim/daemon.py
wsl -d autofim-agent -u root -- bash -c "cd $root/experiments/e2e_wazuh && RUN_TAG=fin PYTHONDONTWRITEBYTECODE=1 python3 regress_final.py --new $root/src/autofim --out $out"
Start-Sleep 15
wsl -d autofim-mgr -u root -- bash -c "tail -c +$($off + 1) /var/ossec/logs/alerts/alerts.json | grep -F '/lab/' > $out/manager_alerts.json; wc -l $out/manager_alerts.json"
wsl -d autofim-agent -u root -- bash -c "md5sum /var/ossec/etc/ossec.conf /etc/autofim/policy.json /opt/autofim/autofim/roots.py /opt/autofim/autofim/daemon.py; systemctl is-active wazuh-agent autofim"
$keep | ForEach-Object { Stop-Process -Id $_.Id -ErrorAction SilentlyContinue }
wsl -t autofim-agent | Out-Null; wsl -t autofim-mgr | Out-Null
