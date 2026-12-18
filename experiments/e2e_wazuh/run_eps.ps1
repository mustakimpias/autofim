# E13: max_eps test. Usage: run_eps.ps1 [-Secs 300] [-Order '50,0,200,0,200,50'] [-Name eps_wsl]
param([int]$Secs = 300, [string]$Order = '50,0,200,0,200,50', [string]$Name = 'eps_wsl')
$root = '/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM'
$out = "$root/datasets/raw/$Name"
wsl -d autofim-agent -u root -- systemctl stop autofim
$off = (wsl -d autofim-mgr -u root -- stat -c %s /var/ossec/logs/alerts/alerts.json)
wsl -d autofim-agent -u root -- bash -c "mkdir -p $out /lab/eps && cd $root/experiments/e2e_wazuh && PYTHONDONTWRITEBYTECODE=1 python3 eps_run.py --out $out --secs $Secs --order $Order"
Start-Sleep 5
wsl -d autofim-mgr -u root -- bash -c "tail -c +$([int64]$off + 1) /var/ossec/logs/alerts/alerts.json | grep -F '/lab/eps/' > $out/manager_alerts.json; wc -l $out/manager_alerts.json; cp /var/ossec/bin/../VERSION.json $out/ 2>/dev/null; true"
wsl -d autofim-agent -u root -- bash -c "/var/ossec/bin/wazuh-control info > $out/agent_version.txt; uname -a >> $out/agent_version.txt; grep -n 'ERROR\|WARN' /var/ossec/logs/ossec.log | tail -20 > $out/agent_warnings.txt; systemctl start autofim; md5sum /var/ossec/etc/ossec.conf; systemctl is-active wazuh-agent autofim"
