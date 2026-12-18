# End-to-end Wazuh experiments (testbed package) — STATUS: NOT YET EXECUTED

These scripts produce the evidence that the component-level experiments in
this repository cannot: real Wazuh agent behaviour.  They need the VirtualBox
testbed (Ubuntu 22.04 manager running Wazuh 4.14.1, Kali agent `kali`, ID 003).

## 0. Preparation (both VMs)
1. Time sync: `sudo apt install chrony && sudo systemctl enable --now chrony`;
   record `chronyc tracking` on both hosts before and after every experiment.
2. Snapshot both VMs (VirtualBox) so every arm starts from the same state.
3. Copy this repository to the agent, e.g. `/opt/autofim-src` (root-owned).
4. Agent: `sudo apt install python3-watchdog`.
5. Record versions: `/var/ossec/bin/wazuh-control info`, `uname -a`, VM vCPU/RAM.

## 1. E1/E4 — which configuration covers NEW directories, and when
```bash
sudo python3 lab_conf.py all --frequency 300        # explicit + recursive + wildcard, 5-min scans
sudo PYTHONPATH=/opt/autofim-src/src python3 -m autofim run --policy e2e_policy.json \
     --conf /var/ossec/etc/ossec.conf --state /var/lib/autofim-e2e --agent systemd \
     --mode hybrid --debounce 2 --max-delay 10 --min-restart-interval 30 \
     --metrics /root/autofim_e2e/autofim_metrics.jsonl --bridge-log /var/lib/autofim/bridge.json &
sudo N=30 ./e1_baseline_agent.sh                     # ~25 min
sleep 400                                           # > one scheduled scan
```
Manager: `sudo ./collect_manager.sh`, then copy `alerts_lab.jsonl` to the agent
and run `python3 analyze_e2e.py e1 /root/autofim_e2e/e1_ops.csv alerts_lab.jsonl > e1_result.csv`.

Hypotheses (from Wazuh 4.14.1 source and docs, to be confirmed):
* `recursive`: files in new child dirs detected in real time; files written at
  offset 0 s may be missed (watch added after the new directory is scanned).
* `explicit` sibling roots: never detected.
* `wildcard`: detected only after the next scheduled scan (≤ frequency).
* `autofim`: detected after AutoFIM coverage latency (+ agent restart); files
  written before coverage appear only through the bridge (rule 100500).

## 2. E3 — detection latency in monitored directories
`sudo python3 lab_conf.py explicit && sudo N=100 ./e3_latency_agent.sh`, collect, analyse with `e3`.

## 3. E5 — restart downtime and event loss
`sudo R=20 ./e5_restart_agent.sh`, collect, analyse with `e5`
(compare op times with `e5_restarts.csv` windows).

## 4. Overhead on the real agent
`pidstat -u -r -p $(pgrep -d, -f 'wazuh|autofim') 1 > pidstat.txt` during E1 and
during an idle baseline of equal length with AutoFIM stopped.

Return the CSV/JSONL files (`/root/autofim_e2e/*`) and they will be analysed by
`analysis/` exactly like the component data.
