# AutoFIM

Code and data for the paper **Blind by configuration: Scope lag and reconfiguration windows in real-time file integrity monitoring**.

Real-time file integrity monitoring (FIM) agents such as Wazuh's *syscheck* only watch the paths they are configured to watch. Directories that match a policy pattern but appear later stay unwatched until the next scheduled scan, files already inside them are baselined silently when a restart brings them into scope, and every scope change restarts the agent, which can lose changes made meanwhile.

AutoFIM is a daemon that runs beside an **unmodified** Wazuh agent (or osquery) and keeps its watch configuration in step with the filesystem:

1. **Policy.** Discovery scopes, include/exclude patterns and per-pattern attributes, e.g. `/var/www/*/config` with `realtime=yes`.
2. **Discovery.** OS notifications (inotify / ReadDirectoryChangesW via `watchdog`) plus reconciliation scans (*hybrid*); polling is also available.
3. **Synthesis.** The provably minimal root set by one sort and one sweep, following Wazuh's rule that the deepest matching entry decides; under a hard cap on roots (e.g. Windows `max_fd_win_rt` = 256), an exact minimum-excess cover by a tree DP, with prohibited directories and an infeasibility certificate.
4. **Transactional reconfiguration.** Lock, change check, validation, backup, write-ahead journal, atomic replace, agent restart and end-to-end health check, rollback on failure; bounded restart frequency.
5. **Coverage-gap bridge.** File events in directories that are not yet covered, or during a restart, are journaled as JSON lines that Wazuh's logcollector forwards to the manager.

Backends: **Wazuh** (`ossec.conf` managed block) and **osquery** (`file_paths` category; restart or `config_refresh` apply).

> **Status.** Evaluated on a Wazuh 4.14.1 testbed with one manager and up to eight agents (WSL2, Ubuntu 22.04), on osquery 5.24.1, and in component experiments on Windows 11 with a mock agent. The Windows installer is **not validated** against a live Windows agent. See `docs/03_experiment_ledger.md` for every run, including failed and superseded ones.

## Layout
```
src/autofim/        core package (policy, discovery, roots, confxml, osq, agent, bridge, daemon, strict, cli)
src/linux/          auto_fim_v1_original.sh (original prototype), install.sh, autofim.service
src/windows/        Install-AutoFIM.ps1 (unvalidated)
configs/            example policies; Wazuh localfile + rules for the bridge
evaluated_code/     code versions used in the live experiments, and what changed since
tests/              pytest suite (brute-force optimality checks, fault injection)
experiments/        component experiments, live Wazuh (e2e_wazuh/), cross-tool (crosstool/), osquery (osquery/)
datasets/raw/       every raw record produced (JSON/JSONL/CSV), including invalid and superseded runs, labelled as such
datasets/processed/ derived CSVs
analysis/           scripts that regenerate datasets/processed, tables/*.tex and figures/*.pdf from the raw data
tables/, figures/   generated outputs used in the paper
logs/               campaign and host-load logs
docs/               experiment ledger, reference audit, code audit, osquery adapter plan
```

## Install and run
```bash
pip install -r requirements.txt
export PYTHONPATH=$PWD/src          # the package is run from the source tree
python -m pytest -q tests

# Wazuh backend (Linux, as root; see src/linux/install.sh and autofim.service)
python -m autofim --help
python -m autofim plan --policy configs/policy.example.json --conf /var/ossec/etc/ossec.conf
python -m autofim run  --policy configs/policy.example.json --conf /var/ossec/etc/ossec.conf --mode hybrid

# osquery backend
python -m autofim run --backend osquery --osquery-mode refresh --policy ... --conf /etc/osquery/osquery.conf
```
Run `python -m autofim --help` for all options (commands: `run`, `once`, `plan`, `recover`). AutoFIM rewrites only the block between its markers in the agent configuration and keeps hashed backups.

## Reproduce the results
```bash
cd experiments
python exp_runner.py sensitivity accuracy        # ~1 h
python exp_runner.py churn ablation idle         # ~1.3 h
python exp_scalability.py                        # ~10 min
cd ..
python analysis/analyze.py                       # component results
python analysis/analyze_e2e.py && python analysis/analyze_multi.py   # live Wazuh
python analysis/blindspot_timing.py   # short-lived files, loss timing
python analysis/analyze_x.py && python analysis/analyze_x3.py && python analysis/analyze_x4.py
python analysis/analyze_osq.py                   # osquery
python analysis/analyze_eps.py                   # max_eps limiter test
python analysis/analyze_final.py                 # live check of the released code
python analysis/handover.py                      # two-release study (R2)
python analysis/delivery.py                      # direct delivery study (R3)
python analysis/compact_tables.py                # journal versions of the tables
```
The live experiments need the lab described in `experiments/e2e_wazuh/`, `experiments/crosstool/` and `experiments/osquery/` (WSL2 instances with Wazuh 4.14.1 / osquery 5.24.1). The analysis scripts run from the released raw data alone.

## Use of AI assistance
Parts of the implementation, the experiment harnesses and the analysis were developed with AI coding assistants, under the author's direction and review; see the experiment ledger in `docs/`. Two AI agents were used; the ledger calls the one that operated Testbed B "the second AI agent". Local folder names in recorded paths are shortened to `workdir`; no measurement was changed.

## Cite
Archived on Zenodo: https://doi.org/10.5281/zenodo.25363817 (see `CITATION.cff`).

## Authors and license
Md Mustakim Musully Pias (CYSECDIGITAL Lab, THM University of Applied Sciences, Friedberg, Germany; original idea and v1 prototype), Tarek Hasan Al Mahmud and Md Zahidul Islam (Islamic University, Kushtia, Bangladesh), and Rahamatullah Khondoker (CYSECDIGITAL Lab, THM University of Applied Sciences). MIT License (see `LICENSE`).
