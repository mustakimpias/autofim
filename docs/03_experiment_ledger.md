# 3. Experiment ledger

| Class | Meaning |
|---|---|
| **VO** | Verified from original evidence (screenshots and logs from the author's VMs). |
| **NM** | Newly measured in this work; raw data in `datasets/raw`. |
| **SIM** | Simulation-based (mock agent / synthetic tree). |
| **PNE** | Proposed but not executed. |
| **UNV** | Unverified. |
| **FAIL** | Failed, inconclusive, or superseded. |

## B. New work

| ID | Experiment | Class | Data | Result |
|---|---|---|---|---|
| E0 | Wazuh behaviour for new dirs, wildcards, restarts, caps (docs + v4.14.1 source) | NM (documentary) | `docs/02_novelty_assessment.md` | Native recursion covers new subdirectories. Wildcards wait for the next scheduled scan. Caps are 256. |
| E11a | v1 vs v2 executed audit (10 cases + idempotence + 10×10 concurrency) | NM | `raw/e11a_audit_v1_v2.json` | v1: truncation, invalid XML, bogus entries, restarts every run. v2: correct, or fails closed. |
| E11b | Fault injection (invalid XML, marker errors, crash points, failed health check, concurrency) | NM (unit tests) | `tests/test_core.py` (28 pass) | All pass. |
| T-opt | Minimal roots vs brute force (200 trees); budgeted DP vs brute force (150 trees × all K) | NM | tests | Exact match. |
| E2 | Discovery accuracy, 10–1000 tenants × {poll5, event, hybrid} × 3 seeds | NM + SIM (mock agent) | `raw/accuracy/` | Precision = recall = 1.000. Gap files bridged 4994/4994. |
| E4/E9 | Time to coverage vs interval {1, 5, 10, 30, 60 s}, event, hybrid; 2 seeds | NM + SIM | `raw/sensitivity/` | Polling ≈ Δ/2. Event/hybrid median ≈ 4.0 s. |
| E6 | Churn 10–500 tenants/min × 5 strategies, 1 seed | NM + SIM | `raw/churn/` | Restarts bounded (6 for hybrid at 500/min). |
| E7 | Idle overhead, 28 002 dirs, 150 s, 6 arms (run alone) | NM | `raw/idle/` | Event 0.4 %, hybrid 8.6 %, poll1 99.2 % of one core. v1-like: 2 restarts with no change. |
| E8 | Scalability + budget (synthetic and real `C:/Program Files`) | NM | `raw/e8_scalability.json` | 10⁶ paths in 7.45 s. DP at K = 256: 10 300 vs greedy 17 180. |
| E10 | Ablation (no dedup, no batching, 20 % notification loss with/without reconciliation), 3 seeds | NM + SIM (fault injection) | `raw/ablation/` | See Table VII. |
| E1 | End-to-end coverage of new dirs: explicit / recursive / wildcard (default F) / AutoFIM, 20 dirs × 18 probes each (Wazuh 4.14.1, WSL2) | **NM** | `raw/e2e_wsl/` | Explicit 0/360 probes, recursive 360/360, wildcard (F = 43 200 s) 0/360, AutoFIM 20/20 dirs covered |
| E1-W | Wildcard with a correctly applied F = 300 s | **NM** | `raw/e2e_wsl_wild300/` | 20/20 dirs, onset median 180 s, max 301 s; pre-scan files reported |
| E1-A2 | AutoFIM arm repeated with the bridge rules loaded | **NM** | `raw/e2e_wsl_rerun/` | Coverage median 22.4 s; Wazuh or bridge reported 360/360 probes |
| E3 | Alert latency in a covered directory, 300 operations | **NM** | `raw/e2e_wsl/` | Median 1 ms, p95 ≤ 4 ms, 300/300 detected |
| E5 | 20 plain agent restarts, operations every 0.2 s | **NM** | `raw/e2e_wsl/` | Window median 7.7 s; in-window creations detected 333/603 |
| E5b | 10 AutoFIM-triggered restarts (run 1 without bridge rules, run 2 with them) | **NM** | `raw/e2e_wsl*/` | Run 2: Wazuh 170/296 in-window creations; Wazuh + bridge 296/296 |
| T_r | Real restart + readiness time, 53 verified applies | **NM** | metrics | Median 7.4 s (5.4–8.4 s) |
| C3 | First E1 wildcard arm used the default F because the lab script edited rootcheck's `<frequency>` | **FAIL** (kept and reported as the default-F result) | `raw/e2e_wsl/` | Script fixed; E1-W re-run |
| C4 | Bridge rule rejected by the manager (`action` is a reserved field) | **FAIL** (no bridge alerts in run 1) | — | Rule fixed; E1-A2 + E5b re-run |
| C5 | Readiness check waited for a log line Wazuh does not emit without real-time roots: one false rollback | **FAIL** (rollback worked correctly) | `raw/e2e_wsl/autofim_*` | Fixed; validated on the live agent |
| M1 | Multi-agent: N = 1, 2, 4, 8 agents (WSL2 clones) running the AutoFIM workload at the same time | **NM** | `raw/e2e_multi/` | All roots covered (160/160 at N = 8); 2880/2880 probes reported; manager CPU mean 3.5 %, max 37 % of one core |
| W | Windows agent in Windows Sandbox (build 26300) | **FAIL** | `raw/windows_sandbox_attempt/` | MSI error 2738 (no VBScript; VBScript can't be added in the sandbox). Manual install enrolled, but the manager rejected its messages ("wrong key or corrupt payload") despite identical keys. Windows remains unvalidated |
| — | Original Kali/VirtualBox testbed | **N/A** | — | No longer available; replaced by the WSL2 testbed |
| — | Windows agent deployment | **PNE** | `src/windows/` | Not validated. |
| C1 | First campaign of E2/E4/E6/E7/E10, before two daemon fixes | **FAIL** (superseded) | `datasets/raw_superseded_prefix/` | Exposed (a) untyped Windows deletions, so event-mode precision dropped to 0.92, and (b) an O(\|R\|·\|C\|) coverage check that inflated latency and CPU. Both were fixed and all suites re-run. |
| C2 | First launch of the re-run | **FAIL** | — | The log directory was missing, so nothing ran. It was relaunched. No data. |

## C. Provenance rules

* Every number in `manuscript/*.tex` is a macro from `tables/numbers.tex`, or a table from `tables/*.tex`. Both are generated by `analysis/analyze.py` from `datasets/raw`.
* The only hand-written numbers are design parameters (Δ, δ, D, K, 1 s mock restart, 43 200 s Wazuh default) and documented Wazuh constants (256, 320).
* "~1 % of a core at a 300 s reconciliation period" is an arithmetic projection from the measured scan time. It is labelled as such and was not measured.

## 2026-12-16 — X4 downloads approved
User approved downloading and installing osquery (latest GitHub release .deb), Auditbeat 9.5.7 (.deb, artifacts.elastic.co), Tetragon (latest GitHub release tarball) and auditd (Ubuntu apt) into lab instance autofim-agent8. Installation is deferred to the idle-host run (run_x_all.ps1 -> run_x4.ps1 -Install) so as not to disturb the second AI agent's concurrent Hyper-V campaign (run m035/128 at 03:11). Not yet executed.

## 2026-12-16 — X4 light setup (no paper data)
- Installed in autofim-agent8, all checksum-verified: auditd 1:3.0.7-1ubuntu0.1 (apt), osquery 5.24.1, Auditbeat 9.5.7, Tetragon v1.8.0 (datasets/raw/x4_wsl/versions.txt, install.log). The first install attempt picked osquery-dbgsym by mistake; the asset filter was fixed and that package removed.
- Preflight (preflight.txt): kernel 6.18.58.1-microsoft-standard-WSL2, BTF present. Kernel audit is NOT available ('Operation not permitted'), so the auditd arm will be skipped and reported as not run. A separate VM kernel would be needed for it.
- Harness self-test with the mock poller (selftest/): config probes 50/50, negative controls 0/50, onset 5/5, restart in-window 9/9, median latency 0.53 s. This is consistent with a 1 s re-scanning poller, so the harness works as designed.
- Smoke check (x4_smoke.py): osquery ready in 3.1 s, Auditbeat in 15.5 s, Tetragon in 4.1 s. Tetragon's first try failed because v1.8.0 rejects returnArgAction 'Post'; the policy was fixed by removing the return-arg tracking, and the filter is unchanged.
- Concurrency check: the second AI agent run m036 overlapped this setup (03:13-03:27). It was verified with 72 operations and 18 warnings, identical to m034/m035, so no disturbance was observed. Instance terminated afterwards. The wazuh-agent in agent8 stays stopped until run_x4 restores it.

## 2026-12-17 X2 attempt aborted (harness defect, no data kept)
- Started 11:22 after confirming the second AI agent series (m168, 05:03) and journal study (11:08) had finished; host idle.
- Stopped at 11:37 during A1 explicit. Cause: the attack-area bases (/lab/parent, /lab/wild, /lab/xplist) were root-owned 0755, so every plant by the unprivileged user `mallory` failed with EACCES, while `as_user` ignored the exit status and the ops CSV logged the plants as performed. No outputs were collected; the partial /root/x_out was archived by the next prep.
- The same defect very likely explains the recursive-arm 0/30 in the earlier X2 run that was attributed to host contention (datasets/raw/x_wsl_INVALID_contention); that run stays excluded either way.
- Fixes: `as_user` (x_run.py, x3_run.py) now raises on failure; the writer thread surfaces errors; `prepare_bases()` chowns /lab/{parent,wild,xplist,auto,x3} to the user and runs a write self-check at prep, before run_start.txt is written; run_x2/run_x3/run_x_all abort on any failed step. Dry run: two plants created as mallory; a forbidden write raised.
## 2026-12-17 Correction: E5b run-2 attribution (analysis only, no new data)
- Trigger: the second AI agent's draft (lab/journal/reviewed/AutoFIM.pdf, Sec. 8) re-analysed our archived E5b run-2 export and showed that a path-only join over the cumulative manager log credits alerts from run 1, which used the same file names.
- Verified independently: analyze_e2e.py now credits an alert only for the same path and action with t_alert >= t_op - 1 s; writes to files left over from run 1 (created there, never deleted) are scored as overwrites against modification records; bridge records must carry the matching action.
- E5b-2 in-window, before -> after: Wazuh creations 170/296 -> 73/149 new + 80/147 overwrites; deletions 85/149 -> 72/149; bridge 296/296 -> 149/149 created, 147/147 modified, 149/149 deleted. Bridge timeliness: 27/149 creations within 3 s, median 5.3 s, max 10.3 s. These match the second AI agent's independent numbers exactly (73, 72, 27/149, ~5.3 s).
- Unchanged by the stricter join: E1, E3, E5, AutoFIM breakdown (incl. 0/131 Wazuh vs 131/131 bridge pre-coverage), multi-agent.
- Manuscript: defense_e2e.tex and the contributions list updated; the bridge is now described as closing the evidence gap but not the timeliness gap.
## 2026-12-17 Merge of Testbed B (operated by the second AI agent) results into the manuscript
- User approved merging the second AI agent's strongest results into our paper (one submission, no dual use of E5b).
- Source records (read-only): testbed_b/lab/series/main-results/{operations,sessions}.csv (128 sessions, 16 blocks x 8 policies) and lab/journal/j<block><pos>.csv (64 sessions + engineering check j000, excluded).
- Recomputed independently with analysis/verify_series.py and analysis/verify_j1.py (bootstrap seeds 1729 and 91428, 20,000 whole-block resamples). Every count, interval and completion median matched the second AI agent's draft exactly (e.g. hybrid minus list -13.2 [-17.4, -9.0]; journal on-off during restart +63.5 [61.5, 65.6]; early +0.5 [-2.1, 3.1]).
- Not merged: the second AI agent's earlier emulated 8-boot series and its non-replicating swap (not verified by us), and its column withdrawn_local (0 in all sessions, meaning unclear).
- Code: roots.py gains hard prohibitions in budgeted_cover and min_feasible_roots (feasibility certificate, Lemma 2); 2 new tests (brute force on 200 random trees + the 8-leaf example); 31/31 tests pass.
- Manuscript: Sec. IV-C Hard prohibitions; Sec. VI-E (testbed_b.tex) Q5 with tables s1_rotation and j1_journal; attribution paragraph in Statistics; abstract, contributions, discussion (maintained-list regime, bridge lateness, corrected description of the discarded run), AI-use disclosure naming the second agent. 14 pages, clean compile.
- Host note: the second AI agent started a new "replication" study at 11:50 while our X2 run (started 11:40) was active; host load is being logged to logs/host_load_x_all_run2.csv for the validity check.
## 2026-12-17 Related work: three USENIX papers that use Wazuh
- Added niakanlahiji2020shadowmove (USENIX Sec '20, pp. 559-576), alachkar2025eviledr (USENIX Sec '25, pp. 587-605), gkritsis2026telemetry (WOOT '26, pp. 337-354). Bibliographic data from the USENIX presentation pages; Wazuh usage checked in each PDF's text (ShadowMove: evaded Wazuh; EvilEDR: Wazuh in the examined product list; WOOT slides: Wazuh queue overflow and silent visibility loss). None examines Wazuh FIM or scope.
## 2026-12-17 - Presentation restyle after an OSDI '26 systems paper (no new data)
- Figures restyled through a shared module `analysis/plotstyle.py` (sans-serif, AutoFIM always crimson, values on bars). All tables regenerated byte-identically after the change (hash-compared), so no number moved.
- New figures: `figures/s1_rotation.pdf` and `figures/j1_journal.pdf` (from `verify_series.py` / `verify_j1.py`, replacing tables s1/j1 in the paper), and `figures/e5_bridge.pdf` (E5b run 2, from `analyze_e2e.py`). The DP-vs-greedy panel now annotates the largest measured gap (65.2% at K=400, synthetic tree).
- New TikZ diagrams: `fig_timeline.tex` (schematic native vs. AutoFIM, not to scale) and redrawn `fig_arch.tex` with numbered steps.
- Text: "Existing Approach #1-#4" subsection, design goals and a step-by-step walkthrough, formal Problem 1, Algorithm 2 (BudgetedCover).
- Related work: added OmniLog (USENIX Sec '23, pp. 391-408), Kairos (S&P '24, pp. 3533-3551), FLASH (S&P '24, pp. 3552-3570), MAGIC (USENIX Sec '24, pp. 5197-5214), NodLink (NDSS '24). Metadata checked via USENIX pages, arXiv and DBLP search results. Kairos author "Yan Wang" follows arXiv; the GitHub BibTeX spells it "Yang Wang" (to check against IEEE Xplore).
- The paper is now 14 body pages plus 2 pages of references.
## 2026-12-17 - X2/X3/X4 campaign (run 2) results and integration
- Campaign `run_x_all.ps1`, 11:40-13:52, all three exit=0 (`logs/x_all_run2.log`). Host load during the run (`logs/host_load_x_all_run2.csv`, 198 samples at 30 s): CPU mean 17.5%, max 60%; one vmwp process, no qemu throughout.
- X2 (A1 plant-before-coverage, 30 payloads per arm, unprivileged writer): recursive parent 30/30 syscheck; wildcard 30/30 silent; maintained explicit list updated immediately (restart) 30/30 silent; AutoFIM 0/30 syscheck, 30/30 bridge. A2 restart windows (13 windows): in-window creates syscheck 132/267, bridge 265/267, either 267/267; outside syscheck 1869/1965. Delete rows are dropped from the paper table because syscheck delete alerts (rule 553) are not matched by analyze_x.py and would understate coverage; they remain in the CSV.
- X3 (approval change, 4 trials, randomized labels): recursive parent H- 100% in both phases; stale wildcard after rotation H+ 50%, H- 100%; equally current list and AutoFIM identical (H+ 100%, H- 0%).
- X3 defect: the runner's copy-out step failed silently (a `$D` variable was lost in PowerShell-to-WSL quoting), so outputs stayed in /root/x3_out. Copied manually after the run; manager_alerts.json was copied at 13:5x, after X4, which used a different distro (no Wazuh), so it adds no X3-relevant alerts. The same quoting bug made run_x4.ps1's per-arm daemon-log copy fail ("basename: missing operand"); the logs remain in autofim-agent8:/var/lib/x4. Both scripts still need fixing.
- X4 (cross-tool, autofim-agent8, Ubuntu 22.04.5, kernel 6.18 WSL2, 3 trials): osquery 5.24.1 `%` pattern: new dirs 0/150 (0/60 at >=30 s), with config_refresh=60 also 0/150; onset 0/15; excess 0/150; restart in-window 68/93 and 85/105. Checked by hand: the osquery results logs contain no target_path under new_* at all, while pre_1/config has about 1,320 event rows per trial. Auditbeat 9.5.7 recursive parent: new 150/150, excess 150/150, onset 15/15, restart 414/414. Tetragon 1.8.0 prefix: new 150/150, excess 150/150, onset 0/15, restart 55/133. auditd skipped (no kernel audit). osquery's INFO log does not show whether a config refresh fired; the paper says only that coverage did not change.
- Macro names fixed: analyze_x.py now emits \AOne*/\ATwo* and analyze_x3.py \XThree* (the old names contained digits and could not be used in LaTeX).
- Manuscript: M2 adversarial paragraph and Table x_a1; A2 sentence in defense_e2e.tex; baselines name the equally current list, with Table x3; the cross-tool section is rewritten as measured (Table V, crosstool), and the abstract, contributions and limitations are updated. 14 body pages, references from p15, 17 pages total, clean compile.
- osquery adapter gate (docs/11): osquery has scope lag with no observed bound and restart losses, so the outcome is "build the adapter".
## 2026-12-17 - osquery adapter (docs/11 plan, gate passed on X4) and O1-O4 campaign
- Code: `confxml.Reconfigurator` now exposes backend hooks (`_compose`, `_validate`, `_prepare_agent`, `static_entries`); the Wazuh path behaves identically (31 existing tests unchanged and passing). New `src/autofim/osq.py` `OsqueryReconfigurator` owns only file_paths.autofim, file_paths.autofim_health (a fresh nonce directory per changed apply), an optional exclude_paths.autofim and schedule.autofim_fim; every other key is preserved. New `agent.OsqueryAgent` (mode restart|refresh) verifies health end to end: it writes markers into the nonce directory until osquery's results log reports one. The CLI gains `--backend {wazuh,osquery}`, `--osquery-mode`, `--osquery-results` and `--osquery-interval`. A rollback now re-points the health check at the restored config. osquery limitations: attribute classes collapse to one category, finite recursion_level>0 widens to %%, and static (admin) osquery paths are not used for dedup.
- Tests: tests/test_osq.py, 12 tests (render, key preservation, idempotence with stable nonce, fail-closed on a non-JSON current config, invalid candidate not written, rollback, crash recovery x2, minimal roots rendered unchanged, health-marker controller with a mocked systemctl, daemon end to end in event mode). 43/43 pass on Windows.
- Harness: experiments/osquery/osq_run.py (O1/O2/O4 block per arm: 20 new dirs 15 s apart, M1 probe offsets, 5 pre-seeded dirs, uploads negative controls; O3 block: writer every 0.2 s plus 10 triggers 40 s apart). AutoFIM flags as on Testbed A (hybrid, debounce 2, max-delay 10, min-restart-interval 30). Probes are written by root (osquery does not distinguish users). Arms: pattern, pattern_refresh (60 s), recursive, autofim (restart apply), autofim_refresh (config_refresh=15, no restart). analysis/analyze_osq.py does the scoring: exact path, action, event time >= t_op - 1 s.
- Self-test (--quick, 1 seed, 2 dirs) in autofim-agent8: all 7 blocks finished. Pipeline checks: the pattern arms covered 0/2 dirs; the recursive parent missed the 50 ms probe in the second-created sibling (uploads) in both dirs, a watch-add race that is real and will be reported as measured; restart apply in-window osq 14/22 vs bridge 22/22; refresh apply in-window osq 75/75. Self-test data stays in datasets/raw/osq_selftest and is not used in the paper.
- Fixed the copy-out quoting bug in run_x3.ps1 (literal paths) and run_x4.ps1 (new x4_copy.sh); wsl.exe passes the command through the distro's outer shell, which expanded $D and $a.
- Full campaign launched right after the self-test (2 seeds, logs/osq_run.log; host load in logs/host_load_osq.csv).
## 2026-12-17 - O1-O4 osquery campaign results (datasets/raw/osq_wsl)
- 14:48-17:08 in autofim-agent8 (Ubuntu 22.04.5, kernel 6.18 WSL2, osquery 5.24.1); 14/14 blocks finished, exit 0, no errors in arms.json. Host load (logs/host_load_osq.csv, 271 samples): CPU mean 17.9%, max 82%; vmwp count varied between 1 and 3 (other Hyper-V VMs on the host, probably the second AI agent's); min free RAM 7.9 GB.
- O1 (20 dirs x 2 seeds per arm): % pattern 0/40 dirs, 0/720 probes; with config_refresh=60 also 0/40, 0/720. Recursive parent 40/40 at once, 719/720 probes. AutoFIM restart apply: verified coverage median 20.9 s (max 37.4); afterwards osquery reported 374/390 probes, with 11 misses inside later restart windows and 5 outside. AutoFIM refresh apply (config_refresh=15, no restart): coverage median 42.1 s (max 58.8), 322/322 afterwards. The strict onset metric (every later probe real-time) gives a 45 s median for both AutoFIM arms; for the restart arm, later restart losses inflate it, which is why the figure plots verified coverage for the AutoFIM arms.
- O2: no configuration reported pre-existing seed files (0/10 in every arm; osquery keeps no baseline). The 50 ms probe was reported by osquery 0/40 under AutoFIM; by the bridge 40/40 in both AutoFIM arms. The recursive parent reported 39/40.
- O4 (uploads negative controls): recursive parent 685/720 excess; AutoFIM 0/720 in both modes; pattern 0/720.
- O3 (10 triggers x 2 seeds): restart apply had 22 windows, median 5.1 s; in-window creates osq 182/420, bridge 418/420; deletes osq 92/207, bridge 207/207. Refresh apply had 20 apply intervals (median 14.2 s until verified; osquery keeps running); in-window creates osq 1018/1018, deletes 506/506.
- Interpretation: osquery has B1 with no time bound, and B2 under restart-based reconfiguration, which the bridge closes. With refresh apply, B2 disappears for osquery at the cost of coverage delayed by up to config_refresh.
### 2026-12-17: mathematics check (C&S version)
Lemmas, DP and certificate: no disagreement in analysis/exhaustive.py (50,440 cases) nor in an independent enumeration on random general trees (6,100 cases, 1,341 infeasible). Corrected in manuscript_cose: (1) event-mode time-to-coverage bound omitted the delay before a directory is noticed, incl. a transaction in progress, and treated restart spacing as an extra term; burst max 13.0 s exceeds the old bound (~11 s) and fits the new one (1.95+10+1.02); (2) Proposition 1 needed assumptions on static-entry recursion and interleaved attribute classes, and its cost omitted |C_s|; (3) certificate needs admissible targets; (4) excess-scope objective holds for antichains; (5) poll maximum exceeded Delta+T_r by 0.05 s at 1 s; (6) Q6 E5b windows: 20 contain operations (22 counted two start-up applies), median 5.3 s; (7) n log n slope is 1.10 vs 1.19 measured; (8) component shift 6.4 s. No raw data changed. manuscript_ieee still has the old text. Open code point: minimal_roots ignores an interleaved entry of another class (a:A, a/b:B, a/b/c:A drops a/b/c).

### 2026-12-17: reviewer pass (C&S version)
- Third author added: Md Zahidul Islam (Islamic University), at the first author's request.
- New analysis `analysis/blindspot_timing.py` (no new experiment): short-lived files in covered scope missed 300/3237 vs 5/3235 persistent; period ~8.7 s; cause NOT determined. Restart losses: 27/583 creations reported in the first 3 s, 495/495 after 5 s, 50 windows. The old explanation of out-of-window misses was wrong.
- `analyze_x.py` A2 re-scored with the path+action+time rule: bridge 265 -> 264/267, outside 70 -> 68/1965, windows 13 -> 10. `analyze_osq.py` counts only windows with operations: 22 -> 20, refresh 20 -> 18. Supersedes the X2 entry above.
- Patent US 11,775,639 B2: all 20 claims read; cited. Figures 2 and 7: label positions only.
- Details: manuscript_cose/REVIEW_REPORT.md.
- M5 cause (source reading plus data, not confirmed with a patched build): `send_syscheck_msg()` in v4.14.1 run_check.c sleeps 1 s after every max_eps=50 messages on the real-time thread. 103 of 112 restart-free intervals between ~1 s alert silences hold exactly 50 alerts, 7 hold 100. Supersedes "cause NOT determined" above.

### 2026-12-17: E13, max_eps test of the M5 cause (entry written BEFORE the full run)
- Design: E5 writer, one real-time root, 6 runs of 300 s, order 50, 0, 200, 0, 200, 50; agent restarts only between runs; only max_eps changes. Script experiments/e2e_wazuh/eps_run.py.
- Predictions if the limiter is the cause: short-lived files missed ~9 % at 50, ~2 % at 200, ~0 % at 0 (disabled); ~1 s alert silences after every 50 / 200 / never. If losses persist at 0, the hypothesis is wrong.
- A 2 x 25 s smoke test (raw/eps_smoke) checked the script only; its data is not used.
- RESULT (full run, 19:13-19:47, all 6 runs complete and used): short-lived missed 126/1162 (10.8 %) at 50, 30/1160 (2.6 %) at 200, 0/1159 at 0; persistent missed 0 in every run. Silences of ~1 s: 59, 15, 0; alerts between them 50 (52 of 57 intervals, others 100) and 200 (12 of 13, other 400). Predictions held. Low event rate only, Testbed A only, 2 runs per value.
- Analysis: analysis/analyze_eps.py -> tables/numbers_eps.tex, datasets/processed/eps_runs.csv. Agent config restored (md5 40947af0... before and after); autofim service active again; instances stopped.
- Supersedes "not confirmed" for the M5 cause (still no debugger or patched build).

### 2026-12-18: planner fix and E14, live check of the released code (entry written BEFORE the run)
- Bug: `minimal_roots` and the daemon's `_is_covered` ignored an entry with other attributes between two folders of one class, although Wazuh lets the deepest entry decide (`fim_configuration_directory`, 4.14.1). Fixed in roots.py and daemon.py; 3 new tests (400 random mixed-class trees against brute force), all failing on the old code; 55 tests pass. Single-class plans are identical to the old code on 20,000 random cases.
- E14 design (`experiments/e2e_wazuh/regress_final.py`): (mix) config real-time > cache not real-time > cache/keys real-time, 5 tenants x 4 files per level, old and new code; (main) E1 and E5b workloads with the released code.
- Predictions: files in cache/keys alert 0/20 with the old code and 20/20 with the new; main: 20/20 roots covered and every probe reported by Wazuh or the bridge, as in run 2.
- E14 RESULT (raw/final_wsl, 01:08-01:34; analysis/analyze_final.py). All predictions held. Mix: cache/keys 0/20 with the old code, 20/20 with the new; config 20/20 and cache 0/20 (by policy) in both. Main: 20/20 roots covered, median 28.4 s, max 47.8 s; Wazuh or bridge 360/360 probes. E5b workload, in restart windows: syscheck 142/304 creations and 59/152 deletions, bridge 304/304 and 152/152. Outside windows syscheck 1334/1400 and 638/700 (short-lived files, M5). One run.
- The lab was restored: ossec.conf md5 40947af0..., installed code and policy unchanged, test folders removed, instances stopped.
- E8b (raw/e8b_minroots_final.json): root selection re-timed with the released code, same inputs and root counts: 10^6 paths 7.47 s (evaluated code in the same session: 7.78 s). Replaces 7.45 s; slope 1.24 (was 1.19).
- 2026-12-18: the user chose manuscript_cose/ (the other agent's rewrite) as the main paper. Verified before adoption: R2 (4,212 operations) and R3 (1,344 operations, 3,081 linked records) rebuilt from raw captures with identical output; S1, J1, restart diagnostic, strict timestamp counts (186->185, 200->198, union 357/360; E14 union 357/360), run-boundary counts (97/170, 13/85) and enumeration (50,440) recomputed. No discrepancy in any result.

### 2026-12-18: E15, maintained-list control for Q1 (entry written BEFORE any run)
- Question (revision checklist item 6): how much of Q1's native loss comes from restarts and activation that a maintained list would share, and how much does the bridge add?
- Design: `experiments/e2e_wazuh/list_control.py`, Testbed A, Wazuh 4.14.1. Q1 workload (20 directories 15 s apart, 18 probes each). Arms: list (path added at mkdir, no discovery, no bridge, same writer and restart policy) and autofim (service with the Q1 run 2 build). Order list, autofim, autofim, list. Scoring: `analysis/analyze_list_control.py`, the Q1 rules.
- Primary outcome: probes with a native alert, and with any alert, out of 360 per run. All four runs are reported. A run is excluded only for a harness failure (recorded here), never for its result.
- Predictions: native counts of list and autofim are similar (within about 20 of 360); the list has no other evidence, so its total is its native count; autofim with the bridge reports about 360.
- Precondition: start only when the host is quiet, because the earlier X2 run was invalidated by contention. A short smoke test checks the harness first; its data is not used.
- E15 smoke test 1 (12:50-12:59): **harness failure**, not used. The launch script's loop variable `$n` collided with its integer parameter `$N` (PowerShell ignores case), so the manager instance was never started, the agent could not become ready and the first apply rolled back. Fixed, and a connection check was added. Agent configuration, policy and code were restored (checksums equal). Data moved to `raw/list_control_smoke_failed1`.
- E15 smoke test 2 (13:00-13:01): **harness failure**, not used. It stopped before any probe because `/lab/ctl/s1` was left from smoke test 1. Repeated with a new name prefix. Data in `raw/list_control_smoke_failed2`.
- E15 smoke test 3 (13:03-13:17, 2 directories per arm): harness passed. Both arms activated, managed blocks were equal apart from names, state was restored. Its data (`raw/list_control_smoke`) is not used as a result. The design and predictions above are unchanged. Full run started next, order list, autofim, autofim, list.
b80e886913564af3 *experiments/e2e_wazuh/list_control.py
6ac78a5b1d4d2297 *experiments/e2e_wazuh/e2e_run.py
6114aa4371f86e7b *analysis/analyze_list_control.py
- E15 full run (2026-12-18 13:18-14:05): **completed, all four runs kept**. Host CPU mean 13 %, max 58 %. Agent configuration, policy and code restored (checksums equal). Script hashes unchanged from before the run. Summary: `datasets/processed/list_control_summary.txt`; raw data: `raw/list_control/`.

  | Run | Arm | Native /360 | Any alert /360 | Native, 10 ms rule | Any, 10 ms rule | Median coverage (s) | Median window (s) |
  |---|---|---|---|---|---|---|---|
  | r1 | list | 191 | 191 | 190 | 190 | 26.1 | 8.3 |
  | r2 | autofim | 192 | 360 | 192 | 358 | 26.6 | 8.3 |
  | r3 | autofim | 194 | 360 | 194 | 360 | 26.3 | 8.3 |
  | r4 | list | 206 | 206 | 206 | 206 | 23.9 | 7.3 |

- Reading: predictions held. All 20 directories were covered in every run, with nine restarts each. No probe written before coverage and outside a restart had a native alert (list 0/134 and 0/133; autofim 0/133 and 0/134). The native counts of the two arms are similar, so the list shares AutoFIM's native losses, and the difference in the total comes from the journal.
- Limits: two runs per arm, one host, no significance test. The last list run was higher (206) and had shorter windows; we did not isolate why. The list was told of each path at mkdir, which is the best case for provisioning. A list applied before the directory exists was not tested.

_Entries about manuscript preparation, funding and authorship are omitted from this public copy. All experiment entries are included._
