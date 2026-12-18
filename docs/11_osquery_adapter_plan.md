# Plan: AutoFIM adapter for osquery (second monitor)

Status: planned, starts after the X2/X3/X4 campaign finishes and is analysed.
Goal: show that (1) scope lag is a property of watch-based FIM, not a Wazuh quirk,
and (2) AutoFIM's scope synthesis carries over to a second monitor unchanged.

## 0. Gate: read X4 first (decides the scope of this work)

X4 (`experiments/crosstool/x4_run.py`) already runs osquery `file_events` with the
pattern `<base>/%/config/%%`, with and without `--config_refresh=60`, and measures
onset, new-directory coverage and restart loss. Before writing any adapter code:

| X4 osquery outcome | Consequence for this plan |
|---|---|
| New matching dirs **not** covered until restart/refresh (lag exists) | Full plan: adapter + lag/restart experiments (steps 1-4). |
| Covered only after `config_refresh` | Full plan; the native baseline becomes "refresh every R s", and AutoFIM's lever is a targeted refresh instead of a restart. |
| Covered immediately (no lag) | No adapter. Report osquery as a measured counter-example in the cross-tool section and narrow the claim. |
| osquery arm failed / skipped on WSL | Fix the arm first (install, inotify limits, event publisher flags) and re-run X4-osquery alone. |

Rule: the paper's claim about osquery follows the X4 measurement, not the documentation.

## 1. Adapter code (small; the algorithms are not touched)

Only the configuration writer and the agent controller are Wazuh-specific today:

- `confxml.py` `Reconfigurator`: XML marker block in `ossec.conf`.
- `agent.py` `SystemdAgent`: restarts `wazuh-agent`, verifies via `ossec.log`.

New files:

- `src/autofim/osq.py`:
  - `OsqueryConfig`: renders the managed entries into one named `file_paths` category
    (e.g. `"autofim"`), leaving other categories untouched. Same transaction steps as
    the XML path: lock, render, skip if byte-identical, validate (JSON parse +
    schema check), hashed backup, write-ahead journal, temp file + fsync + atomic
    replace, apply, verify, roll back on failure.
  - Attributes: osquery has no per-path `report_changes`/`check_*`, so the attribute
    classes collapse to one class. `excludes` map to `exclude_paths`.
  - Recursion: osquery uses `%%` for recursive. Entries become `<root>/%%`.
- `agent.py`: `OsqueryAgent(AgentController)` with two apply modes:
  - `restart`: `systemctl restart osqueryd`, verified by the daemon being active and
    the first scheduled result after the restart.
  - `refresh`: rely on `--config_refresh` (or a forced refresh, if the X4 run shows
    one is available) and verify that the new path appears in `osquery_events`/
    `file_events` metadata. Which mode is used depends on X4.
- `cli.py` / `daemon.py`: a `--backend {wazuh,osquery}` switch that picks the writer
  and controller. Discovery, policy, `roots.py` (minimal roots, budgeted DP,
  prohibitions) and the bridge stay identical.
- Bridge: write the same JSON-lines journal; for osquery, collect it with a second
  osquery `file_paths` entry on the journal file or read it directly in the harness.
  (No manager rules exist; scoring is local.)

Tests (`tests/test_osq.py`): render/round-trip, idempotence (no write when unchanged),
rollback on invalid JSON, crash-recovery via the journal, and the existing
`roots.py` brute-force tests run unchanged against the new backend's entry format.

## 2. Experiments (same workload as Testbed A, fresh namespaces)

Run on the WSL2 lab, in its own instance so it cannot disturb the Wazuh agent.
Same scoring rule as the paper: exact path + action, timestamped no earlier than
1 s before the operation.

| ID | Question | Arms | Workload |
|---|---|---|---|
| O1 | Scope lag | explicit roots, recursive parent, `%` pattern (default), `%` pattern + refresh R, AutoFIM-osquery | 20 new dirs, 15 s apart, 18 probes 0.05-330 s after mkdir (as M1) |
| O2 | Files existing at onset | pattern + restart/refresh, AutoFIM-osquery | pre-coverage files, as M2 |
| O3 | Apply window | AutoFIM-osquery, apply mode from X4 | writer every 0.2 s, 10 AutoFIM-triggered applies (as E5b) |
| O4 | Excess scope | recursive parent vs AutoFIM | `*/uploads` negative controls; count records there |

Each arm: at least 2 seeds; whole-block bootstrap for differences, as elsewhere.

## 3. Analysis and paper

- `analysis/analyze_osq.py` -> `tables/numbers_osq.tex`, `figures/osq_coverage.pdf`
  (same style as `e2e_coverage.pdf`, via `plotstyle.py`).
- Manuscript: a new subsection "Beyond Wazuh: osquery" in Evaluation (Q6), and the
  osquery row of the cross-tool table changes from D/I to M. Claims change from
  "Wazuh" to "watch-based FIM (Wazuh, osquery)" only where O1-O3 support them.
- Ledger entry for every run, including failed or discarded ones.

## 4. Effort and order

1. Analyse X4 and apply the gate (about 1 hour).
2. Adapter + tests (about half a day).
3. O1-O4 runs, unattended (a few hours of lab time).
4. Analysis, figure and text (about half a day), then trim the paper to 13 body pages
   together with the X2/X3/X4 integration.

## Risks

- osquery's file events may need kernel features or inotify limits that differ on
  the WSL2 kernel; X4 will show this first.
- If osquery reloads paths without a restart, there may be no "restart window" to
  bridge (O3 would then report a smaller or zero window, which is itself a finding).
- osquery file events carry no baseline; the "silent baseline" result (M2) may not
  transfer. Report what is measured, do not generalise M2 beyond Wazuh without data.
