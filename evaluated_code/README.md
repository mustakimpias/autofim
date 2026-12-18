# Code versions used in the experiments

The released code is in `src/`. The folders here are byte copies of what was installed on the lab agents (`/opt/autofim`), taken on 2026-12-18.

| Version | Used for |
|---|---|
| `2026-12-15/` | AutoFIM runs on Testbed A from 15 December: run 2 (E1-A2), E5b run 2 and the multi-agent experiment (M1) |
| `2026-12-17/` | A1, A2 (`raw/x_wsl`) and X3 (`raw/x3_wsl`) on Testbed A |

Not archived byte for byte:
- Run 1 on Testbed A used the version just before `2026-12-15/`; the defects found in that run were fixed in between (ledger C4, C5).
- The component experiments (E2, E4, E6-E8, E10) finished shortly before the `2026-12-15/` copy was installed. We believe the code is the same apart from the live readiness check, which a mock agent does not use, but no copy from that moment exists.
- The osquery runs used the current code without `strict.py` and its hooks, which act only when a policy lists `prohibited` paths.

What changed after the experiments:
- policy reload and hard prohibitions in the cover (in `2026-12-17/`), the osquery backend, strict mode;
- 2026-12-18: `minimal_roots` and the daemon's coverage check now let the deepest entry decide, as Wazuh does. Plans with one attribute class, which is what every experiment used, are identical (20,000 random cases). Experiment E14 (`raw/final_wsl`) repeats the main live workloads with the released code.
