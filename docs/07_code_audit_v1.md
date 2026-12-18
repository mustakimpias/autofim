# 7. Code audit of the original v1 script (`src/linux/auto_fim_v1_original.sh`)

The 18 issues listed in the assignment (§10) are checked below.
- **E** = confirmed by execution (Table `audit`, `datasets/raw/e11a_audit_v1_v2.json`).
- **R** = confirmed by reading the code.

| # | Issue | Verdict | Evidence | v2 remedy |
|---|---|---|---|---|
| 1 | Only first-level directories | Confirmed (R). Not a coverage bug: each entry uses recursion 256, so descendants are covered. It is a policy-expressiveness limit. | `find -maxdepth 1` | Pattern policy with `**`, depth bound |
| 2 | Spaces in names | **Confirmed (E)**: `My Documents` became the two entries `…/My` and `Documents` | C03 | No shell word-splitting; paths are Python strings |
| 3 | Special characters → invalid XML | **Confirmed (E)**: `R&D` produced an unparsable file | C04 | XML escaping; control characters rejected; full parse before install |
| 4 | Rewrites unchanged entries | Confirmed (E) | R01 | Byte-identical check; no write |
| 5 | Restart without change | **Confirmed (E)**: 5/5 runs restarted | R01 | Change-aware; restart only on commit |
| 6 | No validation | Confirmed (R) | — | `validate()` plus agent health check |
| 7 | No backup/rollback | Confirmed (R) | — | Hashed backups, journal, rollback |
| 8 | Concurrent runs race | Confirmed (E): 10 runs → 10 restarts. Final file correct only because the runs were identical. | R02 | Exclusive lock; later runs see no change |
| 9 | Temp files in `/tmp` with predictable `$$` names | Confirmed (R). Root writes to a predictable path in world-writable `/tmp` (symlink-attack risk). | — | `mkstemp` in the config directory |
| 10 | Ownership/permissions not preserved | Confirmed (R): `mv` of a root-created `/tmp` file leaves root:root and umask mode instead of the original `root:wazuh 0660`. Not executable on Windows. | — | chmod/chown copied before `os.replace` |
| 11 | Missing / duplicated / malformed markers | **Confirmed (E)**. Missing markers: nothing written, but restart. **Missing END marker: the rest of the file is truncated.** Duplicated START: tolerated. | C06–C08 | Fail closed; optional explicit insertion |
| 12 | Deleted/renamed dirs not managed | Partly: the block is regenerated each run, so deletions disappear at the next run. Between runs, Wazuh holds a root that no longer exists. | R | Events + reconciliation remove entries |
| 13 | Restart interrupts monitoring | Confirmed by Wazuh docs: changes while the agent is down are not reported | docs | Fewer restarts, spacing, bridge |
| 14 | Short-lived dirs missed | Confirmed (by design of polling) | E2 short-lived column | Event mode + bridge (partial) |
| 15 | Redundant entries under a recursively monitored parent | **Confirmed**. The original config already monitored `/home/mustakim-pias` recursively in real time, so every v1 entry was redundant. | `ossec.conf` from the assignment | Static-coverage dedup (Alg. 1) |
| 16 | `sort` → not strictly linear | Confirmed: O(n log n) | R | Complexity stated correctly |
| 17 | Linux/Windows differences | Confirmed: Windows deletion typing, `max_fd_win_rt` | C1 campaign | Untyped-delete handling; budget |
| 18 | Manuscript describes unimplemented mechanisms | **Confirmed**: backup, rollback, escaping, validation, batching, recursive scan, hash comparison, `autofim_log.txt` | manuscript vs code | New paper describes only what exists |

Additional findings:
- **19. The cron job ran a user-writable script as root.** The script lived in `/home/mustakim-pias/AutoFIM/`, so any process running as that user could gain root. v2 installs root-owned code under `/opt/autofim` and runs it from a hardened systemd unit.
- **20. Unquoted `$DIRS` glob-expands.** A directory named `*` expands to every file in the current directory. NTFS forbids `*` in names, so this could not be executed here; it is confirmed by reading the code.
