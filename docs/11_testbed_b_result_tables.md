# Result tables of studies R2 and R3 (Testbed B)

- `datasets/fim_handover_r2/measured-derived/`: R2, Wazuh 4.14.1 and 4.14.11, 12 installations, 4,212 operations. `operations.csv` has one row per file operation, including misses; `receipts.csv` one row per linked manager record; `analysis/` the summaries and paired effects.
- `datasets/fim_handover_r3/results/`: R3, paired delivery on one guest pair, six periods. `operations.csv` has 936 core operations and 408 workload sequences; `receipts.csv` every linked record. `python datasets/fim_handover_r3/audit_result.py` re-checks the join and the main counts.
- `analysis/handover.py` and `analysis/delivery.py` draw the figures from these tables.

Times ending in `_ns` are integer Unix nanoseconds. Agent minus manager clock offsets are given as lower and upper bounds; their midpoint is added to manager times.

Not included: the raw guest captures, guest logs, and the provisioning and driver scripts. The tables can therefore be re-analysed, but not rebuilt from raw captures, with this repository alone.
