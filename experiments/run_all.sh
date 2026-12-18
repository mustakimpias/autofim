#!/usr/bin/env bash
# Re-run the component suites (3 in parallel, then idle overhead alone).
cd "$(dirname "$0")"
mkdir -p ../logs
python exp_runner.py accuracy        > ../logs/runA.txt 2>&1 &
python exp_runner.py churn ablation  > ../logs/runB.txt 2>&1 &
python exp_runner.py sensitivity     > ../logs/runC.txt 2>&1 &
wait
python exp_runner.py idle            > ../logs/runD.txt 2>&1
echo done
