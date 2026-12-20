"""E15: maintained-list control for Q1. Scored with the Q1 rules (analyze_e2e.autofim_breakdown)."""
import glob
import os
import sys

import numpy as np
import pandas as pd

import analyze_e2e as e2e

RAW = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", "raw",
                   sys.argv[1] if len(sys.argv) > 1 else "list_control")


def main():
    al = e2e.load_alerts(os.path.join(RAW, "manager_alerts.json"))
    load = pd.read_csv(os.path.join(RAW, "host_load.csv"))
    print("host CPU %%: mean %.0f, max %.0f" % (load.cpu.mean(), load.cpu.max()))
    for d in sorted(x for x in glob.glob(os.path.join(RAW, "r*_*")) if os.path.isdir(x)):
        pr, cov = e2e.autofim_breakdown(d, al)
        m = e2e.jl(os.path.join(d, "autofim_metrics.jsonl"))
        w = e2e.windows_from_metrics(m)
        w = [x for x in w if x[1] > pr.t.min() - 1 and x[0] < pr.t.max()]
        either = pr.wazuh | pr.bridge
        print("\n%s: native %d, bridge %d, either %d of %d" % (os.path.basename(d), pr.wazuh.sum(), pr.bridge.sum(), either.sum(), len(pr)))
        print("  covered %d/20, median %.1f s, p95 %.1f, max %.1f; %d restarts, window median %.1f s" % (
            len(cov), cov.median(), cov.quantile(.95), cov.max(), len(w), np.median([b - a for a, b in w])))
        for (after, inwin), g in pr.groupby(["after_cov", "in_win"]):
            print("  %s coverage, %s restart: native %d/%d, either %d/%d" % (
                "after" if after else "before", "in" if inwin else "outside", g.wazuh.sum(), len(g),
                (g.wazuh | g.bridge).sum(), len(g)))
        # stricter timestamp rule of Q1: at most 10 ms of negative skew
        s = [e2e.first(al, p, t_min=t - 0.01) is not None for p, t in zip(pr.path, pr.t)]
        print("  native with the 10 ms rule: %d" % sum(s))


if __name__ == "__main__":
    main()
