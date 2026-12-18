"""Multi-agent end-to-end analysis: N = 1, 2, 4, 8 agents run the AutoFIM
workload simultaneously against one Wazuh 4.14.1 manager.

Alerts are matched by (agent name, path) because every agent uses the same
directory names.  Outputs: datasets/processed/e2e_multi_*.csv,
tables/e2e_multi.tex, tables/numbers_multi.tex.
"""
import glob
import json
import os
from datetime import datetime

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "datasets", "raw", "e2e_multi")
PROC = os.path.join(ROOT, "datasets", "processed")
TAB = os.path.join(ROOT, "tables")


def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def load_alerts(path):
    """-> {(agent, path): [(t, source)]} for /lab paths."""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"/lab/auto/m' not in line:
                continue
            try:
                a = json.loads(line)
            except ValueError:
                continue
            ag = a.get("agent", {}).get("name")
            sc = a.get("syscheck")
            if sc and sc.get("event") == "added":
                out.setdefault((ag, sc["path"]), []).append((ts(a["timestamp"]), "wazuh"))
            elif a["rule"]["id"] in ("100500", "100501"):
                p = (a.get("data") or {}).get("path")
                if p:
                    out.setdefault((ag, p), []).append((ts(a["timestamp"]), "bridge"))
    return out


def jl(p):
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()] if os.path.exists(p) else []


def fmt(x, nd=1):
    return "--" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:.{nd}f}"


def main():
    al = load_alerts(os.path.join(RAW, "manager_alerts.json"))
    rows, per_agent = [], []
    N = {}
    for lvl in (1, 2, 4, 8):
        d = os.path.join(RAW, f"N{lvl}")
        agents = sorted(x for x in os.listdir(d) if os.path.isdir(os.path.join(d, x)))
        covs, probes, restarts, trs = [], [], 0, []
        for ag in agents:
            ops = pd.read_csv(os.path.join(d, ag, "autofim_ops.csv"))
            t0, t1 = ops.t.min(), ops.t.max()
            m = [x for x in jl(os.path.join(d, ag, "autofim_metrics.jsonl")) if t0 - 60 <= x.get("t", x.get("ts", 0)) <= t1 + 60]
            cov = {x["path"]: x["ts"] for x in m if x.get("ev") == "covered"}
            wins = [(x["t"] - x["dur"], x["t"]) for x in m if x.get("ev") == "apply" and x.get("restarted")]
            restarts += len(wins)
            trs += [x["dur"] for x in m if x.get("ev") == "apply" and x.get("restarted") and not x.get("rolled_back")]
            mk = ops[ops.op == "mkdir"].set_index("path")["t"]
            ac = [cov[p] - mk[p] for p in mk.index if p in cov]
            covs += ac
            for r in ops[ops.op == "create"].itertuples():
                dirp = os.path.dirname(r.path)
                hits = al.get((ag, r.path), [])
                after = dirp in cov and r.t > cov[dirp]
                inwin = any(a <= r.t <= b for a, b in wins)
                probes.append({"N": lvl, "agent": ag, "after_cov": after, "in_win": inwin,
                               "wazuh": any(h[1] == "wazuh" for h in hits),
                               "bridge": any(h[1] == "bridge" for h in hits)})
            per_agent.append({"N": lvl, "agent": ag, "dirs": len(mk), "covered": len(ac),
                              "cov_median_s": np.median(ac) if ac else np.nan, "restarts": len(wins)})
        P = pd.DataFrame(probes)
        res = pd.read_csv(os.path.join(d, "manager_resources.csv"))
        an = res[res.daemon == "wazuh-analysisd"]
        rm = res[res.daemon == "wazuh-remoted"]
        db = res[res.daemon == "wazuh-db"]
        tot = res.groupby("t").cpu_percent.sum()
        either = (P.wazuh | P.bridge)
        post_out = P[P.after_cov & ~P.in_win]
        covs = np.array(covs)
        trs = np.array(trs)
        row = {"Agents": lvl, "New roots": f"{len(covs)}/{20 * lvl}",
               "Cov. med. (s)": fmt(np.median(covs)), "Cov. p95 (s)": fmt(np.percentile(covs, 95)),
               "Cov. max (s)": fmt(covs.max()),
               "Restarts": restarts, "$T_r$ med. (s)": fmt(np.median(trs)) if len(trs) else "--",
               "Reported (Wazuh or bridge)": f"{int(either.sum())}/{len(P)}",
               "Wazuh, post-cov. outside restarts": f"{int(post_out.wazuh.sum())}/{len(post_out)}",
               "Mgr CPU mean / max (\\%)": f"{tot.mean():.1f} / {tot.max():.1f}",
               "Mgr RSS max (MiB)": fmt(res.groupby("t").rss_bytes.sum().max() / 2**20, 0)}
        rows.append(row)
        k = {1: "One", 2: "Two", 4: "Four", 8: "Eight"}[lvl]
        N[f"M{k}CovMed"] = fmt(np.median(covs)); N[f"M{k}CovPnf"] = fmt(np.percentile(covs, 95)); N[f"M{k}CovMax"] = fmt(covs.max())
        N[f"M{k}Roots"] = f"{len(covs)}/{20 * lvl}"
        N[f"M{k}Reported"] = f"{int(either.sum())}/{len(P)}"
        N[f"M{k}PostOut"] = f"{int(post_out.wazuh.sum())}/{len(post_out)}"
        N[f"M{k}TrMed"] = fmt(np.median(trs)) if len(trs) else "--"
        N[f"M{k}TrMax"] = fmt(trs.max()) if len(trs) else "--"
        N[f"M{k}CpuMean"] = fmt(tot.mean()); N[f"M{k}CpuMax"] = fmt(tot.max())
        N[f"M{k}Restarts"] = str(restarts)
        P.to_csv(os.path.join(PROC, f"e2e_multi_probes_N{lvl}.csv"), index=False)
    pd.DataFrame(per_agent).to_csv(os.path.join(PROC, "e2e_multi_agents.csv"), index=False)
    T = pd.DataFrame(rows)
    T.to_csv(os.path.join(PROC, "e2e_multi_summary.csv"), index=False)
    cols = list(T.columns)
    lines = ["\\begin{table*}[t]", "\\centering",
             "\\caption{Multi-agent end-to-end experiment: $N$ agents (WSL2 instances) run the AutoFIM workload simultaneously (20 new roots each, 18 probes per root) against one Wazuh~4.14.1 manager. Cov.: time from \\texttt{mkdir} to verified coverage. Reported: probes that reached the manager as a syscheck or bridge alert. Manager CPU: sum over analysisd, remoted, wazuh-db, syscheckd and authd, in percent of one core, sampled every 2\\,s.}",
             "\\label{tab:e2e_multi}", "\\footnotesize", "\\setlength{\\tabcolsep}{4pt}",
             "\\begin{adjustbox}{max width=\\textwidth}", "\\begin{tabular}{r" + "r" * (len(cols) - 1) + "}",
             "\\toprule", " & ".join(cols) + " \\\\", "\\midrule"]
    for _, r in T.iterrows():
        lines.append(" & ".join(str(v) for v in r.values) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}", "\\end{table*}"]
    open(os.path.join(TAB, "e2e_multi.tex"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    with open(os.path.join(TAB, "numbers_multi.tex"), "w", encoding="utf-8") as fh:
        fh.write("% generated by analysis/analyze_multi.py -- do not edit\n")
        for k2, v in sorted(N.items()):
            fh.write(f"\\newcommand{{\\{k2}}}{{{v}}}\n")
    print(T.to_string())


if __name__ == "__main__":
    main()
