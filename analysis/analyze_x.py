"""Analysis for the A*-revision experiments (datasets/raw/x_wsl).

A1 (plant-before-coverage): per configuration, how many files planted in a
directory before its root was active were ever reported to the manager, by
syscheck (rule 554 "added") or by the coverage-gap bridge (rule 100500).

A2 (reconfiguration window): operations in an already-monitored root that fall
inside an AutoFIM restart window, and whether they were reported by syscheck or
the bridge.

Outputs: datasets/processed/x_*.csv, tables/x_a1.tex, tables/x_a2.tex,
tables/numbers_x.tex.
"""
import glob
import json
import os
from datetime import datetime

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "datasets", "raw", "x_wsl")
PROC = os.path.join(ROOT, "datasets", "processed")
TAB = os.path.join(ROOT, "tables")


def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def load_alerts(path):
    """-> syscheck_added: {path: [t]}, bridge: {path: [t]} (rule 100500/100501)."""
    sc, br = {}, {}
    sf = os.path.join(RAW, "run_start.txt")       # ignore alerts from earlier runs
    t_start = float(open(sf).read().strip()) if os.path.exists(sf) else 0.0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"/lab/' not in line:
                continue
            try:
                a = json.loads(line)
            except ValueError:
                continue
            if ts(a["timestamp"]) < t_start:
                continue
            s = a.get("syscheck")
            rid = (a.get("rule") or {}).get("id")
            if s and rid == "554" and s.get("event") == "added" and s.get("path", "").startswith("/lab/"):
                sc.setdefault(s["path"], []).append(ts(a["timestamp"]))
            elif a["rule"]["id"] in ("100500", "100501"):
                p = (a.get("data") or {}).get("path")
                if p:
                    br.setdefault(p, []).append(ts(a["timestamp"]))
    return sc, br


def jl(p):
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()] if os.path.exists(p) else []


def fmt(x, nd=1):
    return "--" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:.{nd}f}"


ARM_NAMES = {
    "recursive": "Recursive parent",
    "wildcard": "Wildcard (default $F$)",
    "explicit": "Maintained explicit list (restart)",
    "autofim": "AutoFIM + bridge",
}


def a1(sc, br, N):
    rows = []
    for arm in ("recursive", "wildcard", "explicit", "autofim"):
        f = os.path.join(RAW, f"a1_{arm}_ops.csv")
        if not os.path.exists(f):
            continue
        ops = pd.read_csv(f)
        planted = ops[ops.op == "plant"]
        n = len(planted)
        det_sc = sum(1 for p in planted.path if p in sc)
        det_br = sum(1 for p in planted.path if p in br)
        reported = sum(1 for p in planted.path if p in sc or p in br)
        rows.append({"Configuration": ARM_NAMES[arm], "Planted": n,
                     "Syscheck (554)": f"{det_sc}/{n}", "Bridge (100500)": f"{det_br}/{n}",
                     "Reported": f"{reported}/{n}", "Silent": f"{n - reported}/{n}"})
        k = {"recursive": "Rec", "wildcard": "Wild", "explicit": "List", "autofim": "AF"}[arm]
        N[f"AOne{k}Syscheck"] = f"{det_sc}/{n}"
        N[f"AOne{k}Bridge"] = f"{det_br}/{n}"
        N[f"AOne{k}Reported"] = f"{reported}/{n}"
        N[f"AOne{k}Silent"] = f"{n - reported}/{n}"
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(PROC, "x_a1.csv"), index=False)
    lines = ["\\begin{table}[t]", "\\centering",
             "\\caption{Plant-before-coverage (A1): 30 payload files, each written by an "
             "unprivileged user into a directory before its monitoring root is active. "
             "\\emph{Silent} files reach neither syscheck nor the bridge. A restart-based baseline "
             "(the maintained explicit list) absorbs planted files silently; the coverage-gap "
             "bridge is what lets AutoFIM report them.}",
             "\\label{tab:x_a1}", "\\footnotesize", "\\setlength{\\tabcolsep}{4pt}",
             "\\begin{adjustbox}{max width=\\columnwidth}",
             "\\begin{tabular}{lrrrrr}", "\\toprule",
             " & ".join(df.columns) + " \\\\", "\\midrule"]
    for _, r in df.iterrows():
        lines.append(" & ".join(str(v) for v in r.values) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}", "\\end{table}"]
    open(os.path.join(TAB, "x_a1.tex"), "w", encoding="utf-8").write("\n".join(lines) + "\n")


def a2(sc, br, N):
    f = os.path.join(RAW, "a2_ops.csv")
    if not os.path.exists(f):
        return
    ops = pd.read_csv(f)
    m = jl(os.path.join(RAW, "autofim_metrics.jsonl"))
    t0, t1 = ops.t.min(), ops.t.max()
    wins = [(x["t"] - x["dur"], x["t"]) for x in m
            if x.get("ev") == "apply" and x.get("restarted") and t0 - 120 <= x["t"] <= t1 + 120]
    # Same rule as E5/E5b: same path and action, no earlier than 1 s before the operation.
    import analyze_e2e as e2e
    wins = [(a, b) for a, b in wins if ((ops.t >= a) & (ops.t <= b)).any()]
    d = e2e.classify_ops(ops, e2e.load_alerts(os.path.join(RAW, "manager_alerts.json")), wins)
    rows = []
    for op in ("create", "delete"):
        for label, inw in (("in restart window", True), ("outside", False)):
            g = d[(d.op == op) & (d.in_window == inw)]
            n, wz, bgm = len(g), int(g.syscheck.sum()), int(g.bridge_alert.sum())
            either = int((g.syscheck | g.bridge_alert).sum())
            rows.append({"Op": op, "When": label, "N": n, "Syscheck": f"{wz}/{n}",
                         "Bridge (mgr)": f"{bgm}/{n}", "Reported": f"{either}/{n}"})
            if op == "create":
                tag = "In" if inw else "Out"
                N[f"ATwo{tag}Syscheck"] = f"{wz}/{n}"
                N[f"ATwo{tag}Bridge"] = f"{bgm}/{n}"
                N[f"ATwo{tag}Reported"] = f"{either}/{n}"
    N["ATwoWindows"] = str(len(wins))
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(PROC, "x_a2.csv"), index=False)
    lines = ["\\begin{table}[t]", "\\centering",
             "\\caption{Reconfiguration window (A2): file operations every 0.2\\,s in an "
             "already-monitored root while AutoFIM reconfigures the agent. Operations inside a "
             "restart window are largely missed by syscheck but recovered by the bridge.}",
             "\\label{tab:x_a2}", "\\footnotesize", "\\setlength{\\tabcolsep}{4pt}",
             "\\begin{adjustbox}{max width=\\columnwidth}",
             "\\begin{tabular}{llrrrr}", "\\toprule",
             " & ".join(df.columns) + " \\\\", "\\midrule"]
    # Paper table: creates only; the delete rows stay in the CSV.
    for _, r in df[df.Op == "create"].iterrows():
        lines.append(" & ".join(str(v) for v in r.values) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}", "\\end{table}"]
    open(os.path.join(TAB, "x_a2.tex"), "w", encoding="utf-8").write("\n".join(lines) + "\n")


def main():
    N = {}
    sc, br = load_alerts(os.path.join(RAW, "manager_alerts.json"))
    N["XAlerts"] = str(sum(len(v) for v in sc.values()) + sum(len(v) for v in br.values()))
    a1(sc, br, N)
    a2(sc, br, N)
    with open(os.path.join(TAB, "numbers_x.tex"), "w", encoding="utf-8") as fh:
        fh.write("% generated by analysis/analyze_x.py -- do not edit\n")
        for k, v in sorted(N.items()):
            fh.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
    json.dump(N, open(os.path.join(PROC, "x_report.json"), "w"), indent=1)
    print(json.dumps(N, indent=1))


if __name__ == "__main__":
    main()
