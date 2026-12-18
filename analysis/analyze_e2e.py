"""End-to-end Wazuh analysis (WSL2 testbed): joins agent-side operation logs
with manager alerts (alerts.json) and AutoFIM's own metrics.

Outputs: datasets/processed/e2e_*.csv, tables/e2e_*.tex, tables/numbers_e2e.tex,
figures/e2e_coverage.pdf.
"""
import csv
import json
import os
from datetime import datetime

import numpy as np
import pandas as pd

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "datasets", "raw")
PROC = os.path.join(ROOT, "datasets", "processed")
TAB = os.path.join(ROOT, "tables")
FIG = os.path.join(ROOT, "figures")
RT_LIMIT = 3.0  # an alert within 3 s of the operation counts as real-time detection

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plotstyle as ps
ps.apply()


def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def load_alerts(path):
    """-> dict path -> list of (t_alert, event, rule_id, source)."""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"/lab/' not in line:
                continue
            try:
                a = json.loads(line)
            except ValueError:
                continue
            rid = a["rule"]["id"]
            sc = a.get("syscheck")
            if sc and sc.get("path", "").startswith("/lab/"):
                out.setdefault(sc["path"], []).append((ts(a["timestamp"]), sc.get("event"), rid, "syscheck"))
                continue
            d = a.get("data") or {}
            if rid in ("100500", "100501") and d.get("path", "").startswith("/lab/"):
                out.setdefault(d["path"], []).append((ts(a["timestamp"]), d.get("action") or a.get("action"), rid, "bridge"))
    return out


def jl(p):
    if not os.path.exists(p):
        return []
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def rd(p):
    return pd.read_csv(p) if os.path.exists(p) else pd.DataFrame()


TOL = 1.0  # an alert may be credited to an operation only if t_alert >= t_op - TOL.
# Manager exports accumulate across runs and some paths were reused between runs, so a
# path-only join would credit alerts from an earlier run (found by an independent
# re-analysis of the E5b run-2 export). Agent and manager share one WSL2 kernel clock.


def first(al, path, src="syscheck", events=("added",), t_min=None):
    xs = [a for a in al.get(path, []) if a[3] == src and (events is None or a[1] in events)
          and (t_min is None or a[0] >= t_min)]
    return min(xs, key=lambda a: a[0]) if xs else None


# ------------------------------------------------------------------ E1
def e1(ops, al, metrics=None):
    """Per directory: real-time coverage onset and first report; per probe: detection."""
    rows, probes = [], []
    mk = ops[ops.op == "mkdir"].set_index(["arm", "trial"])["t"]
    cov = {}
    if metrics is not None:
        for m in metrics:
            if m.get("ev") == "covered":
                cov[m["path"]] = m["ts"]
    for (arm, trial), g in ops[ops.op == "create"].groupby(["arm", "trial"]):
        t_mk = mk.loc[(arm, trial)]
        det = []
        for _, r in g.sort_values("offset_s").iterrows():
            a = first(al, r.path, t_min=r.t - TOL)
            lat = a[0] - r.t if a else np.nan
            rt = bool(a) and lat <= RT_LIMIT
            det.append((r.offset_s, r.t, a is not None, lat, rt))
            probes.append({"arm": arm, "trial": trial, "offset_s": r.offset_s, "detected": a is not None,
                           "latency_s": lat, "realtime": rt})
        # real-time coverage onset: first offset after which every probe is detected in real time
        onset = np.nan
        for k in range(len(det)):
            if all(d[4] for d in det[k:]):
                onset = det[k][1] - t_mk
                break
        reported = [d[1] + d[3] - t_mk for d in det if d[2]]
        d0 = os.path.dirname(g.path.iloc[0])
        rows.append({"arm": arm, "trial": trial, "rt_onset_s": onset,
                     "first_report_s": min(reported) if reported else np.nan,
                     "probes": len(det), "detected": sum(d[2] for d in det), "realtime": sum(d[4] for d in det),
                     "autofim_covered_s": (cov[d0] - t_mk) if d0 in cov else np.nan,
                     "probe0_detected": det[0][2]})
    return pd.DataFrame(rows), pd.DataFrame(probes)


# ------------------------------------------------------------------ E3
def e3(ops, al):
    ev = {"create": ("added",), "modify": ("modified",), "delete": ("deleted",)}
    rows = []
    for _, r in ops.iterrows():
        # a path is reused per trial only once, so match the alert closest after the op
        xs = [a for a in al.get(r.path, []) if a[3] == "syscheck" and a[1] in ev[r.op] and a[0] >= r.t - 0.5]
        a = min(xs, key=lambda a: a[0]) if xs else None
        rows.append({"op": r.op, "detected": a is not None, "latency_ms": (a[0] - r.t) * 1000 if a else np.nan})
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ E5 / E5b
def windows_from_restarts(df):
    return [(r.t_cmd, r.t_rt_started if not np.isnan(r.t_rt_started) else r.t_ret) for r in df.itertuples()]


def windows_from_metrics(metrics):
    w = []
    for m in metrics:
        if m.get("ev") == "apply" and m.get("restarted"):
            w.append((m["t"] - m["dur"], m["t"]))
    return w


def classify_ops(ops, al, windows, bridge_file=None, preexisting=frozenset()):
    """Time-bounded, action-exact join. A 'create' op on a path that already existed
    (left over from an earlier run; the writer opens with 'w') is really an overwrite:
    it is marked `overwrite` and its native/bridge evidence is a modification."""
    bridged_local = set()
    if bridge_file:
        for b in jl(bridge_file):
            if b.get("ts", 0) >= ops.t.min() - TOL:
                bridged_local.add((b["path"], b["action"]))
    rows = []
    for r in ops.itertuples():
        inwin = any(a <= r.t <= b for a, b in windows)
        over = r.op == "create" and r.path in preexisting
        if r.op == "delete":
            nat, bact = ("deleted",), ("deleted",)
        elif over:
            nat, bact = ("modified",), ("modified",)
        else:
            nat, bact = ("added",), ("created",)
        cand = [a for a in al.get(r.path, []) if a[0] >= r.t - TOL]
        xs = [a for a in cand if a[3] == "syscheck" and a[1] in nat]
        bx = [a for a in cand if a[3] == "bridge" and (a[1] or "") in bact]
        rows.append({"op": r.op, "seq": getattr(r, "seq", -1), "overwrite": over, "in_window": inwin,
                     "syscheck": bool(xs), "bridge_alert": bool(bx),
                     "syscheck_lat": min(a[0] for a in xs) - r.t if xs else np.nan,
                     "bridge_lat": min(a[0] for a in bx) - r.t if bx else np.nan,
                     "bridge_local": any((r.path, b) in bridged_local for b in bact)})
    return pd.DataFrame(rows)


def tex(df, path, caption, label, colfmt):
    lines = ["\\begin{table}[t]", "\\centering", "\\caption{" + caption + "}", "\\label{" + label + "}",
             "\\footnotesize", "\\setlength{\\tabcolsep}{3pt}", "\\begin{adjustbox}{max width=\\columnwidth}",
             "\\begin{tabular}{" + colfmt + "}", "\\toprule", " & ".join(df.columns) + " \\\\", "\\midrule"]
    for _, r in df.iterrows():
        lines.append(" & ".join(str(v) for v in r.values) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}", "\\end{table}"]
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")


def fmt(x, nd=1):
    return "--" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:.{nd}f}"


# ------------------------------------------------------------------ AutoFIM breakdown
def autofim_breakdown(base, al):
    """Split AutoFIM-arm probes by (written before/after verified coverage) x
    (inside/outside an AutoFIM restart window); count Wazuh and bridge alerts."""
    m = jl(os.path.join(base, "autofim_metrics.jsonl"))
    ops = rd(os.path.join(base, "autofim_ops.csv"))
    cov = {x["path"]: x["ts"] for x in m if x.get("ev") == "covered"}
    w = windows_from_metrics(m)
    mk = ops[ops.op == "mkdir"].set_index("path")["t"]
    pr = ops[ops.op == "create"].copy()
    pr["dir"] = pr.path.map(os.path.dirname)
    pr["cov_t"] = pr.dir.map(cov.get)
    pr["after_cov"] = pr.t > pr.cov_t
    pr["in_win"] = pr.t.map(lambda t: any(a <= t <= b for a, b in w))
    pr["wazuh"] = [first(al, s, t_min=t - TOL) is not None for s, t in zip(pr.path, pr.t)]
    pr["bridge"] = [any(a[3] == "bridge" and (a[1] or "") == "created" and a[0] >= t - TOL
                        for a in al.get(s, [])) for s, t in zip(pr.path, pr.t)]
    covs = pd.Series({d: cov[d] - mk[d] for d in mk.index if d in cov})
    return pr, covs


def _main_breakdown(N):
    rows, covtxt = [], []
    for tag, nm, base in (("run 1", "One", os.path.join(RAW, "e2e_wsl")), ("run 2", "Two", os.path.join(RAW, "e2e_wsl_rerun"))):
        if not os.path.exists(os.path.join(base, "autofim_ops.csv")):
            continue
        al = load_alerts(os.path.join(base, "manager_alerts.json"))
        pr, covs = autofim_breakdown(base, al)
        pr.to_csv(os.path.join(PROC, f"e2e_autofim_probes_{nm.lower()}.csv"), index=False)
        N[f"EAF{nm}CovMed"] = fmt(covs.median()); N[f"EAF{nm}CovPnf"] = fmt(covs.quantile(.95)); N[f"EAF{nm}CovMax"] = fmt(covs.max())
        for (after, inwin), g in pr.groupby(["after_cov", "in_win"]):
            key = ("Post" if after else "Pre") + ("In" if inwin else "Out")
            N[f"EAF{nm}{key}Wazuh"] = f"{int(g.wazuh.sum())}/{len(g)}"
            N[f"EAF{nm}{key}Bridge"] = f"{int(g.bridge.sum())}/{len(g)}"
            N[f"EAF{nm}{key}Either"] = f"{int((g.wazuh | g.bridge).sum())}/{len(g)}"
            rows.append({"Run": tag, "Probe written": ("after" if after else "before") + " cov., " + ("in" if inwin else "outside") + " restart",
                         "N": len(g), "Wazuh alert": f"{int(g.wazuh.sum())}/{len(g)}",
                         "Bridge alert": f"{int(g.bridge.sum())}/{len(g)}" if nm == "Two" else "n/a",
                         "Either": f"{int((g.wazuh | g.bridge).sum())}/{len(g)}" if nm == "Two" else "n/a"})
        covtxt.append(f"{tag}: median {fmt(covs.median())}\\,s, p95 {fmt(covs.quantile(.95))}\\,s, max {fmt(covs.max())}\\,s")
    tex(pd.DataFrame(rows), os.path.join(TAB, "e2e_autofim.tex"),
        "End-to-end AutoFIM arm (shipped systemd settings: hybrid, 2\\,s debounce, 30\\,s minimum restart spacing; 20 new roots per run). "
        "Time from \\texttt{mkdir} to verified coverage: " + "; ".join(covtxt) + ". "
        "Probes are split by whether they were written before or after their directory's verified coverage (cov.), and inside or outside an AutoFIM-triggered restart window. "
        "Bridge alerts exist only in run 2 (bridge rules were not loaded in run 1).",
        "tab:e2e_autofim", "llrrrr")


def main():
    N = {}
    A = os.path.join(RAW, "e2e_wsl")
    B = os.path.join(RAW, "e2e_wsl_rerun")
    W = os.path.join(RAW, "e2e_wsl_wild300")
    al_a = load_alerts(os.path.join(A, "manager_alerts.json"))
    al_b = load_alerts(os.path.join(B, "manager_alerts.json")) if os.path.exists(os.path.join(B, "manager_alerts.json")) else {}
    al_w = load_alerts(os.path.join(W, "manager_alerts.json")) if os.path.exists(os.path.join(W, "manager_alerts.json")) else al_b

    # ---- E1
    parts = []
    d1, p1 = e1(rd(os.path.join(A, "native_ops.csv")), al_a)
    d1["run"] = "default frequency (43200 s)"
    parts.append(d1)
    if os.path.exists(os.path.join(W, "wild300_ops.csv")):
        dw, _ = e1(rd(os.path.join(W, "wild300_ops.csv")), al_w)
        dw["arm"] = "wildcard (F=300 s)"
        dw["run"] = "frequency 300 s"
        parts.append(dw)
    ma = jl(os.path.join(A, "autofim_metrics.jsonl"))
    da, _ = e1(rd(os.path.join(A, "autofim_ops.csv")), al_a, ma)
    da["arm"] = "AutoFIM (run 1)"
    da["run"] = "run 1 (includes setup rollbacks)"
    parts.append(da)
    if os.path.exists(os.path.join(B, "autofim_ops.csv")):
        mb = jl(os.path.join(B, "autofim_metrics.jsonl"))
        db, _ = e1(rd(os.path.join(B, "autofim_ops.csv")), al_b, mb)
        db["arm"] = "AutoFIM (run 2)"
        db["run"] = "run 2"
        parts.append(db)
    E1 = pd.concat(parts, ignore_index=True)
    E1.to_csv(os.path.join(PROC, "e2e_e1_dirs.csv"), index=False)
    rows = []
    order = ["explicit", "recursive", "wildcard", "wildcard (F=300 s)", "AutoFIM (run 1)", "AutoFIM (run 2)"]
    names = {"explicit": "Explicit list (sibling root)", "recursive": "Recursive parent",
             "wildcard": "Wildcard, default $F$=43\\,200\\,s", "wildcard (F=300 s)": "Wildcard, $F$=300\\,s",
             "AutoFIM (run 1)": "AutoFIM, run 1", "AutoFIM (run 2)": "AutoFIM, run 2"}
    for arm in order:
        x = E1[E1.arm == arm]
        if x.empty:
            continue
        on = x.rt_onset_s.dropna()
        rows.append({"Configuration": names[arm], "Dirs": len(x),
                     "RT-covered": f"{len(on)}/{len(x)}",
                     "Onset med. (s)": fmt(on.median()) if len(on) else "--",
                     "Onset max (s)": fmt(on.max()) if len(on) else "--",
                     "Probes det.": f"{int(x.detected.sum())}/{int(x.probes.sum())}",
                     "1st probe det.": f"{int(x.probe0_detected.sum())}/{len(x)}"})
        key = arm.replace(" ", "").replace("(", "").replace(")", "").replace("=", "").replace(".", "").replace("1", "One").replace("2", "Two").replace("3", "Three").replace("0", "Zero")
        N[f"EOne{key}RT"] = f"{len(on)}/{len(x)}"
        N[f"EOne{key}OnsetMed"] = fmt(on.median()) if len(on) else "--"
        N[f"EOne{key}OnsetMax"] = fmt(on.max()) if len(on) else "--"
        N[f"EOne{key}Probes"] = f"{int(x.detected.sum())}/{int(x.probes.sum())}"
        N[f"EOne{key}FirstProbe"] = f"{int(x.probe0_detected.sum())}/{len(x)}"
    tex(pd.DataFrame(rows), os.path.join(TAB, "e2e_e1.tex"),
        "End-to-end E1 on Wazuh 4.14.1 (WSL2 testbed): 20 new directories per configuration, probed with files at 0--330\\,s after \\texttt{mkdir}. RT-covered: directories from whose onset on every probe raised a Wazuh alert within 3\\,s; Onset: time from \\texttt{mkdir} to that point; 1st probe: file written 50\\,ms after \\texttt{mkdir}.",
        "tab:e2e_e1", "lrrrrrr")

    # ---- real T_r from AutoFIM metrics (restart + readiness verified)
    tr = []
    for mm in (ma, jl(os.path.join(B, "autofim_metrics.jsonl"))):
        tr += [m["dur"] for m in mm if m.get("ev") == "apply" and m.get("restarted") and not m.get("rolled_back")]
    tr = np.array(tr)
    pd.DataFrame({"apply_restart_verify_s": tr}).to_csv(os.path.join(PROC, "e2e_tr.csv"), index=False)
    N["ETrN"] = str(len(tr)); N["ETrMed"] = fmt(np.median(tr)); N["ETrMin"] = fmt(tr.min()); N["ETrMax"] = fmt(tr.max())
    rb = sum(1 for m in ma if m.get("ev") == "apply" and m.get("rolled_back"))
    N["ERollbacks"] = str(rb)

    # ---- E3
    E3 = e3(rd(os.path.join(A, "e3_ops.csv")), al_a)
    E3.to_csv(os.path.join(PROC, "e2e_e3.csv"), index=False)
    rows = []
    for op in ("create", "modify", "delete"):
        x = E3[E3.op == op]
        l = x.latency_ms.dropna()
        rows.append({"Operation": op, "N": len(x), "Detected": f"{int(x.detected.sum())}/{len(x)}",
                     "Median (ms)": fmt(l.median(), 0), "p95 (ms)": fmt(l.quantile(.95), 0),
                     "Max (ms)": fmt(l.max(), 0)})
        N[f"EThree{op.capitalize()}Med"] = fmt(l.median(), 0)
        N[f"EThree{op.capitalize()}Pnf"] = fmt(l.quantile(.95), 0)
        N[f"EThree{op.capitalize()}Det"] = f"{int(x.detected.sum())}/{len(x)}"
    tex(pd.DataFrame(rows), os.path.join(TAB, "e2e_e3.tex"),
        "End-to-end E3: Wazuh alert latency (manager \\texttt{alerts.json} timestamp minus operation time; one shared kernel clock) in a real-time monitored directory.",
        "tab:e2e_e3", "lrrrrr")

    # ---- E5 plain restarts
    R5 = rd(os.path.join(A, "e5_restarts.csv"))
    w5 = windows_from_restarts(R5)
    E5 = classify_ops(rd(os.path.join(A, "e5_ops.csv")), al_a, w5)
    E5.to_csv(os.path.join(PROC, "e2e_e5.csv"), index=False)
    dur = (R5.t_rt_started - R5.t_cmd).dropna()
    N["EFiveRestarts"] = str(len(R5)); N["EFiveWinMed"] = fmt(dur.median()); N["EFiveWinMax"] = fmt(dur.max())
    rows = []
    for label, df, nm in (("E5", E5, "EFive"),):
        for inwin in (False, True):
            x = df[df.in_window == inwin]
            for op in ("create", "delete"):
                y = x[x.op == op]
                rows.append({"Exp.": label, "Ops": "in restart" if inwin else "outside", "Op": op,
                             "N": len(y), "Syscheck alert": f"{int(y.syscheck.sum())}/{len(y)}"})
                N[f"{nm}{'In' if inwin else 'Out'}{op.capitalize()}"] = f"{int(y.syscheck.sum())}/{len(y)}"

    # ---- E5b AutoFIM-triggered restarts with the bridge
    # Run 2 reused run 1's file names; files that run 1 created and did not delete still
    # existed, so run 2's writes to them were overwrites, not creations.
    left_over = set()
    p1 = os.path.join(A, "e5b_ops.csv")
    if os.path.exists(p1):
        o1 = rd(p1)
        left_over = set(o1[o1.op == "create"].path) - set(o1[o1.op == "delete"].path)
    for tag, base, al in (("run1", A, al_a), ("run2", B, al_b)):
        p = os.path.join(base, "e5b_ops.csv")
        if not os.path.exists(p):
            continue
        mm = jl(os.path.join(base, "autofim_metrics.jsonl"))
        ops = rd(p)
        t0, t1 = ops.t.min(), ops.t.max()
        w = [(a, b) for a, b in windows_from_metrics(mm) if b >= t0 and a <= t1]
        df = classify_ops(ops, al, w, os.path.join(base, "autofim_bridge.jsonl"),
                          preexisting=frozenset(left_over) if tag == "run2" else frozenset())
        df.to_csv(os.path.join(PROC, f"e2e_e5b_{tag}.csv"), index=False)
        nm = "EFiveB" + ("One" if tag == "run1" else "Two")
        N[f"{nm}Restarts"] = str(len(w))
        df["kind"] = np.where(df.op == "delete", "delete", np.where(df.overwrite, "overwrite", "create"))
        for inwin in (False, True):
            x = df[df.in_window == inwin]
            for op in ("create", "overwrite", "delete"):
                y = x[x.kind == op]
                if y.empty:
                    continue
                row = {"Exp.": "E5b-" + tag[-1], "Ops": "in restart" if inwin else "outside",
                       "Op": op, "N": len(y), "Syscheck alert": f"{int(y.syscheck.sum())}/{len(y)}"}
                if tag == "run2":
                    row["Bridge alert"] = f"{int(y.bridge_alert.sum())}/{len(y)}"
                    row["Syscheck or bridge"] = f"{int((y.syscheck | y.bridge_alert).sum())}/{len(y)}"
                rows.append(row)
                k = f"{nm}{'In' if inwin else 'Out'}{op.capitalize()}"
                N[k] = f"{int(y.syscheck.sum())}/{len(y)}"
                N[k + "Bridge"] = f"{int(y.bridge_alert.sum())}/{len(y)}"
                N[k + "Either"] = f"{int((y.syscheck | y.bridge_alert).sum())}/{len(y)}"
                N[k + "Local"] = f"{int(y.bridge_local.sum())}/{len(y)}"
                bl = y.bridge_lat.dropna()
                if len(bl):
                    N[k + "BridgeLatMed"] = fmt(bl.median())
                    N[k + "BridgeLatMax"] = fmt(bl.max())
                    N[k + "BridgeWithinThree"] = f"{int((bl <= RT_LIMIT).sum())}/{len(y)}"
    t5 = pd.DataFrame(rows).fillna("--")
    tex(t5, os.path.join(TAB, "e2e_e5.tex"),
        "End-to-end E5/E5b: file operations every 0.2\\,s in a monitored root while the agent restarts (E5: 20 plain \\texttt{systemctl} restarts; E5b-1/E5b-2: 10 restarts triggered by AutoFIM itself, runs 1 and 2). A restart window runs from the restart command to the agent's readiness (E5: log line; E5b: AutoFIM's verified apply). Bridge alert: AutoFIM bridge record forwarded by logcollector and matched by rule 100500 (run 2 only; rules were not loaded in run 1). An alert counts only if it is for the same path and action and is timestamped no earlier than 1\\,s before the operation. Run 2 reused run 1's file names; writes to files left over from run 1 are overwrites, matched against modification records.",
        "tab:e2e_e5", "l" * 3 + "r" * (len(t5.columns) - 3))

    # ---- figure: restart windows, Wazuh alone vs. with the bridge (E5b run 2, inside windows)
    kinds = [k for k in ("create", "overwrite", "delete") if f"EFiveBTwoIn{k.capitalize()}" in N]
    if kinds:
        def frac(s):
            a, b = s.split("/")
            return int(a), int(b)
        fig, ax = plt.subplots(figsize=(3.4, 1.8))
        xs = np.arange(len(kinds)); wd = 0.36
        nat = [frac(N[f"EFiveBTwoIn{k.capitalize()}"]) for k in kinds]
        eit = [frac(N[f"EFiveBTwoIn{k.capitalize()}Either"]) for k in kinds]
        b1 = ax.bar(xs - wd / 2, [100 * a / b for a, b in nat], wd, color=ps.NAVY, label="Wazuh 4.14.1 alone")
        b2 = ax.bar(xs + wd / 2, [100 * a / b for a, b in eit], wd, color=ps.OURS, label="Wazuh + AutoFIM bridge (Ours)")
        for bars, vals in ((b1, nat), (b2, eit)):
            for bar, (a, b) in zip(bars, vals):
                ax.annotate(f"{a}/{b}", (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                            xytext=(0, 1.5), textcoords="offset points", ha="center", va="bottom", fontsize=5.8)
        ax.set_xticks(xs); ax.set_xticklabels([f"File {k}s" if k != "overwrite" else "File overwrites" for k in kinds])
        ax.set_ylim(0, 135); ax.set_yticks([0, 25, 50, 75, 100]); ax.set_ylabel("Operations inside restart\nwindows recorded (%)")
        ax.legend(loc="upper center", ncol=2, fontsize=5.8, handlelength=1.2)
        fig.savefig(os.path.join(FIG, "e5_bridge.pdf")); plt.close(fig)

    # ---- figure: probe detection latency by offset per arm
    fig, ax = plt.subplots(figsize=(3.4, 2.2))
    colors = {"explicit": ps.GREY, "recursive": ps.NAVY, "wildcard": ps.ORANGE,
              "wildcard (F=300 s)": ps.TAN, "AutoFIM (run 1)": "#E58A90", "AutoFIM (run 2)": ps.OURS}
    for arm in order:
        x = E1[E1.arm == arm]
        if x.empty:
            continue
        on = np.sort(x.rt_onset_s.fillna(np.inf).values)
        ys = np.arange(1, len(on) + 1) / len(on)
        finite = np.isfinite(on)
        ax.step(np.where(finite, on, 400), ys, where="post", color=colors[arm], label=names[arm].replace("$", "").replace("\\,", " "))
    ax.set_xscale("symlog", linthresh=1); ax.set_xlim(0, 400); ax.set_ylim(0, 1.05)
    ax.set_xlabel("Time from mkdir to real-time coverage (s)"); ax.set_ylabel("Fraction of new directories")
    never = [names[a].replace("$", "").replace("\\,", " ") for a in order
             if not E1[E1.arm == a].empty and E1[E1.arm == a].rt_onset_s.isna().all()]
    if never:
        ax.text(0.06, 0.62, "Never covered within 330 s:\n" + "\n".join(never), transform=ax.transAxes,
                ha="left", va="center", fontsize=5.6, color="#7A1F25",
                bbox=dict(boxstyle="square,pad=0.3", fc="#FBEAEA", ec="#C0303B", lw=0.6))
    h, l = ax.get_legend_handles_labels()
    fig.legend(h, l, fontsize=5.8, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.05), handlelength=1.4,
               columnspacing=0.8)
    fig.subplots_adjust(bottom=0.33)
    fig.savefig(os.path.join(FIG, "e2e_coverage.pdf")); plt.close(fig)

    env = {}
    for f in ("agent_version.txt", "manager_version.txt", "agent_uname.txt"):
        p = os.path.join(A, f)
        if os.path.exists(p):
            env[f] = open(p).read()
    N["EAlertsTotal"] = str(sum(len(v) for v in al_a.values()))
    _main_breakdown(N)
    with open(os.path.join(TAB, "numbers_e2e.tex"), "w", encoding="utf-8") as fh:
        fh.write("% generated by analysis/analyze_e2e.py -- do not edit\n")
        for k, v in sorted(N.items()):
            fh.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
    json.dump({"numbers": N, "env": env}, open(os.path.join(PROC, "e2e_report.json"), "w"), indent=1)
    print(json.dumps(N, indent=1))


if __name__ == "__main__":
    main()
