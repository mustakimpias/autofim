"""Analyze O1-O4 (AutoFIM with osquery) -> tables/osq.tex, tables/numbers_osq.tex,
figures/osq_coverage.pdf, datasets/processed/osq_*.csv.

Input: datasets/raw/osq_wsl/{ops.csv, arms.json, blocks/<tag>/...}.

Scoring (as in the paper): an operation is credited to osquery only by a
file_events row for the same path with a matching action (create: CREATED or
UPDATED; delete: DELETED) whose event time is no earlier than 1 s before the
operation (osquery event times have 1 s resolution). The bridge is credited by
a journal record with the same path and action. Real-time: event time within
3 s of the operation (M1's definition). Coverage onset of a directory: the
earliest probe offset from which every later probe is detected in real time.
"""
import json, os, sys
from collections import defaultdict

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
RAW = os.path.join(HERE, "..", "datasets", "raw", "osq_wsl")
TAB = os.path.join(HERE, "..", "tables")
FIG = os.path.join(HERE, "..", "figures")
PROC = os.path.join(HERE, "..", "datasets", "processed")
TOL, RT_LIMIT, HORIZON = 1.0, 3.0, 330.0
OSQ_ACT = {"create": ("CREATED", "UPDATED"), "delete": ("DELETED",)}
BR_ACT = {"create": ("created", "modified"), "delete": ("deleted",)}
NAMES = {"pattern": "osquery, \\texttt{\\%} pattern", "pattern_refresh": "osquery, pattern + refresh 60\\,s",
         "recursive": "osquery, recursive parent", "autofim": "AutoFIM (restart apply)",
         "autofim_refresh": "AutoFIM (refresh apply, 15\\,s)"}
PLAIN = {"pattern": "% pattern", "pattern_refresh": "% pattern, refresh 60 s", "recursive": "Recursive parent",
         "autofim": "AutoFIM (Ours), restart", "autofim_refresh": "AutoFIM (Ours), refresh"}
MAC = {"pattern": "Pat", "pattern_refresh": "PatRef", "recursive": "Rec", "autofim": "AF", "autofim_refresh": "AFRef"}


def jl(p):
    out = []
    if os.path.exists(p):
        for line in open(p, errors="replace"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def load_block(raw, tag):
    d = os.path.join(raw, "blocks", tag)
    ev = defaultdict(list)
    for r in jl(os.path.join(d, "results.jsonl")):
        c = r.get("columns") or {}
        if r.get("name") == "autofim_fim" and c.get("target_path"):
            ev[c["target_path"]].append((float(c.get("time") or 0), c.get("action", "")))
    br = defaultdict(list)
    for r in jl(os.path.join(d, "bridge.jsonl")):
        br[r["path"]].append((float(r["ts"]), r["action"]))
    return ev, br, jl(os.path.join(d, "metrics.jsonl"))


def first(idx, path, acts, t_min):
    xs = [t for t, a in idx.get(path, []) if a in acts and t >= t_min]
    return min(xs) if xs else None


def frac(n, d):
    return "%d/%d" % (n, d)


def main(raw=RAW):
    ops = pd.read_csv(os.path.join(raw, "ops.csv"))
    meta = json.load(open(os.path.join(raw, "arms.json")))
    errors = [m for m in meta if m.get("error")]
    N, dirs_rows, o3_rows = {}, [], []
    scored = []
    for (block, arm, seed), g in ops.groupby(["block", "arm", "seed"]):
        tag = "%s_s%d_%s" % (block, seed, arm)
        ev, br, met = load_block(raw, tag)
        g = g.copy()
        g["t_osq"] = [first(ev, r.path, OSQ_ACT[r.op], r.t_op - TOL) for r in g.itertuples()]
        g["t_br"] = [first(br, r.path, BR_ACT[r.op], r.t_op - TOL) for r in g.itertuples()]
        g["osq"] = g.t_osq.notna()
        g["bridge"] = g.t_br.notna()
        g["rt"] = g.osq & ((g.t_osq - g.t_op) <= RT_LIMIT)
        if block == "o3":
            wins = [(m["t"] - m["dur"], m["t"]) for m in met if m.get("ev") == "apply" and m.get("restarted")]
            # windows without operations (start-up applies before the writer began) are dropped
            wins = [(a, b) for a, b in wins if ((g.t_op >= a) & (g.t_op <= b)).any()]
            g["in_window"] = [any(a <= t <= b for a, b in wins) for t in g.t_op]
            g["n_windows"] = len(wins)
            g["win_med"] = float(np.median([b - a for a, b in wins])) if wins else np.nan
        scored.append(g)
        if block == "o1":
            for lab, h in g[(g.phase == "new") & (g.kind == "config")].groupby("dir"):
                h = h.sort_values("offset")
                det = list(zip(h.offset, h.rt))
                onset = next((off for k, (off, _) in enumerate(det) if all(x for _, x in det[k:])), np.nan)
                dirs_rows.append(dict(arm=arm, seed=seed, dir=lab, onset=onset,
                                      probes=len(h), detected=int(h.osq.sum())))
    COV = {}
    # AutoFIM arms: verified coverage time (daemon "covered" metric) and losses
    # after it, split by whether the probe fell into a later apply window.
    for a in ("autofim", "autofim_refresh"):
        cs, post_n, post_osq, miss_in, miss_out = [], 0, 0, 0, 0
        for g in scored:
            if g.block.iloc[0] != "o1" or g.arm.iloc[0] != a:
                continue
            _, _, met = load_block(raw, "o1_s%d_%s" % (g.seed.iloc[0], a))
            cov = {m["path"]: m["ts"] for m in met if m.get("ev") == "covered"}
            wins = [(m["t"] - m["dur"], m["t"]) for m in met if m.get("ev") == "apply" and m.get("restarted")]
            x = g[(g.phase == "new") & (g.kind == "config")]
            for _, h in x.groupby("dir"):
                cs.append(cov.get(os.path.dirname(h.path.iloc[0]), np.nan) - h.t_mkdir.iloc[0])
                COV.setdefault(a, []).append(cs[-1])
            tc = x.path.map(lambda p: cov.get(os.path.dirname(p), np.inf))
            post = x[x.t_op > tc]
            inw = post.t_op.map(lambda t: any(lo <= t <= hi for lo, hi in wins))
            post_n += len(post); post_osq += int(post.osq.sum())
            miss_in += int((~post.osq & inw).sum()); miss_out += int((~post.osq & ~inw).sum())
        if cs:
            m = MAC[a]
            N["Q%sCovMed" % m] = "%.1f" % np.nanmedian(cs)
            N["Q%sCovMax" % m] = "%.1f" % np.nanmax(cs)
            N["Q%sPostOsq" % m] = frac(post_osq, post_n)
            N["Q%sPostMissWin" % m] = str(miss_in)
            N["Q%sPostMissOut" % m] = str(miss_out)
    S = pd.concat(scored, ignore_index=True)
    os.makedirs(PROC, exist_ok=True)
    S.to_csv(os.path.join(PROC, "osq_ops_scored.csv"), index=False)
    D = pd.DataFrame(dirs_rows)
    D.to_csv(os.path.join(PROC, "osq_dirs.csv"), index=False)

    # ---------------------------------------------------------------- O1/O2/O4 table
    lines = []
    O1 = S[S.block == "o1"]
    arms = [a for a in NAMES if a in set(O1.arm)]
    for a in arms:
        x, dd = O1[O1.arm == a], D[D.arm == a]
        newc = x[(x.phase == "new") & (x.kind == "config")]
        first_p = newc[newc.offset < 0.1]
        onset_c = x[(x.phase == "onset") & (x.kind == "config")]
        exc = x[(x.phase == "new") & (x.kind == "uploads")]
        cov = dd.onset.notna()
        med = "%.0f" % dd.onset[cov].median() if cov.any() else "--"
        mx = "%.0f" % dd.onset[cov].max() if cov.any() else "--"
        fp_rep = int((first_p.osq | first_p.bridge).sum())
        cells = [NAMES[a], frac(int(cov.sum()), len(dd)), med, mx, frac(int(newc.osq.sum()), len(newc)),
                 frac(int(first_p.osq.sum()), len(first_p)), frac(fp_rep, len(first_p)),
                 frac(int(onset_c.osq.sum()), len(onset_c)), frac(int(exc.osq.sum()), len(exc))]
        lines.append(" & ".join(cells) + " \\\\")
        m = MAC[a]
        for k, v in (("Dirs", cells[1]), ("OnsetMed", med), ("OnsetMax", mx), ("Probes", cells[4]),
                     ("FirstOsq", cells[5]), ("FirstRep", cells[6]), ("Seed", cells[7]), ("Excess", cells[8])):
            N["Q%s%s" % (m, k)] = v
    seeds = sorted(set(O1.seed))
    N["QSeeds"] = str(len(seeds))
    tex = ["\\begin{table*}[t]\\centering\\footnotesize",
           "\\caption{AutoFIM with osquery~5.24.1 as the monitor (O1, O2, O4; WSL2, Ubuntu~22.04; %d seeds, "
           "20 new matching directories per arm and seed, probed 0.05--330\\,s after \\texttt{mkdir}). "
           "Covered: directories from whose onset on every probe was reported in real time ($\\leq$3\\,s); "
           "for AutoFIM this strict onset also counts probes lost in later restart windows, so its verified "
           "coverage time (Sec.~\\ref{sec:osq}, Fig.~\\ref{fig:osq}) is shorter. "
           "1st probe: file written 50\\,ms after \\texttt{mkdir}, before any monitor can cover it; "
           "\\emph{reported} counts osquery or the AutoFIM bridge. Seed: files present in matching "
           "directories before the monitor started. Excess: probes in non-matching sibling \\texttt{uploads} "
           "directories (lower is better).}" % len(seeds),
           "\\label{tab:osq}",
           "\\begin{tabular}{lcccccccc}\\toprule",
           "Configuration & Covered & Onset med. (s) & Onset max (s) & Probes & 1st probe (osq) & "
           "1st probe (reported) & Seed & Excess \\\\\\midrule"]
    tex += lines + ["\\bottomrule\\end{tabular}"]
    if errors:
        tex.append("\\\\[2pt]\\footnotesize Failed blocks: " + "; ".join(
            "%s/%s/s%s" % (e["phase"], e["arm"], e["seed"]) for e in errors))
    tex.append("\\end{table*}")
    open(os.path.join(TAB, "osq.tex"), "w", encoding="utf-8").write("\n".join(tex) + "\n")

    # ---------------------------------------------------------------- O3
    O3 = S[S.block == "o3"]
    for a in [a for a in ("autofim", "autofim_refresh") if a in set(O3.arm)]:
        x = O3[O3.arm == a]
        m = MAC[a]
        N["Q%sWindows" % m] = str(int(x.groupby("seed").n_windows.first().sum()))
        wm = x.groupby("seed").win_med.first()
        N["Q%sWinMed" % m] = "%.1f" % np.nanmedian(wm) if wm.notna().any() else "--"
        for op in ("create", "delete"):
            for inw, tg in ((True, "In"), (False, "Out")):
                y = x[(x.op == op) & (x.in_window == inw)]
                o = "Cr" if op == "create" else "Del"
                N["Q%s%s%sOsq" % (m, tg, o)] = frac(int(y.osq.sum()), len(y))
                N["Q%s%s%sBr" % (m, tg, o)] = frac(int(y.bridge.sum()), len(y))
                N["Q%s%s%sRep" % (m, tg, o)] = frac(int((y.osq | y.bridge).sum()), len(y))
                o3_rows.append(dict(arm=a, op=op, window=tg, n=len(y), osq=int(y.osq.sum()),
                                    bridge=int(y.bridge.sum()), either=int((y.osq | y.bridge).sum())))
    pd.DataFrame(o3_rows).to_csv(os.path.join(PROC, "osq_o3.csv"), index=False)
    with open(os.path.join(TAB, "numbers_osq.tex"), "w", encoding="utf-8") as fh:
        fh.write("% generated by analysis/analyze_osq.py -- do not edit\n")
        for k, v in sorted(N.items()):
            fh.write("\\newcommand{\\%s}{%s}\n" % (k, v))

    # ---------------------------------------------------------------- figure
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import plotstyle as ps
    ps.apply()
    col = {"autofim": ps.OURS, "autofim_refresh": "#E58A90", "recursive": ps.NAVY,
           "pattern": ps.ORANGE, "pattern_refresh": ps.GREY}
    fig, ax = plt.subplots(figsize=(3.4, 2.1))
    tgrid = np.linspace(0, HORIZON, 661)
    never = []
    for a in ["recursive", "autofim", "autofim_refresh", "pattern", "pattern_refresh"]:
        dd = D[D.arm == a]
        if dd.empty:
            continue
        # AutoFIM arms: verified coverage (osquery reported the health marker of
        # the configuration that covers the directory); native arms: strict onset.
        src = COV[a] if a in COV else dd.onset.values
        on = np.sort(np.nan_to_num(np.asarray(src, float), nan=np.inf))
        y = [(on <= t).mean() * 100 for t in tgrid]
        if max(y) == 0:
            never.append(PLAIN[a])
        ax.step(tgrid, y, where="post", color=col[a], lw=1.6 if a.startswith("autofim") else 1.2,
                label=PLAIN[a])
    ax.set_xlabel("Time since mkdir (s)")
    ax.set_ylabel("Directories covered (%)")
    ax.set_xlim(0, HORIZON); ax.set_ylim(-3, 105)
    if never:
        ax.text(0.97, 0.12, "Never covered within 330 s:\n" + "\n".join(never), transform=ax.transAxes,
                ha="right", va="bottom", fontsize=6.5, color=ps.OURS,
                bbox=dict(boxstyle="round,pad=0.3", fc="white", ec=ps.OURS, lw=0.8))
    ax.legend(loc="center right", fontsize=6.5, bbox_to_anchor=(1.0, 0.62))
    fig.tight_layout()
    os.makedirs(FIG, exist_ok=True)
    fig.savefig(os.path.join(FIG, "osq_coverage.pdf"))
    print("\n".join(lines))
    print(json.dumps(N, indent=1))
    if errors:
        print("ERRORS:", errors)


if __name__ == "__main__":
    main(*(sys.argv[1:2]))
