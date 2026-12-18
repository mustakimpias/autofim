"""Independent re-computation of the restored-session authorization-change study
(128 sessions = 16 blocks x 8 policies, Hyper-V manager/agent pair, run by a separate
agent). Reads only the per-operation derived records (main-results/operations.csv) and
recomputes, per policy, required/withdrawn matches after rotation, by probe round, and
whole-block bootstrap differences versus the hybrid (AutoFIM) policy.

Usage: python analysis/verify_series.py <series-dir>
Writes tables/s1_rotation.tex and tables/numbers_s1.tex.
"""
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAB = os.path.join(ROOT, "tables")
S = sys.argv[1] if len(sys.argv) > 1 else r"testbed_b\lab\series"
ops = pd.read_csv(os.path.join(S, "main-results", "operations.csv"))
sess = pd.read_csv(os.path.join(S, "main-results", "sessions.csv"))
assert ops.run.nunique() == 128 and sess.run.nunique() == 128, "expected 128 sessions"
assert (sess.groupby(["block", "arm"]).size() == 1).all() and sess.block.nunique() == 16

rot = ops[ops.phase == "rotate"].copy()
rot["hit"] = rot.matches > 0
ticks = sorted(rot.tick.unique())
NAMES = {"fixed": "Fixed literal root", "parent": "Recursive parent", "broad": "Broad wildcard",
         "aligned": "Stale wildcard", "explicit": "Maintained list", "updated": "Updated wildcard",
         "poll": "Polling controller", "hybrid": "AutoFIM (hybrid)"}
order = ["fixed", "parent", "broad", "aligned", "explicit", "updated", "poll", "hybrid"]
N, rows = {}, []
for a in order:
    x = rot[rot.arm == a]
    req, exc = x[x.required == 1], x[x.required == 0]
    r = {"Policy": NAMES[a]}
    for i, t in enumerate(ticks):
        r[f"Round {i+1}"] = f"{int(req[req.tick == t].hit.sum())}/{int((req.tick == t).sum())}"
    r["Required"] = f"{int(req.hit.sum())}/{len(req)}"
    r["Withdrawn"] = f"{int(exc.hit.sum())}/{len(exc)}"
    rows.append(r)
    k = a.capitalize()
    N[f"Sone{k}Req"] = str(int(req.hit.sum())); N[f"Sone{k}ReqN"] = str(len(req))
    N[f"Sone{k}Exc"] = str(int(exc.hit.sum())); N[f"Sone{k}ExcN"] = str(len(exc))
    N[f"Sone{k}RoundOne"] = str(int(req[req.tick == ticks[0]].hit.sum()))
    N[f"Sone{k}RoundOneN"] = str(int((req.tick == ticks[0]).sum()))

# whole-block bootstrap: hybrid minus reference, in percentage points of required/withdrawn attempts
per = rot.groupby(["block", "arm", "required"]).hit.agg(["sum", "count"]).reset_index()
rng = np.random.default_rng(1729)
B = 20000
blocks = sorted(per.block.unique())
idx = rng.integers(0, len(blocks), size=(B, len(blocks)))
for ref in ("explicit", "updated", "aligned", "parent"):
    for req, tag in ((1, "Req"), (0, "Exc")):
        h = per[(per.arm == "hybrid") & (per.required == req)].set_index("block").loc[blocks]
        g = per[(per.arm == ref) & (per.required == req)].set_index("block").loc[blocks]
        d = (h["sum"].values - g["sum"].values) / h["count"].values * 100
        bs = d[idx].mean(axis=1)
        k = f"SoneDiff{ref.capitalize()}{tag}"
        N[k + "Abs"] = f"{abs(d.mean()):.1f}"
        N[k] = f"{d.mean():.1f}"; N[k + "Lo"] = f"{np.percentile(bs, 2.5):.1f}"; N[k + "Hi"] = f"{np.percentile(bs, 97.5):.1f}"
N["SoneSessions"] = "128"; N["SoneBlocks"] = "16"
# time from the rotation decision to the completed policy pass (incl. restart), seconds
for a in order:
    v = sess[sess.arm == a].rotate_finish_ms / 1000.0
    N[f"Sone{a.capitalize()}FinishMed"] = f"{v.median():.2f}"
    print(a, "rotate finish median s", f"{v.median():.2f}")

T = pd.DataFrame(rows)
lines = ["\\begin{table}[t]", "\\centering",
         "\\caption{Authorization change on an independent Hyper-V testbed (16 blocks $\\times$ 8 policies, "
         "Latin-square order). After the approved set rotates (one project withdrawn, one admitted), each "
         "round creates, modifies and deletes one file in each required and each withdrawn location; rounds "
         "start 2, 20 and 75\\,s after the decision. Required: attempts with an exact-action manager record; "
         "Withdrawn: records for the withdrawn project (lower is better). Recomputed from per-operation records.}",
         "\\label{tab:s1}", "\\footnotesize", "\\setlength{\\tabcolsep}{3pt}",
         "\\begin{adjustbox}{max width=\\columnwidth}", "\\begin{tabular}{l" + "r" * (len(T.columns) - 1) + "}",
         "\\toprule", " & ".join(T.columns) + " \\\\", "\\midrule"]
lines += [" & ".join(str(v) for v in r.values) + " \\\\" for _, r in T.iterrows()]
lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}", "\\end{table}"]
open(os.path.join(TAB, "s1_rotation.tex"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
open(os.path.join(TAB, "numbers_s1.tex"), "w", encoding="utf-8").write(
    "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in sorted(N.items())))
print(T.to_string(index=False))

# ---- figure: (a) required coverage per probe round, (b) records for the withdrawn project
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plotstyle as ps
ps.apply()
COL = {"fixed": ps.GREY, "parent": ps.NAVY, "broad": "#3E7C8C", "aligned": ps.SAGE,
       "explicit": ps.ORANGE, "updated": ps.TAN, "poll": ps.SKY, "hybrid": ps.OURS}
SHORTN = {"fixed": "Fixed root", "parent": "Recursive parent", "broad": "Broad wildcard",
          "aligned": "Stale wildcard", "explicit": "Maintained list", "updated": "Updated wildcard",
          "poll": "Polling", "hybrid": "AutoFIM (Ours)"}
fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.0, 1.9), gridspec_kw={"width_ratios": [2.3, 1]})
w = 0.105
offs = [(-3.5 + i) * w for i in range(len(order))]
for i, a in enumerate(order):
    x = rot[(rot.arm == a) & (rot.required == 1)]
    pct = [100 * x[x.tick == t].hit.mean() for t in ticks]
    b = a1.bar([j + offs[i] for j in range(len(ticks))], pct, w * 0.92, color=COL[a], label=SHORTN[a],
               edgecolor="white", linewidth=0.3)
    ps.label_bars(a1, b, "{:.0f}", fontsize=4.8, rotation=90)
a1.set_xticks(range(len(ticks)))
a1.set_xticklabels(["Round 1 (2 s after decision)", "Round 2 (20 s)", "Round 3 (75 s)"])
a1.set_ylim(0, 118); a1.set_ylabel("Required actions\nrecorded (%)")
a1.set_title("(a) Coverage of newly approved and kept projects", fontsize=7)
exc = [int(rot[(rot.arm == a) & (rot.required == 0)].hit.sum()) for a in order]
b = a2.bar(range(len(order)), exc, 0.7, color=[COL[a] for a in order], edgecolor="white", linewidth=0.3)
ps.label_bars(a2, b, "{:.0f}", fontsize=5.5)
a2.set_xticks(range(len(order))); a2.set_xticklabels([])
a2.tick_params(axis="x", length=0)
a2.set_ylim(0, max(exc) * 1.22 + 1); a2.set_ylabel("Records for the\nwithdrawn project")
a2.set_title("(b) Exposure after withdrawal (lower is better)", fontsize=7)
h, l = a1.get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=8, bbox_to_anchor=(0.5, -0.04), fontsize=6, handlelength=1.2,
           columnspacing=0.9)
fig.subplots_adjust(wspace=0.28, bottom=0.2)
FIG = os.path.join(ROOT, "figures")
fig.savefig(os.path.join(FIG, "s1_rotation.pdf")); plt.close(fig)

for k in sorted(N):
    if "Diff" in k:
        print(k, N[k])
