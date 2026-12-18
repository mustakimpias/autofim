"""Independent re-computation of the controlled journal (bridge) study J1, run by a
separate AI agent on a Hyper-V manager/agent pair. Reads only the per-session
derived records j<block><pos>.csv (one row per session) and recomputes the per-condition
counts and the whole-block bootstrap contrasts. Excludes the engineering check j000.

Usage: python analysis/verify_j1.py <journal-dir>
Writes tables/j1_journal.tex and tables/numbers_j1.tex.
"""
import glob
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAB = os.path.join(ROOT, "tables")
J = sys.argv[1] if len(sys.argv) > 1 else r"testbed_b\lab\journal"

rows = []
for p in sorted(glob.glob(os.path.join(J, "j[0-9][0-9][0-9].csv"))):
    d = pd.read_csv(p)
    if d.run.iloc[0] == "j000":
        continue
    rows.append(d)
S = pd.concat(rows, ignore_index=True)
assert S.run.is_unique, "duplicate run ids"
S["cond"] = np.where(S.restart, "restart", "sham") + "," + np.where(S["on"], "on", "off")
blocks = sorted(S.block.unique())
per_block = S.groupby(["block", "cond"]).size().unstack()
assert len(blocks) == 16 and (per_block == 1).all().all(), "each block must hold each condition once"
N_ACT = 36  # approved actions per session (12 ticks x create/overwrite/delete)

out, N = [], {}
order = ["restart,off", "restart,on", "sham,off", "sham,on"]
key = {"restart,off": "RestartOff", "restart,on": "RestartOn", "sham,off": "ShamOff", "sham,on": "ShamOn"}
for c in order:
    x = S[S.cond == c]
    tot = N_ACT * len(x)
    r = {"Condition": c.replace(",", ", journal "), "Sessions": len(x), "Approved actions": tot,
         "Native": int(x.native.sum()), "Journal": int(x.journal.sum()), "Either": int(x.either.sum()),
         "Either $\\le$3\\,s": int(x.early.sum()), "Withdrawn matched": int(x.withdrawn.sum())}
    out.append(r)
    k = key[c]
    for f in ("native", "journal", "either", "early", "withdrawn", "withdrawn_local"):
        N[f"Jone{k}{f.replace('_', '').capitalize()}"] = str(int(x[f].sum()))
    N[f"Jone{k}Total"] = str(tot)

# whole-block bootstrap of on-minus-off differences in the 'either' fraction
frac = S.pivot(index="block", columns="cond", values="either") / N_ACT
early = S.pivot(index="block", columns="cond", values="early") / N_ACT
rng = np.random.default_rng(91428)
B = 20000
idx = rng.integers(0, len(frac), size=(B, len(frac)))


def ci(v):
    bs = v.values[idx].mean(axis=1) * 100
    return v.mean() * 100, np.percentile(bs, 2.5), np.percentile(bs, 97.5)


d_restart = frac["restart,on"] - frac["restart,off"]
d_sham = frac["sham,on"] - frac["sham,off"]
d_early = early["restart,on"] - early["restart,off"]
for nm, v in (("Restart", d_restart), ("Sham", d_sham), ("DiD", d_restart - d_sham), ("EarlyRestart", d_early)):
    m, lo, hi = ci(v)
    N[f"Jone{nm}Diff"] = f"{m:.1f}"; N[f"Jone{nm}Lo"] = f"{lo:.1f}"; N[f"Jone{nm}Hi"] = f"{hi:.1f}"
N["JoneBlocks"] = str(len(blocks)); N["JoneSessions"] = str(len(S))
N["JoneWithdrawnLocalAll"] = str(int(S.withdrawn_local.sum()))

T = pd.DataFrame(out)
lines = ["\\begin{table}[t]", "\\centering",
         "\\caption{Controlled journal study J1 (independent Hyper-V testbed; 16 blocks, each holding the four "
         "conditions once in Latin-square order). Each cell counts approved actions with at least one exact-action "
         "manager record (native rule 554/550/553 or journal rule 100500/100501) by the 120\\,s deadline; "
         "``$\\le$3\\,s'' counts those received within 3\\,s of the operation. Withdrawn: manager records for "
         "actions on a root whose journal eligibility was revoked before the request. Recomputed from per-session records.}",
         "\\label{tab:j1}", "\\footnotesize", "\\setlength{\\tabcolsep}{3pt}",
         "\\begin{adjustbox}{max width=\\columnwidth}", "\\begin{tabular}{lrrrrrrr}", "\\toprule",
         " & ".join(T.columns) + " \\\\", "\\midrule"]
lines += [" & ".join(str(v) for v in r.values) + " \\\\" for _, r in T.iterrows()]
lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}", "\\end{table}"]
open(os.path.join(TAB, "j1_journal.tex"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
open(os.path.join(TAB, "numbers_j1.tex"), "w", encoding="utf-8").write(
    "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in sorted(N.items())))
print(T.to_string(index=False))

# ---- figure: stacked native / journal-only per condition, with the attempted total as reference
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plotstyle as ps
ps.apply()
lab = {"restart,off": "Restart\njournal off", "restart,on": "Restart\njournal on",
       "sham,off": "Sham\njournal off", "sham,on": "Sham\njournal on"}
nat = [int(S[S.cond == c].native.sum()) for c in order]
eit = [int(S[S.cond == c].either.sum()) for c in order]
ear = [int(S[S.cond == c].early.sum()) for c in order]
tot = N_ACT * 16
fig, ax = plt.subplots(figsize=(3.4, 1.95))
xs = range(len(order))
b1 = ax.bar(xs, nat, 0.55, color=ps.NAVY, label="Native FIM record")
b2 = ax.bar(xs, [e - n for e, n in zip(eit, nat)], 0.55, bottom=nat, color=ps.OURS, label="Journal record only")
ax.scatter(xs, ear, marker="_", s=260, color=ps.ORANGE, linewidths=1.6, zorder=3, label=r"Either, $\leq$3 s")
for x, e in zip(xs, eit):
    ax.text(x, e - 14, str(e), ha="center", va="top", fontsize=6, color="white", fontweight="bold")
ax.set_xticks(list(xs)); ax.set_xticklabels([lab[c] for c in order])
ax.set_xlim(-0.5, len(order) - 0.5)
ax.set_ylim(0, tot * 1.42); ax.set_ylabel("Approved actions\nwith a manager record")
ax.axhline(tot, ls="--", lw=0.9, color=ps.REF_LINE, zorder=1)
ax.text(-0.45, tot + 8, f"Attempted actions per condition ({tot})", color=ps.REF_LINE, fontsize=5.8,
        ha="left", va="bottom")
ax.set_ylim(0, tot * 1.5)
ax.legend(loc="upper center", ncol=3, fontsize=5.6, handlelength=1.2, columnspacing=0.8, markerscale=0.45)
fig.savefig(os.path.join(ROOT, "figures", "j1_journal.pdf")); plt.close(fig)

for k in sorted(N):
    print(k, N[k])
