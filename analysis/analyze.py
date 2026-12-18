"""Turn raw component-experiment records into processed CSVs, statistics,
LaTeX tables and PDF figures.  Every number in the manuscript's component
evaluation is produced here from datasets/raw.

    python analysis/analyze.py
"""
import glob
import json
import os
import sys
from collections import defaultdict

import numpy as np
import pandas as pd
from math import erfc, sqrt

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "datasets", "raw")
PROC = os.path.join(ROOT, "datasets", "processed")
FIG = os.path.join(ROOT, "figures")
TAB = os.path.join(ROOT, "tables")
for d in (PROC, FIG, TAB):
    os.makedirs(d, exist_ok=True)

# Okabe-Ito colour-blind-safe palette
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plotstyle as ps  # noqa: E402
C = {"poll1": ps.GREY, "poll5": ps.ORANGE, "poll10": ps.TAN, "poll30": ps.SAGE,
     "poll60": ps.NAVY, "v1like-poll60": "#000000", "event": ps.SKY, "hybrid": ps.OURS,
     "hybrid-nodedup": "#3E7C8C", "hybrid-nobatch": ps.SAGE, "event-drop20": ps.ORANGE,
     "hybrid-drop20": ps.OURS}
SHORT = {"v1like-poll60": "naive resync 60 s", "poll60": "poll 60 s", "poll30": "poll 30 s", "poll10": "poll 10 s",
         "poll5": "poll 5 s", "poll1": "poll 1 s", "event": "event", "hybrid": "hybrid",
         "hybrid-nodedup": "hybrid, no dedup", "hybrid-nobatch": "hybrid, no batching",
         "event-drop20": "event, 20% loss", "hybrid-drop20": "hybrid, 20% loss"}
LABEL = {"v1like-poll60": "naive resync (60 s, rewrite + restart every cycle)", "poll60": "poll 60 s",
         "poll30": "poll 30 s", "poll10": "poll 10 s", "poll5": "poll 5 s", "poll1": "poll 1 s",
         "event": "event-driven", "hybrid": "hybrid (event + 30 s reconcile)",
         "hybrid-nodedup": "hybrid, no root dedup", "hybrid-nobatch": "hybrid, no batching",
         "event-drop20": "event, 20% notif. loss", "hybrid-drop20": "hybrid, 20% notif. loss"}

ps.apply()


def jl(p):
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def norm(p):
    return os.path.normcase(os.path.normpath(p))


def boot_ci(x, f=np.median, n=5000, seed=0):
    x = np.asarray(x)
    if len(x) < 2:
        return (np.nan, np.nan)
    rng = np.random.default_rng(seed)
    b = f(rng.choice(x, (n, len(x)), replace=True), axis=1)
    return tuple(np.percentile(b, [2.5, 97.5]))


def mannwhitney_p(a, b):
    """Two-sided Mann-Whitney U test, normal approximation with tie
    correction (SciPy is unavailable on the measurement host because of an
    application-control policy).  Adequate for the sample sizes used (N>=20)."""
    a, b = np.asarray(a, float), np.asarray(b, float)
    n1, n2 = len(a), len(b)
    allv = np.concatenate([a, b])
    order = allv.argsort(kind="mergesort")
    ranks = np.empty(len(allv))
    sv = allv[order]
    i = 0
    tie_term = 0.0
    while i < len(sv):
        j = i
        while j + 1 < len(sv) and sv[j + 1] == sv[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2 + 1
        t = j - i + 1
        tie_term += t ** 3 - t
        i = j + 1
    u1 = ranks[:n1].sum() - n1 * (n1 + 1) / 2
    mu = n1 * n2 / 2
    n = n1 + n2
    sigma = sqrt(n1 * n2 / 12 * ((n + 1) - tie_term / (n * (n - 1))))
    if sigma == 0:
        return 1.0
    z = (abs(u1 - mu) - 0.5) / sigma
    return float(erfc(z / sqrt(2)))


def cliffs_delta(a, b):
    a, b = np.asarray(a), np.asarray(b)
    if len(a) == 0 or len(b) == 0:
        return np.nan
    gt = sum((x > b).sum() for x in a)
    lt = sum((x < b).sum() for x in a)
    return (gt - lt) / (len(a) * len(b))


def holm(pvals):
    p = np.asarray(pvals, float)
    order = np.argsort(p)
    adj = np.empty_like(p)
    m = len(p)
    running = 0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * p[i]))
        adj[i] = running
    return adj


# ---------------------------------------------------------------- per run
def process_run(d):
    summ = json.load(open(os.path.join(d, "summary.json")))
    met = jl(os.path.join(d, "metrics.jsonl"))
    wl = jl(os.path.join(d, "workload.jsonl"))
    br = jl(os.path.join(d, "bridge.jsonl"))
    covered = {}
    seen = {}
    for m in met:
        if m.get("ev") == "covered":
            covered.setdefault(norm(m["path"]), m["ts"])
        elif m.get("ev") == "seen":
            seen.setdefault(norm(m["path"]), m["ts"])
    applies = [m for m in met if m.get("ev") == "apply"]
    t0 = summ["t0"]
    restarts = sum(1 for m in applies if m["restarted"] and m["t"] >= t0)
    commits = sum(1 for m in applies if m["changed"] and m["t"] >= t0)
    end = next((m for m in met if m.get("ev") == "end"), {})
    deleted = {r["tenant"] for r in wl if r["op"] == "delete"}
    renamed = {r["tenant"] for r in wl if r["op"] == "rename"}
    rows = []
    for r in wl:
        if r["op"] == "create" and r["tenant"] not in deleted and r["tenant"] not in renamed:
            t_c = r["t_done"]
            for p in r["eligible"]:
                tc = covered.get(norm(p))
                rows.append({"path": p, "kind": "create", "t_create": t_c,
                             "lat": (tc - t_c) if tc else np.nan, "covered": tc is not None})
        elif r["op"] == "rename":
            for p in r["eligible"]:
                tc = covered.get(norm(p))
                rows.append({"path": p, "kind": "rename", "t_create": r["ts"],
                             "lat": (tc - r["ts"]) if tc else np.nan, "covered": tc is not None})
    lat = pd.DataFrame(rows)
    # short-lived (0.5 s) directories: were they observed at all?
    short = [r for r in wl if r["op"] == "create" and r["tenant"] in deleted]
    short_seen = sum(1 for r in short if all(norm(p) in seen for p in r["eligible"]))
    # coverage gap & bridge: file written into a new config dir before coverage
    bridged = {norm(b["path"]) for b in br}
    gap_files, gap_bridged = 0, 0
    for r in wl:
        if r["op"] != "create" or r["tenant"] in deleted:
            continue
        tc = covered.get(norm(r["eligible"][0]))
        if tc is None or r["t_file"] < tc:
            gap_files += 1
            gap_bridged += norm(r["file"]) in bridged
    res = pd.read_csv(os.path.join(d, "resources.csv")) if os.path.exists(os.path.join(d, "resources.csv")) else pd.DataFrame()
    out = dict(summ)
    out.update({
        "restarts": restarts, "commits": commits, "n_lat": len(lat),
        "n_covered": int(lat["covered"].sum()) if len(lat) else 0,
        "short_lived": len(short), "short_seen": short_seen,
        "gap_files": gap_files, "gap_bridged": gap_bridged,
        "dropped_notifications": next((m["n"] for m in met if m.get("ev") == "dropped"), 0),
        "cpu_mean": res["cpu_percent"].mean() if len(res) else np.nan,
        "cpu_p95": res["cpu_percent"].quantile(0.95) if len(res) else np.nan,
        "rss_max_mib": res["rss_bytes"].max() / 2**20 if len(res) else np.nan,
        "rss_mean_mib": res["rss_bytes"].mean() / 2**20 if len(res) else np.nan,
        "max_entries": max((m["n_entries"] for m in applies), default=0),
    })
    lat["strategy"], lat["n"], lat["seed"], lat["suite"] = summ["strategy"], summ["n"], summ["seed"], summ["suite"]
    return out, lat


def load_suite(suite):
    runs, lats = [], []
    for d in sorted(glob.glob(os.path.join(RAW, suite, "*"))):
        if os.path.exists(os.path.join(d, "summary.json")):
            r, l = process_run(d)
            runs.append(r)
            lats.append(l)
    if not runs:
        return pd.DataFrame(), pd.DataFrame()
    return pd.DataFrame(runs), pd.concat(lats, ignore_index=True)


def lat_stats(x):
    x = np.asarray(x.dropna())
    if len(x) == 0:
        return {}
    lo, hi = boot_ci(x)
    mlo, mhi = boot_ci(x, np.mean)
    return {"N": len(x), "mean": x.mean(), "mean_ci_lo": mlo, "mean_ci_hi": mhi,
            "sd": x.std(ddof=1) if len(x) > 1 else 0, "median": np.median(x),
            "median_ci_lo": lo, "median_ci_hi": hi, "iqr": np.subtract(*np.percentile(x, [75, 25])),
            "p95": np.percentile(x, 95), "p99": np.percentile(x, 99), "max": x.max(), "min": x.min()}


def tex_table(df, path, caption, label, fmt=None, colfmt=None, wide=False):
    fmt = fmt or {}
    cols = list(df.columns)
    env = "table*" if wide else "table"
    width = "\\textwidth" if wide else "\\columnwidth"
    lines = ["\\begin{" + env + "}[t]", "\\centering", "\\caption{" + caption + "}", "\\label{" + label + "}",
             "\\footnotesize", "\\setlength{\\tabcolsep}{3pt}", "\\begin{adjustbox}{max width=" + width + "}",
             "\\begin{tabular}{" + (colfmt or "l" + "r" * (len(cols) - 1)) + "}", "\\toprule",
             " & ".join(cols) + " \\\\", "\\midrule"]
    for _, r in df.iterrows():
        cells = []
        for c in cols:
            v = r[c]
            if isinstance(v, (float, np.floating)):
                cells.append("--" if np.isnan(v) else (fmt.get(c, "{:.2f}").format(v)))
            else:
                import re as _re
                cells.append(_re.sub(r"(?<!\\)%", r"\\%", str(v)))
        lines.append(" & ".join(cells) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}", "\\end{" + env + "}"]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


REPORT = {}

# ---------------------------------------------------------------- E11a audit
def audit():
    p = os.path.join(RAW, "e11a_audit_v1_v2.json")
    if not os.path.exists(p):
        return
    d = json.load(open(p))["results"]
    rows = []
    names = {"C01_plain": "Plain first-level dirs", "C02_nested_only": "Nested new dir",
             "C03_space": "Names with spaces", "C04_xml_chars": "XML metachar. (\\&, ')",
             "C06_missing_markers": "Markers absent", "C07_end_marker_missing": "END marker missing",
             "C08_duplicate_start": "Duplicate START marker", "C10_leading_dash": "Name starting with `-'",
             "R01_repeat_x5": "5 runs, no FS change", "R02_concurrent_x10": "10 concurrent runs (x10)"}
    for case in names:
        rr = [r for r in d if r["case"] == case and "skipped" not in r]
        if not rr:
            continue
        row = {"Case": names[case]}
        for impl in ("v1", "v2"):
            x = [r for r in rr if r["impl"] == impl]
            ok_xml = all(r["xml_valid"] for r in x)
            ok_adm = all(r["admin_config_preserved"] for r in x)
            ok_ent = all(r["entries_exact"] for r in x)
            rst = np.mean([r["restarts"] for r in x])
            if impl == "v2" and not x[0]["managed_block_present"] or (impl == "v2" and x[0].get("file_unchanged") and not ok_ent):
                verdict = "refused (unchanged)"
            elif ok_xml and ok_adm and ok_ent:
                verdict = "correct"
            elif not ok_adm:
                verdict = "config truncated"
            elif not ok_xml:
                verdict = "invalid XML"
            elif x[0]["managed_block_present"] is False or (x[0].get("file_unchanged") and not ok_ent):
                verdict = "no entries written"
            else:
                verdict = "wrong entries"
            row[f"{impl} outcome"] = verdict
            row[f"{impl} restarts"] = f"{rst:g}"
        rows.append(row)
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(PROC, "e11a_audit.csv"), index=False)
    tex_table(df, os.path.join(TAB, "audit.tex"),
              "Executed audit of the original v1 script vs.\\ AutoFIM v2 on identical inputs (Windows 11, GNU bash/awk; restarts counted by a \\texttt{systemctl} shim / mock agent). Mean restarts per case.",
              "tab:audit", colfmt="lllll")
    REPORT["audit"] = rows


# ---------------------------------------------------------------- accuracy
def accuracy():
    runs, lat = load_suite("accuracy")
    if runs.empty:
        return
    runs.to_csv(os.path.join(PROC, "accuracy_runs.csv"), index=False)
    lat.to_csv(os.path.join(PROC, "accuracy_latency.csv"), index=False)
    g = runs.groupby(["strategy", "n"]).agg(
        runs=("seed", "count"), precision=("precision", "mean"), recall=("recall", "mean"),
        entries=("n_final_entries", "mean"), ideal=("n_ideal_roots", "mean"),
        short=("short_lived", "sum"), short_seen=("short_seen", "sum"),
        gap=("gap_files", "sum"), gap_bridged=("gap_bridged", "sum"),
        restarts=("restarts", "mean")).reset_index()
    cov = lat.groupby(["strategy", "n"]).agg(eligible=("covered", "size"), covered=("covered", "sum"),
                                             lat_med=("lat", "median"), lat_p95=("lat", lambda s: s.quantile(.95))).reset_index()
    g = g.merge(cov, on=["strategy", "n"])
    g.to_csv(os.path.join(PROC, "accuracy_summary.csv"), index=False)
    REPORT["accuracy"] = g.to_dict("records")
    t = g.copy()
    t["Strategy"] = t["strategy"].map({"poll5": "poll 5 s", "event": "event", "hybrid": "hybrid"})
    t["Tenants"] = t["n"]
    t["Eligible"] = t["eligible"].astype(int)
    t["Covered"] = t["covered"].astype(int)
    t["Prec."] = t["precision"]
    t["Recall"] = t["recall"]
    t["Short seen"] = t["short_seen"].astype(int).astype(str) + "/" + t["short"].astype(int).astype(str)
    t["Gap bridged"] = t["gap_bridged"].astype(int).astype(str) + "/" + t["gap"].astype(int).astype(str)
    t["Med. (s)"] = t["lat_med"]
    t["p95 (s)"] = t["lat_p95"]
    t = t.sort_values(["n", "Strategy"])[["Tenants", "Strategy", "Eligible", "Covered", "Prec.", "Recall", "Short seen", "Gap bridged", "Med. (s)", "p95 (s)"]]
    tex_table(t, os.path.join(TAB, "accuracy.tex"),
              "Discovery accuracy and time-to-coverage (component level, 3 seeds per cell, 30 s workload). Eligible/Covered: persistent requested roots; Prec./Recall: final managed entries vs.\\ ideal minimal root set; Short seen: 0.5\\,s-lived tenants whose roots were observed; Gap bridged: files written before coverage that the bridge journaled.",
              "tab:accuracy", colfmt="rlrrrrrrrr", wide=True)


# ---------------------------------------------------------------- sensitivity
def sensitivity():
    runs, lat = load_suite("sensitivity")
    if runs.empty:
        return
    runs.to_csv(os.path.join(PROC, "sensitivity_runs.csv"), index=False)
    lat.to_csv(os.path.join(PROC, "sensitivity_latency.csv"), index=False)
    order = ["poll1", "poll5", "poll10", "poll30", "poll60", "event", "hybrid"]
    rows = []
    for s in order:
        x = lat[lat.strategy == s]
        if x.empty:
            continue
        r = {"strategy": s, **lat_stats(x["lat"]), "uncovered": int((~x["covered"]).sum())}
        rr = runs[runs.strategy == s]
        r.update({"restarts_per_run": rr["restarts"].mean(), "cpu_mean": rr["cpu_mean"].mean(),
                  "rss_max_mib": rr["rss_max_mib"].max()})
        rows.append(r)
    st = pd.DataFrame(rows)
    # pairwise tests vs hybrid (Mann-Whitney U, two-sided, Holm-corrected)
    ref = lat[lat.strategy == "hybrid"]["lat"].dropna()
    ps, deltas = [], []
    for s in st.strategy:
        if s == "hybrid":
            ps.append(np.nan); deltas.append(np.nan); continue
        x = lat[lat.strategy == s]["lat"].dropna()
        ps.append(mannwhitney_p(x, ref))
        deltas.append(cliffs_delta(x, ref))
    mask = ~np.isnan(ps)
    adj = np.full(len(ps), np.nan)
    adj[mask] = holm(np.array(ps)[mask])
    st["p_holm_vs_hybrid"], st["cliffs_delta_vs_hybrid"] = adj, deltas
    st.to_csv(os.path.join(PROC, "sensitivity_summary.csv"), index=False)
    REPORT["sensitivity"] = st.to_dict("records")
    t = pd.DataFrame({"Strategy": st.strategy.map(lambda s: SHORT.get(s, s)), "N": st["N"],
                      "Median [95\\% CI] (s)": [f"{m:.2f} [{a:.2f}, {b:.2f}]" for m, a, b in zip(st["median"], st.median_ci_lo, st.median_ci_hi)],
                      "Mean (s)": st["mean"], "p95 (s)": st.p95, "Max (s)": st["max"],
                      "Restarts/run": st.restarts_per_run,
                      "$\\delta$ vs hyb.": st.cliffs_delta_vs_hybrid})
    tex_table(t, os.path.join(TAB, "sensitivity.tex"),
              "Directory time-to-coverage (creation $\\rightarrow$ verified configuration incl.\\ 1\\,s mock restart) for 30 tenants over 120\\,s, 2 seeds. Median CIs: bootstrap (5000 resamples). $\\delta$: Cliff's delta vs.\\ hybrid (all Holm-adjusted Mann--Whitney $p<0.05$ unless noted in text).",
              "tab:sensitivity", fmt={"Restarts/run": "{:.1f}"}, colfmt="lrrrrrrr")
    # figures: CDF + interval trade-off
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    for s in order:
        x = np.sort(lat[lat.strategy == s]["lat"].dropna())
        if len(x):
            ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", color=C[s], label=LABEL[s], lw=1.2)
    ax.set_xscale("log"); ax.set_xlabel("time to coverage (s, log)"); ax.set_ylabel("CDF")
    ax.legend(fontsize=6, loc="lower right")
    fig.savefig(os.path.join(FIG, "coverage_cdf.pdf")); plt.close(fig)
    pol = st[st.strategy.str.startswith("poll")].copy()
    pol["iv"] = pol.strategy.str[4:].astype(int)
    fig, ax = plt.subplots(figsize=(3.4, 2.2))
    ax.errorbar(pol.iv, pol["median"], yerr=[pol["median"] - pol.median_ci_lo, pol.median_ci_hi - pol["median"]],
                marker="o", color=C["poll5"], label="polling: median", capsize=2)
    ax.plot(pol.iv, pol.p95, marker="s", ls="--", color=C["poll60"], label="polling: p95")
    ax.plot(pol.iv, pol.iv / 2 + 1, ls=":", color="grey", label=r"model $\Delta/2 + T_r$")
    for s, mk in (("event", "^"), ("hybrid", "v")):
        r = st[st.strategy == s]
        if len(r):
            ax.axhline(float(r["median"].iloc[0]), color=C[s], lw=1, label=f"{s}: median")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel(r"polling interval $\Delta$ (s)"); ax.set_ylabel("time to coverage (s)")
    ax2 = ax.twinx(); ax2.bar(pol.iv, pol.restarts_per_run, width=pol.iv * 0.25, alpha=0.25, color="k")
    ax2.set_ylabel("restarts / run (bars)"); ax2.grid(False)
    h1, l1 = ax.get_legend_handles_labels()
    fig.legend(h1, l1, fontsize=6, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.08), frameon=False)
    fig.subplots_adjust(bottom=0.3)
    fig.savefig(os.path.join(FIG, "sensitivity.pdf")); plt.close(fig)


# ---------------------------------------------------------------- churn
def churn():
    runs, lat = load_suite("churn")
    if runs.empty:
        return
    runs.to_csv(os.path.join(PROC, "churn_runs.csv"), index=False)
    lat.to_csv(os.path.join(PROC, "churn_latency.csv"), index=False)
    agg = lat.groupby(["strategy", "n"]).agg(eligible=("covered", "size"), covered=("covered", "sum"),
                                              med=("lat", "median"), p95=("lat", lambda s: s.quantile(.95))).reset_index()
    m = runs[["strategy", "n", "restarts", "commits", "cpu_mean", "cpu_p95", "rss_max_mib", "max_entries", "precision", "recall"]].merge(agg, on=["strategy", "n"])
    m.to_csv(os.path.join(PROC, "churn_summary.csv"), index=False)
    REPORT["churn"] = m.to_dict("records")
    strategies = ["v1like-poll60", "poll60", "poll5", "event", "hybrid"]
    fig, axs = plt.subplots(1, 2, figsize=(7, 2.3))
    for s in strategies:
        x = m[m.strategy == s].sort_values("n")
        axs[0].plot(x.n, x.restarts, marker="o", color=C[s], label=LABEL[s])
        axs[1].plot(x.n, x.p95, marker="o", color=C[s], label=LABEL[s])
    axs[0].set_xscale("log"); axs[0].set_xlabel("tenants created per minute"); axs[0].set_ylabel("agent restarts (in run)")
    axs[1].set_xscale("log"); axs[1].set_yscale("log"); axs[1].set_xlabel("tenants created per minute"); axs[1].set_ylabel("p95 time to coverage (s)")
    h, l = axs[0].get_legend_handles_labels()
    fig.legend(h, l, fontsize=6, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.12), frameon=False)
    fig.subplots_adjust(bottom=0.28, wspace=0.35)
    fig.savefig(os.path.join(FIG, "churn.pdf")); plt.close(fig)
    t = m.copy()
    t["Strategy"] = t.strategy.map(SHORT)
    t = t.sort_values(["n", "strategy"])[["n", "Strategy", "covered", "eligible", "restarts", "med", "p95", "cpu_mean", "rss_max_mib"]]
    t.columns = ["Rate (/min)", "Strategy", "Cov.", "Elig.", "Restarts", "Med. (s)", "p95 (s)", "CPU (\\%)", "RSS (MiB)"]
    tex_table(t, os.path.join(TAB, "churn.tex"),
              "High-churn behaviour (60\\,s of tenant creation at the given rate, 75\\,s settle, 1 seed). CPU: mean per-process utilisation of the AutoFIM daemon in percent of one logical CPU; RSS: peak resident set.",
              "tab:churn", fmt={"Cov.": "{:.0f}", "Elig.": "{:.0f}", "Restarts": "{:.0f}", "CPU (\\%)": "{:.1f}", "RSS (MiB)": "{:.1f}"}, colfmt="rlrrrrrrr", wide=True)


# ---------------------------------------------------------------- ablation
def ablation():
    runs, lat = load_suite("ablation")
    if runs.empty:
        return
    runs.to_csv(os.path.join(PROC, "ablation_runs.csv"), index=False)
    agg = lat.groupby("strategy").agg(eligible=("covered", "size"), covered=("covered", "sum"),
                                      med=("lat", "median"), p95=("lat", lambda s: s.quantile(.95))).reset_index()
    r = runs.groupby("strategy").agg(restarts=("restarts", "mean"), entries=("n_final_entries", "mean"),
                                     max_entries=("max_entries", "mean"), ideal=("n_ideal_roots", "mean"),
                                     recall=("recall", "mean"), precision=("precision", "mean"),
                                     dropped=("dropped_notifications", "mean"),
                                     gap=("gap_files", "sum"), gap_bridged=("gap_bridged", "sum"),
                                     cpu=("cpu_mean", "mean")).reset_index().merge(agg, on="strategy")
    r.to_csv(os.path.join(PROC, "ablation_summary.csv"), index=False)
    REPORT["ablation"] = r.to_dict("records")
    order = ["hybrid", "hybrid-nodedup", "hybrid-nobatch", "event-drop20", "hybrid-drop20"]
    r = r.set_index("strategy").reindex([o for o in order if o in set(r.strategy)]).reset_index()
    t = pd.DataFrame({"Variant": r.strategy.map(SHORT), "Entries": r.entries, "Ideal": r.ideal,
                      "Prec.": r.precision, "Recall": r.recall, "Restarts": r.restarts, "Cov./Elig.": [f"{int(a)}/{int(b)}" for a, b in zip(r.covered, r.eligible)],
                      "Med. (s)": r.med, "p95 (s)": r.p95})
    tex_table(t, os.path.join(TAB, "ablation.tex"),
              "Ablation (200 tenants in 30\\,s, 3 seeds, means per run). Entries: final managed \\texttt{<directories>} entries; Recall: vs.\\ ideal root set at the end of the run.",
              "tab:ablation", fmt={"Entries": "{:.0f}", "Ideal": "{:.0f}", "Restarts": "{:.1f}", "Prec.": "{:.3f}", "Recall": "{:.3f}"}, colfmt="lrrrrrrrr")


# ---------------------------------------------------------------- idle overhead
def idle():
    runs, _ = load_suite("idle")
    if runs.empty:
        return
    rows = []
    for d in sorted(glob.glob(os.path.join(RAW, "idle", "*"))):
        s = json.load(open(os.path.join(d, "summary.json")))
        res = pd.read_csv(os.path.join(d, "resources.csv"))
        res = res[res.t >= s["t0"]]
        mets = jl(os.path.join(d, "metrics.jsonl"))
        rec = [m for m in mets if m.get("ev") == "reconcile"]
        n_rst = sum(1 for m in mets if m.get("ev") == "apply" and m["restarted"] and m["t"] >= s["t0"])
        rows.append({"strategy": s["strategy"], "cpu_mean": res.cpu_percent.mean(),
                     "cpu_ci": boot_ci(res.cpu_percent, np.mean), "cpu_p95": res.cpu_percent.quantile(.95),
                     "rss_mean_mib": res.rss_bytes.mean() / 2**20, "rss_max_mib": res.rss_bytes.max() / 2**20,
                     "n_dirs": rec[0]["n_dirs"] if rec else np.nan,
                     "scan_s_median": np.median([m["dur"] for m in rec]) if rec else np.nan, "n_samples": len(res),
                     "restarts": n_rst, "duration_s": s["t_wl_end"] - s["t0"]})
    st = pd.DataFrame(rows)
    st.to_csv(os.path.join(PROC, "idle_overhead.csv"), index=False)
    REPORT["idle"] = st.to_dict("records")
    order = [s for s in ["v1like-poll60", "poll1", "poll5", "poll60", "event", "hybrid"] if s in set(st.strategy)]
    st = st.set_index("strategy").reindex(order).reset_index()
    t = pd.DataFrame({"Strategy": st.strategy.map(SHORT),
                      "CPU mean [95\\% CI] (\\%)": [f"{m:.2f} [{a:.2f}, {b:.2f}]" for m, (a, b) in zip(st.cpu_mean, st.cpu_ci)],
                      "CPU p95 (\\%)": st.cpu_p95, "RSS mean (MiB)": st.rss_mean_mib, "RSS max (MiB)": st.rss_max_mib,
                      "Scan (s)": st.scan_s_median, "Restarts": st.restarts})
    tex_table(t, os.path.join(TAB, "idle.tex"),
              f"Steady-state overhead of the AutoFIM daemon on an unchanged tree of {int(st.n_dirs.dropna().iloc[0]) if st.n_dirs.notna().any() else '?'} directories (150\\,s, 0.5\\,s sampling). CPU in percent of one logical CPU (percentage points of a single core); RSS in MiB ($2^{{20}}$ bytes).",
              "tab:idle", fmt={"CPU p95 (\\%)": "{:.1f}", "RSS mean (MiB)": "{:.1f}", "RSS max (MiB)": "{:.1f}", "Scan (s)": "{:.2f}"}, colfmt="lrrrrrr")
    fig, ax = plt.subplots(figsize=(3.4, 1.9))
    ax.bar(range(len(st)), st.cpu_mean, color=[C[s] for s in st.strategy],
           yerr=[st.cpu_mean - [c[0] for c in st.cpu_ci], [c[1] for c in st.cpu_ci] - st.cpu_mean], capsize=2)
    ax.set_xticks(range(len(st))); ax.set_xticklabels([LABEL[s].split(" (")[0] for s in st.strategy], rotation=20, fontsize=6)
    ax.set_ylabel("daemon CPU (% of one core)")
    fig.savefig(os.path.join(FIG, "idle_cpu.pdf")); plt.close(fig)


# ---------------------------------------------------------------- scalability
def scalability():
    p = os.path.join(RAW, "e8_scalability.json")
    if not os.path.exists(p):
        return
    d = json.load(open(p))
    # E8b: root selection re-timed with the released code (same inputs and root counts)
    final = json.load(open(os.path.join(RAW, "e8b_minroots_final.json")))["minimal_roots"]
    assert [(r["n"], r["n_roots"]) for r in final] == [(r["n"], r["n_roots"]) for r in d["minimal_roots"]]
    d["minimal_roots"] = final
    mr = pd.DataFrame([{"n": r["n"], "median_s": np.median(r["times_s"]), "peak_mib": r["peak_bytes"] / 2**20, "roots": r["n_roots"]} for r in d["minimal_roots"]])
    sc = pd.DataFrame([{"n_dirs": r["n_dirs"], "scan_s": np.median(r["scan_times_s"]), "scan_classify_s": np.median(r["scan_classify_times_s"])} for r in d["scan"]])
    rv = pd.DataFrame([{"entries": r["entries"], "median_s": np.median(r["times_s"])} for r in d["render_validate"]])
    bd = pd.DataFrame(d["budget"])
    for name, df in (("scal_minroots", mr), ("scal_scan", sc), ("scal_render", rv), ("budget", bd)):
        df.to_csv(os.path.join(PROC, name + ".csv"), index=False)
    # empirical exponent (log-log slope)
    slope = np.polyfit(np.log(mr.n), np.log(mr.median_s), 1)[0]
    slope_scan = np.polyfit(np.log(sc.n_dirs), np.log(sc.scan_s), 1)[0]
    REPORT["scalability"] = {"minroots": mr.to_dict("records"), "minroots_loglog_slope": slope,
                             "scan": sc.to_dict("records"), "scan_loglog_slope": slope_scan,
                             "render": rv.to_dict("records")}
    fig, axs = plt.subplots(1, 2, figsize=(7, 2.2))
    axs[0].loglog(mr.n, mr.median_s, "o-", color=C["hybrid"], label=f"minimal roots (slope {slope:.2f})")
    axs[0].loglog(sc.n_dirs, sc.scan_s, "s-", color=C["poll60"], label=f"bounded scan (slope {slope_scan:.2f})")
    axs[0].loglog(sc.n_dirs, sc.scan_classify_s, "^--", color=C["poll5"], label="scan + policy match")
    axs[0].set_xlabel("directories"); axs[0].set_ylabel("median time (s)"); axs[0].legend(fontsize=6)
    for case, mk in zip(bd.case.unique(), ("o", "s")):
        x = bd[bd.case == case]
        lab = "synthetic" if case.startswith("synthetic") else "C:/Program Files"
        axs[1].plot(x.K, x.dp_cost, marker=mk, color=C["hybrid"], label=f"Exact DP (Ours), {lab}")
        axs[1].plot(x.K, x.greedy_cost, marker=mk, ls="--", color=C["poll60"], label=f"Greedy merge, {lab}")
    # annotate the largest DP-vs-greedy gap, as a "reduction" arrow
    g = bd.assign(gap=bd.greedy_cost - bd.dp_cost).sort_values("gap").iloc[-1]
    if g.gap > 0:
        axs[1].annotate("", xy=(g.K, g.dp_cost), xytext=(g.K, g.greedy_cost),
                        arrowprops=dict(arrowstyle="<->", color=ps.ORANGE, lw=1.0, ls="--"))
        axs[1].text(g.K * 0.28, g.dp_cost + 0.52 * (g.greedy_cost - g.dp_cost),
                    f"{100 * g.gap / g.greedy_cost:.1f}% less\nexcess scope\n(K={int(g.K)})",
                    color=ps.ORANGE, fontsize=6, ha="right", va="center", fontweight="bold",
                    bbox=dict(fc="white", ec="none", alpha=0.85, pad=0.5))
    axs[1].set_xscale("log"); axs[1].set_xlabel("Budget K (max. entries)")
    axs[1].set_ylabel("Excess scope (extra dirs)")
    axs[1].legend(fontsize=5.6, loc="lower left", bbox_to_anchor=(0.0, 0.2))
    axs[0].set_xlabel("Directories"); axs[0].set_ylabel("Median time (s)")
    fig.subplots_adjust(wspace=0.4)
    fig.savefig(os.path.join(FIG, "scalability_budget.pdf")); plt.close(fig)
    bsum = []
    for case in bd.case.unique():
        x = bd[bd.case == case]
        worse = x[x.greedy_cost > x.dp_cost + 1e-9]
        bsum.append({"case": case, "n_dirs": int(x.n_dirs.iloc[0]), "m": int(x.m_targets.iloc[0]),
                     "Ks": len(x), "greedy_worse_count": len(worse),
                     "max_rel_gap": float(((x.greedy_cost - x.dp_cost) / x.dp_cost.replace(0, np.nan)).max()),
                     "dp_time_max_s": float(x.dp_time_s.max()), "scope_root_cost": float(x.scope_root_cost.iloc[0]),
                     "rows": x[["K", "dp_cost", "greedy_cost", "dp_time_s", "greedy_time_s"]].to_dict("records")})
    REPORT["budget"] = bsum


if __name__ == "__main__":
    for f in (audit, accuracy, sensitivity, churn, ablation, idle, scalability):
        try:
            f()
            print("ok", f.__name__)
        except Exception as e:
            import traceback; traceback.print_exc()
            print("FAILED", f.__name__, e)
    with open(os.path.join(PROC, "report.json"), "w") as fh:
        json.dump(REPORT, fh, indent=1, default=lambda o: float(o) if isinstance(o, (np.floating, np.integer)) else str(o))


# ---------------------------------------------------------------- in-text numbers
def numbers():
    """Write tables/numbers.tex: every number quoted in the manuscript text."""
    R = REPORT
    out = {}

    def f(x, nd=1):
        return f"{x:.{nd}f}"

    env = json.load(open(os.path.join(RAW, "environment.json")))
    out["EnvPlatform"] = "Windows~11 Pro (build " + env["platform"].split("-")[2].split(".")[-1] + ")" if "Windows" in env["platform"] else env["platform"]
    out["EnvCPU"] = "AMD Ryzen~5 PRO 5650U (6 cores/12 threads)"
    out["EnvRAM"] = f(env["ram_gib"], 0)
    out["EnvPython"] = env["python"]
    sens = {r["strategy"]: r for r in R.get("sensitivity", [])}
    if sens:
        out["SensN"] = str(int(sens["hybrid"]["N"]))
        for key, name in (("hybrid", "Hyb"), ("event", "Evt"), ("poll1", "PollOne"), ("poll5", "PollFive"),
                          ("poll10", "PollTen"), ("poll30", "PollThirty"), ("poll60", "PollSixty")):
            if key in sens:
                out[f"Sens{name}Med"] = f(sens[key]["median"])
                out[f"Sens{name}Pnf"] = f(sens[key]["p95"])
                out[f"Sens{name}Max"] = f(sens[key]["max"])
                out[f"Sens{name}Restarts"] = f(sens[key]["restarts_per_run"])
                out[f"Sens{name}Delta"] = f(sens[key].get("cliffs_delta_vs_hybrid", float("nan")), 2)
    ch = R.get("churn", [])
    if ch:
        def cr(s, n, k):
            x = [r for r in ch if r["strategy"] == s and r["n"] == n]
            return x[0][k] if x else float("nan")
        for s, name in (("hybrid", "Hyb"), ("event", "Evt"), ("poll5", "PollFive"), ("poll60", "PollSixty"), ("v1like-poll60", "Vone")):
            out[f"Churn{name}RestartsLow"] = f(cr(s, 10, "restarts"), 0)
            out[f"Churn{name}RestartsHigh"] = f(cr(s, 500, "restarts"), 0)
            out[f"Churn{name}PnfHigh"] = f(cr(s, 500, "p95"))
            out[f"Churn{name}CPUHigh"] = f(cr(s, 500, "cpu_mean"))
        out["ChurnRootsHigh"] = f(cr("hybrid", 500, "eligible"), 0)
    idle = {r["strategy"]: r for r in R.get("idle", [])}
    if idle:
        out["IdleDirs"] = f"{int(next(iter(idle.values()))['n_dirs']):,}".replace(",", "{,}")
        for key, name in (("poll1", "PollOne"), ("poll5", "PollFive"), ("poll60", "PollSixty"), ("event", "Evt"), ("hybrid", "Hyb"), ("v1like-poll60", "Vone")):
            if key in idle:
                out[f"Idle{name}CPU"] = f(idle[key]["cpu_mean"])
                out[f"Idle{name}Restarts"] = f(idle[key].get("restarts", float("nan")), 0)
        out["IdleRSSMax"] = f(max(r["rss_max_mib"] for r in idle.values()))
        out["IdleScan"] = f(np.nanmedian([r["scan_s_median"] for r in idle.values()]))
    acc = R.get("accuracy", [])
    if acc:
        A = pd.DataFrame(acc)
        for s, name in (("poll5", "Poll"), ("event", "Evt"), ("hybrid", "Hyb")):
            x = A[A.strategy == s]
            out[f"AccPrecMin{name}"] = f(x.precision.min(), 3)
            out[f"AccRecallMin{name}"] = f(x.recall.min(), 3)
            out[f"AccShortSeen{name}"] = str(int(x.short_seen.sum()))
            out[f"AccGapBridged{name}"] = str(int(x.gap_bridged.sum()))
            out[f"AccLatMedMax{name}"] = f(x.lat_med.max())
            out[f"AccRestartsMax{name}"] = f(x.restarts.max())
            out[f"AccCovered{name}"] = str(int(x.covered.sum()))
            out[f"AccEligible{name}"] = str(int(x.eligible.sum()))
        out["AccShortTotal"] = str(int(A[A.strategy == "hybrid"].short.sum()))
        out["AccGapTotal"] = str(int(A[A.strategy == "hybrid"].gap.sum()))
    ab = {r["strategy"]: r for r in R.get("ablation", [])}
    if ab:
        for key, name in (("hybrid", "Hyb"), ("hybrid-nodedup", "Nodedup"), ("hybrid-nobatch", "Nobatch"),
                          ("event-drop20", "EvtDrop"), ("hybrid-drop20", "HybDrop")):
            if key in ab:
                out[f"Abl{name}Entries"] = f(ab[key]["entries"], 0)
                out[f"Abl{name}MaxEntries"] = f(ab[key]["max_entries"], 0)
                out[f"Abl{name}Restarts"] = f(ab[key]["restarts"])
                out[f"Abl{name}Med"] = f(ab[key]["med"])
                out[f"Abl{name}Pnf"] = f(ab[key]["p95"])
                out[f"Abl{name}Recall"] = f(ab[key]["recall"], 3)
                out[f"Abl{name}Prec"] = f(ab[key]["precision"], 3)
                out[f"Abl{name}Dropped"] = f(ab[key]["dropped"], 0)
                out[f"Abl{name}Uncov"] = f(ab[key]["eligible"] - ab[key]["covered"], 0)
        out["AblIdeal"] = f(ab["hybrid"]["ideal"], 0)
    sc = R.get("scalability")
    if sc:
        mr = {r["n"]: r for r in sc["minroots"]}
        out["ScalMillion"] = f(mr[1_000_000]["median_s"], 2)
        out["ScalMillionMiB"] = f(mr[1_000_000]["peak_mib"], 0)
        out["ScalHundredK"] = f(mr[100_000]["median_s"], 2)
        out["ScalMinSlope"] = f(sc["minroots_loglog_slope"], 2)
        out["ScalScanSlope"] = f(sc["scan_loglog_slope"], 2)
        big = max(sc["scan"], key=lambda r: r["n_dirs"])
        out["ScalScanDirs"] = f"{big['n_dirs']:,}".replace(",", "{,}")
        out["ScalScanTime"] = f(big["scan_s"], 2)
        rv = {r["entries"]: r for r in sc["render"]}
        out["ScalRenderTenK"] = f(rv[10000]["median_s"] * 1000, 0)
    for b in R.get("budget", []):
        rows = {r["K"]: r for r in b["rows"]}
        tag = "Synth" if b["case"].startswith("synthetic") else "Real"
        out[f"Budget{tag}Dirs"] = f"{b['n_dirs']:,}".replace(",", "{,}")
        out[f"Budget{tag}M"] = str(b["m"])
        out[f"Budget{tag}Scope"] = f(b["scope_root_cost"], 0)
        out[f"Budget{tag}DPTime"] = f(b["dp_time_max_s"] * 1000, 0)
        out[f"Budget{tag}GreedyWorse"] = str(b["greedy_worse_count"])
        out[f"Budget{tag}Ks"] = str(b["Ks"])
        if 256 in rows:
            out[f"Budget{tag}DPTwoFiftySix"] = f(rows[256]["dp_cost"], 0)
            out[f"Budget{tag}GreedyTwoFiftySix"] = f(rows[256]["greedy_cost"], 0)
    au = R.get("audit")
    with open(os.path.join(TAB, "numbers.tex"), "w", encoding="utf-8") as fh:
        fh.write("% generated by analysis/analyze.py -- do not edit\n")
        for k, v in sorted(out.items()):
            fh.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
    with open(os.path.join(PROC, "numbers.json"), "w") as fh:
        json.dump(out, fh, indent=1)


if __name__ == "__main__":
    try:
        numbers()
        print("ok numbers")
    except Exception:
        import traceback; traceback.print_exc()
