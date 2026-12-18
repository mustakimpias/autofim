"""E8 scalability micro-benchmarks and budgeted-cover quality (component level).

(a) minimal_roots run time / peak memory vs number of requested directories
(b) bounded scan time vs on-disk directory count (real NTFS trees)
(c) render + validate time vs number of entries
(d) budgeted cover: over-coverage vs budget K for exact DP, greedy merge and a
    single scope root, on a synthetic multi-tenant tree and on a real
    read-only tree (C:/Program Files, targets = every directory named 'bin').
"""
import gc
import json
import os
import random
import statistics
import time
import tracemalloc

from common import RAW, env_info, fresh_dir

from autofim.confxml import render_block, validate
from autofim.discovery import scan
from autofim.paths import from_key, to_key
from autofim.policy import Policy
from autofim.roots import Entry, budgeted_cover, greedy_cover, minimal_roots, subtree_weights

RT = (("realtime", "yes"),)
REPS = 5


def synth_requested(n, rng):
    out = []
    for i in range(n):
        depth = rng.randint(2, 7)
        k = ("/", "srv", f"t{rng.randrange(max(1, n // 20))}") + tuple(f"d{rng.randrange(6)}" for _ in range(depth))
        out.append(Entry(k, RT))
    return out


def timeit(fn, reps=REPS):
    ts = []
    for _ in range(reps):
        gc.collect()
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return ts


def bench_minimal_roots():
    rows = []
    rng = random.Random(1)
    for n in (1_000, 10_000, 100_000, 1_000_000):
        req = synth_requested(n, rng)
        ts = timeit(lambda: minimal_roots(req), reps=REPS if n < 1_000_000 else 3)
        tracemalloc.start()
        out = minimal_roots(req)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        rows.append({"n": n, "times_s": ts, "peak_bytes": peak, "n_roots": len(out)})
        print("minimal_roots", n, statistics.median(ts), len(out), flush=True)
    return rows


def bench_scan():
    rows = []
    for n_t in (250, 1250, 5000, 12500):  # x4 dirs per tenant
        lab = fresh_dir(f"scal/scan_{n_t}")
        for i in range(n_t):
            for sub in ("config", "bin", "uploads", "cache"):
                os.makedirs(os.path.join(lab, "tenants", f"t{i}", sub))
        pol = Policy.from_dict({"scopes": [lab], "rules": [{"include": "**/config"}], "max_depth": 6})
        scan(pol)  # warm metadata cache
        ts = timeit(lambda: scan(pol))
        n_dirs = len(scan(pol))
        ts_cls = timeit(lambda: [pol.classify(d) for d in scan(pol)])
        rows.append({"n_dirs": n_dirs, "scan_times_s": ts, "scan_classify_times_s": ts_cls})
        print("scan", n_dirs, statistics.median(ts), statistics.median(ts_cls), flush=True)
    return rows


def bench_render():
    rows = []
    hdr = "<ossec_config><syscheck>\n"
    for m in (10, 100, 1000, 10000):
        ents = [(f"/srv/t{i}/config", {"realtime": "yes"}) for i in range(m)]
        ts = timeit(lambda: validate(hdr + render_block(ents) + "\n</syscheck></ossec_config>"))
        rows.append({"entries": m, "times_s": ts})
        print("render+validate", m, statistics.median(ts), flush=True)
    return rows


def tenant_tree(n_tenants, rng):
    dirs, targets = [("/", "srv")], []
    for i in range(n_tenants):
        t = ("/", "srv", f"g{i % 40}", f"t{i}")
        dirs += [t[:3], t]
        for sub in ("config", "bin", "uploads", "cache", "logs"):
            k = t + (sub,)
            dirs.append(k)
            for j in range(rng.randint(0, 12)):
                dirs.append(k + (f"s{j}",))
        targets.append(t + ("config",))
    return sorted(set(dirs)), targets


def real_tree():
    pol = Policy.from_dict({"scopes": ["C:/Program Files"], "rules": [{"include": "**/bin"}], "max_depth": 8})
    dirs = scan(pol)
    keys = [to_key(d) for d in dirs]
    targets = [k for k in keys if k[-1].lower() == "bin"]
    return keys, targets, to_key("C:/Program Files")


def bench_budget():
    rows = []
    rng = random.Random(5)
    cases = []
    dirs, targets = tenant_tree(600, rng)
    cases.append(("synthetic_600_tenants", dirs, targets, ("/", "srv")))
    try:
        cases.append(("real_ProgramFiles_bin",) + real_tree())
    except Exception as e:  # pragma: no cover
        print("real tree unavailable", e)
    for name, dirs, targets, scope in cases:
        anti = [e.key for e in minimal_roots([Entry(t, RT) for t in targets])]
        S = subtree_weights(dirs, anti)
        m = len(anti)
        Ks = sorted({k for k in (1, 2, 5, 10, 20, 50, 100, 128, 200, 256, 400, m) if k <= m})
        for K in Ks:
            t = time.perf_counter(); dp = budgeted_cover(anti, S, K, [scope]); tdp = time.perf_counter() - t
            t = time.perf_counter(); gr = greedy_cover(anti, S, K, [scope]); tgr = time.perf_counter() - t
            rows.append({"case": name, "n_dirs": len(dirs), "m_targets": m, "K": K,
                         "dp_cost": dp.cost, "dp_roots": len(dp.roots), "dp_time_s": tdp,
                         "greedy_cost": gr.cost, "greedy_roots": len(gr.roots), "greedy_time_s": tgr,
                         "scope_root_cost": S.get(scope, 0.0)})
            print(name, m, K, dp.cost, gr.cost, round(tdp, 3), round(tgr, 3), flush=True)
    return rows


if __name__ == "__main__":
    out = {"env": env_info()}
    out["minimal_roots"] = bench_minimal_roots()
    out["render_validate"] = bench_render()
    out["scan"] = bench_scan()
    out["budget"] = bench_budget()
    with open(os.path.join(RAW, "e8_scalability.json"), "w") as fh:
        json.dump(out, fh, indent=1)
