"""Component-level discovery / coverage experiments (E2, E4, E6, E7, E9, E10).

Each run:
  1. builds a lab tree  <lab>/tenants  and an ossec.conf copy with markers;
  2. starts the AutoFIM v2 daemon as a separate process (mock Wazuh agent whose
     restart takes MOCK_RESTART seconds) and samples its CPU and RSS with psutil;
  3. replays a seeded workload of tenant creations (with nested, non-eligible,
     special-character, short-lived and renamed directories, plus a file written
     into every new config directory right after it is created);
  4. stops the daemon and stores all raw records.

Policy: requested monitoring roots are  tenants/*/config  and  tenants/*/bin
(real-time); tenants/*/cache is excluded.  Nothing about Wazuh's own event
pipeline is measured here; see experiments/e2e_wazuh for the testbed package.
"""
import argparse
import heapq
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time

import psutil

from common import BASE_CONF, LAB, RAW, ROOT, env_info, fresh_dir

from autofim.confxml import static_entries
from autofim.paths import from_key, to_key
from autofim.policy import Policy
from autofim.roots import Entry, minimal_roots
from autofim.discovery import scan

MOCK_RESTART = 1.0  # seconds; stand-in for agent restart + FIM re-arm time

STRATEGIES = {
    # name: CLI args
    "v1like-poll60": ["--mode", "poll", "--interval", "60", "--no-change-aware"],
    "poll1": ["--mode", "poll", "--interval", "1"],
    "poll5": ["--mode", "poll", "--interval", "5"],
    "poll10": ["--mode", "poll", "--interval", "10"],
    "poll30": ["--mode", "poll", "--interval", "30"],
    "poll60": ["--mode", "poll", "--interval", "60"],
    "event": ["--mode", "event", "--debounce", "2", "--max-delay", "10"],
    "hybrid": ["--mode", "hybrid", "--debounce", "2", "--max-delay", "10", "--reconcile", "30"],
    # ablations
    "hybrid-nodedup": ["--mode", "hybrid", "--debounce", "2", "--max-delay", "10", "--reconcile", "30", "--no-dedup"],
    "hybrid-nobatch": ["--mode", "hybrid", "--debounce", "0", "--max-delay", "0", "--reconcile", "30"],
    "event-drop20": ["--mode", "event", "--debounce", "2", "--max-delay", "10", "--drop-prob", "0.2"],
    "hybrid-drop20": ["--mode", "hybrid", "--debounce", "2", "--max-delay", "10", "--reconcile", "15", "--drop-prob", "0.2"],
}


def policy_for(base, nested=False):
    """nested=True requests config/** (config AND every directory below it),
    as an administrator writing '/**' patterns would; only root
    de-duplication collapses these to one entry per tenant."""
    b = base.replace("\\", "/")
    cfg = b + "/tenants/*/config" + ("/**" if nested else "")
    return {"scopes": [base], "max_depth": 6,
            "rules": [{"include": cfg, "attrs": {"realtime": "yes"}},
                      {"include": b + "/tenants/*/bin", "attrs": {"realtime": "yes"}}],
            "exclude": ["**/cache"]}


def tenant_name(i, rng):
    r = rng.random()
    if r < 0.08:
        return f"t{i:05d} with space"
    if r < 0.14:
        return f"t{i:05d}&R&D'x"
    if r < 0.20:
        return f"t{i:05d}_ünïcødé"
    return f"t{i:05d}"


class Workload:
    def __init__(self, base, n, window, seed, p_short=0.10, p_rename=0.05, burst=False):
        self.base, self.n, self.window = base, n, window
        self.rng = random.Random(seed)
        self.p_short, self.p_rename, self.burst = p_short, p_rename, burst
        self.log = []
        self.q = []

    def plan(self):
        t = 0.0
        for i in range(self.n):
            if self.burst:
                t = self.rng.uniform(0, self.window)
            else:
                t += self.rng.expovariate(self.n / self.window)
            name = tenant_name(i, self.rng)
            heapq.heappush(self.q, (t, i, "create", name))
            u = self.rng.random()
            if u < self.p_short:
                heapq.heappush(self.q, (t + 0.5, i, "delete", name))
            elif u < self.p_short + self.p_rename:
                heapq.heappush(self.q, (t + 3.0, i, "rename", name))

    def run(self, t0):
        tdir = os.path.join(self.base, "tenants")
        while self.q:
            t, i, op, name = heapq.heappop(self.q)
            dt = t0 + t - time.time()
            if dt > 0:
                time.sleep(dt)
            p = os.path.join(tdir, name)
            ts = time.time()
            try:
                if op == "create":
                    os.makedirs(os.path.join(p, "config", "nested"))
                    os.makedirs(os.path.join(p, "bin"))
                    os.makedirs(os.path.join(p, "uploads"))
                    os.makedirs(os.path.join(p, "cache"))
                    tc = time.time()
                    fp = os.path.join(p, "config", "app.conf")
                    with open(fp, "w") as fh:
                        fh.write("v1\n")
                    self.log.append({"op": "create", "tenant": name, "ts": ts, "t_done": tc,
                                     "eligible": [os.path.join(p, "config"), os.path.join(p, "bin")],
                                     "file": fp, "t_file": time.time()})
                elif op == "delete":
                    shutil.rmtree(p)
                    self.log.append({"op": "delete", "tenant": name, "ts": ts})
                elif op == "rename":
                    os.rename(p, p + "_renamed")
                    self.log.append({"op": "rename", "tenant": name, "ts": ts, "new": p + "_renamed",
                                     "eligible": [os.path.join(p + "_renamed", "config"),
                                                  os.path.join(p + "_renamed", "bin")]})
            except OSError as e:
                self.log.append({"op": op + "_error", "tenant": name, "ts": ts, "err": str(e)})


def sample_resources(pid, out, stop, period=0.5):
    try:
        pr = psutil.Process(pid)
        pr.cpu_percent(None)
        while not stop.is_set():
            time.sleep(period)
            try:
                with pr.oneshot():
                    out.append((time.time(), pr.cpu_percent(None), pr.memory_info().rss))
            except psutil.Error:
                break
    except psutil.Error:
        pass


def read_jsonl(p):
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def run_one(suite, strategy, n, window, seed, settle, pre_tenants=0, burst=False, idle=False, nested=False):
    run_id = f"{strategy}_n{n}_s{seed}"
    out = os.path.join(RAW, suite, run_id)
    os.makedirs(out, exist_ok=True)
    lab = fresh_dir(f"{suite}/{run_id}")
    base = os.path.join(lab, "root")
    os.makedirs(os.path.join(base, "tenants"))
    for i in range(pre_tenants):  # pre-existing static tree (idle / scalability)
        p = os.path.join(base, "tenants", f"pre{i:05d}")
        for sub in ("config/a/b", "bin", "uploads/x", "cache"):
            os.makedirs(os.path.join(p, sub))
    conf = os.path.join(lab, "ossec.conf")
    with open(conf, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(BASE_CONF)
    pol = os.path.join(lab, "policy.json")
    json.dump(policy_for(base, nested), open(pol, "w"))
    met, brg, stop_file = os.path.join(out, "metrics.jsonl"), os.path.join(out, "bridge.jsonl"), os.path.join(lab, "STOP")
    for f in (met, brg):
        if os.path.exists(f):
            os.remove(f)
    cmd = [sys.executable, "-m", "autofim", "run", "--policy", pol, "--conf", conf,
           "--state", os.path.join(lab, "state"), "--agent", "mock", "--mock-delay", str(MOCK_RESTART),
           "--metrics", met, "--bridge-log", brg, "--stop-file", stop_file, "--seed", str(seed)] + STRATEGIES[strategy]
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    proc = subprocess.Popen(cmd, env=env, stderr=open(os.path.join(out, "stderr.txt"), "w"))
    res, stop = [], threading.Event()
    th = threading.Thread(target=sample_resources, args=(proc.pid, res, stop), daemon=True)
    th.start()
    # wait until the initial apply happened
    t_wait = time.time()
    while time.time() - t_wait < 60 and not any(r.get("ev") == "apply" for r in read_jsonl(met)):
        time.sleep(0.1)
    t0 = time.time() + 1.0
    wl = Workload(base, n, window, seed, burst=burst)
    if not idle:
        wl.plan()
        wl.run(t0)
    else:
        time.sleep(window)
    t_wl_end = time.time()
    time.sleep(settle)
    open(stop_file, "w").close()
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
    stop.set()
    th.join()

    # ground truth at end
    p = Policy.from_dict(policy_for(base, nested))
    eligible_now = sorted(d for d in scan(p) if p.classify(d))
    ideal = {e.key for e in minimal_roots([Entry(to_key(d), p.classify(d).attrs) for d in eligible_now])}
    final_text = open(conf, encoding="utf-8").read()
    final = {e.key for e in static_entries(final_text.replace("<!-- AUTOFIM_START -->", "").replace("<!-- AUTOFIM_END -->", ""))
             if from_key(e.key) != "/etc"}
    shutil.copy(conf, os.path.join(out, "final_ossec.conf"))
    with open(os.path.join(out, "workload.jsonl"), "w", encoding="utf-8") as fh:
        for r in wl.log:
            fh.write(json.dumps(r) + "\n")
    with open(os.path.join(out, "resources.csv"), "w") as fh:
        fh.write("t,cpu_percent,rss_bytes\n")
        for r in res:
            fh.write(f"{r[0]:.3f},{r[1]:.2f},{r[2]}\n")
    tp = len(final & ideal)
    summ = {"suite": suite, "strategy": strategy, "n": n, "window": window, "seed": seed,
            "settle": settle, "mock_restart_s": MOCK_RESTART, "t0": t0, "t_wl_end": t_wl_end,
            "n_eligible_final": len(eligible_now), "n_ideal_roots": len(ideal),
            "n_final_entries": len(final), "tp": tp,
            "precision": tp / len(final) if final else (1.0 if not ideal else 0.0),
            "recall": tp / len(ideal) if ideal else 1.0,
            "cmd": cmd[3:], "exit": proc.returncode}
    json.dump(summ, open(os.path.join(out, "summary.json"), "w"), indent=1)
    shutil.rmtree(lab, ignore_errors=True)
    print(json.dumps({k: summ[k] for k in ("strategy", "n", "seed", "precision", "recall", "n_final_entries", "n_ideal_roots")}), flush=True)
    return summ


SUITES = {
    # suite: list of (strategy, n, window, seed, settle, kwargs)
    "accuracy": [(s, n, 30, seed, 15, {}) for n in (10, 50, 100, 200, 500, 1000)
                 for s in ("poll5", "event", "hybrid") for seed in (1, 2, 3)],
    "sensitivity": [(s, 30, 120, seed, 15 + (int(s[4:]) if s.startswith("poll") else 0), {})
                    for s in ("poll1", "poll5", "poll10", "poll30", "poll60", "event", "hybrid") for seed in (11, 12)],
    "churn": [(s, rate, 60, 21, 75, {}) for rate in (10, 50, 100, 500)
              for s in ("v1like-poll60", "poll60", "poll5", "event", "hybrid")],
    "ablation": [(s, 200, 30, seed, 40, {"nested": True}) for s in ("hybrid", "hybrid-nodedup", "hybrid-nobatch", "event-drop20", "hybrid-drop20")
                 for seed in (31, 32, 33)],
    "idle": [(s, 0, 150, 41, 0, {"pre_tenants": 4000, "idle": True})
             for s in ("v1like-poll60", "poll1", "poll5", "poll60", "event", "hybrid")],
}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("suites", nargs="+", choices=list(SUITES))
    a = ap.parse_args()
    json.dump(env_info(), open(os.path.join(RAW, "environment.json"), "w"), indent=1)
    for suite in a.suites:
        for strategy, n, window, seed, settle, kw in SUITES[suite]:
            run_one(suite, strategy, n, window, seed, settle, **kw)
