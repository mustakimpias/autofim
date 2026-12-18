#!/usr/bin/env python3
"""Join agent-side operation logs with manager alerts (alerts.json lines).

  python3 analyze_e2e.py e1 e1_ops.csv alerts_lab.jsonl  > e1_result.csv
  python3 analyze_e2e.py e3 e3_ops.csv alerts_lab.jsonl  > e3_result.csv
  python3 analyze_e2e.py e5 e5_ops.csv alerts_lab.jsonl --restarts e5_restarts.csv

Latency = manager alert 'timestamp' - agent operation time.  Both hosts must be
NTP-synchronised (record `chronyc tracking` offsets on both; the offset bounds
the latency error).  Rule ids: 554 added, 550 modified, 553 deleted.
"""
import csv, json, sys, argparse
from datetime import datetime

EV = {"create": "added", "modify": "modified", "delete": "deleted"}

def ts(s):  # 2026-01-01T10:00:00.123+0000
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()

def load_alerts(p):
    out = {}
    for line in open(p):
        try:
            a = json.loads(line)
        except ValueError:
            continue
        sc = a.get("syscheck") or {}
        path = sc.get("path") or (a.get("data") or {}).get("path")
        ev = sc.get("event") or (a.get("data") or {}).get("action")
        if path:
            out.setdefault((path, ev), []).append((ts(a["timestamp"]), a["rule"]["id"], "bridge" if "autofim_bridge" in line else "syscheck"))
    return out

ap = argparse.ArgumentParser()
ap.add_argument("exp"); ap.add_argument("ops"); ap.add_argument("alerts"); ap.add_argument("--restarts")
a = ap.parse_args()
al = load_alerts(a.alerts)
w = csv.writer(sys.stdout)
w.writerow(["exp", "arm", "trial", "op", "path", "t_op", "detected_syscheck", "latency_s", "n_alerts", "detected_bridge"])
for r in csv.DictReader(open(a.ops)):
    if r["op"] == "mkdir":
        continue
    t_op = int(r["t_op_ns"]) / 1e9
    hits = al.get((r["path"], EV[r["op"]]), [])
    sys_hits = [h for h in hits if h[2] == "syscheck"]
    br = [h for h in hits if h[2] == "bridge"] or al.get((r["path"], r["op"] + "d"), [])
    lat = (min(h[0] for h in sys_hits) - t_op) if sys_hits else ""
    w.writerow([a.exp, r.get("arm", ""), r.get("trial", r.get("seq", "")), r["op"], r["path"], f"{t_op:.6f}",
                int(bool(sys_hits)), f"{lat:.6f}" if lat != "" else "", len(sys_hits), int(bool(br))])
