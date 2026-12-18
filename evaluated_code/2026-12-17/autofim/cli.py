"""Command-line entry point.

  autofim run      --policy P --conf C --state S [--mode hybrid] ...
  autofim once     --policy P --conf C --state S        (one reconcile + apply)
  autofim plan     --policy P --conf C                  (print entries, no write)
  autofim recover  --conf C --state S
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .agent import MockAgent, SystemdAgent, WindowsServiceAgent
from .bridge import Bridge
from .confxml import Reconfigurator
from .daemon import AutoFIM, Metrics
from .policy import Policy


def _agent(name: str, delay: float):
    if name == "systemd":
        return SystemdAgent()
    if name == "windows":
        return WindowsServiceAgent()
    if name == "mock":
        return MockAgent(delay=delay)
    if name == "mock-fail":
        return MockAgent(delay=delay, fail=True)
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="autofim")
    ap.add_argument("cmd", choices=["run", "once", "plan", "recover"])
    ap.add_argument("--policy")
    ap.add_argument("--conf", required=True)
    ap.add_argument("--state", default="/var/lib/autofim")
    ap.add_argument("--agent", default="systemd" if os.name != "nt" else "windows",
                    choices=["systemd", "windows", "mock", "mock-fail", "none"])
    ap.add_argument("--mock-delay", type=float, default=0.0)
    ap.add_argument("--mode", default="hybrid", choices=["poll", "event", "hybrid"])
    ap.add_argument("--interval", type=float, default=60.0)
    ap.add_argument("--debounce", type=float, default=2.0)
    ap.add_argument("--max-delay", type=float, default=10.0)
    ap.add_argument("--min-restart-interval", type=float, default=0.0)
    ap.add_argument("--reconcile", type=float, default=300.0)
    ap.add_argument("--no-change-aware", action="store_true")
    ap.add_argument("--no-dedup", action="store_true")
    ap.add_argument("--bridge-log")
    ap.add_argument("--metrics")
    ap.add_argument("--audit-log")
    ap.add_argument("--duration", type=float)
    ap.add_argument("--stop-file")
    ap.add_argument("--auto-insert-markers", action="store_true")
    ap.add_argument("--drop-prob", type=float, default=0.0)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)

    audit_fh = open(a.audit_log, "a", encoding="utf-8") if a.audit_log else None

    def audit(ev):
        ev = dict(ev, ts=time.time())
        if audit_fh:
            audit_fh.write(json.dumps(ev) + "\n")
            audit_fh.flush()

    rc = Reconfigurator(a.conf, a.state, agent=_agent(a.agent, a.mock_delay),
                        auto_insert_markers=a.auto_insert_markers, audit=audit)
    if a.cmd == "recover":
        print(rc.recover())
        return 0
    pol = Policy.load(a.policy)
    if a.cmd == "plan":
        rc.agent = None
        d = AutoFIM(pol, rc)
        d.reconcile()
        from .confxml import static_entries
        from .paths import from_key
        for e in d._plan(static_entries(open(a.conf, encoding="utf-8").read())):
            print(from_key(e.key), dict(e.attrs))
        return 0
    bridge = Bridge(a.bridge_log) if a.bridge_log else None
    d = AutoFIM(pol, rc, mode=a.mode, interval=a.interval, debounce=a.debounce,
                max_delay=a.max_delay, min_restart_interval=a.min_restart_interval,
                reconcile=a.reconcile, change_aware=not a.no_change_aware,
                dedup=not a.no_dedup, bridge=bridge, metrics=Metrics(a.metrics),
                drop_prob=a.drop_prob, seed=a.seed, policy_path=a.policy)
    if a.cmd == "once":
        rc.recover()
        d.reconcile()
        d.apply()
        return 0
    d.run(duration=a.duration, stop_file=a.stop_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
