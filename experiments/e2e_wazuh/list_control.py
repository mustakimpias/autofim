"""E15: maintained-list control for Q1 on Testbed A (agent side, run as root).

Same workload as Q1 run 2 (20 new directories 15 s apart, 18 probes each). Two arms,
each starting from an empty managed block, in the order list, autofim, autofim, list:

list     a path list that provisioning updates at the moment of mkdir. No discovery and
         no bridge. Changes are applied with the same writer, restart check and restart
         policy as the daemon (2 s quiet or 10 s maximum delay, 30 s after the last restart).
autofim  the shipped service with the build used in Q1 run 2 (evaluated_code/2026-12-15).

The installed code, the policy and ossec.conf are restored at the end.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time

import e2e_run as R

CODE, POLICY, CONF = "/opt/autofim/autofim", "/etc/autofim/policy.json", "/var/ossec/etc/ossec.conf"
STATE, KEEP, BASE = "/var/lib/autofim", "/root/before_e15", "/lab/ctl"
DEBOUNCE, MAX_DELAY, SPACING = 2.0, 10.0, 30.0      # as in src/linux/autofim.service


def sh(*c):
    subprocess.run(c, check=True)


def install(src):
    shutil.rmtree(CODE)
    shutil.copytree(src, CODE, ignore=shutil.ignore_patterns("__pycache__"))
    sh("chown", "-R", "root:root", CODE)
    sh("chmod", "-R", "u=rwX,go=rX", CODE)


class ListController(threading.Thread):
    """Applies the list with the daemon's restart policy (daemon.AutoFIM._due and apply)."""

    def __init__(self, rc, metrics):
        super().__init__(daemon=True)
        self.rc, self.fh = rc, open(metrics, "w")
        self.paths, self.covered = [], set()
        self.dirty_since, self.last_event, self.last_restart = None, 0.0, -1e18
        self.lock, self.stop, self.error = threading.Lock(), threading.Event(), None

    def emit(self, **kw):
        kw.setdefault("t", time.time())
        self.fh.write(json.dumps(kw) + "\n")
        self.fh.flush()

    def add(self, path):
        with self.lock:
            self.paths.append(path)
            self.last_event = time.time()
            if self.dirty_since is None:
                self.dirty_since = self.last_event
        self.emit(ev="listed", path=path)

    def due(self, now):
        if self.dirty_since is None or now - self.last_restart < SPACING:
            return False
        return now - self.last_event >= DEBOUNCE or now - self.dirty_since >= MAX_DELAY

    def run(self):
        try:
            while not self.stop.is_set():
                with self.lock:
                    plan = list(self.paths) if self.due(time.time()) else None
                    if plan is not None:
                        self.dirty_since = None
                if plan is None:
                    time.sleep(0.05)
                    continue
                t0 = time.time()
                res = self.rc.apply([(p, {"realtime": "yes"}) for p in plan])
                t1 = time.time()
                if res.restarted:
                    self.last_restart = t1
                self.emit(ev="apply", changed=res.changed, restarted=res.restarted, rolled_back=res.rolled_back,
                          n_entries=len(plan), dur=t1 - t0, msg=res.message, t=t1)
                if res.rolled_back:
                    raise RuntimeError("rolled back")
                for p in plan:
                    if p not in self.covered:
                        self.covered.add(p)
                        self.emit(ev="covered", path=p, ts=t1)
        except Exception as e:          # surfaced by the caller
            self.error = e


def since(src, dst, t0):
    with open(src) as a, open(dst, "w") as b:
        for line in a:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if float(r.get("t") or r.get("ts") or 0) >= t0:
                b.write(line)


def arm(kind, tag, out, n):
    from autofim.agent import SystemdAgent
    from autofim.confxml import Reconfigurator
    d = os.path.join(out, "%s_%s" % (tag, kind))
    os.makedirs(d)
    base = "%s/%s" % (BASE, tag)
    os.makedirs(base)
    rc = Reconfigurator(CONF, "/var/lib/e15", agent=SystemdAgent(), auto_insert_markers=True)
    if not rc.apply([]).restarted:
        rc.agent.restart_and_verify()
    t0 = time.time()
    ctl = None
    if kind == "autofim":
        with open(POLICY, "w") as fh:
            json.dump({"scopes": [base], "max_depth": 4, "exclude": [],
                       "rules": [{"include": base + "/*/config", "attrs": {"realtime": "yes"}}]}, fh)
        sh("systemctl", "start", "autofim")
    else:
        ctl = ListController(rc, os.path.join(d, "autofim_metrics.jsonl"))
        ctl.start()
    time.sleep(45)
    try:
        R.probe_phase({"autofim": lambda i: "%s/d_%03d/config" % (base, i)}, n, 15, d, "autofim",
                      on_mkdir=ctl.add if ctl else None)
        time.sleep(20)
    finally:
        if ctl:
            ctl.stop.set()
            ctl.join()
        else:
            sh("systemctl", "stop", "autofim")
            since(STATE + "/metrics.jsonl", d + "/autofim_metrics.jsonl", t0)
            since(STATE + "/bridge.json", d + "/autofim_bridge.jsonl", t0)
    if ctl and ctl.error:
        raise ctl.error
    shutil.copy2(CONF, os.path.join(d, "ossec_final.conf"))
    print(time.strftime("%H:%M:%S"), tag, kind, "done", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--code", required=True, help="evaluated_code/2026-12-15/autofim")
    ap.add_argument("--out", required=True)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--order", default="list,autofim,autofim,list")
    ap.add_argument("--prefix", default="r")
    a = ap.parse_args()
    if os.path.exists(KEEP):
        sys.exit(KEEP + " exists: an earlier run was not restored")
    os.makedirs(a.out, exist_ok=True)
    sh("systemctl", "stop", "autofim")
    os.makedirs(KEEP)
    shutil.copytree(CODE, KEEP + "/autofim")
    shutil.copy2(POLICY, KEEP)
    shutil.copy2(CONF, KEEP)
    try:
        install(a.code)
        sys.path.insert(0, os.path.dirname(CODE))
        for k, kind in enumerate(a.order.split(",")):
            arm(kind, "%s%d" % (a.prefix, k + 1), a.out, a.n)
    finally:
        subprocess.run(["systemctl", "stop", "autofim"])
        install(KEEP + "/autofim")
        shutil.copy2(KEEP + "/policy.json", POLICY)
        shutil.copy2(KEEP + "/ossec.conf", CONF)
        sh("systemctl", "restart", "wazuh-agent")
        time.sleep(15)
        sh("systemctl", "start", "autofim")
        shutil.rmtree(KEEP)
        print("restored", flush=True)


if __name__ == "__main__":
    main()
