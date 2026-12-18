"""X3: authorization change with negative controls and randomized labels.

A project can lose approval while keeping its directory name. We measure, per
configuration, whether monitoring tracks the *approved* set across an approval
change. Two outcomes:
  H+  required coverage: operations in approved projects that raise a Wazuh alert.
  H-  excess coverage: operations in EXCLUDED projects that raise an alert (lower
      is better; a nonzero H- means monitoring a withdrawn project).

Arms (all applied through the same transactional writer, differing only in how
the realtime root set is derived and when it is refreshed):
  recursive       monitor the trial parent recursively, once (never refreshed).
  stale_wildcard  monitor the approved configs set at phase 0, never refreshed.
  explicit        admin-maintained list of approved configs, refreshed each phase.
  autofim         minimal roots from the approved manifest, refreshed each phase.

Labels (which physical directory is approved vs excluded) are randomized per
trial, so a result cannot depend on a fixed path ordering (a concern raised by
the companion study). Run as root on the agent; file ops run as an unprivileged
user. Join with manager alerts by (path, trial, arm, phase) in analysis.
"""
import argparse
import csv
import json
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, "/opt/autofim-src/src")
from autofim.agent import SystemdAgent
from autofim.confxml import Reconfigurator
from autofim.paths import from_key, to_key
from autofim.roots import Entry, minimal_roots

UNPRIV = os.environ.get("X_USER", "mallory")
CONF = "/var/ossec/etc/ossec.conf"
PROJECTS = ["alpha", "beta", "gamma"]


def as_user(op, *args):
    code = {
        "mkdirs": "import os,sys;os.makedirs(sys.argv[1],exist_ok=True)",
        "write": "import os,sys\nwith open(sys.argv[1],'w') as f:\n f.write(sys.argv[2]);f.flush();os.fsync(f.fileno())",
        "append": "import os,sys\nwith open(sys.argv[1],'a') as f:\n f.write(sys.argv[2]);f.flush();os.fsync(f.fileno())",
        "rm": "import os,sys\ntry:\n os.remove(sys.argv[1])\nexcept OSError:\n pass",
    }[op]
    r = subprocess.run(["sudo", "-n", "-u", UNPRIV, "python3", "-c", code, *args],
                       capture_output=True, text=True)
    if r.returncode != 0:  # fail loudly; never log an operation that did not happen
        raise RuntimeError(f"as_user {op} {args[:1]} failed: {r.stderr.strip()[-300:]}")


def apply_roots(rc, roots):
    rc.apply([(r, {"realtime": "yes"}) for r in roots])


def arm_roots(arm, trial_dir, approved_cfgs):
    if arm == "recursive":
        return [(trial_dir, 256)]  # recursion handled below
    if arm in ("stale_wildcard", "explicit"):
        return [(c, 0) for c in approved_cfgs]
    if arm == "autofim":
        req = [Entry(to_key(c), (("realtime", "yes"),)) for c in approved_cfgs]
        return [(from_key(e.key), 0) for e in minimal_roots(req)]
    raise ValueError(arm)


def configure(rc, arm, trial_dir, approved_cfgs):
    if arm == "recursive":
        rc.apply([(trial_dir, {"realtime": "yes", "recursion_level": "256"})])
    else:
        roots = [r for r, _ in arm_roots(arm, trial_dir, approved_cfgs)]
        rc.apply([(r, {"realtime": "yes"}) for r in roots])


def workload(log, arm, trial, phase, approved, excluded, cfg_of):
    """create+modify+delete one uniquely named file in every project's config."""
    for proj in PROJECTS:
        d = cfg_of[proj]
        as_user("mkdirs", d)
        role = "required" if proj in approved else "excluded"
        f = f"{d}/{arm}_{trial}_{phase}_{proj}.txt"
        as_user("write", f, "a\n")
        log.row(arm, trial, phase, proj, role, "create", f, f"{time.time():.6f}")
        time.sleep(1.0)
        as_user("append", f, "b\n")
        log.row(arm, trial, phase, proj, role, "modify", f, f"{time.time():.6f}")
        time.sleep(1.0)
        as_user("rm", f)
        log.row(arm, trial, phase, proj, role, "delete", f, f"{time.time():.6f}")
        time.sleep(1.0)


def run(out, trials, settle):
    os.makedirs(out, exist_ok=True)
    fh = open(os.path.join(out, "x3_ops.csv"), "w", newline="")
    w = csv.writer(fh)
    w.writerow(["arm", "trial", "phase", "project", "role", "op", "path", "t"])

    class L:
        def row(self, *r):
            w.writerow(r); fh.flush()
    log = L()
    rc = Reconfigurator(CONF, "/var/lib/autofim-x3", agent=SystemdAgent(), auto_insert_markers=True)
    manifest = []
    for trial in range(trials):
        rng = random.Random(1000 + trial)
        labels = PROJECTS[:]
        rng.shuffle(labels)  # randomize which physical name is approved/excluded
        tdir = f"/lab/x3/t{trial:02d}"
        cfg_of = {p: f"{tdir}/{p}/config" for p in PROJECTS}
        for p in PROJECTS:
            as_user("mkdirs", cfg_of[p])
        # phase 0 (initial): first two labels approved, third excluded
        phases = [
            ("initial", {labels[0], labels[1]}, {labels[2]}),
            ("rotate", {labels[0], labels[2]}, {labels[1]}),  # labels[1] withdrawn, labels[2] admitted
        ]
        for arm in ("recursive", "stale_wildcard", "explicit", "autofim"):
            for pi, (phase, approved, excluded) in enumerate(phases):
                approved_cfgs = [cfg_of[p] for p in approved]
                refresh = (arm in ("explicit", "autofim")) or pi == 0
                if refresh:
                    configure(rc, arm, tdir, approved_cfgs)
                    time.sleep(settle)
                manifest.append({"trial": trial, "arm": arm, "phase": phase,
                                 "approved": sorted(approved), "excluded": sorted(excluded),
                                 "cfg_of": cfg_of, "labels": labels})
                workload(log, arm, trial, phase, approved, excluded, cfg_of)
                time.sleep(settle)
    fh.close()
    json.dump(manifest, open(os.path.join(out, "x3_manifest.json"), "w"), indent=1)
    print("x3: done", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/root/x3_out")
    ap.add_argument("--trials", type=int, default=4)
    ap.add_argument("--settle", type=float, default=12)
    a = ap.parse_args()
    run(a.out, a.trials, a.settle)
