"""Windows agent experiments, run inside Windows Sandbox (as admin) by sandbox_run.ps1.

W1  new directories: native wildcard (default frequency) vs AutoFIM v2 (hybrid,
    WindowsServiceAgent, 30 s minimum restart spacing, bridge).
W2  root cap: 300 matching directories (> syscheck.max_fd_win_rt = 256).
    native : wildcard C:\\lab\\many\\*\\*\\config expands to 300 real-time roots
    autofim: same tree shape under C:\\lab\\many2 with budget K = 200
    One probe file per directory; real-time detection is checked on the manager.
W3  plain service restarts with a writer (operations every 0.2 s).

All operations are logged to C:\\lab_out\\*.csv (sandbox clock).
"""
import csv
import json
import os
import subprocess
import sys
import threading
import time

OUT = r"C:\lab_out"
CONF = r"C:\Program Files (x86)\ossec-agent\ossec.conf"
LOG = r"C:\Program Files (x86)\ossec-agent\ossec.log"
sys.path.insert(0, r"C:\autofim_src\src")
sys.path.insert(0, r"C:\autofim_src\experiments\e2e_wazuh")

from autofim.agent import WindowsServiceAgent  # noqa: E402
from autofim.confxml import Reconfigurator     # noqa: E402
import e2e_run                                 # noqa: E402  (probe_phase, writer, Log)


def status(msg):
    with open(os.path.join(OUT, "status.txt"), "a") as fh:
        fh.write(f"{time.strftime('%H:%M:%S')} {msg}\n")
    print(msg, flush=True)


def lab_conf(entries, state=r"C:\lab_state"):
    rc = Reconfigurator(CONF, state, agent=WindowsServiceAgent(), auto_insert_markers=True)
    return rc.apply(entries)


def restart_wait():
    off = os.path.getsize(LOG)
    t0 = time.time()
    subprocess.run(["powershell", "-NoProfile", "-Command", "Restart-Service WazuhSvc -Force"], check=False)
    t1 = time.time()
    t2 = None
    while time.time() - t0 < 120:
        with open(LOG, "rb") as fh:
            fh.seek(off)
            data = fh.read()
        if b"Real-time file integrity monitoring started" in data or b"File integrity monitoring scan ended" in data:
            t2 = time.time()
            break
        time.sleep(0.1)
    return t0, t1, t2


def w1_native():
    os.makedirs(r"C:\lab\wild", exist_ok=True)
    status("W1 native: configure wildcard")
    status(str(lab_conf([(r"C:\lab\wild\*\config", {"realtime": "yes"})])))
    arms = {"wildcard": lambda i: rf"C:\lab\wild\w_{i:03d}\config"}
    e2e_run.PROBES[:] = [0, 1, 2, 5, 10, 20, 30, 60, 90, 120, 180]
    e2e_run.probe_phase(arms, 10, 15, OUT, "w1native")


def w1_autofim():
    status("W1 autofim: start daemon")
    os.makedirs(r"C:\lab\auto", exist_ok=True)
    pol = {"scopes": [r"C:\lab\auto"], "max_depth": 4,
           "rules": [{"include": "C:/lab/auto/*/config", "attrs": {"realtime": "yes"}}], "exclude": []}
    json.dump(pol, open(r"C:\autofim_state\policy.json", "w"))
    lab_conf([])  # managed block empty; AutoFIM owns it from now on
    d = subprocess.Popen([sys.executable, "-m", "autofim", "run", "--policy", r"C:\autofim_state\policy.json",
                          "--conf", CONF, "--state", r"C:\autofim_state", "--agent", "windows",
                          "--mode", "hybrid", "--debounce", "2", "--max-delay", "10",
                          "--min-restart-interval", "30", "--reconcile", "300",
                          "--bridge-log", r"C:\autofim_state\bridge.json",
                          "--metrics", os.path.join(OUT, "w1_autofim_metrics.jsonl"),
                          "--audit-log", os.path.join(OUT, "w1_autofim_audit.jsonl"),
                          "--stop-file", r"C:\autofim_state\STOP"],
                         cwd=r"C:\autofim_src\src", stdout=open(os.path.join(OUT, "w1_daemon.out"), "w"),
                         stderr=subprocess.STDOUT)
    time.sleep(20)
    arms = {"autofim": lambda i: rf"C:\lab\auto\a_{i:03d}\config"}
    e2e_run.PROBES[:] = [0, 1, 2, 5, 10, 20, 30, 60, 90, 120, 180]
    e2e_run.probe_phase(arms, 10, 15, OUT, "w1autofim")
    time.sleep(20)
    open(r"C:\autofim_state\STOP", "w").close()
    d.wait(timeout=120)
    status("W1 autofim: daemon stopped")


def make_tree(base, groups=20, per=15):
    paths = []
    for g in range(groups):
        for t in range(per):
            p = os.path.join(base, f"g{g:02d}", f"t{t:02d}")
            for sub in ("config", "uploads", "cache"):
                os.makedirs(os.path.join(p, sub), exist_ok=True)
            paths.append(os.path.join(p, "config"))
    return paths


def probe_all(paths, tag):
    log = e2e_run.Log(os.path.join(OUT, f"{tag}_ops.csv"), ["phase", "trial", "op", "path", "t"])
    for i, d in enumerate(paths):
        p = os.path.join(d, f"cap_{tag}_{i:03d}.txt")
        e2e_run.write_file(p, "x\n")
        log.row(tag, i, "create", p, f"{time.time():.6f}")
        time.sleep(0.05)


def w2():
    status("W2 native: 300 dirs under wildcard")
    paths = make_tree(r"C:\lab\many")
    status(str(lab_conf([(r"C:\lab\many\*\*\config", {"realtime": "yes"})])))
    time.sleep(30)
    probe_all(paths, "w2native")
    time.sleep(30)
    status("W2 autofim: 300 dirs, budget 200")
    paths2 = make_tree(r"C:\lab\many2")
    from autofim.discovery import scan
    from autofim.paths import from_key, to_key
    from autofim.policy import Policy
    from autofim.roots import Entry, budgeted_cover, minimal_roots, subtree_weights
    pol = Policy.from_dict({"scopes": [r"C:\lab\many2"], "max_depth": 4, "budget": 200,
                            "rules": [{"include": "C:/lab/many2/*/*/config", "attrs": {"realtime": "yes"}}]})
    dirs = scan(pol)
    req = [Entry(to_key(d), pol.classify(d).attrs) for d in dirs if pol.classify(d)]
    roots = minimal_roots(req)
    S = subtree_weights([to_key(d) for d in dirs], [e.key for e in roots])
    res = budgeted_cover([e.key for e in roots], S, 200, [to_key(r"C:\lab\many2")])
    entries = [(from_key(k), {"realtime": "yes"}) for k in res.roots]
    json.dump({"requested": len(req), "minimal": len(roots), "budget": 200, "chosen": len(res.roots),
               "over_coverage": res.cost, "roots": [e[0] for e in entries]},
              open(os.path.join(OUT, "w2_autofim_plan.json"), "w"), indent=1)
    status(f"W2 autofim plan: {len(req)} requested -> {len(res.roots)} roots, over-coverage {res.cost}")
    status(str(lab_conf(entries)))
    time.sleep(30)
    probe_all(paths2, "w2autofim")
    time.sleep(30)


def w3():
    status("W3: plain restarts")
    status(str(lab_conf([(r"C:\lab\w3", {"realtime": "yes"})])))
    os.makedirs(r"C:\lab\w3", exist_ok=True)
    time.sleep(20)
    log = e2e_run.Log(os.path.join(OUT, "w3_ops.csv"), ["phase", "seq", "op", "path", "t"])
    rlog = e2e_run.Log(os.path.join(OUT, "w3_restarts.csv"), ["rep", "t_cmd", "t_ret", "t_rt_started"])
    stop = threading.Event()
    th = threading.Thread(target=e2e_run.writer, args=(r"C:\lab\w3", 0.2, stop, log, "w3"), daemon=True)
    th.start()
    time.sleep(15)
    for r in range(10):
        t0, t1, t2 = restart_wait()
        rlog.row(r, f"{t0:.6f}", f"{t1:.6f}", f"{t2:.6f}" if t2 else "")
        time.sleep(15)
    stop.set(); th.join()


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(r"C:\autofim_state", exist_ok=True)
    steps = sys.argv[1:] or ["w1_native", "w1_autofim", "w2", "w3"]
    for s in steps:
        try:
            globals()[s]()
            status(f"{s} done")
        except Exception as e:  # keep going; record the failure
            import traceback
            status(f"{s} FAILED: {e!r}")
            traceback.print_exc(file=open(os.path.join(OUT, f"{s}_error.txt"), "w"))
    status("ALL DONE")
