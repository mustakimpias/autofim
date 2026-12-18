#!/usr/bin/env python3
"""O1-O4: AutoFIM with osquery as the monitored backend (defensive coverage study).

Runs as root inside one lab Linux instance with osquery installed as the
systemd unit ``osqueryd`` (config /etc/osquery/osquery.conf, flags
/etc/osquery/osquery.flags). Only paths under /lab/osq and AutoFIM state under
/var/lib/autofim-osq are touched; osqueryd is stopped at the end.

Phase "o1" (one block per arm and seed) measures, with M1's workload:
  O1  scope lag     20 new matching dirs <base>/new_XX/config, 15 s apart, each
                    probed with files 0.05..330 s after mkdir;
  O2  onset files   seed files in 5 pre-existing matching dirs (written before
                    the monitor starts) and the 0.05 s probe of every new dir;
  O4  excess scope  a non-matching sibling <base>/new_XX/uploads probed at the
                    same offsets (records there = excess scope).
Arms: pattern (native %-pattern), pattern_refresh (config_refresh=60),
      recursive (native <base>/%%), autofim (restart apply),
      autofim_refresh (no restart; config_refresh=15).

Phase "o3" (E5b analogue): a writer creates (and every second file deletes)
files every 0.2 s in a covered directory while 10 new matching directories,
40 s apart, make AutoFIM reconfigure osquery. Arms: autofim, autofim_refresh.

Outputs under --out: ops.csv (every operation), arms.json (per-block metadata)
and, per block, the raw osquery results segment, AutoFIM metrics and bridge
journal. Scoring happens in analysis/analyze_osq.py.
"""
import argparse, csv, json, os, random, shutil, subprocess, sys, threading, time

ROOT = "/lab/osq"
STATE = "/var/lib/autofim-osq"
CONF = "/etc/osquery/osquery.conf"
FLAGS = "/etc/osquery/osquery.flags"
RESULTS = "/var/log/osquery/osqueryd.results.log"
QUERY = "autofim_fim"
SRC = os.environ.get("AUTOFIM_SRC", "/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/src")
PROBES = [0.05, 1, 2, 3, 5, 8, 10, 15, 20, 30, 45, 60, 90, 120, 180, 240, 300, 330]
N_NEW, SPACING, N_PRE = 20, 15.0, 5
O3_TRIG, O3_GAP, O3_DT = 10, 40.0, 0.2
REFRESH = {"pattern": 0, "pattern_refresh": 60, "recursive": 0, "autofim": 0, "autofim_refresh": 15}
O1_ARMS = list(REFRESH)
O3_ARMS = ["autofim", "autofim_refresh"]
CUR_AF = []        # AutoFIM processes started by this harness (stopped on error)


def sh(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, **kw)


def write_file(p, text="osq\n"):
    with open(p, "w") as f:
        f.write(text); f.flush(); os.fsync(f.fileno())


def results_size():
    try:
        return os.path.getsize(RESULTS)
    except OSError:
        return 0


def events_since(off):
    """-> list of (path, action, time) logged by QUERY after byte offset off."""
    out = []
    try:
        with open(RESULTS, "rb") as fh:
            fh.seek(off)
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                c = r.get("columns") or {}
                if r.get("name") == QUERY and c.get("target_path"):
                    out.append((c["target_path"], c.get("action", ""), float(c.get("time") or 0)))
    except OSError:
        pass
    return out


def set_flags(refresh):
    lines = ["--disable_events=false", "--enable_file_events=true", "--events_expiry=86400",
             "--logger_plugin=filesystem", "--logger_path=/var/log/osquery",
             "--disable_extensions=true", "--config_refresh=%d" % refresh]
    os.makedirs("/etc/osquery", exist_ok=True)
    open(FLAGS, "w").write("\n".join(lines) + "\n")


def native_conf(patterns):
    cfg = {"options": {"schedule_splay_percent": 0},
           "schedule": {QUERY: {"query": "SELECT target_path, action, time FROM file_events;", "interval": 2}},
           "file_paths": {"native": patterns} if patterns else {}}
    open(CONF, "w").write(json.dumps(cfg, indent=2) + "\n")


def osq(cmd):
    r = sh(["systemctl", cmd, "osqueryd"])
    if cmd != "stop" and r.returncode != 0:
        raise RuntimeError("systemctl %s osqueryd failed: %s" % (cmd, r.stderr.strip()))


def wait_reported(dirpath, off, timeout=180.0):
    """Write markers into dirpath once per second until osquery reports one."""
    t0, k = time.time(), 0
    while time.time() - t0 < timeout:
        write_file(os.path.join(dirpath, "ready.%d" % k)); k += 1
        time.sleep(1.0)
        if any(p.startswith(dirpath + "/") for p, _, _ in events_since(off)):
            return time.time() - t0
    return None


class AutoFIMProc:
    def __init__(self, base, work, mode):
        self.base, self.work, self.mode = base, work, mode
        self.policy = os.path.join(work, "policy.json")
        self.stop_file = os.path.join(work, "STOP")
        json.dump({"scopes": [base], "max_depth": 4,
                   "rules": [{"include": base + "/*/config", "attrs": {"realtime": "yes"}}],
                   "exclude": []}, open(self.policy, "w"))
        self.metrics = os.path.join(work, "metrics.jsonl")
        self.bridge = os.path.join(work, "bridge.jsonl")

    def start(self):
        env = dict(os.environ, PYTHONPATH=SRC)
        argv = [sys.executable, "-m", "autofim", "run", "--backend", "osquery",
                "--osquery-mode", "refresh" if self.mode == "refresh" else "restart",
                "--policy", self.policy, "--conf", CONF, "--state", os.path.join(self.work, "state"),
                "--agent", "systemd", "--mode", "hybrid", "--debounce", "2", "--max-delay", "10",
                "--min-restart-interval", "30", "--metrics", self.metrics, "--bridge-log", self.bridge,
                "--audit-log", os.path.join(self.work, "audit.jsonl"), "--stop-file", self.stop_file]
        self.proc = subprocess.Popen(argv, env=env, stdout=open(os.path.join(self.work, "daemon.log"), "ab"),
                                     stderr=subprocess.STDOUT)

    def stop(self):
        write_file(self.stop_file, "stop\n")
        try:
            self.proc.wait(60)
        except subprocess.TimeoutExpired:
            self.proc.terminate(); self.proc.wait(20)


def start_monitor(arm, base, work):
    """Configure and start osquery (and AutoFIM). -> (AutoFIMProc or None, ready_s)."""
    set_flags(REFRESH[arm])
    off = results_size()
    if arm.startswith("autofim"):
        native_conf([])                  # admin config without FIM paths; AutoFIM owns its keys
        osq("restart")
        af = AutoFIMProc(base, work, "refresh" if arm == "autofim_refresh" else "restart")
        af.start()
        CUR_AF.append(af)
    else:
        native_conf([base + "/%/config/%%"] if arm.startswith("pattern") else [base + "/%%"])
        osq("restart")
        af = None
    ready = wait_reported(os.path.join(base, "pre_0", "config"), off)
    return af, ready


def block_o1(arm, seed, ops, meta, out):
    base = os.path.join(ROOT, "s%d_o1_%s" % (seed, arm))
    work = os.path.join(STATE, "s%d_o1_%s" % (seed, arm))
    for d in (base, work):
        shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    rows = []
    for i in range(N_PRE):                              # O2: onset content
        for kind in ("config", "uploads"):
            d = os.path.join(base, "pre_%d" % i, kind); os.makedirs(d)
            p = os.path.join(d, "seed.txt"); write_file(p)
            rows.append(dict(phase="onset", kind=kind, path=p, op="create", t_op=time.time()))
    off0 = results_size()
    t_start = time.time()
    af, ready = start_monitor(arm, base, work)
    info = dict(phase="o1", arm=arm, seed=seed, base=base, t_start=t_start, ready_s=ready, results_off=off0)
    plan, labels = [], list(range(N_NEW))
    random.Random(7000 + seed).shuffle(labels)
    t0 = time.time() + 2.0
    for j, lab in enumerate(labels):
        tm = t0 + j * SPACING
        plan.append((tm, -1, lab))
        plan += [(tm + o, k, lab) for k, o in enumerate(PROBES)]
    plan.sort()
    mk = {}
    for tm, k, lab in plan:
        dt = tm - time.time()
        if dt > 0:
            time.sleep(dt)
        nd = os.path.join(base, "new_%02d" % lab)
        if k < 0:
            for kind in ("config", "uploads"):
                os.makedirs(os.path.join(nd, kind))
            mk[lab] = time.time()
            continue
        for kind in ("config", "uploads"):
            p = os.path.join(nd, kind, "p%02d.txt" % k)
            write_file(p)
            rows.append(dict(phase="new", kind=kind, path=p, op="create", t_op=time.time(),
                             t_mkdir=mk[lab], offset=PROBES[k], dir=lab))
    time.sleep(20.0)                                     # drain
    finish(af, info, work, off0, out, meta)
    for r in rows:
        r.update(arm=arm, seed=seed, block="o1")
        ops.append(r)


def block_o3(arm, seed, ops, meta, out):
    base = os.path.join(ROOT, "s%d_o3_%s" % (seed, arm))
    work = os.path.join(STATE, "s%d_o3_%s" % (seed, arm))
    for d in (base, work):
        shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    for i in range(N_PRE):
        os.makedirs(os.path.join(base, "pre_%d" % i, "config"))
    off0 = results_size()
    af, ready = start_monitor(arm, base, work)
    info = dict(phase="o3", arm=arm, seed=seed, base=base, ready_s=ready, results_off=off0)
    wdir = os.path.join(base, "pre_1", "config")
    rows, stop = [], threading.Event()

    def writer():
        i = 0
        while not stop.is_set():
            p = os.path.join(wdir, "w%05d.txt" % i)
            write_file(p); rows.append(dict(phase="window", kind="config", path=p, op="create", t_op=time.time()))
            if i % 2 == 1:
                time.sleep(O3_DT / 2)
                os.remove(p); rows.append(dict(phase="window", kind="config", path=p, op="delete", t_op=time.time()))
            i += 1
            time.sleep(O3_DT)
    th = threading.Thread(target=writer, daemon=True)
    time.sleep(O3_GAP)
    th.start()
    time.sleep(O3_GAP)
    trig = []
    for k in range(O3_TRIG):
        d = os.path.join(base, "trig_%02d" % k, "config"); os.makedirs(d)
        trig.append(time.time())
        time.sleep(O3_GAP)
    stop.set(); th.join()
    info["triggers"] = trig
    time.sleep(20.0)
    finish(af, info, work, off0, out, meta)
    for r in rows:
        r.update(arm=arm, seed=seed, block="o3")
        ops.append(r)


def finish(af, info, work, off0, out, meta):
    if af:
        af.stop()
        CUR_AF.remove(af)
        info["autofim_rc"] = af.proc.returncode
    osq("stop")
    tag = "%s_s%d_%s" % (info["phase"], info["seed"], info["arm"])
    dst = os.path.join(out, "blocks", tag)
    os.makedirs(dst, exist_ok=True)
    with open(RESULTS, "rb") as fh, open(os.path.join(dst, "results.jsonl"), "wb") as fo:
        fh.seek(off0); fo.write(fh.read())
    for fn in ("metrics.jsonl", "bridge.jsonl", "audit.jsonl", "daemon.log", "policy.json"):
        if os.path.exists(os.path.join(work, fn)):
            shutil.copy(os.path.join(work, fn), dst)
    shutil.copy(CONF, os.path.join(dst, "osquery.conf.final"))
    shutil.copy(FLAGS, os.path.join(dst, "osquery.flags"))
    info["n_events"] = len(events_since(off0))
    meta.append(info)
    print("DONE", tag, "ready_s", info.get("ready_s"), "events", info["n_events"], flush=True)


def save(out, ops, meta):
    keys = ["block", "arm", "seed", "phase", "kind", "op", "path", "t_op", "t_mkdir", "offset", "dir"]
    with open(os.path.join(out, "ops.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader()
        for r in ops:
            w.writerow({k: ("%.6f" % r[k] if k.startswith("t_") and k in r else r.get(k, "")) for k in keys})
    json.dump(meta, open(os.path.join(out, "arms.json"), "w"), indent=1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=2)
    ap.add_argument("--phases", default="o1,o3")
    ap.add_argument("--arms", default=None, help="comma list (default: all for the phase)")
    ap.add_argument("--quick", action="store_true", help="self-test: 2 dirs, short probes, 2 triggers")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root")
    global N_NEW, PROBES, O3_TRIG, O3_GAP
    if a.quick:
        N_NEW, PROBES, O3_TRIG, O3_GAP = 2, [0.05, 1, 5, 20, 45], 2, 35.0
    os.makedirs(a.out, exist_ok=True); os.makedirs(ROOT, exist_ok=True); os.makedirs(STATE, exist_ok=True)
    ops, meta = [], []
    try:
        for seed in range(a.seeds):
            for ph in a.phases.split(","):
                arms = a.arms.split(",") if a.arms else (O1_ARMS if ph == "o1" else O3_ARMS)
                arms = list(arms)
                random.Random(9000 + seed + (0 if ph == "o1" else 50)).shuffle(arms)
                for arm in arms:
                    try:
                        (block_o1 if ph == "o1" else block_o3)(arm, seed, ops, meta, a.out)
                    except Exception as e:                  # record, never hide
                        meta.append(dict(phase=ph, arm=arm, seed=seed, error=repr(e)))
                        print("ERROR", ph, arm, seed, repr(e), flush=True)
                        while CUR_AF:
                            CUR_AF.pop().stop()
                        osq("stop")
                    save(a.out, ops, meta)
    finally:
        osq("stop")
        save(a.out, ops, meta)


if __name__ == "__main__":
    main()
