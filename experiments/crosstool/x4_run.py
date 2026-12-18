#!/usr/bin/env python3
"""X4: cross-tool scope-semantics measurement (defensive coverage study).

Runs inside one Linux lab instance as root. For each monitor ("arm") it
measures, with the same synthetic probe workload:

  onset    - are files that already exist when coverage starts reported?
  new      - are directories created after start that match the pattern
             <base>/*/config covered, and how fast?  <base>/*/uploads are
             negative controls (reports there = excess scope).
  restart  - are file creations reported while the monitor restarts?

Arms (each skipped, with a recorded reason, if its tool is not installed):
  osquery          file_events, file_paths  <base>/%/config/%%  (exact pattern)
  osquery_refresh  same, with --config_refresh=60
  auditbeat        file_integrity, paths [<base>], recursive (no globs)
  auditd           -w <base> -p wa (recursive directory watch)
  tetragon         kprobe security_file_permission, Prefix "<base>/"

Only lab paths under /lab/x4 are touched. Output: <out>/x4_ops.csv and
<out>/x4_arms.json.
"""
import argparse, csv, glob, json, os, random, re, shutil, signal, subprocess, sys, threading, time
from datetime import datetime

ROOT = "/lab/x4"
OFFSETS = [0.05, 1.0, 5.0, 30.0, 120.0]   # probe times after mkdir (s)
N_NEW, NEW_GAP, N_PRE = 10, 10.0, 5
RESTART_SECS, RESTART_AT, WRITER_DT = 90.0, (20.0, 55.0), 0.2
READY_TIMEOUT = 180.0


def sh(cmd, check=False, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, check=check, **kw)


def which(x):
    return shutil.which(x) or (x if os.path.exists(x) else None)


def iso2epoch(s):
    s = s.replace("Z", "+00:00")
    m = re.match(r"(.*\.\d{6})\d*(.*)", s)   # trim ns -> us
    if m:
        s = m.group(1) + m.group(2)
    return datetime.fromisoformat(s).timestamp()


def write_file(path, text="x4\n"):
    with open(path, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


# --------------------------------------------------------------------- arms
class Arm:
    name = "?"
    pattern_kind = "?"          # exact | widened
    def __init__(self, base, work):
        self.base, self.work, self.proc = base, work, None
        os.makedirs(work, exist_ok=True)
    def available(self):
        return None             # None = ok, else reason string
    def configure(self): pass
    def start(self): pass
    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(20)
            except subprocess.TimeoutExpired:
                self.proc.kill(); self.proc.wait()
        self.proc = None
    def restart(self):
        self.stop(); self.start()
    def events(self):
        """-> list of (path, epoch_seconds)."""
        return []
    def spawn(self, argv, log):
        self.proc = subprocess.Popen(argv, stdout=open(log, "ab"), stderr=subprocess.STDOUT)


class Osquery(Arm):
    name, pattern_kind = "osquery", "exact"
    refresh = 0
    def available(self):
        return None if which("osqueryd") else "osqueryd not installed"
    def configure(self):
        self.conf = os.path.join(self.work, "osquery.conf")
        self.logdir = os.path.join(self.work, "log"); os.makedirs(self.logdir, exist_ok=True)
        json.dump({"options": {"schedule_splay_percent": 0},
                   "schedule": {"x4_fim": {"query": "SELECT target_path, action, time FROM file_events;", "interval": 2}},
                   "file_paths": {"x4": [self.base + "/%/config/%%"]}}, open(self.conf, "w"))
    def start(self):
        argv = [which("osqueryd"), "--config_path=" + self.conf, "--disable_events=false",
                "--enable_file_events=true", "--logger_plugin=filesystem", "--logger_path=" + self.logdir,
                "--database_path=" + os.path.join(self.work, "db"), "--pidfile=" + os.path.join(self.work, "pid"),
                "--events_expiry=86400", "--disable_extensions=true", "--force=true",
                "--config_refresh=%d" % self.refresh, "--disable_watchdog=true"]
        self.spawn(argv, os.path.join(self.work, "daemon.log"))
    def events(self):
        out = []
        for fn in glob.glob(os.path.join(self.logdir, "osqueryd.results.log*")):
            for line in open(fn, errors="replace"):
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                c = r.get("columns") or {}
                if r.get("name") == "x4_fim" and c.get("target_path"):
                    out.append((c["target_path"], float(c.get("time") or r.get("unixTime") or 0)))
        return out


class OsqueryRefresh(Osquery):
    name, refresh = "osquery_refresh", 60


class Auditbeat(Arm):
    name, pattern_kind = "auditbeat", "widened"
    def available(self):
        return None if which("auditbeat") else "auditbeat not installed"
    def configure(self):
        self.outdir = os.path.join(self.work, "out"); os.makedirs(self.outdir, exist_ok=True)
        self.conf = os.path.join(self.work, "auditbeat.yml")
        open(self.conf, "w").write(
            "auditbeat.modules:\n- module: file_integrity\n  paths: ['%s']\n  recursive: true\n"
            "  scan_at_start: true\n  backend: fsnotify\n"
            "output.file:\n  path: '%s'\n  filename: x4\n"
            "logging.level: info\n" % (self.base, self.outdir))
        os.chmod(self.conf, 0o600)
    def start(self):
        self.spawn([which("auditbeat"), "-e", "--strict.perms=false", "-c", self.conf,
                    "--path.data", os.path.join(self.work, "data"), "--path.home", "/usr/share/auditbeat"],
                   os.path.join(self.work, "daemon.log"))
    def events(self):
        out = []
        for fn in glob.glob(os.path.join(self.outdir, "x4*")):
            for line in open(fn, errors="replace"):
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                p = (r.get("file") or {}).get("path")
                if p and r.get("@timestamp"):
                    out.append((p, iso2epoch(r["@timestamp"])))
        return out


class Auditd(Arm):
    name, pattern_kind = "auditd", "widened"
    LOG = "/var/log/audit/audit.log"
    def available(self):
        if not which("auditctl"):
            return "auditd not installed"
        r = sh(["auditctl", "-s"])
        return None if r.returncode == 0 else "kernel audit unavailable: " + (r.stderr or r.stdout).strip()[:120]
    def configure(self):
        self.offset = os.path.getsize(self.LOG) if os.path.exists(self.LOG) else 0
    RULES = "/etc/audit/rules.d/x4.rules"
    def start(self):
        # rules file so the watch survives the daemon restart (augenrules reloads on start)
        open(self.RULES, "w").write("-w %s -p wa -k x4\n" % self.base)
        sh(["service", "auditd", "start"])
        sh(["augenrules", "--load"])
        if self.base not in sh(["auditctl", "-l"]).stdout:
            sh(["auditctl", "-w", self.base, "-p", "wa", "-k", "x4"], check=True)
    def stop(self):
        if os.path.exists(self.RULES):
            os.remove(self.RULES)
        sh(["augenrules", "--load"])
        sh(["auditctl", "-W", self.base, "-p", "wa", "-k", "x4"])
        sh(["service", "auditd", "stop"])
    def restart(self):
        sh(["service", "auditd", "restart"])
    def events(self):
        if not os.path.exists(self.LOG):
            return []
        keyed, names = set(), {}
        rx = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")
        for fn in sorted(glob.glob(self.LOG + "*"), reverse=True):
            with open(fn, errors="replace") as f:
                if fn == self.LOG:
                    f.seek(self.offset)
                for line in f:
                    m = rx.search(line)
                    if not m:
                        continue
                    ts, ser = float(m.group(1)), m.group(2)
                    if line.startswith("type=SYSCALL") and 'key="x4"' in line:
                        keyed.add(ser)
                    elif line.startswith("type=PATH"):
                        n = re.search(r' name="([^"]+)"', line)
                        if n:
                            names.setdefault(ser, []).append((n.group(1), ts))
        return [pt for ser in keyed for pt in names.get(ser, [])]


class Tetragon(Arm):
    name, pattern_kind = "tetragon", "widened"
    def available(self):
        if not which("tetragon") and not os.path.exists("/usr/local/bin/tetragon"):
            return "tetragon not installed"
        if not os.path.exists("/sys/kernel/btf/vmlinux"):
            return "kernel BTF (/sys/kernel/btf/vmlinux) missing"
        return None
    def configure(self):
        self.policy = os.path.join(self.work, "x4.yaml")
        self.export = os.path.join(self.work, "tetragon.log")
        open(self.policy, "w").write("""apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: x4
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "%s/"
      - index: 1
        operator: "Equal"
        values:
        - "2"
""" % self.base)
    def start(self):
        exe = which("tetragon") or "/usr/local/bin/tetragon"
        self.spawn([exe, "--tracing-policy", self.policy, "--export-filename", self.export],
                   os.path.join(self.work, "daemon.log"))
    def events(self):
        out = []
        if not os.path.exists(self.export):
            return out
        for fn in glob.glob(self.export + "*"):
            for line in open(fn, errors="replace"):
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                k = r.get("process_kprobe")
                if not k:
                    continue
                for a in k.get("args", []):
                    p = (a.get("file_arg") or {}).get("path")
                    if p:
                        out.append((p, iso2epoch(r["time"])))
        return out


class Mock(Arm):
    """Harness self-test: a 1 s poller of <base>/*/config. Expected: every
    config probe detected (latency <~1 s), no uploads probes, restart ops lost
    only while the poller is down."""
    name, pattern_kind = "mock", "exact"
    POLLER = r"""
import glob, json, os, sys, time
base, out = sys.argv[1], sys.argv[2]
seen = set()
with open(out, 'a') as f:
    while True:
        for p in glob.glob(os.path.join(base, '*', 'config', '*')):
            if p not in seen:
                seen.add(p); f.write(json.dumps({'path': p, 't': time.time()}) + '\n'); f.flush()
        time.sleep(1.0)
"""
    def configure(self):
        self.out = os.path.join(self.work, "mock.jsonl")
    def start(self):
        self.spawn([sys.executable, "-c", self.POLLER, self.base, self.out], os.path.join(self.work, "daemon.log"))
    def events(self):
        if not os.path.exists(self.out):
            return []
        return [(r["path"], r["t"]) for r in map(json.loads, open(self.out)) if r]


ARMS = {c.name: c for c in (Osquery, OsqueryRefresh, Auditbeat, Auditd, Tetragon, Mock)}
DEFAULT_ARMS = "osquery,osquery_refresh,auditbeat,auditd,tetragon"


# --------------------------------------------------------------- workload
def detected_index(arm):
    idx = {}
    for p, t in arm.events():
        if p not in idx or t < idx[p]:
            idx[p] = t
    return idx


def wait_marker(arm, path, timeout=READY_TIMEOUT):
    """Write `path` once per second until the arm reports it. -> (t_ready or None)."""
    t0 = time.time()
    k = 0
    while time.time() - t0 < timeout:
        p = "%s.%d" % (path, k); k += 1
        write_file(p)
        time.sleep(1.0)
        if any(q.startswith(path) for q in detected_index(arm)):
            return time.time()
    return None


def run_arm(name, trial, out_rows, meta, rng):
    base = os.path.join(ROOT, "%s_t%d" % (name, trial))
    work = os.path.join("/var/lib/x4", "%s_t%d" % (name, trial))
    shutil.rmtree(base, ignore_errors=True); shutil.rmtree(work, ignore_errors=True)
    os.makedirs(base)
    arm = ARMS[name](base, work)
    reason = arm.available()
    info = {"arm": name, "trial": trial, "pattern_kind": arm.pattern_kind, "base": base}
    if reason:
        info["skipped"] = reason
        meta.append(info); print("SKIP", name, reason, flush=True); return
    ops = []   # dicts: phase, kind, path, t_op, window(optional)

    # onset: content that exists before the monitor starts
    for i in range(N_PRE):
        for kind in ("config", "uploads"):
            d = os.path.join(base, "pre_%d" % i, kind); os.makedirs(d)
            p = os.path.join(d, "seed.txt"); write_file(p)
            ops.append({"phase": "onset", "kind": kind, "path": p, "t_op": time.time()})
    arm.configure()
    t_start = time.time(); arm.start()
    t_ready = wait_marker(arm, os.path.join(base, "pre_0", "config", "ready"))
    info.update(start=t_start, ready=t_ready, ready_s=None if t_ready is None else t_ready - t_start)
    if t_ready is None:
        info["note"] = "monitor never reported the readiness marker"

    # new: matching directories created after start (+ negative controls)
    plan = []
    t0 = time.time() + 2.0
    labels = list(range(N_NEW)); rng.shuffle(labels)
    for j, lab in enumerate(labels):
        tm = t0 + j * NEW_GAP
        plan.append((tm, "mkdir", lab, None))
        for k, off in enumerate(OFFSETS):
            plan.append((tm + off, "probe", lab, k))
    plan.sort(key=lambda x: x[0])
    mk = {}
    for tm, what, lab, k in plan:
        dt = tm - time.time()
        if dt > 0:
            time.sleep(dt)
        if what == "mkdir":
            for kind in ("config", "uploads"):
                os.makedirs(os.path.join(base, "new_%02d" % lab, kind))
            mk[lab] = time.time()
        else:
            for kind in ("config", "uploads"):
                p = os.path.join(base, "new_%02d" % lab, kind, "p%d.txt" % k)
                write_file(p)
                ops.append({"phase": "new", "kind": kind, "path": p, "t_op": time.time(),
                            "t_mkdir": mk[lab], "offset": OFFSETS[k]})

    # restart: creations in a covered directory while the monitor restarts
    wdir = os.path.join(base, "pre_1", "config")
    windows, t_r0, wops = [], time.time(), []
    def writer():                       # keeps writing while the main thread restarts the monitor
        seq = 0
        while time.time() - t_r0 < RESTART_SECS:
            p = os.path.join(wdir, "w%05d.txt" % seq); seq += 1
            write_file(p)
            wops.append({"phase": "restart", "kind": "config", "path": p, "t_op": time.time()})
            time.sleep(WRITER_DT)
    th = threading.Thread(target=writer, daemon=True); th.start()
    for at in RESTART_AT:
        dt = t_r0 + at - time.time()
        if dt > 0:
            time.sleep(dt)
        ws = time.time()
        arm.restart()
        # window ends when the monitor reports a marker in another covered directory
        we = wait_marker(arm, os.path.join(base, "pre_2", "config", "rdy%d" % len(windows)), timeout=120)
        windows.append((ws, we))
    th.join()
    ops.extend(wops)
    info["windows"] = windows
    time.sleep(20.0)     # drain
    det = detected_index(arm)
    arm.stop()
    det.update({p: t for p, t in detected_index(arm).items() if p not in det})
    info["events_total"] = len(det)
    meta.append(info)
    for o in ops:
        t = det.get(o["path"])
        inw = None
        if o["phase"] == "restart":
            inw = any(ws <= o["t_op"] <= (we if we else ws + 120) for ws, we in windows)
        out_rows.append({"arm": name, "trial": trial, "phase": o["phase"], "kind": o["kind"], "path": o["path"],
                         "t_op": "%.3f" % o["t_op"], "t_mkdir": "%.3f" % o["t_mkdir"] if "t_mkdir" in o else "",
                         "offset": o.get("offset", ""), "in_window": "" if inw is None else int(inw),
                         "detected": int(t is not None), "latency": "" if t is None else "%.3f" % (t - o["t_op"])})
    print("DONE", name, trial, "events", len(det), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--arms", default=DEFAULT_ARMS)
    ap.add_argument("--trials", type=int, default=3)
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root")
    os.makedirs(a.out, exist_ok=True); os.makedirs(ROOT, exist_ok=True)
    rows, meta = [], []
    for trial in range(a.trials):
        order = a.arms.split(",")
        random.Random(4000 + trial).shuffle(order)          # randomized arm order per trial
        for name in order:
            try:
                run_arm(name, trial, rows, meta, random.Random(5000 + trial))
            except Exception as e:                          # record, never hide
                meta.append({"arm": name, "trial": trial, "error": repr(e)})
                print("ERROR", name, trial, repr(e), flush=True)
            with open(os.path.join(a.out, "x4_ops.csv"), "w", newline="") as f:
                if rows:
                    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
            json.dump(meta, open(os.path.join(a.out, "x4_arms.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
