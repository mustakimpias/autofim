"""A*-revision experiments: detection coverage of a host FIM under reconfiguration.

These are DEFENSIVE measurements. Each records, for operations performed under
an adverse timing condition, whether the operation reached the manager as a
syscheck alert, a coverage-gap-bridge alert, or neither. Run as root on the
agent (it drops to an unprivileged user for the file operations, to show the
adverse conditions do not need root).

Modes
  a1   Plant-before-coverage: for one configuration, a new approved directory is
       created and a payload file is written into it immediately (before the
       root is active). Measures whether the pre-coverage file is ever alerted.
  a2   Reconfiguration window: a workload writes to an already-monitored root
       every 0.2 s; new approved directories make AutoFIM reconfigure (restart).
       Measures detection coverage of operations that fall in restart windows.
  writer / push are helpers used by the X1 centralized-push driver.

Clock: agent and manager share one WSL2 kernel, so time.time() is comparable.
"""
import argparse
import csv
import json
import os
import pwd
import subprocess
import sys
import threading
import time

OUT_DEFAULT = "/root/x_out"
UNPRIV = os.environ.get("X_USER", "mallory")


def as_user(path_op, *args):
    """Run a short python file-op as the unprivileged user via sudo -u."""
    code = {
        "mkdirs": "import os,sys;os.makedirs(sys.argv[1],exist_ok=True)",
        "write": "import os,sys\nwith open(sys.argv[1],'w') as f:\n f.write(sys.argv[2]);f.flush();os.fsync(f.fileno())",
        "append": "import os,sys\nwith open(sys.argv[1],'a') as f:\n f.write(sys.argv[2]);f.flush();os.fsync(f.fileno())",
        "rm": "import os,sys\ntry:\n os.remove(sys.argv[1])\nexcept OSError:\n pass",
    }[path_op]
    r = subprocess.run(["sudo", "-n", "-u", UNPRIV, "python3", "-c", code, *args],
                       capture_output=True, text=True)
    if r.returncode != 0:
        # fail loudly: a silently failed plant/write would be logged as an operation
        raise RuntimeError(f"as_user {path_op} {args[:1]} failed: {r.stderr.strip()[-300:]}")


# Directories in which the unprivileged user creates content (the attacker-writable
# areas of the threat model). Owned by the user; existing content is left as is.
USER_BASES = ["/lab/parent", "/lab/wild", "/lab/xplist", "/lab/auto", "/lab/x3"]


def prepare_bases(bases=USER_BASES):
    uid = pwd.getpwnam(UNPRIV).pw_uid
    gid = pwd.getpwnam(UNPRIV).pw_gid
    for b in bases:
        os.makedirs(b, exist_ok=True)
        subprocess.run(["chown", "-R", f"{uid}:{gid}", b], check=True)
    # self-check: the user must be able to create a directory and a file in each base
    for b in bases:
        probe = f"{b}/.x_writecheck/f.txt"
        as_user("mkdirs", os.path.dirname(probe))
        as_user("write", probe, "ok\n")
        as_user("rm", probe)
        os.rmdir(os.path.dirname(probe))
    print("bases writable by", UNPRIV, ":", " ".join(bases), flush=True)


class Log:
    def __init__(self, path, header):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.fh = open(path, "w", newline="")
        self.w = csv.writer(self.fh)
        self.w.writerow(header)
        self.lock = threading.Lock()

    def row(self, *r):
        with self.lock:
            self.w.writerow(r)
            self.fh.flush()


def ensure_user():
    try:
        pwd.getpwnam(UNPRIV)
    except KeyError:
        subprocess.run(["useradd", "-m", "-s", "/usr/sbin/nologin", UNPRIV], check=False)
    # allow root to run the file-op helpers as this user without a password
    sudoers = f"/etc/sudoers.d/{UNPRIV}-fileops"
    if not os.path.exists(sudoers):
        with open(sudoers, "w") as fh:
            fh.write(f"root ALL=({UNPRIV}) NOPASSWD: /usr/bin/python3\n")
        os.chmod(sudoers, 0o440)


# --------------------------------------------------------------- A1
def _explicit_add(dirpath):
    """Admin-maintained explicit list: add one realtime root and restart (no bridge)."""
    sys.path.insert(0, "/opt/autofim-src/src")
    from autofim.agent import SystemdAgent
    from autofim.confxml import Reconfigurator
    rc = Reconfigurator("/var/ossec/etc/ossec.conf", "/var/lib/autofim-x-explicit",
                        agent=SystemdAgent(), auto_insert_markers=True)
    # read the current explicit entries we manage, append this one
    import json as _j
    store = "/var/lib/autofim-x-explicit/entries.json"
    os.makedirs("/var/lib/autofim-x-explicit", exist_ok=True)
    ents = _j.load(open(store)) if os.path.exists(store) else []
    ents.append(dirpath)
    _j.dump(ents, open(store, "w"))
    rc.apply([(d, {"realtime": "yes"}) for d in ents])


def a1(arm, out, n=30, gap=12):
    """Create a new approved directory; write a payload into it immediately (before
    its root is active); then, for restart-based arms, activate it. Measures whether
    the pre-coverage payload is ever reported to the manager."""
    log = Log(os.path.join(out, f"a1_{arm}_ops.csv"),
              ["arm", "trial", "op", "path", "t"])
    base = {"recursive": "/lab/parent", "wildcard": "/lab/wild", "wildcard300": "/lab/wild",
            "explicit": "/lab/xplist", "autofim": "/lab/auto", "autofim_nobridge": "/lab/auto"}[arm]
    if arm == "explicit" and os.path.exists("/var/lib/autofim-x-explicit/entries.json"):
        os.remove("/var/lib/autofim-x-explicit/entries.json")
    for i in range(n):
        if arm == "recursive":
            d = f"{base}/x1_{i:03d}"
        else:
            d = f"{base}/x1_{arm}_{i:03d}/config"
        as_user("mkdirs", d)
        t_mk = time.time()
        payload = f"{d}/planted_{i:03d}.txt"
        as_user("write", payload, f"planted {arm} {i}\n")
        log.row(arm, i, "plant", payload, f"{time.time():.6f}")
        log.row(arm, i, "mkdir", d, f"{t_mk:.6f}")
        if arm == "explicit":
            # admin adds the now-existing directory to the maintained list (restart)
            _explicit_add(d)
            log.row(arm, i, "listed", d, f"{time.time():.6f}")
        time.sleep(gap)
    print(f"a1 {arm}: done", flush=True)


# --------------------------------------------------------------- writer
WRITER_ERRORS = []


def writer(root, period, stop, log, tag):
    try:
        _writer(root, period, stop, log, tag)
    except Exception as e:  # surfaced by a2() after join
        WRITER_ERRORS.append(repr(e))
        stop.set()


def _writer(root, period, stop, log, tag):
    i = 0
    while not stop.is_set():
        p = f"{root}/{tag}_{i:05d}.txt"
        as_user("write", p, f"{i}\n")
        log.row(tag, i, "create", p, f"{time.time():.6f}")
        if i % 2 == 1:
            time.sleep(period / 2)
            as_user("rm", p)
            log.row(tag, i, "delete", p, f"{time.time():.6f}")
        i += 1
        time.sleep(period)


# --------------------------------------------------------------- A2
def a2(out, triggers=10, interval=40, period=0.2, tag="a2"):
    """Writer in an already-monitored root; AutoFIM reconfigures via new dirs."""
    log = Log(os.path.join(out, f"{tag}_ops.csv"), ["tag", "seq", "op", "path", "t"])
    tlog = Log(os.path.join(out, f"{tag}_triggers.csv"), ["k", "path", "t"])
    root = "/lab/auto/watched/config"
    as_user("mkdirs", root)
    time.sleep(interval)
    stop = threading.Event()
    th = threading.Thread(target=writer, args=(root, period, stop, log, tag), daemon=True)
    th.start()
    time.sleep(interval)
    for k in range(triggers):
        d = f"/lab/auto/{tag}_trig_{k:03d}/config"
        as_user("mkdirs", d)
        tlog.row(k, d, f"{time.time():.6f}")
        time.sleep(interval)
    stop.set()
    th.join()
    if WRITER_ERRORS:
        raise RuntimeError(f"{tag}: writer failed: {WRITER_ERRORS[0]}")
    print(f"{tag}: done", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["a1", "a2", "ensure_user"])
    ap.add_argument("--arm", default="autofim")
    ap.add_argument("--out", default=OUT_DEFAULT)
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--triggers", type=int, default=10)
    ap.add_argument("--interval", type=float, default=40)
    ap.add_argument("--tag", default="a2")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    ensure_user()
    if a.mode == "ensure_user":
        prepare_bases()  # only at prep time, before run_start (chown emits attribute events)
        print("user ready", flush=True)
    elif a.mode == "a1":
        a1(a.arm, a.out, a.n)
    elif a.mode == "a2":
        a2(a.out, a.triggers, a.interval, tag=a.tag)
