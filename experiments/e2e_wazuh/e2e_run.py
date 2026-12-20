#!/usr/bin/env python3
"""End-to-end Wazuh experiments (run as root inside the agent host).

Phases
  native  : E1 baselines. New directories are created under three native
            configurations (explicit sibling root, recursive parent, wildcard)
            and probed with files at fixed offsets after mkdir.
  autofim : E1 AutoFIM arm. Same workload under /lab/auto/*/config while the
            AutoFIM v2 systemd service manages the configuration.
  e3      : file-event detection latency in an already monitored directory.
  e5      : operations during plain agent restarts (systemctl restart).
  e5b     : operations in an AutoFIM-managed root while AutoFIM itself restarts
            the agent (triggered by new matching directories); tests the bridge.

Every operation is logged with time.time() (the agent and manager share one
kernel clock in the WSL2 testbed) to <out>/<phase>_ops.csv.
"""
import argparse
import csv
import heapq
import os
import subprocess
import threading
import time

PROBES = [0, 1, 2, 3, 5, 8, 10, 15, 20, 30, 45, 60, 90, 120, 180, 240, 300, 330]
ARMS_NATIVE = {
    "explicit": lambda i: f"/lab/explicit_sib_{i:03d}",      # new root, not under any configured dir
    "recursive": lambda i: f"/lab/parent/new_{i:03d}",       # below a recursive real-time root
    "wildcard": lambda i: f"/lab/wild/{os.environ.get('RUN_TAG', 'w')}_{i:03d}/config",  # matches /lab/wild/*/config
}
TAG = os.environ.get("RUN_TAG", "a")  # fresh directory names for repeated runs
ARMS_AUTOFIM = {"autofim": lambda i: f"/lab/auto/{TAG}_{i:03d}/config"}


class Log:
    def __init__(self, path, header):
        self.fh = open(path, "w", newline="")
        self.w = csv.writer(self.fh)
        self.w.writerow(header)
        self.lock = threading.Lock()

    def row(self, *r):
        with self.lock:
            self.w.writerow(r)
            self.fh.flush()


def write_file(path, text="x\n"):
    with open(path, "w") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())


def probe_phase(arms, n, spacing, out, phase, on_mkdir=None):
    log = Log(os.path.join(out, f"{phase}_ops.csv"), ["phase", "arm", "trial", "op", "offset_s", "path", "t"])
    q = []
    t0 = time.time() + 2
    for i in range(n):
        for k, (arm, fn) in enumerate(arms.items()):
            tc = t0 + i * spacing + k * 0.5
            heapq.heappush(q, (tc, 0, arm, i, "mkdir", 0, fn(i)))
            for off in PROBES:
                heapq.heappush(q, (tc + off + 0.05, 1, arm, i, "create", off, fn(i)))
    while q:
        t, _, arm, i, op, off, d = heapq.heappop(q)
        dt = t - time.time()
        if dt > 0:
            time.sleep(dt)
        try:
            if op == "mkdir":
                os.makedirs(d, exist_ok=True)
                log.row(phase, arm, i, op, off, d, f"{time.time():.6f}")
                if on_mkdir:
                    on_mkdir(d)
            else:
                p = os.path.join(d, f"p_{arm}_{i:03d}_{off:03d}.txt")
                write_file(p, f"{arm} {i} {off}\n")
                log.row(phase, arm, i, op, off, p, f"{time.time():.6f}")
        except OSError as e:
            log.row(phase, arm, i, op + "_error", off, d, f"{time.time():.6f}")
    print(f"{phase}: done", flush=True)


def e3(n, gap, out, d="/lab/explicit"):
    log = Log(os.path.join(out, "e3_ops.csv"), ["phase", "trial", "op", "path", "t"])
    for i in range(n):
        p = f"{d}/e3_{i:03d}.txt"
        write_file(p, "one\n"); log.row("e3", i, "create", p, f"{time.time():.6f}"); time.sleep(gap)
        with open(p, "a") as fh:
            fh.write("two\n"); fh.flush(); os.fsync(fh.fileno())
        log.row("e3", i, "modify", p, f"{time.time():.6f}"); time.sleep(gap)
        os.remove(p); log.row("e3", i, "delete", p, f"{time.time():.6f}"); time.sleep(gap)
    print("e3: done", flush=True)


def writer(d, period, stop, log, phase):
    i = 0
    while not stop.is_set():
        p = f"{d}/{phase}_{i:05d}.txt"
        try:
            write_file(p, f"{i}\n")
            log.row(phase, i, "create", p, f"{time.time():.6f}")
            if i % 2 == 1:
                time.sleep(period / 2)
                os.remove(p)
                log.row(phase, i, "delete", p, f"{time.time():.6f}")
        except OSError:
            pass
        i += 1
        time.sleep(period)


def ossec_log_size():
    return os.path.getsize("/var/ossec/logs/ossec.log")


def wait_rt_started(off, timeout=120):
    t_end = time.time() + timeout
    while time.time() < t_end:
        with open("/var/ossec/logs/ossec.log", "rb") as fh:
            fh.seek(off)
            if b"Real-time file integrity monitoring started" in fh.read():
                return time.time()
        time.sleep(0.05)
    return None


def e5(restarts, interval, period, out, d="/lab/explicit"):
    log = Log(os.path.join(out, "e5_ops.csv"), ["phase", "seq", "op", "path", "t"])
    rlog = Log(os.path.join(out, "e5_restarts.csv"), ["rep", "t_cmd", "t_ret", "t_rt_started"])
    stop = threading.Event()
    th = threading.Thread(target=writer, args=(d, period, stop, log, "e5"), daemon=True)
    th.start()
    time.sleep(interval)
    for r in range(restarts):
        off = ossec_log_size()
        t_cmd = time.time()
        subprocess.run(["systemctl", "restart", "wazuh-agent"], check=False)
        t_ret = time.time()
        t_rt = wait_rt_started(off)
        rlog.row(r, f"{t_cmd:.6f}", f"{t_ret:.6f}", f"{t_rt:.6f}" if t_rt else "")
        time.sleep(interval)
    stop.set(); th.join()
    print("e5: done", flush=True)


def e5b(triggers, interval, period, out, d="/lab/auto/a_000/config"):
    """Writer in an AutoFIM-managed root; new matching directories make AutoFIM
    restart the agent.  Restart windows come from AutoFIM's metrics log."""
    log = Log(os.path.join(out, "e5b_ops.csv"), ["phase", "seq", "op", "path", "t"])
    tlog = Log(os.path.join(out, "e5b_triggers.csv"), ["k", "path", "t"])
    stop = threading.Event()
    th = threading.Thread(target=writer, args=(d, period, stop, log, "e5b"), daemon=True)
    th.start()
    time.sleep(interval)
    for k in range(triggers):
        p = f"/lab/auto/trig{TAG}_{k:03d}/config"
        os.makedirs(p, exist_ok=True)
        tlog.row(k, p, f"{time.time():.6f}")
        time.sleep(interval)
    stop.set(); th.join()
    print("e5b: done", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["native", "autofim", "e3", "e5", "e5b"])
    ap.add_argument("--out", default="/root/e2e")
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--spacing", type=float, default=15)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if a.phase == "native":
        sel = os.environ.get("ARMS")
        arms = {k: v for k, v in ARMS_NATIVE.items() if not sel or k in sel.split(",")}
        probe_phase(arms, a.n, a.spacing, a.out, os.environ.get("PHASE_NAME", "native"))
    elif a.phase == "autofim":
        probe_phase(ARMS_AUTOFIM, a.n, a.spacing, a.out, "autofim")
    elif a.phase == "e3":
        e3(a.n, 1.0, a.out)
    elif a.phase == "e5":
        e5(a.n, 20, 0.2, a.out)
    elif a.phase == "e5b":
        e5b(a.n, 40, 0.2, a.out)
