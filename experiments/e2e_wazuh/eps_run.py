"""E13: is the loss of short-lived files (M5) caused by syscheck's max_eps limiter?

One writer (the one of E5) in a covered real-time root; the only thing that changes
between runs is syscheck's top-level <max_eps>. The agent restarts only before a run.
Run on the agent as root: eps_run.py --out DIR [--secs 300] [--order 50,0,200,0,200,50]
"""
import argparse
import os
import re
import shutil
import subprocess
import threading
import time

from e2e_run import Log, ossec_log_size, wait_rt_started, writer

CONF = "/var/ossec/etc/ossec.conf"
ROOT = "/lab/eps"


def set_conf(original, eps):
    """Change the top-level max_eps inside <syscheck> and add the test root."""
    a, b = original.index("<syscheck>"), original.index("</syscheck>")
    block = original[a:b]
    cut = block.index("<synchronization>")
    head, n = re.subn(r"<max_eps>\d+</max_eps>", "<max_eps>%d</max_eps>" % eps, block[:cut])
    assert n == 1, n
    block = head + block[cut:] + '  <directories realtime="yes">%s</directories>\n  ' % ROOT
    with open(CONF, "w") as fh:
        fh.write(original[:a] + block + original[b:])


def restart():
    off = ossec_log_size()
    subprocess.run(["systemctl", "restart", "wazuh-agent"], check=True)
    t = wait_rt_started(off)
    assert t, "syscheck not ready"
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--secs", type=float, default=300)
    ap.add_argument("--order", default="50,0,200,0,200,50")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    keep = os.path.join("/root", "ossec.conf.before_eps")
    shutil.copy2(CONF, keep)
    original = open(CONF).read()
    ops = Log(os.path.join(a.out, "eps_ops.csv"), ["phase", "seq", "op", "path", "t"])
    runs = Log(os.path.join(a.out, "eps_runs.csv"), ["run", "max_eps", "t_ready", "t_start", "t_end"])
    stamp = time.strftime("%H%M%S")
    try:
        for i, eps in enumerate(int(x) for x in a.order.split(",")):
            d = "%s/%s_r%d_eps%d" % (ROOT, stamp, i, eps)
            os.makedirs(d)
            set_conf(original, eps)
            ready = restart()
            time.sleep(30)
            stop = threading.Event()
            phase = "r%d" % i
            t0 = time.time()
            th = threading.Thread(target=writer, args=(d, 0.2, stop, ops, phase))
            th.start()
            time.sleep(a.secs)
            stop.set()
            th.join()
            t1 = time.time()
            time.sleep(10)
            runs.row(i, eps, "%.6f" % ready, "%.6f" % t0, "%.6f" % t1)
            print("run", i, "max_eps", eps, "done", flush=True)
    finally:
        shutil.copy2(keep, CONF)
        restart()
        print("configuration restored", flush=True)


if __name__ == "__main__":
    main()
