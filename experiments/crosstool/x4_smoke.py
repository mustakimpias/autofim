"""X4 smoke check: each real tool starts and reports a readiness marker. Not paper data."""
import os, shutil, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x4_run as X

for name in sys.argv[1:] or ["osquery", "auditbeat", "tetragon", "auditd"]:
    base, work = "/lab/x4/smoke_" + name, "/var/lib/x4/smoke_" + name
    shutil.rmtree(base, ignore_errors=True); shutil.rmtree(work, ignore_errors=True)
    os.makedirs(os.path.join(base, "pre_0", "config"))
    arm = X.ARMS[name](base, work)
    why = arm.available()
    if why:
        print(name, "SKIP:", why, flush=True); continue
    arm.configure(); t0 = time.time(); arm.start()
    t = X.wait_marker(arm, os.path.join(base, "pre_0", "config", "ready"), timeout=90)
    alive = arm.proc is None or arm.proc.poll() is None
    arm.stop()
    print(name, "ready after %.1fs" % (t - t0) if t else "NO marker in 90s", "| process alive:", alive, flush=True)
    if not t:
        log = os.path.join(work, "daemon.log")
        if os.path.exists(log):
            print("  last log:", open(log, errors="replace").read()[-600:].replace("\n", " | "))
