"""E14: live check of the released code on Testbed A (agent side, run as root).

mix:  /lab/mix_*/tN/config (real-time) > cache (not real-time) > cache/keys (real-time),
      once with the previously installed code and once with the released code.
main: the E1 workload (20 new directories) and the E5b workload (10 triggers), released code.
The installed code, the policy and ossec.conf are restored at the end.
"""
import argparse
import json
import os
import shutil
import subprocess
import time

import e2e_run as R

CODE, POLICY, CONF = "/opt/autofim/autofim", "/etc/autofim/policy.json", "/var/ossec/etc/ossec.conf"
STATE = "/var/lib/autofim"


def sh(*c):
    subprocess.run(c, check=True)


def install(src):
    shutil.rmtree(CODE)
    shutil.copytree(src, CODE, ignore=shutil.ignore_patterns("__pycache__"))
    sh("chown", "-R", "root:root", CODE)
    sh("chmod", "-R", "u=rwX,go=rX", CODE)


def mix(tag, out):
    base = "/lab/mix_" + tag
    os.makedirs(base)
    policy = {"scopes": [base], "max_depth": 6, "rules": [
        {"include": base + "/*/config/cache/keys", "attrs": {"realtime": "yes"}},
        {"include": base + "/*/config/cache", "attrs": {"realtime": "no"}},
        {"include": base + "/*/config", "attrs": {"realtime": "yes"}}]}
    with open(POLICY, "w") as fh:
        json.dump(policy, fh)
    sh("systemctl", "start", "autofim")
    time.sleep(45)
    for i in range(5):
        os.makedirs("%s/t%d/config/cache/keys" % (base, i))
    time.sleep(90)
    log = R.Log(os.path.join(out, "mix_%s_ops.csv" % tag), ["phase", "seq", "op", "path", "t"])
    n = 0
    for rnd in range(4):
        for i in range(5):
            for where in ("config", "config/cache", "config/cache/keys"):
                p = "%s/t%d/%s/f%d.txt" % (base, i, where, rnd)
                R.write_file(p)
                log.row(where, n, "create", p, "%.6f" % time.time())
                n += 1
                time.sleep(0.5)
    time.sleep(10)
    shutil.copy2(CONF, os.path.join(out, "mix_%s_ossec.conf" % tag))
    sh("systemctl", "stop", "autofim")
    print("mix", tag, "done", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", required=True, help="src/autofim of the released code")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    keep = "/root/before_final"
    sh("systemctl", "stop", "autofim")
    os.makedirs(keep)
    shutil.copytree(CODE, keep + "/autofim")
    shutil.copy2(POLICY, keep)
    shutil.copy2(CONF, keep)
    t0 = time.time()
    try:
        mix("old", a.out)
        install(a.new)
        mix("new", a.out)
        shutil.copy2(keep + "/policy.json", POLICY)
        sh("systemctl", "start", "autofim")
        time.sleep(45)
        R.probe_phase(R.ARMS_AUTOFIM, 20, 15, a.out, "autofim")
        R.e5b(10, 40, 0.2, a.out, d="/lab/auto/%s_000/config" % R.TAG)
        time.sleep(20)
    finally:
        sh("systemctl", "stop", "autofim")
        for f in ("metrics.jsonl", "audit.jsonl", "bridge.json"):
            with open(os.path.join(STATE, f)) as src, open(os.path.join(a.out, f), "w") as dst:
                for line in src:
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if float(r.get("t") or r.get("ts") or t0) >= t0:
                        dst.write(line)
        install(keep + "/autofim")
        shutil.copy2(keep + "/policy.json", POLICY)
        shutil.copy2(keep + "/ossec.conf", CONF)
        sh("systemctl", "restart", "wazuh-agent")
        time.sleep(15)
        sh("systemctl", "start", "autofim")
        shutil.rmtree(keep)
        print("restored", flush=True)


if __name__ == "__main__":
    main()
