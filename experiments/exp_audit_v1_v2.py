"""E11a: executed audit of the ORIGINAL v1 Bash script versus AutoFIM v2.

Both implementations are run against identical directory layouts and
ossec.conf variants.  v1 runs under GNU bash/awk/find (Git for Windows) with a
`systemctl` shim that counts restarts; v2 runs through its CLI with a mock
agent.  Wazuh itself is not involved: we test only what each tool writes.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time

from common import BASE_CONF, ROOT, fresh_dir, write_json, env_info

from autofim.confxml import ConfigError, validate

BASH = shutil.which("bash")
V1 = os.path.join(ROOT, "src", "linux", "auto_fim_v1_original.sh")


def msys(p):  # C:\x\y -> /c/x/y
    p = os.path.abspath(p).replace("\\", "/")
    return "/" + p[0].lower() + p[2:]


def managed_entries(text):
    m = re.search(r"<!-- AUTOFIM_START -->(.*?)<!-- AUTOFIM_END -->", text, re.S)
    if not m:
        return None
    return re.findall(r"<directories[^>]*>(.*?)</directories>", m.group(1), re.S)


CASES = [
    ("C01_plain", ["Desktop", "Documents", "Downloads"], BASE_CONF),
    ("C02_nested_only", ["proj/sub/deep"], BASE_CONF),
    ("C03_space", ["My Documents", "Work Files"], BASE_CONF),
    ("C04_xml_chars", ["R&D", "Tom's"], BASE_CONF),
    ("C05_glob_char", ["star*dir", "q?mark"], BASE_CONF),
    ("C06_missing_markers", ["Desktop"], BASE_CONF.replace("    <!-- AUTOFIM_START -->\n    <!-- AUTOFIM_END -->\n", "")),
    ("C07_end_marker_missing", ["Desktop"], BASE_CONF.replace("    <!-- AUTOFIM_END -->\n", "")),
    ("C08_duplicate_start", ["Desktop"], BASE_CONF.replace("<!-- AUTOFIM_START -->", "<!-- AUTOFIM_START -->\n    <!-- AUTOFIM_START -->")),
    ("C09_newline_name", ["line\nbreak"], BASE_CONF),
    ("C10_leading_dash", ["-rf"], BASE_CONF),
]


def setup(case):
    name, dirs, conf = case
    lab = fresh_dir(f"audit/{name}")
    base = os.path.join(lab, "home")
    os.makedirs(base)
    for d in dirs:
        try:
            os.makedirs(os.path.join(base, d))
        except OSError as e:  # e.g. '*', '?', '<', '>' are illegal on NTFS
            return None
    shimdir = os.path.join(lab, "shim")
    os.makedirs(shimdir)
    with open(os.path.join(shimdir, "systemctl"), "w", newline="\n") as fh:
        fh.write('#!/usr/bin/env bash\necho "$*" >> "$(dirname "$0")/restarts.log"\n')
    confp = os.path.join(lab, "ossec.conf")
    with open(confp, "w", newline="\n", encoding="utf-8") as fh:
        fh.write(conf)
    return lab, base, confp, shimdir


def expected(base):
    return sorted(e.path for e in os.scandir(base) if e.is_dir())


def run_v1(lab, base, confp, shimdir, n=1, parallel=False):
    env = dict(os.environ, AUTOFIM_BASE=msys(base), AUTOFIM_CONF=msys(confp),
               PATH=shimdir + os.pathsep + os.environ["PATH"])
    procs = [subprocess.Popen([BASH, "-c", f'export PATH="{msys(shimdir)}:$PATH"; bash "{msys(V1)}"'],
                              env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
             for _ in range(n)] if parallel else None
    rcs = []
    if parallel:
        for p in procs:
            p.wait()
            rcs.append(p.returncode)
    else:
        for _ in range(n):
            r = subprocess.run([BASH, "-c", f'export PATH="{msys(shimdir)}:$PATH"; bash "{msys(V1)}"'],
                               env=env, capture_output=True)
            rcs.append(r.returncode)
    rl = os.path.join(shimdir, "restarts.log")
    restarts = sum(1 for _ in open(rl)) if os.path.exists(rl) else 0
    return rcs, restarts


def run_v2(lab, base, confp, n=1, parallel=False):
    pol = {"scopes": [base], "max_depth": 1,
           "rules": [{"include": base.replace("\\", "/") + "/*", "attrs": {"realtime": "yes", "recursion_level": "256"}}]}
    pp = os.path.join(lab, "policy.json")
    json.dump(pol, open(pp, "w"))
    met = os.path.join(lab, "v2metrics.jsonl")
    cmd = [sys.executable, "-m", "autofim", "once", "--policy", pp, "--conf", confp,
           "--state", os.path.join(lab, "state"), "--agent", "mock", "--metrics", met]
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    if parallel:
        ps = [subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(n)]
        rcs = [p.wait() for p in ps]
        errs = [p.stderr.read().decode(errors="replace")[-200:] for p in ps]
    else:
        rcs, errs = [], []
        for _ in range(n):
            r = subprocess.run(cmd, env=env, capture_output=True)
            rcs.append(r.returncode)
            errs.append(r.stderr.decode(errors="replace")[-200:])
    restarts = 0
    if os.path.exists(met):
        restarts = sum(1 for l in open(met) if '"ev": "apply"' in l and '"restarted": true' in l)
    return rcs, restarts, [e for e in errs if e]


def assess(confp, base, impl, exp):
    text = open(confp, encoding="utf-8").read()
    try:
        validate(text)
        valid = True
    except ConfigError:
        valid = False
    admin = "/etc</directories>" in text and "<frequency>43200</frequency>" in text and "</ossec_config>" in text
    ent = managed_entries(text)
    if impl == "v1":
        want = sorted(msys(p) for p in exp)
        got = sorted(ent) if ent is not None else None
    else:
        want = sorted(p.replace("\\", "/") for p in exp)
        unesc = lambda s: s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")
        got = sorted(unesc(e).replace("\\", "/") for e in ent) if ent is not None else None
    return {"xml_valid": valid, "admin_config_preserved": admin,
            "managed_block_present": ent is not None,
            "entries_exact": got == want, "n_entries": None if got is None else len(got),
            "n_expected": len(want), "entries": got}


def main():
    results = []
    for case in CASES:
        for impl in ("v1", "v2"):
            s = setup(case)
            if s is None:
                results.append({"case": case[0], "impl": impl, "skipped": "name illegal on NTFS"})
                continue
            lab, base, confp, shim = s
            before = open(confp, "rb").read()
            if impl == "v1":
                rcs, restarts = run_v1(lab, base, confp, shim)
                errs = []
            else:
                rcs, restarts, errs = run_v2(lab, base, confp)
            r = {"case": case[0], "impl": impl, "exit": rcs, "restarts": restarts,
                 "file_unchanged": open(confp, "rb").read() == before, "stderr": errs[:1]}
            r.update(assess(confp, base, impl, expected(base)))
            results.append(r)
            print(r["case"], impl, {k: r[k] for k in ("xml_valid", "admin_config_preserved", "entries_exact", "restarts", "file_unchanged")})

    # idempotence: 5 sequential runs without filesystem change
    for impl in ("v1", "v2"):
        lab, base, confp, shim = setup(("R01_repeat", ["Desktop", "Documents"], BASE_CONF))
        if impl == "v1":
            rcs, restarts = run_v1(lab, base, confp, shim, n=5)
        else:
            rcs, restarts, _ = run_v2(lab, base, confp, n=5)
        r = {"case": "R01_repeat_x5", "impl": impl, "exit": rcs, "restarts": restarts}
        r.update(assess(confp, base, impl, expected(base)))
        results.append(r)
        print(r["case"], impl, restarts)

    # concurrency: 10 simultaneous runs, repeated 10 times
    for impl in ("v1", "v2"):
        for rep in range(10):
            lab, base, confp, shim = setup((f"R02_concurrent_{rep}", [f"d{i}" for i in range(20)], BASE_CONF))
            if impl == "v1":
                rcs, restarts = run_v1(lab, base, confp, shim, n=10, parallel=True)
            else:
                rcs, restarts, _ = run_v2(lab, base, confp, n=10, parallel=True)
            leftovers = glob.glob(os.path.join(lab, ".ossec.conf.autofim.*"))
            r = {"case": "R02_concurrent_x10", "rep": rep, "impl": impl, "exit": rcs,
                 "restarts": restarts, "tmp_leftovers": len(leftovers)}
            r.update(assess(confp, base, impl, expected(base)))
            results.append(r)
        print("concurrency", impl, [x["restarts"] for x in results if x.get("case") == "R02_concurrent_x10" and x["impl"] == impl])

    write_json("e11a_audit_v1_v2.json", {"env": env_info(), "results": results})


if __name__ == "__main__":
    main()
