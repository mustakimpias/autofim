#!/usr/bin/env python3
"""Install one of the E1 baseline monitoring variants into the agent ossec.conf
(between the AutoFIM markers, using the same transactional writer as AutoFIM v2)
and restart the agent.  Usage:  sudo python3 lab_conf.py <variant> [--frequency S]
Variants:
  explicit   : /lab/explicit                         (realtime)
  recursive  : /lab/parent                           (realtime, recursion 256)
  wildcard   : /lab/wild/*/config                    (realtime, native wildcard)
  autofim    : nothing static; AutoFIM v2 manages /lab/auto/*/config
  all        : explicit + recursive + wildcard (AutoFIM scope /lab/auto untouched)
"""
import argparse, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
from autofim.agent import SystemdAgent
from autofim.confxml import Reconfigurator

V = {
    "explicit": [("/lab/explicit", {"realtime": "yes"})],
    "recursive": [("/lab/parent", {"realtime": "yes", "recursion_level": "256"})],
    "wildcard": [("/lab/wild/*/config", {"realtime": "yes"})],
    "autofim": [],
}
V["all"] = V["explicit"] + V["recursive"] + V["wildcard"]
V["e3e5"] = V["explicit"] + V["wildcard"]

ap = argparse.ArgumentParser()
ap.add_argument("variant", choices=sorted(V))
ap.add_argument("--conf", default="/var/ossec/etc/ossec.conf")
ap.add_argument("--frequency", type=int, help="set <frequency> (scheduled scan period)")
a = ap.parse_args()
for d in ("/lab/explicit", "/lab/parent", "/lab/wild", "/lab/auto"):
    os.makedirs(d, exist_ok=True)
if a.frequency:
    # change <frequency> inside <syscheck> only (rootcheck has its own <frequency>;
    # the first version of this script changed that one by mistake)
    t = open(a.conf).read()
    m = re.search(r"<syscheck>.*?</syscheck>", t, re.S)
    blk = re.sub(r"<frequency>\d+</frequency>", f"<frequency>{a.frequency}</frequency>", m.group(0), count=1)
    t2 = t[:m.start()] + blk + t[m.end():]
    if t2 != t:
        open(a.conf, "w").write(t2)
rc = Reconfigurator(a.conf, "/var/lib/autofim-e2e", agent=SystemdAgent(), auto_insert_markers=True)
print(rc.apply(V[a.variant]))
