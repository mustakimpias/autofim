#!/usr/bin/env python3
"""Sample CPU (percent of one core) and RSS of Wazuh manager daemons every 2 s."""
import os, sys, time
out, dur = sys.argv[1], float(sys.argv[2])
names = ("wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-syscheckd", "wazuh-authd")
tck = os.sysconf("SC_CLK_TCK")
def procs():
    r = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                n = open(f"/proc/{p}/comm").read().strip()
                if n in names:
                    st = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()
                    rss = int(open(f"/proc/{p}/statm").read().split()[1]) * 4096
                    r[(n, p)] = (int(st[11]) + int(st[12]), rss)
            except OSError:
                pass
    return r
with open(out, "w") as fh:
    fh.write("t,daemon,cpu_percent,rss_bytes\n")
    prev, tp = procs(), time.time()
    t_end = time.time() + dur
    while time.time() < t_end:
        time.sleep(2)
        cur, tc = procs(), time.time()
        for k, (cpu, rss) in cur.items():
            if k in prev:
                fh.write(f"{tc:.3f},{k[0]},{100 * (cpu - prev[k][0]) / tck / (tc - tp):.2f},{rss}\n")
        fh.flush()
        prev, tp = cur, tc
