"""E14: live check of the released code (datasets/raw/final_wsl)."""
import os
import numpy as np
import pandas as pd
import analyze_e2e as e2e

RAW = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", "raw", "final_wsl")


def main():
    al = e2e.load_alerts(os.path.join(RAW, "manager_alerts.json"))
    for tag in ("old", "new"):
        o = pd.read_csv(os.path.join(RAW, "mix_%s_ops.csv" % tag))
        d = e2e.classify_ops(o, al, [])
        g = pd.concat([o.phase, d[["syscheck", "bridge_alert"]]], axis=1).groupby("phase").agg(["sum", "count"])
        print("mix", tag, "\n", g.to_string())
    m = e2e.jl(os.path.join(RAW, "metrics.jsonl"))
    win = e2e.windows_from_metrics(m)
    print("restart windows", len(win), "events", pd.Series([x.get("ev") for x in m]).value_counts().to_dict())
    o = pd.read_csv(os.path.join(RAW, "autofim_ops.csv"))
    print(o.op.value_counts().to_dict())
    p = o[o.op == "create"].reset_index(drop=True)
    d = e2e.classify_ops(p, al, win)
    print("main probes: wazuh %d bridge %d either %d of %d" % (
        d.syscheck.sum(), d.bridge_alert.sum(), (d.syscheck | d.bridge_alert).sum(), len(d)))
    mk = o[o.op == "mkdir"].set_index("path").t
    cov = {x["path"]: x["t"] for x in m if x.get("ev") == "covered" and x.get("path") in mk.index}
    lat = np.array([cov[k] - mk[k] for k in cov])
    print("roots covered %d/%d, median %.1f s, max %.1f s" % (len(lat), len(mk), np.median(lat), lat.max()))
    o = pd.read_csv(os.path.join(RAW, "e5b_ops.csv"))
    d = e2e.classify_ops(o, al, win)
    d["either"] = d.syscheck | d.bridge_alert
    print(d.groupby(["in_window", "op"])[["syscheck", "bridge_alert", "either"]].agg(["sum", "count"]).to_string())


if __name__ == "__main__":
    main()
