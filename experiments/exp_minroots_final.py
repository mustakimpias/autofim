"""E8b: minimal-root selection time, released code against the evaluated 2026-12-15 code.

Same inputs, sizes and repetitions as E8 (exp_scalability.bench_minimal_roots); the two
versions are timed in the same session. Writes datasets/raw/e8b_minroots_final.json.
"""
import importlib
import json
import os
import sys

import exp_scalability as E

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def use(path):
    for m in [m for m in sys.modules if m == "autofim" or m.startswith("autofim.")]:
        del sys.modules[m]
    sys.path.insert(0, path)
    roots = importlib.import_module("autofim.roots")
    sys.path.pop(0)
    assert os.path.realpath(roots.__file__).startswith(os.path.realpath(path))
    E.minimal_roots, E.Entry = roots.minimal_roots, roots.Entry


if __name__ == "__main__":
    out = {"env": E.env_info()}
    for name, path in (("evaluated_2026-12-15", os.path.join(ROOT, "evaluated_code", "2026-12-15")),
                       ("minimal_roots", os.path.join(ROOT, "src"))):
        print(name)
        use(path)
        out[name] = E.bench_minimal_roots()
    with open(os.path.join(ROOT, "datasets", "raw", "e8b_minroots_final.json"), "w") as fh:
        json.dump(out, fh, indent=1)
