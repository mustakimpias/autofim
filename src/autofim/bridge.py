"""Coverage-gap bridge.

Between the moment an eligible directory appears and the moment the Wazuh agent
has restarted with a configuration that covers it, Wazuh produces no FIM event
for files in that directory.  Wazuh also documents that changes made while the
agent service is not running are not reported.  The bridge journals file events
that AutoFIM's own watcher observes in (a) directories that are eligible but not
yet confirmed covered and (b) every managed root while a restart is in
progress.  Records are JSON lines intended for Wazuh logcollector
(<localfile><log_format>json</log_format>) and a custom rule (configs/).

What the bridge does and does not recover:
  * it records the *observed event sequence* (create/modify/delete/move) with
    AutoFIM's timestamps, so a file created and deleted inside the gap is
    still reported;
  * it carries no hashes or Wazuh baseline, so it is weaker evidence than a
    syscheck alert, and it is itself subject to notification loss.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Dict, Optional


class Bridge:
    def __init__(self, log_path: Optional[str], grace: float = 2.0):
        self.log_path = log_path
        self.grace = grace
        self.pending: Dict[str, float] = {}     # dir -> time it became pending
        self.restart_until: float = 0.0         # bridge all roots until this time
        self.managed: tuple = ()
        self.lock = threading.Lock()
        self.count = 0
        self._fh = open(log_path, "a", encoding="utf-8") if log_path else None

    def add_pending(self, d: str):
        with self.lock:
            self.pending.setdefault(os.path.normcase(d), time.time())

    def confirm(self, covered_until: float):
        """Coverage verified for everything pending before ``covered_until``."""
        with self.lock:
            cut = covered_until
            self.pending = {d: t for d, t in self.pending.items() if t > cut}

    def restarting(self, managed, until: float):
        with self.lock:
            self.managed = tuple(os.path.normcase(m) for m in managed)
            self.restart_until = until

    def _in(self, path: str, roots) -> bool:
        p = os.path.normcase(path)
        return any(p == r or p.startswith(r.rstrip("\\/") + os.sep) for r in roots)

    def observe(self, kind: str, path: str, dest: Optional[str], ts: float) -> bool:
        with self.lock:
            hit = self._in(path, self.pending) or (
                ts <= self.restart_until + self.grace and self._in(path, self.managed))
            if not hit:
                return False
            self.count += 1
            if self._fh:
                rec = {"autofim_bridge": True, "action": kind, "path": path,
                       "dest": dest, "ts": ts}
                self._fh.write(json.dumps(rec) + "\n")
                self._fh.flush()
            return True

    def close(self):
        if self._fh:
            self._fh.close()
