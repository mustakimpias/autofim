"""Wazuh agent control and health verification.

Health = service reports active AND (optionally) the agent log shows that
syscheck finished starting real-time monitoring after the restart time.
Marker string (observed in the original Kali evidence and in Wazuh 4.x logs):
"Real-time file integrity monitoring started".
"""
from __future__ import annotations

import os
import subprocess
import time
from typing import Optional


# Logged by syscheck at every start (initial scan); used as the readiness marker
# when the new configuration has no real-time directories, because Wazuh then
# never logs "Real-time file integrity monitoring started" (found in the WSL2
# end-to-end campaign, where waiting for it caused a false rollback).
SCAN_MARKER = "File integrity monitoring scan started"


class AgentController:
    expect_realtime: bool = True

    def restart_and_verify(self) -> bool:  # pragma: no cover - interface
        raise NotImplementedError


class SystemdAgent(AgentController):
    def __init__(self, unit: str = "wazuh-agent",
                 log_path: str = "/var/ossec/logs/ossec.log",
                 ready_marker: Optional[str] = "Real-time file integrity monitoring started",
                 timeout: float = 180.0):
        # 180 s: a full baseline scan on first start of a new root can be slow,
        # especially on a loaded host; a short timeout caused false rollbacks.
        self.unit, self.log, self.marker, self.timeout = unit, log_path, ready_marker, timeout
        self.last_restart_s: Optional[float] = None
        self.last_ready_s: Optional[float] = None

    def _log_size(self) -> int:
        try:
            return os.path.getsize(self.log)
        except OSError:
            return 0

    def restart_and_verify(self) -> bool:
        off = self._log_size()
        t0 = time.monotonic()
        r = subprocess.run(["systemctl", "restart", self.unit], capture_output=True)
        self.last_restart_s = time.monotonic() - t0
        if r.returncode != 0:
            return False
        deadline = t0 + self.timeout
        while time.monotonic() < deadline:
            act = subprocess.run(["systemctl", "is-active", "--quiet", self.unit]).returncode == 0
            if act and self.marker is None:
                self.last_ready_s = time.monotonic() - t0
                return True
            if act and self.marker:
                marker = self.marker if self.expect_realtime else SCAN_MARKER
                try:
                    with open(self.log, "rb") as fh:
                        fh.seek(off if self._log_size() >= off else 0)
                        if marker.encode() in fh.read():
                            self.last_ready_s = time.monotonic() - t0
                            return True
                except OSError:
                    pass
            time.sleep(0.2)
        return False


class WindowsServiceAgent(AgentController):
    """Restart via PowerShell Restart-Service.  NOT validated end-to-end against a
    Wazuh Windows agent in this study (see manuscript, Threats to Validity)."""

    def __init__(self, service: str = "WazuhSvc",
                 log_path: str = r"C:\Program Files (x86)\ossec-agent\ossec.log",
                 ready_marker: Optional[str] = "Real-time file integrity monitoring started",
                 timeout: float = 180.0):
        self.svc, self.log, self.marker, self.timeout = service, log_path, ready_marker, timeout

    def restart_and_verify(self) -> bool:
        off = os.path.getsize(self.log) if os.path.exists(self.log) else 0
        t0 = time.monotonic()
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            f"Restart-Service -Name {self.svc} -Force -ErrorAction Stop"],
                           capture_output=True)
        if r.returncode != 0:
            return False
        while time.monotonic() - t0 < self.timeout:
            st = subprocess.run(["powershell", "-NoProfile", "-Command",
                                 f"(Get-Service {self.svc}).Status"], capture_output=True, text=True)
            if "Running" in st.stdout:
                if not self.marker:
                    return True
                marker = self.marker if self.expect_realtime else SCAN_MARKER
                try:
                    with open(self.log, "rb") as fh:
                        fh.seek(off)
                        if marker.encode() in fh.read():
                            return True
                except OSError:
                    pass
            time.sleep(0.5)
        return False


class OsqueryAgent(AgentController):
    """osquery controller.

    mode="restart": ``systemctl restart osqueryd``.
    mode="refresh": no restart; osqueryd re-reads its configuration every
    ``--config_refresh`` seconds.

    Health = the daemon reports a marker file written into the nonce health
    directory that only the *new* configuration monitors (set by
    ``osq.OsqueryReconfigurator``). This verifies end to end that the new
    configuration is loaded and its file events reach the results log.
    """

    def __init__(self, mode: str = "restart", unit: str = "osqueryd",
                 results_log: str = "/var/log/osquery/osqueryd.results.log",
                 query: str = "autofim_fim", timeout: float = 150.0):
        if mode not in ("restart", "refresh"):
            raise ValueError("mode must be restart or refresh")
        self.mode, self.unit, self.results, self.query, self.timeout = mode, unit, results_log, query, timeout
        self.health_dir: Optional[str] = None
        self.last_restart_s: Optional[float] = None
        self.last_ready_s: Optional[float] = None

    def _size(self) -> int:
        try:
            return os.path.getsize(self.results)
        except OSError:
            return 0

    def _reported(self, hdir: str, off: int) -> bool:
        """True if the results log, from ``off``, has an event under ``hdir``."""
        import json
        hdir = hdir.rstrip("/\\")
        tag = os.path.basename(hdir).encode()      # nonce: hex, never JSON-escaped
        try:
            with open(self.results, "rb") as fh:
                fh.seek(off if self._size() >= off else 0)
                for line in fh:
                    if tag not in line:
                        continue
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    c = r.get("columns") or {}
                    tp = str(c.get("target_path", ""))
                    if r.get("name") == self.query and tp.startswith(hdir) and tp[len(hdir):len(hdir) + 1] in ("/", "\\"):
                        return True
        except OSError:
            pass
        return False

    def restart_and_verify(self) -> bool:
        off = self._size()
        t0 = time.monotonic()
        if self.mode == "restart":
            r = subprocess.run(["systemctl", "restart", self.unit], capture_output=True)
            self.last_restart_s = time.monotonic() - t0
            if r.returncode != 0:
                return False
        k = 0
        while time.monotonic() - t0 < self.timeout:
            act = subprocess.run(["systemctl", "is-active", "--quiet", self.unit]).returncode == 0
            if act and self.health_dir is None:
                self.last_ready_s = time.monotonic() - t0
                return True
            if act and self.health_dir:
                try:
                    with open(os.path.join(self.health_dir, "ready.%d" % k), "w") as fh:
                        fh.write("autofim\n")
                    k += 1
                except OSError:
                    pass
                if self._reported(self.health_dir, off):
                    self.last_ready_s = time.monotonic() - t0
                    return True
            time.sleep(1.0)
        return False


class MockAgent(AgentController):
    """Laboratory stand-in used for component-level experiments: records restart
    times and can simulate restart delay and health-check failure."""

    def __init__(self, delay: float = 0.0, fail: bool = False):
        self.delay, self.fail = delay, fail
        self.restarts: list = []

    def restart_and_verify(self) -> bool:
        t = time.time()
        if self.delay:
            time.sleep(self.delay)
        self.restarts.append((t, time.time()))
        return not self.fail
