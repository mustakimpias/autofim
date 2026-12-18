"""Shared helpers for the component-level experiments (no Wazuh required)."""
import json
import os
import platform
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

RAW = os.path.join(ROOT, "datasets", "raw")
PROC = os.path.join(ROOT, "datasets", "processed")
os.makedirs(RAW, exist_ok=True)
os.makedirs(PROC, exist_ok=True)

LAB = os.environ.get("AUTOFIM_LAB") or os.path.join(tempfile.gettempdir(), "autofim_lab")

BASE_CONF = """<ossec_config>
  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
    <directories realtime="yes">/etc</directories>
    <!-- AUTOFIM_START -->
    <!-- AUTOFIM_END -->
  </syscheck>
</ossec_config>
"""


def fresh_dir(name: str) -> str:
    p = os.path.normpath(os.path.join(LAB, name))
    if os.path.exists(p):
        shutil.rmtree(p, ignore_errors=True)
    os.makedirs(p, exist_ok=True)
    return p


def env_info() -> dict:
    import psutil
    return {
        "platform": platform.platform(), "python": sys.version.split()[0],
        "cpu": platform.processor(), "logical_cpus": psutil.cpu_count(),
        "ram_gib": round(psutil.virtual_memory().total / 2**30, 1),
        "fs_lab": LAB, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }


def write_json(name: str, obj) -> str:
    p = os.path.join(RAW, name)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, default=str)
    return p
