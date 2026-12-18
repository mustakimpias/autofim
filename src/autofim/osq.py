"""osquery backend: AutoFIM-managed keys in an osquery JSON configuration.

The transaction (lock, change-aware skip, validation, hashed backup,
write-ahead journal, temp file + fsync + atomic replace, apply, verify,
rollback, crash recovery) is inherited unchanged from
``confxml.Reconfigurator``; only rendering and validation differ.

AutoFIM owns exactly these keys and leaves every other key untouched:

  file_paths["autofim"]          managed roots, rendered as "<root>/%%"
                                 (recursive) or "<root>/%" (recursion_level=0)
  exclude_paths["autofim"]       policy excludes (optional)
  file_paths["autofim_health"]   one nonce directory per apply, used to verify
                                 that the daemon runs the new configuration
  schedule["autofim_fim"]        SELECT ... FROM file_events

osquery has no per-path Wazuh attributes (report_changes, check_*), so all
attribute classes collapse into one category, and a finite recursion_level
other than 0 is widened to full recursion (osquery cannot bound depth).
"""
from __future__ import annotations

import json
import os
import uuid
from typing import List, Optional, Sequence, Tuple

from .confxml import ConfigError, Reconfigurator, _CTRL
from .roots import Entry

CATEGORY = "autofim"
HEALTH = "autofim_health"
QUERY = "autofim_fim"
FIM_SQL = "SELECT target_path, action, time FROM file_events;"


def render_path(path: str, attrs: dict) -> str:
    if _CTRL.search(path) or "%" in path:
        raise ConfigError(f"path not representable as an osquery pattern: {path!r}")
    level = attrs.get("recursion_level")
    suffix = "%" if level is not None and str(level) == "0" else "%%"
    return path.rstrip("/") + "/" + suffix


def render(text: str, entries: Sequence[Tuple[str, dict]], health_dir: Optional[str],
           excludes: Sequence[str] = (), interval: int = 2) -> str:
    """Return the full candidate JSON text. ``text`` is the current file."""
    try:
        cfg = json.loads(text) if text.strip() else {}
    except ValueError as exc:
        raise ConfigError(f"current osquery config is not JSON: {exc}") from None
    if not isinstance(cfg, dict):
        raise ConfigError("osquery config must be a JSON object")
    fp = cfg.setdefault("file_paths", {})
    paths = sorted({render_path(p, a) for p, a in entries})
    fp[CATEGORY] = paths
    if health_dir:
        fp[HEALTH] = [render_path(health_dir, {})]
    ex = sorted(set(excludes))
    if ex:
        cfg.setdefault("exclude_paths", {})[CATEGORY] = ex
    elif CATEGORY in cfg.get("exclude_paths", {}):
        del cfg["exclude_paths"][CATEGORY]
    cfg.setdefault("schedule", {})[QUERY] = {"query": FIM_SQL, "interval": int(interval)}
    return json.dumps(cfg, indent=2, sort_keys=True) + "\n"


def validate(text: str) -> None:
    try:
        cfg = json.loads(text)
    except ValueError as exc:
        raise ConfigError(f"JSON parse error: {exc}") from None
    if not isinstance(cfg, dict):
        raise ConfigError("osquery config must be a JSON object")
    for sect in ("file_paths", "exclude_paths"):
        for cat, lst in (cfg.get(sect) or {}).items():
            if not isinstance(lst, list) or not all(isinstance(x, str) and x for x in lst):
                raise ConfigError(f"{sect}.{cat} must be a list of non-empty strings")
    q = (cfg.get("schedule") or {}).get(QUERY)
    if not q or "file_events" not in q.get("query", ""):
        raise ConfigError("missing AutoFIM file_events query")


def managed_paths(text: str) -> List[str]:
    try:
        return list(json.loads(text).get("file_paths", {}).get(CATEGORY, []))
    except (ValueError, AttributeError):
        return []


class OsqueryReconfigurator(Reconfigurator):
    """Same transaction as the Wazuh writer, JSON rendering instead of XML.

    ``health_root``: directory under which a fresh nonce directory is created
    for every apply; the agent controller writes a marker there and waits until
    osquery reports it, which proves that the new configuration is active.
    """

    def __init__(self, conf_path: str, state_dir: str, agent=None, excludes: Sequence[str] = (),
                 health_root: Optional[str] = None, interval: int = 2, **kw):
        kw.pop("auto_insert_markers", None)
        super().__init__(conf_path, state_dir, agent=agent, **kw)
        self.excludes = tuple(excludes)
        self.health_root = health_root or os.path.join(state_dir, "health")
        self.interval = interval
        self.health_dir: Optional[str] = None
        if not os.path.exists(conf_path):
            with open(conf_path, "w", encoding="utf-8") as fh:
                fh.write("{}\n")

    def _compose(self, text, entries):
        cur = None
        try:
            cur = json.loads(text).get("file_paths", {}).get(HEALTH)
        except (ValueError, AttributeError):
            pass
        # change-aware: keep the current health directory unless the managed
        # roots change, so an unchanged plan renders byte-identically.
        probe = render(text, entries, None, self.excludes, self.interval)
        same = managed_paths(probe) == managed_paths(text)
        if same and cur:
            hd = cur[0][:-3] if cur[0].endswith("/%%") else cur[0]
        else:
            hd = os.path.join(self.health_root, uuid.uuid4().hex[:12])
            os.makedirs(hd, exist_ok=True)
        self.health_dir = hd
        out = render(text, entries, hd, self.excludes, self.interval)
        if self.fault == "invalid_xml":   # reuse the fault hook name: corrupt the candidate
            out = out[:-3]
        return out

    def _validate(self, text):
        validate(text)

    def _prepare_agent(self, text):
        """Tell the controller which health directory ``text`` monitors."""
        if hasattr(self.agent, "health_dir"):
            try:
                hp = json.loads(text).get("file_paths", {}).get(HEALTH) or []
            except (ValueError, AttributeError):
                hp = []
            self.agent.health_dir = hp[0].rsplit("/", 1)[0] if hp else None

    def static_entries(self, text) -> List[Entry]:
        # Paths in categories AutoFIM does not own are not used for
        # deduplication (osquery patterns are not prefix entries in general).
        return []
