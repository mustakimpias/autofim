"""Marker-delimited ossec.conf editing with transactional semantics.

Guarantees (each is exercised by tests/ and experiments/robustness):
  * change-aware: no write and no agent restart when the rendered block is
    byte-identical to the current managed block;
  * fail-closed on malformed markers (missing START/END, duplicates, wrong
    order, markers outside <syscheck>) unless explicit marker insertion is enabled;
  * XML escaping of every path and attribute value; the candidate file is
    parsed before it is installed;
  * exclusive inter-process lock, timestamped + hashed backup, temp file in the
    same directory, fsync, permission/ownership preservation, atomic os.replace;
  * a write-ahead journal so that an interrupted update is detected and rolled
    back on the next start; rollback when the agent fails its health check.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .paths import to_key
from .roots import Entry

START = "<!-- AUTOFIM_START -->"
END = "<!-- AUTOFIM_END -->"


class ConfigError(Exception):
    pass


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def xml_escape(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;").replace("'", "&apos;"))


_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def render_block(entries: Sequence[Tuple[str, dict]], indent: str = "    ") -> str:
    """Render the managed block (markers included).  Paths that contain
    characters that cannot be represented in XML 1.0 are rejected."""
    lines = [indent + START]
    for path, attrs in entries:
        if _CTRL.search(path):
            raise ConfigError(f"path contains XML-illegal control character: {path!r}")
        a = " ".join(f'{k}="{xml_escape(str(v))}"' for k, v in sorted(attrs.items()))
        lines.append(f"{indent}<directories {a}>{xml_escape(path)}</directories>")
    lines.append(indent + END)
    return "\n".join(lines)


@dataclass
class MarkerSpan:
    start: int  # offset of START marker
    end: int    # offset just after END marker


def find_markers(text: str) -> Optional[MarkerSpan]:
    ns, ne = text.count(START), text.count(END)
    if ns == 0 and ne == 0:
        return None
    if ns != 1 or ne != 1:
        raise ConfigError(f"malformed markers: {ns} START, {ne} END")
    s, e = text.index(START), text.index(END)
    if e < s:
        raise ConfigError("END marker precedes START marker")
    # markers must lie inside a <syscheck> element
    open_before = text.rfind("<syscheck>", 0, s)
    close_before = text.rfind("</syscheck>", 0, s)
    close_after = text.find("</syscheck>", e)
    if open_before == -1 or close_before > open_before or close_after == -1:
        raise ConfigError("markers are not inside a <syscheck> block")
    # line start of START marker so indentation is replaced too
    ls = text.rfind("\n", 0, s) + 1
    if text[ls:s].strip() == "":
        s = ls
    return MarkerSpan(s, e + len(END))


def insert_markers(text: str) -> str:
    """Insert an empty managed block before the first </syscheck>."""
    i = text.find("</syscheck>")
    if i == -1:
        raise ConfigError("no <syscheck> block found")
    ls = text.rfind("\n", 0, i) + 1
    return text[:ls] + render_block([]) + "\n" + text[ls:]


def current_block(text: str) -> Optional[str]:
    span = find_markers(text)
    return None if span is None else text[span.start:span.end]


def validate(text: str) -> None:
    """Well-formedness check of the whole file plus structural checks on every
    <directories> element.  ossec.conf may contain several top-level
    <ossec_config> elements, so the text is wrapped before parsing."""
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring("<autofim_wrap>" + body + "</autofim_wrap>")
    except ET.ParseError as exc:
        raise ConfigError(f"XML parse error: {exc}") from None
    for d in root.iter("directories"):
        if not (d.text or "").strip():
            raise ConfigError("empty <directories> element")
        rl = d.get("recursion_level")
        if rl is not None and not (rl.isdigit() and 0 <= int(rl) <= 320):
            raise ConfigError(f"recursion_level out of range: {rl}")
        for k in ("realtime", "whodata", "report_changes"):
            if d.get(k) not in (None, "yes", "no"):
                raise ConfigError(f"{k} must be yes/no")


def static_entries(text: str) -> List[Entry]:
    """<directories> entries outside the managed block (administrator owned)."""
    span = find_markers(text)
    outside = text if span is None else text[: span.start] + text[span.end:]
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", outside)
    root = ET.fromstring("<autofim_wrap>" + body + "</autofim_wrap>")
    out = []
    for sc in root.iter("syscheck"):
        for d in sc.iter("directories"):
            attrs = dict(d.attrib)
            for p in (d.text or "").split(","):
                p = p.strip()
                if p and not any(ch in p for ch in "*?"):
                    out.append(Entry(to_key(p), tuple(sorted(attrs.items()))))
    return out


# ---------------------------------------------------------------------------
# Locking
# ---------------------------------------------------------------------------

@contextmanager
def file_lock(path: str, timeout: float = 30.0):
    fh = open(path, "a+b")
    t0 = time.monotonic()
    try:
        if os.name == "nt":
            import msvcrt
            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() - t0 > timeout:
                        raise ConfigError("could not acquire lock")
                    time.sleep(0.05)
        else:
            import fcntl
            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() - t0 > timeout:
                        raise ConfigError("could not acquire lock")
                    time.sleep(0.05)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


# ---------------------------------------------------------------------------
# Transaction
# ---------------------------------------------------------------------------

@dataclass
class ApplyResult:
    changed: bool
    restarted: bool
    rolled_back: bool
    old_hash: str
    new_hash: str
    message: str


class Reconfigurator:
    def __init__(self, conf_path: str, state_dir: str, agent=None,
                 auto_insert_markers: bool = False, keep_backups: int = 20,
                 audit: Optional[Callable[[dict], None]] = None,
                 fault: Optional[str] = None):
        self.conf = conf_path
        self.state = state_dir
        self.agent = agent
        self.auto_insert = auto_insert_markers
        self.keep = keep_backups
        self.audit = audit or (lambda ev: None)
        self.fault = fault  # test hook: "crash_after_backup", "crash_after_tmp", "invalid_xml"
        os.makedirs(os.path.join(state_dir, "backups"), exist_ok=True)
        self.lock_path = os.path.join(state_dir, "autofim.lock")
        self.journal = os.path.join(state_dir, "journal.json")

    # -- helpers ---------------------------------------------------------
    def _read(self) -> bytes:
        with open(self.conf, "rb") as fh:
            return fh.read()

    # -- backend hooks (overridden by osq.OsqueryReconfigurator) ------------
    def _compose(self, text: str, entries: Sequence[Tuple[str, dict]]) -> str:
        """Return the full candidate file text for ``entries``."""
        if find_markers(text) is None:
            if not self.auto_insert:
                raise ConfigError("AutoFIM markers not found and auto_insert_markers is disabled")
            text = insert_markers(text)
        span = find_markers(text)
        block = render_block(entries)
        if self.fault == "invalid_xml":
            block = block.replace("</directories>", "<directories>", 1)
        return text[: span.start] + block + text[span.end:]

    def _validate(self, text: str) -> None:
        validate(text)

    def _prepare_agent(self, new_text: str) -> None:
        # readiness marker depends on whether any real-time root exists
        self.agent.expect_realtime = bool(re.search(r'realtime="yes"', new_text))

    def static_entries(self, text: str) -> List[Entry]:
        return static_entries(text)

    @property
    def _base(self) -> str:
        return os.path.basename(self.conf)

    def _backup(self, data: bytes) -> str:
        h = sha256_bytes(data)
        name = time.strftime(self._base + ".%Y%m%dT%H%M%S") + f".{h[:12]}.bak"
        dst = os.path.join(self.state, "backups", name)
        with open(dst, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        baks = sorted(os.listdir(os.path.join(self.state, "backups")))
        for old in baks[: max(0, len(baks) - self.keep)]:
            try:
                os.remove(os.path.join(self.state, "backups", old))
            except OSError:
                pass
        return dst

    def _atomic_write(self, data: bytes) -> None:
        d = os.path.dirname(os.path.abspath(self.conf))
        st = os.stat(self.conf)
        fd, tmp = tempfile.mkstemp(prefix="." + self._base + ".autofim.", dir=d)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, stat.S_IMODE(st.st_mode))
            if hasattr(os, "chown") and os.name != "nt":
                try:
                    os.chown(tmp, st.st_uid, st.st_gid)
                except PermissionError:
                    pass
            if self.fault == "crash_after_tmp":
                raise SystemExit("injected crash after temp write")
            os.replace(tmp, self.conf)
            tmp = None
            if os.name != "nt":
                dfd = os.open(d, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
        finally:
            if tmp and os.path.exists(tmp):
                os.remove(tmp)

    def _journal(self, rec: Optional[dict]) -> None:
        if rec is None:
            if os.path.exists(self.journal):
                os.remove(self.journal)
            return
        tmp = self.journal + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.journal)

    # -- public ----------------------------------------------------------
    def recover(self) -> Optional[str]:
        """Called at start-up: finish or roll back an interrupted transaction."""
        if not os.path.exists(self.journal):
            return None
        with file_lock(self.lock_path):
            with open(self.journal, encoding="utf-8") as fh:
                rec = json.load(fh)
            cur = sha256_bytes(self._read())
            if cur == rec["new_hash"] and rec.get("phase") == "verified":
                self._journal(None)
                return "clean"
            if cur != rec["old_hash"]:
                with open(rec["backup"], "rb") as fh:
                    self._atomic_write(fh.read())
                self.audit({"event": "recover_rollback", "journal": rec})
                outcome = "rolled_back"
            else:
                outcome = "no_change_needed"
            self._journal(None)
            for leftover in os.listdir(os.path.dirname(os.path.abspath(self.conf))):
                if leftover.startswith("." + self._base + ".autofim."):
                    try:
                        os.remove(os.path.join(os.path.dirname(os.path.abspath(self.conf)), leftover))
                    except OSError:
                        pass
            return outcome

    def apply(self, entries: Sequence[Tuple[str, dict]]) -> ApplyResult:
        with file_lock(self.lock_path):
            old = self._read()
            old_hash = sha256_bytes(old)
            text = old.decode("utf-8")
            new_text = self._compose(text, entries)
            if new_text.encode("utf-8") == old:
                return ApplyResult(False, False, False, old_hash, old_hash, "unchanged")
            self._validate(new_text)  # raises ConfigError -> nothing written
            new = new_text.encode("utf-8")
            new_hash = sha256_bytes(new)
            bak = self._backup(old)
            self._journal({"phase": "prepared", "old_hash": old_hash,
                           "new_hash": new_hash, "backup": bak, "ts": time.time()})
            if self.fault == "crash_after_backup":
                raise SystemExit("injected crash after backup")
            self._atomic_write(new)
            self._journal({"phase": "committed", "old_hash": old_hash,
                           "new_hash": new_hash, "backup": bak, "ts": time.time()})
            self.audit({"event": "commit", "old": old_hash, "new": new_hash,
                        "n_entries": len(entries), "backup": bak})
            restarted, rolled = False, False
            msg = "committed"
            if self.agent is not None:
                restarted = True
                self._prepare_agent(new_text)
                ok = self.agent.restart_and_verify()
                if not ok:
                    self._atomic_write(old)
                    self._prepare_agent(old.decode("utf-8"))
                    self.agent.restart_and_verify()
                    rolled = True
                    msg = "agent failed health check; rolled back"
                    self.audit({"event": "rollback", "restored": old_hash})
                    self._journal(None)
                    return ApplyResult(True, True, True, old_hash, old_hash, msg)
            self._journal({"phase": "verified", "old_hash": old_hash,
                           "new_hash": new_hash, "backup": bak, "ts": time.time()})
            self._journal(None)
            return ApplyResult(True, restarted, rolled, old_hash, new_hash, msg)
