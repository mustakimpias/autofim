"""AutoFIM v2 control loop.

Modes
  poll   : full bounded scan every ``interval`` seconds (v1-style discovery but
           change-aware, deduplicated and transactional).
  event  : OS notifications only (after one initial scan).
  hybrid : notifications + reconciliation scan every ``reconcile`` seconds.

Batching: pending changes are applied when the event stream has been quiet for
``debounce`` s, or when the oldest pending change is ``max_delay`` s old, but
never sooner than ``min_restart_interval`` s after the previous restart.

Ablation switches (experiments only): change_aware=False re-applies and
restarts every cycle (v1 behaviour); dedup=False emits one entry per requested
directory; bridge=False disables the coverage-gap bridge.
"""
from __future__ import annotations

import json
import os
import queue
import time
from typing import Dict, List, Optional, Tuple

from .bridge import Bridge
from .strict import strict_plan, Refused
from .confxml import Reconfigurator
from .discovery import EventSource, FsEvent, scan
from .paths import PathKey, from_key, is_ancestor_or_self, to_key
from .policy import Policy, Rule
from .roots import Entry, budgeted_cover, minimal_roots, subtree_weights


class Metrics:
    def __init__(self, path: Optional[str]):
        self.fh = open(path, "a", encoding="utf-8") if path else None

    def emit(self, **kw):
        if self.fh:
            kw.setdefault("t", time.time())
            self.fh.write(json.dumps(kw) + "\n")
            self.fh.flush()


class AutoFIM:
    def __init__(self, policy: Policy, reconf: Reconfigurator, mode: str = "hybrid",
                 interval: float = 60.0, debounce: float = 2.0, max_delay: float = 10.0,
                 min_restart_interval: float = 0.0, reconcile: float = 300.0,
                 change_aware: bool = True, dedup: bool = True, bridge: Optional[Bridge] = None,
                 metrics: Optional[Metrics] = None, drop_prob: float = 0.0, seed: int = 0,
                 policy_path: Optional[str] = None):
        self.p, self.rc, self.mode = policy, reconf, mode
        self.policy_path = policy_path
        self._policy_mtime = self._stat_policy()
        self.interval, self.debounce, self.max_delay = interval, debounce, max_delay
        self.min_restart, self.reconcile_every = min_restart_interval, reconcile
        self.change_aware, self.dedup = change_aware, dedup
        self.bridge = bridge
        self.m = metrics or Metrics(None)
        self.drop_prob, self.seed = drop_prob, seed
        self.requested: Dict[str, Rule] = {}
        self._req_version = 0
        self._idx: dict = {}
        self._sidx: dict = {}
        self.seen_at: Dict[str, float] = {}
        self.covered: Dict[str, float] = {}
        self.applied: List[Entry] = []
        self.dirty_since: Optional[float] = None
        self.last_event = 0.0
        self.last_restart = -1e18
        self.events: Optional[EventSource] = None
        self.n_restarts = 0
        self.n_commits = 0

    # -- policy reload ----------------------------------------------------
    def _stat_policy(self):
        if not self.policy_path:
            return None
        try:
            return os.path.getmtime(self.policy_path)
        except OSError:
            return None

    def _maybe_reload_policy(self) -> bool:
        """If the policy file changed on disk, reload it and drop any requested
        root that no longer matches (e.g. a project whose approval was revoked).
        Returns True if the policy changed. Scopes are assumed fixed."""
        if not self.policy_path:
            return False
        m = self._stat_policy()
        if m is None or m == self._policy_mtime:
            return False
        try:
            new = Policy.load(self.policy_path)
        except (OSError, ValueError) as exc:
            self.m.emit(ev="policy_reload_error", err=str(exc))
            return False
        self._policy_mtime = m
        self.p = new
        revoked = [d for d in list(self.requested) if self.p.classify(d) is None]
        for d in revoked:
            del self.requested[d]
            self.covered.pop(d, None)
            self.seen_at.pop(d, None)
        if revoked:
            self._req_version += 1
        # re-classify still-approved requests under the new attribute rules
        for d in list(self.requested):
            r = self.p.classify(d)
            if r is not None:
                self.requested[d] = r
        self.m.emit(ev="policy_reload", revoked=len(revoked), n_requested=len(self.requested))
        if self.dirty_since is None:
            self.dirty_since = time.time()
            self.last_event = self.dirty_since
        return True

    # -- policy evaluation ------------------------------------------------
    def _classify_into(self, dirs, now) -> bool:
        changed = False
        for d in dirs:
            r = self.p.classify(d)
            if r is None:
                continue
            if d not in self.requested:
                self.requested[d] = r
                self._req_version += 1
                self.seen_at.setdefault(d, now)
                self.m.emit(ev="seen", path=d, ts=now)
                if self.bridge:
                    self.bridge.add_pending(d)
                changed = True
        return changed

    def _ancestors(self):
        """Set of ancestor-or-self keys of requested directories (cached)."""
        if getattr(self, "_anc_n", None) != self._req_version:
            anc = set()
            for d in self.requested:
                k = to_key(d)
                for i in range(1, len(k) + 1):
                    anc.add(k[:i])
            self._anc, self._anc_n = anc, self._req_version
        return self._anc

    def _remove_under(self, path: str) -> bool:
        k = to_key(path)
        gone = [d for d in self.requested if is_ancestor_or_self(k, to_key(d))]
        for d in gone:
            del self.requested[d]
            self.m.emit(ev="gone", path=d)
        if gone:
            self._req_version += 1
        return bool(gone)

    def _plan(self, static) -> List[Entry]:
        req = [Entry(to_key(d), r.attrs) for d, r in self.requested.items()]
        if self.p.prohibited:
            if self.p.exclude:
                raise Refused("strict mode requires literal prohibited paths instead of globs")
            if self.policy_path and self._policy_mtime is None:
                raise Refused("missing policy generation")
            return strict_plan(req, static, [to_key(s) for s in self.p.scopes],
                               [to_key(x) for x in self.p.prohibited], self.p.budget,
                               [to_key(d) for d in scan(self.p)], self._policy_mtime, self._stat_policy())
        if not self.dedup:
            return sorted(set(req), key=lambda e: e.key)
        roots = minimal_roots(req, static)
        K = self.p.budget
        if K is not None and len(roots) > K:
            all_dirs = [to_key(d) for d in scan(self.p)]
            targets = [e.key for e in roots]
            S = subtree_weights(all_dirs, targets)
            res = budgeted_cover(targets, S, int(K), [to_key(s) for s in self.p.scopes])
            attrs = roots[0].attrs  # budget mode assumes one attribute class
            roots = [Entry(k, attrs) for k in res.roots]
            self.m.emit(ev="budget", k=K, cost=res.cost, n=len(roots))
        return roots

    @staticmethod
    def _cls(attrs):
        return tuple(kv for kv in attrs if kv[0] != "recursion_level")

    def _index(self, entries: List[Entry], static) -> None:
        """Hash index of active entries: key -> {class: recursion level}.
        Coverage of a directory is then an O(depth) ancestor walk instead of a
        scan over all entries (the first implementation was O(|R|*|C|))."""
        self._idx = {}
        for e in entries:
            levels = self._idx.setdefault(e.key, {})
            c = self._cls(e.attrs)
            levels[c] = max(levels.get(c, -1), e.recursion)
        self._sidx = {}
        for s_ in static:
            self._sidx.setdefault(s_.key, []).append(s_)

    def _is_covered(self, d: str) -> bool:
        """The deepest entry that contains ``d`` decides, as in Wazuh."""
        from .roots import _static_covers
        k = to_key(d)
        attrs = self.requested[d].attrs
        req = Entry(k, attrs)
        for i in range(len(k), 0, -1):
            anc = k[:i]
            managed, static = self._idx.get(anc), self._sidx.get(anc)
            if managed is None and static is None:
                continue
            if managed and len(k) - i <= managed.get(self._cls(attrs), -1):
                return True
            return any(_static_covers(s_, req) for s_ in static or ())
        return False

    # -- apply --------------------------------------------------------------
    def apply(self, force: bool = False) -> None:
        now = time.time()
        text = open(self.rc.conf, encoding="utf-8").read()
        static = self.rc.static_entries(text)
        try:
            if self.p.prohibited:
                import xml.etree.ElementTree as ET
                import re
                xml = ET.fromstring("<doc>" + re.sub(r"^\s*<\?xml[^>]*\?>", "", text) + "</doc>")
                for d in xml.iter("directories"):
                    if any(c in (d.text or "") for c in "*?[]"):
                        raise Refused("unresolved wildcard")
            plan = self._plan(static)
            if self.p.prohibited and self._stat_policy() != self._policy_mtime:
                raise Refused("policy changed during planning")
        except Refused as exc:
            self.m.emit(ev="plan_refused", reason=str(exc))
            self.dirty_since = None
            raise
        # requests already covered by the active configuration need no restart
        self._index(self.applied, static)
        for d in self.requested:
            if d not in self.covered and self._is_covered(d):
                self.covered[d] = now
                self.m.emit(ev="covered", path=d, seen=self.seen_at[d], ts=now, via="existing")
        entries = [(from_key(e.key), dict(e.attrs)) for e in plan]
        if self.bridge:
            self.bridge.restarting([from_key(e.key) for e in plan], now + 3600)
        t0 = time.time()
        if not self.change_aware or force:
            # v1 behaviour: rewrite and restart regardless
            res = self.rc.apply(entries)
            if not res.changed and self.rc.agent is not None:
                self.rc.agent.restart_and_verify()
                res.restarted = True
        else:
            res = self.rc.apply(entries)
        t1 = time.time()
        if self.bridge:
            self.bridge.restarting([from_key(e.key) for e in plan], t1)
        if res.changed:
            self.n_commits += 1
        if res.restarted:
            self.n_restarts += 1
            self.last_restart = t1
        self.m.emit(ev="apply", changed=res.changed, restarted=res.restarted,
                    rolled_back=res.rolled_back, n_entries=len(entries),
                    n_requested=len(self.requested), dur=t1 - t0, msg=res.message)
        if res.rolled_back:
            return
        self.applied = plan
        self._index(plan, static)
        for d in self.requested:
            if d not in self.covered and self._is_covered(d):
                self.covered[d] = t1
                self.m.emit(ev="covered", path=d, seen=self.seen_at[d], ts=t1, via="reconfig")
        if self.bridge:
            self.bridge.confirm(t0)
        self.dirty_since = None

    # -- event handling ----------------------------------------------------
    def _handle(self, ev: FsEvent) -> None:
        now = ev.ts
        if self.bridge and not ev.is_dir and not (
            self.p.prohibited and any(self.p.excluded(path) for path in (ev.path, ev.dest) if path)
        ):
            self.bridge.observe(ev.kind, ev.path, ev.dest, ev.ts)
        changed = False
        if not ev.is_dir:
            # Windows (ReadDirectoryChangesW) cannot type a deleted or
            # renamed-away object, so watchdog reports a deleted directory as a
            # file event.  Treat such events as possible directory removals when
            # they hit a requested directory or one of its ancestors.
            if ev.kind in ("deleted", "moved") and to_key(ev.path) in self._ancestors():
                changed = self._remove_under(ev.path)
                if ev.kind == "moved" and ev.dest and os.path.isdir(ev.dest):
                    ev = FsEvent("moved", True, ev.path, ev.dest, ev.ts)
                else:
                    if changed:
                        self.last_event = time.time()
                        if self.dirty_since is None:
                            self.dirty_since = self.last_event
                    return
            else:
                return
        if ev.kind in ("deleted", "moved"):
            changed |= self._remove_under(ev.path)
        target = ev.dest if ev.kind == "moved" else (ev.path if ev.kind == "created" else None)
        if target and os.path.isdir(target):
            sub = Policy(scopes=[target], rules=self.p.rules, exclude=self.p.exclude,
                         max_depth=self.p.max_depth, one_filesystem=self.p.one_filesystem)
            if self._within_scope(target):
                changed |= self._classify_into(scan(sub), time.time())
        if changed:
            self.last_event = time.time()
            if self.dirty_since is None:
                self.dirty_since = self.last_event

    def _within_scope(self, path: str) -> bool:
        k = to_key(path)
        for s in self.p.scopes:
            sk = to_key(s)
            if is_ancestor_or_self(sk, k) and len(k) - len(sk) <= self.p.max_depth:
                return True
        return False

    def reconcile(self) -> None:
        now = time.time()
        dirs = scan(self.p)
        present = set(dirs)
        changed = self._classify_into(dirs, now)
        for d in [d for d in self.requested if d not in present]:
            del self.requested[d]
            self._req_version += 1
            changed = True
        if changed and self.dirty_since is None:
            self.dirty_since = now
            self.last_event = now
        self.m.emit(ev="reconcile", n_dirs=len(dirs), n_requested=len(self.requested),
                    dur=time.time() - now)

    def _due(self, now: float) -> bool:
        if self.dirty_since is None:
            return False
        if now - self.last_restart < self.min_restart:
            return False
        return (now - self.last_event >= self.debounce) or (now - self.dirty_since >= self.max_delay)

    # -- main loop ---------------------------------------------------------
    def run(self, duration: Optional[float] = None, stop_file: Optional[str] = None) -> None:
        self.rc.recover()
        t_end = None if duration is None else time.time() + duration
        if self.mode in ("event", "hybrid"):
            self.events = EventSource(self.p.scopes, self.drop_prob, self.seed)
            self.events.start()
        self.reconcile()
        self.apply(force=not self.change_aware)
        next_scan = time.time() + (self.interval if self.mode == "poll" else self.reconcile_every)
        try:
            while True:
                now = time.time()
                if t_end and now >= t_end:
                    break
                if stop_file and os.path.exists(stop_file):
                    break
                self._maybe_reload_policy()
                if self.mode == "poll":
                    if now >= next_scan:
                        self.reconcile()
                        if self.dirty_since is not None or not self.change_aware:
                            if now - self.last_restart >= self.min_restart:
                                self.apply(force=not self.change_aware)
                        next_scan = now + self.interval
                    time.sleep(min(0.05, max(0.0, next_scan - time.time())))
                    continue
                try:
                    ev = self.events.q.get(timeout=0.05)
                    self._handle(ev)
                    while True:
                        try:
                            self._handle(self.events.q.get_nowait())
                        except queue.Empty:
                            break
                except queue.Empty:
                    pass
                now = time.time()
                if self.mode == "hybrid" and now >= next_scan:
                    self.reconcile()
                    next_scan = now + self.reconcile_every
                if self._due(now):
                    self.apply()
        finally:
            if self.events:
                self.events.stop()
                self.m.emit(ev="dropped", n=self.events.dropped)
            self.m.emit(ev="end", restarts=self.n_restarts, commits=self.n_commits,
                        bridged=self.bridge.count if self.bridge else 0)
