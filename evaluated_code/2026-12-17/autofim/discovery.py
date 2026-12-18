"""Directory discovery: bounded scans and OS change notifications.

Scan: iterative os.scandir walk, no symlink following, optional single
file-system restriction (st_dev), depth bound and exclude pruning.
Events: watchdog (inotify on Linux, ReadDirectoryChangesW on Windows).  Event
streams can overflow or race with recursive watch registration, so the daemon
always pairs them with periodic reconciliation scans (hybrid mode).
"""
from __future__ import annotations

import os
import queue
import random
import threading
import time
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional

from .policy import Policy


def scan(policy: Policy) -> List[str]:
    out: List[str] = []
    for scope in policy.scopes:
        if not os.path.isdir(scope):
            continue
        try:
            dev0 = os.stat(scope).st_dev
        except OSError:
            continue
        stack = [(scope, 0)]
        while stack:
            path, depth = stack.pop()
            out.append(path)
            if depth >= policy.max_depth:
                continue
            try:
                it = os.scandir(path)
            except OSError:
                continue  # vanished or permission denied
            with it:
                for de in it:
                    try:
                        if not de.is_dir(follow_symlinks=False):
                            continue
                        if policy.one_filesystem and os.name != "nt":
                            if de.stat(follow_symlinks=False).st_dev != dev0:
                                continue
                    except OSError:
                        continue
                    if policy.excluded(de.path):
                        continue
                    stack.append((de.path, depth + 1))
    return out


@dataclass
class FsEvent:
    kind: str          # created | deleted | moved | modified
    is_dir: bool
    path: str
    dest: Optional[str]
    ts: float


class EventSource:
    """Wraps a watchdog Observer; pushes FsEvent objects into a queue.

    ``drop_prob`` is a fault-injection knob used only by the ablation
    experiment to emulate notification loss (e.g. inotify IN_Q_OVERFLOW or a
    ReadDirectoryChangesW buffer overflow)."""

    def __init__(self, scopes: Iterable[str], drop_prob: float = 0.0, seed: int = 0):
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        self.q: "queue.Queue[FsEvent]" = queue.Queue()
        self.drop_prob = drop_prob
        self.rng = random.Random(seed)
        self.dropped = 0
        src = self

        class H(FileSystemEventHandler):
            def on_any_event(self, ev):
                if ev.event_type not in ("created", "deleted", "moved", "modified"):
                    return
                if src.drop_prob and src.rng.random() < src.drop_prob:
                    src.dropped += 1
                    return
                src.q.put(FsEvent(ev.event_type, ev.is_directory, ev.src_path,
                                  getattr(ev, "dest_path", None) or None, time.time()))

        self.observer = Observer()
        for s in scopes:
            if os.path.isdir(s):
                self.observer.schedule(H(), s, recursive=True)

    def start(self):
        self.observer.start()

    def stop(self):
        self.observer.stop()
        self.observer.join(timeout=5)
