"""Monitoring-root selection.

1. ``minimal_roots``: given the set R of directories the policy requests to be
   monitored (each with a recursion level), return the smallest set of
   <directories> entries that covers R, skipping entries already covered by the
   administrator's static configuration.  As in Wazuh, the deepest entry that
   contains a path decides its attributes.  O(n log n) (sort) + O(n·L) sweep, L =
   path length.  Optimal when every recursion level is >= the depth span of R
   (Wazuh default recursion_level is 256).

2. ``budgeted_cover``: when the minimal root set exceeds a budget K (e.g. the
   Windows agent's syscheck.max_fd_win_rt = 256 real-time directories, or the
   Linux who-data limit syscheck.max_audit_entries = 256), choose at most K
   directories whose recursive subtrees cover all requested subtrees while
   minimising *over-coverage* (non-requested directories that end up monitored,
   a proxy for extra inotify watches / handles and alert noise).  Exact tree DP on
   the compressed Steiner tree of the targets, O(m·K) min-plus merges for m
   targets; a greedy merge heuristic is provided as a baseline.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import bisect
import math

from .paths import PathKey, is_ancestor_or_self

INF = math.inf


@dataclass(frozen=True)
class Entry:
    key: PathKey
    attrs: Tuple[Tuple[str, str], ...]  # sorted (name, value) pairs

    @property
    def recursion(self) -> int:
        return int(dict(self.attrs).get("recursion_level", 256))

    def mode_attrs(self) -> Dict[str, str]:
        d = dict(self.attrs)
        d.pop("recursion_level", None)
        return d


def _static_covers(static: Entry, req: Entry) -> bool:
    if not is_ancestor_or_self(static.key, req.key):
        return False
    if len(req.key) - len(static.key) > static.recursion:
        return False
    # Wazuh applies the most specific <directories> entry to a path, so a
    # static entry only makes a request redundant if it provides every
    # attribute the request asks for with the same value.
    s = static.mode_attrs()
    for k, v in req.mode_attrs().items():
        if s.get(k, "no" if k in ("realtime", "whodata", "report_changes") else None) != v:
            return False
    return True


def _governs(entry: Entry, req: Entry) -> bool:
    """True if the managed ``entry``, when it decides for ``req``'s path, gives it
    the attributes it asks for within its recursion level."""
    return (entry.mode_attrs() == req.mode_attrs()
            and len(req.key) - len(entry.key) <= entry.recursion)


def minimal_roots(requested: Iterable[Entry], static: Sequence[Entry] = ()) -> List[Entry]:
    """Smallest set of entries that gives every request its attributes.

    Wazuh applies only the deepest <directories> entry that contains a path
    (fim_configuration_directory).  Requests are therefore visited parents first,
    and a request is dropped only if the deepest entry above it, managed or static,
    already satisfies it.  An entry with other attributes in between does not.
    """
    reqs = sorted(set(requested), key=lambda e: (e.key, -e.recursion))
    items = sorted([(s.key, 0, i) for i, s in enumerate(static)]
                   + [(e.key, 1, i) for i, e in enumerate(reqs)])
    out: List[Entry] = []
    stack: List[Tuple[PathKey, List[Entry], List[Entry]]] = []  # (key, static, managed)
    for key, is_req, i in items:
        while stack and not is_ancestor_or_self(stack[-1][0], key):
            stack.pop()
        if is_req:
            e = reqs[i]
            if stack and (any(_static_covers(s, e) for s in stack[-1][1])
                          or any(_governs(m, e) for m in stack[-1][2])):
                continue
            out.append(e)
        if not stack or stack[-1][0] != key:
            stack.append((key, [], []))
        stack[-1][1 + is_req].append(reqs[i] if is_req else static[i])
    return out


# ---------------------------------------------------------------------------
# Budgeted cover
# ---------------------------------------------------------------------------

def subtree_weights(all_dirs: Iterable[PathKey], targets: Sequence[PathKey],
                    weight=None) -> Dict[PathKey, float]:
    """For every directory v return S(v): summed weight of directories in the
    subtree of v that are *not* inside a target subtree (over-coverage cost)."""
    tset = sorted(set(targets))
    dirs = sorted(set(all_dirs) | set(tset))
    S: Dict[PathKey, float] = {}
    # mark covered: v covered if some target is ancestor-or-self of v
    covered = {}
    stack: List[PathKey] = []
    tlookup = set(tset)
    for v in dirs:
        while stack and not is_ancestor_or_self(stack[-1], v):
            stack.pop()
        if v in tlookup:
            stack.append(v)
        covered[v] = bool(stack)
    # accumulate bottom-up: process in reverse sorted order; parent = key[:-1]
    for v in reversed(dirs):
        w = 0.0 if covered[v] else (weight(v) if weight else 1.0)
        S[v] = S.get(v, 0.0) + w
        p = v[:-1]
        if p:
            S[p] = S.get(p, 0.0) + S[v]
    return S




@dataclass
class CoverResult:
    roots: List[PathKey]
    cost: float
    feasible: bool


def _steiner(targets: Sequence[PathKey], scopes: Sequence[PathKey] = ()) -> Tuple[Dict[PathKey, List[PathKey]], List[PathKey]]:
    """Compressed (virtual) tree over targets: nodes = targets plus branching
    ancestors (LCAs of lexicographically consecutive targets) that lie inside
    a discovery scope.  Returns (children map, top-level nodes)."""
    targets = sorted(set(targets))
    # drop targets nested under other targets (they are already covered)
    anti: List[PathKey] = []
    for t in targets:
        if anti and is_ancestor_or_self(anti[-1], t):
            continue
        anti.append(t)
    # branching nodes = LCAs of consecutive targets in sorted order
    nodes = set(anti)
    for a, b in zip(anti, anti[1:]):
        i = 0
        while i < min(len(a), len(b)) and a[i] == b[i]:
            i += 1
        lca = a[:i]
        if i > 0 and (not scopes or any(is_ancestor_or_self(sc, lca) for sc in scopes)):
            nodes.add(lca)
    order = sorted(nodes)
    children: Dict[PathKey, List[PathKey]] = {v: [] for v in order}
    tops: List[PathKey] = []
    stack: List[PathKey] = []
    for v in order:
        while stack and not is_ancestor_or_self(stack[-1], v):
            stack.pop()
        if stack:
            children[stack[-1]].append(v)
        else:
            tops.append(v)
        stack.append(v)
    return children, tops


def _minplus(a: List[float], b: List[float], K: int) -> Tuple[List[float], List[int]]:
    """Truncated (min,+) convolution of two "at most k roots" cost arrays.

    Arrays are size-bounded: an array of length L+1 stands for a subtree with
    L targets, and entries beyond its end equal the last entry (more roots than
    targets never help).  Bounding lengths by min(K, #targets) gives the
    classical O(m*K) total for tree knapsack merges.
    c[k] = min_i a[i] + b[k-i]; arg[k] = i (roots given to a), -2 = use k-1.
    """
    n = min(len(a) + len(b) - 2, K) + 1
    c = [INF] * n
    arg = [-1] * n
    for i, ai in enumerate(a):
        if ai == INF or i >= n:
            continue
        for j in range(0, min(len(b), n - i)):
            v = ai + b[j]
            if v < c[i + j]:
                c[i + j] = v
                arg[i + j] = i
    for k in range(1, n):
        if c[k - 1] <= c[k]:
            c[k] = c[k - 1]
            arg[k] = -2
    return c, arg


def _blocked_fn(prohibited: Sequence[PathKey]):
    """v is blocked iff some prohibited directory lies in v's subtree (a root at v
    would expose it)."""
    P = sorted(set(prohibited))

    def blocked(v: PathKey) -> bool:
        i = bisect.bisect_left(P, v)
        return i < len(P) and is_ancestor_or_self(v, P[i])
    return blocked


def min_feasible_roots(targets: Sequence[PathKey], prohibited: Sequence[PathKey] = (),
                       scopes: Sequence[PathKey] = ()) -> Tuple[int, List[PathKey]]:
    """Feasibility certificate under hard prohibitions.

    For every target take its highest unblocked ancestor-or-self in the virtual tree.
    These nodes are pairwise disjoint and every feasible cover needs one root per node
    (a root covering targets under two of them would be an ancestor of a blocked node),
    so their number m is the least feasible budget and the nodes themselves achieve it.
    Returns (m, nodes); m = -1 if some target is itself blocked."""
    if not targets:
        return 0, []
    blocked = _blocked_fn(prohibited)
    children, tops = _steiner(targets, scopes)
    tset = set(targets)
    cert: List[PathKey] = []

    def walk(v: PathKey) -> bool:
        if not blocked(v):
            cert.append(v)
            return True
        if v in tset:
            return False
        return all(walk(c) for c in children[v])

    if not all(walk(t) for t in tops):
        return -1, []
    return len(cert), sorted(cert)


def budgeted_cover(targets: Sequence[PathKey], S: Dict[PathKey, float], K: int,
                   scopes: Sequence[PathKey] = (),
                   prohibited: Sequence[PathKey] = ()) -> CoverResult:
    """Exact minimum over-coverage cover of ``targets`` using at most K roots
    chosen inside ``scopes`` (tree DP on the virtual tree, O(m*K) merges).
    Roots whose subtree contains a ``prohibited`` directory are never chosen; if no
    such cover fits in K roots the result is infeasible (see min_feasible_roots)."""
    if not targets:
        return CoverResult([], 0.0, True)
    blocked = _blocked_fn(prohibited)
    children, tops = _steiner(targets, scopes)
    tset = set(targets)
    f: Dict[PathKey, List[float]] = {}
    trace: Dict[PathKey, Tuple[List[float], list]] = {}
    for v in sorted(children, reverse=True):  # descendants before ancestors
        if v in tset:
            f[v] = [INF, INF if blocked(v) else 0.0]
            trace[v] = ([], [])
            continue
        acc = [0.0]
        stages = []
        for c in children[v]:
            acc, arg = _minplus(acc, f[c], K)
            stages.append((c, arg))
        take = INF if blocked(v) else S.get(v, 0.0)
        fv = list(acc)
        if len(fv) < 2:
            fv.append(fv[0])
        fv[1] = min(fv[1], take)
        for k in range(2, len(fv)):
            fv[k] = min(fv[k], fv[k - 1])
        f[v] = fv
        trace[v] = (acc, stages)

    acc = [0.0]
    stages = []
    for t in tops:
        acc, arg = _minplus(acc, f[t], K)
        stages.append((t, arg))
    kK = min(K, len(acc) - 1)
    if acc[kK] == INF:
        return CoverResult([], INF, False)

    roots: List[PathKey] = []

    def at(arr, k):
        return arr[min(k, len(arr) - 1)] if arr else INF

    def best_k(arr: List[float], k: int) -> int:
        k = min(k, len(arr) - 1)
        while k > 0 and arr[k - 1] <= arr[k]:
            k -= 1
        return k

    def unwind(stage_list, k):
        alloc = []
        for c, arg in reversed(stage_list):
            k = min(k, len(arg) - 1)
            while k > 0 and arg[k] == -2:
                k -= 1
            i = arg[k] if arg[k] >= 0 else 0
            alloc.append((c, k - i))
            k = i
        return alloc

    def solve(v: PathKey, k: int):
        k = best_k(f[v], k)
        if v in tset:
            roots.append(v)
            return
        acc_v, stg = trace[v]
        if k >= 1 and not blocked(v) and S.get(v, 0.0) <= at(acc_v, k):
            roots.append(v)
            return
        for c, kc in unwind(stg, k):
            solve(c, kc)

    for c, kc in unwind(stages, best_k(acc, K)):
        solve(c, kc)
    return CoverResult(sorted(roots), acc[kK], True)


def greedy_cover(targets: Sequence[PathKey], S: Dict[PathKey, float], K: int,
                 scopes: Sequence[PathKey] = ()) -> CoverResult:
    """Baseline heuristic: repeatedly replace all current roots below some
    branching node v by v itself, choosing the merge with the smallest cost
    increase per root saved, until at most K roots remain."""
    children, _ = _steiner(targets, scopes)
    roots = {t: 0.0 for t in children if not children[t]}
    branching = [v for v in children if children[v]]
    while len(roots) > K:
        best = None
        for v in branching:
            under = [r for r in roots if is_ancestor_or_self(v, r)]
            saved = len(under) - 1
            if saved <= 0:
                continue
            delta = S.get(v, 0.0) - sum(roots[r] for r in under)
            score = delta / saved
            if best is None or score < best[0]:
                best = (score, v, under)
        if best is None:
            return CoverResult(sorted(roots), INF, False)
        _, v, under = best
        for r in under:
            del roots[r]
        roots[v] = S.get(v, 0.0)
    return CoverResult(sorted(roots), sum(roots.values()), True)
