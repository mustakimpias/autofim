import itertools
import os
import random
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from autofim.agent import MockAgent
from autofim.confxml import (END, START, ConfigError, Reconfigurator, render_block,
                             static_entries, validate)
from autofim.paths import from_key, is_ancestor_or_self, to_key
from autofim.policy import Policy, glob_match
from autofim.roots import (Entry, budgeted_cover, greedy_cover, min_feasible_roots,
                           minimal_roots, subtree_weights)

CONF = """<ossec_config>
  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
    <directories realtime="yes">/etc</directories>
    <!-- AUTOFIM_START -->
    <!-- AUTOFIM_END -->
  </syscheck>
</ossec_config>
"""

RT = (("realtime", "yes"),)


# ---------------------------------------------------------------- globbing
@pytest.mark.parametrize("pat,path,ok", [
    ("/home/*/.ssh", "/home/alice/.ssh", True),
    ("/home/*/.ssh", "/home/alice/x/.ssh", False),
    ("/var/www/*/config/**", "/var/www/s1/config", True),
    ("/var/www/*/config/**", "/var/www/s1/config/a/b", True),
    ("**/node_modules", "/srv/app/node_modules", True),
    ("/srv/**/bin", "/srv/bin", True),
    ("/srv/**/bin", "/srv/a/b/bin", True),
    ("C:/Users/*/Documents", "C:\\Users\\bob\\Documents", True),
    ("C:/Users/*/Documents", "c:\\users\\BOB\\documents", True),
])
def test_glob(pat, path, ok):
    assert glob_match(pat, path) is ok


def test_policy_exclude_subtree():
    p = Policy.from_dict({"scopes": ["/srv"], "rules": [{"include": "/srv/**"}],
                          "exclude": ["**/node_modules"]})
    assert p.classify("/srv/app") is not None
    assert p.classify("/srv/app/node_modules") is None
    assert p.classify("/srv/app/node_modules/x/y") is None


# ---------------------------------------------------------- minimal roots
def _brute_min(req, static=()):
    """Smallest subset of requested entries covering all of them (r=inf)."""
    keys = sorted({e.key for e in req})
    need = [k for k in keys if not any(is_ancestor_or_self(s.key, k) and dict(s.attrs).get("realtime") == "yes" for s in static)]
    for size in range(0, len(need) + 1):
        for comb in itertools.combinations(need, size):
            if all(any(is_ancestor_or_self(c, k) for c in comb) for k in need):
                return set(comb)


def _rand_tree(rng, n, branch=3, depth=5):
    nodes = [("/", "r")]
    for _ in range(n):
        parent = rng.choice(nodes)
        if len(parent) < depth + 2:
            nodes.append(parent + (f"d{rng.randrange(branch)}",))
    return sorted(set(nodes))


def test_minimal_roots_matches_bruteforce():
    rng = random.Random(7)
    for trial in range(200):
        tree = _rand_tree(rng, 25)
        req = [Entry(k, RT) for k in rng.sample(tree, min(len(tree), 8))]
        static = [Entry(k, RT) for k in rng.sample(tree, 1)] if trial % 3 == 0 else []
        got = {e.key for e in minimal_roots(req, static)}
        assert got == _brute_min(req, static)
        # coverage invariant
        for e in req:
            assert any(is_ancestor_or_self(g, e.key) for g in got) or any(
                is_ancestor_or_self(s.key, e.key) for s in static)


def test_minimal_roots_attribute_classes_kept_separate():
    a = Entry(to_key("/srv/a"), RT)
    b = Entry(to_key("/srv/a/keys"), (("realtime", "yes"), ("report_changes", "yes")))
    out = minimal_roots([a, b])
    assert len(out) == 2  # different attributes -> nested entry still needed


def test_minimal_roots_recursion_limit():
    a = Entry(to_key("/a"), (("realtime", "yes"), ("recursion_level", "1")))
    b = Entry(to_key("/a/b/c"), (("realtime", "yes"), ("recursion_level", "1")))
    assert len(minimal_roots([a, b])) == 2


def test_static_entry_without_realtime_does_not_cover():
    st = [Entry(to_key("/home"), ())]  # scheduled-only static entry
    req = [Entry(to_key("/home/u/.ssh"), RT)]
    assert len(minimal_roots(req, st)) == 1


RC = (("realtime", "yes"), ("report_changes", "yes"))


def _satisfied(e, managed, static):
    """Wazuh 4.14.1 semantics: the longest matching entry decides alone.  A static
    entry may provide more attributes than requested; a managed one must be equal."""
    above = [(len(x.key), x.attrs == e.attrs if own else set(e.attrs) <= set(x.attrs))
             for own, entries in ((True, managed), (False, static)) for x in entries
             if is_ancestor_or_self(x.key, e.key)]
    return bool(above) and any(ok for n, ok in above if n == max(above)[0])


def test_minimal_roots_interleaved_class():
    """/a and /a/b/c share a class, /a/b does not: /a/b/c needs its own entry."""
    a, b, c = (Entry(to_key("/a"), RT), Entry(to_key("/a/b"), RC), Entry(to_key("/a/b/c"), RT))
    assert minimal_roots([a, b, c]) == [a, b, c]
    scheduled = Entry(b.key, ())                         # administrator's entry in between
    assert minimal_roots([a, c], [scheduled]) == [a, c]
    assert minimal_roots([a, c], [b]) == [a]             # it provides real time as well


def test_minimal_roots_mixed_classes_matches_bruteforce():
    rng = random.Random(11)
    interleaved = 0
    for trial in range(400):
        tree = _rand_tree(rng, 25)
        keys = rng.sample(tree, min(len(tree), 9))
        n_static = trial % 3
        static = [Entry(k, rng.choice(((), RT, RC))) for k in keys[:n_static]]
        req = [Entry(k, rng.choice((RT, RC))) for k in keys[n_static:]]
        got = minimal_roots(req, static)
        assert all(_satisfied(e, got, static) for e in req)
        optimal = [set(c) for n in range(len(got) + 1) for c in itertools.combinations(req, n)
                   if all(_satisfied(e, c, static) for e in req)]
        assert optimal == [set(got)]                     # minimum and unique
        interleaved += any(
            is_ancestor_or_self(x.key, y.key) and is_ancestor_or_self(y.key, z.key)
            and x.attrs == z.attrs != y.attrs
            for x, y, z in itertools.permutations(req, 3))
    assert interleaved > 50                              # the case is really exercised


def test_daemon_coverage_follows_deepest_entry(tmp_path):
    from autofim.daemon import AutoFIM
    conf = tmp_path / "ossec.conf"
    conf.write_text(CONF, encoding="utf-8")
    pol = Policy.from_dict({"scopes": ["/a"], "rules": [
        {"include": "/a/b", "attrs": {"report_changes": "yes"}}, {"include": "/a/**"}]})
    d = AutoFIM(pol, Reconfigurator(str(conf), str(tmp_path / "state"), agent=MockAgent()))
    for path in ("/a", "/a/b", "/a/b/c"):
        d.requested[path] = pol.classify(path)
    plan = d._plan([])
    assert len(plan) == 3
    d._index(plan[:2], [])
    assert d._is_covered("/a") and d._is_covered("/a/b") and not d._is_covered("/a/b/c")
    d._index(plan, [])
    assert d._is_covered("/a/b/c")


# ---------------------------------------------------------- budgeted cover
def _brute_budget(tree, targets, S, K, scope):
    cand = [v for v in tree if is_ancestor_or_self(scope, v)]
    best = float("inf")
    for size in range(1, K + 1):
        for comb in itertools.combinations(cand, size):
            if all(any(is_ancestor_or_self(c, t) for c in comb) for t in targets):
                # cost = non-target dirs covered by union of comb subtrees
                cov = {v for v in tree if any(is_ancestor_or_self(c, v) for c in comb)}
                cost = sum(1 for v in cov if not any(is_ancestor_or_self(t, v) for t in targets))
                best = min(best, cost)
    return best


def test_budgeted_cover_optimal_small():
    rng = random.Random(11)
    for trial in range(150):
        tree = _rand_tree(rng, 16, branch=3, depth=4)
        scope = ("/", "r")
        leaves = [v for v in tree if v != scope]
        targets = rng.sample(leaves, min(len(leaves), 6))
        targets = [t for t in targets if not any(t != u and is_ancestor_or_self(u, t) for u in targets)]
        S = subtree_weights(tree, targets)
        for K in range(1, len(targets) + 1):
            res = budgeted_cover(targets, S, K, [scope])
            bf = _brute_budget(tree, targets, S, K, scope)
            assert res.feasible
            assert res.cost == bf, (trial, K, res, bf)
            assert len(res.roots) <= K
            assert all(any(is_ancestor_or_self(r, t) for r in res.roots) for t in targets)
            g = greedy_cover(targets, S, K, [scope])
            assert g.cost >= res.cost


def _brute_budget_prohibited(tree, targets, prohibited, K, scope):
    """Exhaustive: least over-coverage with <= K roots, none an ancestor-or-self of a
    prohibited directory; inf if no such cover exists."""
    cand = [v for v in tree if is_ancestor_or_self(scope, v)
            and not any(is_ancestor_or_self(v, p) for p in prohibited)]
    best = float("inf")
    for size in range(1, K + 1):
        for comb in itertools.combinations(cand, size):
            if all(any(is_ancestor_or_self(c, t) for c in comb) for t in targets):
                cov = {v for v in tree if any(is_ancestor_or_self(c, v) for c in comb)}
                best = min(best, sum(1 for v in cov if not any(is_ancestor_or_self(t, v) for t in targets)))
    return best


def test_budgeted_cover_with_prohibitions_matches_bruteforce():
    rng = random.Random(23)
    checked = infeasible = 0
    for trial in range(200):
        tree = _rand_tree(rng, 16, branch=3, depth=4)
        scope = ("/", "r")
        leaves = [v for v in tree if v != scope]
        if len(leaves) < 4:
            continue
        pick = rng.sample(leaves, min(len(leaves), 7))
        prohibited = pick[:rng.randint(1, 2)]
        targets = [t for t in pick[len(prohibited):]
                   if not any(is_ancestor_or_self(t, p) or is_ancestor_or_self(p, t) for p in prohibited)]
        targets = [t for t in targets if not any(t != u and is_ancestor_or_self(u, t) for u in targets)]
        if not targets:
            continue
        S = subtree_weights(tree, targets)
        m, cert = min_feasible_roots(targets, prohibited, [scope])
        assert m >= 1 and all(not any(is_ancestor_or_self(c, p) for p in prohibited) for c in cert)
        for K in range(1, len(targets) + 1):
            res = budgeted_cover(targets, S, K, [scope], prohibited=prohibited)
            bf = _brute_budget_prohibited(tree, targets, prohibited, K, scope)
            checked += 1
            if bf == float("inf"):
                infeasible += 1
                assert not res.feasible and K < m, (trial, K, m)
                continue
            assert res.feasible and K >= m, (trial, K, m, res)
            assert res.cost == bf, (trial, K, res, bf)
            assert len(res.roots) <= K
            assert not any(is_ancestor_or_self(r, p) for r in res.roots for p in prohibited)
            assert all(any(is_ancestor_or_self(r, t) for r in res.roots) for t in targets)
    assert checked > 300 and infeasible > 0  # the check exercises both outcomes


def test_prohibition_example_from_text():
    # leaves 1..8 of a complete binary tree; require 2,4,5,6,7, prohibit 8
    def leaf(i):
        b = format(i - 1, "03b")
        return ("/", "r") + tuple("L" if c == "0" else "R" for c in b)
    tree = sorted({leaf(i)[:d] for i in range(1, 9) for d in range(2, 6)})
    targets = [leaf(i) for i in (2, 4, 5, 6, 7)]
    prohibited = [leaf(8)]
    S = subtree_weights(tree, targets)
    m, _ = min_feasible_roots(targets, prohibited, [("/", "r")])
    assert m == 3
    assert not budgeted_cover(targets, S, 2, [("/", "r")], prohibited=prohibited).feasible
    assert budgeted_cover(targets, S, 3, [("/", "r")], prohibited=prohibited).feasible


# ---------------------------------------------------------- XML / transaction
def test_render_escapes_special_characters():
    blk = render_block([("/srv/a&b <x> \"q\" 'y'", {"realtime": "yes"})])
    validate("<ossec_config><syscheck>" + blk + "</syscheck></ossec_config>")
    assert "&amp;" in blk and "&lt;" in blk


def test_render_rejects_control_characters():
    with pytest.raises(ConfigError):
        render_block([("/srv/a\x01b", {"realtime": "yes"})])


def _rc(tmp_path, conf=CONF, agent=None, **kw):
    p = tmp_path / "ossec.conf"
    p.write_text(conf, encoding="utf-8")
    return p, Reconfigurator(str(p), str(tmp_path / "state"), agent=agent, **kw)


def test_apply_idempotent_and_change_aware(tmp_path):
    ag = MockAgent()
    p, rc = _rc(tmp_path, agent=ag)
    r1 = rc.apply([("/srv/a", {"realtime": "yes"})])
    r2 = rc.apply([("/srv/a", {"realtime": "yes"})])
    assert r1.changed and r1.restarted
    assert not r2.changed and not r2.restarted
    assert len(ag.restarts) == 1
    assert "/etc</directories>" in p.read_text()  # admin config preserved


@pytest.mark.parametrize("bad", [
    CONF.replace("<!-- AUTOFIM_END -->", ""),
    CONF.replace("<!-- AUTOFIM_START -->", "<!-- AUTOFIM_START -->\n<!-- AUTOFIM_START -->"),
    CONF.replace("<!-- AUTOFIM_START -->\n    <!-- AUTOFIM_END -->", "<!-- AUTOFIM_END -->\n<!-- AUTOFIM_START -->"),
])
def test_malformed_markers_fail_closed(tmp_path, bad):
    p, rc = _rc(tmp_path, conf=bad, agent=MockAgent())
    before = p.read_bytes()
    with pytest.raises(ConfigError):
        rc.apply([("/srv/a", {"realtime": "yes"})])
    assert p.read_bytes() == before


def test_missing_markers_inserted_only_when_enabled(tmp_path):
    conf = CONF.replace("    <!-- AUTOFIM_START -->\n    <!-- AUTOFIM_END -->\n", "")
    p, rc = _rc(tmp_path, conf=conf)
    with pytest.raises(ConfigError):
        rc.apply([("/srv/a", {"realtime": "yes"})])
    rc.auto_insert = True
    assert rc.apply([("/srv/a", {"realtime": "yes"})]).changed
    validate(p.read_text())


def test_invalid_candidate_not_written(tmp_path):
    p, rc = _rc(tmp_path, fault="invalid_xml")
    before = p.read_bytes()
    with pytest.raises(ConfigError):
        rc.apply([("/srv/a", {"realtime": "yes"})])
    assert p.read_bytes() == before


def test_rollback_on_failed_health_check(tmp_path):
    p, rc = _rc(tmp_path, agent=MockAgent(fail=True))
    before = p.read_bytes()
    r = rc.apply([("/srv/a", {"realtime": "yes"})])
    assert r.rolled_back and p.read_bytes() == before


@pytest.mark.parametrize("fault", ["crash_after_backup", "crash_after_tmp"])
def test_recover_after_crash(tmp_path, fault):
    p, rc = _rc(tmp_path, fault=fault)
    before = p.read_bytes()
    with pytest.raises(SystemExit):
        rc.apply([("/srv/a", {"realtime": "yes"})])
    assert p.read_bytes() == before  # atomic replace never happened
    rc.fault = None
    assert rc.recover() in ("no_change_needed", "rolled_back")
    assert not any(n.startswith(".ossec.conf.autofim.") for n in os.listdir(tmp_path))


def test_static_entries_parsing():
    st = static_entries(CONF)
    assert [from_key(e.key) for e in st] == ["/etc"]


def test_event_mode_removes_deleted_directories(tmp_path):
    """Regression test: deleted requested directories must leave the managed
    block in event mode (on Windows, deletions arrive untyped)."""
    import shutil, threading, time as _t
    from autofim.daemon import AutoFIM
    base = tmp_path / "root"
    (base / "tenants").mkdir(parents=True)
    conf = tmp_path / "ossec.conf"
    conf.write_text(CONF, encoding="utf-8")
    pol = Policy.from_dict({"scopes": [str(base)], "max_depth": 4,
                            "rules": [{"include": str(base).replace("\\", "/") + "/tenants/*/config"}]})
    rc = Reconfigurator(str(conf), str(tmp_path / "state"), agent=MockAgent())
    d = AutoFIM(pol, rc, mode="event", debounce=0.3, max_delay=1.0)
    stop = tmp_path / "STOP"
    th = threading.Thread(target=d.run, kwargs={"stop_file": str(stop)}, daemon=True)
    th.start()
    _t.sleep(1.0)
    (base / "tenants" / "a" / "config").mkdir(parents=True)
    _t.sleep(3.0)
    assert any(p.endswith("config") for p in d.requested)
    assert "tenants" in conf.read_text() and "config</directories>" in conf.read_text()
    shutil.rmtree(base / "tenants" / "a")
    _t.sleep(3.0)
    stop.write_text("x")
    th.join(timeout=10)
    assert not d.requested
    assert "config</directories>" not in conf.read_text()


def test_policy_reload_revokes_approval(tmp_path):
    """When the policy file changes to exclude a path, the daemon drops it from
    the managed block (used by the authorization-change experiment)."""
    import json as _json, shutil, threading, time as _t
    from autofim.daemon import AutoFIM
    base = tmp_path / "root"
    (base / "tenants" / "a" / "config").mkdir(parents=True)
    (base / "tenants" / "b" / "config").mkdir(parents=True)
    conf = tmp_path / "ossec.conf"
    conf.write_text(CONF, encoding="utf-8")
    pol_path = tmp_path / "policy.json"
    b = str(base).replace("\\", "/")
    _json.dump({"scopes": [str(base)], "max_depth": 4,
                "rules": [{"include": b + "/tenants/*/config"}]}, open(pol_path, "w"))
    rc = Reconfigurator(str(conf), str(tmp_path / "state"), agent=MockAgent())
    d = AutoFIM(Policy.load(str(pol_path)), rc, mode="event", debounce=0.3, max_delay=1.0,
                policy_path=str(pol_path))
    stop = tmp_path / "STOP"
    th = threading.Thread(target=d.run, kwargs={"stop_file": str(stop)}, daemon=True)
    th.start()
    _t.sleep(2.5)
    assert any(p.endswith("a" + os.sep + "config") or p.endswith("a/config") for p in d.requested)
    assert "a/config</directories>" in conf.read_text() or "a\\config</directories>" in conf.read_text()
    # revoke approval of tenant a
    _json.dump({"scopes": [str(base)], "max_depth": 4,
                "rules": [{"include": b + "/tenants/*/config"}],
                "exclude": ["**/a"]}, open(pol_path, "w"))
    _t.sleep(3.0)
    stop.write_text("x")
    th.join(timeout=10)
    txt = conf.read_text()
    assert "a/config</directories>" not in txt and "a\\config</directories>" not in txt
    assert "b/config</directories>" in txt or "b\\config</directories>" in txt
