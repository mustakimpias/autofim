"""osquery backend: same transaction guarantees as the Wazuh writer."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from autofim.agent import MockAgent, OsqueryAgent
from autofim.confxml import ConfigError
from autofim.osq import (CATEGORY, HEALTH, QUERY, OsqueryReconfigurator, managed_paths,
                         render, render_path, validate)
from autofim.policy import Policy
from autofim.roots import Entry, minimal_roots
from autofim.paths import from_key, to_key

ADMIN = {"options": {"config_refresh": 60},
         "file_paths": {"etc": ["/etc/%%"]},
         "schedule": {"uptime": {"query": "SELECT * FROM uptime;", "interval": 60}}}
RT = {"realtime": "yes"}


def _rc(tmp_path, cfg=ADMIN, agent=None, **kw):
    p = tmp_path / "osquery.conf"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return p, OsqueryReconfigurator(str(p), str(tmp_path / "state"), agent=agent, **kw)


def test_render_path_recursion():
    assert render_path("/srv/a", RT) == "/srv/a/%%"
    assert render_path("/srv/a/", {"recursion_level": "0"}) == "/srv/a/%"
    assert render_path("/srv/a", {"recursion_level": "3"}) == "/srv/a/%%"   # widened
    for bad in ("/srv/a\x01", "/srv/100%"):
        with pytest.raises(ConfigError):
            render_path(bad, RT)


def test_render_keeps_admin_keys_and_validates():
    out = render(json.dumps(ADMIN), [("/srv/b", RT), ("/srv/a", RT), ("/srv/a", RT)], "/var/h")
    cfg = json.loads(out)
    validate(out)
    assert cfg["file_paths"]["etc"] == ["/etc/%%"]
    assert cfg["schedule"]["uptime"] == ADMIN["schedule"]["uptime"]
    assert cfg["options"] == ADMIN["options"]
    assert cfg["file_paths"][CATEGORY] == ["/srv/a/%%", "/srv/b/%%"]     # sorted, deduplicated
    assert cfg["file_paths"][HEALTH] == ["/var/h/%%"]
    assert "file_events" in cfg["schedule"][QUERY]["query"]


def test_apply_idempotent_and_change_aware(tmp_path):
    ag = MockAgent()
    p, rc = _rc(tmp_path, agent=ag)
    r1 = rc.apply([("/srv/a", RT)])
    h1 = json.loads(p.read_text())["file_paths"][HEALTH]
    r2 = rc.apply([("/srv/a", RT)])
    assert r1.changed and r1.restarted
    assert not r2.changed and not r2.restarted and len(ag.restarts) == 1
    assert json.loads(p.read_text())["file_paths"][HEALTH] == h1        # no new nonce
    r3 = rc.apply([("/srv/a", RT), ("/srv/b", RT)])
    assert r3.changed and json.loads(p.read_text())["file_paths"][HEALTH] != h1
    assert os.path.isdir(json.loads(p.read_text())["file_paths"][HEALTH][0][:-3])


def test_invalid_current_config_fails_closed(tmp_path):
    p = tmp_path / "osquery.conf"
    p.write_text("{not json", encoding="utf-8")
    rc = OsqueryReconfigurator(str(p), str(tmp_path / "state"), agent=MockAgent())
    with pytest.raises(ConfigError):
        rc.apply([("/srv/a", RT)])
    assert p.read_text() == "{not json"


def test_invalid_candidate_not_written(tmp_path):
    p, rc = _rc(tmp_path, fault="invalid_xml")
    before = p.read_bytes()
    with pytest.raises(ConfigError):
        rc.apply([("/srv/a", RT)])
    assert p.read_bytes() == before


def test_rollback_on_failed_health_check(tmp_path):
    p, rc = _rc(tmp_path, agent=MockAgent(fail=True))
    before = p.read_bytes()
    r = rc.apply([("/srv/a", RT)])
    assert r.rolled_back and p.read_bytes() == before


@pytest.mark.parametrize("fault", ["crash_after_backup", "crash_after_tmp"])
def test_recover_after_crash(tmp_path, fault):
    p, rc = _rc(tmp_path, fault=fault)
    before = p.read_bytes()
    with pytest.raises(SystemExit):
        rc.apply([("/srv/a", RT)])
    assert p.read_bytes() == before
    rc.fault = None
    assert rc.recover() in ("no_change_needed", "rolled_back")
    assert not any(n.startswith(".osquery.conf.autofim.") for n in os.listdir(tmp_path))


def test_missing_config_created(tmp_path):
    p = tmp_path / "osquery.conf"
    rc = OsqueryReconfigurator(str(p), str(tmp_path / "state"))
    assert rc.apply([("/srv/a", RT)]).changed
    assert managed_paths(p.read_text()) == ["/srv/a/%%"]


def test_minimal_roots_render_unchanged(tmp_path):
    """The algorithms are backend-independent: the osquery writer renders
    exactly the minimal roots, one pattern per root."""
    req = [Entry(to_key(x), (("realtime", "yes"),)) for x in
           ("/w/s1/config", "/w/s1/config/a", "/w/s2/config", "/w/s2/config/b/c")]
    roots = minimal_roots(req, [])
    p, rc = _rc(tmp_path)
    rc.apply([(from_key(e.key), dict(e.attrs)) for e in roots])
    assert managed_paths(p.read_text()) == ["/w/s1/config/%%", "/w/s2/config/%%"]


def test_osquery_agent_health_marker(tmp_path, monkeypatch):
    """Controller reports healthy only once osquery logs an event under the
    nonce health directory, written after the restart began."""
    import subprocess
    res = tmp_path / "results.log"
    res.write_text(json.dumps({"name": QUERY, "columns": {"target_path": "/old/ready.0"}}) + "\n")
    hd = tmp_path / "h1"
    hd.mkdir()
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        if argv[:2] == ["systemctl", "restart"]:
            with open(res, "a") as fh:   # daemon comes back and reports the marker
                fh.write(json.dumps({"name": QUERY, "columns": {"target_path": str(hd) + "/ready.0"}}) + "\n")
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(subprocess, "run", fake_run)
    ag = OsqueryAgent(mode="restart", results_log=str(res), timeout=5)
    ag.health_dir = str(hd)
    assert ag.restart_and_verify()
    assert (hd / "ready.0").exists()
    ag2 = OsqueryAgent(mode="refresh", results_log=str(res), timeout=2)
    ag2.health_dir = str(tmp_path / "never")
    (tmp_path / "never").mkdir()
    assert not ag2.restart_and_verify()
    assert not any(c[:2] == ["systemctl", "restart"] for c in calls[1:] if c is not calls[0])


def test_daemon_event_mode_with_osquery_backend(tmp_path):
    """End to end with a mock agent: a new matching directory becomes a
    managed osquery pattern; its removal drops it again."""
    import shutil, threading, time as _t
    from autofim.daemon import AutoFIM
    base = tmp_path / "root"
    (base / "tenants").mkdir(parents=True)
    pol = Policy.from_dict({"scopes": [str(base)], "max_depth": 4,
                            "rules": [{"include": str(base).replace("\\", "/") + "/tenants/*/config"}]})
    p, rc = _rc(tmp_path, agent=MockAgent())
    d = AutoFIM(pol, rc, mode="event", debounce=0.3, max_delay=1.0)
    stop = tmp_path / "STOP"
    th = threading.Thread(target=d.run, kwargs={"stop_file": str(stop)}, daemon=True)
    th.start()
    _t.sleep(1.0)
    (base / "tenants" / "a" / "config").mkdir(parents=True)
    _t.sleep(3.0)
    mp = managed_paths(p.read_text())
    assert len(mp) == 1 and mp[0].replace("\\", "/").endswith("tenants/a/config/%%")
    shutil.rmtree(base / "tenants" / "a")
    _t.sleep(3.0)
    stop.write_text("x")
    th.join(timeout=10)
    assert managed_paths(p.read_text()) == []
    assert json.loads(p.read_text())["file_paths"]["etc"] == ["/etc/%%"]
