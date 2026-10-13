"""deadhand tests: the device is emulated with `signcheck sign` (test keys only). Run: ./run-tests.sh"""
import json, subprocess, sys, time
from pathlib import Path
import pytest

HERE = Path(__file__).resolve().parent
SC = HERE.parent.parent / "signcheck" / "signcheck.py"
sys.path.insert(0, str(HERE))
import deadhand_core as dc  # noqa: E402

NOW = 1_800_000_000
IV, GR = 2400, 300


def sc(*args):
    r = subprocess.run([sys.executable, "-I", str(SC), *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout.strip()


@pytest.fixture
def env(tmp_path):
    kd = tmp_path / "keys"
    sc("keygen", "--dir", str(kd)); sc("keygen", "--dir", str(kd), "--name", "other")
    paths = dc.Paths(tmp_path / "home")
    paths.home.mkdir()
    paths.pub.write_text((kd / "test.pub.json").read_text())
    return {"paths": paths, "key": str(kd / "test.key.json"), "okey": str(kd / "other.key.json")}


def pulse(env, ctr=1, at=NOW, key="key", iv=IV, gr=GR, label="deadhand", choice="alive", ttl=600, text=None):
    return sc("sign", "--key", env[key], "--kind", "pulse", "--id", label, "--choice", choice, "--ttl", str(ttl),
              "--now", str(at), "--text", text or f"ctr={ctr} int={iv} grace={gr}")


def wd(env, start=NOW):
    return dc.Watchdog(env["paths"], label="deadhand", interval=IV, grace=GR, start=start)


def test_duration_parsing():
    assert dc.parse_duration("40m") == 2400 and dc.parse_duration("1h30m") == 5400 and dc.parse_duration("90") == 90
    assert dc.fmt_duration(2700) == "45m" and dc.fmt_duration(5400) == "1h30m"
    for bad in ("", "abc", "5x", "m"):
        with pytest.raises(ValueError):
            dc.parse_duration(bad)


def test_good_pulse_extends_deadline(env):
    w = wd(env)
    assert w.status(NOW + 100)[0] == "ok"
    assert w.status(NOW + IV + 1)[0] == "due"
    assert w.status(NOW + IV + GR + 1)[0] == "dead"
    kind, info = w.feed(pulse(env, 1, at=NOW + 2000), NOW + 2000)
    assert kind == "pulse" and info["ctr"] == 1
    assert w.status(NOW + 2000 + IV - 1)[0] == "ok"          # extended from the pulse, not from the start
    assert w.status(NOW + 2000 + IV + GR + 1)[0] == "dead"


def test_forged_and_wrong_key_rejected(env):
    w = wd(env)
    kind, e = w.feed(pulse(env, 1, key="okey"), NOW)
    assert kind == "reject" and e.code == "bad_sig"
    forged = json.loads(pulse(env, 1)); forged["msg"]["text"] = f"ctr=1 int=99999 grace={GR}"
    kind, e = w.feed(json.dumps(forged), NOW)
    assert kind == "reject" and e.code == "bad_sig"
    assert w.status(NOW + IV + GR + 1)[0] == "dead"          # nothing extended the clock


def test_replay_of_same_pulse_rejected(env):
    w = wd(env)
    p = pulse(env, 1)
    assert w.feed(p, NOW)[0] == "pulse"
    kind, e = w.feed(p, NOW + 5)
    assert kind == "reject" and e.code == "replay"


def test_counter_must_grow(env):
    w = wd(env)
    assert w.feed(pulse(env, 5), NOW)[0] == "pulse"
    kind, e = w.feed(pulse(env, 5, at=NOW + 10), NOW + 10)    # fresh nonce, same counter
    assert kind == "reject" and e.code == "replay_ctr"
    kind, e = w.feed(pulse(env, 4, at=NOW + 10), NOW + 10)
    assert kind == "reject" and e.code == "replay_ctr"
    assert w.feed(pulse(env, 6, at=NOW + 10), NOW + 10)[0] == "pulse"


def test_counter_survives_restart(env):
    w = wd(env)
    assert w.feed(pulse(env, 7), NOW)[0] == "pulse"
    w2 = wd(env)
    kind, e = w2.feed(pulse(env, 7, at=NOW + 1), NOW + 1)
    assert kind == "reject" and e.code == "replay_ctr"


def test_stale_and_future_pulse_rejected(env):
    w = wd(env)
    kind, e = w.feed(pulse(env, 1, at=NOW - 700), NOW)
    assert kind == "reject" and e.code == "expired"
    kind, e = w.feed(pulse(env, 2, at=NOW + 3600), NOW)
    assert kind == "reject" and e.code == "from_future"


def test_agent_cannot_pick_its_own_interval(env):
    # a pulse honestly signed, but with an interval the host did not configure (e.g. the agent sent its own hello)
    w = wd(env)
    kind, e = w.feed(pulse(env, 1, iv=86400), NOW)
    assert kind == "reject" and e.code == "config_mismatch"


def test_wrong_label_kind_choice_and_window(env):
    w = wd(env)
    assert w.feed(pulse(env, 1, label="other-run"), NOW)[1].code == "request_mismatch"
    assert w.feed(pulse(env, 2, choice="no"), NOW)[1].code == "bad_choice"
    assert w.feed(pulse(env, 3, ttl=300), NOW)[1].code == "bad_window"
    assert w.feed(pulse(env, 4, text="hello"), NOW)[1].code == "bad_pulse_text"
    perm = sc("sign", "--key", env["key"], "--kind", "perm", "--id", "deadhand", "--now", str(NOW), "--text", "ctr=9 int=2400 grace=300")
    assert w.feed(perm, NOW)[1].code == "request_mismatch"   # a signed approval of another kind is not a pulse


def test_non_pulse_lines_ignored(env):
    w = wd(env)
    for line in ('{"ready":"deadhand v0","fp":"x"}', "garbage", '{"error":"bad_cmd"}', '{"pubkey":"x"}'):
        assert w.feed(line, NOW)[0] == "ignore"


def test_hook_deny_and_allow(env):
    p = env["paths"]
    ok, why = dc.hook_decision(p, NOW)
    assert not ok and "no pulse" in why
    w = wd(env); w.feed(pulse(env, 1), NOW)
    ok, why = dc.hook_decision(p, NOW + 60)
    assert ok
    ok, why = dc.hook_decision(p, NOW + IV + 10)             # overdue but inside grace: still allowed
    assert ok
    ok, why = dc.hook_decision(p, NOW + IV + GR + 1)
    assert not ok and "50m" not in why and "45m" in why and "Press the button" in why


def test_hook_does_not_trust_state_file_edits(env):
    p = env["paths"]
    w = wd(env); w.feed(pulse(env, 1), NOW)
    stored = json.loads(p.last.read_text())
    stored["msg"]["iat"] += 100000; stored["msg"]["exp"] += 100000    # agent edits the timestamp to look fresh
    p.last.write_text(json.dumps(stored))
    ok, why = dc.hook_decision(p, NOW + 100000 + 10)
    assert not ok and "bad_sig" in why
    p.last.write_text("{}")
    assert not dc.hook_decision(p, NOW)[0]
    p.last.unlink()
    assert not dc.hook_decision(p, NOW)[0]


def test_hook_rejects_pulse_from_other_key(env):
    p = env["paths"]
    p.last.write_text(pulse(env, 1, key="okey"))
    ok, why = dc.hook_decision(p, NOW)
    assert not ok and "bad_sig" in why


def test_hook_cli_output(env):
    env["paths"].last.write_text(pulse(env, 1, at=int(time.time()) - 5000))   # signed long ago: dead
    r = subprocess.run([sys.executable, str(HERE / "deadhand.py"), "hook"], input='{"tool_name":"Bash"}', capture_output=True, text=True,
                       env={"DEADHAND_HOME": str(env["paths"].home), "PATH": "/usr/bin:/bin"})
    out = json.loads(r.stdout)
    assert r.returncode == 0 and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "last human pulse" in out["hookSpecificOutput"]["permissionDecisionReason"]
    env["paths"].last.write_text(pulse(env, 2, at=int(time.time()) - 60))     # fresh: no output, normal flow
    r = subprocess.run([sys.executable, str(HERE / "deadhand.py"), "hook"], input="{}", capture_output=True, text=True,
                       env={"DEADHAND_HOME": str(env["paths"].home), "PATH": "/usr/bin:/bin"})
    assert r.returncode == 0 and r.stdout.strip() == ""
