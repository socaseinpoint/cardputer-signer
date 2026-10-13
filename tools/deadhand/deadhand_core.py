"""deadhand core: pulse verification and the silence clock. No I/O to the device here, so it is fully testable.

A pulse is a signcheck v1 message (kind "pulse", choice "alive") whose text is "ctr=<n> int=<s> grace=<s>".
Three independent checks make a pulse count: the ed25519 signature of the trusted device key, the host's own
expectations (label, interval, grace must match), and freshness (time window, unused nonce, counter above the last one).
"""
import json, os, re, sys, time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "signcheck"))
import signcheck  # noqa: E402
from signcheck import Reject  # noqa: E402

TEXT_RE = re.compile(r"^ctr=(\d+) int=(\d+) grace=(\d+)$")
PULSE_TTL = 600


def home_dir(env=None):
    env = os.environ if env is None else env
    return Path(env.get("DEADHAND_HOME") or Path.home() / ".config" / "deadhand")


class Paths:
    def __init__(self, home):
        self.home = Path(home)
        self.pub = self.home / "device.pub.json"
        self.nonces = self.home / "nonces.txt"
        self.last = self.home / "last_pulse.json"
        self.state = self.home / "state.json"
        self.log = self.home / "deadhand.log"
        self.revoked = self.home / "revoked.txt"


def parse_duration(s):
    """'40m', '90s', '2h', '1h30m'; a bare number means seconds."""
    s = str(s).strip().lower()
    if re.fullmatch(r"\d+", s):
        return int(s)
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", s)
    if not s or not m or not any(m.groups()):
        raise ValueError(f"bad duration {s!r} (use 40m, 90s, 2h, 1h30m)")
    h, mi, se = (int(x or 0) for x in m.groups())
    return h * 3600 + mi * 60 + se


def fmt_duration(sec):
    sec = int(sec)
    if sec < 0:
        return "-" + fmt_duration(-sec)
    h, r = divmod(sec, 3600)
    m, s = divmod(r, 60)
    return (f"{h}h" if h else "") + (f"{m}m" if m else "") + (f"{s}s" if s or not (h or m) else "")


def parse_text(text):
    m = TEXT_RE.match(text or "")
    if not m:
        raise Reject("bad_pulse_text", "pulse text is not 'ctr=N int=S grace=S'")
    return tuple(int(x) for x in m.groups())


def _check_args(paths, label, nonces):
    return SimpleNamespace(kind="pulse", id=label, text=None, revoked=str(paths.revoked) if paths.revoked.exists() else None,
                           nonces=str(nonces))


def verify_pulse(resp, paths, *, label, interval, grace, now, last_ctr=0):
    """Full check of a fresh pulse (burns the nonce). Returns a dict or raises signcheck.Reject."""
    m = signcheck.check(resp, str(paths.pub), _check_args(paths, label, paths.nonces), now)
    if m["choice"] != "alive":
        raise Reject("bad_choice", "pulse choice is not 'alive'")
    if m["exp"] - m["iat"] != PULSE_TTL:
        raise Reject("bad_window", "pulse window is not 600 s")
    ctr, iv, gr = parse_text(m["text"])
    if (iv, gr) != (interval, grace):
        raise Reject("config_mismatch", f"pulse signed with int={iv} grace={gr}, host expects int={interval} grace={grace}")
    if ctr <= last_ctr:
        raise Reject("replay_ctr", f"counter {ctr} is not above the last accepted {last_ctr}")
    return {"ctr": ctr, "iat": m["iat"], "interval": iv, "grace": gr, "id": m["id"], "fp": m["_fp"]}


def verify_stored(resp, paths, now):
    """Re-verify an already accepted pulse without touching nonces (for the hook / status). Raises Reject."""
    if not isinstance(resp, dict) or not isinstance(resp.get("msg"), dict) or not resp.get("sig"):
        raise Reject("unsigned", "no signature")
    m = resp["msg"]
    pk, raw, _ = signcheck.load_pub(str(paths.pub))
    fp = signcheck.fingerprint(raw)
    if paths.revoked.exists() and fp in paths.revoked.read_text().split():
        raise Reject("revoked_key", "key revoked")
    try:
        import base64
        sig = base64.b64decode(resp["sig"], validate=True)
        pk.verify(sig, signcheck.canonical(m))
    except Reject:
        raise
    except Exception:
        raise Reject("bad_sig", "signature mismatch")
    if m["kind"] != "pulse" or m["choice"] != "alive":
        raise Reject("bad_kind", "stored message is not a pulse")
    if m["iat"] > now + signcheck.SKEW:
        raise Reject("from_future", "pulse is from the future")
    ctr, iv, gr = parse_text(m["text"])
    return {"ctr": ctr, "iat": m["iat"], "interval": iv, "grace": gr, "id": m["id"], "fp": fp}


def status_of(iat, interval, grace, now):
    """('ok'|'due'|'dead', seconds_left_until_next_state)."""
    due, dead = iat + interval, iat + interval + grace
    if now < due:
        return "ok", due - now
    if now < dead:
        return "due", dead - now
    return "dead", 0


def write_json_atomic(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, sort_keys=True))
    os.replace(tmp, path)


class Watchdog:
    """The silence clock. Starts armed (the start of the run counts as the first 'I am here')."""

    def __init__(self, paths, *, label, interval, grace, start):
        self.paths, self.label, self.interval, self.grace = paths, label, interval, grace
        self.anchor = start            # last accepted pulse time (host clock) or the start
        self.last_ctr = 0
        self.pulses = 0
        try:
            self.last_ctr = int(json.loads(paths.state.read_text()).get("last_ctr", 0))
        except (OSError, ValueError):
            pass

    def feed(self, line, now):
        """Process one line from the device. Returns ('pulse', info) | ('reject', Reject) | ('ignore', None)."""
        try:
            resp = json.loads(line)
        except ValueError:
            return "ignore", None
        if not isinstance(resp, dict) or "msg" not in resp:
            return "ignore", None            # ready/pubkey/error lines
        try:
            info = verify_pulse(resp, self.paths, label=self.label, interval=self.interval,
                                grace=self.grace, now=now, last_ctr=self.last_ctr)
        except Reject as e:
            return "reject", e
        self.last_ctr = info["ctr"]
        self.anchor = max(self.anchor, info["iat"])
        self.pulses += 1
        write_json_atomic(self.paths.last, resp)
        write_json_atomic(self.paths.state, {"last_ctr": self.last_ctr, "last_iat": info["iat"]})
        return "pulse", info

    def status(self, now):
        return status_of(self.anchor, self.interval, self.grace, now)


def hook_decision(paths, now):
    """Decision for a Claude Code PreToolUse hook: (allow: bool, reason: str). Trusts nothing but the signature."""
    try:
        resp = json.loads(paths.last.read_text())
    except (OSError, ValueError):
        return False, ("Dead man's switch: no pulse has been received yet. Press the button on the deadhand device "
                       "(and make sure `deadhand listen` is running).")
    try:
        info = verify_stored(resp, paths, now)
    except Reject as e:
        return False, f"Dead man's switch: the stored pulse is not valid ({e.code}: {e.why})."
    st, left = status_of(info["iat"], info["interval"], info["grace"], now)
    age = now - info["iat"]
    if st == "dead":
        return False, (f"Dead man's switch: the last human pulse was {fmt_duration(age)} ago "
                       f"(limit {fmt_duration(info['interval'])} + {fmt_duration(info['grace'])} grace). "
                       "Press the button on the deadhand device to continue.")
    return True, f"last pulse {fmt_duration(age)} ago"
