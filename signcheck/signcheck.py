#!/usr/bin/env python3
"""signcheck: verify a human's ed25519 approval signature for agents.

Commands: keygen (TEST key), sign (device emulator), verify.
Format and rules: see FORMAT.md next to this file.
"""
import argparse, base64, fcntl, hashlib, json, os, re, secrets, sys, time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

HERE = Path(__file__).resolve().parent
DEFAULT_KEYDIR = HERE / "test-keys"
DEFAULT_STATE = HERE / "state"
VERSION = "v1"
KINDS = ("answer", "perm", "go", "order", "pulse")   # pulse: dead-hand heartbeat (firmware/deadhand)
MAX_TTL = 600        # signature lifetime: at most 10 minutes
SKEW = 30            # forward clock skew tolerance, seconds
MAX_TEXT = 156       # 6 lines of 26 characters
ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,64}$")
CHOICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,16}$")
NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")
DOMAIN = b"signcheck/v1\n"


class Reject(Exception):
    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


def canonical(m):
    """Canonical bytes to sign. Validates fields strictly so one message maps to one byte string."""
    if m.get("v") != VERSION:
        raise Reject("bad_version", "format version is not v1")
    if m.get("kind") not in KINDS:
        raise Reject("bad_kind", "unknown kind")
    for k, rx in (("id", ID_RE), ("choice", CHOICE_RE), ("nonce", NONCE_RE)):
        if not isinstance(m.get(k), str) or not rx.match(m[k]):
            raise Reject("bad_field", f"field {k} has the wrong format")
    for k in ("iat", "exp"):
        if not isinstance(m.get(k), int) or isinstance(m.get(k), bool):
            raise Reject("bad_field", f"field {k} is not an integer")
    t = m.get("text")
    if not isinstance(t, str) or not t or len(t) > MAX_TEXT or not all(32 <= ord(c) < 127 for c in t):
        raise Reject("bad_field", "text: printable ASCII only, 1..156 characters")
    lines = [VERSION, m["kind"], m["id"], m["choice"], m["nonce"], str(m["iat"]), str(m["exp"]), t]
    return DOMAIN + "\n".join(lines).encode("ascii")


def fingerprint(pub_raw):
    return hashlib.sha256(pub_raw).hexdigest()[:16]


def pub_raw(pk):
    return pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def load_pub(path):
    d = json.loads(Path(path).read_text())
    raw = base64.b64decode(d["pub"])
    if len(raw) != 32:
        raise Reject("bad_key", "public key is not 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw), raw, bool(d.get("test", False))


def cmd_keygen(a):
    kd = Path(a.dir); kd.mkdir(parents=True, exist_ok=True)
    priv_p, pub_p = kd / f"{a.name}.key.json", kd / f"{a.name}.pub.json"
    if priv_p.exists() and not a.force:
        print(f"{priv_p} already exists, use --force to overwrite", file=sys.stderr); return 2
    sk = Ed25519PrivateKey.generate()
    seed = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    raw = pub_raw(sk.public_key())
    note = "TEST KEY. Not for production. A production key must come from the Cardputer after eFuse protection."
    meta = {"test": True, "note": note, "alg": "ed25519", "fingerprint": fingerprint(raw)}
    fd = os.open(priv_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({**meta, "seed": base64.b64encode(seed).decode()}, f, indent=1)
    pub_p.write_text(json.dumps({**meta, "pub": base64.b64encode(raw).decode()}, indent=1))
    print(f"TEST key created: {pub_p} fingerprint {meta['fingerprint']}")
    return 0


def cmd_sign(a):
    d = json.loads(Path(a.key).read_text())
    if not d.get("test"):
        print("sign works only with a test key (emulator)", file=sys.stderr); return 2
    sk = Ed25519PrivateKey.from_private_bytes(base64.b64decode(d["seed"]))
    now = int(time.time()) if a.now is None else a.now
    m = {"v": VERSION, "kind": a.kind, "id": a.id, "choice": a.choice,
         "nonce": a.nonce or secrets.token_hex(8), "iat": now,
         "exp": now + a.ttl, "text": a.text}
    sig = sk.sign(canonical(m))
    print(json.dumps({"msg": m, "sig": base64.b64encode(sig).decode(),
                      "fp": fingerprint(pub_raw(sk.public_key()))}, sort_keys=True))
    return 0


def _journal(path, rec):
    if not path:
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")


def _burn_nonce(path, nonce, exp):
    """Atomic: Reject if the nonce is already stored, otherwise record it."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        for line in f:
            if line.split()[0:1] == [nonce]:
                raise Reject("replay", "nonce already used")
        f.write(f"{nonce} {exp}\n")


def check(resp, pubfile, a, now):
    """Full check. Returns msg or raises Reject. Order: signature -> match with request -> time window -> nonce."""
    if not isinstance(resp, dict) or "msg" not in resp or not resp.get("sig"):
        raise Reject("unsigned", "no signature")
    m = resp["msg"]
    if not isinstance(m, dict):
        raise Reject("bad_field", "msg is not an object")
    pk, raw, is_test = load_pub(pubfile)
    fp = fingerprint(raw)
    if a.revoked and fp in Path(a.revoked).read_text().split():
        raise Reject("revoked_key", "key revoked")
    try:
        sig = base64.b64decode(resp["sig"], validate=True)
    except Exception:
        raise Reject("bad_sig", "signature is not base64")
    body = canonical(m)
    try:
        pk.verify(sig, body)
    except InvalidSignature:
        raise Reject("bad_sig", "signature mismatch (forgery, altered text or wrong key)")
    if is_test and m["kind"] == "go":
        raise Reject("test_key_for_go", "test key is not accepted for kind go")
    for k in ("kind", "id", "text"):
        want = getattr(a, k)
        if want is not None and want != m[k]:
            raise Reject("request_mismatch", f"signed something other than requested: field {k}")
    if m["exp"] - m["iat"] > MAX_TTL or m["exp"] <= m["iat"]:
        raise Reject("bad_window", "signature window outside 1..600 s")
    if m["iat"] > now + SKEW:
        raise Reject("from_future", "signature is from the future")
    if m["exp"] < now:
        raise Reject("expired", "signature expired")
    _burn_nonce(a.nonces, m["nonce"], m["exp"])
    m = dict(m); m["_fp"] = fp
    return m


def cmd_verify(a):
    now = int(time.time()) if a.now is None else a.now
    raw = sys.stdin.read() if a.file == "-" else Path(a.file).read_text()
    try:
        try:
            resp = json.loads(raw)
        except ValueError:
            raise Reject("unsigned", "reply is not JSON, no signature")
        m = check(resp, a.pub, a, now)
        if a.expect_choice and m["choice"] != a.expect_choice:
            _journal(a.journal, {"t": now, "result": "ok_but_choice", "id": m["id"], "choice": m["choice"]})
            print(f"DENY choice={m['choice']} (signature valid, but choice is not {a.expect_choice})")
            return 3
        _journal(a.journal, {"t": now, "result": "accepted", "kind": m["kind"], "id": m["id"],
                             "choice": m["choice"], "nonce": m["nonce"], "fp": m["_fp"]})
        print(f"OK kind={m['kind']} id={m['id']} choice={m['choice']} fp={m['_fp']}")
        return 0
    except Reject as e:
        _journal(a.journal, {"t": now, "result": "rejected", "code": e.code, "why": e.why})
        print(f"REJECT {e.code}: {e.why}")
        return 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="signcheck")
    s = p.add_subparsers(dest="cmd", required=True)
    k = s.add_parser("keygen", help="create a TEST key")
    k.add_argument("--dir", default=str(DEFAULT_KEYDIR)); k.add_argument("--name", default="test")
    k.add_argument("--force", action="store_true"); k.set_defaults(f=cmd_keygen)
    g = s.add_parser("sign", help="device emulator (test key only)")
    g.add_argument("--key", default=str(DEFAULT_KEYDIR / "test.key.json"))
    g.add_argument("--kind", required=True, choices=KINDS); g.add_argument("--id", required=True)
    g.add_argument("--choice", default="yes"); g.add_argument("--text", required=True)
    g.add_argument("--ttl", type=int, default=300); g.add_argument("--nonce"); g.add_argument("--now", type=int)
    g.set_defaults(f=cmd_sign)
    v = s.add_parser("verify", help="verify a signed reply (file, or - for stdin)")
    v.add_argument("file")
    v.add_argument("--pub", default=str(DEFAULT_KEYDIR / "test.pub.json"))
    v.add_argument("--kind", choices=KINDS); v.add_argument("--id"); v.add_argument("--text")
    v.add_argument("--expect-choice"); v.add_argument("--revoked")
    v.add_argument("--nonces", default=str(DEFAULT_STATE / "nonces.txt"))
    v.add_argument("--journal", default=str(DEFAULT_STATE / "signatures.jsonl"))
    v.add_argument("--now", type=int); v.set_defaults(f=cmd_verify)
    a = p.parse_args(argv)
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
