#!/usr/bin/env python3
"""signcheck: проверка подписи пользователя (ed25519) для агентов.

Команды: keygen (ТЕСТОВЫЙ ключ), sign (эмулятор устройства), verify.
Формат и правила: FORMAT.md рядом.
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
KINDS = ("answer", "perm", "go", "order")
MAX_TTL = 600        # срок подписи не больше 10 минут
SKEW = 30            # допуск часов вперёд, секунд
MAX_TEXT = 156       # 6 строк по 26 знаков
ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,64}$")
CHOICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,16}$")
NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")
DOMAIN = b"signcheck/v1\n"


class Reject(Exception):
    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


def canonical(m):
    """Каноничные байты для подписи. Строго проверяет поля, чтобы одно сообщение = одни байты."""
    if m.get("v") != VERSION:
        raise Reject("bad_version", "версия формата не v1")
    if m.get("kind") not in KINDS:
        raise Reject("bad_kind", "неизвестный вид")
    for k, rx in (("id", ID_RE), ("choice", CHOICE_RE), ("nonce", NONCE_RE)):
        if not isinstance(m.get(k), str) or not rx.match(m[k]):
            raise Reject("bad_field", f"поле {k} не по формату")
    for k in ("iat", "exp"):
        if not isinstance(m.get(k), int) or isinstance(m.get(k), bool):
            raise Reject("bad_field", f"поле {k} не целое")
    t = m.get("text")
    if not isinstance(t, str) or not t or len(t) > MAX_TEXT or not all(32 <= ord(c) < 127 for c in t):
        raise Reject("bad_field", "text: только печатный ASCII, 1..156 знаков")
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
        raise Reject("bad_key", "публичный ключ не 32 байта")
    return Ed25519PublicKey.from_public_bytes(raw), raw, bool(d.get("test", False))


def cmd_keygen(a):
    kd = Path(a.dir); kd.mkdir(parents=True, exist_ok=True)
    priv_p, pub_p = kd / f"{a.name}.key.json", kd / f"{a.name}.pub.json"
    if priv_p.exists() and not a.force:
        print(f"уже есть {priv_p}, --force чтобы перезаписать", file=sys.stderr); return 2
    sk = Ed25519PrivateKey.generate()
    seed = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    raw = pub_raw(sk.public_key())
    note = "ТЕСТОВЫЙ КЛЮЧ. Не для прода. Прод-ключ только с Cardputer после прожига eFuse."
    meta = {"test": True, "note": note, "alg": "ed25519", "fingerprint": fingerprint(raw)}
    fd = os.open(priv_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({**meta, "seed": base64.b64encode(seed).decode()}, f, indent=1)
    pub_p.write_text(json.dumps({**meta, "pub": base64.b64encode(raw).decode()}, indent=1))
    print(f"ТЕСТОВЫЙ ключ создан: {pub_p} отпечаток {meta['fingerprint']}")
    return 0


def cmd_sign(a):
    d = json.loads(Path(a.key).read_text())
    if not d.get("test"):
        print("sign подписывает только тестовым ключом (эмулятор)", file=sys.stderr); return 2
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
    """Атомарно: если nonce уже в хранилище - Reject, иначе записать."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        for line in f:
            if line.split()[0:1] == [nonce]:
                raise Reject("replay", "nonce уже использован")
        f.write(f"{nonce} {exp}\n")


def check(resp, pubfile, a, now):
    """Вся проверка. Возвращает msg или бросает Reject. Порядок: подпись -> совпадение с запросом -> срок -> nonce."""
    if not isinstance(resp, dict) or "msg" not in resp or not resp.get("sig"):
        raise Reject("unsigned", "нет подписи")
    m = resp["msg"]
    if not isinstance(m, dict):
        raise Reject("bad_field", "msg не объект")
    pk, raw, is_test = load_pub(pubfile)
    fp = fingerprint(raw)
    if a.revoked and fp in Path(a.revoked).read_text().split():
        raise Reject("revoked_key", "ключ отозван")
    try:
        sig = base64.b64decode(resp["sig"], validate=True)
    except Exception:
        raise Reject("bad_sig", "подпись не base64")
    body = canonical(m)
    try:
        pk.verify(sig, body)
    except InvalidSignature:
        raise Reject("bad_sig", "подпись не сходится (подделка, изменён текст или чужой ключ)")
    if is_test and m["kind"] == "go":
        raise Reject("test_key_for_go", "тестовый ключ не принимается для вида go")
    for k in ("kind", "id", "text"):
        want = getattr(a, k)
        if want is not None and want != m[k]:
            raise Reject("request_mismatch", f"подписано не то, что запрошено: поле {k}")
    if m["exp"] - m["iat"] > MAX_TTL or m["exp"] <= m["iat"]:
        raise Reject("bad_window", "срок подписи вне 1..600 с")
    if m["iat"] > now + SKEW:
        raise Reject("from_future", "подпись из будущего")
    if m["exp"] < now:
        raise Reject("expired", "срок подписи вышел")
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
            raise Reject("unsigned", "ответ не JSON, подписи нет")
        m = check(resp, a.pub, a, now)
        if a.expect_choice and m["choice"] != a.expect_choice:
            _journal(a.journal, {"t": now, "result": "ok_but_choice", "id": m["id"], "choice": m["choice"]})
            print(f"DENY choice={m['choice']} (подпись верна, но выбор не {a.expect_choice})")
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
    k = s.add_parser("keygen", help="создать ТЕСТОВЫЙ ключ")
    k.add_argument("--dir", default=str(DEFAULT_KEYDIR)); k.add_argument("--name", default="test")
    k.add_argument("--force", action="store_true"); k.set_defaults(f=cmd_keygen)
    g = s.add_parser("sign", help="эмулятор устройства (только тест-ключ)")
    g.add_argument("--key", default=str(DEFAULT_KEYDIR / "test.key.json"))
    g.add_argument("--kind", required=True, choices=KINDS); g.add_argument("--id", required=True)
    g.add_argument("--choice", default="yes"); g.add_argument("--text", required=True)
    g.add_argument("--ttl", type=int, default=300); g.add_argument("--nonce"); g.add_argument("--now", type=int)
    g.set_defaults(f=cmd_sign)
    v = s.add_parser("verify", help="проверить подписанный ответ (файл или - для stdin)")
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
