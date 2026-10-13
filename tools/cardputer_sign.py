#!/usr/bin/env python3
"""cardputer-sign: запрос подписи на Cardputer по USB-serial + проверка signcheck verify.
  cardputer-sign pubkey [--save]            спросить публичный ключ (--save: записать как доверенный, один раз)
  cardputer-sign sign --kind perm --id X --text "..." [--timeout 70] [--save-response PATH]
Коды выхода: 0 подписано «да» и принято signcheck; 3 подписано «нет»; 2 таймаут/отказ устройства;
1 отклонено signcheck или ошибка. ТЕСТОВЫЙ ключ."""
import argparse, base64, glob, json, secrets, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SC_DIR = HERE.parent / "signcheck"
SIGNCHECK = SC_DIR / "signcheck"
DEV_PUB = SC_DIR / "test-keys" / "device.pub.json"


def open_port(a):
    import serial
    port = a.port or next(iter(sorted(glob.glob("/dev/cu.usbmodem*"))), None)
    if not port:
        raise serial.SerialException("no /dev/cu.usbmodem* port")
    s = serial.Serial()
    s.port = port; s.baudrate = 115200; s.timeout = 0.2
    s.dsrdtr = False; s.rtscts = False; s.xonxoff = False; s.dtr = False; s.rts = False
    s.open(); s.reset_input_buffer()
    return s


SVC = "ae085458-92a4-4fc5-aef4-23ea3d7a6ed8"
RX = "d6e38f42-df40-4145-bb8c-ab651dfbda95"
TX = "8e04efe5-0694-4d35-8982-6bc31a4d9e78"


def exchange_ble(a, req, want, timeout):
    import asyncio
    from bleak import BleakScanner, BleakClient

    async def run():
        end = time.time() + timeout
        def match(d, adv):
            return SVC in [u.lower() for u in (adv.service_uuids or [])] or adv.local_name == "Cardputer-signing"
        dev = await BleakScanner.find_device_by_filter(match, timeout=15)
        if not dev:
            print("BLE: устройство Cardputer-signing не найдено", file=sys.stderr); return None
        got = asyncio.Event(); res = {}; buf = bytearray()
        def on_notify(_, data):
            buf.extend(data)
            while b"\n" in buf:
                i = buf.index(b"\n"); line = bytes(buf[:i]).decode("utf-8", "replace"); del buf[:i + 1]
                try:
                    m = json.loads(line)
                except ValueError:
                    continue
                if isinstance(m, dict) and "ready" not in m and want(m):
                    res["m"] = m; got.set()
        async with BleakClient(dev, timeout=20) as c:
            print("BLE: connected mtu=%s" % c.mtu_size, file=sys.stderr)
            await c.start_notify(TX, on_notify)
            t0 = time.time()
            data = (json.dumps(req) + "\n").encode()
            for i in range(0, len(data), 20):
                await c.write_gatt_char(RX, data[i:i + 20], response=True)
            try:
                await asyncio.wait_for(got.wait(), max(1, end - time.time()))
            except asyncio.TimeoutError:
                return None
            res["m"]["_dt"] = round(time.time() - t0, 1)
        return res["m"]
    return asyncio.run(run())


def exchange(a, req, want, timeout):
    if a.ble:
        return exchange_ble(a, req, want, timeout)
    return exchange_usb(a, req, want, timeout)


def exchange_usb(a, req, want, timeout):
    """Шлёт req, ждёт строку, где want(m) истинно. macOS ресетит плату при open (порт может пересоздаться,
    read падает с 'Device not configured'): переоткрываем, ждём ready и шлём заново."""
    import serial
    payload = (json.dumps(req) + "\n").encode()
    end = time.time() + timeout
    sent_at = None
    while time.time() < end:
        try:
            s = open_port(a)
            buf = b""
            t0 = time.time()
            while time.time() - t0 < 2.0:          # дать плате пережить ресет и выдать ready
                buf += s.read(256)
                if b"ready" in buf and time.time() - t0 > 0.6:
                    break
            s.reset_input_buffer(); buf = b""
            s.write(payload); s.flush()
            sent_at = time.time()
            while time.time() < end:
                buf += s.read(256)
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    try:
                        m = json.loads(line.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    if isinstance(m, dict) and "ready" not in m and want(m):
                        m["_dt"] = round(time.time() - sent_at, 1)
                        return m
        except (serial.SerialException, OSError):
            time.sleep(1.0)
    return None


def cmd_pubkey(a):
    m = exchange(a, {"cmd": "pubkey"}, lambda m: "pubkey" in m, 10)
    if not m:
        print("no pubkey reply", file=sys.stderr); return 2
    print(json.dumps(m))
    if a.save:
        if DEV_PUB.exists():
            print(f"уже есть {DEV_PUB}; не перезаписываю (удали руками при смене ключа)", file=sys.stderr); return 1
        DEV_PUB.write_text(json.dumps({"test": True, "alg": "ed25519", "fingerprint": m["fp"], "pub": m["pubkey"]}, indent=1))
        print("saved", DEV_PUB)
    return 0


def cmd_sign(a):
    if not DEV_PUB.exists():
        print(f"нет доверенного ключа {DEV_PUB}: сначала cardputer-sign pubkey --save", file=sys.stderr); return 1
    now = int(time.time())
    req = {"cmd": "sign", "v": "v1", "kind": a.kind, "id": a.id, "nonce": secrets.token_hex(8),
           "iat": now, "exp": now + a.ttl, "text": a.text}
    m = exchange(a, req, lambda m: "msg" in m or "error" in m, a.timeout)
    if not m:
        print("timeout: ответа нет (не подписано = не да)", file=sys.stderr); return 2
    if "error" in m:
        print("device error:", m["error"], file=sys.stderr); return 2
    if a.save_response:
        Path(a.save_response).write_text(json.dumps(m, ensure_ascii=False, indent=1) + "\n")
    r = subprocess.run([str(SIGNCHECK), "verify", "-", "--kind", a.kind, "--id", a.id, "--text", a.text,
                        "--expect-choice", "yes", "--pub", str(DEV_PUB)],
                       input=json.dumps(m), capture_output=True, text=True)
    print(r.stdout.strip(), "(через %s c после запроса)" % m.get("_dt"))
    if r.stderr.strip():
        print(r.stderr.strip(), file=sys.stderr)
    return r.returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port")
    ap.add_argument("--ble", action="store_true", help="по Bluetooth LE вместо USB-serial")
    sub = ap.add_subparsers(dest="c", required=True)
    p = sub.add_parser("pubkey"); p.add_argument("--save", action="store_true"); p.set_defaults(f=cmd_pubkey)
    g = sub.add_parser("sign")
    g.add_argument("--kind", required=True, choices=["answer", "perm", "go", "order"])
    g.add_argument("--id", required=True); g.add_argument("--text", required=True)
    g.add_argument("--ttl", type=int, default=300); g.add_argument("--timeout", type=float, default=70)
    g.add_argument("--save-response", metavar="PATH", help="записать полный подписанный ответ устройства (JSON) до verify")
    g.set_defaults(f=cmd_sign)
    a = ap.parse_args()
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
