#!/usr/bin/env python3
"""deadhand: dead man's switch for long-running processes and agents.

  deadhand pair                         trust the device key (once)
  deadhand run --interval 40m --grace 5m [--on-silence stop|pause|none] -- COMMAND ...
  deadhand listen --interval 40m --grace 5m     only receive pulses (use with `deadhand hook`)
  deadhand hook                         Claude Code PreToolUse hook: deny when the last pulse is too old
  deadhand status                       show the last verified pulse

Pulses come from the device over BLE (default) or USB serial, or from a file/stdin for testing.
State lives in $DEADHAND_HOME (default ~/.config/deadhand).
"""
import argparse, base64, glob, json, os, queue, shlex, shutil, signal, subprocess, sys, threading, time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deadhand_core as dc  # noqa: E402

SVC = "5b1c0a40-6d1f-4c52-9a7e-3d0f8f4a21c1"
RX = "5b1c0a41-6d1f-4c52-9a7e-3d0f8f4a21c1"
TX = "5b1c0a42-6d1f-4c52-9a7e-3d0f8f4a21c1"
BLE_NAME = "Cardputer-deadhand"
EXIT_SILENCE = 75


class Log:
    def __init__(self, path, quiet=False):
        self.path, self.quiet = Path(path), quiet
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, msg):
        line = f"{datetime.now().astimezone().isoformat(timespec='seconds')} {msg}"
        with open(self.path, "a") as f:
            f.write(line + "\n")
        if not self.quiet:
            print(f"deadhand: {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------- sources (device -> queue of text lines)
def hello_line(args, arm):
    return json.dumps({"cmd": "hello", "now": int(time.time()), "interval": args.interval_s, "grace": args.grace_s,
                       "id": args.id, "arm": bool(arm)}) + "\n"


class Source(threading.Thread):
    daemon = True

    def __init__(self, args, q, log):
        super().__init__()
        self.args, self.q, self.log, self.stop = args, q, log, threading.Event()
        self.armed_once = False

    def hello(self):
        h = hello_line(self.args, arm=not self.armed_once)
        self.armed_once = True
        return h


class FileSource(Source):
    """Lines from a file or stdin ('-'): for emulators and tests. No hello is sent."""

    def run(self):
        f = sys.stdin if self.args.source_path == "-" else open(self.args.source_path)
        for line in f:
            self.q.put(line.strip())


class SerialSource(Source):
    def run(self):
        import serial
        while not self.stop.is_set():
            try:
                port = self.args.port or next(iter(sorted(glob.glob("/dev/cu.usbmodem*") + glob.glob("/dev/ttyACM*"))), None)
                if not port:
                    raise OSError("no USB serial port found")
                s = serial.Serial()
                s.port, s.baudrate, s.timeout = port, 115200, 0.5
                s.dsrdtr = s.rtscts = s.xonxoff = False
                s.dtr = s.rts = False
                s.open()
                time.sleep(2.0)                      # opening the port resets the board: let it boot
                s.reset_input_buffer()
                s.write(self.hello().encode()); s.flush()
                self.log(f"USB link up on {port}")
                buf = b""
                while not self.stop.is_set():
                    buf += s.read(256)
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        self.q.put(line.decode("utf-8", "replace").strip())
            except (OSError, Exception) as e:      # noqa: BLE001 - reconnect on anything
                self.log(f"USB link down: {e}")
                time.sleep(3)


class BleSource(Source):
    def run(self):
        import asyncio
        from bleak import BleakClient, BleakScanner

        async def session():
            def match(d, adv):
                return SVC in [u.lower() for u in (adv.service_uuids or [])] or adv.local_name == BLE_NAME
            dev = await BleakScanner.find_device_by_filter(match, timeout=15)
            if not dev:
                raise OSError("device not found")
            buf = bytearray()

            def on_notify(_, data):
                buf.extend(data)
                while b"\n" in buf:
                    i = buf.index(b"\n"); line = bytes(buf[:i]).decode("utf-8", "replace"); del buf[:i + 1]
                    self.q.put(line.strip())
            gone = asyncio.Event()
            async with BleakClient(dev, timeout=20, disconnected_callback=lambda _c: gone.set()) as c:
                await c.start_notify(TX, on_notify)
                data = self.hello().encode()
                for i in range(0, len(data), 20):
                    await c.write_gatt_char(RX, data[i:i + 20], response=True)
                self.log("BLE link up")
                while not self.stop.is_set() and not gone.is_set():
                    await asyncio.sleep(0.5)

        while not self.stop.is_set():
            try:
                asyncio.run(session())
            except Exception as e:                 # noqa: BLE001 - reconnect on anything
                self.log(f"BLE link down: {e}")
            time.sleep(3)


def make_source(args, q, log):
    if args.source.startswith("file:"):
        args.source_path = args.source[5:]
        return FileSource(args, q, log)
    return SerialSource(args, q, log) if args.source == "usb" else BleSource(args, q, log)


# ---------------------------------------------------------------- one-shot device commands
def device_query(args, req, want, timeout=20):
    """Send one JSON request over USB or BLE and return the first reply for which want(m) is true."""
    q = queue.Queue()
    src = make_source(args, q, lambda m: print(f"deadhand: {m}", file=sys.stderr))
    if args.source.startswith("file:"):
        raise SystemExit("pair needs a real device (--source ble|usb); use --pub-file for a manual key")
    hello_orig = src.hello
    src.hello = lambda: json.dumps(req) + "\n"
    src.start()
    end = time.time() + timeout
    try:
        while time.time() < end:
            try:
                line = q.get(timeout=0.5)
                m = json.loads(line)
            except (queue.Empty, ValueError):
                continue
            if isinstance(m, dict) and want(m):
                return m
    finally:
        src.stop.set()
    return None


def cmd_pair(a):
    paths = dc.Paths(dc.home_dir())
    if paths.pub.exists() and not a.force:
        print(f"{paths.pub} already exists; use --force to replace the trusted key", file=sys.stderr); return 1
    if a.pub_file:
        d = json.loads(Path(a.pub_file).read_text()); raw_b64 = d["pub"]
    else:
        print("Asking the device for its public key (it must show 'deadhand' on screen)...")
        m = device_query(a, {"cmd": "pubkey"}, lambda m: "pubkey" in m)
        if not m:
            print("no reply from the device", file=sys.stderr); return 2
        raw_b64 = m["pubkey"]
    raw = base64.b64decode(raw_b64)
    if len(raw) != 32:
        print("not a 32-byte ed25519 key", file=sys.stderr); return 1
    fp = dc.signcheck.fingerprint(raw)
    print(f"Device key fingerprint: {fp}")
    print("Compare it with the 'FP' on the device screen (bottom line) before trusting it.")
    if not a.yes and input("Trust this key? [y/N] ").strip().lower() != "y":
        print("not saved"); return 1
    paths.home.mkdir(parents=True, exist_ok=True)
    paths.pub.write_text(json.dumps({"alg": "ed25519", "fingerprint": fp, "pub": raw_b64}, indent=1))
    paths.nonces.unlink(missing_ok=True); paths.state.unlink(missing_ok=True)   # a new key starts a new counter
    print(f"saved {paths.pub}")
    return 0


# ---------------------------------------------------------------- run / listen
def notify(title, body):
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            subprocess.run(["osascript", "-e", f'display notification {json.dumps(body)} with title {json.dumps(title)}'], timeout=5)
        elif shutil.which("notify-send"):
            subprocess.run(["notify-send", title, body], timeout=5)
    except Exception:  # noqa: BLE001
        pass


def killpg(child, sig):
    try:
        os.killpg(child.pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def supervise(a, command):
    paths = dc.Paths(dc.home_dir())
    if not paths.pub.exists():
        print(f"no trusted device key at {paths.pub}: run `deadhand pair` first", file=sys.stderr); return 1
    log = Log(a.log or paths.log, quiet=a.quiet)
    q = queue.Queue()
    now = int(time.time())
    wd = dc.Watchdog(paths, label=a.id, interval=a.interval_s, grace=a.grace_s, start=now)
    src = make_source(a, q, log)
    src.start()

    child = None
    if command:
        child = subprocess.Popen(command, start_new_session=True)
        log(f"started {shlex.join(command)} (pid {child.pid}); interval {dc.fmt_duration(a.interval_s)}, grace {dc.fmt_duration(a.grace_s)}")
        for sg in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sg, lambda s, _f: killpg(child, s))
    else:
        log(f"listening; interval {dc.fmt_duration(a.interval_s)}, grace {dc.fmt_duration(a.grace_s)}")

    state, paused, silenced = "ok", False, False
    while True:
        if child is not None and child.poll() is not None:
            code = EXIT_SILENCE if silenced else child.returncode
            log(f"command exited with {child.returncode}" + (" (stopped for silence)" if silenced else ""))
            return code
        try:
            line = q.get(timeout=0.5)
        except queue.Empty:
            line = None
        now = int(time.time())
        if line:
            kind, info = wd.feed(line, now)
            if kind == "pulse":
                log(f"pulse #{info['ctr']} accepted, next due in {dc.fmt_duration(a.interval_s)}")
                if paused and child is not None:
                    killpg(child, signal.SIGCONT); paused = False; log("pulse received: process resumed")
            elif kind == "reject":
                log(f"pulse rejected ({info.code}: {info.why})")
        st, left = wd.status(now)
        if st == "due" and state == "ok":
            log(f"no pulse for {dc.fmt_duration(a.interval_s)}: press the button within {dc.fmt_duration(left)} or the process will be dealt with")
            if a.notify:
                notify("deadhand", f"Press the button within {dc.fmt_duration(left)}")
        if st == "dead" and state != "dead":
            reason = (f"silence: no valid pulse for {dc.fmt_duration(now - wd.anchor)} "
                      f"(interval {dc.fmt_duration(a.interval_s)} + grace {dc.fmt_duration(a.grace_s)}); action: {a.on_silence}")
            log(reason)
            if a.notify:
                notify("deadhand", reason)
            if a.on_silence_cmd:
                env = dict(os.environ, DEADHAND_REASON=reason, DEADHAND_SILENT_FOR=str(now - wd.anchor))
                subprocess.Popen(a.on_silence_cmd, shell=True, env=env)
            if child is not None and a.on_silence == "stop":
                silenced = True
                log(f"SIGTERM to process group {child.pid}")
                killpg(child, signal.SIGTERM)
                try:
                    child.wait(timeout=a.kill_after_s)
                except subprocess.TimeoutExpired:
                    log(f"still running after {dc.fmt_duration(a.kill_after_s)}: SIGKILL")
                    killpg(child, signal.SIGKILL)
            elif child is not None and a.on_silence == "pause":
                killpg(child, signal.SIGSTOP); paused = True; log("process paused (SIGSTOP); a valid pulse resumes it")
        if st == "ok" and state == "dead" and not paused:
            log("pulse accepted again")
        state = st


def cmd_hook(a):
    paths = dc.Paths(dc.home_dir())
    try:
        sys.stdin.read()
    except Exception:  # noqa: BLE001
        pass
    ok, why = dc.hook_decision(paths, int(time.time()))
    if ok:
        return 0
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                             "permissionDecisionReason": why}}))
    return 0


def cmd_status(a):
    paths = dc.Paths(dc.home_dir())
    ok, why = dc.hook_decision(paths, int(time.time()))
    print(("ALIVE: " if ok else "DEAD: ") + why)
    return 0 if ok else 1


def build_parser():
    p = argparse.ArgumentParser(prog="deadhand", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="c", required=True)

    def common(sp, timing=True):
        sp.add_argument("--source", default="ble", help="ble (default), usb, or file:PATH / file:- for emulated pulses")
        sp.add_argument("--port", help="USB serial port (default: first /dev/cu.usbmodem* or /dev/ttyACM*)")
        sp.add_argument("--id", default="deadhand", help="label inside the pulse (default deadhand)")
        if timing:
            sp.add_argument("--interval", default="40m", help="how long one pulse is good for (default 40m)")
            sp.add_argument("--grace", default="5m", help="extra time after that before acting (default 5m)")
            sp.add_argument("--on-silence", choices=["stop", "pause", "none"], default="stop")
            sp.add_argument("--on-silence-cmd", help="shell command to run on silence (env DEADHAND_REASON)")
            sp.add_argument("--kill-after", default="10s", help="SIGTERM -> SIGKILL delay (default 10s)")
            sp.add_argument("--notify", action="store_true", help="desktop notification when a pulse is due / on silence")
            sp.add_argument("--log", help="log file (default $DEADHAND_HOME/deadhand.log)")
            sp.add_argument("--quiet", action="store_true", help="log to file only")

    r = sub.add_parser("run", help="run COMMAND under the switch"); common(r)
    r.add_argument("command", nargs=argparse.REMAINDER)
    r.set_defaults(f=lambda a: supervise(a, a.command[1:] if a.command[:1] == ["--"] else a.command))
    l = sub.add_parser("listen", help="receive pulses without running anything"); common(l)
    l.set_defaults(f=lambda a: supervise(a, None))
    pr = sub.add_parser("pair", help="trust the device public key"); common(pr, timing=False)
    pr.add_argument("--pub-file"); pr.add_argument("--force", action="store_true"); pr.add_argument("--yes", action="store_true")
    pr.set_defaults(f=cmd_pair)
    h = sub.add_parser("hook", help="Claude Code PreToolUse hook"); h.set_defaults(f=cmd_hook)
    s = sub.add_parser("status", help="show whether the last pulse is still good"); s.set_defaults(f=cmd_status)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    if a.c in ("run", "listen"):
        try:
            a.interval_s, a.grace_s, a.kill_after_s = dc.parse_duration(a.interval), dc.parse_duration(a.grace), dc.parse_duration(a.kill_after)
        except ValueError as e:
            print(e, file=sys.stderr); return 2
        if a.interval_s < 30 or a.interval_s > 86400 or a.grace_s > 3600:
            print("interval must be 30s..24h and grace at most 1h", file=sys.stderr); return 2
        if a.c == "run" and not (a.command[1:] if a.command[:1] == ["--"] else a.command):
            print("usage: deadhand run [options] -- COMMAND ...", file=sys.stderr); return 2
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
