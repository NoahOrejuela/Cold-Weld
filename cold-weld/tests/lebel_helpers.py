"""Shared fixtures for the Lebel tests: write profiles into a temp folder, run one decoy in-process on an ephemeral port."""
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True  # importing Lebel from the data folder must not leave __pycache__ in it
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"  # nor may the `python -m lebel` children the fleet tests start
ROOT = Path(__file__).resolve().parent.parent / "cold_weld" / "data" / "operator" / "scripts" / "lib"  # holds lebel/
sys.path.insert(0, str(ROOT))

from lebel import fleet, profile as prof  # noqa: E402
from lebel.decoy import Runtime  # noqa: E402
from lebel.telemetry import Telemetry  # noqa: E402

HTTP = '''schema = 2
kind = "http"
name = "{name}"
port = 0
banner = "nginx/1.18.0"
[[route]]
path = "/"
body = "home"
[[route]]
path = "/.env"
type = "text/plain"
event = "hit"
body = "KEY=AKIA{{canary}}"
[[route]]
path = "/login"
methods = ["POST"]
status = 401
body = "no"
'''


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name: str, text: str) -> Path:
        path = self.tmp / name
        path.write_text(text, encoding="utf-8")
        return path

    def profile(self, text: str, name="p.toml", canary="AHTEST01", **kw):
        return prof.load_profile(self.write(name, text), canary, **kw)

    def live(self, profile, canaries=None):
        d = Live(self.tmp, profile, canaries)
        self.addCleanup(d.close)
        return d


class Live:
    """One decoy, built by the real server factory, served from a thread on 127.0.0.1:<ephemeral>."""

    def __init__(self, tmp: Path, profile, canaries=None):
        self.log = tmp / f"tele-{profile.name}.jsonl"
        self.tele = Telemetry(str(self.log), hive="test")
        self.rt = Runtime(profile, self.tele, canaries or [profile.canary])
        self.srv = fleet.BUILDERS[profile.kind]("127.0.0.1", self.rt)
        self.rt.on_shutdown = self.srv.shutdown
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    # http
    def get(self, path, ua="curl/8", method="GET", data=None, headers=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method, data=data,
                                     headers={"User-Agent": ua, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.read().decode()
        except urllib.error.HTTPError as e:
            e.close()
            return f"HTTP{e.code}"
        except Exception:
            return "DOWN"

    def raw(self, payload: bytes, wait=0.3, read=True) -> bytes:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=3)
        try:
            out = b""
            for chunk in (payload if isinstance(payload, list) else [payload]):
                s.sendall(chunk)
                time.sleep(0.05)
            time.sleep(wait)
            s.shutdown(socket.SHUT_WR)
            if read:
                s.settimeout(2)
                while True:
                    try:
                        b = s.recv(65536)
                    except OSError:
                        break
                    if not b:
                        break
                    out += b
            return out
        finally:
            s.close()

    def events(self, *, settle=0.2):
        time.sleep(settle)
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def close(self):
        try:
            self.srv.shutdown()
        except Exception:
            pass
        self.srv.server_close()


def wait_for(cond, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False
