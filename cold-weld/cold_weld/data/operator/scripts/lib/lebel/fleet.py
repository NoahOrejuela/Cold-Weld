"""The supervisor: every decoy of a hive in one process, one listener thread each, and a state file for `status`.

`run` keeps it in the foreground (systemd, a container, a terminal). `start` launches `run` detached and waits until
every decoy has bound its port or failed, so a taken port is reported to whoever ran `start` instead of vanishing
into a detached process. The state file doubles as the control file: it holds the supervisor's pid.

State file (JSON, rewritten atomically on every change):
    {"lebel": "0.1.0", "pid": 1234, "hive": "name", "bind": "...", "log": "...", "canary": "...",
     "started": "...", "decoys": {"<name>": {"kind": "http", "port": 8080, "state": "up", "reason": "", "since": "..."}}}
Decoy states: starting, up, scuttled (down, will rearm), down, error.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import __version__
from .decoy import Runtime
from .profile import Hive, Profile
from .telemetry import Telemetry, stamp
from . import http_decoy, ssh_decoy, tcp_decoy

BUILDERS = {"http": http_decoy.make_server, "tcp": tcp_decoy.make_server, "ssh": ssh_decoy.make_server}


def write_json_atomic(path: str, data: dict) -> None:
    path = os.path.abspath(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".lebel-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class Supervisor:
    def __init__(self, hive: Hive, state_path: str | None = None):
        self.hive = hive
        self.state_path = state_path
        self.tele = Telemetry(hive.log, int(hive.telemetry_cap_mb * 1024 * 1024), hive=hive.name)
        self.stop_event = threading.Event()
        self._lock = threading.Lock()
        self.servers: dict[str, object] = {}
        self.runtimes: dict[str, Runtime] = {}
        self.threads: list[threading.Thread] = []
        self.state = {"lebel": __version__, "pid": os.getpid(), "hive": hive.name, "bind": hive.bind,
                      "log": os.path.abspath(hive.log), "canary": hive.canary, "started": stamp(),
                      "decoys": {p.name: {"kind": p.kind, "port": p.port, "state": "starting", "reason": "",
                                          "since": stamp()} for p in hive.profiles}}

    # ---- state ----
    def _set(self, name: str, state: str, reason: str = "", **extra) -> None:
        with self._lock:
            self.state["decoys"][name].update(state=state, reason=reason, since=stamp(), **extra)
            if self.state_path:
                try:
                    write_json_atomic(self.state_path, self.state)
                except OSError:  # a full disk must not kill the decoy: telemetry stays the record, status catches up
                    pass

    # ---- one decoy ----
    def _decoy_loop(self, profile: Profile) -> None:
        rt = Runtime(profile, self.tele, self.hive.known_canaries)
        self.runtimes[profile.name] = rt
        first = True
        while not self.stop_event.is_set():
            try:
                srv = BUILDERS[profile.kind](self.hive.bind, rt)
            except OSError as exc:
                reason = f"cannot start on {self.hive.bind}:{profile.port}: {exc.strerror or exc}"
                self.tele.write(decoy=profile.name, kind=profile.kind, port=profile.port, src="-", event="error",
                                canary=profile.canary, reason=reason)
                self._set(profile.name, "error", reason)
                return
            port = srv.server_address[1]  # differs from profile.port only for port 0 (tests)
            self.servers[profile.name] = srv
            if self.stop_event.is_set():  # stop() ran while this listener was being built: it never saw it
                srv.server_close()
                self.servers.pop(profile.name, None)
                break
            rt.on_shutdown = srv.shutdown
            self.tele.write(decoy=profile.name, kind=profile.kind, port=port, src="-",
                            event="up" if first else "rearm", canary=profile.canary)
            self._set(profile.name, "up", bound_port=port)
            first = False
            try:
                srv.serve_forever(poll_interval=0.2)
            finally:
                srv.server_close()
                self.servers.pop(profile.name, None)
            if self.stop_event.is_set() or not rt.scuttled:
                break
            wait = profile.scuttle.rearm_after
            self.tele.flush()
            self.tele.write(decoy=profile.name, kind=profile.kind, port=port, src="-", event="down",
                            canary=profile.canary, reason=rt.scuttle_reason)
            if not wait:
                self._set(profile.name, "down", rt.scuttle_reason)
                return
            self._set(profile.name, "scuttled", f"{rt.scuttle_reason}; rearming in {wait:g}s")
            if self.stop_event.wait(wait):
                break
            rt.reset()
        self.tele.flush()
        self.tele.write(decoy=profile.name, kind=profile.kind, port=profile.port, src="-", event="down",
                        canary=profile.canary, reason="stopped")
        self._set(profile.name, "down", "stopped")

    # ---- the hive ----
    def start(self) -> None:
        """Start every decoy in background threads and return."""
        if self.state_path:
            write_json_atomic(self.state_path, self.state)
        for p in self.hive.profiles:
            t = threading.Thread(target=self._decoy_loop, args=(p,), name=f"decoy-{p.name}", daemon=True)
            t.start()
            self.threads.append(t)

    def wait_ready(self, timeout: float = 5.0) -> dict[str, dict]:
        """Block until no decoy is still starting; return the decoy states."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self._lock:
                if all(d["state"] != "starting" for d in self.state["decoys"].values()):
                    break
            time.sleep(0.02)
        with self._lock:
            return json.loads(json.dumps(self.state["decoys"]))

    def stop(self) -> None:
        self.stop_event.set()
        for srv in list(self.servers.values()):
            threading.Thread(target=srv.shutdown, daemon=True).start()
        for t in self.threads:
            t.join(timeout=5)

    def run(self) -> int:
        """Foreground: start, then wait for SIGTERM/SIGINT (or every decoy to end). Returns an exit code."""
        def _sig(*_):
            self.stop_event.set()
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, _sig)
            signal.signal(signal.SIGINT, _sig)
        self.start()
        states = self.wait_ready()
        if any(d["state"] == "error" for d in states.values()):  # a hive runs whole or not at all
            self.stop()
            return 3
        while not self.stop_event.is_set() and any(t.is_alive() for t in self.threads):
            self.stop_event.wait(0.5)
        self.stop()
        return 0


# ---- detached control (start / status / stop) ------------------------------------------------------------------

def launch(argv_run: list[str], control: str, *, timeout: float = 8.0) -> tuple[int, dict]:
    """Start `lebel run ... --state CONTROL` detached and wait until it reports every decoy up or failed.
    Returns (exit code, state). On any decoy error the supervisor is stopped: a hive starts whole or not at all."""
    if os.path.exists(control):
        try:
            old = json.loads(Path(control).read_text(encoding="utf-8"))
            if pid_alive(int(old.get("pid", 0))) and any(d["state"] in ("up", "scuttled", "starting")
                                                         for d in old.get("decoys", {}).values()):
                return 2, {"error": f"a hive is already running from {control} (pid {old['pid']}); stop it first"}
        except (ValueError, OSError, KeyError, TypeError):
            pass
        os.unlink(control)
    errlog = control + ".err"  # the supervisor's own stderr: crashes land here, not in a pipe nobody reads
    with open(errlog, "wb") as err:
        # -P: never import from the cwd (Cold Weld runs tools from a folder that holds a profile dir named lebel/);
        # -B: write no __pycache__ into the operator folder
        proc = subprocess.Popen([sys.executable, "-B", "-P", "-m", "lebel", *argv_run, "--state", control],
                                start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=err, env={**os.environ, "PYTHONPATH": _pkg_parent()})
    end = time.monotonic() + timeout
    state: dict = {}
    while time.monotonic() < end:
        if os.path.exists(control):
            try:
                state = json.loads(Path(control).read_text(encoding="utf-8"))
            except ValueError:
                state = {}
            decoys = state.get("decoys", {})
            if decoys and all(d["state"] != "starting" for d in decoys.values()):
                break
        if proc.poll() is not None:
            err = Path(errlog).read_text(encoding="utf-8", errors="replace").strip()
            return 3, {**state, "error": f"supervisor exited ({proc.returncode}) {err[-500:]}".strip()}
        time.sleep(0.05)
    else:
        _terminate(proc.pid)
        return 3, {**state, "error": "decoys did not come up in time"}
    if any(d["state"] == "error" for d in state["decoys"].values()):
        _terminate(proc.pid)
        return 3, state
    return 0, state


def _pkg_parent() -> str:
    here = str(Path(__file__).resolve().parent.parent)
    extra = os.environ.get("PYTHONPATH", "")
    return here + (os.pathsep + extra if extra else "")


def _terminate(pid: int, wait: float = 5.0) -> bool:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    end = time.monotonic() + wait
    while time.monotonic() < end:
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return True
        except ChildProcessError:
            if not pid_alive(pid):
                return True
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return True


def read_state(control: str) -> dict:
    state = json.loads(Path(control).read_text(encoding="utf-8"))
    alive = pid_alive(int(state.get("pid", 0)))
    state["running"] = alive
    if not alive:  # the supervisor is gone: whatever the file last said, nothing is listening
        for d in state.get("decoys", {}).values():
            if d["state"] in ("up", "starting", "scuttled"):
                d["state"], d["reason"] = "down", "supervisor not running"
    return state


def stop_hive(control: str) -> tuple[bool, dict]:
    state = json.loads(Path(control).read_text(encoding="utf-8"))
    pid = int(state.get("pid", 0))
    if not pid or not pid_alive(pid):
        return False, read_state(control)
    _terminate(pid)
    return True, read_state(control)
