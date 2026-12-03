"""A small MCP client over stdio, plus the tool wrapper the registry uses.

Only stdio is supported: the server is a local process started from a plugin that was pinned and
verified on disk, so no network endpoint is trusted. Both protocol eras are spoken:

  modern  (2026-07-28+)  stateless; every request carries its version in `_meta`
  legacy  (2025-11-25-)  an `initialize` handshake first

Era is found by probing `server/discover` and falling back to `initialize` on any other answer,
as the spec's stdio section prescribes. The client declares no capabilities, so a server has
nothing to ask of it: sampling, roots and elicitation are refused.
"""

from __future__ import annotations

import collections
import hashlib
import itertools
import json
import os
import queue
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import __version__

MODERN, LEGACY = "2026-07-28", "2025-11-25"
_META = "io.modelcontextprotocol/"
_UNSUPPORTED_VERSION = -32022
MAX_LINE = 8_000_000  # one protocol message; a server that sends more is misbehaving
MAX_ARGS_JSON = 20_000
MAX_QUEUED = 1_000  # unread lines held; past this the server waits, instead of our memory growing


class McpError(RuntimeError):
    def __init__(self, message: str, code: int | None = None, data=None):
        super().__init__(message)
        self.code, self.data = code, data


def definition_hash(tool: dict) -> str:
    """Fingerprint of what the model is told about a tool. A change after review disables the tool."""
    core = {"name": tool.get("name"), "description": tool.get("description", ""),
            "inputSchema": tool.get("inputSchema") or {}}
    return hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class McpServer:
    def __init__(self, name: str, argv: list[str], cwd: Path, env: dict[str, str], *, timeout: float = 60,
                 probe_timeout: float = 5, pins: dict[str, str] | None = None,
                 log: Callable[..., None] | None = None):
        self.name, self.argv, self.cwd, self.env = name, argv, Path(cwd), env
        self.timeout, self.probe_timeout = timeout, probe_timeout
        self.pins = pins or {}  # tool name -> reviewed definition hash
        self.changed: set[str] = set()  # pinned tools whose live definition no longer matches
        self.live: dict[str, dict] = {}
        self.era, self.version, self.info = "", "", {}
        self._log = log or (lambda *a, **k: None)
        self._proc: subprocess.Popen | None = None
        self._err_thread: threading.Thread | None = None
        self._eof = False  # the server's output ended; it is gone even if the OS has not reaped it yet
        self._lines: queue.Queue = queue.Queue(MAX_QUEUED)
        self._stderr: collections.deque = collections.deque(maxlen=40)
        self._ids = itertools.count(1)

    # ---- process ------------------------------------------------------------------------

    def _start(self) -> None:
        env = {k: os.environ[k] for k in ("PATH", "LANG") if k in os.environ}
        env.update(self.env)
        env["PYTHONDONTWRITEBYTECODE"] = "1"  # a plugin folder is fingerprinted; keep it unchanged
        self._lines = queue.Queue(MAX_QUEUED)
        self._eof = False
        try:
            self._proc = subprocess.Popen(
                self.argv, cwd=self.cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", bufsize=1,
                start_new_session=(os.name == "posix"))
        except OSError as exc:
            raise McpError(f"could not start {self.argv[0]}: {exc}") from None
        threading.Thread(target=self._read_stdout, args=(self._proc, self._lines), daemon=True).start()
        self._err_thread = threading.Thread(target=self._read_stderr, args=(self._proc,), daemon=True)
        self._err_thread.start()

    @staticmethod
    def _read_stdout(proc, lines: queue.Queue) -> None:
        """Bound to one process and its own queue, so a dead server cannot write into a restarted one's."""
        while True:
            try:
                line = proc.stdout.readline(MAX_LINE + 1)
            except (ValueError, OSError):  # stream closed under us during shutdown
                line = ""
            if not line:
                lines.put(None)
                return
            if len(line) > MAX_LINE:
                lines.put(McpError("server sent a message larger than the limit"))
                return
            lines.put(line)

    def _read_stderr(self, proc) -> None:
        try:
            for line in proc.stderr:
                self._stderr.append(line.rstrip()[:300])
        except (ValueError, OSError):
            pass

    def _tail(self) -> str:
        if self._err_thread:
            self._err_thread.join(timeout=0.5)  # ends at EOF, so a crashed server's last words are captured
        return (" Server said: " + " | ".join(list(self._stderr)[-3:])) if self._stderr else ""

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if not proc:
            return
        if proc.poll() is None:
            try:
                proc.stdin.close()
                proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                for sig in (signal.SIGTERM, signal.SIGKILL) if os.name == "posix" else (None,):
                    try:
                        os.killpg(proc.pid, sig) if sig else proc.kill()
                        proc.wait(timeout=2)
                        break
                    except (OSError, subprocess.TimeoutExpired):
                        continue
        if self._err_thread:
            self._err_thread.join(timeout=1)
        for stream in (proc.stdin, proc.stdout, proc.stderr):  # release the pipes; the process is gone
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    # ---- protocol -----------------------------------------------------------------------

    def _send(self, msg: dict) -> None:
        try:
            self._proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
            self._proc.stdin.flush()
        except (OSError, ValueError, AttributeError):
            raise McpError("server is not running." + self._tail()) from None

    def _meta(self, version: str) -> dict:
        return {_META + "protocolVersion": version,
                _META + "clientInfo": {"name": "cold-weld", "version": __version__},
                _META + "clientCapabilities": {}}

    def _request(self, method: str, params: dict | None, timeout: float) -> dict:
        if self._eof:
            raise McpError("server exited." + self._tail())
        rid = next(self._ids)
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        end = time.monotonic() + timeout
        while True:
            try:
                item = self._lines.get(timeout=max(0.0, end - time.monotonic()))
            except queue.Empty:
                raise McpError(f"{method} timed out after {timeout:g}s") from None
            if item is None:
                self._eof = True
                raise McpError("server exited." + self._tail())
            if isinstance(item, McpError):
                raise item
            try:
                msg = json.loads(item)
            except ValueError:
                continue  # stray output that is not protocol traffic
            if not isinstance(msg, dict):
                continue
            if "method" in msg:  # a notification, or a legacy server asking something of us
                if "id" in msg and self.era != "modern":
                    reply = {"result": {}} if msg["method"] == "ping" else {
                        "error": {"code": -32601, "message": "this client supports no server-initiated requests"}}
                    self._send({"jsonrpc": "2.0", "id": msg["id"], **reply})
                continue
            if msg.get("id") != rid:
                continue  # a late answer to an earlier request, such as a timed-out probe
            if "error" in msg:
                err = msg["error"] if isinstance(msg["error"], dict) else {}
                raise McpError(str(err.get("message", "error")), err.get("code"), err.get("data"))
            result = msg.get("result")
            return result if isinstance(result, dict) else {}

    def _handshake(self) -> None:
        try:
            res = self._request("server/discover", {"_meta": self._meta(MODERN)}, self.probe_timeout)
            versions = [v for v in res.get("supportedVersions", []) if isinstance(v, str) and v >= MODERN]
            if not versions:
                raise McpError("server/discover listed no modern protocol version")
            self.era, self.version = "modern", MODERN if MODERN in versions else max(versions)
            self.info = (res.get("_meta") or {}).get(_META + "serverInfo", {})
            return
        except McpError as exc:
            if self._eof:
                raise  # the server died during the probe; falling back would only wait for nothing
            if exc.code == _UNSUPPORTED_VERSION:  # a modern server that wants a different version
                supported = [v for v in (exc.data or {}).get("supported", []) if isinstance(v, str) and v >= MODERN]
                if not supported:
                    raise McpError("server supports no modern protocol version this client can use") from None
                self.era, self.version = "modern", max(supported)
                return
        # any other answer, or silence, means a legacy server
        res = self._request("initialize", {"protocolVersion": LEGACY, "capabilities": {},
                                           "clientInfo": {"name": "cold-weld", "version": __version__}}, self.timeout)
        self.era, self.version, self.info = "legacy", str(res.get("protocolVersion", LEGACY)), res.get("serverInfo", {})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _params(self, params: dict) -> dict:
        return {**params, "_meta": self._meta(self.version)} if self.era == "modern" else params

    def list_tools(self) -> list[dict]:
        out, cursor = [], None
        for _ in range(20):
            res = self._request("tools/list", self._params({"cursor": cursor} if cursor else {}), self.timeout)
            out += [t for t in res.get("tools", []) if isinstance(t, dict) and isinstance(t.get("name"), str)]
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return out

    def ensure(self) -> None:
        """Start the server if needed, negotiate, and compare live tool definitions with the pins."""
        if self._proc and self._proc.poll() is None and not self._eof:
            return
        self.close()
        self._start()
        try:
            self._handshake()
            self.live = {t["name"]: t for t in self.list_tools()}
        except McpError:
            self.close()
            raise
        self.changed = {n for n, h in self.pins.items() if n in self.live and definition_hash(self.live[n]) != h}
        self.changed |= {n for n in self.pins if n not in self.live}
        self._log("mcp_start", plugin=self.name, era=self.era, version=self.version,
                  server=self.info.get("name", ""), server_version=self.info.get("version", ""),
                  changed=sorted(self.changed))

    def call(self, tool: str, arguments: dict) -> tuple[str, bool]:
        self.ensure()
        if tool in self.changed:
            return ("this tool's definition changed since the operator reviewed it, so it is disabled. "
                    "The operator must run `cold-weld plugin pin` again."), False
        res = self._request("tools/call", self._params({"name": tool, "arguments": arguments}), self.timeout)
        if res.get("resultType") == "input_required":
            return "the server asked for interactive input, which this harness does not support", False
        text = _text(res.get("content"))
        if not text and res.get("structuredContent") is not None:
            text = json.dumps(res["structuredContent"])
        return text or "(no output)", not res.get("isError", False)


def _text(content) -> str:
    out = []
    for item in content if isinstance(content, list) else []:
        kind = item.get("type") if isinstance(item, dict) else None
        if kind == "text":
            out.append(str(item.get("text", "")))
        elif kind == "resource" and isinstance(item.get("resource"), dict) and "text" in item["resource"]:
            out.append(str(item["resource"]["text"]))
        elif kind == "resource_link" and item.get("uri"):
            out.append(f"[link: {item.get('name') or item['uri']} {item['uri']}]")
        else:
            out.append(f"[{kind or 'unknown'} content omitted]")
    return "\n".join(out).strip()


# ---- the tool the registry sees ---------------------------------------------------------------

def _prop(spec) -> dict:
    """Shrink a JSON-schema property to what a small local model needs: type, hint, choices."""
    spec = spec if isinstance(spec, dict) else {}
    out = {"type": spec["type"] if isinstance(spec.get("type"), str) else "string",
           "description": str(spec.get("description", ""))[:200]}
    if isinstance(spec.get("enum"), list):
        out["enum"] = spec["enum"][:30]
    if out["type"] == "array":
        items = spec.get("items") if isinstance(spec.get("items"), dict) else {}
        out["items"] = {"type": items.get("type", "string") if isinstance(items.get("type"), str) else "string"}
    return out


_JSON = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "array": list, "object": dict}


def _coerce(key: str, value, kind: str, enum):
    """Accept what a quantized model plausibly means ("5" for 5, 5 for "5") and reject the rest."""
    if kind == "string" and isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    elif kind == "integer" and isinstance(value, (str, float)) and not isinstance(value, bool):
        try:  # "5", 5.0 and "5.0" all mean 5; 5.5 does not
            f = float(value)
            value = int(f) if f == int(f) else value
        except (ValueError, OverflowError):
            pass
    elif kind == "number" and isinstance(value, str) and re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", value):
        value = float(value)
    elif kind == "boolean" and isinstance(value, str) and value.lower() in ("true", "false"):
        value = value.lower() == "true"
    elif kind in ("array", "object") and isinstance(value, str) and value.strip()[:1] in "[{":
        try:  # small models often send a list or object as its JSON text
            value = json.loads(value)
        except ValueError:
            pass
    want = _JSON.get(kind)
    if want and (not isinstance(value, want) or (isinstance(value, bool) and kind != "boolean")):
        raise ValueError(f"argument '{key}' must be of type {kind}")
    if enum and value not in enum:
        raise ValueError(f"argument '{key}' must be one of {enum}")
    return value


@dataclass
class McpTool:
    name: str  # the name the model sees: <plugin>__<tool>
    remote: str  # the server's own name for it
    description: str  # the reviewed text from the lock file, not whatever the server says today
    input_schema: dict
    risk: str  # assigned by the operator; the server's opinion is never consulted
    plugin: str
    server: McpServer
    patterns: dict[str, str] = field(default_factory=dict)  # operator regexes that scope string arguments
    targets: list[str] | None = None  # arguments that carry a network target; None means not declared

    def target_values(self, args: dict) -> list:
        return [args[k] for k in (self.targets or []) if args.get(k) not in (None, "")]

    def _parameters(self) -> tuple[dict, list]:
        props = self.input_schema.get("properties") if isinstance(self.input_schema.get("properties"), dict) else {}
        req = [r for r in self.input_schema.get("required", []) if isinstance(r, str)]
        return props, req

    def schema(self) -> dict:
        props, req = self._parameters()
        return {"type": "function", "function": {
            "name": self.name, "description": self.description[:400],
            "parameters": {"type": "object", "properties": {k: _prop(v) for k, v in props.items()}, "required": req}}}

    def prepare(self, args: dict) -> dict:
        props, req = self._parameters()
        if not isinstance(args, dict):
            raise ValueError("arguments must be an object")
        args = {k: v for k, v in args.items() if v is not None}  # small models send null for "not given"
        extra = set(args) - set(props)
        if extra:
            raise ValueError(f"unknown argument(s) {sorted(extra)}; this tool takes {sorted(props)}")
        missing = [r for r in req if r not in args]
        if missing:
            raise ValueError(f"missing argument(s) {missing}")
        out = {}
        for key, value in args.items():
            spec = props[key] if isinstance(props[key], dict) else {}
            enum = spec.get("enum") if isinstance(spec.get("enum"), list) else None  # the full list, not the 30 shown
            out[key] = _coerce(key, value, _prop(spec)["type"], enum)
            if key in self.patterns and not (isinstance(out[key], str) and re.fullmatch(self.patterns[key], out[key])):
                raise ValueError(f"argument '{key}' must match {self.patterns[key]}")
        if len(json.dumps(out)) > MAX_ARGS_JSON:
            raise ValueError("arguments are too large")
        return out

    def call(self, prepared: dict) -> tuple[str, bool]:
        try:
            return self.server.call(self.remote, prepared)
        except McpError as exc:
            hint = ""
            if self.risk != "read" and "timed out" in str(exc):
                hint = " The action may still complete. Check the system's state before trying it again."
            return f"plugin server error: {str(exc).rstrip('.')}.{hint}", False
