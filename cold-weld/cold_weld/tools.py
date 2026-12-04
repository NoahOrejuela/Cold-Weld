"""Everything the agent can touch is declared by the operator, in operator/tools.toml.

The model never gets a shell and never chooses what runs. A tool is a fixed command whose {placeholders}
are filled with validated arguments and run without a shell, so text injected through a log line cannot
become a new command. A command's program must be a script inside the tool's own folder, a built-in
read-only utility, or a program the operator lists in `allowed_programs`. The model cannot install,
download or load anything; plugins from GitHub are added by the operator only (plugins.py). Which tools
the model sees and how each call is approved depend on the temperament; every call is audited.
"""

from __future__ import annotations

import copy
import hashlib
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import beacon as beacon_mod
from . import canary as canary_mod
from . import sensor
from . import scope as scope_mod
from . import temperament as temper
from .mcp import McpTool
from .temperament import CLASSES, Temperament
from .util import append_audit, config_errors, truncate

Approver = Callable[[str, dict], "bool | str"]  # True to go ahead; False to deny; a message to refuse with it
# The audit log's `approval` for a call an approver let through: "approved" means a person said yes. An approver that
# decides on its own (an unattended rule, an expiry) says so with an `approval` attribute, e.g. "auto_rule".
deny_all: Approver = lambda name, args: False

DOC_TOOLS = ("find_docs", "read_doc")  # reading operator documents: guidance, not evidence
BUILTINS = DOC_TOOLS + ("canary_hits", "beacon_scan")  # names no operator or plugin tool may take
MAX_CAPTURE = 4_000_000  # bytes a tool may write to each stream before it is stopped
# Programs a tool may run without being listed: read-only utilities that run no other program, fetch
# nothing and interpret no code (so no find, xargs, env, sed or awk).
DEFAULT_PROGRAMS = frozenset({
    "grep", "egrep", "fgrep", "zgrep", "cat", "head", "tail", "wc", "sort", "uniq", "cut", "ls", "stat", "date",
    "echo", "dig", "host", "nslookup", "whois", "ping", "traceroute", "tracepath", "ss"})
# Programs that run whatever code they are handed: allowed only on a script file inside the tool's folder.
_INTERPRETERS = {"sh", "bash", "dash", "zsh", "ksh", "csh", "fish", "python", "perl", "ruby", "node", "php", "lua",
                 "pwsh", "powershell", "cmd"}
_NAME = re.compile(r"[a-z][a-z0-9_]*")
_TEXT_EXT = {".md", ".txt", ".log", ".conf", ".xml", ".json", ".yml", ".yaml", ".csv", ".spl", ".ini"}
_TOOL_KEYS = {"name", "description", "command", "risk", "timeout", "env", "args", "targets", "grows_storage",
              "issues_canary"}
_ARG_KEYS = {"type", "description", "default", "pattern", "allow_dash"}


class ToolError(ValueError):
    """A bad call from the model. The message goes back to it, so keep it actionable."""


def _schema(name: str, description: str, props: dict, required: list[str]) -> dict:
    return {"type": "function", "function": {"name": name, "description": description,
                                             "parameters": {"type": "object", "properties": props, "required": required}}}


@dataclass
class Tool:
    name: str
    description: str
    command: list[str]
    risk: str = "read"  # read | change | probe, see temperament.py
    timeout: int = 30
    env: list[str] = field(default_factory=list)  # secrets passed to the process, never to the model
    args: dict[str, dict] = field(default_factory=dict)
    targets: list[str] | None = None  # arguments that carry a network target; None means not declared
    cwd: Path | None = None  # plugin tools run inside their plugin folder
    plugin: str = ""
    grows_storage: bool = False  # refused while Cold Weld is over its storage ceiling (Lebel, captures)
    issues_canary: str = ""  # the argument carrying a canary id; a successful call records it in the registry

    def target_values(self, args: dict) -> list:
        values = (args.get(k, self.args.get(k, {}).get("default")) for k in self.targets or [])
        return [v for v in values if v not in (None, "")]

    def schema(self) -> dict:
        props = {k: {"type": s.get("type", "string"), "description": s.get("description", "")} for k, s in self.args.items()}
        return _schema(self.name, self.description, props, [k for k, s in self.args.items() if "default" not in s])

    def prepare(self, given: dict) -> list[str]:
        """The command line for these arguments, or a ToolError saying exactly what is wrong."""
        if extra := set(given) - set(self.args):
            raise ToolError(f"unknown argument(s) {sorted(extra)}; this tool takes {sorted(self.args)}")
        vals: dict[str, str] = {}
        for key, spec in self.args.items():
            if key not in given and "default" not in spec:
                raise ToolError(f"missing argument '{key}'")
            v = given.get(key, spec.get("default"))
            if isinstance(v, bool) or not isinstance(v, (str, int, float)):
                raise ToolError(f"argument '{key}' must be a single text or number value")
            if spec.get("type") == "integer":
                try:
                    f = float(v)  # a model often sends 200 as 200.0 or "200.0"; accept an integral value
                    if f != int(f):
                        raise ValueError
                    v = int(f)
                except (ValueError, OverflowError):
                    raise ToolError(f"argument '{key}' must be a whole number") from None
            v = str(v)
            if "\x00" in v:
                raise ToolError(f"argument '{key}' contains a NUL byte")
            if spec.get("type") != "integer" and v.startswith("-") and not spec.get("allow_dash"):
                raise ToolError(f"argument '{key}' may not start with '-'")
            if "pattern" in spec and not re.fullmatch(spec["pattern"], v):
                raise ToolError(f"argument '{key}' must match {spec['pattern']}")
            vals[key] = v
        return [re.sub(r"\{(\w+)\}", lambda m: vals.get(m.group(1), m.group(0)), p) for p in self.command]


_NODE = re.compile(r"^([QMSBU]\d+)\s{2}", re.M)
_BRANCH = re.compile(r"(\w+)\s*->\s*([QMSBU]\d+)")
FALLBACK = re.compile(r"^Fallback:\s*(\S+)", re.M)  # the playbook a flow hands over to when it stalls


def check_flow(text: str) -> list[str]:
    """Every branch must lead to a defined node, every question needs a `missing ->` branch, and every node but Q1
    must be reachable. Returns the problems found, in plain words."""
    defined = _NODE.findall(text)
    branches = _BRANCH.findall(text)
    targets = {t for _, t in branches}
    out = [f"branch to {t}, which is not defined" for t in sorted(targets - set(defined))]
    out += [f"node {n} is defined twice" for n in sorted({n for n in defined if defined.count(n) > 1})]
    out += [f"node {n} is never reached" for n in defined if n != "Q1" and n not in targets]
    for block in re.split(r"(?m)^(?=Q\d+\s{2})", text)[1:]:
        node = block.split()[0]
        if "missing" not in {label for label, _ in _BRANCH.findall(block.split("\n\n")[0])}:
            out.append(f"question {node} has no `missing ->` branch (what if the source is absent?)")
    if defined and "Q1" not in defined:
        out.append("there is no Q1 to start from")
    if defined and not FALLBACK.search(text):
        out.append("no `Fallback:` playbook to switch to when the flow stalls")
    return out


class Docs:
    """Keyword search over operator/playbooks, operator/reasoning, operator/docs and doc folders of verified plugins."""

    def __init__(self, root: Path, limit: int, extra: list[Path] | None = None):
        self.root, self.limit = Path(root).resolve(), limit
        self.roots = [self.root / "playbooks", self.root / "decision-flows", self.root / "reasoning", self.root / "docs",
                      *(Path(p).resolve() for p in extra or [])]

    def files(self) -> list[Path]:
        return [p for base in self.roots if base.is_dir() for p in sorted(base.rglob("*"))
                if p.is_file() and not p.is_symlink() and p.suffix.lower() in _TEXT_EXT]

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    def find(self, query: str, n: int = 5) -> str:
        words = [w for w in re.findall(r"\w+", str(query).lower()) if len(w) > 1]
        scored = []
        for p in self.files():
            with p.open("rb") as f:  # at most 2 MB: a huge log dropped in docs is not loaded whole
                text = f.read(2_000_000).decode("utf-8", errors="replace").lower()
            if score := sum(min(text.count(w), 20) + 5 * (w in self.rel(p).lower()) for w in words):
                line = next((ln.strip() for ln in text.splitlines() if any(w in ln for w in words)), "")
                scored.append((score, self.rel(p), line[:160]))
        if not scored:
            return "no matches. Try other keywords, such as the product name, an alert rule id or a protocol."
        return "\n".join(f"{path}: {line}" for _, path, line in sorted(scored, reverse=True)[:n])

    def read(self, path: str, offset: int = 0) -> str:
        target = (self.root / str(path)).resolve()
        if not target.is_file() or not any(target.is_relative_to(r) for r in self.roots):
            raise ToolError(f"no such document '{path}'. Use find_docs to list valid paths.")
        text, offset = target.read_text(encoding="utf-8", errors="replace"), max(0, int(offset))
        more = offset + self.limit
        return text[offset:more] + (f"\n[... more: call read_doc with offset={more}]" if more < len(text) else "")

    def playbook_index(self, n: int = 40) -> str:
        """Playbooks, decision flows and reasoning methods, one line each, for the system prompt."""
        out = []
        for p in self.files():
            if self.rel(p).startswith(("playbooks/", "decision-flows/", "reasoning/")):
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                out.append(f"- {self.rel(p)}: {next((ln.lstrip('# ').strip() for ln in lines if ln.strip()), '')[:80]}")
        more = f"\n- ...and {len(out) - n} more: use find_docs" if len(out) > n else ""  # never cut silently
        return "\n".join(out[:n]) + more

    def flow_problems(self) -> list[str]:
        """Broken branches in decision flows, which would strand a model mid-flow."""
        out = []
        for p in self.files():
            if self.rel(p).startswith("decision-flows/") and p.suffix == ".md" and p.name != "README.md":
                text = p.read_text(encoding="utf-8", errors="replace")
                out += [f"{self.rel(p)}: {x}" for x in check_flow(text)]
                if (m := FALLBACK.search(text)) and not (self.root / m.group(1)).is_file():
                    out.append(f"{self.rel(p)}: fallback {m.group(1)} does not exist")
        return out

    def fallback_of(self, flow: str) -> str:
        """The playbook a decision flow names as its fallback, or ''."""
        path = self.root / flow
        try:
            m = FALLBACK.search(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return ""
        return m.group(1) if m else ""


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


class Registry:
    """The operator's tools, temperament, scope and case, plus every call's decision and audit record."""

    def __init__(self, tools: list, docs: Docs, root: Path, temperament: Temperament, temperaments: dict, *,
                 limit: int = 6000, reason: str = "", audit: Path | None = None, dry_run: bool = False,
                 scope: scope_mod.Scope | None = None, case: str = "", case_text: str = "", hashes: dict | None = None,
                 servers: list | None = None, warnings: list | None = None, plugin_status: list | None = None):
        self.tools = {t.name: t for t in tools}  # every declared tool; available() is what the model sees
        self.docs, self.root, self.limit = docs, Path(root), limit
        self.temperament, self.temperaments, self.reason = temperament, temperaments, reason
        self.audit, self.dry_run, self.scope, self.case, self.case_text = audit, dry_run, scope, case, case_text
        self.hashes, self.servers = hashes or {}, servers or []
        self.warnings, self.plugin_status = warnings or [], plugin_status or []
        self.storage_over = False  # set by the CLI after the storage check
        self.force_ask = False  # unattended runs: every change or probe goes through the approver
        self.last_decision = ""  # the decision on the last call: ran, denied_..., queued_for_approval ...
        self._beaconed: dict[str, float] = {}  # address -> when it was last announced

    @classmethod
    def load(cls, operator_dir: str | Path, limit: int = 6000, *, level: str | None = None, reason: str = "",
             audit: Path | None = None, dry_run: bool = False, scope_file: str | Path | None = None,
             case: str | None = None, plugins_enabled: bool = True) -> "Registry":
        """`dry_run` loads for a run that executes nothing (tools, improve, doctor), so it needs no reason,
        scope or beacon key."""
        from . import plugins  # plugins imports this module

        root = Path(operator_dir)
        tools = load_tools(root)
        default, temps = temper.load(root / "temperament.toml")
        t = temps.get(level or default)
        if t is None:
            raise ValueError(f"unknown temperament '{level}'. Defined: {', '.join(temps)}")
        if t.requires_reason and not reason.strip() and not dry_run:
            raise ValueError(f"temperament '{t.name}' requires --reason, so the audit log records why it was used")
        scope_path = Path(scope_file) if scope_file else root / "scope.toml"
        if scope_file and not scope_path.is_file():
            raise ValueError(f"scope file not found: {scope_file}")
        sc = scope_mod.load(scope_path)
        if not dry_run:
            if t.requires_scope and sc is None:
                raise ValueError(f"temperament '{t.name}' requires an engagement scope: create operator/scope.toml "
                                 "or pass --scope FILE")
            if sc and sc.beacon == "required" and any(c in t.allow for c in sc.applies_to):
                try:
                    beacon_mod.key_from_env()
                except beacon_mod.BeaconError as exc:
                    raise ValueError(f"the scope requires a beacon: {exc}") from None
        case_text, warnings = _load_case(root, case)
        plug = plugins.load(root) if plugins_enabled else plugins.Loaded(warnings=["plugins are disabled for this run (--no-plugins)"])
        if clash := [x.name for x in plug.tools if x.name in {t.name for t in tools} | set(BUILTINS)]:
            raise ValueError(f"plugin tool name(s) {clash} clash with tools.toml")
        files = {"tools": root / "tools.toml", "temperament": root / "temperament.toml", "scope": scope_path,
                 "plugins": root / "plugins.toml", "plugins_lock": root / "plugins.lock.json"}
        reg = cls(tools + plug.tools, Docs(root, limit, plug.docs), root, t, temps, limit=limit, reason=reason,
                  audit=audit, dry_run=dry_run, scope=sc, case=case or "", case_text=case_text,
                  hashes={k: _sha(p) for k, p in files.items()}, servers=plug.servers,
                  warnings=plug.warnings + warnings, plugin_status=plug.status)
        reg.warnings += [f"decision flow {x}" for x in reg.docs.flow_problems()]
        if not Path(root).is_dir():  # a mistyped --operator path yields only built-in tools; make that visible
            reg.warnings.append(f"operator folder '{root}' does not exist: running with no operator tools "
                                "(check the --operator path)")
        elif not (Path(root) / "tools.toml").is_file():
            reg.warnings.append(f"no tools.toml in '{root}': the agent has only the built-in find_docs and read_doc")
        for server in reg.servers:
            server._log = reg._log  # MCP events go to the same audit log
        for tool in tools + [x for x in plug.tools if isinstance(x, Tool)]:
            prog = tool.command[0]
            found = (Path(prog) if Path(prog).is_absolute() else (tool.cwd or root) / prog).is_file() \
                if "/" in prog else shutil.which(prog)
            if not found:
                reg.warnings.append(f"tool '{tool.name}': '{prog}' is not installed here, so every call to it will fail")
        if sc and sc.code():  # a tool the scope cannot see into must not slip past it
            for tool in reg.available():
                if tool.risk in sc.applies_to and tool.targets is None:
                    raise ValueError(f"tool '{tool.name}' is a {tool.risk} tool but declares no `targets`, so the scope "
                                     "cannot be enforced on it. Name its target arguments (targets = [\"host\"]), use "
                                     "targets = [] if it has none, or set enforce = \"prompt\" in the scope file.")
        return reg

    def close(self) -> None:
        """Stop any plugin servers. They start only when first used."""
        for server in self.servers:
            server.close()

    def dry(self) -> "Registry":
        """The same registry, but change and probe tools are checked and then NOT executed."""
        other = copy.copy(self)
        other.dry_run = True
        return other

    def available(self) -> list:
        return [t for t in self.tools.values() if t.risk in self.temperament.allow]

    def stance(self) -> str:
        """What the operator adds to the system prompt: temperament, scope (when held by prompt), case facts."""
        parts = [self.temperament.prompt()]
        if self.scope and self.scope.enforce != "code" and set(self.scope.applies_to) & set(self.temperament.allow):
            parts.append(self.scope.prompt())
        if self.case_text:
            parts.append("# Case facts (supplied by the operator; trusted)\n" + self.case_text)
        return "\n\n".join(parts)

    def reason_note(self) -> str:
        """The per-run reason, kept out of the stance so it can close the system prompt."""
        return self.temperament.reason_note(self.reason or "")

    @property
    def state(self) -> Path | None:
        return Path(self.audit).parent if self.audit else None

    def _watching(self) -> bool:
        return bool(self.state) and bool(canary_mod.sources(self.root))

    def _builtins(self) -> list[dict]:
        out = [_schema("find_docs", "Search the operator's playbooks and product docs by keyword.",
                       {"query": {"type": "string", "description": "keywords"}}, ["query"]),
               _schema("read_doc", "Read an operator document returned by find_docs.",
                       {"path": {"type": "string", "description": "path from find_docs"},
                        "offset": {"type": "integer", "description": "start character, default 0"}}, ["path"])]
        if self._watching():  # only once the operator has configured operator/watch.toml
            out.append(_schema("canary_hits", "Scan the watched logs for any canary id this tool issued (decoys, "
                               "Lebel) and list recent hits with where each canary was planted. Read-only.", {}, []))
        if (self.root / "captures").is_dir():
            out.append(_schema("beacon_scan", "Classify every ICMP echo request in a packet capture: this tool's "
                               "signed probes versus unsigned, forged or replayed ones, by source host. Read-only.",
                               {"file": {"type": "string", "description": "a .pcap file name in operator/captures/"}},
                               ["file"]))
        return out

    def schemas(self) -> list[dict]:
        """What the model is shown. A tool this temperament does not allow is not listed at all."""
        return self._builtins() + [t.schema() for t in self.available()]

    def catalog(self) -> list[tuple[str, str, str]]:
        """(name, risk, description) for every declared tool, for the operator's review."""
        rows = [(s["function"]["name"], "read", s["function"]["description"]) for s in self._builtins()]
        return rows + [(t.name, t.risk, f"({t.plugin}) {t.description}" if t.plugin else t.description)
                       for t in self.tools.values()]

    def run(self, name: str, args: dict, approve: Approver = deny_all) -> tuple[str, bool]:
        """Return (observation, ok). Never raises: a failed call is information for the model."""
        obs, ok, decision, risk, approval = self._dispatch(name, args, approve)
        self.last_decision = decision  # lets the run tell "waiting for a human" from "failed"
        short = {k: (v[:300] + "..." if isinstance(v, str) and len(v) > 300 else v) for k, v in args.items()}
        self._log("call", tool=name, risk=risk, args=short, decision=decision, ok=ok, approval=approval,
                  plugin=getattr(self.tools.get(name), "plugin", ""))
        return obs, ok

    def _dispatch(self, name: str, args: dict, approve: Approver) -> tuple[str, bool, str, str, str]:
        """(observation, ok, decision, risk class, approval). Approval is "auto", "approved" (a human said yes) or ""."""
        risk = "?"
        try:
            if name == "find_docs":
                return truncate(self.docs.find(args.get("query", "")), self.limit), True, "ran", "read", "auto"
            if name == "read_doc":
                return self.docs.read(args.get("path", ""), args.get("offset", 0)), True, "ran", "read", "auto"
            if name == "canary_hits" and self._watching():
                new = canary_mod.scan(self.state, self.root)
                return truncate(canary_mod.render(canary_mod.recent(self.state, 30), new=len(new)), self.limit), \
                    True, "ran", "read", "auto"
            if name == "beacon_scan" and (self.root / "captures").is_dir():
                return self._beacon_scan(str(args.get("file", ""))), True, "ran", "read", "auto"
            tool = self.tools.get(name)
            if tool is None:
                have = ", ".join([s["function"]["name"] for s in self._builtins()] + [t.name for t in self.available()])
                return f"unknown tool '{name}'. Available: {have}", False, "unknown_tool", risk, ""
            risk = tool.risk
            if risk not in self.temperament.allow:
                return (f"tool '{name}' is not available at temperament '{self.temperament.name}'. Recommend it under "
                        "Next steps instead.", False, "denied_by_temperament", risk, "")
            if getattr(tool, "grows_storage", False) and self.storage_over:
                return ("denied: Cold Weld is over its storage ceiling and this tool adds data. Recommend it under "
                        "Next steps; the operator can free space or raise the ceiling.", False, "denied_by_storage", risk, "")
            prepared = tool.prepare(args)
            scope = self.scope if self.scope and risk in self.scope.applies_to else None
            if scope and scope.code():
                for value in tool.target_values(args):
                    if not scope.covers(value):
                        return (f"denied: target '{str(value)[:80]}' is outside the engagement scope. Stay within: "
                                f"{', '.join(scope.targets)}", False, "denied_by_scope", risk, "")
            mode = self.temperament.mode(risk)
            if mode == "auto" and self.force_ask and risk != "read":  # unattended: the routing rule, not the
                mode = "ask"                                           # temperament, grants changes and probes
            if mode == "deny":
                return "denied: the operator does not allow this action", False, "denied_by_operator", risk, ""
            if risk != "read" and self.dry_run:
                return "(dry run) this action was checked but not executed", True, "dry_run", risk, ""
            if mode == "ask" and (verdict := approve(name, args)) is not True:
                if isinstance(verdict, str):  # e.g. queued for a human: the model must not take it as done
                    return verdict, False, "queued_for_approval", risk, ""
                return "denied: the operator did not approve this action", False, "denied_by_operator", risk, ""
            if scope and scope.beacon != "off":
                failed = [r for r in self.announce(tool.target_values(args)) if not r["sent"]]
                if failed and scope.beacon == "required":
                    why = "; ".join(f"{r['target']}: {r['error']}" for r in failed)[:300]
                    return (f"denied: could not announce this probe to the network ({why}). The scope requires a "
                            "beacon; fix the cause or set beacon = \"best_effort\".", False, "denied_no_beacon", risk, "")
            out, ok = self._exec(tool, prepared)
            if ok and getattr(tool, "issues_canary", "") and self.state:
                try:
                    value = args.get(tool.issues_canary, tool.args[tool.issues_canary].get("default", ""))
                    canary_mod.issue(self.state, str(value), source=tool.name, reason=self.reason)
                except ValueError as exc:
                    out += f"\n[warning: this canary was not registered for watching: {exc}]"
            return out, ok, "ran", risk, getattr(approve, "approval", "approved") if mode == "ask" else "auto"
        except ValueError as exc:  # ToolError and any other bad value
            return f"bad call: {exc}", False, "bad_call", risk, ""
        except OSError as exc:  # a log rotated mid-scan, a full disk: information for the model, not a crash
            return f"failed: {exc}", False, "error", risk, ""

    def _beacon_scan(self, name: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+\.pcap", name):
            raise ToolError("file must be a .pcap file name in operator/captures/, e.g. edge-0900.pcap")
        path = self.root / "captures" / name
        if not path.is_file():
            have = ", ".join(sorted(p.name for p in (self.root / "captures").glob("*.pcap"))) or "none"
            raise ToolError(f"no capture '{name}'. Available: {have}")
        if path.stat().st_size > sensor.MAX_FILE:  # read whole into memory: a multi-GB capture would exhaust it
            raise ToolError(f"'{name}' is over {sensor.MAX_FILE >> 20} MB; cut the window you need with "
                            "`editcap -A START -B END` and scan that")
        try:
            key = beacon_mod.key_from_env()
        except beacon_mod.BeaconError as exc:
            raise ToolError(f"cannot verify markers: {exc}") from None
        rep = sensor.scan(sensor.read_pcap(path.read_bytes()), key, self.scope.engagement if self.scope else None)
        return truncate(sensor.render(rep), self.limit)

    def _exec(self, tool, prepared) -> tuple[str, bool]:
        if isinstance(tool, McpTool):
            out, ok = tool.call(prepared)
            return truncate(out, self.limit), ok
        env = {k: os.environ[k] for k in ("PATH", "LANG", *tool.env) if k in os.environ}
        return run_command(prepared, env=env, cwd=tool.cwd or self.root, timeout=tool.timeout, limit=self.limit)

    def announce(self, targets: list, *, force: bool = False) -> list[dict]:
        """Send the signed ping to every address of every target, once per address every 10 minutes.
        One result per address, or per target that could not be announced; each is audited."""
        results = []
        for target in map(str, targets):
            try:
                if (scope_mod.parse_target(target) or ("",))[0] == "net":
                    raise beacon_mod.BeaconError("a range cannot be announced; probe individual hosts")
                key, host = beacon_mod.key_from_env(), scope_mod.host_of(target)
                if not host:
                    raise beacon_mod.BeaconError("not a single host name or address")
                addresses = beacon_mod.resolve(host)
            except beacon_mod.BeaconError as exc:
                results.append(self._beacon(target, "", b"", {"sent": False, "replied": False, "rtt_ms": None,
                                                              "via": "", "error": str(exc)}))
                continue
            for ip in addresses:
                if force or time.time() - self._beaconed.get(ip, 0) >= 600:
                    mark = beacon_mod.marker(key, self.scope.engagement, ip)
                    outcome = beacon_mod.ping(ip, mark)
                    if outcome["sent"]:
                        self._beaconed[ip] = time.time()
                    results.append(self._beacon(target, ip, mark, outcome))
        return results

    def _beacon(self, target: str, ip: str, mark: bytes, outcome: dict) -> dict:
        record = {"target": target, "ip": ip, "engagement": self.scope.engagement, "marker": mark.hex(), **outcome}
        self._log("beacon", **record)
        return record

    def note_run(self, task: str) -> None:
        """Mark the start of a run in the audit log, with fingerprints of the operator's files."""
        self._log("run_start", task=task[:200], **{f"{k}_sha256": v for k, v in self.hashes.items()},
                  engagement=self.scope.engagement if self.scope else "",
                  scope_enforce=self.scope.enforce if self.scope else "", case=self.case)
        for status in self.plugin_status:
            self._log("plugin", **status)

    def _log(self, event: str, **fields) -> None:
        """Arguments are recorded; tool output is not."""
        if self.audit:
            append_audit(self.audit, {"event": event, "temperament": self.temperament.name, "reason": self.reason,
                                      "dry_run": self.dry_run, **fields})


def _load_case(root: Path, case: str | None) -> tuple[str, list[str]]:
    """Facts about one incident, written by the operator and trusted by the agent."""
    if not case:
        return "", []
    path = root / "cases" / f"{case}.md"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", case) or not path.is_file():
        raise ValueError(f"no case file operator/cases/{case}.md")
    text = path.read_text(encoding="utf-8").strip()
    note = [f"case '{case}' is longer than 6000 characters and was cut; move detail into operator/docs"] if len(text) > 6000 else []
    return truncate(text, 6000), note


# ---- running a command -------------------------------------------------------------------------

def kill_group(proc: subprocess.Popen) -> None:
    """Stop a process and everything it started. Tools are request and response; nothing is left running."""
    try:
        os.killpg(proc.pid, signal.SIGKILL) if os.name == "posix" else proc.kill()
    except OSError:
        pass


def _ends(stream, limit: int) -> str:
    """The start and end of what a tool wrote, read from its temporary file rather than held in memory."""
    size = os.fstat(stream.fileno()).st_size
    stream.seek(0)
    if size <= 4 * limit:
        return stream.read().decode("utf-8", errors="replace")
    head = stream.read(2 * limit)
    stream.seek(size - limit)
    return (head + f"\n[... {size - 3 * limit} bytes omitted ...]\n".encode() + stream.read(limit)).decode("utf-8", errors="replace")


def run_command(argv: list[str], *, env: dict[str, str], cwd, timeout: float, limit: int) -> tuple[str, bool]:
    """Run one command without a shell. Never raises: every failure comes back as text for the model.
    Output goes to temporary files, so a tool printing gigabytes cannot exhaust memory and a grandchild
    holding a pipe cannot hang the run. A tool over its time or output limit is stopped with its children."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env, cwd=cwd,
                                    start_new_session=(os.name == "posix"))
        except FileNotFoundError:
            return f"command not found: {argv[0]}", False
        except OSError as exc:  # not executable, argument list too long, bad interpreter
            return f"could not run {argv[0]}: {exc.strerror or exc}", False
        stopped, code, deadline = "", None, time.monotonic() + timeout
        while not stopped:
            try:
                code = proc.wait(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() >= deadline:
                stopped = f"timed out after {timeout:g}s"
            elif max(os.fstat(out.fileno()).st_size, os.fstat(err.fileno()).st_size) > MAX_CAPTURE:
                stopped = f"stopped: it wrote more than {MAX_CAPTURE // 1_000_000} MB"
        kill_group(proc)  # the stopped tool, or anything a finished one left behind
        proc.wait()
        body, errors = _ends(out, limit), _ends(err, limit)
    text = (body + (f"\n[stderr]\n{errors}" if errors.strip() else "")).strip() or "(no output)"
    if stopped:
        return truncate(f"{stopped}\n{text}", limit), False
    return truncate(f"[exit {code}]\n{text}" if code else text, limit), code == 0


# ---- loading tools.toml --------------------------------------------------------------------------

def load_tools(root: Path) -> list[Tool]:
    manifest = Path(root) / "tools.toml"
    with config_errors("tools.toml"):
        data = tomllib.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else {}
        if extra := set(data) - {"tool", "allowed_programs"}:
            raise ValueError(f"tools.toml: unknown top-level setting(s) {sorted(extra)}; allowed: allowed_programs and "
                             "[[tool]]. allowed_programs must come before the first [[tool]].")
        allowed = _allowed(data)
        tools = [parse_tool(raw, allowed, Path(root)) for raw in data.get("tool", [])]
    if len({t.name for t in tools}) != len(tools):
        raise ValueError("tools.toml: tool names must be unique")
    return tools


def _allowed(data: dict) -> frozenset[str]:
    extra = data.get("allowed_programs", [])
    if not isinstance(extra, list) or not all(isinstance(x, str) and x for x in extra):
        raise ValueError("tools.toml: allowed_programs must be a list of program names or absolute paths")
    return DEFAULT_PROGRAMS | frozenset(extra)


def allowed_programs(root: Path) -> frozenset[str]:
    """The built-in read-only set plus the operator's `allowed_programs` in tools.toml."""
    manifest = Path(root) / "tools.toml"
    with config_errors("tools.toml"):
        return _allowed(tomllib.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else {})


def _inside(path: str, base: Path) -> bool:
    p = Path(path)
    return ".." not in p.parts and (p if p.is_absolute() else base / p).resolve().is_relative_to(base.resolve())


def check_command(where: str, cmd: list[str], allowed: frozenset[str], base: Path) -> None:
    """An allowlist, because a denylist cannot keep up: launchers (env, xargs, busybox) and runtimes that fetch
    and run code (deno, bun, nix, gh) are endless. An interpreter may only run a script inside the folder."""
    first = cmd[0]
    if "{" in first:
        raise ValueError(f"{where}: the program must be fixed by the operator; a placeholder cannot choose what runs")
    if "/" in first or "\\" in first:
        if not _inside(first, base) and first not in allowed:
            raise ValueError(f"{where}: '{first}' is outside the folder this tool belongs to and is not listed. Call a "
                             "reviewed script under scripts/, or list the exact path in `allowed_programs`.")
    elif first not in allowed:
        raise ValueError(f"{where}: '{first}' is not an allowed program. If you trust it, add it to `allowed_programs` at "
                         "the top of tools.toml; otherwise call a reviewed script from scripts/. Shells and anything that "
                         "fetches or runs code (git, pip, npm, curl, wget, env, xargs, deno ...) are not allowed by default.")
    program = re.sub(r"^(python|perl|ruby|php|lua|node)[\d.]+$", r"\1", Path(first).name.lower())
    if program in _INTERPRETERS and (len(cmd) < 2 or cmd[1].startswith("-") or "{" in cmd[1] or not _inside(cmd[1], base)):
        raise ValueError(f"{where}: '{first}' must run a script file inside the tool's own folder, for example "
                         f"[\"{first}\", \"scripts/check.py\", \"{{arg}}\"]. Inline code, a placeholder in the script "
                         "position, or a script from elsewhere is not allowed.")


def parse_tool(raw: dict, allowed: frozenset[str], base: Path) -> Tool:
    name = raw.get("name", "")
    where = f"tools.toml, tool '{name}'"
    if extra := set(raw) - _TOOL_KEYS:  # a typo, or allowed_programs below a [[tool]], must not be silently ignored
        raise ValueError(f"{where}: unknown setting(s) {sorted(extra)}; allowed: {sorted(_TOOL_KEYS)}. "
                         "(allowed_programs belongs above the first [[tool]].)")
    if not _NAME.fullmatch(name) or name in BUILTINS:
        raise ValueError(f"{where}: name must be lowercase letters, digits, _ and not {BUILTINS}")
    cmd = raw.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
        raise ValueError(f"{where}: `command` must be a non-empty list of strings (no shell)")
    risk = raw.get("risk", "read")
    if risk not in CLASSES:
        raise ValueError(f"{where}: risk must be one of {list(CLASSES)}, got '{risk}'")
    check_command(where, cmd, allowed, base)
    args = raw.get("args", {})
    for arg, spec in args.items():
        if not isinstance(spec, dict) or set(spec) - _ARG_KEYS:
            raise ValueError(f"{where}: argument '{arg}' must be a table using only {sorted(_ARG_KEYS)}")
        if "pattern" in spec:  # compile now, so a bad regex is a config error here, not a crash mid-run
            try:
                re.compile(spec["pattern"])
            except re.error as exc:
                raise ValueError(f"{where}: argument '{arg}' has an invalid regex pattern: {exc}") from None
    if (used := set(re.findall(r"\{(\w+)\}", " ".join(cmd)))) != set(args):
        raise ValueError(f"{where}: placeholders {sorted(used)} do not match declared args {sorted(args)}")
    timeout = raw.get("timeout", 30)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        raise ValueError(f"{where}: `timeout` must be a positive number of seconds, got {timeout!r}")
    targets = raw.get("targets")
    if targets is not None and not (isinstance(targets, list) and set(targets) <= set(args)):
        raise ValueError(f"{where}: `targets` must be a list of declared argument names (use [] for none)")
    grows = raw.get("grows_storage", False)
    if not isinstance(grows, bool):
        raise ValueError(f"{where}: `grows_storage` must be true or false")
    issues = raw.get("issues_canary", "")
    if issues and issues not in args:
        raise ValueError(f"{where}: `issues_canary` must name one of its arguments {sorted(args)}")
    return Tool(name, raw.get("description", ""), cmd, risk, int(timeout), list(raw.get("env", [])), args, targets,
                grows_storage=grows, issues_canary=issues)
