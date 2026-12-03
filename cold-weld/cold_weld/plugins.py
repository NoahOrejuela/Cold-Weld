"""Plugins: third-party code from GitHub, pinned, verified and enabled only by the operator.

A repository supplies FILES and nothing else. It never describes itself to the harness, so it cannot
claim a safe risk class or ask for permissions. The operator writes operator/plugins.toml to say which
parts to use:

    [[plugin]]
    name = "wazuh_mcp"
    source = "github:OWNER/REPO"                 # written by `cold-weld plugin add`
    commit = "<40-character SHA>"                # pinned
    docs = ["docs"]                              # folders made searchable (optional)
    [plugin.mcp]                                 # a stdio MCP server in the repo (optional)
    command = ["python3", "server.py"]           # python3 must be in allowed_programs (tools.toml)
    env = ["WAZUH_URL", "WAZUH_TOKEN"]
    [plugin.mcp.tools]                           # allowlist; the risk is yours, not the server's
    search_alerts = "read"
    create_rule = { risk = "change", args = { name = "[A-Za-z0-9_.]+" } }
    [[plugin.tool]]                              # command tools using the repo's scripts (optional)
    name = "check"                               # same fields as tools.toml; runs in the plugin folder
    command = ["scripts/check.sh", "{host}"]

plugins.lock.json records the commit, a fingerprint of the installed files, and the reviewed definition
of every allowed MCP tool. A plugin whose files no longer match is not loaded.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import github
from .mcp import McpServer, McpTool, definition_hash
from .tools import CLASSES, allowed_programs, check_command, parse_tool
from .util import config_errors

_NAME = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*")
_TOP, _PLUGIN = {"allowed_owners", "plugin"}, {"name", "source", "commit", "docs", "mcp", "tool"}
_MCP = {"command", "env", "timeout", "probe_timeout", "tools"}
_STUB = '''
[[plugin]]
name = "{name}"
source = "github:{owner}/{repo}"
commit = "{sha}"
# docs = ["docs"]                 # folders in the repo to make searchable
#
# [plugin.mcp]                    # if the repo is a stdio MCP server
# command = ["python3", "server.py"]
# env = []                        # names of environment variables to pass to it
# [plugin.mcp.tools]              # only tools listed here exist for the model; you assign the risk
# some_tool = "read"              # read | change | probe
'''


@dataclass
class PluginCfg:
    name: str
    owner: str
    repo: str
    commit: str
    docs: list[str] = field(default_factory=list)
    mcp: dict | None = None
    tools: list[dict] = field(default_factory=list)


@dataclass
class Loaded:
    tools: list = field(default_factory=list)
    docs: list[Path] = field(default_factory=list)
    servers: list[McpServer] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    status: list[dict] = field(default_factory=list)  # one entry per plugin, for the review view and audit log


def _paths(root: Path) -> tuple[Path, Path, Path]:
    root = Path(root)
    return root / "plugins.toml", root / "plugins.lock.json", root / "plugins"


def read_lock(root: Path) -> dict:
    lock = _paths(root)[1]
    data = json.loads(lock.read_text(encoding="utf-8")) if lock.is_file() else {"version": 1}
    data.setdefault("plugins", {})
    return data


def write_lock(root: Path, data: dict) -> None:
    lock = _paths(root)[1]
    tmp = lock.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(lock)


def load_config(root: Path) -> tuple[list[str], list[PluginCfg]]:
    """(allowed owners, plugins). Strict: a typo is an error, never a silently ignored setting."""
    cfg_path, _, plug_dir = _paths(root)
    if not cfg_path.is_file():
        return [], []
    with config_errors("plugins.toml"):
        data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        if set(data) - _TOP:
            raise ValueError(f"plugins.toml: unknown setting(s) {sorted(set(data) - _TOP)}")
        owners, allowed, out = list(data.get("allowed_owners", [])), allowed_programs(root), []
        for raw in data.get("plugin", []):
            name = raw.get("name", "")
            where = f"plugins.toml, plugin '{name}'"
            if set(raw) - _PLUGIN:
                raise ValueError(f"{where}: unknown setting(s) {sorted(set(raw) - _PLUGIN)}")
            if not _NAME.fullmatch(name) or any(p.name == name for p in out):
                raise ValueError(f"{where}: name must be unique, lowercase letters and digits with single underscores")
            try:
                owner, repo, sha = github.parse_spec(f"{raw.get('source', '')}@{raw.get('commit', '')}")
            except ValueError as exc:
                raise ValueError(f"{where}: {exc}") from None
            if owners and owner not in owners:
                raise ValueError(f"{where}: owner '{owner}' is not in allowed_owners {owners}")
            docs = list(raw.get("docs", []))
            if any(not isinstance(d, str) or d.startswith(("/", "\\")) or ".." in Path(d).parts for d in docs):
                raise ValueError(f"{where}: docs folders must be relative paths inside the plugin")
            if (mcp := raw.get("mcp")) is not None:
                if set(mcp) - _MCP:
                    raise ValueError(f"{where}: unknown mcp setting(s) {sorted(set(mcp) - _MCP)}")
                cmd = mcp.get("command")
                if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
                    raise ValueError(f"{where}: [plugin.mcp] needs `command`, a list of strings")
                check_command(f"{where}, mcp", cmd, allowed, plug_dir / name)
                if "{" in " ".join(cmd):
                    raise ValueError(f"{where}: an MCP launch command takes no placeholders")
                mcp["tools"] = _allowlist(where, mcp.get("tools", {}))
            for t in raw.get("tool", []):
                parse_tool(t, allowed, plug_dir / name)  # validates name, command, risk, arguments, program
            out.append(PluginCfg(name, owner, repo, sha, docs, mcp, list(raw.get("tool", []))))
    return owners, out


def _allowlist(where: str, raw: dict) -> dict[str, dict]:
    out = {}
    for tool, entry in raw.items():
        spec = {"risk": entry} if isinstance(entry, str) else dict(entry)
        if set(spec) - {"risk", "args", "targets"} or spec.get("risk") not in CLASSES:
            raise ValueError(f"{where}: tool '{tool}' needs a risk of {list(CLASSES)}, and may add `args` patterns "
                             "and `targets` (the argument names that carry a network target)")
        targets = spec.get("targets")
        if targets is not None and not (isinstance(targets, list) and all(isinstance(t, str) for t in targets)):
            raise ValueError(f"{where}: tool '{tool}': `targets` must be a list of argument names")
        for arg, pat in spec.get("args", {}).items():
            try:
                re.compile(pat)
            except (re.error, TypeError):
                raise ValueError(f"{where}: tool '{tool}', argument '{arg}': not a valid pattern") from None
        out[tool] = {"risk": spec["risk"], "args": dict(spec.get("args", {})), "targets": targets}
    return out


# ---- operator commands: add, update, remove, pin ---------------------------------------------------

def _fetch(owner: str, repo: str, sha: str, branch: str | None, fetcher, dest: Path) -> dict:
    """Check the commit's history, download it, unpack it into dest. Runs nothing."""
    checked = github.check_history(owner, repo, sha, branch, fetcher)
    data = github.download(owner, repo, sha, fetcher)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(dest, ignore_errors=True)
    files, size = github.extract_zip(data, dest)
    return {"files": files, "bytes": size, "tree_sha256": github.tree_sha256(dest), "branch": checked}


def _lock_entry(owner: str, repo: str, sha: str, got: dict) -> dict:
    return {"source": f"github:{owner}/{repo}", "commit": sha, "tree_sha256": got["tree_sha256"],
            "installed": datetime.date.today().isoformat(), "checked_against": got["branch"], "tools": {}}


def _check_room(growth: int, room: int | None) -> None:
    """Refuse a download that would push Cold Weld over its storage ceiling. Runs before it is moved into place."""
    if room is not None and growth > room:
        from .storage import human
        raise ValueError(f"this plugin needs {human(growth)} but only {human(max(room, 0))} remains under the storage "
                         "ceiling; nothing was installed. Free space or raise --storage-cap.")


def install(spec: str, root: str | Path, *, name: str | None = None, branch: str | None = None, fetcher=None,
            room: int | None = None) -> dict:
    """Fetch a pinned commit from GitHub into operator/plugins/NAME and append a stub to plugins.toml."""
    root = Path(root)
    owner, repo, sha = github.parse_spec(spec)
    owners, existing = load_config(root)
    if owners and owner not in owners:
        raise ValueError(f"owner '{owner}' is not in allowed_owners {owners} in plugins.toml")
    name = name or re.sub(r"[^a-z0-9]+", "_", repo.lower()).strip("_")
    if not _NAME.fullmatch(name or ""):
        raise ValueError(f"'{name}' is not a usable plugin name; choose one with --name")
    cfg_path, _, plug_dir = _paths(root)
    final, stage = plug_dir / name, plug_dir / f".staging-{name}"
    if final.exists() or any(p.name == name for p in existing):
        raise ValueError(f"a plugin named '{name}' already exists; remove it first or pick another --name")
    try:
        got = _fetch(owner, repo, sha, branch, fetcher or github.fetch, stage)
        _check_room(got["bytes"], room)
        stage.replace(final)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    lock = read_lock(root)
    lock["plugins"][name] = _lock_entry(owner, repo, sha, got)
    write_lock(root, lock)
    with cfg_path.open("a", encoding="utf-8") as f:
        f.write(_STUB.format(name=name, owner=owner, repo=repo, sha=sha))
    return {"name": name, "owner": owner, "repo": repo, "commit": sha, "path": final, **got}


def update(name: str, spec: str, root: str | Path, *, branch: str | None = None, fetcher=None,
           room: int | None = None) -> dict:
    """Move a plugin to another commit of the same repository. Its pins are cleared: new code, new review."""
    root = Path(root)
    cfg = _find(root, name)
    owner, repo, sha = github.parse_spec(spec)
    if (owner, repo) != (cfg.owner, cfg.repo):
        raise ValueError(f"'{name}' comes from {cfg.owner}/{cfg.repo}; to switch repository, remove it and add the other")
    if sha == cfg.commit:
        raise ValueError(f"'{name}' is already at {sha[:12]}")
    cfg_path, _, plug_dir = _paths(root)
    text = cfg_path.read_text(encoding="utf-8")
    if text.count(f'commit = "{cfg.commit}"') != 1:
        raise ValueError(f"could not find exactly one `commit = \"{cfg.commit}\"` line in plugins.toml to update")
    stage, old = plug_dir / f".staging-{name}", plug_dir / f".old-{name}"
    try:
        got = _fetch(owner, repo, sha, branch, fetcher or github.fetch, stage)
        from .storage import _size
        _check_room(got["bytes"] - _size(plug_dir / name), room)  # the old version's space comes back
        shutil.rmtree(old, ignore_errors=True)
        (plug_dir / name).replace(old)
        stage.replace(plug_dir / name)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        shutil.rmtree(old, ignore_errors=True)
    lock = read_lock(root)
    lock["plugins"][name] = _lock_entry(owner, repo, sha, got)
    write_lock(root, lock)
    cfg_path.write_text(text.replace(f'commit = "{cfg.commit}"', f'commit = "{sha}"'), encoding="utf-8")
    return {"name": name, "from": cfg.commit, "commit": sha, "path": plug_dir / name, **got}


def remove(name: str, root: str | Path) -> bool:
    """Delete a plugin's folder, lock entry and plugins.toml block. False if the block had to be left in place."""
    root = Path(root)
    cfg_path, _, plug_dir = _paths(root)
    text = cfg_path.read_text(encoding="utf-8") if cfg_path.is_file() else ""
    rest = _drop_block(text, name)
    lock = read_lock(root)
    if rest is None and name not in lock["plugins"] and not (plug_dir / name).exists():
        raise ValueError(f"no plugin named '{name}'")
    lock["plugins"].pop(name, None)
    write_lock(root, lock)
    shutil.rmtree(plug_dir / name, ignore_errors=True)
    if rest is not None:
        cfg_path.write_text(rest, encoding="utf-8")
    return rest is not None


def _drop_block(text: str, name: str) -> str | None:
    """plugins.toml without the [[plugin]] block named `name`, or None if it cannot be found and removed safely."""
    lines = text.splitlines(keepends=True)
    starts = [i for i, ln in enumerate(lines) if ln.strip() == "[[plugin]]"] + [len(lines)]
    for a, b in zip(starts, starts[1:]):
        head = next((i for i in range(a + 1, b) if lines[i].lstrip().startswith("[")), b)  # before any sub-table
        if any(re.fullmatch(rf'\s*name\s*=\s*"{re.escape(name)}"\s*(#.*)?', ln.rstrip("\n")) for ln in lines[a + 1:head]):
            rest = "".join(lines[:a] + lines[b:])
            try:
                if any(p.get("name") == name for p in tomllib.loads(rest).get("plugin", [])):
                    return None
            except tomllib.TOMLDecodeError:
                return None
            return rest
    return None


def _find(root: Path, name: str) -> PluginCfg:
    cfg = next((c for c in load_config(root)[1] if c.name == name), None)
    if cfg is None:
        raise ValueError(f"no plugin named '{name}' in plugins.toml")
    return cfg


def verify(root: Path, cfg: PluginCfg, lock: dict) -> str:
    """'' if the plugin on disk is exactly what was installed, else the reason it is not."""
    entry, d = lock["plugins"].get(cfg.name), _paths(root)[2] / cfg.name
    if not entry:
        return "not in plugins.lock.json; install it with `cold-weld plugin add`"
    if entry.get("commit") != cfg.commit or entry.get("source") != f"github:{cfg.owner}/{cfg.repo}":
        return "plugins.toml names a different source or commit than the one installed"
    if not d.is_dir():
        return "its folder under operator/plugins/ is missing"
    if github.tree_sha256(d) != entry.get("tree_sha256"):
        return "its files changed since installation (fingerprint mismatch)"
    return ""


def server_for(root: Path, cfg: PluginCfg, pins: dict[str, str] | None = None, log=None) -> McpServer:
    env = {k: os.environ[k] for k in cfg.mcp.get("env", []) if k in os.environ}
    return McpServer(cfg.name, list(cfg.mcp["command"]), _paths(root)[2] / cfg.name, env,
                     timeout=float(cfg.mcp.get("timeout", 60)), probe_timeout=float(cfg.mcp.get("probe_timeout", 5)),
                     pins=pins, log=log)


def pin(root: Path, cfg: PluginCfg, server: McpServer) -> list[str]:
    """Record the live definition of every allowed tool as the reviewed one. Returns the tools pinned."""
    server.ensure()
    lock = read_lock(root)
    pins = {}
    for remote in cfg.mcp["tools"]:
        if (live := server.live.get(remote)) is None:
            raise ValueError(f"the server has no tool named '{remote}'; it offers {sorted(server.live)}")
        pins[remote] = {"sha256": definition_hash(live), "description": live.get("description", ""),
                        "inputSchema": live.get("inputSchema") or {}}
    lock["plugins"][cfg.name]["tools"] = pins  # tools no longer allowed lose their pin
    write_lock(root, lock)
    return list(pins)


# ---- loading into a registry ---------------------------------------------------------------------

def load(root: str | Path, log=None) -> Loaded:
    """Verified plugins become tools, doc folders and MCP servers. Unverified ones are skipped, loudly."""
    root, result, seen = Path(root), Loaded(), set()
    _, cfgs = load_config(root)
    lock, allowed, plug_dir = read_lock(root), allowed_programs(root), _paths(root)[2]
    for cfg in cfgs:
        short = f"{cfg.owner}/{cfg.repo}@{cfg.commit[:7]}"
        if problem := verify(root, cfg, lock):
            result.warnings.append(f"plugin '{cfg.name}' was NOT loaded: {problem}")
            result.status.append({"plugin": cfg.name, "source": short, "state": "REJECTED", "detail": problem})
            continue
        base, entry, added, detail = plug_dir / cfg.name, lock["plugins"][cfg.name], [], []
        for raw in cfg.tools:
            t = parse_tool(raw, allowed, base)
            t.name, t.cwd, t.plugin = f"{cfg.name}__{t.name}", base, cfg.name
            added.append(t)
        if cfg.mcp:
            pins = entry.get("tools", {})
            server = server_for(root, cfg, {n: p["sha256"] for n, p in pins.items()}, log)
            unpinned = [r for r in cfg.mcp["tools"] if r not in pins]
            for remote, allow in cfg.mcp["tools"].items():
                if remote in unpinned:
                    continue
                pin_ = pins[remote]
                props = (pin_.get("inputSchema") or {}).get("properties") or {}
                if unknown := [t for t in allow["targets"] or [] if t not in props]:
                    raise ValueError(f"plugin '{cfg.name}', tool '{remote}': targets {unknown} are not arguments of that tool")
                added.append(McpTool(f"{cfg.name}__{re.sub(r'[^a-z0-9_]', '_', remote.lower())}", remote,
                                     pin_.get("description", ""), pin_.get("inputSchema") or {}, allow["risk"],
                                     cfg.name, server, allow["args"], allow["targets"]))
            result.servers.append(server)
            detail.append(f"mcp {len(cfg.mcp['tools']) - len(unpinned)}/{len(cfg.mcp['tools'])} tools pinned")
            if unpinned:
                result.warnings.append(f"plugin '{cfg.name}': {', '.join(unpinned)} allowed but not pinned, so unavailable. "
                                       f"Run `cold-weld plugin pin {cfg.name}`.")
        for t in added:
            if t.name in seen:
                raise ValueError(f"plugins.toml: tool name '{t.name}' is used twice")
            seen.add(t.name)
        result.tools += added
        result.docs += [base / d for d in cfg.docs if (base / d).is_dir()]
        detail += [f"docs {', '.join(cfg.docs)}"] * bool(cfg.docs) + [f"{len(cfg.tools)} command tool(s)"] * bool(cfg.tools)
        result.status.append({"plugin": cfg.name, "source": short, "state": "verified",
                              "detail": "; ".join(detail) or "nothing enabled yet",
                              "commit": cfg.commit, "tree_sha256": entry["tree_sha256"]})
    return result
