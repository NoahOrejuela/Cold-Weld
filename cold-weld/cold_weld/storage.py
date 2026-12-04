"""The managed-storage ceiling: measure what Cold Weld keeps on disk, stay under a ceiling chosen at launch, and
never delete evidence or configuration to get there.

The ceiling (default 20 GB) comes from, in order: the `--storage-cap` flag, COLD_WELD_STORAGE_CAP, `cap` in
operator/storage.toml, the default. Sizes take K, M, G or T (powers of 1024).

Protected, never deleted: the audit log and its rotated files, all configuration, the harness, adopted and
rolled-back improvement rounds, model weights and the runtime you point it at.
Disposable, oldest first and only once past its retention: run records, rejected/failed/staged improvement
rounds, rotated telemetry, and leftover plugin staging folders. Every deletion is written to the audit log.

Over the ceiling, disposable data is cleaned first; if that is not enough, actions that would grow storage are
refused. Runs are never refused for space: a refused incident triage is worse than a loud warning.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import os
import re
import shutil
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .util import _digest, _last_line, append_audit, config_errors, now

try:
    import fcntl
except ImportError:  # pragma: no cover - not POSIX
    fcntl = None

GiB = 1024 ** 3
DEFAULT_CAP = 20 * GiB
ENV = "COLD_WELD_STORAGE_CAP"
_KEYS = {"cap", "model_dir", "runtime_dir", "keep_runs_days", "keep_rounds_days", "audit_rotate_mb",
         "telemetry", "telemetry_rotate_mb", "telemetry_keep_days"}
DISPOSABLE_ROUNDS = ("rejected", "failed", "staged")


class StorageFull(RuntimeError):
    """Over the ceiling with nothing left that may be deleted (exit 3: a failure while running, not a typo)."""


def parse_size(text) -> int:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?\s*", str(text), re.I)
    if not m:
        raise ValueError(f"storage size {text!r} is not understood; use a number with K, M, G or T, e.g. 20G")
    return int(float(m.group(1)) * 1024 ** "_KMGT".index(m.group(2).upper() or "_"))


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


@dataclass
class Policy:
    cap: int = DEFAULT_CAP
    source: str = "default"  # where the ceiling came from: flag, environment, storage.toml or default
    model_dir: Path | None = None
    runtime_dir: Path | None = None
    keep_runs_days: float = 90
    keep_rounds_days: float = 30
    audit_rotate_mb: float = 50
    telemetry: list[str] = field(default_factory=lambda: ["sample_logs/lebel.jsonl"])
    telemetry_rotate_mb: float = 20
    telemetry_keep_days: float = 30


def load_policy(operator: Path, flag: str | None = None, env: dict | None = None) -> Policy:
    path = Path(operator) / "storage.toml"
    with config_errors("storage.toml"):
        raw = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        if extra := set(raw) - _KEYS:
            raise ValueError(f"storage.toml: unknown setting(s) {sorted(extra)}; allowed: {sorted(_KEYS)}")
        p = Policy()
        for key in ("keep_runs_days", "keep_rounds_days", "audit_rotate_mb", "telemetry_rotate_mb", "telemetry_keep_days"):
            if key in raw:
                if not isinstance(raw[key], (int, float)) or isinstance(raw[key], bool) or raw[key] <= 0:
                    raise ValueError(f"storage.toml: {key} must be a positive number")
                setattr(p, key, raw[key])
        for key in ("model_dir", "runtime_dir"):
            if raw.get(key):
                setattr(p, key, Path(raw[key]).expanduser())
        if "telemetry" in raw:
            p.telemetry = [str(x) for x in raw["telemetry"]]
        env = os.environ if env is None else env
        for value, source in ((flag, "--storage-cap"), (env.get(ENV), ENV), (raw.get("cap"), "storage.toml")):
            if value not in (None, ""):
                p.cap, p.source = parse_size(value), source
                break
        if p.cap <= 0:
            raise ValueError("the storage ceiling must be above zero")
    return p


# ---- measuring ------------------------------------------------------------------------------------

def _size(path: Path) -> int:
    """Bytes under path, without following symlinks (a link to / must not count the whole disk)."""
    try:
        st = path.lstat()
    except OSError:
        return 0
    if not path.is_dir() or path.is_symlink():
        return st.st_size
    total = 0
    for root, dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


@dataclass
class Item:
    path: Path
    size: int
    age_days: float
    why: str


@dataclass
class Usage:
    total: int
    by_root: dict[str, int]
    telemetry: int
    free_disk: int
    disposable: list[Item]  # eligible for deletion now, oldest first

    def percent(self, cap: int) -> float:
        return 100 * self.total / cap


def _roots(policy: Policy, operator: Path, state: Path, harness: Path) -> dict[str, Path]:
    """The folders that count, each counted once even if one sits inside another."""
    named = {"state": state, "operator": operator, "harness": harness}
    if policy.model_dir:
        named["model"] = policy.model_dir
    if policy.runtime_dir:
        named["runtime"] = policy.runtime_dir
    resolved = {k: Path(v).resolve() for k, v in named.items()}
    keep = {}
    for k, p in resolved.items():
        if not any(p != q and p.is_relative_to(q) for q in resolved.values()) and p not in keep.values():
            keep[k] = p
    return keep


def _age(path: Path, t: float) -> float:
    try:
        return (t - path.stat().st_mtime) / 86400
    except OSError:
        return 0.0


def disposable(policy: Policy, operator: Path, state: Path, t: float | None = None) -> list[Item]:
    """What may be deleted now (past its retention), oldest first."""
    t = time.time() if t is None else t
    out = []
    for run in [*(Path(state) / "runs").glob("*.md"), *(Path(state) / "runs").glob("*.json")]:  # record + its twin
        if (age := _age(run, t)) > policy.keep_runs_days:
            out.append(Item(run, _size(run), age, f"run record older than {policy.keep_runs_days:g} days"))
    for rnd in (Path(state) / "history").glob("[0-9]*"):
        try:
            status = json.loads((rnd / "decision.json").read_text(encoding="utf-8")).get("status", "")
        except (OSError, ValueError):
            continue  # unreadable: leave it, it may be the only record of an adoption
        if status in DISPOSABLE_ROUNDS and (age := _age(rnd / "decision.json", t)) > policy.keep_rounds_days:
            out.append(Item(rnd, _size(rnd), age, f"{status} improvement round older than {policy.keep_rounds_days:g} days"))
    for name in policy.telemetry:
        live = Path(operator) / name
        for old in live.parent.glob(live.name + ".*.gz"):
            if (age := _age(old, t)) > policy.telemetry_keep_days:
                out.append(Item(old, _size(old), age, f"rotated telemetry older than {policy.telemetry_keep_days:g} days"))
    for stage in (Path(operator) / "plugins").glob(".staging-*"):
        out.append(Item(stage, _size(stage), _age(stage, t), "leftover plugin staging folder"))
    return sorted(out, key=lambda i: -i.age_days)


CACHED_ROOTS = ("model", "runtime")  # measured, never written by Cold Weld: they change only on an install or upgrade
CACHE_SECONDS = 3600                 # how long their size is trusted between checks


def _cached_sizes(state: Path) -> Path:
    return Path(state) / "storage-sizes.json"


def measure(policy: Policy, operator: Path, state: Path, harness: Path, *, fresh: bool = False) -> Usage:
    """Usage against the ceiling. The model and runtime folders (often tens of thousands of files) are walked at
    most once an hour; `fresh` walks them now, as `cold-weld storage` does."""
    roots = _roots(policy, Path(operator), Path(state), Path(harness))
    cache_path, now = _cached_sizes(state), time.time()
    cache = {}
    if not fresh:
        with contextlib.suppress(OSError, ValueError):
            cache = json.loads(cache_path.read_text(encoding="utf-8"))
    by_root, changed = {}, False
    for k, p in roots.items():
        hit = cache.get(str(p)) if k in CACHED_ROOTS else None
        if isinstance(hit, dict) and 0 <= now - hit.get("t", 0) < CACHE_SECONDS:
            by_root[k] = int(hit.get("size", 0))
        else:
            by_root[k] = _size(p)
            if k in CACHED_ROOTS:
                cache[str(p)], changed = {"t": now, "size": by_root[k]}, True
    if changed and Path(state).is_dir():
        with contextlib.suppress(OSError):  # only a speed-up: never a reason to fail a check
            cache_path.write_text(json.dumps(cache), encoding="utf-8")
    telemetry = 0
    for name in policy.telemetry:
        live = Path(operator) / name
        telemetry += _size(live) + sum(_size(p) for p in live.parent.glob(live.name + ".*.gz"))
    probe = next((p for p in roots.values() if p.exists()), Path("."))
    return Usage(sum(by_root.values()), by_root, telemetry, shutil.disk_usage(probe).free,
                 disposable(policy, operator, state))


# ---- rotation -------------------------------------------------------------------------------------

def _next_index(path: Path, pattern: str) -> int:
    nums = [int(m.group(1)) for p in path.parent.glob(pattern) if (m := re.search(r"(\d{4,})", p.name[len(path.stem):]))]
    return max(nums, default=0) + 1


def _gzip_to(src: Path, dest: Path, level: int = 9) -> None:
    tmp = dest.with_name(dest.name + ".tmp")
    with src.open("rb") as fin, gzip.open(tmp, "wb", compresslevel=level) as fout:
        shutil.copyfileobj(fin, fout)
    os.chmod(tmp, 0o600)
    tmp.replace(dest)


def rotate_audit(path: Path, max_bytes: int) -> Path | None:
    """Past max_bytes, compress the audit log to audit-NNNN.jsonl.gz and start a fresh file whose first line
    chains to the old file's last line, so `audit verify` reads straight across the boundary."""
    path = Path(path)
    if not path.is_file() or path.stat().st_size <= max_bytes:
        return None
    with path.open("r+b") as f:
        if fcntl:
            fcntl.flock(f, fcntl.LOCK_EX)  # appenders wait; nothing is written between copy and truncate
        last = _last_line(f)
        dest = path.with_name(f"{path.stem}-{_next_index(path, path.stem + '-*.jsonl.gz'):04d}.jsonl.gz")
        # Level 6: half level 9's time on audit lines (their chain hashes do not compress) and no larger, which
        # matters because tool calls wait on this lock to log. Telemetry keeps 9: it shrinks ~66x, nothing waits.
        _gzip_to(path, dest, level=6)
        f.seek(0)
        f.truncate()
        f.write(json.dumps({"ts": now(), "event": "audit_rotated", "previous_file": dest.name,
                            "prev": _digest(last) if last else ""}).encode() + b"\n")
    return dest


def rotated_audit_files(path: Path) -> list[Path]:
    path = Path(path)
    return sorted(path.parent.glob(f"{path.stem}-*.jsonl.gz"))


def rotate_file(path: Path, max_bytes: int) -> Path | None:
    """Telemetry: compress a file past max_bytes to NAME.NNNN.gz. A writer that opens per line (Lebel)
    simply starts a new file."""
    path = Path(path)
    if not path.is_file() or path.stat().st_size <= max_bytes:
        return None
    dest = path.with_name(f"{path.name}.{_next_index(path, path.name + '.*.gz'):04d}.gz")
    moving = path.with_name(path.name + ".rotating")
    path.replace(moving)  # new writes go to a fresh file from here on
    try:
        _gzip_to(moving, dest)
    finally:
        moving.unlink(missing_ok=True)
    return dest


# ---- enforcement ----------------------------------------------------------------------------------

def clean(items: list[Item], audit: Path | None, *, until: int | None = None, current: int = 0) -> int:
    """Delete items in order (all, or until usage drops to `until`). Each deletion is audit-logged."""
    freed = 0
    for item in items:
        if until is not None and current - freed <= until:
            break
        if item.path.is_dir() and not item.path.is_symlink():
            shutil.rmtree(item.path, ignore_errors=True)
        else:
            item.path.unlink(missing_ok=True)
        freed += item.size
        if audit:
            append_audit(audit, {"event": "storage_delete", "path": str(item.path), "bytes": item.size, "why": item.why})
    return freed


def enforce(policy: Policy, operator: Path, state: Path, harness: Path, *, grow: bool) -> tuple[Usage, list[str]]:
    """Rotate, measure, clean if over, and refuse growth if still over. Returns usage and warnings."""
    audit = Path(state) / "audit.jsonl"
    warnings = []
    if rotated := rotate_audit(audit, int(policy.audit_rotate_mb * 1024 ** 2)):
        warnings.append(f"audit log rotated to {rotated.name}")
    for name in policy.telemetry:
        rotate_file(Path(operator) / name, int(policy.telemetry_rotate_mb * 1024 ** 2))
    use = measure(policy, operator, state, harness)
    if use.total > policy.cap and use.disposable:
        freed = clean(use.disposable, audit, until=policy.cap, current=use.total)
        warnings.append(f"over the storage ceiling: removed {human(freed)} of old disposable data")
        use = measure(policy, operator, state, harness)
    pct = use.percent(policy.cap)
    head = f"storage {human(use.total)} of {human(policy.cap)} ({pct:.0f}%, ceiling from {policy.source})"
    if use.total > policy.cap:
        biggest = ", ".join(f"{k} {human(v)}" for k, v in sorted(use.by_root.items(), key=lambda kv: -kv[1]))
        msg = (f"{head}: over the ceiling with nothing left that may be deleted ({biggest}). "
               f"Raise it with --storage-cap or {ENV}, or free space yourself; see `cold-weld storage`.")
        if grow:
            raise StorageFull(msg)
        warnings.append(msg + " This run continues; new data will push further over.")
    elif pct >= 80:
        warnings.append(f"{head}: {'90' if pct >= 90 else '80'}% of the ceiling used")
    if use.free_disk < policy.cap - use.total:
        warnings.append(f"the disk has only {human(use.free_disk)} free, less than the {human(policy.cap - use.total)} "
                        "the ceiling still allows")
    return use, warnings


def report(policy: Policy, use: Usage) -> str:
    lines = [f"ceiling   {human(policy.cap)}  (from {policy.source})",
             f"used      {human(use.total)}  ({use.percent(policy.cap):.1f}%)",
             f"disk free {human(use.free_disk)}", ""]
    lines += [f"  {k:<9} {human(v)}" for k, v in sorted(use.by_root.items(), key=lambda kv: -kv[1])]
    lines.append(f"  of which telemetry {human(use.telemetry)}")
    reclaim = sum(i.size for i in use.disposable)
    lines.append(f"\ndisposable now: {len(use.disposable)} item(s), {human(reclaim)}"
                 + ("  (`cold-weld storage clean` removes them)" if use.disposable else ""))
    lines += [f"  {i.path}  {human(i.size)}  {i.why}" for i in use.disposable[:15]]
    return "\n".join(lines)
