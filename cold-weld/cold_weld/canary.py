"""Canary registry and watcher: remember every canary id Cold Weld issues, and raise a hit when one shows up in a log.

A canary id is minted when a decoy is made (make_decoy, Lebel) or registered by hand (`cold-weld canary add`).
The registry, state/canaries.jsonl, records what it was for and where it went, so a hit later says "the fake AWS
key planted on web02 on Nov 28 was used". The watcher reads the log sources in operator/watch.toml from where it
stopped last time, follows rotation, and writes each hit to state/canary-hits.jsonl and the audit log.

Matching is a plain substring (decoys embed ids inside other text, such as AKIA<id>), so ids must be at least
MIN_LEN characters to avoid chance matches. Cold Weld's own state folder is never scanned: it naturally contains
every id. Lebel lifecycle lines (decoy up, down, rearm, error) carry the id but are not hits; touches are.
"""

from __future__ import annotations

import contextlib
import glob
import json
import os
import re
import tomllib
from pathlib import Path

from .util import append_audit, config_errors, now, private_dir

try:
    import fcntl
except ImportError:  # pragma: no cover - not POSIX
    fcntl = None

MIN_LEN = 6
MAX_READ = 64 * 1024 * 1024  # per file per scan; the rest is read next time
_ID = re.compile(r"[A-Za-z0-9]{%d,64}" % MIN_LEN)
# Decoy lifecycle and bookkeeping lines: they carry the canary id but nobody touched the decoy. This must equal
# NOT_TOUCHES in Lebel's telemetry (scripts/lib/lebel/telemetry.py); a test fails if the two drift apart.
_NOT_HITS = {"up", "down", "rearm", "error", "telemetry_capped", "count"}


def _files(state: Path) -> tuple[Path, Path, Path]:
    s = private_dir(Path(state))
    return s / "canaries.jsonl", s / "canary-hits.jsonl", s / "canary-watch.json"


def _append(path: Path, record: dict) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def issue(state: Path, canary: str, *, source: str, note: str = "", reason: str = "") -> dict:
    """Record a canary id. Raises ValueError for an id too short or odd to watch reliably."""
    if not _ID.fullmatch(canary or ""):
        raise ValueError(f"canary id {canary!r} must be {MIN_LEN}-64 letters or digits, so it cannot match by chance")
    reg, _, _ = _files(state)
    record = {"ts": now(), "canary": canary, "source": source, "note": note, "reason": reason}
    _append(reg, record)
    append_audit(Path(state) / "audit.jsonl", {"event": "canary_issued", **{k: v for k, v in record.items() if k != "ts"}})
    return record


def registry(state: Path) -> dict[str, dict]:
    """canary id -> the record of its first issue (later re-issues of the same id are noted, not overwritten)."""
    reg, _, _ = _files(state)
    out: dict[str, dict] = {}
    if reg.is_file():
        for line in reg.read_text(encoding="utf-8", errors="replace").splitlines():
            with contextlib.suppress(ValueError, KeyError):
                rec = json.loads(line)
                out.setdefault(rec["canary"], rec)
    return out


def sources(operator: Path) -> list[str]:
    """The log globs in operator/watch.toml, or [] when the watcher is not configured."""
    path = Path(operator) / "watch.toml"
    with config_errors("watch.toml"):
        raw = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        if extra := set(raw) - {"sources"}:
            raise ValueError(f"watch.toml: unknown setting(s) {sorted(extra)}; only `sources` is allowed")
        src = raw.get("sources", [])
        if not isinstance(src, list) or not all(isinstance(s, str) for s in src):
            raise ValueError("watch.toml: `sources` must be a list of file paths or globs")
    return src


def _is_hit(line: str) -> bool:
    if line.lstrip().startswith("{"):
        with contextlib.suppress(ValueError, AttributeError):
            return json.loads(line).get("event") not in _NOT_HITS
    return True


def scan(state: Path, operator: Path, globs: list[str] | None = None) -> list[dict]:
    """Read every source from where the last scan stopped; return (and record) the new hits."""
    ids = registry(state)
    _, hits_path, offsets_path = _files(state)
    if not ids:
        return []
    pattern = re.compile("|".join(sorted(map(re.escape, ids), key=len, reverse=True)))
    state_dir = Path(state).resolve()
    hits = []
    lock_path = offsets_path.with_suffix(".lock")
    with open(lock_path, "a") as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)  # a watch loop and an agent run must not read the same bytes twice
        offsets = {}
        with contextlib.suppress(OSError, ValueError):  # unreadable bookkeeping: start over, re-reading is safe
            offsets = json.loads(offsets_path.read_text())
        for g in globs if globs is not None else sources(operator):
            base = g if os.path.isabs(g) else str(Path(operator) / g)
            for name in sorted(glob.glob(base)):
                path = Path(name).resolve()
                if not path.is_file() or path.is_relative_to(state_dir):
                    continue  # never our own state: it contains every id by design
                seen = offsets.get(str(path), {})
                try:  # a log rotated away between the glob and here is simply read next time
                    st = path.stat()
                    start = seen.get("offset", 0) if seen.get("inode") == st.st_ino and seen.get("offset", 0) <= st.st_size else 0
                    with path.open("rb") as f:
                        f.seek(start)
                        chunk = f.read(MAX_READ)
                except OSError:
                    continue
                end = chunk.rfind(b"\n") + 1  # an unfinished last line waits for the next scan...
                if not end and len(chunk) == MAX_READ:
                    end = len(chunk)  # ...unless one "line" fills the whole read: take it, or it would block forever
                for raw in chunk[:end].splitlines():
                    line = raw.decode("utf-8", errors="replace")
                    if (m := pattern.search(line)) and _is_hit(line):
                        planted = ids[m.group(0)]
                        hit = {"ts": now(), "canary": m.group(0), "file": str(path), "line": line[:300],
                               "issued": planted.get("ts", ""), "source": planted.get("source", ""),
                               "note": planted.get("note", "")}
                        hits.append(hit)
                        _append(hits_path, hit)
                        append_audit(Path(state) / "audit.jsonl",
                                     {"event": "canary_hit", "canary": hit["canary"], "file": hit["file"]})
                offsets[str(path)] = {"inode": st.st_ino, "offset": start + end}
        tmp = offsets_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(offsets))
        tmp.replace(offsets_path)
    return hits


def take_new(state: Path) -> list[dict]:
    """Hits recorded since the last call, whichever scan found them (the watcher, a run's canary_hits, `canary
    watch`), so each becomes exactly one alert. The first call only marks the start: older hits are history."""
    _, hits_path, offsets_path = _files(state)
    mark = hits_path.with_suffix(".routed")
    with open(offsets_path.with_suffix(".lock"), "a") as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)  # the same lock scan holds while appending: no half-written line
        size = hits_path.stat().st_size if hits_path.is_file() else 0
        try:
            start = int(mark.read_text())
        except (OSError, ValueError):
            mark.write_text(str(size))
            return []
        if start > size:
            start = 0  # the hits file was replaced
        if start == size:
            return []
        with hits_path.open("rb") as f:
            f.seek(start)
            data = f.read(size - start)
        mark.write_text(str(start + len(data)))
    out = []
    for line in data.splitlines():
        with contextlib.suppress(ValueError):
            out.append(json.loads(line))
    return out


def recent(state: Path, limit: int = 50) -> list[dict]:
    _, hits_path, _ = _files(state)
    if not hits_path.is_file():
        return []
    lines = hits_path.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
    return [json.loads(x) for x in lines if x.strip()]


def render(hits: list[dict], *, new: int | None = None) -> str:
    if not hits:
        return "no canary hits recorded"
    head = f"{len(hits)} canary hit(s)" + (f", {new} new in this scan" if new is not None else "")
    lines = [head]
    for h in hits:
        where = f" (issued {h['issued']} by {h['source']}{': ' + h['note'] if h.get('note') else ''})"
        lines.append(f"- {h['canary']} in {h['file']}{where}\n    {h['line']}")
    return "\n".join(lines)
