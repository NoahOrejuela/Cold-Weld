"""Small helpers every module shares: config errors, truncation, private folders, terminal safety, the audit log."""

from __future__ import annotations

import contextlib
import datetime
import gzip
import hashlib
import json
import os
import stat
import tomllib
import unicodedata
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows: appends are not locked between processes
    fcntl = None


@contextlib.contextmanager
def config_errors(label: str):
    """A wrongly typed setting becomes a ValueError naming the file, instead of a traceback."""
    try:
        yield
    except tomllib.TOMLDecodeError as exc:  # a syntax error: say which file, which tomllib does not
        raise ValueError(f"{label}: {exc}") from None
    except ValueError:
        raise
    except (TypeError, AttributeError, KeyError, IndexError, OverflowError) as exc:
        raise ValueError(f"{label}: a setting has the wrong type or shape ({type(exc).__name__}: {exc}). "
                         "Check the file against the comments in its shipped example.") from None


def truncate(text: str, limit: int) -> str:
    """Keep the head and the tail; say how much was cut so nobody reads it as a defect."""
    if len(text) <= limit:
        return text
    head = limit * 2 // 3
    return f"{text[:head]}\n[... {len(text) - limit} chars omitted ...]\n{text[-(limit - head):]}"


def private_dir(path: Path) -> Path:
    """Create a folder only the owner can open. Runs, history and the audit log hold incident data."""
    path = Path(path)
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            path.chmod(0o700)
    return path


def safe(text) -> str:
    """Text safe to print. Control and invisible characters become visible escapes, so a log line that
    reached the model cannot redraw the operator's screen or hide text. Newlines and tabs are kept."""
    out = []
    for ch in str(text):
        if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            out.append(ch)
        else:
            n = ord(ch)
            out.append(f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}")
    return "".join(out)


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


# ---- the audit log: one JSON line per event, each chained to the one before by hash ---------------

def _digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _last_line(f) -> bytes:
    f.seek(0, os.SEEK_END)
    pos, data = f.tell(), b""
    while pos > 0 and data.count(b"\n") < 2:
        step = min(4096, pos)
        pos -= step
        f.seek(pos)
        data = f.read(step) + data
    return data.rstrip(b"\n").rsplit(b"\n", 1)[-1]


def append_audit(path: Path, record: dict) -> None:
    """Append one event. Its `prev` field is the SHA-256 of the line before it, so editing, removing or
    inserting a line breaks the chain (`cold-weld audit verify`). Created owner-only; a log an older version
    made world-readable loses world access, and a group setup the operator chose is kept."""
    path = Path(path)
    private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "r+b") as f:
        if fcntl:
            fcntl.flock(f, fcntl.LOCK_EX)  # two runs appending at once must not fork the chain
        last = _last_line(f)
        f.write(json.dumps({"ts": now(), **record, "prev": _digest(last) if last else ""}).encode() + b"\n")
    with contextlib.suppress(OSError):
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o007:
            path.chmod(mode & ~0o007)


def _audit_lines(rotated: list[Path], current: Path):
    """Every line of the rotated files, then the current one, read one at a time: memory stays flat however many
    rotations there are. Lines split on b"\n" only, exactly as append_audit hashes them."""
    for f in [*rotated, current]:
        if f is current and not f.is_file():
            return
        with (gzip.open(f, "rb") if f is not current else open(f, "rb")) as fh:
            for line in fh:
                yield line[:-1] if line.endswith(b"\n") else line


def verify_audit(path: Path) -> tuple[bool, str, str]:
    """(intact, explanation, hash of the last line). Lines from before the chain existed are accepted only
    ahead of the first chained line. Record the head hash elsewhere (a ticket, your SIEM): a chain without a
    secret shows edits, but someone able to rewrite the whole file from the edit onward would go unnoticed."""
    path = Path(path)
    rotated = sorted(path.parent.glob(f"{path.stem}-*.jsonl.gz"))  # older lines first, as `storage` rotates them
    prev, chained, n = None, False, 0
    for n, line in enumerate(_audit_lines(rotated, path), 1):
        try:
            rec = json.loads(line)
        except ValueError:
            return False, f"line {n} is not valid JSON", ""
        if not isinstance(rec, dict) or "prev" not in rec:
            if chained:
                return False, f"line {n} has no chain link after chained lines began: inserted or edited", ""
        else:
            if rec["prev"] != (_digest(prev) if prev is not None else ""):
                return False, f"line {n} does not follow line {n - 1}: a line was edited, removed or inserted there", ""
            chained = True
        prev = line
    if not n:
        return True, "the log is empty", ""
    across = f" across {len(rotated) + 1} files" if rotated else ""
    return True, f"{n} lines{across}, chain intact", _digest(prev)
