"""Telemetry: one JSON line per event, append-only, thread-safe, size-capped.

Nothing legitimate reaches a decoy, so every request line is worth keeping. The file is opened per line so an
external rotator (Cold Weld's `storage clean`, logrotate with `copytruncate` or `create`) can move it away at any
moment and the next line simply starts a fresh file.

Past the cap, request lines stop being written one by one: the file gets one `telemetry_capped` line and then one
`count` line per minute, so a flood is still on record without filling the disk. Lifecycle lines (and a scuttle
that shuts a decoy down) are always written: there are only a handful per decoy. Anything that can repeat per
source, autoscuttle under ignore-source or log-only included, is held to the cap like a request.

The event schema is documented in Cold Weld's docs/lebel.md and versioned by the `v` field. NOT_TOUCHES must
match cold_weld/canary.py; a test checks it.
"""
from __future__ import annotations

import json
import os
import threading
import time

from . import TELEMETRY_SCHEMA

LIFECYCLE = ("up", "down", "rearm", "error")                  # always written, even past the cap
BOOKKEEPING = ("telemetry_capped", "count")                   # written by Telemetry itself
NOT_TOUCHES = ("up", "down", "rearm", "error") + BOOKKEEPING  # lines that do not mean someone touched a decoy


def stamp() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1000) % 1000:03d}Z"


class Telemetry:
    def __init__(self, path: str, cap_bytes: int | None = None, *, hive: str = ""):
        self.path, self.cap, self.hive = str(path), cap_bytes, hive
        self._lock = threading.Lock()
        self.capped, self.minute, self.count = False, "", 0
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)

    def _append(self, record: dict) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=True) + "\n")

    def flush(self) -> None:
        """Write the count for the current minute, if requests were only being counted."""
        with self._lock:
            if self.count:
                self._append({"ts": self.minute, "v": TELEMETRY_SCHEMA, "hive": self.hive, "event": "count",
                              "requests": self.count})
                self.count = 0

    def write(self, *, always: bool = False, **fields) -> None:
        """Append one event. `always`: write it even past the cap (a lifecycle event is always written anyway)."""
        ts = stamp()
        record = {"ts": ts, "v": TELEMETRY_SCHEMA, "hive": self.hive, **fields}
        line_len = len(json.dumps(record, ensure_ascii=True)) + 1
        with self._lock:
            try:
                size = os.path.getsize(self.path)
            except OSError:
                size = 0
            over = bool(self.cap) and size + line_len > self.cap
            if over and not (always or fields.get("event") in LIFECYCLE):
                if not self.capped:
                    self.capped = True
                    self._append({"ts": ts, "v": TELEMETRY_SCHEMA, "hive": self.hive, "event": "telemetry_capped",
                                  "cap_bytes": self.cap,
                                  "note": "further requests are counted per minute, not logged one by one"})
                minute = ts[:16]
                if minute != self.minute and self.count:
                    self._append({"ts": self.minute, "v": TELEMETRY_SCHEMA, "hive": self.hive, "event": "count",
                                  "requests": self.count})
                    self.count = 0
                self.minute, self.count = minute, self.count + 1
                return
            if self.capped and not over:  # back under the cap (the file was rotated): close out the counting
                if self.count:
                    self._append({"ts": self.minute, "v": TELEMETRY_SCHEMA, "hive": self.hive, "event": "count",
                                  "requests": self.count})
                    self.count = 0
                self.capped = False  # a lifecycle line written past the cap does not end the capped state
            self._append(record)
