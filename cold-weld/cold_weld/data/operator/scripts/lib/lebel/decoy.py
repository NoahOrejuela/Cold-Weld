"""What every decoy kind shares: the telemetry line, the autoscuttle decision, canary recognition, secret handling.

Autoscuttle answers the request that tripped it normally, logs the reason as intelligence, then acts:
    shutdown       the decoy stops listening (and comes back after `rearm_after` seconds, if set);
    ignore-source  the decoy keeps serving everyone else and silently drops that source from then on;
    log-only       nothing changes; the trip is recorded once per source and reason.
A service that vanishes or goes quiet after a probe is itself a signal, which is why the action is configurable.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import defaultdict, deque

from .profile import Profile
from .telemetry import Telemetry


MAX_SOURCES = 4096    # per-source request history kept for the rate check before quiet sources are dropped
MAX_TRACKED = 65536   # sources remembered as ignored or already logged; past it new ones are served and logged as usual
MAX_CONNECTIONS = 64  # open connections per decoy; more are closed at once, so a flood cannot exhaust threads


class DecoyServer:
    """Mixin for every decoy's threading server: daemon handler threads, port reuse, no tracebacks when a client
    hangs up mid-request, and at most MAX_CONNECTIONS handler threads (extra connections are closed at once)."""
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):  # a client hanging up mid-request is normal
        pass

    def _slots(self) -> threading.BoundedSemaphore:
        if not hasattr(self, "_sem"):
            self._sem = threading.BoundedSemaphore(MAX_CONNECTIONS)
        return self._sem

    def process_request(self, request, client_address):
        if not self._slots().acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots().release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots().release()


def fingerprint(data: bytes) -> dict:
    """Length and a short SHA-256 prefix: enough to correlate repeats without keeping the value."""
    return {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()[:16]}


def clip(text: str, n: int = 200) -> str:
    return text if len(text) <= n else text[:n] + "..."


class Runtime:
    """Per-decoy state shared by its connection handlers. Thread-safe."""

    def __init__(self, profile: Profile, tele: Telemetry, canaries: list[str]):
        self.profile, self.tele = profile, tele
        self.canaries = [c for c in canaries if c]  # longest first, so a longer id is reported over its prefix
        self.lock = threading.Lock()
        self.misses: set[str] = set()
        self.recent: dict[str, deque] = defaultdict(deque)
        self.ignored: set[str] = set()
        self.logged_trips: set[tuple[str, str]] = set()
        self.scuttled = False
        self.scuttle_reason = ""
        self.on_shutdown = None  # set by the supervisor: called (in a fresh thread) to stop the listener

    # ---- telemetry ----
    def log(self, event: str, src: str, *, always: bool = False, **fields) -> None:
        p = self.profile
        self.tele.write(always=always, decoy=p.name, kind=p.kind, port=p.port, src=src, event=event, canary=p.canary,
                        **fields)

    def seen_canaries(self, *chunks: bytes | str) -> list[str]:
        """Canary ids (this hive's and any watched breadcrumbs) that appear in what a client sent."""
        blob = b"".join(c.encode("utf-8", "replace") if isinstance(c, str) else c for c in chunks)
        found = []
        for cid in self.canaries:
            if cid.encode() in blob and not any(cid in longer for longer in found):
                found.append(cid)
        return found

    def secret(self, value: bytes) -> dict:
        """How a credential a client sent is recorded: verbatim only when the profile says plain."""
        if self.profile.capture.secrets == "plain":
            return {"value": value[:512].decode("utf-8", "replace"), **fingerprint(value)}
        return fingerprint(value)

    # ---- autoscuttle ----
    def is_ignored(self, src: str) -> bool:
        with self.lock:
            return src in self.ignored

    def check(self, src: str, *, ident: str = "", unknown: str | None = None) -> str | None:
        """Record one request and return the reason autoscuttle should trip, if it should.
        `ident` is the user-agent or client version string; `unknown` the path/command that matched nothing."""
        pol = self.profile.scuttle
        if not pol.enabled:
            return None
        low = ident.lower()
        hit = next((s for s in pol.scanners if s and s in low), None)
        if hit:
            return f"scanner signature: {hit}"
        now = time.monotonic()
        with self.lock:
            if pol.rate_requests:
                if len(self.recent) > MAX_SOURCES:  # many sources (an IPv6 spray): forget the ones gone quiet...
                    for s in [s for s, q in self.recent.items() if not q or now - q[-1] > pol.rate_window]:
                        del self.recent[s]
                    if len(self.recent) > MAX_SOURCES:  # ...and if they are all fresh, keep the newer half
                        for s in list(self.recent)[:len(self.recent) - MAX_SOURCES // 2]:
                            del self.recent[s]
                q = self.recent[src]
                q.append(now)
                while q and now - q[0] > pol.rate_window:
                    q.popleft()
                if len(q) >= pol.rate_requests:
                    return f"{len(q)} requests from one source in {pol.rate_window:g}s"
            if unknown is not None and pol.unknown_paths:
                if len(self.misses) < pol.unknown_paths:  # past the threshold there is nothing more to learn
                    self.misses.add(unknown[:200])
                if len(self.misses) >= pol.unknown_paths:
                    return f"{len(self.misses)} distinct unknown paths probed"
        return None

    def trip(self, src: str, reason: str) -> None:
        """Act on a tripped autoscuttle, after the triggering request was answered."""
        action = self.profile.scuttle.action
        with self.lock:
            if action == "shutdown":
                if self.scuttled:  # concurrent requests can both trip it: act once
                    return
                self.scuttled, self.scuttle_reason = True, reason
            elif action == "ignore-source":
                if src in self.ignored or len(self.ignored) >= MAX_TRACKED:
                    return
                self.ignored.add(src)
            else:  # log-only: once per source and kind of trip (the counts in the reason change every request)
                key = (src, re.sub(r"\d+(\.\d+)?", "#", reason))
                if key in self.logged_trips or len(self.logged_trips) >= MAX_TRACKED:
                    return
                self.logged_trips.add(key)
        # A shutdown happens once per arm, so it is always written; per-source trips are held to the cap.
        self.log("autoscuttle", src, always=action == "shutdown", reason=reason, action=action)
        if action == "shutdown" and self.on_shutdown:
            threading.Thread(target=self.on_shutdown, daemon=True).start()  # inline would deadlock serve_forever

    def reset(self) -> None:
        """Forget what tripped the last scuttle (on rearm): a rearmed decoy starts fresh."""
        with self.lock:
            self.misses.clear()
            self.recent.clear()
            self.scuttled, self.scuttle_reason = False, ""
