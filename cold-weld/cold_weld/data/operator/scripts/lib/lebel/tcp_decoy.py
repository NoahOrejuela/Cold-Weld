"""The TCP decoy: a static greeting, then a static reply per command word. Line framing (FTP, SMTP, POP3, memcached,
telnet-style admin consoles) or Redis RESP framing. Nothing a client sends is ever echoed back."""
from __future__ import annotations

import socket
import socketserver

from .decoy import DecoyServer, Runtime, clip


class _Server(DecoyServer, socketserver.ThreadingTCPServer):
    pass


class _Drop(Exception):
    """The client sent something over a limit, or went quiet: hang up."""


def _readline(rfile, limit: int) -> bytes:
    line = rfile.readline(limit + 1)
    if not line:
        raise _Drop("closed")
    if len(line) > limit and not line.endswith(b"\n"):
        raise _Drop("line too long")
    return line.rstrip(b"\r\n")


def _read_command(rfile, framing: str, limit: int) -> tuple[bytes, bytes]:
    """(verb, arguments) of the next command. RESP arrays are flattened to space-separated arguments."""
    line = _readline(rfile, limit)
    if framing == "resp" and line.startswith(b"*"):
        try:
            n = int(line[1:])
        except ValueError:
            raise _Drop("bad RESP array") from None
        if not 0 < n <= 64:
            raise _Drop("RESP array size")
        parts = []
        for _ in range(n):
            head = _readline(rfile, limit)
            if not head.startswith(b"$"):
                raise _Drop("bad RESP bulk")
            try:
                size = int(head[1:])
            except ValueError:
                raise _Drop("bad RESP bulk") from None
            if not 0 <= size <= limit:
                raise _Drop("RESP bulk size")
            data = rfile.read(size + 2)
            if len(data) < size + 2:
                raise _Drop("closed")
            parts.append(data[:size])
        return parts[0], b" ".join(parts[1:])
    verb, _, args = line.strip().partition(b" ")
    return verb, args


def make_server(bind: str, rt: Runtime) -> socketserver.TCPServer:
    profile = rt.profile
    cap = profile.capture

    class Handler(socketserver.StreamRequestHandler):
        timeout = cap.idle_timeout

        def handle(self) -> None:
            src, sport = self.client_address[0], self.client_address[1]
            if rt.is_ignored(src):
                return
            rt.log("connect", src, sport=sport)
            try:
                if profile.greeting:
                    self.wfile.write(profile.greeting.encode())
                for _ in range(cap.max_commands):
                    verb_b, args_b = _read_command(self.rfile, profile.framing, cap.max_line)
                    if not verb_b:
                        continue
                    verb = verb_b.decode("utf-8", "replace")
                    reply = profile.reply_for(verb)
                    exact = reply is not None and reply.match != "*"
                    fields = {"sport": sport, "verb": clip(verb, 32)}
                    if args_b:
                        fields["args"] = rt.secret(args_b) if reply and reply.secret else \
                            clip(args_b.decode("utf-8", "replace"))
                    event = reply.event if exact else "probe"
                    if seen := rt.seen_canaries(verb_b, args_b):
                        fields["canary_seen"], event = seen, "hit"
                    rt.log(event, src, **fields)
                    if reply and reply.send:
                        self.wfile.write(reply.send.encode())
                    reason = rt.check(src, ident=verb + " " + args_b[:200].decode("utf-8", "replace"),
                                      unknown=None if exact else verb.upper())
                    if reason:
                        rt.trip(src, reason)
                        if profile.scuttle.action != "log-only":
                            return
                    if reply and reply.close:
                        return
            except (_Drop, socket.timeout, TimeoutError, ConnectionError, OSError):
                return

    return _Server((bind, profile.port), Handler)
