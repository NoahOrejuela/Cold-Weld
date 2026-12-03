"""The HTTP decoy: a banner and static routes. Every request is one telemetry line."""
from __future__ import annotations

import base64
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .decoy import DecoyServer, Runtime, clip, fingerprint
from .profile import Route

MAX_BODY = 64 * 1024  # read at most this much of a request body; past it the connection is closed
METHODS = ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH")
NOT_FOUND = Route("/", 404, "text/html", "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>"
                                         "<p>The requested URL was not found on this server.</p></body></html>",
                  "probe")
NOT_ALLOWED = Route("/", 405, "text/html", "<html><head><title>405 Method Not Allowed</title></head><body><h1>Method "
                                           "Not Allowed</h1></body></html>", "probe")


class _Server(DecoyServer, ThreadingHTTPServer):
    pass


def make_server(bind: str, rt: Runtime) -> ThreadingHTTPServer:
    """Build (not start) a server for an http profile. Raises OSError if the port cannot be bound."""
    profile = rt.profile

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = profile.banner, ""  # advertise the profile's banner; hide Python's
        protocol_version = "HTTP/1.1"
        timeout = profile.capture.idle_timeout

        def log_message(self, *a):  # telemetry is the record
            pass

        def version_string(self):
            return profile.banner

        def send_response(self, code, message=None):  # as the base class, minus a Server header when banner = ""
            self.send_response_only(code, message)
            if profile.banner:
                self.send_header("Server", profile.banner)
            self.send_header("Date", self.date_time_string())

        def send_error(self, code, message=None, explain=None):
            # The stock error page ("Error response ... Error code explanation") is a well-known http.server
            # fingerprint. Malformed requests, unknown methods (PROPFIND, CONNECT ...) and oversized lines get a
            # plain Apache-style page instead, and a probe line in the telemetry.
            short = self.responses.get(code, ("Error",))[0]
            body = (f"<html><head><title>{code} {short}</title></head><body><h1>{short}</h1></body></html>").encode()
            src = self.client_address[0]
            method, path = getattr(self, "command", None) or "", getattr(self, "path", None) or ""
            ua = self.headers.get("User-Agent", "") if getattr(self, "headers", None) else ""
            rt.log("probe", src, method=clip(method, 20), path=clip(path), ua=clip(ua), status=code,
                   sport=self.client_address[1], error=clip(str(message or short), 120))
            self.close_connection = True
            if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":
                # Python 3.11 and 3.12 leave a request line they could not parse at HTTP/0.9 and then write no
                # status line or headers: a bare body nginx never sends for an error. Answer as HTTP/1.1.
                self.request_version = "HTTP/1.1"
            try:
                self.send_response(code)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if method != "HEAD" and code >= 200 and code not in (204, 304):
                    self.wfile.write(body)
            except OSError:
                return
            reason = rt.check(src, ident=ua, unknown=f"{method} {path}"[:200])
            if reason:
                rt.trip(src, reason)

        def setup(self):
            if isinstance(self.request, ssl.SSLSocket):  # handshake here, in the connection's thread, not accept()
                self.request.settimeout(profile.capture.idle_timeout)
                try:
                    self.request.do_handshake()
                except (ssl.SSLError, OSError) as exc:
                    rt.log("tls_error", self.client_address[0], sport=self.client_address[1],
                           error=clip(str(exc), 120))
                    raise
            super().setup()

        def _read_body(self) -> bytes:
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            if n <= 0:
                return b""
            if n > MAX_BODY:
                self.close_connection = True
            try:
                return self.rfile.read(min(n, MAX_BODY))
            except (OSError, ValueError):
                self.close_connection = True
                return b""

        def _send(self, route: Route) -> None:
            body = route.body.encode()
            self.send_response(route.status)
            self.send_header("Content-Type", route.type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in {**profile.headers, **route.headers}.items():
                self.send_header(k, v)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def handle_one(self) -> None:
            src = self.client_address[0]
            if rt.is_ignored(src):
                self.close_connection = True  # dropped without an answer: this source tripped ignore-source
                return
            ua = self.headers.get("User-Agent", "")
            body = self._read_body()
            if self.headers.get("Transfer-Encoding"):
                self.close_connection = True  # a chunked body is not read; do not parse it as the next request
            path_only = self.path.split("?", 1)[0]
            route = next((r for r in profile.routes if r.matches(self.path)), None)
            unknown = None
            if route is None:
                route, unknown = NOT_FOUND, path_only
            elif route.methods and self.command not in route.methods:
                route = NOT_ALLOWED
            fields = {"method": self.command, "path": clip(self.path), "ua": clip(ua), "status": route.status,
                      "sport": self.client_address[1]}
            if host := self.headers.get("Host"):
                fields["host"] = clip(host, 100)
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("basic "):
                try:
                    user, _, pw = base64.b64decode(auth[6:].strip()).partition(b":")
                    fields["auth_user"] = clip(user.decode("utf-8", "replace"), 100)
                    fields["auth_pass"] = rt.secret(pw)
                except ValueError:
                    fields["auth"] = "malformed basic"
            elif auth:
                fields["auth"] = {"scheme": clip(auth.split(" ", 1)[0], 20), **rt.secret(auth.encode())}
            if body:
                if profile.capture.secrets == "plain" and profile.capture.body_bytes:
                    fields["body"] = body[:profile.capture.body_bytes].decode("utf-8", "replace")
                fields["body_fp"] = fingerprint(body)
            event = route.event
            if seen := rt.seen_canaries(self.path, str(self.headers), body):
                fields["canary_seen"], event = seen, "hit"  # a planted credential came back: always alert
            rt.log(event, src, **fields)
            reason = rt.check(src, ident=ua, unknown=unknown)
            if reason and profile.scuttle.action != "log-only":
                self.close_connection = True  # no further requests on this connection once it trips
            self._send(route)  # always answer the triggering request normally first
            if reason:
                rt.trip(src, reason)

    for m in METHODS:
        setattr(Handler, "do_" + m, Handler.handle_one)
    srv = _Server((bind, profile.port), Handler)
    if profile.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(profile.tls_cert, profile.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv
