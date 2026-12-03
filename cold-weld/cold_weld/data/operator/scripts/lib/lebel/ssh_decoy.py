"""The SSH decoy: version exchange and algorithm negotiation only, then a hang-up. No authentication, no channel,
no shell; there is nothing behind it to reach.

What it records is what makes SSH clients distinguishable: the client's version string and its HASSH, the MD5 of
`kex;ciphers;macs;compression` from the client's KEXINIT (Salesforce's HASSH method). Tools and frameworks have
stable HASSH values, so the same value across decoys or days links the activity to one tool even as IPs change.

The decoy answers with a KEXINIT built from the profile's algorithm lists (random cookie, as a real server does) so
a scanner sees a plausible OpenSSH, then hangs up once the client's KEXINIT is read.
"""
from __future__ import annotations

import hashlib
import os
import socket
import socketserver
import struct

from .decoy import DecoyServer, Runtime, clip

MSG_KEXINIT = 20
MAX_PACKET = 35000  # RFC 4253 6.1


class _Server(DecoyServer, socketserver.ThreadingTCPServer):
    pass


def _name_list(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">I", len(b)) + b


def build_kexinit(algorithms: dict[str, str]) -> bytes:
    """A complete unencrypted SSH binary packet carrying our KEXINIT."""
    a = algorithms
    payload = bytes([MSG_KEXINIT]) + os.urandom(16) + b"".join(_name_list(x) for x in (
        a["kex"], a["hostkey"], a["ciphers"], a["ciphers"], a["macs"], a["macs"], a["compression"], a["compression"],
        "", "")) + b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - (len(payload) + 5) % 8
    pad += 8 if pad < 4 else 0
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)


def parse_kexinit(payload: bytes) -> dict:
    """The ten name-lists of a KEXINIT payload (starting at the message byte). Raises ValueError if malformed."""
    if not payload or payload[0] != MSG_KEXINIT or len(payload) < 17:
        raise ValueError("not a KEXINIT")
    off, lists = 17, []
    for _ in range(10):
        if off + 4 > len(payload):
            raise ValueError("truncated KEXINIT")
        (n,) = struct.unpack(">I", payload[off:off + 4])
        off += 4
        if off + n > len(payload):
            raise ValueError("truncated KEXINIT")
        lists.append(payload[off:off + n].decode("ascii", "replace"))
        off += n
    keys = ("kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c", "lang_c2s",
            "lang_s2c")
    return dict(zip(keys, lists))


def hassh(kex: dict) -> tuple[str, str]:
    algos = ";".join((kex["kex"], kex["enc_c2s"], kex["mac_c2s"], kex["comp_c2s"]))
    return hashlib.md5(algos.encode()).hexdigest(), algos


def _read_packet(rfile) -> bytes:
    head = rfile.read(5)
    if len(head) < 5:
        raise ConnectionError("closed")
    length, pad = struct.unpack(">IB", head)
    if not 5 <= length <= MAX_PACKET or pad >= length:
        raise ValueError("bad packet length")
    rest = rfile.read(length - 1)
    if len(rest) < length - 1:
        raise ConnectionError("closed")
    return rest[:length - 1 - pad]


def make_server(bind: str, rt: Runtime) -> socketserver.TCPServer:
    profile = rt.profile
    cap = profile.capture

    class Handler(socketserver.StreamRequestHandler):
        timeout = cap.idle_timeout

        def handle(self) -> None:
            src, sport = self.client_address[0], self.client_address[1]
            if rt.is_ignored(src):
                return
            fields: dict = {"sport": sport}
            ident = ""
            try:
                self.wfile.write(profile.version.encode() + b"\r\n")
                for _ in range(10):  # RFC 4253 lets a peer send other lines before its version
                    line = self.rfile.readline(256)
                    if not line:
                        break
                    text = line.rstrip(b"\r\n").decode("utf-8", "replace")
                    if text.startswith("SSH-"):
                        ident = text
                        break
                    fields.setdefault("preamble", clip(text))
                if ident:
                    fields["ident"] = clip(ident, 255)
                    self.wfile.write(build_kexinit(profile.algorithms))
                    try:
                        kex = parse_kexinit(_read_packet(self.rfile))
                        fields["hassh"], algos = hassh(kex)
                        fields["hassh_algorithms"] = clip(algos, 600)
                    except ValueError as exc:
                        fields["kex_error"] = str(exc)
            except (socket.timeout, TimeoutError, ConnectionError, OSError):
                pass
            event = "handshake" if ident else ("probe" if "preamble" in fields else "connect")
            if seen := rt.seen_canaries(ident, fields.get("preamble", "")):
                fields["canary_seen"], event = seen, "hit"
            rt.log(event, src, **fields)
            reason = rt.check(src, ident=ident or fields.get("preamble", ""),
                              unknown=None if ident or "preamble" not in fields else fields["preamble"][:64])
            if reason:
                rt.trip(src, reason)

    return _Server((bind, profile.port), Handler)
