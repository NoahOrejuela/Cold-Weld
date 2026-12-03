"""A signed ping before a probe, so network auditing can tell sanctioned enumeration from an intruder's.

Before the harness runs a probe against an in-scope target it sends that target one ICMP echo whose
payload starts with a 16-byte marker:

    "CW"  version(1)  engagement tag(3)  minute counter(4, big-endian)  MAC(6)

The tag is the first 3 bytes of SHA-256(engagement id), so the sensor can match it to a ticket without
the ticket id being in the clear. The MAC is HMAC-SHA256 under a key shared with your audit tooling,
over the marker and the destination address, truncated to 6 bytes. A forged marker fails verification,
and a marker captured for one host is useless against another. A captured marker can be replayed to
the same host until it ages out of the window the verifier accepts, so treat a valid marker as
attribution to confirm against the engagement ticket, not as a reason to silence an alert.

On a sensor, the marker is at ICMP offset 8:   tcpdump -nn -X 'icmp[icmptype]=8 and icmp[8:2]=0x4357'
`cold-weld beacon verify` checks one.

Sending uses an unprivileged ICMP socket where the OS allows it (Linux: net.ipv4.ping_group_range) and a
raw socket when the process is privileged. IPv4 only. Not supported on Windows yet.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import socket
import struct
import time

MAGIC, VERSION = b"CW", 1
KEY_ENV = "COLD_WELD_BEACON_KEY"
WINDOW_MIN = 1440  # how old a marker the verifier accepts by default
SKEW_MIN = 5  # tolerated clock difference into the future


class BeaconError(RuntimeError):
    pass


def keygen() -> str:
    return os.urandom(32).hex()


def key_from_env() -> bytes:
    raw = os.environ.get(KEY_ENV, "").strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        key = b""
    if len(key) < 16:
        raise BeaconError(f"set {KEY_ENV} to a hex key of at least 16 bytes (`cold-weld beacon keygen` makes one) "
                          "and share it with your audit tooling")
    return key


def tag_of(engagement: str) -> bytes:
    return hashlib.sha256(engagement.encode()).digest()[:3]


def _mac(key: bytes, body: bytes, dest_ip: str) -> bytes:
    return hmac.new(key, body + ipaddress.ip_address(dest_ip).packed, hashlib.sha256).digest()[:6]


def marker(key: bytes, engagement: str, dest_ip: str, now: float | None = None) -> bytes:
    minute = int((time.time() if now is None else now) // 60) & 0xFFFFFFFF
    body = MAGIC + bytes([VERSION]) + tag_of(engagement) + minute.to_bytes(4, "big")
    return body + _mac(key, body, dest_ip)


def classify(key: bytes, payload: bytes, dest_ip: str, engagement: str | None = None, *,
             now: float | None = None, window_min: int = WINDOW_MIN) -> tuple[str, str]:
    """What an ICMP echo payload sent to dest_ip is: (kind, explanation). Kinds:
    signed            ours: valid signature, right engagement, inside the window
    unsigned          not a Cold-Weld marker at all: someone else's ping or scan
    invalid           looks like ours but the signature fails: forged, another key, or a different destination
    other_engagement  validly signed, for another engagement
    stale             validly signed but outside the window: a replayed or delayed marker"""
    if len(payload) < 16 or payload[:2] != MAGIC:
        return "unsigned", "not a Cold-Weld marker (missing the CW prefix)"
    if payload[2] != VERSION:
        return "invalid", f"unknown marker version {payload[2]}"
    body, mac = payload[:10], payload[10:16]
    if not hmac.compare_digest(mac, _mac(key, body, dest_ip)):
        return "invalid", "signature does not match: wrong key, wrong destination address, or forged"
    if engagement is not None and payload[3:6] != tag_of(engagement):
        return "other_engagement", f"signature is valid but the engagement tag is not that of '{engagement}'"
    age = ((time.time() if now is None else now) // 60) - int.from_bytes(payload[6:10], "big")
    if age < -SKEW_MIN or age > window_min:
        return "stale", f"signature is valid but the marker is {age:.0f} minutes old (window {window_min})"
    return "signed", (f"signed for {dest_ip}, engagement tag {payload[3:6].hex()}"
                      f"{' (matches ' + engagement + ')' if engagement else ''}, sent {max(age, 0):.0f} minute(s) ago")


def check(key: bytes, payload: bytes, dest_ip: str, engagement: str | None = None, *,
          now: float | None = None, window_min: int = WINDOW_MIN) -> tuple[bool, str]:
    """Verify a captured ICMP payload that was sent to dest_ip. Returns (valid, explanation)."""
    kind, why = classify(key, payload, dest_ip, engagement, now=now, window_min=window_min)
    return kind == "signed", why


def resolve(host: str) -> list[str]:
    """IPv4 addresses for a host or literal address, at most four."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        except OSError as exc:
            raise BeaconError(f"cannot resolve {host}: {exc}") from None
        return list(dict.fromkeys(i[4][0] for i in infos))[:4]
    if ip.version != 4:
        raise BeaconError("IPv6 targets are not supported by the beacon yet")
    return [str(ip)]


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def ping(ip: str, payload: bytes, timeout: float = 2.0) -> dict:
    """Send one echo request carrying payload. Returns sent, replied, rtt_ms, via and error."""
    payload = payload.ljust(32, b"\0")
    ident = os.getpid() & 0xFFFF
    head = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
    packet = struct.pack("!BBHHH", 8, 0, _checksum(head + payload), ident, 1) + payload
    last = "no ICMP socket available"
    for via, kind in (("dgram", socket.SOCK_DGRAM), ("raw", socket.SOCK_RAW)):
        try:
            sock = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
        except OSError as exc:
            last = str(exc)
            continue
        with sock:
            sock.settimeout(timeout)
            start = time.monotonic()
            try:
                sock.sendto(packet, (ip, 0))
            except OSError as exc:
                return {"sent": False, "replied": False, "rtt_ms": None, "via": via, "error": str(exc)}
            while True:
                try:
                    data, addr = sock.recvfrom(2048)
                except (socket.timeout, OSError):
                    return {"sent": True, "replied": False, "rtt_ms": None, "via": via, "error": ""}
                icmp = data[(data[0] & 15) * 4:] if via == "raw" else data  # a raw socket includes the IP header
                if addr[0] == ip and len(icmp) >= 8 and icmp[0] == 0 and (via == "dgram" or icmp[4:6] == head[4:6]):
                    return {"sent": True, "replied": True, "rtt_ms": round((time.monotonic() - start) * 1000, 2),
                            "via": via, "error": ""}
    return {"sent": False, "replied": False, "rtt_ms": None, "via": "",
            "error": f"cannot send ICMP: {last}. Allow unprivileged ping (net.ipv4.ping_group_range) or run privileged"}
