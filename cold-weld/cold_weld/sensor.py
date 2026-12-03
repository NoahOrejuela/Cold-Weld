"""Beacon sensor: read ICMP echo requests from a packet capture and tell this tool's signed probes apart from
everyone else's.

Every echo request is classified with beacon.classify against the destination it was sent to and the time it was
captured: signed (ours), unsigned (someone else's ping or sweep), invalid (looks like ours, signature fails: forged
or another key), other_engagement, or stale (a valid marker outside the window: replayed). The report groups them
by source host, because the question it answers is "who else is enumerating this network?".

Standard library only. Reads pcap files (microsecond or nanosecond, either byte order) with Ethernet (and VLAN),
raw IP, and Linux cooked (SLL, SLL2) link types. pcapng is not read; convert with `editcap -F pcap in out`.
Live capture uses an AF_PACKET raw socket, which needs Linux and root. Line-rate sensing on a busy link is a job
for a dedicated sensor; this is for triage of a capture or a short live window.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field

from . import beacon

MAX_FILE = 512 * 1024 * 1024  # the agent's beacon_scan reads a capture whole; larger ones are cut first
KINDS = ("signed", "unsigned", "invalid", "other_engagement", "stale")
_LABEL = {"signed": "signed (this tool, this engagement)", "unsigned": "UNSIGNED: not this tool",
          "invalid": "INVALID signature: forged, another key, or rewritten", "stale": "STALE marker: replayed or delayed",
          "other_engagement": "signed for ANOTHER engagement"}


class CaptureError(ValueError):
    pass


def read_pcap(data: bytes):
    """Yield (timestamp, frame, linktype) for each record. A cut-off final record is skipped, not fatal."""
    if len(data) < 24:
        raise CaptureError("not a pcap file: too short for a header")
    magic = data[:4]
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if magic not in formats:
        if magic == b"\x0a\x0d\x0d\x0a":
            raise CaptureError("this is pcapng; convert it with `editcap -F pcap IN OUT` and scan the result")
        raise CaptureError("not a pcap file (unknown magic number)")
    order, unit = formats[magic]
    linktype = struct.unpack(order + "I", data[20:24])[0] & 0x0FFFFFFF
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(order + "IIII", data[pos:pos + 16])
        pos += 16
        if pos + incl > len(data):
            yield None  # truncated record
            return
        yield sec + frac * unit, data[pos:pos + incl], linktype
        pos += incl
    if pos != len(data):
        yield None  # a header cut short


LINKTYPES = (1, 101, 228, 113, 276)  # Ethernet, raw IP, raw IPv4, Linux cooked v1 and v2


def _ipv4(frame: bytes, linktype: int) -> bytes | None:
    """The IPv4 packet inside a frame, or None."""
    if linktype == 1:  # Ethernet, with up to two VLAN tags
        if len(frame) < 14:
            return None
        etype, off = struct.unpack("!H", frame[12:14])[0], 14
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
            etype, off = struct.unpack("!H", frame[off + 2:off + 4])[0], off + 4
        return frame[off:] if etype == 0x0800 else None
    if linktype in (101, 228):  # raw IP, raw IPv4
        return frame if frame[:1] and frame[0] >> 4 == 4 else None
    if linktype == 113:  # Linux cooked v1
        return frame[16:] if len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if linktype == 276:  # Linux cooked v2
        return frame[20:] if len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    return None


def echo_request(frame: bytes, linktype: int) -> tuple[str, str, bytes] | None:
    """(source, destination, payload) for an ICMP echo request, else None."""
    ip = _ipv4(frame, linktype)
    if not ip or len(ip) < 20 or ip[9] != 1:
        return None
    if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:
        return None  # a later fragment of a large ping: its bytes are payload, not an ICMP header
    ihl = (ip[0] & 0x0F) * 4
    icmp = ip[ihl:]
    if len(icmp) < 8 or icmp[0] != 8:
        return None
    return str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20])), icmp[8:]


@dataclass
class Source:
    kinds: dict = field(default_factory=lambda: defaultdict(int))
    dests: set = field(default_factory=set)
    first: float = 0.0
    last: float = 0.0
    examples: list = field(default_factory=list)  # (time, dest, kind, why) for anything not signed


@dataclass
class Report:
    packets: int = 0
    echoes: int = 0
    skipped: int = 0  # truncated records
    unread: dict = field(default_factory=lambda: defaultdict(int))  # link type -> frames this reader cannot decode
    sources: dict = field(default_factory=lambda: defaultdict(Source))

    def count(self, kind: str) -> int:
        return sum(s.kinds[kind] for s in self.sources.values())

    @property
    def clean(self) -> bool:
        return not self.unread and all(self.count(k) == 0 for k in KINDS if k != "signed")


def scan(records, key: bytes, engagement: str | None = None, window_min: int = beacon.WINDOW_MIN) -> Report:
    rep = Report()
    for rec in records:
        if rec is None:
            rep.skipped += 1
            continue
        ts, frame, linktype = rec
        rep.packets += 1
        if linktype not in LINKTYPES:
            rep.unread[linktype] += 1
            continue
        echo = echo_request(frame, linktype)
        if echo is None:
            continue
        src, dst, payload = echo
        rep.echoes += 1
        kind, why = beacon.classify(key, payload, dst, engagement, now=ts, window_min=window_min)
        s = rep.sources[src]
        s.kinds[kind] += 1
        s.dests.add(dst)
        s.first = min(s.first or ts, ts)
        s.last = max(s.last, ts)
        if kind != "signed" and len(s.examples) < 3:
            s.examples.append((ts, dst, kind, why))
    return rep


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts))


def render(rep: Report) -> str:
    lines = [f"{rep.packets} packets, {rep.echoes} ICMP echo requests"
             + (f", {rep.skipped} truncated record(s) skipped" if rep.skipped else "")]
    lines.append("  " + ", ".join(f"{k}: {rep.count(k)}" for k in KINDS))
    order = sorted(rep.sources.items(), key=lambda kv: (kv[1].kinds["signed"] == sum(kv[1].kinds.values()), kv[0]))
    for src, s in order:
        total = sum(s.kinds.values())
        mix = ", ".join(f"{s.kinds[k]} {k}" for k in KINDS if s.kinds[k])
        lines.append(f"\nsource {src}: {total} echo request(s) to {len(s.dests)} host(s), {_when(s.first)} to "
                     f"{_when(s.last)} UTC ({mix})")
        for ts, dst, kind, why in s.examples:
            lines.append(f"  {_LABEL.get(kind, kind)}: {_when(ts)} to {dst}: {why}")
    for lt, n in rep.unread.items():  # silence here would read as "nobody pinged"
        lines.append(f"\nWARNING: {n} frame(s) of link type {lt} could not be decoded and were not checked; "
                     "convert with `editcap -T ether` or capture on an Ethernet interface")
    if rep.echoes and rep.clean:
        lines.append("\nevery echo request carries this engagement's valid marker")
    elif not rep.echoes and not rep.unread:
        lines.append("\nno ICMP echo requests in this capture")
    return "\n".join(lines)


def live(seconds: float, max_packets: int = 100_000):
    """Yield (timestamp, frame, 1) from every interface for `seconds`. Needs Linux and root (or CAP_NET_RAW)."""
    if not hasattr(socket, "AF_PACKET"):
        raise CaptureError("live capture needs Linux (AF_PACKET); scan a pcap file instead")
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except PermissionError:
        raise CaptureError("live capture needs root or CAP_NET_RAW; capture with tcpdump and scan the file instead") from None
    deadline, n = time.monotonic() + seconds, 0
    try:
        while n < max_packets and (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                break
            n += 1
            yield time.time(), frame, 1
    finally:
        sock.close()
