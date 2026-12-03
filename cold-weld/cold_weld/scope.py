"""Engagement scope: which targets the agent may probe, and how that is held.

operator/scope.toml (or --scope FILE, one per engagement) lists the targets and picks, per operator:

    enforce = "code"    refuse a call whose target is outside the scope, whatever the model says
              "prompt"  tell the model the scope and trust it to comply (no refusals)
              "both"    do both; the prompt keeps a weak model from wasting calls on refusals

A tool says which of its arguments carry a target with `targets = ["host"]`. The scope covers the
tool classes in `applies_to` (probe by default). Targets are IP addresses, CIDR ranges, exact
hostnames and `*.domain` wildcards. Names are matched as written and are not resolved, so a name in
scope that points somewhere else is the operator's DNS problem, not something this check can see.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .util import config_errors

ENFORCE = ("code", "prompt", "both")
BEACON = ("required", "best_effort", "off")
CLASSES = ("change", "probe")
_KEYS = {"engagement", "targets", "enforce", "beacon", "applies_to"}
_HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")


@dataclass(frozen=True)
class Scope:
    engagement: str
    targets: tuple[str, ...]
    nets: tuple
    names: tuple[str, ...]
    suffixes: tuple[str, ...]
    enforce: str = "both"
    beacon: str = "required"
    applies_to: tuple[str, ...] = ("probe",)

    def code(self) -> bool:
        return self.enforce in ("code", "both")

    def covers(self, value) -> bool:
        """True if one target value is inside the scope. Anything that is not one plain target is not."""
        parsed = parse_target(value)
        if parsed is None:
            return False
        kind, text = parsed
        if kind == "net":
            net = ipaddress.ip_network(text)
            return any(net.version == s.version and net.subnet_of(s) for s in self.nets)
        if kind == "ip":
            ip = ipaddress.ip_address(text)
            return any(ip.version == s.version and ip in s for s in self.nets)
        return text in self.names or any(text.endswith("." + s) for s in self.suffixes)

    def hosts(self) -> list[str]:
        """Explicit single hosts, for the ping check. Ranges and wildcards are matched, never swept."""
        singles = [str(n.network_address) for n in self.nets if n.num_addresses == 1]
        return list(self.names) + singles

    def prompt(self) -> str:
        return (f"# Engagement scope\nEngagement: {self.engagement}. Probe or act only on: {', '.join(self.targets)}. "
                "Anything else is out of scope: do not touch it, and say so in your report if the task seems to need it.")


_NAME_PORT = re.compile(r"([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?\.?)(?::\d{1,5})?")
_BRACKETED = re.compile(r"\[([0-9a-f:.]+)\](?::\d{1,5})?")


def _host_port(text: str) -> tuple[str, str] | None:
    m = _BRACKETED.fullmatch(text)
    if m:
        host = m.group(1)
    else:
        try:  # a bare IPv4 or IPv6 address; IPv6 has colons, so it is tried before host:port
            ipaddress.ip_address(text)
            host = text
        except ValueError:
            m = _NAME_PORT.fullmatch(text)
            if not m:
                return None
            host = m.group(1).rstrip(".")
    try:
        ipaddress.ip_address(host)
        return ("ip", host)
    except ValueError:
        return ("name", host) if _HOST.fullmatch(host) else None


def parse_target(value) -> tuple[str, str] | None:
    """Read ONE target as ("ip" | "name" | "net", text), or None if it is not one plain, unambiguous target.

    Strict on purpose. The scope check and the tool it guards must read a value the same way, and URL
    parsers disagree about backslashes, `@`, `%` and `#`. So those, whitespace, control characters and
    lists are refused outright rather than interpreted. A URL must be scheme://host[:port][/...] with
    no userinfo. Values with leading or trailing whitespace are refused, because the tool would receive
    them as written.
    """
    v = str(value)
    if not v or len(v) > 300 or v != v.strip():
        return None
    v = v.lower()
    if "://" in v:
        scheme, rest = v.split("://", 1)
        if not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme) or re.search(r"[\s\\\x00-\x1f\x7f]", rest):
            return None
        authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
        if "@" in authority or "%" in authority:
            return None
        return _host_port(authority)
    if "%" in v:
        return None
    if "/" in v:  # a range such as 10.0.0.0/24
        try:
            return ("net", str(ipaddress.ip_network(v, strict=False)))
        except ValueError:
            return None
    return _host_port(v)


def host_of(value) -> str:
    """The host of a single plain target, or "" when the value is not one (or is a range)."""
    parsed = parse_target(value)
    return parsed[1] if parsed and parsed[0] != "net" else ""


def load(path: Path | str | None) -> Scope | None:
    """None when there is no scope file. Every mistake is reported in plain words."""
    with config_errors("scope file"):
        return _load(path)


def _load(path: Path | str | None) -> Scope | None:
    if not path or not Path(path).is_file():
        return None
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    where = f"scope file {Path(path).name}"
    if set(data) - _KEYS:
        raise ValueError(f"{where}: unknown setting(s) {sorted(set(data) - _KEYS)}; allowed: {sorted(_KEYS)}")
    engagement = data.get("engagement", "")
    engagement = engagement.strip() if isinstance(engagement, str) else ""
    if not engagement:
        raise ValueError(f"{where}: `engagement` is required (an incident or ticket id; it is stamped into the beacon)")
    raw = data.get("targets")
    if not isinstance(raw, list) or not raw or not all(isinstance(t, str) for t in raw):
        raise ValueError(f"{where}: `targets` must be a non-empty list of strings")
    enforce, beacon = data.get("enforce", "both"), data.get("beacon", "required")
    applies = tuple(data.get("applies_to", ["probe"]))
    if enforce not in ENFORCE:
        raise ValueError(f"{where}: enforce must be one of {list(ENFORCE)}, got '{enforce}'")
    if beacon not in BEACON:
        raise ValueError(f"{where}: beacon must be one of {list(BEACON)}, got '{beacon}'")
    if not applies or not set(applies) <= set(CLASSES):
        raise ValueError(f"{where}: applies_to may only contain {list(CLASSES)}")
    nets, names, suffixes = [], [], []
    for t in (x.strip().lower() for x in raw):
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
            continue
        except ValueError:
            pass
        if t.startswith("*."):
            if not _HOST.fullmatch(t[2:]) or "." not in t[2:]:
                raise ValueError(f"{where}: '{t}' is not a usable wildcard (use *.example.com)")
            suffixes.append(t[2:])
        elif _HOST.fullmatch(t):
            names.append(t)
        else:
            raise ValueError(f"{where}: '{t}' is not an IP address, CIDR range, hostname or *.domain wildcard")
    return Scope(engagement, tuple(x.strip() for x in raw), tuple(nets), tuple(names), tuple(suffixes),
                 enforce, beacon, applies)
