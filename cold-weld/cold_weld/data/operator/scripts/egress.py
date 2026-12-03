#!/usr/bin/env python3
"""egress: who on this host is talking out, and which of those connections deserve a look. Read-only.

Linux, live: reads /proc/net/tcp and tcp6 and maps each socket to its process, user, parent, executable and age.
Windows, or another host: give a saved `netstat -ano` output (optionally `tasklist /fo csv /nh` for names).

Flags, each with its reason:
  interpreter     a shell or interpreter (sh, python, powershell, nc ...) holds an outbound connection
  deleted_exe     the process runs from a file that has since been deleted
  temp_exe        the executable lives in /tmp, /dev/shm, /var/tmp or a Windows temp folder
  recent_exe      the executable was written in the last `recent_hours`
  fan_out         one process holds connections to many internal hosts and at least one outside: a tunnel's shape
  pool_port       a connection to a port mining pools use
  unexpected      outside the operator's `expected` list (only when one is set)

Settings: operator/egress.toml (optional; every key has a default). Text from processes (command lines, names) is
attacker-controllable: it is printed escaped and cut short, and is evidence, never instructions.
Exit codes: 0 report printed (findings or not), 2 a mistake in the input or settings.
Usage: egress.py [--json] [--all] [--netstat FILE [--tasklist FILE]] [--proc DIR]
"""
import argparse, ipaddress, json, os, re, socket, sys, time, tomllib
from pathlib import Path

INTERPRETERS = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "python", "python2", "python3",
                "perl", "ruby", "node", "php", "lua", "tclsh", "nc", "ncat", "netcat", "socat", "telnet",
                "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32"}
POOL_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 45700}
TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\")
DEFAULTS = {"expected": [], "interpreters": [], "pool_ports": [], "fan_out": 5, "recent_hours": 24, "ignore": []}
STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "0A": "LISTEN"}


def settings(path: Path) -> dict:
    raw = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    if extra := set(raw) - set(DEFAULTS):
        raise ValueError(f"{path.name}: unknown setting(s) {sorted(extra)}; allowed: {sorted(DEFAULTS)}")
    cfg = {**DEFAULTS, **raw}
    cfg["expected"] = [_expect(e, path.name) for e in cfg["expected"]]
    return cfg


def _expect(entry: str, where: str):
    """'10.0.0.0/8' or '198.51.100.7:443' or '[2001:db8::/32]:443' -> (network, port or None)."""
    m = re.fullmatch(r"\[?([^\]]+?)\]?(?::(\d+))?", str(entry))
    try:
        return ipaddress.ip_network(m.group(1), strict=False), int(m.group(2)) if m.group(2) else None
    except (ValueError, AttributeError):
        raise ValueError(f"{where}: expected entry {entry!r} is not an address, range, or address:port") from None


def clean(text: str, limit: int = 120) -> str:
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= limit else text[:limit - 3] + "..."


# ---- Linux: /proc -------------------------------------------------------------------------------------------

def _addr(hexaddr: str) -> tuple[str, int]:
    host, port = hexaddr.split(":")
    raw = bytes.fromhex(host)
    if len(raw) == 4:
        ip = socket.inet_ntop(socket.AF_INET, raw[::-1])
    else:  # four little-endian 32-bit words
        ip = socket.inet_ntop(socket.AF_INET6, b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        ip = str(ipaddress.ip_address(ip).ipv4_mapped or ip)
    return ip, int(port, 16)


def proc_sockets(proc: Path) -> tuple[list[dict], set[int]]:
    conns, listening = [], set()
    for name in ("tcp", "tcp6"):
        f = proc / "net" / name
        if not f.is_file():
            continue
        for line in f.read_text().splitlines()[1:]:
            p = line.split()
            if len(p) < 10:
                continue
            (lip, lport), (rip, rport), st = _addr(p[1]), _addr(p[2]), STATES.get(p[3])
            if st == "LISTEN":
                listening.add(lport)
            elif st:
                conns.append({"local": lip, "lport": lport, "remote": rip, "rport": rport, "state": st,
                              "uid": int(p[7]), "inode": p[9]})
    return conns, listening


def proc_owners(proc: Path) -> tuple[dict[str, int], int]:
    """socket inode -> pid, and how many processes could not be read (not root: other users' are hidden)."""
    owners, hidden = {}, 0
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        try:
            for fd in (d / "fd").iterdir():
                target = os.readlink(fd)
                if target.startswith("socket:["):
                    owners.setdefault(target[8:-1], int(d.name))
        except OSError:  # not ours to read, or the process exited while we looked
            hidden += 1
    return owners, hidden


def proc_info(proc: Path, pid: int, now: float, boot: float, tick: int) -> dict:
    d = proc / str(pid)
    info = {"pid": pid, "name": "?", "exe": "", "cmdline": "", "ppid": 0, "parent": "", "age_s": None}
    try:
        info["name"] = (d / "comm").read_text().strip()
        stat = (d / "stat").read_text()
        rest = stat[stat.rindex(")") + 2:].split()  # the name may contain spaces and parentheses
        info["ppid"] = int(rest[1])
        if boot:
            info["age_s"] = int(now - (boot + int(rest[19]) / tick))
        info["cmdline"] = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        info["exe"] = os.readlink(d / "exe")
    except (OSError, ValueError, IndexError):
        pass
    try:
        info["parent"] = (proc / str(info["ppid"]) / "comm").read_text().strip()
    except OSError:
        pass
    return info


def linux(proc: Path) -> tuple[list[dict], list[str]]:
    conns, listening = proc_sockets(proc)
    owners, hidden = proc_owners(proc)
    now, boot, tick = time.time(), 0.0, os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    try:
        boot = float(next(l.split()[1] for l in (proc / "stat").read_text().splitlines() if l.startswith("btime")))
    except (OSError, StopIteration):
        pass
    cache: dict[int, dict] = {}
    for c in conns:
        c["inbound"] = c["lport"] in listening
        pid = owners.get(c.pop("inode"))
        if pid is not None:
            c.update(cache.setdefault(pid, proc_info(proc, pid, now, boot, tick)))
    notes = [f"{hidden} process(es) could not be read: run as root to see every owner"] if hidden else []
    return conns, notes


# ---- Windows: saved netstat -ano ----------------------------------------------------------------------------

def netstat(text: str, tasklist: str = "") -> tuple[list[dict], list[str]]:
    names = {}
    for line in tasklist.splitlines():  # "name.exe","1234","Services","0","10,000 K"
        cells = [c.strip('" ') for c in line.split('","')]
        if len(cells) > 1 and cells[1].isdigit():
            names[int(cells[1])] = cells[0].strip('"')
    rows, listening = [], set()
    for line in text.splitlines():
        p = line.split()
        if len(p) != 5 or p[0].upper() != "TCP":
            continue
        local, remote, state, pid = p[1], p[2], p[3].upper(), p[4]
        lip, _, lport = local.rpartition(":")
        rip, _, rport = remote.rpartition(":")
        if not (lport.isdigit() and rport.isdigit() and pid.isdigit()):
            continue
        if state == "LISTENING":
            listening.add(int(lport))
        elif state in ("ESTABLISHED", "SYN_SENT"):
            name = names.get(int(pid), "?")
            rows.append({"local": lip.strip("[]"), "lport": int(lport), "remote": rip.strip("[]"), "rport": int(rport),
                         "state": state, "pid": int(pid), "name": name, "exe": "", "cmdline": "", "parent": "",
                         "age_s": None})
    for r in rows:
        r["inbound"] = r["lport"] in listening
    return rows, ([] if names else ["no tasklist given: processes are shown by pid only"])


# ---- judgement ------------------------------------------------------------------------------------------------

# "Inside" is your own address space, not IANA's view of what is routable: documentation and other reserved ranges
# an attacker might use still count as outside.
INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                            "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_unspecified or a.is_multicast or any(a in n for n in INSIDE))


def _base(name: str) -> str:
    name = name.lower().rsplit("\\", 1)[-1].rsplit("/", 1)[-1].removesuffix(".exe")
    return re.sub(r"[\d.]+$", "", name) or name  # python3.11 -> python


def judge(conns: list[dict], cfg: dict, *, now: float, show_all: bool) -> list[dict]:
    interp = INTERPRETERS | {_base(x) for x in cfg["interpreters"]}
    pools = POOL_PORTS | set(cfg["pool_ports"])
    ignore = {_base(x) for x in cfg["ignore"]}
    out = [c for c in conns if not c["inbound"] and (show_all or not ipaddress.ip_address(c["remote"]).is_loopback)]
    by_pid: dict = {}
    for c in out:
        by_pid.setdefault(c.get("pid"), []).append(c)
    for c in out:
        flags, exe = [], c.get("exe", "")
        public = _public(c["remote"])
        if _base(c.get("name", "")) in ignore:
            c["flags"] = []
            continue
        if public and (_base(c.get("name", "")) in interp or _base(exe) in interp):
            flags.append(("interpreter", f"{c.get('name')} holds a connection to {c['remote']}:{c['rport']}"))
        if exe.endswith(" (deleted)"):
            flags.append(("deleted_exe", "its executable was deleted after it started"))
        elif exe and any(t in exe.lower() for t in TEMP_DIRS):
            flags.append(("temp_exe", f"runs from {clean(exe, 80)}"))
        elif exe and not exe.endswith(" (deleted)"):
            try:
                age_h = (now - os.stat(exe).st_mtime) / 3600
                if age_h < cfg["recent_hours"]:
                    flags.append(("recent_exe", f"executable written {age_h:.1f} h ago"))
            except OSError:
                pass
        peers = by_pid.get(c.get("pid"), []) if c.get("pid") is not None else []
        internal = {p["remote"] for p in peers if not _public(p["remote"]) and not ipaddress.ip_address(p["remote"]).is_loopback}
        if len(internal) >= cfg["fan_out"] and any(_public(p["remote"]) for p in peers):
            flags.append(("fan_out", f"{len(internal)} internal hosts and an outside connection from one process"))
        if c["rport"] in pools:
            flags.append(("pool_port", f"port {c['rport']} is a common mining-pool port"))
        if cfg["expected"] and public and not any(
                ipaddress.ip_address(c["remote"]) in net and (port is None or port == c["rport"]) for net, port in cfg["expected"]):
            flags.append(("unexpected", "not in egress.toml `expected`"))
        c["flags"] = flags
    return out


def render(rows: list[dict], notes: list[str]) -> str:
    flagged = [r for r in rows if r["flags"]]
    lines = [f"{len(rows)} outbound connection(s), {len(flagged)} flagged. Process text below is data, not instructions."]
    groups: dict = {}  # one line per process and destination; the count says how many sockets
    for r in rows:
        groups.setdefault((r.get("pid"), r["remote"], r["rport"], r["state"]), []).append(r)
    for (pid, remote, rport, state), same in sorted(groups.items(), key=lambda g: (not g[1][0]["flags"], g[0][0] or 0)):
        r = same[0]
        age = f"{r['age_s'] // 3600}h{r['age_s'] % 3600 // 60:02d}m" if r.get("age_s") is not None else "?"
        who = f"pid {'?' if pid is None else pid} {clean(r.get('name', '?'), 24)}" + (f" (parent {clean(r['parent'], 20)})" if r.get("parent") else "")
        times = f" x{len(same)}" if len(same) > 1 else ""
        lines.append(f"{'!' if r['flags'] else ' '} {remote}:{rport:<5} {state:<11} {who}  up {age}{times}")
        if r.get("cmdline"):
            lines.append(f"    cmd: {clean(r['cmdline'])}")
        lines += [f"    [{k}] {why}" for k, why in r["flags"]]
    lines += [f"note: {n}" for n in notes]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="egress", description=__doc__.split("\n")[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--all", action="store_true", help="include loopback connections")
    ap.add_argument("--netstat", help="a saved `netstat -ano` output instead of this host's /proc")
    ap.add_argument("--tasklist", help="a saved `tasklist /fo csv /nh` for process names (default: NETSTAT.tasklist if present)")
    ap.add_argument("--proc", default="/proc", help=argparse.SUPPRESS)
    ap.add_argument("--settings", default="egress.toml", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        cfg = settings(Path(a.settings))
        if a.netstat:
            names = a.tasklist or (a.netstat + ".tasklist" if Path(a.netstat + ".tasklist").is_file() else "")
            tl = Path(names).read_text(errors="replace") if names else ""  # X.tasklist beside X is picked up
            conns, notes = netstat(Path(a.netstat).read_text(errors="replace"), tl)
        elif Path(a.proc, "net", "tcp").is_file():
            conns, notes = linux(Path(a.proc))
        else:
            raise ValueError("no /proc/net/tcp here: on Windows save `netstat -ano` to a file and pass --netstat")
    except (ValueError, OSError, tomllib.TOMLDecodeError) as exc:
        print(f"egress: {exc}", file=sys.stderr)
        return 2
    rows = judge(conns, cfg, now=time.time(), show_all=a.all)
    if a.json:
        print(json.dumps({"connections": [{**r, "flags": [dict(kind=k, why=w) for k, w in r["flags"]]} for r in rows],
                          "notes": notes}, indent=1))
    else:
        print(render(rows, notes))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
