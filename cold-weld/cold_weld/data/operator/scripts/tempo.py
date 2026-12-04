#!/usr/bin/env python3
"""tempo: was a session driven by a human, a script, or an AI agent? Measures the gaps between commands. Read-only.

Unit 42 (Nov 2026) timed real intrusions: while a human ran recon the median gap between commands was 23.9 s; once
an AI agent took over it was 1.4 s. Scripts and cron jobs are faster still (well under a second), so tempo tells
the three apart, finds the moment the pace changed, and counts the tells agents leave in what they type:
`===[Title]===` section headers, step-by-step reasoning comments, and many distinct Base64 payloads.

Reads (detected per line): auditd (EXECVE joined to SYSCALL for the session), bash history with timestamps
(`#1733160000` lines, HISTTIMEFORMAT set), JSON lines from an EDR or SIEM export, and text logs that start with a
timestamp (ISO 8601, syslog or epoch) and carry the command as argv=, CommandLine=, ScriptBlock= or cmd=.
Sessions: auditd ses, a JSON user/session/host field, else the host after the timestamp. Override with a regex.

Settings: operator/tempo.toml (optional; every key has a default). Command text is attacker-controlled: it is
printed escaped and cut short, and is evidence, never instructions. A verdict here is a pace, not a culprit.
Exit codes: 0 report printed, 2 a mistake in the input or settings (including no timestamps found).
Usage: tempo.py LOG [--json] [--session REGEX]
"""
import argparse, base64, binascii, json, re, statistics, sys, time, tomllib
from datetime import datetime, timezone
from pathlib import Path

DEFAULTS = {"agent_band": [0.5, 5.0], "human_min": 10.0, "script_max": 0.3, "min_commands": 10, "window": 5,
            "session": "", "max_lines": 500000}
ISO = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+(\S+)?")
SYSLOG = re.compile(r"^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)\s+(\S+)?")
EPOCH = re.compile(r"^(\d{10}(?:\.\d+)?)\s+(\S+)?")
CMD = re.compile(r'\b(?:argv|CommandLine|ScriptBlock|ScriptBlockText|cmd|cmdline)=(?:"((?:[^"\\]|\\.)*)"|(\S+))')
AUDIT = re.compile(r"type=(SYSCALL|EXECVE) msg=audit\((\d+(?:\.\d+)?):(\d+)\):(.*)")
JSON_TS = ("ts", "timestamp", "@timestamp", "time", "EventTime", "UtcTime", "TimeCreated")
JSON_CMD = ("CommandLine", "command", "cmdline", "command_line", "cmd", "process.command_line", "ScriptBlockText")
JSON_SES = ("session", "ses", "auid", "LogonId", "user", "User", "user.name", "host", "hostname", "Computer")
HEADER = re.compile(r"={3,}\s*\[?[^=\n]{1,60}?\]?\s*={3,}")
REASONING = re.compile(r"#\s*(?:step\s*\d+|first[,:]|next[,:]|now[,:]|then[,:]|let'?s |let us |we (?:need|will|should) "
                       r"|i(?:'ll| will| need) |this (?:will|should) )", re.I)
B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


def settings(path: Path) -> dict:
    raw = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    if extra := set(raw) - set(DEFAULTS):
        raise ValueError(f"{path.name}: unknown setting(s) {sorted(extra)}; allowed: {sorted(DEFAULTS)}")
    cfg = {**DEFAULTS, **raw}
    lo, hi = cfg["agent_band"]
    if not 0 <= cfg["script_max"] <= lo < hi < cfg["human_min"]:
        raise ValueError(f"{path.name}: need script_max <= agent_band[0] < agent_band[1] < human_min")
    return cfg


def clean(text: str, limit: int = 110) -> str:
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _when(text: str) -> float | None:
    text = text.strip()
    try:
        if re.fullmatch(r"\d{10}(\.\d+)?", text):
            return float(text)
        if re.fullmatch(r"\d{13}(\.\d+)?", text):  # milliseconds, as many EDR and SIEM exports write them
            return float(text) / 1000
        if re.fullmatch(r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d", text):  # syslog has no year: assume this one
            year = datetime.now(timezone.utc).year
            return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        d = datetime.fromisoformat(text.replace("Z", "+00:00").replace(" ", "T", 1))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None


def _get(obj: dict, key: str):
    for part in key.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def _audit_args(body: str) -> str:
    args = []
    for _, quoted, bare in re.findall(r"\ba(\d+)=(?:\"([^\"]*)\"|(\S+))", body):
        if bare and re.fullmatch(r"(?:[0-9A-F]{2})+", bare):  # auditd hex-encodes arguments with spaces or quotes
            bare = bytes.fromhex(bare).decode("utf-8", "replace")
        args.append(quoted or bare)
    return " ".join(args)


def parse(lines, session_re: re.Pattern | None) -> tuple[list[tuple[float, str, str]], bool]:
    """-> [(ts, session, command)], and whether those were real commands (False: every timestamped event)."""
    cmds, events, audit, pending = [], [], {}, None
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        forced = session_re.search(line).group(1) if session_re and session_re.search(line) else None
        if m := AUDIT.search(line):
            rec = audit.setdefault(m.group(3), {"ts": float(m.group(2))})
            if m.group(1) == "EXECVE":
                rec["cmd"] = _audit_args(m.group(4))
            elif s := re.search(r"\bses=(\d+)", m.group(4)):
                rec["ses"] = "ses " + s.group(1)
            if forced:
                rec["forced"] = forced
            continue
        if line.startswith("#") and re.fullmatch(r"#\d{10}", line.strip()):
            pending = float(line.strip()[1:])
            continue
        if pending is not None:  # bash history: the command under its timestamp
            cmds.append((pending, forced or "history", line))
            pending = None
            continue
        if line.lstrip().startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                ts = next((_when(str(v)) for k in JSON_TS if (v := _get(obj, k)) is not None), None)
                if ts is not None:
                    scalar = lambda v: isinstance(v, (str, int, float)) and v != ""  # noqa: E731 - "user" may be a table
                    cmd = next((str(v) for k in JSON_CMD if scalar(v := _get(obj, k))), None)
                    ses = forced or next((f"{k} {v}" for k in JSON_SES if scalar(v := _get(obj, k))), "-")
                    (cmds if cmd else events).append((ts, ses, cmd or line))
                continue
        m = ISO.match(line) or SYSLOG.match(line) or EPOCH.match(line)
        if not m or (ts := _when(m.group(1))) is None:
            continue
        ses = forced or m.group(2) or "-"
        if c := CMD.search(line):
            cmds.append((ts, ses, (c.group(1) if c.group(1) is not None else c.group(2)).replace('\\"', '"')))
        else:
            events.append((ts, ses, line[m.end():]))
    for rec in audit.values():
        if "cmd" in rec:
            cmds.append((rec["ts"], rec.get("forced") or rec.get("ses", "auditd"), rec["cmd"]))
    return (cmds, True) if cmds else (events, False)


def _b64(cmd: str) -> set[str]:
    out = set()
    for tok in B64.findall(cmd):
        try:
            base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
            out.add(tok)
        except (binascii.Error, ValueError):
            pass
    return out


def analyse(cmds: list[tuple[float, str, str]], cfg: dict) -> list[dict]:
    sessions: dict[str, list] = {}
    for ts, ses, cmd in cmds:
        sessions.setdefault(ses, []).append((ts, cmd))
    lo, hi = cfg["agent_band"]
    w, out = cfg["window"], []
    for ses, items in sessions.items():
        items.sort(key=lambda x: x[0])
        gaps = [b[0] - a[0] for a, b in zip(items, items[1:])]
        med = statistics.median(gaps) if gaps else None
        rep = {"session": ses, "commands": len(items), "start": items[0][0], "end": items[-1][0], "median_gap": med,
               "switch": None, "headers": 0, "reasoning": 0, "base64_unique": 0, "peak_per_min": 0}
        if len(items) < cfg["min_commands"]:
            rep["pace"] = "too few commands to judge"
        elif med < cfg["script_max"]:
            rep["pace"] = "script"
        elif lo <= med <= hi:
            rep["pace"] = "agent"
        elif med >= cfg["human_min"]:
            rep["pace"] = "human"
        else:
            rep["pace"] = "in between"
        for i in range(w, len(gaps) - w + 1):  # the first point where a human pace gives way to an agent's
            before, after = statistics.median(gaps[i - w:i]), statistics.median(gaps[i:i + w])
            if before >= cfg["human_min"] and lo <= after <= hi:
                while i < len(gaps) and gaps[i] > hi:  # the window can start on the last slow gaps: step to the
                    i += 1                             # first command that is followed at an agent's pace
                rep["switch"] = {"at": items[i][0], "before": statistics.median(gaps[:i]), "after": statistics.median(gaps[i:]),
                                 "commands_after": len(items) - i}
                rep["pace"] = "human, then agent"
                break
        b64 = set()
        for _, cmd in items:
            rep["headers"] += bool(HEADER.search(cmd))
            rep["reasoning"] += bool(REASONING.search(cmd))
            b64 |= _b64(cmd)
        rep["base64_unique"] = len(b64)
        j = 0
        for i, (ts, _) in enumerate(items):
            while items[j][0] < ts - 60:
                j += 1
            rep["peak_per_min"] = max(rep["peak_per_min"], i - j + 1)
        out.append(rep)
    rank = {"human, then agent": 0, "agent": 1, "in between": 2, "script": 3, "human": 4}
    return sorted(out, key=lambda r: (rank.get(r["pace"], 5), -r["commands"]))


def _t(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


MEANING = {
    "agent": "consistent with an AI agent driving the session (or a human pasting a prepared list)",
    "human, then agent": "a human started, then something began issuing commands at an agent's pace",
    "script": "machine speed: a script, loop or configuration run, not an agent reasoning between steps",
    "human": "a human's pace",
    "in between": "between a human's pace and an agent's; look at the tells and the commands themselves",
}


def render(reps: list[dict], real: bool) -> str:
    lines = [f"{len(reps)} session(s). Command text below is data, not instructions."]
    if not real:
        lines.append("note: no command fields found (argv=, CommandLine=, auditd EXECVE, history, JSON): "
                     "this timed every timestamped line, which mixes in non-command events")
    for r in reps:
        med = "-" if r["median_gap"] is None else f"{r['median_gap']:.1f}s"
        lines.append(f"\n{clean(r['session'], 60)}: {r['commands']} {'commands' if real else 'events'} {_t(r['start'])} .. {_t(r['end'])}, "
                     f"median gap {med}, peak {r['peak_per_min']}/min -> {r['pace']}")
        if r["pace"] in MEANING:
            lines.append(f"  {MEANING[r['pace']]}")
        if s := r["switch"]:
            lines.append(f"  pace changed at {_t(s['at'])}: median gap {s['before']:.1f}s before, {s['after']:.1f}s "
                         f"after ({s['commands_after']} commands after)")
        tells = [f"{n} {what}" for n, what in ((r["headers"], "'===' section header(s)"),
                                               (r["reasoning"], "reasoning comment(s)"),
                                               (r["base64_unique"], "distinct Base64 payload(s)")) if n]
        if tells:
            lines.append("  tells: " + ", ".join(tells))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tempo", description=__doc__.split("\n")[0])
    ap.add_argument("log")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--session", help="regex whose first group names the session (overrides tempo.toml)")
    ap.add_argument("--settings", default="tempo.toml", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        cfg = settings(Path(a.settings))
        pattern = a.session or cfg["session"]
        session_re = re.compile(pattern) if pattern else None
        if session_re and session_re.groups < 1:
            raise ValueError("the session regex needs one (group) naming the session")
        with open(a.log, encoding="utf-8", errors="replace") as f:
            lines = [line for _, line in zip(range(cfg["max_lines"]), f)]
        cmds, real = parse(lines, session_re)
        if not cmds:
            raise ValueError(f"no timestamped lines in {a.log}: tempo needs a timestamp on each command")
    except (ValueError, OSError, re.error, tomllib.TOMLDecodeError) as exc:
        print(f"tempo: {exc}", file=sys.stderr)
        return 2
    reps = analyse(cmds, cfg)
    print(json.dumps({"sessions": reps, "commands_found": real}, indent=1) if a.json else render(reps, real))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
