"""Compact incident reports, assembled by Cold Weld from evidence: no model, nothing it did not see.

`cold-weld ir [RUN]` reads a run's JSON twin (state/runs/<stamp>.json) and what Cold Weld itself recorded around
it: the alert and the unattended result, queued actions, canary registry and hits, Lebel telemetry for those
canaries, and the run's `tempo` and `beacon_scan` results. It writes a bottom line up front, the key evidence, a
timeline, the actors the evidence is consistent with (scored from operator/actors.toml), the actions, the gaps and
the indicators. Every value in it comes from one of those sources, so the report cannot invent an indicator.
"""

from __future__ import annotations

import contextlib
import datetime
import glob
import ipaddress
import json
import re
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import canary as canary_mod
from .bench import stated_verdict
from .util import config_errors, safe, verify_audit

SIGNALS = ("pace_agent", "handover", "pace_human", "pace_script", "agent_tells", "encoded_payloads",
           "canary_replayed", "cloud_key_use", "decoy_touched", "scanner", "internal_source", "external_source",
           "many_sources", "beacon_signed")
INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                            "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
_SESSION = re.compile(r"^(?P<s>\S.*?): (?P<n>\d+) (?:commands|events) (?P<a>\S+) \.\. (?P<b>\S+), median gap "
                      r"(?P<med>\S+), peak (?P<peak>\d+)/min -> (?P<pace>.+)$")
_SWITCH = re.compile(r"pace changed at (?P<at>\S+): median gap (?P<before>[\d.]+)s before, (?P<after>[\d.]+)s after")
_TELLS = re.compile(r"(\d+) '===' section header|(\d+) reasoning comment|(\d+) distinct Base64 payload")
_AKIA = re.compile(r"\bAKIA[A-Z0-9]{12,}\b")
_BEACON_SRC = re.compile(r"^source (?P<src>\S+): .*\((?P<mix>[^()]*)\)\s*$")
LIFECYCLE = canary_mod._NOT_HITS | {"autoscuttle"}  # Lebel's own events, not someone touching a decoy
MAX_EVIDENCE, MAX_TIMELINE, MAX_RECOMMENDED = 5, 8, 4


@dataclass
class Actor:
    name: str
    about: str
    signals: dict[str, float]
    against: dict[str, float]


@dataclass
class Facts:
    run: dict
    md: Path
    verdict: str = "unknown"
    result: dict = field(default_factory=dict)
    queued: list[dict] = field(default_factory=list)  # with "state": pending, expired, approved, denied, ...
    canaries: dict = field(default_factory=dict)       # id -> registry record
    touches: list[dict] = field(default_factory=list)  # Lebel telemetry lines for those canaries
    commands: list[dict] = field(default_factory=list)  # command-log lines where a canary appeared
    sessions: list[dict] = field(default_factory=list)  # tempo sessions
    signals: dict[str, str] = field(default_factory=dict)  # signal -> the evidence for it
    beacon_signed: dict[str, int] = field(default_factory=dict)  # source -> signed echo requests ("*": the total)
    audit: str = ""  # the audit chain's head hash, or why it failed verification
    tools: set[str] = field(default_factory=set)


# ---- loading --------------------------------------------------------------------------------------------------

def actors(operator: Path) -> list[Actor]:
    path = Path(operator) / "actors.toml"
    if not path.is_file():  # an operator folder from before 0.22: the shipped profiles
        path = Path(__file__).parent / "data" / "operator" / "actors.toml"
    with config_errors("actors.toml"):
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        out = []
        for a in raw.get("actor", []):
            for part in ("signals", "against"):
                if bad := set(a.get(part, {})) - set(SIGNALS):
                    raise ValueError(f"actors.toml: {a.get('name', '?')}: unknown signal(s) {sorted(bad)}; "
                                     f"known: {', '.join(SIGNALS)}")
            if not a.get("signals"):
                raise ValueError(f"actors.toml: {a.get('name', '?')}: needs at least one signal")
            if any(not isinstance(w, (int, float)) or isinstance(w, bool) or w <= 0
                   for part in ("signals", "against") for w in a.get(part, {}).values()):
                raise ValueError(f"actors.toml: {a.get('name', '?')}: weights must be numbers above zero "
                                 "(`against` weights are subtracted, so give them as positive numbers too)")
            out.append(Actor(str(a["name"]), str(a.get("about", "")), {k: float(v) for k, v in a["signals"].items()},
                             {k: float(v) for k, v in a.get("against", {}).items()}))
    return out


def find_run(state: Path, which: str = "") -> Path:
    """The run's JSON twin: by path, by stamp (or its start), or the latest."""
    runs = Path(state) / "runs"
    if which and Path(which).is_file():
        twin = Path(which).with_suffix(".json")
        if not twin.is_file():
            raise ValueError(f"{which} has no JSON twin ({twin.name}): runs before 0.22 have none")
        return twin
    twins = sorted(runs.glob(glob.escape(which) + "*.json")) if runs.is_dir() else []
    if not twins:
        raise ValueError((f"no run {which!r}" if which else "no run yet") +
                         f" with a JSON twin in {runs} (runs before 0.22 have none)")
    return twins[-1]


def _jsonl(path: Path) -> list[dict]:
    out = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                out.append(rec)
    except OSError:
        pass
    return out


def _results(run: dict, tool: str) -> list[str]:
    return [e["text"] for e in run["events"] if e.get("kind") == "result" and e.get("name") == tool and e.get("ok")]


def parse_tempo(text: str) -> list[dict]:
    """tempo's text report -> sessions (tests tie this to tempo's own output)."""
    sessions = []
    for line in text.splitlines():
        if m := _SESSION.match(line.strip()):
            sessions.append({**m.groupdict(), "switch": None, "headers": 0, "reasoning": 0, "base64": 0})
        elif sessions and (m := _SWITCH.search(line)):
            sessions[-1]["switch"] = m.groupdict()
        elif sessions and line.strip().startswith("tells:"):
            for h, r, b in _TELLS.findall(line):
                sessions[-1]["headers"] += int(h or 0)
                sessions[-1]["reasoning"] += int(r or 0)
                sessions[-1]["base64"] += int(b or 0)
    return sessions


def _read_json(path: Path) -> dict:
    with contextlib.suppress(OSError, ValueError):
        rec = json.loads(Path(path).read_text(encoding="utf-8"))
        return rec if isinstance(rec, dict) else {}
    return {}


def utc(ts) -> str:
    """Any ISO timestamp -> 'YYYY-MM-DDTHH:MM:SS.mmm' in UTC, so times compare and sort as text; '' if unreadable.
    A time without an offset is taken as UTC, as Lebel, auditd and Cold Weld write them."""
    try:
        d = datetime.datetime.fromisoformat(str(ts or "").strip().replace("Z", "+00:00"))
    except ValueError:
        return ""
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.timezone.utc)
    return d.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:23]


def _stamp_iso(stamp: str) -> str:
    """20261204T032403Z -> 2026-12-04T03:24:03.999: the run's record is stamped to the second, after the run."""
    return f"{stamp[0:4]}-{stamp[4:6]}-{stamp[6:8]}T{stamp[9:11]}:{stamp[11:13]}:{stamp[13:15]}.999"


def _session_host(name: str) -> str:
    """tempo names a session by its host, 'host app07' (JSON), 'ses 5' (auditd) or a regex group: the host, if any."""
    parts = name.split()
    return parts[-1] if len(parts) == 2 and parts[0] in ("host", "hostname", "Computer") else name


def intruder_sessions(sessions: list[dict], implicated: set[str]) -> list[dict]:
    """The sessions on the hosts that used the canary: a backup job in the same log says nothing about the intruder.
    When no session is named by host (auditd's 'ses 5', bash history), they all stay."""
    if any(_session_host(x["s"]) in implicated for x in sessions):
        return [x for x in sessions if _session_host(x["s"]) in implicated]
    return sessions


def gather(state: Path, operator: Path, twin: Path) -> Facts:
    run = json.loads(Path(twin).read_text(encoding="utf-8"))
    f = Facts(run=run, md=Path(twin).with_suffix(".md"), verdict=stated_verdict(run.get("report", "")) or "unknown")
    f.tools = {e["name"] for e in run["events"] if e.get("kind") == "call"}
    for res in Path(state).glob("inbox/done/*.result.json"):  # the unattended result that points at this run
        r = _read_json(res)
        if Path(str(r.get("record", ""))).name == f.md.name:
            f.result = r
    now = time.time()
    for qid in f.result.get("queued", []):
        if q := _read_json(Path(state) / "queue" / f"{qid}.json"):
            status = q.get("status", "pending")
            q["state"] = "expired" if status == "pending" and q.get("expires", now + 1) <= now else status
            f.queued.append(q)
    seen_text = run["task"] + "\n" + "\n".join(e.get("text", "") for e in run["events"])
    f.canaries = {c: rec for c, rec in canary_mod.registry(state).items() if c in seen_text}
    cutoff = _stamp_iso(run["stamp"])
    files = {h["file"] for h in _jsonl(Path(state) / "canary-hits.jsonl") if h.get("canary") in f.canaries}
    for path in sorted(files):
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        recs = [r for r in map(_json_line, lines) if r is not None]
        if any(r.get("decoy") for r in recs):  # Lebel telemetry: whole structured lines, not the hits' excerpts
            for rec in recs:
                when = utc(rec.get("ts"))
                if rec.get("canary") in f.canaries and rec.get("decoy") and (not when or when <= cutoff):
                    f.touches.append({**rec, "ts": when})
            continue
        for line in lines:  # a command or other log: the lines carrying a canary
            if not (ids := [c for c in f.canaries if c in line]):
                continue
            m = re.match(r"(\S+)\s+(\S+)", line)  # "<ISO time> <host> ...", as auditd exports and Lebel's lab write
            when = utc(m.group(1)) if m else ""
            if when and when > cutoff:
                continue
            cmd = re.search(r'\bargv="(.*)"\s*$', line)
            f.commands.append({"ts": when, "host": m.group(2) if when else "", "cmd": cmd.group(1) if cmd else "",
                               "line": line[:200], "canaries": ids, "file": path})
    for text in _results(run, "tempo"):
        f.sessions += [{**x, "a": utc(x["a"]), "b": utc(x["b"]),
                        "switch": x["switch"] and {**x["switch"], "at": utc(x["switch"]["at"])}}
                       for x in parse_tempo(text)]
    f.sessions = intruder_sessions(f.sessions, {c["host"] for c in f.commands if c["host"]})
    for text in _results(run, "beacon_scan"):
        for line in text.splitlines():
            if m := _BEACON_SRC.match(line.strip()):
                n = re.search(r"(\d+) signed\b", m.group("mix"))
                f.beacon_signed[m.group("src")] = f.beacon_signed.get(m.group("src"), 0) + int(n.group(1) if n else 0)
    f.signals = signals(f)
    return f


def _json_line(line: str) -> dict | None:
    if not line.lstrip().startswith("{"):
        return None
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


# ---- signals and actors ---------------------------------------------------------------------------------------

def touches(f: Facts) -> list[dict]:
    """Telemetry lines where someone touched a decoy (not Lebel's own up/down/autoscuttle lines)."""
    return [t for t in f.touches if t.get("event") not in LIFECYCLE and t.get("src") not in (None, "", "-")]


def hosts(f: Facts) -> list[str]:
    """The hosts the canary was used on (from the command log)."""
    return sorted({c["host"] for c in f.commands if c["host"]})


def _inside(ip: str) -> bool | None:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return any(a in n for n in INSIDE)


def signals(f: Facts) -> dict[str, str]:
    """Each signal present, with the evidence that sets it."""
    s: dict[str, str] = {}
    for x in f.sessions:
        if x["pace"] in ("agent", "human, then agent"):
            s.setdefault("pace_agent", f"tempo: session {x['s']} at an agent's pace ({x['pace']})")
        if x["pace"] == "human, then agent":
            sw = _when(x["switch"]["at"]) if x["switch"] else "an unknown time"
            s.setdefault("handover", f"tempo: session {x['s']} changed from a human's pace to an agent's at {sw}")
        if x["pace"] == "human":
            s.setdefault("pace_human", f"tempo: session {x['s']} at a human's pace (median {x['med']})")
        if x["pace"] == "script":
            s.setdefault("pace_script", f"tempo: session {x['s']} at machine speed (median {x['med']})")
        if x["headers"] + x["reasoning"] >= 2:
            s.setdefault("agent_tells", f"tempo: {x['headers']} '===' header(s), {x['reasoning']} reasoning comment(s)")
        if x["base64"] >= 3:
            s.setdefault("encoded_payloads", f"tempo: {x['base64']} distinct Base64 payloads in session {x['s']}")
    replay = [t for t in f.touches if t.get("canary_seen")]
    if replay:
        t = replay[0]
        s["canary_replayed"] = (f"{t.get('src')} sent {', '.join(map(str, t['canary_seen']))} back to decoy "
                                f"{t['decoy']} at {_when(t['ts'])}")
    elif f.commands:
        c = f.commands[0]
        s["canary_replayed"] = (f"{c['host'] or 'a log line'} {'ran a command with' if c['cmd'] else 'carried'} "
                                f"{', '.join(c['canaries'])} at {_when(c['ts'])}")
    if keys := [c for c in f.commands if _AKIA.search(c["cmd"])]:
        s["cloud_key_use"] = f"{keys[0]['host'] or '?'} used a planted access key at {_when(keys[0]['ts'])}"
    people = touches(f)
    srcs = sorted({t["src"] for t in people})
    if people:
        s["decoy_touched"] = f"{len(people)} decoy touch(es) from {', '.join(srcs)}"
    if scan := next((t for t in f.touches if "scanner" in str(t.get("reason", ""))
                     or re.search(r"nuclei|nmap|masscan|zgrab|sqlmap|nikto", str(t.get("ua", "")), re.I)), None):
        s["scanner"] = f"decoy {scan['decoy']}: {scan.get('reason') or scan.get('ua')} at {_when(scan['ts'])}"
    inside = [x for x in srcs if _inside(x)]
    if inside:
        s["internal_source"] = f"source {', '.join(inside)} is inside your address space"
    if outside := [x for x in srcs if _inside(x) is False]:
        s["external_source"] = f"source {', '.join(outside)} is outside your address space"
    if len(srcs) >= 3:
        s["many_sources"] = f"{len(srcs)} sources touched the decoys"
    # Your own signed probes explain this activity only if they came from the sources that touched the decoys or
    # from the hosts that used the canary; a sanctioned test elsewhere on the network clears no one.
    if signed := {src: n for src, n in f.beacon_signed.items() if n and src in set(srcs) | set(hosts(f))}:
        s["beacon_signed"] = (f"beacon_scan: {', '.join(f'{k} sent {v}' for k, v in signed.items())} echo "
                              "request(s) carrying this engagement's signed beacon")
    return s


def theorize(f: Facts, profiles: list[Actor]) -> list[dict]:
    out = []
    for a in profiles:
        score = (sum(w for k, w in a.signals.items() if k in f.signals)
                 - sum(w for k, w in a.against.items() if k in f.signals)) / sum(a.signals.values())
        if score > 0:
            out.append({"name": a.name, "about": a.about, "score": round(min(score, 1.0), 2),
                        "for": [k for k in a.signals if k in f.signals],
                        "against": [k for k in a.against if k in f.signals]})
    return sorted(out, key=lambda x: -x["score"])


def level(score: float) -> str:
    return "high" if score >= 0.6 else "medium" if score >= 0.35 else "low"


# ---- the report -----------------------------------------------------------------------------------------------
# Log text is attacker-controlled. Values from logs and telemetry go in as escaped text or as code spans, so a
# crafted command, path or user agent cannot add a link, an image, HTML or a table cell to the report.

def _md(value) -> str:
    """A value from a log, as literal Markdown text."""
    return re.sub(r"([\\`*\[\]<>|!~])", r"\\\1", str(value))  # an underscore inside a word is literal already


def _code(value) -> str:
    """A value from a log, as a code span that it cannot close early."""
    text = str(value)
    fence = "`" * (max((len(r) for r in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _prose(text: str) -> str:
    """The model's own words (its recommendations, its evidence): kept as written, minus links, images, HTML and
    table pipes, since the model read attacker-controlled text."""
    return re.sub(r"\]\(", r"\\](", re.sub(r"!\[", r"!\\[", text.replace("<", "&lt;").replace("|", "\\|")))


def _when(ts: str) -> str:
    return ts[:19] + "Z" if ts else "an unknown time"


def _t(ts: str) -> str:
    """HH:MM:SSZ from a utc() time; the date goes in the header once."""
    return ts[11:19] + "Z" if ts else "?"


def _section(report: str, name: str) -> list[str]:
    """The bullet lines of one section of the run's report ("Evidence:"), or its inline text."""
    lines = report.splitlines()
    for i, line in enumerate(lines):
        if m := re.search(rf"(?:^|[^\w-])\**{name}\**\s*:\s*(.*)$", line, re.I):  # a heading, or inline
            if inline := re.split(r"\b(?:Verdict|Next steps|Summary)\s*:", m.group(1), flags=re.I)[0].strip():
                return [inline]
            out = []
            for nxt in lines[i + 1:]:
                if b := re.match(r"\s*[-*]\s+(.+)$", nxt):
                    out.append(b.group(1).strip())
                elif nxt.strip():
                    break  # the next section
            return out
    return []


def _recommended(report: str, queued: list[dict]) -> list[str]:
    """The run's tagged next steps, minus those that only repeat an action already queued."""
    tagged = re.findall(r"^\s*[-*]\s*(\[(?:read|change|probe)\].+)$", report, re.M)
    return [t for t in tagged if not any(q.get("id", "?") in t for q in queued)][:MAX_RECOMMENDED]


QUEUE_STATE = {"pending": "Awaiting approval", "approved": "Approved and ran", "failed": "Approved, then failed",
               "denied": "Denied (not run)", "expired": "Expired unapproved (not run)",
               "refused": "Refused at approval: configuration changed (not run)"}


def build(f: Facts, profiles: list[Actor]) -> str:
    theories = theorize(f, profiles)
    top = theories[0] if theories and theories[0]["score"] >= 0.35 else None
    people = touches(f)
    srcs = sorted({str(t["src"]) for t in people})
    decoy_hosts = sorted({_decoy_host(t["host"]) for t in f.touches if t.get("host")})
    on = hosts(f)
    who_where = (f"{', '.join(map(_md, on))} ({', '.join(srcs)})" if on and srcs else
                 ", ".join(map(_md, on or srcs)) or "an unknown host")
    replays = [t["ts"] for t in f.touches if t.get("canary_seen")] + [c["ts"] for c in f.commands]
    first_replay = min((ts for ts in replays if ts), default="")
    switch = next((x["switch"]["at"] for x in f.sessions if x["switch"]), "")
    auto = f.result.get("auto_actions", [])
    pending = [q for q in f.queued if q["state"] == "pending"]
    decoys = f" on {', '.join(decoy_hosts)}" if decoy_hosts else ""

    if "canary_replayed" in f.signals:
        did = f"took credentials planted in Lebel decoys{decoys} and replayed them (first at {_t(first_replay)})"
    elif "decoy_touched" in f.signals:
        did = f"touched Lebel decoys{decoys} ({_md(f.signals['decoy_touched'])})"
    else:
        did = "was investigated"
    bluf = f"{f.verdict.upper()}: {who_where} {did}."
    if switch:
        bluf += f" An agent drove the session from {_t(switch)}."
    bluf += (f" Theorized actor: {_md(top['name'])} ({level(top['score'])} confidence)." if top else
             " The evidence does not yet characterise the actor.")
    bluf += f" {len(pending)} action(s) await approval" if pending else " No action awaits approval"
    bluf += f"; {len(auto)} ran automatically." if auto else "; nothing was changed automatically."

    times = sorted(t for t in [*(t["ts"] for t in f.touches), *(c["ts"] for c in f.commands),
                               *(x["a"] for x in f.sessions), *(x["b"] for x in f.sessions)] if t)
    day = times[0][:10] if times else _stamp_iso(f.run["stamp"])[:10]
    title = ("planted credential replayed" if "canary_replayed" in f.signals else
             "decoy touched" if "decoy_touched" in f.signals else _md(f.run["task"].splitlines()[0][:60]))
    actor_cell = f"{_md(top['name'])} ({level(top['score'])}, {top['score']:.2f})" if top else "not characterised"
    states = ", ".join(f"{n} {k}" for k in QUEUE_STATE if (n := sum(q["state"] == k for q in f.queued)))
    out = [f"# IR {f.run['stamp']} · {f.verdict.upper()} · {title}", "", f"**BLUF:** {bluf}", "",
           "| | |", "|---|---|",
           f"| Window (UTC, {day}) | {_t(times[0]) + ' to ' + _t(times[-1]) if times else 'n/a'} |",
           f"| Hosts | {who_where}{' → decoys ' + ', '.join(decoy_hosts) if decoy_hosts else ''} |",
           f"| Theorized actor | {actor_cell} |",
           f"| Status | queued: {states or 'none'} · {len(auto)} automatic · run {_md(f.run['temperament'])} temperament |"]

    ev = []
    for c in f.commands[:2]:
        ev.append(f"{_md(c['host'])} ran {_code(c['cmd'][:160])} at {_t(c['ts'])} (command log)" if c["cmd"] else
                  f"{_md(Path(c['file']).name)} carried {', '.join(c['canaries'])}: {_code(c['line'][:160])}")
    for t in [t for t in f.touches if t.get("canary_seen")][:1]:
        request = f"{t.get('method', '')} {t.get('path', '')}"
        ev.append(f"{_md(t.get('src'))} sent canary {_md(', '.join(map(str, t['canary_seen'])))} back to decoy "
                  f"{_md(t['decoy'])} ({_code(request)}) at "
                  f"{_t(t['ts'])} (Lebel telemetry)")
    if people:
        counts: dict[str, int] = {}
        for t in people:
            counts[str(t.get("event", "?"))] = counts.get(str(t.get("event", "?")), 0) + 1
        uas = sorted({str(t.get("ua")) for t in people if t.get("ua")})
        ev.append(f"{', '.join(map(_md, srcs))}: {len(people)} decoy touch(es) "
                  f"({', '.join(f'{_md(k)} {v}' for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))}); "
                  f"user agents: {', '.join(map(_code, uas)) or 'none'}")
    for x in [x for x in f.sessions if x["switch"]][:1]:
        sw = x["switch"]
        ev.append(f"tempo, session {_md(x['s'])}: {x['pace']}; pace changed at {_t(sw['at'])}, median gap "
                  f"{sw['before']}s → {sw['after']}s; {x['headers']} '===' header(s), {x['reasoning']} reasoning "
                  f"comment(s), {x['base64']} Base64 payload(s)")
    for t in [t for t in f.touches if t.get("event") == "autoscuttle"][:1]:
        ev.append(f"decoy {_md(t['decoy'])} autoscuttled at {_t(t['ts'])}: {_md(t.get('action'))}, "
                  f"{_md(t.get('reason'))}")
    if not ev:  # no canary or timing evidence: the run's own Evidence section
        ev = [f"(from the run's report) {_prose(e)}" for e in _section(f.run.get("report", ""), "evidence")] or \
             ["(the run's report lists no evidence)"]
    out += ["", "## Key evidence"] + [f"- {e}" for e in ev[:MAX_EVIDENCE]]

    tl = []
    for x in f.sessions:
        tl.append((x["a"], f"first command in session {_md(x['s'])} (tempo)"))
        if x["switch"]:
            tl.append((x["switch"]["at"], f"pace changes from a human's to an agent's in session {_md(x['s'])}"))
    first: dict = {}
    for t in people:
        first.setdefault(t["decoy"], t)
    tl += [(t["ts"], f"{_md(t['src'])} first touches decoy {_md(d)}") for d, t in first.items()]
    tl += [(t["ts"], f"canary sent back to decoy {_md(t['decoy'])}") for t in f.touches if t.get("canary_seen")][:1]
    tl += [(c["ts"], f"planted credential used on {_md(c['host'] or '?')}") for c in f.commands][:2]
    tl += [(t["ts"], f"decoy {_md(t['decoy'])} autoscuttles ({_md(t.get('reason'))})") for t in f.touches
           if t.get("event") == "autoscuttle"]
    tl = sorted(e for e in tl if e[0])
    run_at = _stamp_iso(f.run["stamp"])[:19] + ".000"
    end = (run_at, f"Cold Weld run ({_md(f.result.get('rule') or 'attended')}): verdict {f.verdict}"
           + (f", {len(f.queued)} action(s) queued" if f.queued else ""))
    tl = tl[:MAX_TIMELINE - 1] + [end]  # the run always ends the timeline
    out += ["", "## Timeline (UTC)"] + [f"- {_t(ts)} {what}" for ts, what in tl]

    out += ["", "## Theorized actors (consistent with the evidence; not attribution)"]
    if theories:
        out += ["| Actor | Confidence | For | Against |", "|---|---|---|---|"]
        for a in theories[:3]:
            out.append(f"| {_md(a['name'])} | {level(a['score'])} ({a['score']:.2f}) | "
                       f"{', '.join(a['for']) or '-'} | {', '.join(a['against']) or '-'} |")
        out.append("Signals: " + "; ".join(f"**{k}**: {_md(v)}" for k, v in f.signals.items()))
    else:
        out.append("No profile in actors.toml matches: too few signals (" + (", ".join(f.signals) or "none") + ").")

    out += ["", "## Actions"]
    out += [f"- Ran automatically: {_code(a)}" for a in auto]
    for q in f.queued:
        args = json.dumps(q.get("args", {}))
        line = f"- {QUEUE_STATE.get(q['state'], _md(q['state']))}: {_code(str(q.get('tool')) + ' ' + args[:200])}"
        out.append(line + (f" (`cold-weld queue approve {q.get('id')}`)" if q["state"] == "pending" else ""))
    out += [f"- Recommended by the run: {_prose(r)}" for r in _recommended(f.run.get("report", ""), f.queued)]
    if out[-1] == "## Actions":
        out.append("- none recorded")

    gaps = [_prose(str(g)) for g in f.run.get("findings", [])]
    if on and "egress" not in f.tools:
        gaps.append(f"live connections on {', '.join(map(_md, on))} not checked (egress)")
    if "canary_replayed" in f.signals and not f.sessions:
        gaps.append("no command-log timing (tempo): human or automation is unmeasured")
    if f.run.get("error"):
        gaps.append(f"the run stopped early: {_md(f.run['error'])}")
    if f.audit.startswith("BROKEN"):
        gaps.append(f"the audit log failed verification ({_md(f.audit)}): what it records about this run may "
                    "have been changed")
    out += ["", "## Gaps"] + ([f"- {g}" for g in gaps] or ["- none found by Cold Weld's checks"])

    iocs = [f"{_code(x)} source" for x in srcs] + [f"{_code(x)} decoy host" for x in decoy_hosts]
    iocs += [f"{_code(c)} canary ({_md(r.get('source', '?'))}, issued {_md(r.get('ts', '?'))})"
             for c, r in f.canaries.items()]
    creds = sorted({w.strip("'\"`;,()").split("=", 1)[-1] for c in f.commands for w in c["cmd"].split()
                    if any(k in w for k in f.canaries) and len(w) < 120})
    iocs += [f"{_code(x)} planted credential (decoy value)" for x in creds if x not in f.canaries]
    out += ["", "## Indicators"] + ([f"- {i}" for i in iocs] or ["- none"])
    out += ["", f"Source: {_md(f.md)}" + (f" · audit head {f.audit[:16]}" if f.audit and not
                                           f.audit.startswith("BROKEN") else "")]
    return safe("\n".join(out) + "\n")


def _decoy_host(host) -> str:
    """'10.20.4.20:8080' -> '10.20.4.20'; '[fe80::1]:22' -> 'fe80::1'; a bare host or IPv6 address as it is."""
    host = str(host)
    if host.startswith("[") and "]" in host:
        return host[1:host.index("]")]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def generate(state: Path, operator: Path, which: str = "") -> str:
    twin = find_run(state, which)
    f = gather(state, operator, twin)
    ok, msg, head = verify_audit(Path(state) / "audit.jsonl")
    f.audit = head if ok else f"BROKEN: {msg}"
    return build(f, actors(operator))
