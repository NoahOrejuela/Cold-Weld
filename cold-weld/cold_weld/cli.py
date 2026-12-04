"""cold-weld: a small, auditable agent harness for defensive security work on self-hosted models.

Exit codes: 0 done, 1 not done (no report, a failed check, a declined confirmation), 2 a mistake in what you
gave it or in a config file, 3 a failure while running (the model server, the disk), 130 interrupted.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import textwrap
from pathlib import Path

import time

from . import beacon, bench, canary, harness, improve, ir, plugins, sensor, storage, unattended
from .agent import checks, required_sections, run_task, save_run
from .doctor import doctor
from .mcp import McpTool
from .model import Model
from .tools import Registry
from .util import safe, verify_audit

DATA = Path(__file__).parent / "data"


def _ask(name: str, args: dict) -> bool:
    """Approve one action on the terminal. Fails closed when nobody is there to answer."""
    if not sys.stdin.isatty():
        return False
    return input(safe(f"Approve {name} {json.dumps(args)}? [y/N] ")).strip().lower() == "y"


def _confirm(yes: bool):
    """A confirm callback for adopt, rollback and plugin review: show the text, then ask."""
    def confirm(text: str) -> bool:
        print(safe(text))
        if yes:
            return True
        if not sys.stdin.isatty():
            print("not confirmed: no terminal. Re-run with --yes once you have reviewed the above.", file=sys.stderr)
            return False
        return input("Go ahead? [y/N] ").strip().lower() == "y"
    return confirm


def _task(goals: list[str], playbook: str | None, operator: Path) -> tuple[str, list[str]]:
    expanded = []
    for g in goals:
        if g.startswith("@") and len(g.split()) == 1:  # `@file`; a task with spaces starting with a mention is a task
            path = Path(g[1:])
            if not path.is_file():
                raise ValueError(f"task file not found: {path}")
            expanded.append(path.read_text(encoding="utf-8"))
        else:
            expanded.append(g)
    if len(expanded) == 1:
        text = expanded[0]
    else:  # several goals: one session, one report covering them in order
        text = ("Work through these goals in order, carrying what you learn from one into the next. "
                "Cover every goal in your report.\n" + "\n".join(f"{i}. {g}" for i, g in enumerate(expanded, 1)))
    required: list[str] = []
    if playbook:
        path = (operator / playbook).resolve()
        if not path.is_file() or not path.is_relative_to(operator.resolve()):
            raise ValueError(f"playbook not found inside the operator folder: {playbook}")
        required = required_sections(path.read_text(encoding="utf-8"))
        text += f"\n\nFollow the playbook at {playbook}."
    return text, required


def _review(tools: Registry) -> str:
    """What each temperament lets the model do with each tool, plus scope, plugins and warnings."""
    names = list(tools.temperaments)
    out = [f"temperament for this command: {tools.temperament.name}",
           f"tools.toml sha256: {tools.hashes.get('tools', '')[:16] or '(none)'}   "
           f"temperament.toml sha256: {tools.hashes.get('temperament', '')[:16] or '(none)'}",
           f"{'tool':<16}{'risk':<8}" + "".join(f"{n:<9}" for n in names) + "description"]
    for name, risk, desc in tools.catalog():
        cells = "".join(f"{(tools.temperaments[n].mode(risk) if risk in tools.temperaments[n].allow else '-'):<9}" for n in names)
        out.append(f"{name:<16}{risk:<8}{cells}{desc[:70]}")
    if sc := tools.scope:
        out.append(f"\nscope: engagement {sc.engagement}, enforced by {sc.enforce}, beacon {sc.beacon}, applies to "
                   f"{'/'.join(sc.applies_to)}; {len(sc.targets)} target(s): {', '.join(sc.targets)[:80]}")
    if tools.plugin_status:
        out.append("\nplugins (pinned GitHub code, enabled by the operator):")
        out += [f"  {s['plugin']:<16}{s['source']:<34}{s['state']:<10}{s['detail']}" for s in tools.plugin_status]
    return "\n".join(out + [f"warning: {w}" for w in tools.warnings])


def _plugin(a) -> int:
    """Operator only. These commands are the only place the harness contacts GitHub or runs plugin code."""
    if a.plugin_cmd in ("add", "update"):
        room = getattr(a, "storage_room", None)
        r = (plugins.install(a.spec, a.operator, name=a.name, branch=a.branch, room=room) if a.plugin_cmd == "add"
             else plugins.update(a.name, a.spec, a.operator, branch=a.branch, room=room))
        print(f"{a.plugin_cmd}: '{r['name']}' at {r['commit'][:12]} ({r['files']} files, {r['bytes'] // 1024} KB), "
              f"history checked against '{r['branch']}'\nfiles: {r['path']}\nfingerprint: {r['tree_sha256']}")
        print("\nNothing is enabled and nothing was run" + (" (any pins were cleared)." if a.plugin_cmd == "update" else ".")
              + f" Next:\n  1. Read the code in {r['path']}.\n  2. Edit operator/plugins.toml: docs folders, command "
              f"tools, and/or [plugin.mcp] with the tools you allow, each with a risk.\n  3. cold-weld plugin inspect "
              f"{r['name']}   (runs its server and shows its tools)\n  4. cold-weld plugin pin {r['name']}       "
              "(records the definitions you reviewed)")
        return 0
    if a.plugin_cmd == "remove":
        clean = plugins.remove(a.name, a.operator)
        print(f"removed '{a.name}'" + ("" if clean else ". Delete its [[plugin]] block from plugins.toml by hand."))
        return 0
    cfg = plugins._find(a.operator, a.name)
    if not cfg.mcp:
        raise ValueError(f"'{a.name}' has no [plugin.mcp] section in plugins.toml")
    if problem := plugins.verify(a.operator, cfg, plugins.read_lock(a.operator)):
        raise ValueError(f"plugin '{a.name}' cannot be used: {problem}")
    confirm = _confirm(a.yes)
    if not confirm(f"This runs `{' '.join(cfg.mcp['command'])}` from operator/plugins/{cfg.name}/ on this machine. "
                   "Have you reviewed that code?"):
        return 1
    server = plugins.server_for(a.operator, cfg)
    try:
        server.ensure()
        lines = [f"{cfg.name}: {server.era} protocol {server.version}, server {server.info.get('name', '?')} "
                 f"{server.info.get('version', '')}", "For each tool, the exact definition the model would be given "
                 "(control and invisible characters shown as escapes):"]
        for name, t in sorted(server.live.items()):
            allow = cfg.mcp["tools"].get(name)
            view = McpTool(f"{cfg.name}__{name}", name, str(t.get("description", "")), t.get("inputSchema") or {},
                           (allow or {}).get("risk", "read"), cfg.name, server).schema()
            lines += [f"\n  {name}  [{'allowed: ' + allow['risk'] if allow else 'not allowed'}]",
                      textwrap.indent(json.dumps(view, indent=2), "    ")]  # ensure_ascii: nothing invisible survives
            if len(str(t.get("description", ""))) > 400:
                lines.append("    (the description is longer than 400 characters; the model sees only the part above)")
        if a.plugin_cmd == "inspect":
            print(safe("\n".join(lines)))
            return 0
        if not cfg.mcp["tools"]:
            raise ValueError("allow at least one tool under [plugin.mcp.tools] in plugins.toml first")
        if not confirm("\n".join(lines) + "\n\nRecord the allowed tools' definitions above as reviewed? The model will "
                                          "be shown exactly that JSON."):
            return 1
        print(safe(f"pinned: {', '.join(plugins.pin(a.operator, cfg, server))}"))
        return 0
    finally:
        server.close()


def _watch(a) -> int:
    model = _model()
    while True:
        try:
            out = unattended.watch_once(a.state, a.operator, a.harness, model, storage_cap=a.storage_cap)
        except (ValueError, RuntimeError, OSError) as exc:
            if a.once:
                raise
            # a config typo made while it runs, or a full disk: say so every pass, keep watching, pick up the fix
            print(safe(f"pass failed, retrying in {a.interval:g}s: {exc}"), file=sys.stderr, flush=True)
            time.sleep(a.interval)
            continue
        for line in ([f"ran {x}" for x in out.ran] + [f"skipped {x}" for x in out.skipped] + [f"expired {x}" for x in out.undone]
                     + out.notes + ([f"{len(out.waiting)} alert(s) waiting"] if out.waiting else [])):
            print(safe(line), flush=True)
        if a.once:
            return 0
        time.sleep(a.interval)


def _queue(a) -> int:
    if a.queue_cmd == "list":
        items = [q for q in unattended.queue_list(a.state) if a.all or q["status"] == "pending"]
        for q in items:
            left = (q["expires"] - time.time()) / 60
            print(safe(f"{q['id']}  {q['status']:<8} {q['tool']} {json.dumps(q['args'])}  rule {q['rule']}, "
                       f"alert {q['alert']}" + (f", expires in {left:.0f} min" if q["status"] == "pending" else "")))
        print(f"{len(items)} {'queued action(s)' if a.all else 'pending'}")
        return 0
    if a.queue_cmd == "show":
        rec = next((q for q in unattended.queue_list(a.state) if q["id"] == a.id), None)
        if rec is None:
            raise ValueError(f"no queued action '{a.id}' (see `cold-weld queue list --all`)")
        print(safe(json.dumps(rec, indent=1)))
        return 0
    ids = list(a.id)
    if a.alert:
        ids += [q["id"] for q in unattended.queue_list(a.state) if q["status"] == "pending" and q["alert"] == a.alert]
    if not ids:
        raise ValueError("name one or more queued ids, or --alert ALERT for everything one alert queued")
    failed = 0
    for qid in dict.fromkeys(ids):
        note = unattended.queue_decide(a.state, a.operator, qid, a.queue_cmd == "approve", harness=a.harness,
                                       storage_cap=a.storage_cap)
        status = next((q["status"] for q in unattended.queue_list(a.state) if q["id"] == qid), "")
        failed += status not in ("approved", "denied")  # refused, expired, or ran and failed
        print(safe(f"{qid}: {status}: {note}"))
    return 1 if failed else 0


def _canary(a) -> int:
    if a.canary_cmd == "add":
        canary.issue(a.state, a.id, source="operator", note=a.note or "")
        print(f"registered {a.id}; `cold-weld canary watch` reports it when it shows up in a watched log")
        return 0
    if a.canary_cmd == "list":
        reg = canary.registry(a.state)
        for cid, rec in reg.items():
            print(safe(f"{cid:<24} {rec['ts']}  {rec['source']:<16} {rec.get('note', '')}"))
        print(f"{len(reg)} canary id(s)" + ("" if canary.sources(a.operator) else
                                           "; no logs are watched yet: list them in operator/watch.toml"))
        return 0
    if not canary.sources(a.operator):
        raise ValueError("no logs to watch: list them under `sources` in operator/watch.toml")
    found = 0
    while True:
        hits = canary.scan(a.state, a.operator)
        found += len(hits)
        if hits:
            print(safe(canary.render(hits)), flush=True)
        if a.once:
            if not found:
                print("no new canary hits")
            return 1 if found else 0  # like grep: 1 means something was found and needs a look
        time.sleep(a.interval)


def _beacon(a) -> int:
    if a.beacon_cmd == "scan":
        if bool(a.file) == bool(a.live):
            raise ValueError("give a capture file, or --live SECONDS (not both)")
        engagement = a.engagement
        if engagement is None and (a.operator / "scope.toml").is_file():
            engagement = _registry(a, dry_run=True).scope.engagement
        records = sensor.live(a.live) if a.live else sensor.read_pcap(Path(a.file).read_bytes())
        rep = sensor.scan(records, beacon.key_from_env(), engagement, a.window_min)
        print(safe(sensor.render(rep)))
        return 0 if rep.clean else 1
    if a.beacon_cmd == "keygen":
        print(beacon.keygen())
        print(f"export {beacon.KEY_ENV}=<that value>, and give the same value to your audit tooling", file=sys.stderr)
        return 0
    if a.beacon_cmd == "verify":
        payload = bytes.fromhex("".join(c for c in a.payload if c not in " :-\n"))
        ok, why = beacon.check(beacon.key_from_env(), payload, a.dest, a.engagement, window_min=a.window_min)
        print(("VALID: " if ok else "INVALID: ") + why)
        return 0 if ok else 1
    tools = _registry(a, dry_run=True)
    if not (sc := tools.scope):
        raise ValueError("no scope. Create operator/scope.toml or pass --scope FILE.")
    if not (hosts := sc.hosts()):
        raise ValueError("the scope lists no explicit hosts to ping (ranges and wildcards are matched, never swept)")
    print(f"engagement {sc.engagement}: announcing to {len(hosts)} host(s)")
    results = tools.announce(hosts, force=True)
    for r in results:
        status = f"reply {r['rtt_ms']:.1f} ms" if r["replied"] else "sent, no reply" if r["sent"] else "NOT SENT: " + r["error"]
        print(safe(f"  {r['target']:<28}{r['ip'] or '-':<17}{status}  marker {r['marker'] or '-'}"))
    return 0 if results and all(r["sent"] for r in results) else 1


def _registry(a, dry_run: bool) -> Registry:
    return Registry.load(a.operator, level=getattr(a, "temperament", None), reason=getattr(a, "reason", ""),
                         audit=a.state / "audit.jsonl", dry_run=dry_run, scope_file=getattr(a, "scope", None),
                         case=getattr(a, "case", None), plugins_enabled=not a.no_plugins)


PRECHECK = {"run", "improve", "bench", "adopt", "rollback", "plugin", "canary"}  # commands that write to state or operator


def _storage(a) -> None:
    """Rotate, measure and enforce the ceiling before a command that writes. Sets a.storage_note/over/room."""
    grow = a.cmd == "improve" or (a.cmd == "plugin" and a.plugin_cmd in ("add", "update"))
    policy = storage.load_policy(a.operator, a.storage_cap)
    use, warnings = storage.enforce(policy, a.operator, a.state, a.harness, grow=grow)
    for w in warnings:
        print(safe(f"warning: {w}"), file=sys.stderr)
    a.storage_note = f"{storage.human(use.total)} of {storage.human(policy.cap)} ({use.percent(policy.cap):.0f}%)"
    a.storage_over, a.storage_room = use.total > policy.cap, policy.cap - use.total


def _model(prefix: str = "COLD_WELD", fallback: str | None = None) -> Model:
    m = Model.from_env(prefix, fallback)
    if not m.name:
        raise ValueError("set COLD_WELD_MODEL (and COLD_WELD_BASE_URL for your server)")
    return m


def _work(a) -> int:
    """run and improve."""
    task, required = _task(a.task, a.playbook, a.operator)
    tools = _registry(a, dry_run=a.cmd == "improve")  # a mistake in your files is reported before anything else
    tools.storage_over = getattr(a, "storage_over", False)
    for w in tools.warnings:
        print(safe(f"warning: {w}"), file=sys.stderr)
    try:
        agent = _model()
        if a.cmd == "run":
            t = tools.temperament
            print(f"[temperament {t.name} | allows {', '.join(t.allow)} | audit log {a.state / 'audit.jsonl'}]", file=sys.stderr)
            run = run_task(task, agent, tools, harness.load(a.harness), approve=_ask, max_steps=a.max_steps)
            findings = checks(run, required, {x.name for x in tools.tools.values() if x.risk != "read"})
            record = save_run(a.state, run, temperament=t.name, reason=a.reason, findings=findings,
                              engagement=tools.scope.engagement if tools.scope else "",
                              storage=getattr(a, "storage_note", ""))
            print(safe(run.final) or "(no report)")
            for f in findings:
                print(safe(f"check: {f}"), file=sys.stderr)
            print(f"\n[{run.steps} steps, {run.tool_errors} tool errors, {run.evicted} observations dropped for context, "
                  f"{run.tokens} tokens; record {record}]", file=sys.stderr)
            if run.error:
                print(safe(f"error: {run.error}. What was gathered before it failed is in {record}"), file=sys.stderr)
                return 3
            return 0 if run.final else 1
        out = improve.improve(task, agent=agent, improver=_model("COLD_WELD_IMPROVER", "COLD_WELD"), tools=tools,
                              harness_dir=a.harness, state=a.state, required=required, max_steps=a.max_steps,
                              allow_indicators=a.allow_indicators, auto_adopt=a.auto_adopt, trials=a.trials, replay=a.replay)
        print(safe(f"{improve.LABELS[out.status]}: {out.reason}") + ("\n\n" + safe(out.diff) if out.diff else ""))
        if out.staged:
            print(f"\nNothing was changed. Read the diff above, then apply it with: cold-weld adopt {out.saved_to.name}")
        print(f"details: {out.saved_to}")
        return 3 if out.status == "failed" else 0
    finally:
        tools.close()  # stop any plugin servers


def _command(a) -> int:
    if a.cmd == "init":
        for src, dst in ((DATA / "harness", a.harness), (DATA / "operator", a.operator)):
            print(f"skip {dst} (already exists)" if dst.exists() else f"created {dst}")
            if not dst.exists():
                shutil.copytree(src, dst)
        return 0
    if a.cmd == "tools":
        print(safe(_review(_registry(a, dry_run=True))))
        return 0
    if a.cmd == "storage":
        policy = storage.load_policy(a.operator, a.storage_cap)
        use = storage.measure(policy, a.operator, a.state, a.harness, fresh=True)
        if a.action != "clean":
            print(safe(storage.report(policy, use)))
            return 0
        for item in use.disposable:
            print(safe(f"{'would remove' if a.dry_run else 'removed'} {item.path}  {storage.human(item.size)}  ({item.why})"))
        if not a.dry_run:
            freed = storage.clean(use.disposable, a.state / "audit.jsonl")
            print(f"freed {storage.human(freed)}")
        if not use.disposable:
            print("nothing is past its retention period")
        return 0
    if a.cmd == "ir":
        text = ir.generate(a.state, a.operator, a.run or "")
        if a.out:
            a.out.write_text(text, encoding="utf-8")
            print(f"wrote {a.out}")
        else:
            print(safe(text), end="")
        return 0
    if a.cmd in PRECHECK:
        _storage(a)
    if a.cmd in ("run", "improve"):
        return _work(a)
    if a.cmd == "adopt" and not a.round:
        rounds = improve.staged_rounds(a.state)
        for name, rec in rounds:
            edit = (rec.get("edits") or [{}])[0]
            print(safe(f"{name}  {rec.get('reason', '')}\n      {edit.get('file', '?')}: {str(edit.get('new', ''))[:100]}"))
        print("Review one with: cold-weld adopt ROUND" if rounds else "no staged improvements")
        return 0
    if a.cmd in ("adopt", "rollback"):
        done = getattr(improve, a.cmd)(a.state, a.harness, a.round, _confirm(a.yes))
        if done:
            print(f"{'adopted' if a.cmd == 'adopt' else 'rolled back'}. Undo with: "
                  + (f"cold-weld rollback {a.round}" if a.cmd == "adopt" else "cold-weld improve, or edit the harness"))
        return 0 if done else 1
    if a.cmd == "bench":
        operator = a.operator if (a.operator / "benchmarks").is_dir() else DATA / "operator"
        scenarios = bench.load_scenarios(operator)
        if a.scenario:
            scenarios = [s for s in scenarios if s.name == a.scenario] or scenarios
            if not any(s.name == a.scenario for s in scenarios):
                raise ValueError(f"no benchmark named '{a.scenario}' in {operator / 'benchmarks'}")
        results = bench.bench(scenarios, _model(), operator, a.harness if a.harness.is_dir() else DATA / "harness",
                              trials=a.trials, override_temperament=a.temperament)
        print(safe(bench.report(results)))
        return 0 if results and all(r.passed == r.trials for r in results) else 1
    if a.cmd == "doctor":
        checks, settings = doctor(_model(), harness.load(a.harness if a.harness.is_dir() else DATA / "harness"),
                                  tries=a.tries, context=not a.no_context)
        for c in checks:
            print(safe(f"{c.status:<5} {c.name:<10} {c.detail}"))
        if settings:
            print("\nsuggested settings:\n" + "\n".join(f"  export {k}={v}" for k, v in settings.items()))
        return 1 if any(c.status == "FAIL" for c in checks) else 0
    if a.cmd == "audit":
        ok, why, head = verify_audit(a.state / "audit.jsonl")
        print(("INTACT: " if ok else "BROKEN: ") + why + (f"\nhead {head}  (record this elsewhere to detect a rewrite)" if head else ""))
        return 0 if ok else 1
    if a.cmd == "beacon":
        return _beacon(a)
    if a.cmd == "canary":
        return _canary(a)
    if a.cmd == "watch":
        return _watch(a)
    if a.cmd == "queue":
        return _queue(a)
    return _plugin(a)


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cold-weld", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--operator", default="operator", type=Path, help="your tools, temperaments, scope, playbooks, docs")
    ap.add_argument("--harness", default="harness", type=Path, help="the four instruction files")
    ap.add_argument("--state", default="state", type=Path, help="runs, improvement history and the audit log")
    ap.add_argument("--no-plugins", action="store_true", help="start without any plugin (if one is broken)")
    ap.add_argument("--storage-cap", metavar="SIZE", help="managed-storage ceiling for this launch, e.g. 20G "
                    f"(default: {storage.ENV}, then operator/storage.toml, then 20G)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="copy a starter harness and example operator folder here")
    sub.add_parser("tools", help="review what each temperament allows")
    p = sub.add_parser("storage", help="disk used against the ceiling; `storage clean` removes old disposable data")
    p.add_argument("action", nargs="?", choices=["clean"], help="remove disposable data past its retention")
    p.add_argument("--dry-run", action="store_true", help="with clean: list, remove nothing")
    for name, text in (("run", "run one task"), ("improve", "run one task, then try one improvement on it")):
        p = sub.add_parser(name, help=text)
        p.add_argument("task", nargs="+", help="the task text, or @file; give several for goals done in order")
        p.add_argument("--playbook", help="path under operator/, e.g. playbooks/ssh_bruteforce_triage.md")
        p.add_argument("--temperament", help="low, medium, high or your own (default: set in temperament.toml)")
        p.add_argument("--max-steps", type=int, help="override the temperament's step limit")
        p.add_argument("--scope", help="engagement scope file (default: operator/scope.toml)")
        p.add_argument("--case", help="load operator/cases/NAME.md: facts about this incident, from you")
        if name == "run":
            p.add_argument("--reason", default="", help="why; required by temperaments with requires_reason (high)")
            continue
        p.add_argument("--trials", type=int, default=1, help="runs per side, averaged (default 1)")
        p.add_argument("--replay", type=int, default=0, help="also check the K most recent earlier tasks for regressions")
        p.add_argument("--auto-adopt", action="store_true", help="apply a qualifying edit at once instead of staging it")
        p.add_argument("--allow-indicators", action="store_true", help="let edits contain IP addresses and hashes")
    p = sub.add_parser("adopt", help="list staged improvements, or review and apply one")
    p.add_argument("round", nargs="?", help="round number, as in state/history/0003")
    p.add_argument("--yes", action="store_true", help="apply without asking (you have read the diff)")
    p = sub.add_parser("rollback", help="restore the harness as it was before an adopted round")
    p.add_argument("round")
    p.add_argument("--yes", action="store_true", help="restore without asking")
    p = sub.add_parser("bench", help="run graded incident scenarios and score verdict accuracy")
    p.add_argument("scenario", nargs="?", help="run only this scenario by name (default: all)")
    p.add_argument("--trials", type=int, default=1, help="runs per scenario, for pass rate (default 1)")
    p.add_argument("--temperament", help="override every scenario's temperament (default: each scenario's own)")
    p = sub.add_parser("doctor", help="measure the model server: tool-call mode, context, prompt injection")
    p.add_argument("--tries", type=int, default=3, help="attempts per check (default 3)")
    p.add_argument("--no-context", action="store_true", help="skip the context check (the slowest)")
    sub.add_parser("audit", help="check the audit log's hash chain").add_argument("verify", choices=["verify"])
    bs = sub.add_parser("beacon", help="the signed ping that marks this tool's probes").add_subparsers(dest="beacon_cmd", required=True)
    bs.add_parser("keygen", help="print a new random key to share with your audit tooling")
    bs.add_parser("send", help="ping check: announce to every explicit host in the scope").add_argument("--scope")
    p = bs.add_parser("scan", help="classify every ICMP echo in a pcap (or a live window) by source host")
    p.add_argument("file", nargs="?", help="a .pcap file (convert pcapng with `editcap -F pcap`)")
    p.add_argument("--live", type=float, metavar="SECONDS", help="capture live instead (Linux, root)")
    p.add_argument("--engagement", help="expected engagement id (default: from operator/scope.toml)")
    p.add_argument("--window-min", type=int, default=beacon.WINDOW_MIN, help="oldest marker to accept, in minutes")
    p = bs.add_parser("verify", help="check a captured ICMP payload")
    p.add_argument("payload", help="the ICMP payload as hex (at least the first 16 bytes)")
    p.add_argument("--dest", required=True, help="the address the packet was sent to")
    p.add_argument("--engagement", help="engagement id to match the tag against")
    p.add_argument("--window-min", type=int, default=beacon.WINDOW_MIN, help="oldest marker to accept, in minutes")
    p = sub.add_parser("watch", help="unattended mode: run the alerts dropped into state/inbox/ (operator/unattended.toml)")
    p.add_argument("--once", action="store_true", help="process the inbox once and exit, for cron")
    p.add_argument("--interval", type=float, default=30, help="seconds between passes (default 30)")
    qs = sub.add_parser("queue", help="actions unattended runs queued for a human").add_subparsers(dest="queue_cmd", required=True)
    qs.add_parser("list", help="pending actions").add_argument("--all", action="store_true", help="include decided ones")
    qs.add_parser("show", help="one queued action in full").add_argument("id")
    for verb, text in (("approve", "run them now, each through every gate again"), ("deny", "refuse them")):
        p = qs.add_parser(verb, help=text)
        p.add_argument("id", nargs="*", help="queue ids (see `queue list`)")
        p.add_argument("--alert", help="every pending action from this alert")
    cs = sub.add_parser("canary", help="the canary registry and the log watcher").add_subparsers(dest="canary_cmd", required=True)
    p = cs.add_parser("add", help="register a canary id you planted by hand")
    p.add_argument("id")
    p.add_argument("--note", help="where it was planted, e.g. 'fake key in web02:/srv/app/.env'")
    cs.add_parser("list", help="every canary id issued, and by what")
    p = cs.add_parser("watch", help="scan the logs in operator/watch.toml for issued canary ids")
    p.add_argument("--once", action="store_true", help="scan once and exit (1 if anything was found), for cron")
    p.add_argument("--interval", type=float, default=30, help="seconds between scans (default 30)")
    p = sub.add_parser("ir", help="a compact incident report from a run's evidence (no model involved)")
    p.add_argument("run", nargs="?", help="a run's stamp (or its start) or record path; default: the latest run")
    p.add_argument("--out", type=Path, help="write the report here instead of printing it")
    ps = sub.add_parser("plugin", help="add and review plugins from GitHub").add_subparsers(dest="plugin_cmd", required=True)
    for verb in ("add", "update"):
        p = ps.add_parser(verb, help="fetch a pinned GitHub commit; nothing runs" if verb == "add" else "move a plugin to another commit")
        if verb == "update":
            p.add_argument("name")
        p.add_argument("spec", help="github:OWNER/REPO@<full 40-character commit SHA>")
        if verb == "add":
            p.add_argument("--name", help="plugin name (default: from the repository)")
        p.add_argument("--branch", help="branch whose history must contain the commit (default: the repo's default)")
    ps.add_parser("remove", help="delete a plugin's files, lock entry and config block").add_argument("name")
    for verb, text in (("inspect", "run the plugin's MCP server and show its tools"), ("pin", "record the reviewed tool definitions")):
        p = ps.add_parser(verb, help=text)
        p.add_argument("name")
        p.add_argument("--yes", action="store_true", help="skip the confirmation that you reviewed the code")
    return ap


def main(argv: list[str] | None = None) -> int:
    try:
        return _command(parser().parse_args(argv))
    except ValueError as exc:
        print(f"error: {safe(exc)}", file=sys.stderr)
        return 2
    except (RuntimeError, OSError) as exc:  # GitHubError, McpError, BeaconError, the model server, the disk
        print(f"error: {safe(exc)}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
