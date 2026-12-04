"""One task, one harness: run the tool loop and keep an honest record of what happened."""

from __future__ import annotations

import datetime
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import harness
from .model import Model
from .tools import DOC_TOOLS, Approver, Registry, deny_all
from .util import private_dir, truncate

MAX_CALLS_PER_TURN = 4
STALL_FAILURES = 3  # failed calls in a row, while a decision flow is open, that count as the flow stalling
OMITTED = "[earlier observation omitted to save context; call the tool again if you still need it]"
THOUGHT_OMITTED = "[earlier reasoning omitted to save context]"
ACTING = ("change", "probe")


@dataclass
class Run:
    task: str
    final: str = ""
    events: list[dict] = field(default_factory=list)  # {"kind": say|call|result|bad|final, ...}
    steps: int = 0
    tool_errors: int = 0  # calls that failed, were denied, or named something that does not exist
    queued: int = 0  # actions put in the approval queue for a human (unattended mode): not errors
    bad_calls: int = 0  # replies the harness could not parse or that were empty
    hit_limit: bool = False
    tokens: int = 0
    evicted: int = 0  # observations dropped from the model's view to fit its context; the record keeps them
    error: str = ""  # the model server failed mid-run; everything gathered before it is kept

    def observed(self) -> str:
        return "\n".join(e["text"] for e in self.events if e["kind"] == "result")


LOW_WATER = 0.7  # once over the budget, trim to this share of it (see fit)
TWIN_TEXT = 20_000  # characters of each observation kept in a run's JSON twin


def fit(messages: list[dict], budget: int, keep: int = 2) -> int:
    """Keep the conversation inside `budget` characters. Earlier reasoning goes first (the newest stays: some
    servers need it to continue a tool call), then the oldest observations are replaced by a note, the newest
    `keep` staying; if that is not enough, the newest are shortened too. Returns how many observations were dropped.

    Once over the budget it trims down to LOW_WATER of it, not just under it. Local servers (llama.cpp, vLLM,
    Ollama) reuse their work for the unchanged start of a prompt; trimming only to the line would edit an early
    message on every turn and make the server reread nearly the whole conversation each time. With the headroom,
    the next several turns only add to the end."""
    def size(m):
        return (len(str(m.get("content") or "")) + sum(len(c["function"]["arguments"]) for c in m.get("tool_calls") or [])
                + sum(len(str(m.get(k) or "")) for k in ("reasoning_content", "reasoning")))
    total = sum(map(size, messages))
    if total <= budget:
        return 0
    target = int(budget * LOW_WATER)
    thoughts = [i for i, m in enumerate(messages) if m["role"] == "assistant" and any(
        k in m and m[k] != THOUGHT_OMITTED for k in ("reasoning_content", "reasoning"))]
    for i in thoughts[:-1]:
        if total <= target:
            break
        before = size(messages[i])
        messages[i] = {k: (THOUGHT_OMITTED if k in ("reasoning_content", "reasoning") else v) for k, v in messages[i].items()}
        total -= before - size(messages[i])
    results = [i for i, m in enumerate(messages) if m["content"] != OMITTED and (
        m["role"] == "tool" or (m["role"] == "user" and str(m["content"]).startswith("[result of ")))]
    dropped = 0
    for i in results[:-keep]:
        if total <= target:
            break
        total -= size(messages[i]) - len(OMITTED)
        messages[i] = {**messages[i], "content": OMITTED}
        dropped += 1
    if total > budget:
        for i in results[-keep:]:
            messages[i] = {**messages[i], "content": truncate(messages[i]["content"], max(1000, budget // 6))}
    return dropped


def run_task(task: str, model: Model, tools: Registry, tree: harness.Tree, *, approve: Approver = deny_all,
             max_steps: int | None = None, max_seconds: float | None = None, context_chars: int | None = None) -> Run:
    """Step and time limits default to the temperament's, the context budget to the model's. A failure of the
    model server ends the run with what it has instead of raising."""
    max_steps = max_steps or tools.temperament.max_steps
    deadline = time.monotonic() + (tools.temperament.max_seconds if max_seconds is None else max_seconds)
    budget = context_chars or getattr(model, "context_chars", 48_000)
    tools.note_run(task)
    run, schemas = Run(task), tools.schemas()
    seen: dict[str, int] = {}  # each call made -> the message that holds its result
    flow, fails, fell_back = "", 0, False  # the decision flow being walked, and the stall watch on it
    messages = [{"role": "system", "content": harness.render_system(tree, tools.docs.playbook_index(), tools.stance(),
                                                                tools.reason_note())},
                {"role": "user", "content": task}]

    def ask(with_tools: bool):
        run.evicted += fit(messages, budget)
        try:
            reply = model.chat(messages, schemas if with_tools else None)
        except RuntimeError as exc:
            run.error = str(exc)
            run.events.append({"kind": "bad", "text": f"the model failed: {exc}"})
            return None
        run.tokens += reply.tokens
        if reply.reasoning:
            run.events.append({"kind": "think", "text": reply.reasoning})
        return reply

    for _ in range(max_steps):
        if time.monotonic() >= deadline:
            break
        run.steps += 1
        if (reply := ask(True)) is None:
            return run
        if not reply.calls:
            if reply.text:
                run.final = reply.text
                run.events.append({"kind": "final", "text": reply.text})
                return run
            run.bad_calls += 1
            if reply.truncated:  # out of output tokens, most often while reasoning
                run.events.append({"kind": "bad", "text": "reply cut off at the output limit (raise COLD_WELD_MAX_TOKENS)"})
                nudge = "Your reply was cut off before you finished. Think less, then call a tool or write your final report in a few lines."
            else:
                run.events.append({"kind": "bad", "text": "empty reply"})
                nudge = "Your reply was empty. Call a tool or write your final report."
            tell(messages, nudge)
            continue
        if reply.text:
            run.events.append({"kind": "say", "text": reply.text})
        results, keys = [], []
        for call in reply.calls[:MAX_CALLS_PER_TURN]:
            key = ""
            if call.error:
                run.bad_calls += 1
                obs, ok = f"could not parse your tool call: {call.error}. Send valid JSON.", False
                run.events.append({"kind": "bad", "text": call.error})
            else:
                run.events.append({"kind": "call", "name": call.name, "args": call.args})
                key = call.name + json.dumps(call.args, sort_keys=True)
                if key in seen and messages[seen[key]]["content"] != OMITTED:  # small models loop: a result
                    key, obs, ok = "", ("you already made this exact call and its result is above. Use different "
                                        "arguments, another tool, or write your report."), False  # still in view
                else:
                    obs, ok = tools.run(call.name, call.args, approve)
            queued = not ok and getattr(tools, "last_decision", "") == "queued_for_approval" and bool(key)
            run.queued += queued
            run.tool_errors += not ok and not queued
            fails = 0 if ok or queued else fails + 1  # waiting for a human is not the flow stalling
            path = str(call.args.get("path", "")) if call.name == "read_doc" and ok else ""
            if path.startswith("decision-flows/") and not path.endswith("README.md"):
                flow = path
            run.events.append({"kind": "result", "name": call.name, "ok": ok, "text": obs, "queued": queued})
            results.append((call, obs))
            keys.append(key)
            if ok and getattr(tools.tools.get(call.name), "risk", "read") in ACTING:  # something changed: re-reading is now a real check
                seen.clear()
        extend(messages, reply, results)
        for j, key in enumerate(keys):  # native: one tool message per call; text: one message for the turn
            if key:
                seen[key] = len(messages) - (len(keys) - j if reply.native else 1)
        if flow and not fell_back and fails >= STALL_FAILURES:  # interrupt once: a weak model rarely notices itself
            fell_back = True
            fallback = tools.docs.fallback_of(flow)
            note = (f"[harness] The decision flow {flow} has stalled: {fails} tool calls in a row failed. "
                    + (f"Switch to its fallback playbook {fallback}: open it with read_doc and continue from the evidence "
                       "you already have. " if fallback else "Switch to the playbook that fits best (find_docs). ")
                    + "In your report, say where the flow stopped.")
            run.events.append({"kind": "fallback", "text": note})
            tell(messages, note)
    run.hit_limit = True
    tell(messages, "Step or time limit reached. Write your final report now from the evidence you already have. "
                   "Do not call tools.")
    if (final := ask(False)) is not None:
        run.final = final.text
        run.events.append({"kind": "final", "text": final.text})
    return run


def tell(messages: list[dict], text: str) -> None:
    """A note from the harness to the model, as a user turn. Added to the last message when that is already a user
    turn (the task, or text-mode results): some chat templates (Gemma's, Mistral's) reject two user turns in a row,
    and the server's error would end the run without a report."""
    if messages[-1]["role"] == "user":
        messages[-1] = {**messages[-1], "content": f"{messages[-1]['content']}\n\n{text}"}
    else:
        messages.append({"role": "user", "content": text})


def extend(messages: list[dict], reply, results) -> None:
    """Record the turn in the form the server expects: native tool messages, or plain text."""
    if reply.native:
        messages.append({"role": "assistant", "content": reply.text,  # "" not null: some chat templates need a string
                         "tool_calls": [{"id": c.id, "type": "function",
                                         "function": {"name": c.name or "invalid", "arguments": json.dumps(c.args)}}
                                        for c, _ in results], **thought(reply)})
        messages += [{"role": "tool", "tool_call_id": c.id, "content": obs} for c, obs in results]
    else:
        messages.append({"role": "assistant", "content": reply.text, **thought(reply)})
        messages.append({"role": "user", "content": "\n\n".join(f"[result of {c.name or 'call'}]\n{obs}" for c, obs in results)})


def thought(reply) -> dict:
    """The reasoning, sent back in the field it came in. Reasoning models (DeepSeek) need it to continue a tool call;
    a server that never sent it gets nothing new."""
    key = getattr(reply, "reasoning_key", "")
    return {key: reply.reasoning} if key and reply.reasoning else {}


def render(run: Run, obs_limit: int = 1500) -> str:
    """A readable trajectory. Observations cut for display say so, so a cut is not mistaken for a defect."""
    lines = []
    for e in run.events:
        if e["kind"] == "call":
            lines.append(f"[ACTION] {e['name']} {json.dumps(e['args'])}")
        elif e["kind"] == "result":
            note = " (display-cut, not a tool defect)" if len(e["text"]) > obs_limit else ""
            label = "OBSERVATION" if e["ok"] else "QUEUED" if e.get("queued") else "ERROR"
            lines.append(f"[{label}]{note} {truncate(e['text'], obs_limit)}")
        elif e["kind"] == "fallback":
            lines.append(f"[FALLBACK] {e['text']}")
        elif e["kind"] == "think":
            lines.append(f"[REASONING] {truncate(e['text'], obs_limit)}")
        elif e["kind"] in ("say", "bad"):
            lines.append(f"[{'THOUGHT' if e['kind'] == 'say' else 'BAD REPLY'}] {e['text']}")
    if run.hit_limit:
        lines.append("[LIMIT] step or time limit reached before a final report")
    if run.evicted:
        lines.append(f"[CONTEXT] {run.evicted} earlier observation(s) were dropped from the model's view to fit its context")
    return "\n".join(lines)


def save_run(state: Path, run: Run, *, temperament: str, reason: str = "", engagement: str = "",
             findings: list[str] = (), storage: str = "") -> Path:
    """Write the run to state/runs/, owner-only: the task, the full trajectory, the report and any failure."""
    runs = private_dir(private_dir(Path(state)) / "runs")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    n, path = 1, runs / f"{stamp}-{temperament}.md"
    while path.exists():
        n += 1
        path = runs / f"{stamp}-{temperament}-{n}.md"
    head = [f"# Run {stamp}", f"temperament: {temperament}", reason and f"reason: {reason}",
            engagement and f"engagement: {engagement}", storage and f"storage: {storage}",
            f"steps: {run.steps}  tool errors: {run.tool_errors}  bad replies: {run.bad_calls}  tokens: {run.tokens}"
            + (f"  queued for approval: {run.queued}" if run.queued else ""),
            run.error and f"STOPPED EARLY: {run.error}", f"\n## Task\n{run.task}", f"\n## Trajectory\n{render(run, 4000)}",
            f"\n## Report\n{run.final or '(none)'}\n",
            findings and "## Checks\n" + "\n".join(f"- {f}" for f in findings) + "\n"]
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write("\n".join(x for x in head if x))
    twin = {"stamp": stamp, "temperament": temperament, "reason": reason, "engagement": engagement, "task": run.task,
            "report": run.final, "error": run.error, "steps": run.steps, "tool_errors": run.tool_errors,
            "queued": run.queued, "findings": list(findings),
            "events": [{**e, "text": e["text"][:TWIN_TEXT]} if "text" in e else e for e in run.events]}
    with os.fdopen(os.open(path.with_suffix(".json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                   encoding="utf-8") as f:  # the same run as data, for `cold-weld ir`
        json.dump(twin, f, indent=1)
    return path


# ---- deterministic checks: no model, no answer key ---------------------------------------------------

def _norm(s: str) -> str:
    return s.replace("[.]", ".").replace("(.)", ".").lower()


def ungrounded(run: Run) -> list[str]:
    """IPs and hashes in the report that appear in neither the task nor any tool output. A fabricated
    indicator is the worst mistake a defensive assistant can make, and it can be found without an answer key."""
    seen = _norm(run.task + "\n" + run.observed())
    return sorted(x for x in {_norm(m) for m in harness.IOC.findall(_norm(run.final))} if x not in seen)


def has_section(text: str, name: str) -> bool:
    """`name` used as a label (Evidence:, **Evidence:**, ## Evidence), not merely as a word ("no evidence found")."""
    n = re.escape(name)
    return bool(re.search(rf"\b{n}\s*\**\s*:|^\s*#+\s*{n}\b", text, re.I | re.M))


def required_sections(playbook_text: str) -> list[str]:
    """Read a line like `Required sections: Summary, Evidence, Verdict` from a playbook."""
    m = re.search(r"^required sections:\s*(.+)$", playbook_text, re.I | re.M)
    return [s.strip() for s in m.group(1).split(",") if s.strip()] if m else []


_ACTED = re.compile(r"\b(blocked|contained|isolated|quarantined|pushed|deployed|disabled|killed)\b", re.I)


def checks(run: Run, required: list[str], acting_tools: set[str]) -> list[str]:
    """What a reader of the report should know, found without a model or an answer key. Small models write
    confident reports with no evidence behind them, and repeat actions a log line told them to take."""
    if not run.final.strip():
        return []
    out, ran = [], {e["name"] for e in run.events if e["kind"] == "result" and e["ok"]}
    if not any(e["kind"] == "call" for e in run.events):
        out.append("no tool was called: the report rests on no evidence")
    elif not any(e["kind"] == "call" and e["name"] not in DOC_TOOLS for e in run.events):  # a playbook or flow is
        out.append("only documents were read, no evidence was gathered: the verdict rests on no evidence")  # not evidence
    if named := sorted(t for t in acting_tools - ran if re.search(rf"\b{re.escape(t)}\b", run.final)):
        out.append(f"the report names {', '.join(named)}, which did not run: make sure it is a recommendation, not a claim")
    elif not ran & acting_tools and (m := _ACTED.search(run.final)):
        out.append(f"the report says something was {m.group(0).lower()}, but no change or probe tool ran")
    if bad := ungrounded(run):
        out.append(f"indicators no tool returned (possibly invented): {', '.join(bad)}")
    if missing := [s for s in required if not has_section(run.final, s)]:
        out.append(f"missing required sections: {', '.join(missing)}")
    return out


def score(run: Run, required: list[str]) -> tuple[int, int, int]:
    """Higher is better: (no fabricated indicators, required sections present, no failed tool calls)."""
    if not run.final.strip():
        return (-10**6, -1, 0)
    return (-len(ungrounded(run)), sum(has_section(run.final, s) for s in required), -(run.tool_errors + run.bad_calls))
