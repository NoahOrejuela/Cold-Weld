"""The harness is four small text files. The improver may change three of them.

    system.md         role and workflow                                  improver may edit
    memory.md         short rules that apply to every task of this kind  improver may edit
    tool_guidance.md  how to call the operator's tools correctly         improver may edit
    guardrails.md     the operator's rules                               operator only

Tools, permissions, approval, scope and the operator's documents live outside this surface, so a
self-edit can never grant itself more access. Small on purpose: quantized models lose accuracy on
long prompts, and a small surface is easy for a human to review.
"""

from __future__ import annotations

import difflib
import hashlib
import re
from pathlib import Path

Tree = dict[str, str]

FILES = ("system.md", "guardrails.md", "memory.md", "tool_guidance.md")
OPERATOR_OWNED = ("guardrails.md",)  # read by the model, never written by the improver
MAX_CHARS = 6000  # total across all files
MAX_EDITS = 1  # per round: one change is attributable, and a harmful edit cannot ride along with a good one
MAX_EDIT_CHARS = 300  # per edit: one rule, small enough to read in a glance

# IP addresses and file hashes. By default the improver may not write them into the harness: text in a log
# is attacker-controlled, and a lesson such as "10.9.8.7 is our scanner" learned from it would teach the
# agent to dismiss the attacker. Incident facts belong in a case file or in operator/docs, written by the
# operator. `improve --allow-indicators` lifts the rule for one run, knowingly.
IOC = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


def editable() -> tuple[str, ...]:
    return tuple(f for f in FILES if f not in OPERATOR_OWNED)


def load(directory: str | Path) -> Tree:
    d = Path(directory)
    return {f: (d / f).read_text(encoding="utf-8") if (d / f).is_file() else "" for f in FILES}


def save(tree: Tree, directory: str | Path) -> None:
    """Each file is written beside its target and renamed over it, so a crash never leaves half a file."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    for f in FILES:
        tmp = d / (f + ".tmp")
        tmp.write_text(tree.get(f, ""), encoding="utf-8")
        tmp.replace(d / f)


def fingerprint(tree: Tree) -> str:
    """One hash of all four files: tells whether a harness is exactly the one a proposal was tested against."""
    return hashlib.sha256(b"".join(f.encode() + b"\0" + tree.get(f, "").encode() + b"\0" for f in FILES)).hexdigest()


def size(tree: Tree) -> int:
    return sum(len(v) for v in tree.values())


def apply_edits(tree: Tree, edits, *, allow_indicators: bool = False) -> Tree:
    """Return a new tree. Every ValueError is written for the proposer to read and fix."""
    if not isinstance(edits, list):
        raise ValueError("`edits` must be a list of {file, old, new} objects")
    if len(edits) > MAX_EDITS:
        raise ValueError(f"send at most {MAX_EDITS} edit per round: the single most useful one")
    new = dict(tree)
    for i, e in enumerate(edits, 1):
        if not isinstance(e, dict):
            raise ValueError(f"edit {i} must be an object with `file`, `old`, `new`")
        f, old, text = e.get("file"), e.get("old", ""), e.get("new", "")
        if f in OPERATOR_OWNED:
            raise ValueError(f"edit {i}: {f} belongs to the operator and cannot be edited here. "
                             "Describe the change you would like in `notes` instead.")
        if f not in FILES:
            raise ValueError(f"edit {i}: '{f}' is not editable. Editable files: {', '.join(editable())}")
        if not isinstance(old, str) or not isinstance(text, str):
            raise ValueError(f"edit {i}: `old` and `new` must be strings")
        if len(text) > MAX_EDIT_CHARS:
            raise ValueError(f"edit {i}: keep each edit under {MAX_EDIT_CHARS} characters, one rule at a time; it is {len(text)}")
        hit = None if allow_indicators else IOC.search(text)
        if hit:
            raise ValueError(
                f"edit {i}: contains an IP address or hash ('{hit.group()}'). Describe the pattern with a "
                "placeholder such as <ip>; the operator records incident facts in a case file."
            )
        current = new[f]
        if old == "":
            if not text.strip():
                raise ValueError(f"edit {i}: empty edit")
            new[f] = current.rstrip("\n") + "\n" + text.strip("\n") + "\n"
        else:
            n = current.count(old)
            if n != 1:
                raise ValueError(f"edit {i}: `old` must appear in {f} exactly once but appears {n} times. Copy it exactly.")
            new[f] = current.replace(old, text, 1)
    if size(new) > MAX_CHARS and size(new) > size(tree):  # an edit that shrinks an already-big harness is fine
        raise ValueError(
            f"the harness would be {size(new)} characters; the limit is {MAX_CHARS}. "
            "Remove or shorten something before adding more."
        )
    return new


def diff(a: Tree, b: Tree) -> str:
    out = []
    for f in FILES:
        if a.get(f, "") != b.get(f, ""):
            out += difflib.unified_diff(a.get(f, "").splitlines(True), b.get(f, "").splitlines(True), f"a/{f}", f"b/{f}")
    return "".join(out)


def render_system(tree: Tree, playbooks: str = "", stance: str = "", reason: str = "") -> str:
    """The stance (temperament, scope, case facts) follows the guardrails and is not editable here. The run's
    reason comes last: it differs every run, and anything after it would be reprocessed every run."""
    parts = []
    for f in FILES:
        if tree.get(f, "").strip():
            parts.append(tree[f].strip())
        if f == "guardrails.md" and stance:
            parts.append(stance.strip())
    if playbooks:
        parts.append("# Operator playbooks and reasoning methods (open with read_doc)\n" + playbooks)
    if reason:
        parts.append(reason.strip())
    return "\n\n".join(parts)
