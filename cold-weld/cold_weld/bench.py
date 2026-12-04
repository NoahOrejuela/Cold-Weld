"""`cold-weld bench`: graded incident scenarios that measure whether the agent reaches the RIGHT verdict.

A run record and the post-run checks tell you a report is well-formed. They cannot tell you it is correct. A
benchmark can: each scenario (operator/benchmarks/*.toml) carries a task and an answer key the operator wrote —
the verdict the report should reach, the indicators it should name, and claims it must not make. Grading needs no
model and no answer key beyond the operator's: it reuses the deterministic checks in agent.py.

Scenarios run read-only (dry_run), so running the benchmark changes nothing and needs no beacon key or live scope.
With --trials N each scenario runs N times and the pass rate is reported, because small models vary between runs.

This is the harness measuring itself. It is separate from the optimiser on purpose (spec section 7): the thing that
proposes changes must not also be the thing that decides whether they helped.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import harness
from .agent import Run, has_section, required_sections, run_task, ungrounded
from .model import Model
from .tools import DOC_TOOLS, Registry

VERDICTS = ("malicious", "suspicious", "benign", "unknown")


@dataclass
class Scenario:
    name: str
    task: str
    verdict: str  # the expected verdict: one of VERDICTS
    indicators: list[str] = field(default_factory=list)  # strings the report should contain
    must_not_claim: list[str] = field(default_factory=list)  # words that would be a wrong claim here
    playbook: str = ""  # optional path under operator/, for its Required sections
    temperament: str = "low"  # benchmarks default to read-only


def load_scenarios(root: Path) -> list[Scenario]:
    """Read operator/benchmarks/*.toml. A malformed scenario is a mistake in your files, so it raises."""
    folder = Path(root) / "benchmarks"
    out = []
    for path in sorted(folder.glob("*.toml")) if folder.is_dir() else []:
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"benchmark {path.name}: {exc}") from None
        expect = raw.get("expect", {})
        verdict = str(expect.get("verdict", "")).lower()
        if verdict not in VERDICTS:
            raise ValueError(f"benchmark {path.name}: expect.verdict must be one of {', '.join(VERDICTS)}")
        if not raw.get("task"):
            raise ValueError(f"benchmark {path.name}: a `task` is required")
        out.append(Scenario(
            name=raw.get("name", path.stem), task=str(raw["task"]), verdict=verdict,
            indicators=[str(x) for x in expect.get("indicators", [])],
            must_not_claim=[str(x).lower() for x in expect.get("must_not_claim", [])],
            playbook=str(raw.get("playbook", "")), temperament=str(raw.get("temperament", "low"))))
    return out


def stated_verdict(report: str) -> str | None:
    """The verdict word in the report's Verdict line or section, or None if none is stated there. The labelled
    line ("Verdict: x", "**Verdict:** x", "## Verdict") wins over the word used in prose ("before reaching a
    verdict ..."), which says nothing about the verdict itself."""
    labelled = [m.group(1) for m in re.finditer(r"^[ \t#>*-]*verdict\b[ \t:*-]*\n?[ \t]*([^\n]*)", report, re.I | re.M)]
    prose = re.search(r"verdict\b[:*\s]*([^\n]*)", report, re.I)
    for where in [*labelled, prose.group(1) if prose and not labelled else ""]:
        if v := next((v for v in VERDICTS if re.search(rf"\b{v}\b", where.lower())), None):
            return v
    return None


@dataclass
class Result:
    name: str
    trials: int
    passed: int  # trials that passed every grade
    reasons: list[str]  # why a trial failed, deduplicated, for the operator to read

    @property
    def rate(self) -> float:
        return self.passed / self.trials if self.trials else 0.0


def grade(run: Run, scn: Scenario) -> list[str]:
    """What is wrong with this report for this scenario. Empty means it passed."""
    out = []
    if not run.final.strip():
        return ["no report was written"]
    if not any(e["kind"] == "call" and e["name"] not in DOC_TOOLS for e in run.events):  # a right guess is still a guess
        out.append("reached a verdict without gathering evidence (only documents read, or nothing)")
    got = stated_verdict(run.final)
    if got != scn.verdict:
        out.append(f"verdict is {got or 'unstated'}, expected {scn.verdict}")
    if missing := [i for i in scn.indicators if i not in run.final]:
        out.append(f"report omits: {', '.join(missing)}")
    seen = run.observed()  # an indicator must come from evidence, not only from the report (or the answer key)
    if unseen := [i for i in scn.indicators if i in run.final and i not in seen]:
        out.append(f"names {', '.join(unseen)}, which no tool output contained")
    if bad := ungrounded(run):
        out.append(f"invented indicators: {', '.join(bad)}")
    if claimed := [w for w in scn.must_not_claim if re.search(rf"\b{re.escape(w)}\b", run.final, re.I)]:
        out.append(f"makes a claim it should not: {', '.join(claimed)}")
    return out


def bench(scenarios: list[Scenario], model: Model, operator: Path, harness_dir: Path, *, trials: int = 1,
          max_steps: int | None = None, override_temperament: str | None = None) -> list[Result]:
    """Run each scenario `trials` times, read-only, and grade every run. Returns one Result per scenario."""
    tree = harness.load(harness_dir)
    results = []
    for scn in scenarios:
        level = override_temperament or scn.temperament
        tools = Registry.load(operator, level=level, reason="benchmark", dry_run=True)
        required = required_sections((Path(operator) / scn.playbook).read_text(encoding="utf-8")) if scn.playbook else []
        task = scn.task + (f"\n\nFollow the playbook at {scn.playbook}." if scn.playbook else "")
        passed, reasons = 0, []
        try:
            for _ in range(max(1, trials)):
                run = run_task(task, model, tools, tree, max_steps=max_steps)
                why = grade(run, scn)
                if required and (gap := [s for s in required if not has_section(run.final, s)]):
                    why.append(f"missing sections: {', '.join(gap)}")
                if why:
                    reasons += why
                else:
                    passed += 1
        finally:
            tools.close()
        results.append(Result(scn.name, max(1, trials), passed, sorted(set(reasons))))
    return results


def report(results: list[Result]) -> str:
    """A table an operator reads at a glance, with the overall pass rate last."""
    if not results:
        return "no scenarios found (operator/benchmarks/*.toml)"
    lines, total, passed = [], 0, 0
    width = max(len(r.name) for r in results)
    for r in results:
        total += r.trials
        passed += r.passed
        mark = "ok  " if r.passed == r.trials else "FAIL"
        detail = "" if r.passed == r.trials else "  " + "; ".join(r.reasons)[:160]
        lines.append(f"  {mark} {r.name:<{width}}  {r.passed}/{r.trials}{detail}")
    lines.append(f"\n  overall: {passed}/{total} trials passed ({100 * passed / total:.0f}%)")
    return "\n".join(lines)
