"""Temperament: how much the agent may DO. Defined in operator/temperament.toml.

Tools are sorted into three classes by what they can do (set `risk` in tools.toml):

    read    observes only: logs, SIEM queries, documents, DNS
    change  alters detection content the operator owns: rules, decoders, saved searches
    probe   touches live systems or responds: scans, host isolation, firewall blocks

A temperament lists the classes it allows and how each is approved. The operator picks the
temperament for a run. The agent cannot choose or raise it, and neither can the improver,
because this file lives under operator/. A missing file means one read-only temperament.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .util import config_errors

CLASSES = ("read", "change", "probe")
MODES = ("auto", "ask", "deny")  # run freely | ask a human for every call | never run
_KEYS = {"allow", "approval", "max_steps", "max_seconds", "requires_reason", "requires_scope", "stance"}
_FALLBACK_STANCE = "Read only. Observe and report. Recommend any change or action under Next steps."


@dataclass(frozen=True)
class Temperament:
    name: str
    allow: tuple[str, ...] = ("read",)
    approval: dict = field(default_factory=dict)
    max_steps: int = 20
    max_seconds: int = 600
    requires_reason: bool = False
    requires_scope: bool = False
    stance: str = _FALLBACK_STANCE

    def mode(self, risk: str) -> str:
        """auto, ask or deny for a tool class. Reads run freely; anything else asks unless set."""
        return self.approval.get(risk, "auto" if risk == "read" else "ask")

    def prompt(self) -> str:
        return f"# Temperament: {self.name}\n{self.stance.strip()}"

    def reason_note(self, reason: str) -> str:
        """The operator's reason for this run. It changes every run (in unattended mode, every alert), so it goes
        at the very end of the system prompt: everything before it stays the same and the server's cache holds."""
        return f"The operator's reason for running in {self.name} mode: {reason.strip()}" if reason.strip() else ""


def load(path: Path) -> tuple[str, dict[str, Temperament]]:
    """Return (default name, temperaments). Every mistake is reported in plain words."""
    with config_errors("temperament.toml"):
        return _load(Path(path))


def _load(path: Path) -> tuple[str, dict[str, Temperament]]:
    if not path.is_file():
        return "low", {"low": Temperament("low")}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    default = data.pop("default", None)
    found: dict[str, Temperament] = {}
    for name, raw in data.items():
        where = f"temperament.toml, [{name}]"
        if not isinstance(raw, dict):
            raise ValueError(f"{where}: expected a table. Put `default = ...` above the first [section].")
        extra = set(raw) - _KEYS
        if extra:
            raise ValueError(f"{where}: unknown setting(s) {sorted(extra)}; allowed: {sorted(_KEYS)}")
        allow = tuple(raw.get("allow", ["read"]))
        approval = dict(raw.get("approval", {}))
        if not set(allow) <= set(CLASSES):
            raise ValueError(f"{where}: allow may only contain {list(CLASSES)}, got {list(allow)}")
        for cls, mode in approval.items():
            if cls not in allow:
                raise ValueError(f"{where}: approval for '{cls}', which this temperament does not allow")
            if mode not in MODES:
                raise ValueError(f"{where}: approval for '{cls}' must be one of {list(MODES)}, got '{mode}'")
        found[name] = Temperament(
            name, allow, approval, int(raw.get("max_steps", 20)), int(raw.get("max_seconds", 600)),
            bool(raw.get("requires_reason", False)), bool(raw.get("requires_scope", False)),
            str(raw.get("stance", _FALLBACK_STANCE)),
        )
    if not found:
        raise ValueError("temperament.toml defines no temperaments")
    default = default or next(iter(found))
    if default not in found:
        raise ValueError(f"temperament.toml: default '{default}' is not defined; have {list(found)}")
    return default, found
