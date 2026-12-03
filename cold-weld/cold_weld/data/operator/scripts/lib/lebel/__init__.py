"""Lebel: inert, profile-driven decoy services that report every touch and autoscuttle when fingerprinted.

Part of Cold Weld, shipped in the operator folder; it uses only the Python standard library, so it runs in air-gapped
networks the same way Cold Weld does.

Public API (stable within a minor version):
    load_hive(path, **overrides) -> Hive          read a hive folder (profiles + optional hive.toml)
    lint(hive) -> list[Finding]                    safety and realism checks on a loaded hive
    Supervisor(hive, state_path).run()             run every decoy in this process until stopped
    summarize(paths) -> dict                       aggregate telemetry for a report
    TELEMETRY_SCHEMA                               version of the JSON-lines event format (see docs/lebel.md)
"""
from __future__ import annotations

__version__ = "0.1.0"
TELEMETRY_SCHEMA = 1   # bump only on a breaking change to event fields; consumers check `v`
PROFILE_SCHEMA = 2     # profiles without `schema` are read as 1 (the HTTP-only format Cold Weld 0.18 shipped)

from .profile import Hive, Profile, load_hive, load_profile  # noqa: E402
from .lint import Finding, lint  # noqa: E402
from .fleet import Supervisor  # noqa: E402
from .report import summarize  # noqa: E402

__all__ = ["Hive", "Profile", "load_hive", "load_profile", "Finding", "lint", "Supervisor", "summarize",
           "TELEMETRY_SCHEMA", "PROFILE_SCHEMA", "__version__"]
