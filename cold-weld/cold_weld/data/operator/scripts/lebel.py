#!/usr/bin/env python3
"""Lebel: inert, profile-driven decoy services (http, tcp, ssh) with telemetry and autoscuttle.

Lebel is part of Cold Weld. Its code is in scripts/lib/lebel/ (standard library only), so it runs under any
Python 3.11+ with nothing to install. This file is the entry point tools.toml calls, which keeps the allowlist
rule simple: python3 runs only scripts in the operator folder, never `-m` or `-c`.

Exit codes: 0 done, 1 findings, 2 a mistake in the input, 3 a failure while running. `lebel.py --help` lists the
commands; docs/lebel.md in Cold Weld describes profiles, hive.toml and the telemetry format.
"""
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # keep the operator folder free of __pycache__
HERE = Path(__file__).resolve().parent
# This file is named lebel.py and its folder is sys.path[0]: drop that, or `import lebel` would import this file.
sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != HERE]
sys.path.insert(0, str(HERE / "lib"))

from lebel.cli import main  # noqa: E402

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:  # output piped into `head` and the like: not an error worth a traceback
        sys.stderr.close()
        raise SystemExit(0)
