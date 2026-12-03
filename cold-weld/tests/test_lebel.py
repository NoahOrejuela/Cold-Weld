"""Lebel as Cold Weld runs it: the entry script, the tools.toml entries, the shipped hive, and canary watching.

Lebel's own behaviour (decoys, autoscuttle, lint, telemetry) is tested in test_lebel_decoys, test_lebel_fleet and
test_lebel_profiles. These tests check the path the agent takes: through tools.toml and scripts/lebel.py.
"""
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

from cold_weld import canary
from cold_weld.tools import Registry

DATA = Path(__file__).resolve().parent.parent / "cold_weld" / "data"
sys.dont_write_bytecode = True  # importing Lebel from the data folder must not leave __pycache__ in it
sys.path.insert(0, str(DATA / "operator" / "scripts" / "lib"))
from lebel import lint, load_hive  # noqa: E402
from lebel.telemetry import NOT_TOUCHES  # noqa: E402


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.op = self.tmp / "operator"
        shutil.copytree(DATA / "operator", self.op)

    def shim(self, *args, cwd=None):
        return subprocess.run([sys.executable, "scripts/lebel.py", *map(str, args)], cwd=cwd or self.op,
                              capture_output=True, text=True, timeout=30)


class ShimTests(Tmp):
    def test_the_entry_script_runs_the_shipped_code_with_nothing_installed(self):
        # -S: no site-packages at all, so this can only work from the copy in the operator folder
        r = subprocess.run([sys.executable, "-S", "scripts/lebel.py", "version"], cwd=self.op,
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout, r"^lebel \d+\.\d+\.\d+ \(telemetry schema 1\)")

    def test_the_canary_watcher_and_lebel_agree_on_what_is_not_a_touch(self):
        self.assertEqual(canary._NOT_HITS, set(NOT_TOUCHES))  # a new lifecycle event must be added to both


class ToolsTomlTests(Tmp):
    def test_the_lebel_tools_load_and_pass_the_program_allowlist(self):
        reg = Registry.load(self.op)
        names = {"lebel_deploy", "lebel_status", "lebel_report", "lebel_lint", "lebel_stop"}
        self.assertLessEqual(names, set(reg.tools))
        self.assertEqual({reg.tools[n].risk for n in ("lebel_status", "lebel_report", "lebel_lint")},
                         {"read"})
        self.assertEqual(reg.tools["lebel_deploy"].issues_canary, "canary")
        self.assertFalse([w for w in reg.warnings if "lebel" in w])


class ShippedHiveTests(Tmp):
    def test_the_shipped_hive_loads_with_cold_welds_limits_and_lints_clean(self):
        hive = load_hive(self.op / "lebel", canary="SHIPPED001")
        self.assertEqual((hive.name, hive.max_decoys, hive.bind), ("coldweld", 4, "127.0.0.1"))
        self.assertEqual({p.name for p in hive.profiles}, {"iam-cache", "internal-user-api"})
        self.assertEqual([f for f in lint(hive) if f.level != "info"], [])

    def test_a_fifth_profile_is_refused_by_the_hive_limit(self):
        for i in range(3):
            (self.op / "lebel" / f"x{i}.toml").write_text(f'port = {19000 + i}\n[[route]]\npath = "/"\n')
        r = self.shim("lint", "lebel", "--canary", "LIMIT00001")
        self.assertEqual(r.returncode, 2)
        self.assertIn("max_decoys = 4", r.stderr)


class EndToEndTests(Tmp):
    """The agent's path: deploy through the registry (canary registered), touch a decoy, report, watch, stop."""

    def test_deploy_touch_report_watch_stop(self):
        state = self.tmp / "state"
        state.mkdir()
        ports = {}
        for f in (self.op / "lebel").glob("*_*.toml"):  # move the shipped profiles off 8080/8081
            ports[f.name] = free_port()
            text = f.read_text()
            f.write_text("\n".join(f"port = {ports[f.name]}" if l.startswith("port =") else l
                                   for l in text.splitlines()) + "\n")
        (self.op / "watch.toml").write_text('sources = ["sample_logs/lebel.jsonl"]\n')
        reg = Registry.load(self.op, level="medium", audit=state / "audit.jsonl")
        yes = lambda *_: True  # noqa: E731

        out, ok = reg.run("lebel_deploy", {"bind": "127.0.0.1", "canary": "CWHIVE7Q2X"}, approve=yes)
        self.addCleanup(self.shim, "stop", "--control", "sample_logs/lebel.control")
        self.assertTrue(ok, out)
        self.assertIn("started 2 decoy(s)", out)
        self.assertIn("CWHIVE7Q2X", canary.registry(state))  # issues_canary registered the id

        out, ok = reg.run("lebel_status", {})
        self.assertTrue(ok, out)
        self.assertEqual(out.count(" up"), 2)

        iam = ports["iam_cache.toml"]
        with urllib.request.urlopen(f"http://127.0.0.1:{iam}/.env", timeout=3) as r:
            self.assertIn("AKIACWHIVE7Q2X", r.read().decode())

        out, ok = reg.run("lebel_report", {"top": 5})
        self.assertTrue(ok, out)
        self.assertIn("iam-cache", out)
        self.assertIn("hit 1", out)

        hits = canary.scan(state, self.op)
        events = [json.loads(h["line"])["event"] for h in hits]
        self.assertEqual(events, ["hit"])  # the two `up` lines carry the id but are not hits

        out, ok = reg.run("lebel_stop", {}, approve=yes)
        self.assertTrue(ok, out)
        self.assertIn("stopped 2 of 2", out)
        self.assertEqual(canary.scan(state, self.op), [])  # nor are the `down` lines

    def test_lint_tool_reports_the_shipped_hive(self):
        out, ok = Registry.load(self.op).run("lebel_lint", {})
        self.assertTrue(ok, out)
        self.assertIn("hive 'coldweld': 2 decoy(s)", out)


class CanaryLifecycleTests(unittest.TestCase):
    def test_lebel_bookkeeping_lines_are_not_hits_but_touches_are(self):
        for event in ("up", "down", "rearm", "error", "telemetry_capped", "count"):
            self.assertFalse(canary._is_hit(json.dumps({"event": event, "canary": "CWX123"})), event)
        for event in ("hit", "recon", "probe", "connect", "handshake", "autoscuttle", "auth"):
            self.assertTrue(canary._is_hit(json.dumps({"event": event, "canary": "CWX123"})), event)


if __name__ == "__main__":
    unittest.main()
