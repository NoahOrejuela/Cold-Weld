"""The managed-storage ceiling: what is kept, what goes, what is refused, and that the audit chain survives rotation."""
import contextlib
import gzip
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cold_weld import cli, plugins, storage
from cold_weld.tools import Registry
from cold_weld.util import append_audit, verify_audit

DATA = Path(__file__).resolve().parent.parent / "cold_weld" / "data"
sys.dont_write_bytecode = True  # importing Lebel from the data folder must not leave __pycache__ in it
sys.path.insert(0, str(DATA / "operator" / "scripts" / "lib"))  # Lebel's telemetry and Cold Weld's rotation must agree
from lebel.telemetry import Telemetry  # noqa: E402
from test_plugins import SHA, FakeGitHub, make_zip  # noqa: E402

DAY = 86400


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.op, self.state, self.h = self.tmp / "operator", self.tmp / "state", self.tmp / "harness"
        shutil.copytree(DATA / "operator", self.op)
        shutil.copytree(DATA / "harness", self.h)
        (self.state / "runs").mkdir(parents=True)

    def file(self, path: Path, size: int, age_days: float = 0) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(size))
        t = time.time() - age_days * DAY
        os.utime(path, (t, t))
        return path

    def round(self, n: str, status: str, size: int, age_days: float) -> Path:
        d = self.state / "history" / n
        self.file(d / "candidate.bin", size)
        self.file(d / "decision.json", 0).write_text(json.dumps({"status": status}))
        t = time.time() - age_days * DAY
        os.utime(d / "decision.json", (t, t))
        return d

    def digest(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def policy(self, cap: int) -> storage.Policy:
        p = storage.load_policy(self.op)
        p.cap = cap
        return p

    def used(self) -> int:
        return storage.measure(self.policy(1), self.op, self.state, self.h).total


class CeilingTests(Base):
    def test_over_the_ceiling_disposable_data_goes_oldest_first_and_protected_data_survives(self):
        protected = [self.file(self.op / "docs" / "big.bin", 1_000_000),
                     self.round("0001", "adopted", 300_000, 400) / "candidate.bin"]
        before = {p: self.digest(p) for p in protected}
        oldest = self.file(self.state / "runs" / "a.md", 300_000, 200)
        older = self.file(self.state / "runs" / "b.md", 300_000, 120)
        rejected = self.round("0002", "rejected", 300_000, 60)
        recent = self.file(self.state / "runs" / "c.md", 300_000, 5)  # inside its 90-day retention
        cap = self.used() - 450_000  # freeing the two oldest runs is enough

        use, warnings = storage.enforce(self.policy(cap), self.op, self.state, self.h, grow=True)

        self.assertFalse(oldest.exists() or older.exists())
        self.assertTrue(rejected.exists() and recent.exists())  # it stopped once under the ceiling
        self.assertLessEqual(use.total, cap)
        self.assertEqual({p: self.digest(p) for p in protected}, before)
        deletions = [json.loads(x) for x in (self.state / "audit.jsonl").read_text().splitlines()]
        self.assertEqual([Path(d["path"]).name for d in deletions if d["event"] == "storage_delete"], ["a.md", "b.md"])
        self.assertTrue(any("removed" in w for w in warnings))

    def test_with_only_protected_data_over_growth_is_refused_and_a_run_continues(self):
        self.file(self.op / "docs" / "big.bin", 1_000_000)
        recent = self.file(self.state / "runs" / "c.md", 100_000, 5)
        cap = self.used() // 2
        with self.assertRaisesRegex(storage.StorageFull, "nothing left that may be deleted"):
            storage.enforce(self.policy(cap), self.op, self.state, self.h, grow=True)
        _, warnings = storage.enforce(self.policy(cap), self.op, self.state, self.h, grow=False)
        self.assertTrue(any("This run continues" in w for w in warnings))
        self.assertTrue(recent.exists())
        self.assertFalse((self.state / "audit.jsonl").exists())  # nothing was deleted, so nothing was logged

    def test_storage_clean_removes_everything_past_retention_but_nothing_else(self):
        old = self.file(self.state / "runs" / "old.md", 1000, 100)
        young = self.file(self.state / "runs" / "young.md", 1000, 10)
        stage = self.file(self.op / "plugins" / ".staging-x" / "f", 1000)  # a crashed install's leftovers
        adopted = self.round("0003", "adopted", 1000, 365)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(self.cli("storage", "clean", "--dry-run"), 0)
        self.assertTrue(old.exists())  # dry run: listed only
        self.assertIn("would remove", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.cli("storage", "clean")
        self.assertFalse(old.exists() or stage.parent.exists())
        self.assertTrue(young.exists() and adopted.exists())

    def cli(self, *args) -> int:
        return cli.main(["--operator", str(self.op), "--state", str(self.state), "--harness", str(self.h), *args])

    def test_the_ceiling_comes_from_the_flag_then_the_environment_then_the_file_then_the_default(self):
        def ceiling(*flags, env=None, file_cap=None):
            toml = self.op / "storage.toml"
            text = (DATA / "operator" / "storage.toml").read_text()
            toml.write_text((f'cap = "{file_cap}"\n' if file_cap else "") + text)
            out = io.StringIO()
            with mock.patch.dict(os.environ, {storage.ENV: env} if env else {}, clear=False), \
                    contextlib.redirect_stdout(out):
                if not env:
                    os.environ.pop(storage.ENV, None)
                self.assertEqual(self.cli(*flags, "storage"), 0)
            return out.getvalue().splitlines()[0]
        self.assertIn("5.0 GB  (from --storage-cap)", ceiling("--storage-cap", "5G", env="7G", file_cap="9G"))
        self.assertIn("7.0 GB  (from COLD_WELD_STORAGE_CAP)", ceiling(env="7G", file_cap="9G"))
        self.assertIn("9.0 GB  (from storage.toml)", ceiling(file_cap="9G"))
        self.assertIn("20.0 GB  (from default)", ceiling())

    def test_over_the_ceiling_improve_is_refused_and_run_goes_ahead(self):
        self.file(self.op / "docs" / "big.bin", 200_000)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {"COLD_WELD_MODEL": ""}):
            self.assertEqual(self.cli("--storage-cap", "10K", "improve", "x"), 3)
            self.assertIn("over the ceiling", err.getvalue())
            # run passes the storage check (with a warning) and only stops at the missing model setting
            self.assertEqual(self.cli("--storage-cap", "10K", "run", "x"), 2)
        self.assertIn("This run continues", err.getvalue())
        self.assertIn("set COLD_WELD_MODEL", err.getvalue())

    def test_a_tool_that_grows_storage_is_refused_while_over_and_read_tools_still_work(self):
        reg = Registry.load(self.op, level="high", reason="IR", dry_run=True)
        reg.storage_over = True
        out, ok = reg.run("lebel_deploy", {"bind": "127.0.0.1", "canary": "X1"}, approve=lambda n, a: True)
        self.assertFalse(ok)
        self.assertIn("over its storage ceiling", out)
        self.assertTrue(reg.run("read_log", {"file": "auth.log"})[1])

    def test_a_plugin_too_big_for_the_space_left_is_never_installed(self):
        archive = make_zip({"server.py": "x" * 50_000})
        with self.assertRaisesRegex(ValueError, "only .* remains under the storage ceiling"):
            plugins.install(f"github:acme/big@{SHA}", self.op, fetcher=FakeGitHub(archive), room=10_000)
        self.assertEqual([p.name for p in (self.op / "plugins").iterdir()], [])
        self.assertFalse((self.op / "plugins.lock.json").exists())
        plugins.install(f"github:acme/big@{SHA}", self.op, fetcher=FakeGitHub(archive), room=10_000_000)
        self.assertTrue((self.op / "plugins" / "big").is_dir())


class MeasureCacheTests(Base):
    def test_model_and_runtime_folders_are_walked_once_an_hour_but_storage_always_measures_fresh(self):
        model = self.tmp / "models"
        self.file(model / "a.gguf", 1000)
        (self.op / "storage.toml").write_text(f'model_dir = "{model}"\n')
        pol = storage.load_policy(self.op)
        self.assertEqual(storage.measure(pol, self.op, self.state, self.h).by_root["model"], 1000)
        self.file(model / "b.gguf", 5000)  # a second model, added between checks
        self.assertEqual(storage.measure(pol, self.op, self.state, self.h).by_root["model"], 1000)  # trusted for now
        self.assertEqual(storage.measure(pol, self.op, self.state, self.h, fresh=True).by_root["model"], 6000)
        cache = self.state / "storage-sizes.json"
        cache.write_text(json.dumps({k: {**v, "t": v["t"] - 3601} for k, v in json.loads(cache.read_text()).items()}))
        self.file(model / "c.gguf", 4000)
        self.assertEqual(storage.measure(pol, self.op, self.state, self.h).by_root["model"], 10000)  # the hour is up
        cache.write_text(json.dumps({**json.loads(cache.read_text()), str(self.state.resolve()): {"t": time.time(), "size": 1}}))
        self.assertGreater(storage.measure(pol, self.op, self.state, self.h).by_root["state"], 1)  # state: always walked


class AuditRotationTests(Base):
    def test_the_chain_verifies_across_rotations_and_breaks_on_tampering_or_a_missing_file(self):
        log = self.state / "audit.jsonl"
        for i in range(12):
            append_audit(log, {"event": "call", "n": i, "pad": "x" * 60})
            if i % 4 == 3:
                self.assertIsNotNone(storage.rotate_audit(log, 100))
        rotated = storage.rotated_audit_files(log)
        self.assertEqual(len(rotated), 3)
        ok, why, _ = verify_audit(log)
        self.assertTrue(ok, why)
        self.assertIn("across 4 files", why)

        middle = rotated[1]
        original = middle.read_bytes()
        middle.write_bytes(gzip.compress(gzip.decompress(original).replace(b'"n": 5', b'"n": 9')))
        self.assertFalse(verify_audit(log)[0])
        middle.write_bytes(original)
        self.assertTrue(verify_audit(log)[0])
        middle.unlink()
        self.assertFalse(verify_audit(log)[0])

    def test_rotation_happens_only_past_the_limit(self):
        log = self.state / "audit.jsonl"
        append_audit(log, {"event": "x"})
        self.assertIsNone(storage.rotate_audit(log, 10_000))
        self.assertEqual(storage.rotated_audit_files(log), [])


class TelemetryCapTests(Base):
    def test_a_flood_stops_growing_the_file_and_every_request_is_still_accounted_for(self):
        path = self.tmp / "t.jsonl"
        tele = Telemetry(str(path), cap_bytes=4000)
        for i in range(500):
            tele.write(decoy="d", src="203.0.113.9", event="probe", path=f"/p{i}")
        tele.write(decoy="d", src="203.0.113.9", event="autoscuttle", reason="flood", always=True)  # a shutdown: kept
        tele.flush()
        lines = [json.loads(x) for x in path.read_text().splitlines()]
        logged = sum(1 for x in lines if x.get("event") == "probe")
        counted = sum(x["requests"] for x in lines if x.get("event") == "count")
        self.assertEqual(logged + counted, 500)
        self.assertLess(path.stat().st_size, 4000 + 600)  # the cap plus the marker and a few count lines
        self.assertEqual(sum(1 for x in lines if x.get("event") == "telemetry_capped"), 1)
        self.assertTrue(any(x.get("event") == "autoscuttle" for x in lines))

    def test_lines_written_past_the_cap_do_not_restart_it_and_per_source_scuttles_are_counted(self):
        path = self.tmp / "t.jsonl"
        tele = Telemetry(str(path), cap_bytes=1500)
        for i in range(300):  # a flood interleaved with lines that are always written
            tele.write(event="probe", path=f"/p{i}")
            if i % 10 == 0:
                tele.write(event="rearm", decoy="d")
            tele.write(event="autoscuttle", src=f"2001:db8::{i:x}", reason="scanner", action="ignore-source")
        tele.flush()
        lines = [json.loads(x) for x in path.read_text().splitlines()]
        kinds = [x["event"] for x in lines]
        self.assertEqual(kinds.count("telemetry_capped"), 1)  # one marker, not one per always-written line
        self.assertEqual(kinds.count("rearm"), 30)  # lifecycle lines all kept
        self.assertLess(path.stat().st_size, 1500 + 30 * 120 + 600)  # the cap, the lifecycle lines, a few counts
        logged = kinds.count("probe") + kinds.count("autoscuttle")
        self.assertEqual(logged + sum(x["requests"] for x in lines if x["event"] == "count"), 600)

    def test_after_rotation_full_lines_resume_in_the_fresh_file(self):
        path = self.tmp / "t.jsonl"
        tele = Telemetry(str(path), cap_bytes=1000)
        for i in range(50):
            tele.write(event="probe", path=f"/p{i}")
        self.assertIsNotNone(storage.rotate_file(path, 100))
        tele.write(event="probe", path="/after")
        lines = [json.loads(x) for x in path.read_text().splitlines()]
        self.assertEqual(lines[-1].get("path"), "/after")


if __name__ == "__main__":
    unittest.main()
