"""The supervisor and the detached start/status/stop cycle; telemetry capping; lint; report; the CLI."""
import contextlib
import gzip
import io
import json
import os
import socket
import subprocess
import sys

from lebel_helpers import HTTP, ROOT, Tmp, prof, wait_for

from lebel import cli, fleet, report
from lebel.lint import lint as run_lint
from lebel.telemetry import Telemetry

ENV = {**os.environ, "PYTHONPATH": str(ROOT)}


def lebel(*args, check=False):
    return subprocess.run([sys.executable, "-m", "lebel", *map(str, args)], capture_output=True, text=True,
                          env=ENV, check=check, timeout=30)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class SupervisorTests(Tmp):
    def hive(self, extra=""):
        self.write("a.toml", HTTP.format(name="a") + extra)
        self.write("b.toml", 'schema = 2\nkind = "tcp"\nname = "b"\nport = 0\ngreeting = "hi\\r\\n"\n')
        return prof.load_hive(self.tmp, canary="SUPERV0001", log=str(self.tmp / "t.jsonl"))

    def test_every_decoy_comes_up_and_the_state_file_says_so(self):
        sup = fleet.Supervisor(self.hive(), str(self.tmp / "state.json"))
        sup.start()
        self.addCleanup(sup.stop)
        states = sup.wait_ready()
        self.assertEqual({n: d["state"] for n, d in states.items()}, {"a": "up", "b": "up"})
        on_disk = json.loads((self.tmp / "state.json").read_text())
        self.assertEqual(on_disk["canary"], "SUPERV0001")
        sup.stop()
        lines = [json.loads(l) for l in (self.tmp / "t.jsonl").read_text().splitlines()]
        self.assertEqual(sorted((l["decoy"], l["event"]) for l in lines),
                         [("a", "down"), ("a", "up"), ("b", "down"), ("b", "up")])

    def test_a_scuttled_decoy_rearms_after_the_cooldown(self):
        sup = fleet.Supervisor(self.hive("[scuttle]\nrearm_after = 0.5\n"), str(self.tmp / "state.json"))
        sup.start()
        self.addCleanup(sup.stop)
        port = sup.wait_ready()["a"]["bound_port"]
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(b"GET / HTTP/1.0\r\nUser-Agent: zgrab/0.x\r\n\r\n")
            s.recv(1024)
        self.assertTrue(wait_for(lambda: sup.state["decoys"]["a"]["state"] == "scuttled"))
        self.assertTrue(wait_for(lambda: sup.state["decoys"]["a"]["state"] == "up", timeout=4))
        events = [json.loads(l)["event"] for l in (self.tmp / "t.jsonl").read_text().splitlines()
                  if json.loads(l)["decoy"] == "a"]
        self.assertEqual(events[:5], ["up", "recon", "autoscuttle", "down", "rearm"])


class DetachedTests(Tmp):
    def hive(self, port_a, port_b):
        self.write("a.toml", HTTP.format(name="a").replace("port = 0", f"port = {port_a}"))
        self.write("b.toml", HTTP.format(name="b").replace("port = 0", f"port = {port_b}"))

    def test_start_status_stop(self):
        pa, pb = free_port(), free_port()
        self.hive(pa, pb)
        ctl = self.tmp / "hive.control"
        r = lebel("start", self.tmp, "--canary", "DETACH0001", "--log", self.tmp / "t.jsonl", "--control", ctl)
        self.addCleanup(lebel, "stop", "--control", ctl)  # even if an assertion below fails
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("started 2 decoy(s)", r.stdout)
        st = json.loads(lebel("status", "--control", ctl, "--json", check=True).stdout)
        self.assertTrue(st["running"])
        self.assertEqual({d["state"] for d in st["decoys"].values()}, {"up"})
        with socket.create_connection(("127.0.0.1", pa), timeout=2) as s:
            s.sendall(b"GET /.env HTTP/1.0\r\n\r\n")
            got = b""
            while chunk := s.recv(4096):
                got += chunk
            self.assertIn(b"AKIADETACH0001", got)
        self.assertIn("stopped 2 of 2", lebel("stop", "--control", ctl, check=True).stdout)
        self.assertTrue(wait_for(lambda: not json.loads(lebel("status", "--control", ctl, "--json").stdout)
                                 ["running"]))
        self.assertIn("not running", lebel("status", "--control", ctl).stdout)

    def test_a_taken_port_is_reported_and_nothing_is_left_running(self):
        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        held.listen()
        self.addCleanup(held.close)
        taken = held.getsockname()[1]
        self.hive(taken, free_port())
        ctl = self.tmp / "hive.control"
        r = lebel("start", self.tmp, "--canary", "DETACH0002", "--log", self.tmp / "t.jsonl", "--control", ctl)
        self.assertEqual(r.returncode, 3)
        self.assertIn(f"cannot start on 127.0.0.1:{taken}", r.stderr)
        self.assertTrue(wait_for(lambda: not json.loads(lebel("status", "--control", ctl, "--json").stdout)
                                 ["running"]))

    def test_a_second_start_on_a_running_control_is_refused(self):
        self.hive(free_port(), free_port())
        ctl = self.tmp / "hive.control"
        args = ("start", self.tmp, "--canary", "DETACH0003", "--log", self.tmp / "t.jsonl", "--control", ctl)
        self.assertEqual(lebel(*args).returncode, 0)
        self.addCleanup(lebel, "stop", "--control", ctl)
        r = lebel(*args)
        self.assertEqual(r.returncode, 2)
        self.assertIn("already running", r.stderr)

    def test_start_refuses_a_hive_with_lint_errors(self):
        self.write("a.toml", 'port = 9\n[[route]]\npath = "/"\nbody = "-----BEGIN RSA PRIVATE KEY-----"\n')
        r = lebel("start", self.tmp, "--canary", "DETACH0004", "--control", self.tmp / "c")
        self.assertEqual(r.returncode, 1)
        self.assertIn("PRIVATE KEY", r.stderr)
        self.assertFalse((self.tmp / "c").exists())


class TelemetryTests(Tmp):
    def test_past_the_cap_requests_are_counted_not_logged(self):
        t = Telemetry(str(self.tmp / "t.jsonl"), cap_bytes=600, hive="h")
        for i in range(50):
            t.write(decoy="d", src="1.2.3.4", event="probe", path=f"/{i}")
        t.write(decoy="d", src="-", event="down")  # lifecycle always lands
        t.flush()
        lines = [json.loads(l) for l in (self.tmp / "t.jsonl").read_text().splitlines()]
        events = [l["event"] for l in lines]
        self.assertIn("telemetry_capped", events)
        self.assertIn("down", events)
        logged = events.count("probe")
        counted = sum(l["requests"] for l in lines if l["event"] == "count")
        self.assertEqual(logged + counted, 50)

    def test_writing_resumes_in_a_rotated_file(self):
        path = self.tmp / "t.jsonl"
        t = Telemetry(str(path), cap_bytes=300, hive="h")
        for i in range(10):
            t.write(decoy="d", src="x", event="probe")
        path.rename(self.tmp / "old.jsonl")
        t.write(decoy="d", src="x", event="hit")
        self.assertEqual([json.loads(l)["event"] for l in path.read_text().splitlines()], ["count", "hit"])


class LintTests(Tmp):
    def lint(self, text, canary="LINTCANARY"):
        self.write("p.toml", text)
        return run_lint(prof.load_hive(self.tmp, canary=canary))

    def test_a_private_key_is_an_error(self):
        f = self.lint('port = 1\n[[route]]\npath = "/"\nbody = "-----BEGIN OPENSSH PRIVATE KEY-----\\nabc"\n')
        self.assertTrue(any(x.level == "error" and "PRIVATE KEY" in x.message for x in f))

    def test_a_live_looking_key_is_an_error_but_a_canary_derived_one_is_not(self):
        f = self.lint('port = 1\n[[route]]\npath = "/"\nbody = "AKIAIOSFODNN7EXAMPLE / AKIA{canary}ABCDEF"\n',
                      canary="LINTCANARY")
        errors = [x.message for x in f if x.level == "error"]
        self.assertEqual(len(errors), 1)
        self.assertIn("AKIAIOSFODNN", errors[0])

    def test_resolvable_hostnames_and_unattributable_bait_are_warnings(self):
        f = self.lint('port = 1\n[[route]]\npath = "/"\nbody = "db.corp.internal and x.corp.invalid"\n'
                      '[[route]]\npath = "/k"\nevent = "hit"\nbody = "token=abc"\n')
        warns = " | ".join(x.message for x in f if x.level == "warn")
        self.assertIn("db.corp.internal", warns)
        self.assertNotIn("x.corp.invalid", warns)
        self.assertIn("without the canary id", warns)

    def test_a_giveaway_banner_is_a_warning(self):
        f = self.lint('port = 1\nbanner = "BaseHTTP/0.6 Python/3.12"\n[[route]]\npath = "/"\n')
        self.assertTrue(any("gives the decoy away" in x.message for x in f))

    def test_the_bundled_templates_have_no_errors_or_warnings(self):
        with contextlib.redirect_stdout(io.StringIO()):
            for t in cli._templates():
                if t != "hive":
                    cli.main(["new", t, "-o", str(self.tmp), "--port", str(10000 + len(list(self.tmp.iterdir())))])
        findings = run_lint(prof.load_hive(self.tmp, canary="TEMPLATE01"))
        self.assertEqual([x for x in findings if x.level != "info"], [])


class ReportTests(Tmp):
    def test_summary_counts_and_reads_rotated_gz(self):
        recs = [{"ts": "2026-12-01T00:00:01Z", "decoy": "a", "kind": "http", "src": "203.0.113.5", "event": "hit",
                 "path": "/.env", "ua": "python-requests/2"},
                {"ts": "2026-12-01T00:00:02Z", "decoy": "a", "src": "203.0.113.5", "event": "autoscuttle",
                 "reason": "scanner signature: nuclei", "action": "shutdown"},
                {"ts": "2026-12-01T00:00:03Z", "decoy": "s", "kind": "ssh", "src": "198.51.100.7",
                 "event": "handshake", "ident": "SSH-2.0-Go", "hassh": "abc"},
                {"ts": "2026-12-01T00:00:04Z", "decoy": "a", "src": "-", "event": "down"},
                {"ts": "2026-12-01T00:00:05Z", "event": "count", "requests": 7},
                {"ts": "2026-12-01T00:00:06Z", "decoy": "a", "src": "203.0.113.9", "event": "hit",
                 "canary_seen": ["CRUMB12345"], "path": "/login"}]
        (self.tmp / "t.jsonl").write_text("\n".join(json.dumps(r) for r in recs[3:]) + "\nnot json\n")
        with gzip.open(self.tmp / "t.jsonl.0001.gz", "wt") as f:
            f.write("\n".join(json.dumps(r) for r in recs[:3]) + "\n")
        s = report.summarize([self.tmp / "t.jsonl.0001.gz", self.tmp / "t.jsonl"])
        self.assertEqual(s["touches"], 4 + 7)
        self.assertEqual(s["decoys"]["a"]["events"], {"hit": 2, "autoscuttle": 1})
        self.assertEqual(s["top_sources"][0]["src"], "203.0.113.5")
        self.assertEqual(s["hassh"][0]["idents"], ["SSH-2.0-Go"])
        self.assertEqual(s["canary_seen"][0]["canary_seen"], ["CRUMB12345"])
        self.assertEqual(len(s["autoscuttles"]), 1)
        self.assertEqual(s["lifecycle"][0]["event"], "down")

    def test_text_output_escapes_attacker_control_characters(self):
        (self.tmp / "t.jsonl").write_text(json.dumps({"ts": "x", "decoy": "a", "src": "1.1.1.1", "event": "probe",
                                                      "ua": "evil\x1b[2J\x1b]0;pwned\x07"}) + "\n")
        text = report.format_report(report.summarize([self.tmp / "t.jsonl"]))
        self.assertNotIn("\x1b", text)
        self.assertIn("\\x1b[2J", text)


class CliTests(Tmp):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(map(str, argv)))
        return code, out.getvalue(), err.getvalue()

    def test_new_writes_a_retargeted_profile_and_will_not_clobber(self):
        code, out, _ = self.run_cli("new", "redis", "-o", self.tmp / "r.toml", "--name", "sessions", "--port", 16379)
        self.assertEqual(code, 0)
        p = prof.load_profile(self.tmp / "r.toml", "NEWCANARY1")
        self.assertEqual((p.name, p.port, p.kind), ("sessions", 16379, "tcp"))
        self.assertEqual(self.run_cli("new", "redis", "-o", self.tmp / "r.toml")[0], 2)

    def test_unknown_template_and_list(self):
        self.assertEqual(self.run_cli("new", "nope")[0], 2)
        code, out, _ = self.run_cli("new", "--list")
        self.assertEqual(code, 0)
        self.assertIn("kube-api", out)

    def test_lint_json_and_strict(self):
        self.write("a.toml", 'port = 1\n[[route]]\npath = "/x"\nbody = "y"\n')
        code, out, _ = self.run_cli("lint", self.tmp, "--json", "--canary", "LINTJSON01")
        self.assertEqual(code, 0)
        self.assertTrue(any("no route for '/'" in f["message"] for f in json.loads(out)["findings"]))
        self.assertEqual(self.run_cli("lint", self.tmp, "--strict", "--canary", "LINTJSON01")[0], 1)

    def test_cold_weld_0_18_flags_are_accepted(self):
        self.write("a.toml", 'port = 1\n[[route]]\npath = "/"\nbody = "y"\n')
        code, out, _ = self.run_cli("lint", "--profiles", self.tmp, "--canary", "LEGACY0001", "--scuttle-404", 4)
        self.assertEqual(code, 0)
        code, out, _ = self.run_cli("lint", "--ports", "18001,18002", "--log", self.tmp / "l.jsonl",
                                    "--canary", "LEGACY0001")
        self.assertEqual(code, 0)
        self.assertIn("iam-cache-18001", out)

    def test_a_config_mistake_exits_2_with_the_file_named(self):
        self.write("a.toml", "port = 'x'\n")
        code, _, err = self.run_cli("lint", self.tmp)
        self.assertEqual(code, 2)
        self.assertIn("a.toml", err)

    def test_status_of_nothing(self):
        self.assertEqual(self.run_cli("status", "--control", self.tmp / "none")[0], 2)
