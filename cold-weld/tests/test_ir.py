"""`cold-weld ir`: a compact report built from what a real unattended run recorded, with nothing added."""
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cold_weld import beacon, canary, cli, harness, ir, sensor, unattended as u
from cold_weld.model import Call, Reply
from test_core import Fake, call
from test_egress_tempo import SAMPLES, run as run_script, tempo

DATA = Path(__file__).resolve().parent.parent / "cold_weld" / "data"
CID = "CWTEST7Q9X"
TOKEN, KEY = f"svc-{CID}-do-not-share", f"AKIA{CID}XXXXXX"
SRC, DECOY = "10.20.7.15", "10.20.4.20"
REPORT = (f"Summary: app07 replayed decoy credentials.\nEvidence:\n- app07 used {TOKEN}\nVerdict: malicious\n"
          "Next steps:\n- [change] Isolate app07 but keep it running for a memory capture.\n"
          "- [change] Approve the queued rule: `cold-weld queue approve {qid}`.\n"
          "- [read] Find the entry point in the web logs.\n")


def rule():  # write_rule's argument is `name`, which call() takes itself
    return Reply("", [Call("c2", "write_rule", {"name": "cw_t.yml"})], native=True)


def tel(ts, event, src=SRC, **kw):
    return json.dumps({"ts": ts, "v": 1, "hive": "t", "decoy": kw.pop("decoy", "internal-user-api"), "kind": "http",
                       "port": 8080, "src": src, "event": event, "canary": CID, "host": f"{DECOY}:8080", **kw})


class Lab(unittest.TestCase):
    """A canary planted, then taken and replayed from app07 by a session that a person handed to an agent."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.op, self.state, self.h = self.tmp / "operator", self.tmp / "state", self.tmp / "harness"
        shutil.copytree(DATA / "operator", self.op)
        shutil.copytree(DATA / "harness", self.h)
        env = mock.patch.dict(os.environ, {beacon.KEY_ENV: bytes(range(32)).hex()})
        env.start()
        self.addCleanup(env.stop)
        self.lines = [tel("2026-11-28T02:15:00.000Z", "up", src="-"),
                      tel("2026-11-28T02:15:02.100Z", "recon", method="GET", path="/", ua="curl/8.5.0"),
                      tel("2026-11-28T02:15:04.200Z", "hit", method="GET", path="/api/v1/users/2/token",
                          ua="python-requests/2.32.3"),
                      tel("2026-11-28T02:15:30.400Z", "hit", method="GET", path="/api/v1/users", ua="curl/8.5.0",
                          canary_seen=[CID]),
                      tel("2026-11-28T02:15:33.000Z", "probe", method="GET", path="/.env",
                          ua="Nuclei - Open-source project"),
                      tel("2026-11-28T02:15:33.500Z", "autoscuttle", reason="scanner signature: nuclei",
                          action="shutdown")]
        self.cmds = [f'2026-11-28T02:15:30.300Z app07 auditd type=EXECVE uid=33 argv="curl -s -H \'Authorization: '
                     f'Bearer {TOKEN}\' http://{DECOY}:8080/api/v1/users"',
                     f'2026-11-28T02:15:31.700Z app07 auditd type=EXECVE uid=33 argv="AWS_ACCESS_KEY_ID={KEY} aws sts '
                     'get-caller-identity"']

    def lab(self, *, report=REPORT, extra_tel=(), tempo_file="app07_t.log", calls=None):
        logs = self.op / "sample_logs"
        (logs / "lebel_t.jsonl").write_text("\n".join([*self.lines, *extra_tel]) + "\n")
        (logs / "app07_t.log").write_text((SAMPLES / "app07_tempo.log").read_text() + "\n".join(self.cmds) + "\n")
        (self.op / "watch.toml").write_text(f'sources = ["{logs / "lebel_t.jsonl"}", "{logs / "app07_t.log"}"]\n')
        canary.issue(self.state, CID, source="lebel_deploy")
        hits = canary.scan(self.state, self.op)
        self.assertTrue(hits)
        st = u.State(self.state)
        (st.inbox / "c1.json").write_text(json.dumps({"source": "canary", "canary": CID, "file": hits[0]["file"]}))
        steps = calls if calls is not None else [call("tempo", file=tempo_file), rule()]

        class Model(Fake):  # after its tool calls, reports and quotes the queue id it was told, as a model should
            def chat(self, messages, tools=None):
                if not self.replies:
                    seen = "\n".join(str(m.get("content", "")) for m in messages)
                    qid = re.search(r"queue id ([0-9T-]+-[0-9a-f]{4})", seen)
                    self.replies.append(report.replace("{qid}", qid.group(1) if qid else "?"))
                return super().chat(messages, tools)

        out = u.watch_once(self.state, self.op, self.h, Model(*steps))
        self.assertEqual(out.ran, ["c1.json"])
        return ir.generate(self.state, self.op)

    def section(self, text, name):
        return text.split(f"## {name}", 1)[1].split("\n## ", 1)[0]


class FromARealRun(Lab):
    def test_the_bottom_line_comes_first_and_names_verdict_host_replay_handover_and_what_awaits_approval(self):
        text = self.lab()
        title, _, bluf = text.splitlines()[:3]
        self.assertIn("MALICIOUS", title)
        self.assertTrue(bluf.startswith("**BLUF:** MALICIOUS: app07 (10.20.7.15) took credentials planted"), bluf)
        self.assertIn("replayed them (first at 02:15:30Z)", bluf)  # the command, 0.1 s before the decoy saw it
        switch = next(l for l in (SAMPLES / "app07_tempo.log").read_text().splitlines() if "===[ Phase 1" in l)
        self.assertIn(f"An agent drove the session from {switch[11:19]}Z", bluf)
        self.assertIn("Theorized actor: Human operator handing a foothold to an AI agent", bluf)
        self.assertIn("1 action(s) await approval; nothing was changed automatically.", bluf)

    def test_the_queued_action_carries_the_command_that_approves_it_and_is_not_repeated(self):
        text = self.lab()
        [q] = u.queue_list(self.state)
        actions = self.section(text, "Actions")
        self.assertIn(f"Awaiting approval: `write_rule {{\"name\": \"cw_t.yml\"}}` (`cold-weld queue approve {q['id']}`)",
                      actions)
        self.assertEqual(actions.count(q["id"]), 1)  # the run's own step quoting the id is dropped as a repeat
        self.assertIn("Recommended by the run: [change] Isolate app07", actions)

    def test_the_handover_profile_ranks_first_and_the_scanner_profile_is_held_down_by_the_replay(self):
        self.lab()
        f = ir.gather(self.state, self.op, ir.find_run(self.state))
        names = [t["name"] for t in ir.theorize(f, ir.actors(self.op))]
        self.assertEqual(names[0], "Human operator handing a foothold to an AI agent")
        self.assertNotIn("Opportunistic scanner or commodity automation", names)  # scanner 2+1 - replay 3 - handover 2
        self.assertIn("pace_agent", f.signals)
        self.assertNotIn("pace_script", f.signals)  # backup01's script in the same log is not the intruder's session

    def test_decoy_lifecycle_lines_are_not_touches_and_telemetry_after_the_run_is_left_out(self):
        later = tel("2099-01-01T00:00:00.000Z", "hit", src="10.66.66.66", canary_seen=[CID])
        text = self.lab(extra_tel=[later])
        self.assertIn("10.20.7.15: 4 decoy touch(es) (hit 2, recon 1, probe 1)", text)
        self.assertNotIn("10.66.66.66", text)

    def test_every_address_and_hash_in_the_report_is_in_what_the_run_saw(self):
        text = self.lab()
        twin = json.loads(ir.find_run(self.state).read_text())
        seen = "\n".join([twin["task"], *(e.get("text", "") for e in twin["events"]),
                          (self.op / "sample_logs" / "lebel_t.jsonl").read_text(),
                          (self.op / "sample_logs" / "app07_t.log").read_text()])
        found = set(harness.IOC.findall(text))
        self.assertTrue({SRC, DECOY} <= found)
        self.assertEqual({x for x in found if x not in seen}, set())
        indicators = self.section(text, "Indicators")
        for value in (TOKEN, KEY, CID):
            self.assertIn(f"`{value}`", indicators)

    def test_it_stays_compact(self):
        text = self.lab()
        self.assertLessEqual(len(text.splitlines()), 60)
        self.assertLessEqual(self.section(text, "Key evidence").count("\n- "), ir.MAX_EVIDENCE)
        self.assertLessEqual(self.section(text, "Timeline (UTC)").count("\n- "), ir.MAX_TIMELINE)

    def test_a_signed_beacon_turns_the_theory_to_your_own_tester(self):
        self.lab()
        f = ir.gather(self.state, self.op, ir.find_run(self.state))
        f.beacon_signed = {SRC: 2}  # the intruder's own source carried your signed beacon
        f.signals = ir.signals(f)
        theories = {t["name"]: t["score"] for t in ir.theorize(f, ir.actors(self.op))}
        self.assertEqual(next(iter(theories)), "Authorised tester (red team, penetration test)")
        self.assertEqual(theories["Human operator handing a foothold to an AI agent"], 0.5)  # (3+2+2+1-4)/8: not high

    def test_without_tempo_the_actor_stays_low_and_the_gap_says_why(self):
        text = self.lab(calls=[rule()])
        self.assertNotIn("An agent drove", text)
        self.assertIn("no command-log timing (tempo)", self.section(text, "Gaps"))
        self.assertIn("live connections on app07 not checked (egress)", self.section(text, "Gaps"))

    def test_a_decided_or_expired_action_is_not_reported_as_awaiting_approval(self):
        self.lab()
        [q] = u.queue_list(self.state)
        u.queue_decide(self.state, self.op, q["id"], False, who="test")
        text = ir.generate(self.state, self.op)
        self.assertIn("No action awaits approval", text)
        self.assertIn("- Denied (not run): `write_rule", text)
        self.assertNotIn("queue approve", text)
        path = u.State(self.state).queue / f"{q['id']}.json"  # still pending, but past its expiry: dead too
        path.write_text(json.dumps({**json.loads(path.read_text()), "status": "pending", "expires": 1}))
        self.assertIn("- Expired unapproved (not run): `write_rule", ir.generate(self.state, self.op))

    def test_log_text_cannot_add_markdown_or_terminal_escapes_to_the_report(self):
        self.cmds[0] = (f'2026-11-28T02:15:30.300Z app07 auditd type=EXECVE argv="curl `id` '
                        f'![x](http://evil.example/p.png) -H {TOKEN} http://{DECOY}:8080/"')
        self.lines[2] = tel("2026-11-28T02:15:04.200Z", "hit", method="GET", path="/x",
                            ua="[click](http://evil.example)\x1b[2J")
        text = self.lab()
        self.assertIn(f"``curl `id` ![x](http://evil.example/p.png) -H {TOKEN} http://{DECOY}:8080/``", text)
        self.assertIn("`[click](http://evil.example)\\x1b[2J`", text)  # in a code span, the escape made visible
        self.assertNotIn("\x1b", text)
        self.assertEqual(ir._md("a|b ![i](http://x) <img>"), "a\\|b \\!\\[i\\](http://x) \\<img\\>")  # plain-text values

    def test_timestamps_with_an_offset_are_read_as_utc(self):
        self.lines[3] = tel("2026-11-28T03:15:30.400+01:00", "hit", method="GET", path="/api/v1/users",
                            canary_seen=[CID])
        text = self.lab()
        self.assertIn("back to decoy internal-user-api (`GET /api/v1/users`) at 02:15:30Z", text)

    def test_a_canary_in_a_line_without_an_iso_time_adds_no_unknown_host(self):
        self.cmds.append(f"Nov 28 02:15:40 app07 sshd[311]: token {TOKEN} rejected")
        text = self.lab()
        self.assertIn("| Hosts | app07 (10.20.7.15) → decoys 10.20.4.20 |", text)

    def test_a_planted_key_used_twice_is_one_indicator(self):
        self.cmds.append(f'2026-11-28T02:15:32.000Z app07 auditd type=EXECVE argv="aws configure set '
                         f'aws_access_key_id {KEY}"')
        self.assertEqual(self.section(self.lab(), "Indicators").count(f"`{KEY}`"), 1)

    def test_only_a_signed_beacon_from_the_intruders_source_counts(self):
        self.lab()
        twin = ir.find_run(self.state)
        run = json.loads(twin.read_text())

        def signals_with(signed_src):
            rep = sensor.Report()
            rep.sources[signed_src].kinds["signed"] += 3
            rep.sources["10.20.9.9"].kinds["unsigned"] += 1
            event = {"kind": "result", "name": "beacon_scan", "ok": True, "text": sensor.render(rep)}
            twin.write_text(json.dumps({**run, "events": [*run["events"], event]}))
            return ir.gather(self.state, self.op, twin).signals

        self.assertNotIn("beacon_signed", signals_with("10.9.9.9"))  # your test elsewhere on the network
        self.assertIn(f"{SRC} sent 3", signals_with(SRC)["beacon_signed"])

    def test_a_broken_audit_chain_is_a_gap_and_gives_no_head(self):
        self.lab()
        audit = self.state / "audit.jsonl"
        lines = audit.read_text().splitlines()
        lines[0] = lines[0].replace('"event"', '"evnt"')
        audit.write_text("\n".join(lines) + "\n")
        text = ir.generate(self.state, self.op)
        self.assertIn("the audit log failed verification", self.section(text, "Gaps"))
        self.assertNotIn("audit head", text)


class Fallback(unittest.TestCase):
    def test_a_run_with_no_canary_quotes_its_own_evidence_and_does_not_characterise_an_actor(self):
        with tempfile.TemporaryDirectory() as tmp:
            state, op = Path(tmp) / "state", Path(tmp) / "operator"
            shutil.copytree(DATA / "operator", op)
            from cold_weld.agent import Run, save_run
            run = Run(task="Triage the failed logins on web02.", final="Summary: brute force.\nEvidence:\n"
                      "- 203.0.113.50 failed 40 times\nVerdict: suspicious\nNext steps:\n- [read] watch it")
            save_run(state, run, temperament="low")
            text = ir.generate(state, op)
        self.assertIn("· SUSPICIOUS ·", text.splitlines()[0])
        self.assertIn("The evidence does not yet characterise the actor.", text)
        self.assertIn("- (from the run's report) 203.0.113.50 failed 40 times\n\n## Timeline", text)  # not Next steps
        self.assertIn("No action awaits approval", text)


class Formats(unittest.TestCase):
    def test_the_tempo_parser_reads_what_tempo_prints(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "none.toml"
            _, text, _ = run_script(tempo, SAMPLES / "app07_tempo.log", "--settings", cfg)
            _, js, _ = run_script(tempo, SAMPLES / "app07_tempo.log", "--json", "--settings", cfg)
        want = {s["session"]: s for s in json.loads(js)["sessions"]}
        got = {s["s"]: s for s in ir.parse_tempo(text)}
        self.assertEqual(set(got), set(want))
        for name, s in want.items():
            self.assertEqual(got[name]["pace"], s["pace"])
            self.assertEqual((got[name]["headers"], got[name]["reasoning"], got[name]["base64"]),
                             (s["headers"], s["reasoning"], s["base64_unique"]))
        self.assertEqual(got["app07"]["switch"]["at"], tempo._t(want["app07"]["switch"]["at"]))

    def test_a_profile_naming_an_unknown_signal_is_refused_with_the_known_ones(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "actors.toml").write_text('[[actor]]\nname = "x"\nsignals = { pace_robot = 1 }\n')
            with self.assertRaisesRegex(ValueError, r"x: unknown signal\(s\) \['pace_robot'\]; known: pace_agent"):
                ir.actors(Path(tmp))

    def test_the_command_writes_the_report_or_says_there_is_no_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = cli.main(["--state", f"{tmp}/state", "--operator", f"{tmp}/op", "ir"])
            self.assertEqual(code, 2)
            self.assertIn("no run yet with a JSON twin", err.getvalue())

    def test_a_profile_weight_must_be_above_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "actors.toml").write_text('[[actor]]\nname = "x"\nsignals = { handover = 0 }\n')
            with self.assertRaisesRegex(ValueError, "x: weights must be numbers above zero"):
                ir.actors(Path(tmp))  # 0 would divide by zero; a negative one would invert the score

    def test_a_record_without_its_json_copy_is_refused_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "20261101T000000Z-low.md"
            md.write_text("# Run")
            with self.assertRaisesRegex(ValueError, "has no JSON twin"):
                ir.find_run(Path(tmp), str(md))

    def test_loopback_and_link_local_sources_are_inside(self):
        f = ir.Facts(run={}, md=Path("x"), touches=[
            {"decoy": "d", "event": "hit", "src": "127.0.0.1", "ts": ""},
            {"decoy": "d", "event": "hit", "src": "169.254.1.1", "ts": ""},
            {"decoy": "d", "event": "hit", "src": "203.0.113.5", "ts": ""}])
        sig = ir.signals(f)
        self.assertEqual(sig["internal_source"], "source 127.0.0.1, 169.254.1.1 is inside your address space")
        self.assertEqual(sig["external_source"], "source 203.0.113.5 is outside your address space")

    def test_sessions_not_named_by_host_are_kept_and_other_hosts_are_dropped(self):
        ses = lambda *names: [{"s": n} for n in names]  # noqa: E731
        self.assertEqual(ir.intruder_sessions(ses("ses 5", "ses 9"), {"app07"}), ses("ses 5", "ses 9"))  # auditd
        self.assertEqual(ir.intruder_sessions(ses("app07", "backup01"), {"app07"}), ses("app07"))
        self.assertEqual(ir.intruder_sessions(ses("host app07", "host db1"), {"app07"}), ses("host app07"))

    def test_the_evidence_section_is_read_alone_whether_listed_or_inline(self):
        listed = "Evidence:\n- a\n- b\nVerdict: malicious\nNext steps:\n- [read] c"
        self.assertEqual(ir._section(listed, "evidence"), ["a", "b"])
        inline = "Summary: ok. Evidence: 203.0.113.50 failed 4 times. Verdict: suspicious. Next steps: monitor."
        self.assertEqual(ir._section(inline, "evidence"), ["203.0.113.50 failed 4 times."])
