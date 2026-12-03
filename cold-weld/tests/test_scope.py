import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cold_weld import beacon, cli, harness, plugins, scope
from cold_weld.agent import run_task
from cold_weld.mcp import McpTool
from cold_weld.tools import Registry
from test_core import Fake

DATA = Path(cli.DATA)
KEY_HEX = "cd" * 16
KEY = bytes.fromhex(KEY_HEX)


def scope_toml(enforce="both", beacon_mode="required", targets=('"203.0.113.0/24"', '"198.51.100.7"', '"*.example.test"'),
               applies='"probe"', engagement="IR-2026-117"):
    return (f'engagement = "{engagement}"\ntargets = [{", ".join(targets)}]\nenforce = "{enforce}"\n'
            f'beacon = "{beacon_mode}"\napplies_to = [{applies}]\n')


class Base(unittest.TestCase):
    """A temporary operator folder, a beacon key, and a ping that records what it was asked to send."""

    outcome = {"sent": True, "replied": True, "rtt_ms": 1.0, "via": "fake", "error": ""}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.op = self.tmp / "operator"
        shutil.copytree(DATA / "operator", self.op)
        os.environ[beacon.KEY_ENV] = KEY_HEX
        self.addCleanup(os.environ.pop, beacon.KEY_ENV, None)
        self.pings: list = []
        patcher = mock.patch("cold_weld.beacon.ping", side_effect=self._ping)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.audit = self.tmp / "audit.jsonl"

    def _ping(self, ip, payload, timeout=2.0):
        self.pings.append((ip, payload))
        return dict(self.outcome)

    def scope_file(self, **kw) -> Path:
        path = self.tmp / "scope.toml"
        path.write_text(scope_toml(**kw))
        return path

    def reg(self, level="high", **scope_kw):
        reg = Registry.load(self.op, level=level, reason="IR-2026-117", audit=self.audit,
                            scope_file=self.scope_file(**scope_kw))
        self.addCleanup(reg.close)
        return reg

    def add_tool(self, text):
        (self.op / "tools.toml").write_text((self.op / "tools.toml").read_text() + "\n" + text)

    def rows(self, event=None):
        rows = [json.loads(x) for x in self.audit.read_text().splitlines()]
        return [r for r in rows if event is None or r["event"] == event]


class ScopeFileTests(Base):
    def load(self, text):
        path = self.tmp / "s.toml"
        path.write_text(text)
        return scope.load(path)

    def test_the_shipped_example_loads(self):
        sc = scope.load(self.op / "scope.toml")
        self.assertEqual((sc.engagement, sc.enforce, sc.beacon, sc.applies_to), ("EXAMPLE-ENGAGEMENT", "both", "required", ("probe",)))
        self.assertIsNone(scope.load(self.tmp / "missing.toml"))

    def test_mistakes_are_reported_in_plain_words(self):
        good = scope_toml()
        bad = {
            "`engagement` is required": good.replace('engagement = "IR-2026-117"', ""),
            "non-empty list": good.replace('"203.0.113.0/24", "198.51.100.7", "*.example.test"', ""),
            "enforce must be": good.replace('enforce = "both"', 'enforce = "mostly"'),
            "beacon must be": good.replace('beacon = "required"', 'beacon = "maybe"'),
            "applies_to may only": good.replace('"probe"', '"read"'),
            "unknown setting": good + "mystery = 1\n",
            "not a usable wildcard": good.replace('"*.example.test"', '"*.com"'),
            "not an IP address": good.replace('"198.51.100.7"', '"not a host!"'),
        }
        for word, text in bad.items():
            with self.assertRaisesRegex(ValueError, word, msg=text):
                self.load(text)

    def test_what_is_covered(self):
        sc = self.load(scope_toml())
        yes = ["203.0.113.50", "198.51.100.7", "web.example.test", "A.B.example.TEST", "web.example.test.",
               "web.example.test:8443", "https://web.example.test/login", "203.0.113.0/25", "203.0.113.0/24"]
        no = ["203.0.114.1", "198.51.100.8", "example.test", "web.example.test.evil.com", "evilexample.test",
              "203.0.113.0/23", "10.0.0.0/8", "203.0.113.50 198.51.100.7", "203.0.113.50,198.51.100.7", "", "  ",
              "http://evil.test/?h=web.example.test", "::1", "not a host"]
        for value in yes:
            self.assertTrue(sc.covers(value), value)
        for value in no:
            self.assertFalse(sc.covers(value), value)

    def test_only_explicit_hosts_are_listed_for_the_ping_check(self):
        sc = self.load(scope_toml(targets=('"203.0.113.0/24"', '"198.51.100.7"', '"web.example.test"', '"*.example.test"')))
        self.assertEqual(sorted(sc.hosts()), ["198.51.100.7", "web.example.test"])  # ranges and wildcards are never swept

    def test_prompt_names_the_engagement_and_targets(self):
        text = self.load(scope_toml()).prompt()
        self.assertIn("IR-2026-117", text)
        self.assertIn("*.example.test", text)


class EnforcementTests(Base):
    def test_code_mode_refuses_what_is_out_of_scope_and_runs_what_is_in(self):
        reg = self.reg(enforce="code")
        out, ok = reg.run("block_ip", {"ip": "192.0.2.9"})
        self.assertFalse(ok)
        self.assertIn("outside the engagement scope", out)
        self.assertEqual(self.pings, [])  # a refused call announces nothing
        self.assertNotIn("WOULD BLOCK", out)
        self.assertIn("WOULD BLOCK 203.0.113.50", reg.run("block_ip", {"ip": "203.0.113.50"})[0])
        self.assertEqual([r["decision"] for r in self.rows("call")], ["denied_by_scope", "ran"])

    def test_prompt_mode_tells_the_model_and_refuses_nothing(self):
        reg = self.reg(enforce="prompt")
        self.assertIn("WOULD BLOCK 192.0.2.9", reg.run("block_ip", {"ip": "192.0.2.9"})[0])
        self.assertIn("Engagement scope", reg.stance())
        self.assertIn("203.0.113.0/24", reg.stance())

    def test_code_mode_keeps_the_scope_out_of_the_prompt_and_both_does_each(self):
        self.assertNotIn("Engagement scope", self.reg(enforce="code").stance())
        both = self.reg(enforce="both")
        self.assertIn("Engagement scope", both.stance())
        self.assertFalse(both.run("block_ip", {"ip": "192.0.2.9"})[1])

    def test_the_scope_reaches_the_system_prompt_after_the_guardrails(self):
        reg = self.reg(enforce="both")
        m = Fake("done")
        run_task("t", m, reg, harness.load(DATA / "harness"))
        system = m.seen[0][0]["content"]
        self.assertLess(system.index("# Guardrails"), system.index("Engagement scope"))

    def test_a_tool_that_cannot_name_its_target_is_an_error_not_a_loophole(self):
        self.add_tool('[[tool]]\nname = "wipe"\nrisk = "probe"\ncommand = ["echo", "x"]')
        with self.assertRaisesRegex(ValueError, "declares no `targets`"):
            self.reg(enforce="code")
        self.reg(enforce="prompt")  # held by prompt: nothing to enforce, so nothing to name
        self.reg(level="low", enforce="code")  # not offered at low, so not in the way

    def test_applies_to_can_cover_change_tools_too(self):
        self.add_tool('[[tool]]\nname = "chg"\nrisk = "change"\ncommand = ["echo", "pushed"]')
        with self.assertRaisesRegex(ValueError, "'chg' is a change tool"):
            self.reg(enforce="code", applies='"probe", "change"')
        self.tmp.joinpath("tools_fixed").write_text("")
        text = (self.op / "tools.toml").read_text().replace('command = ["echo", "pushed"]', 'targets = []\ncommand = ["echo", "pushed"]')
        (self.op / "tools.toml").write_text(text)
        self.assertEqual(self.reg(enforce="code", applies='"probe", "change"').run("chg", {})[0], "pushed")

    def test_dry_runs_check_the_scope_but_touch_nothing(self):
        dry = self.reg().dry()
        self.assertIn("outside the engagement scope", dry.run("block_ip", {"ip": "192.0.2.9"})[0])
        self.assertIn("dry run", dry.run("block_ip", {"ip": "203.0.113.50"})[0])
        self.assertEqual(self.pings, [])

    def test_mcp_and_plugin_tools_declare_targets_the_same_way(self):
        tool = McpTool("p__scan", "scan", "d", {"properties": {"host": {"type": "string"}}}, "probe", "p", None, {}, ["host"])
        self.assertEqual(tool.target_values({"host": "a.example.test", "x": 1}), ["a.example.test"])
        self.assertEqual(tool.target_values({"x": 1}), [])
        allow = plugins._allowlist("w", {"scan": {"risk": "probe", "targets": ["host"]}, "list": "read"})
        self.assertEqual((allow["scan"]["targets"], allow["list"]["targets"]), (["host"], None))
        with self.assertRaisesRegex(ValueError, "list of argument names"):
            plugins._allowlist("w", {"scan": {"risk": "probe", "targets": "host"}})


class BeaconProtocolTests(unittest.TestCase):
    NOW = 1_800_000_000.0

    def test_the_marker_is_sixteen_bytes_with_a_known_layout(self):
        m = beacon.marker(KEY, "IR-1", "203.0.113.50", now=self.NOW)
        self.assertEqual(len(m), 16)
        self.assertEqual((m[:2], m[2], m[3:6]), (b"CW", 1, beacon.tag_of("IR-1")))
        self.assertEqual(int.from_bytes(m[6:10], "big"), int(self.NOW // 60))

    def test_a_genuine_marker_verifies_and_every_kind_of_forgery_does_not(self):
        m = beacon.marker(KEY, "IR-1", "203.0.113.50", now=self.NOW)
        ok, why = beacon.check(KEY, m + bytes(16), "203.0.113.50", "IR-1", now=self.NOW + 120)
        self.assertTrue(ok, why)
        self.assertIn("2 minute", why)
        cases = {
            "wrong key": (beacon.check(bytes(16), m, "203.0.113.50", now=self.NOW), "signature"),
            "replayed to another host": (beacon.check(KEY, m, "203.0.113.51", now=self.NOW), "destination"),
            "another engagement": (beacon.check(KEY, m, "203.0.113.50", "IR-2", now=self.NOW), "engagement tag"),
            "too old": (beacon.check(KEY, m, "203.0.113.50", now=self.NOW + 86400 * 3), "old"),
            "from the future": (beacon.check(KEY, m, "203.0.113.50", now=self.NOW - 3600), "old"),
            "tampered minute": (beacon.check(KEY, m[:9] + bytes([m[9] ^ 1]) + m[10:], "203.0.113.50", now=self.NOW), "signature"),
            "tampered tag": (beacon.check(KEY, m[:3] + bytes([m[3] ^ 1]) + m[4:], "203.0.113.50", now=self.NOW), "signature"),
            "not ours": (beacon.check(KEY, b"abcdefghijklmnopqrstuvwxyz", "203.0.113.50"), "CW prefix"),
            "too short": (beacon.check(KEY, b"CW", "203.0.113.50"), "CW prefix"),
        }
        for label, ((valid, text), word) in cases.items():
            self.assertFalse(valid, label)
            self.assertIn(word, text, label)

    def test_the_window_is_adjustable(self):
        m = beacon.marker(KEY, "IR-1", "203.0.113.50", now=self.NOW)
        self.assertFalse(beacon.check(KEY, m, "203.0.113.50", now=self.NOW + 3600, window_min=30)[0])
        self.assertTrue(beacon.check(KEY, m, "203.0.113.50", now=self.NOW + 3600, window_min=90)[0])

    def test_keys_must_be_present_and_long_enough(self):
        with mock.patch.dict(os.environ, {beacon.KEY_ENV: "abcd"}), self.assertRaisesRegex(beacon.BeaconError, "16 bytes"):
            beacon.key_from_env()
        with mock.patch.dict(os.environ, {beacon.KEY_ENV: "not hex"}), self.assertRaises(beacon.BeaconError):
            beacon.key_from_env()
        self.assertEqual(len(bytes.fromhex(beacon.keygen())), 32)


class BeaconFlowTests(Base):
    def setUp(self):
        super().setUp()
        self.add_tool('[[tool]]\nname = "scan"\nrisk = "probe"\ntargets = ["host"]\ncommand = ["echo", "scanned {host}"]\n'
                      '[tool.args]\nhost = { type = "string", pattern = "[0-9a-z./:-]+" }')

    def test_the_first_probe_announces_itself_with_a_marker_only_that_host_can_validate(self):
        reg = self.reg()
        self.assertIn("WOULD BLOCK", reg.run("block_ip", {"ip": "203.0.113.50"})[0])
        self.assertEqual(len(self.pings), 1)
        ip, payload = self.pings[0]
        self.assertEqual(ip, "203.0.113.50")
        self.assertTrue(beacon.check(KEY, payload, "203.0.113.50", "IR-2026-117")[0])
        self.assertFalse(beacon.check(KEY, payload, "203.0.113.51")[0])
        row = self.rows("beacon")[0]
        self.assertEqual((row["target"], row["ip"], row["engagement"], row["sent"], row["dry_run"]),
                         ("203.0.113.50", "203.0.113.50", "IR-2026-117", True, False))
        self.assertEqual(bytes.fromhex(row["marker"]), payload[:16])  # the audit log carries what the sensor should see

    def test_one_announcement_per_address_until_it_is_ten_minutes_old(self):
        reg = self.reg()
        reg.run("block_ip", {"ip": "203.0.113.50"})
        reg.run("block_ip", {"ip": "203.0.113.50"})
        reg.run("scan", {"host": "203.0.113.50"})
        self.assertEqual(len(self.pings), 1)
        reg.run("block_ip", {"ip": "203.0.113.60"})
        self.assertEqual(len(self.pings), 2)
        reg._beaconed["203.0.113.50"] -= 700
        reg.run("block_ip", {"ip": "203.0.113.50"})
        self.assertEqual(len(self.pings), 3)

    def test_a_name_is_resolved_and_every_address_is_announced(self):
        reg = self.reg()
        with mock.patch("cold_weld.beacon.resolve", return_value=["203.0.113.10", "203.0.113.11"]):
            self.assertIn("scanned web.example.test", reg.run("scan", {"host": "web.example.test"})[0])
        self.assertEqual([p[0] for p in self.pings], ["203.0.113.10", "203.0.113.11"])
        self.assertTrue(all(beacon.check(KEY, pl, ip)[0] for ip, pl in self.pings))  # each bound to its own address

    def test_required_means_no_announcement_no_probe(self):
        self.outcome = {"sent": False, "replied": False, "rtt_ms": None, "via": "", "error": "cannot send ICMP: no permission"}
        reg = self.reg()
        out, ok = reg.run("block_ip", {"ip": "203.0.113.50"})
        self.assertFalse(ok)
        self.assertIn("could not announce", out)
        self.assertIn("no permission", out)
        self.assertNotIn("WOULD BLOCK", out)
        self.assertEqual(self.rows("call")[-1]["decision"], "denied_no_beacon")
        with mock.patch("cold_weld.beacon.resolve", side_effect=beacon.BeaconError("cannot resolve web.example.test")):
            self.assertFalse(self.reg().run("scan", {"host": "web.example.test"})[1])

    def test_a_probe_that_ran_is_never_denied_again_for_the_same_reason_after_a_success(self):
        reg = self.reg()
        self.assertTrue(reg.run("block_ip", {"ip": "203.0.113.50"})[1])
        self.outcome = {"sent": False, "replied": False, "rtt_ms": None, "via": "", "error": "boom"}
        self.assertTrue(reg.run("block_ip", {"ip": "203.0.113.50"})[1])  # already announced within ten minutes

    def test_best_effort_proceeds_and_logs_the_failure(self):
        self.outcome = {"sent": False, "replied": False, "rtt_ms": None, "via": "", "error": "no permission"}
        reg = self.reg(beacon_mode="best_effort")
        self.assertIn("WOULD BLOCK", reg.run("block_ip", {"ip": "203.0.113.50"})[0])
        self.assertEqual((self.rows("beacon")[0]["sent"], self.rows("beacon")[0]["error"]), (False, "no permission"))

    def test_off_sends_nothing_and_needs_no_key(self):
        os.environ.pop(beacon.KEY_ENV)
        reg = self.reg(beacon_mode="off")
        self.assertIn("WOULD BLOCK", reg.run("block_ip", {"ip": "203.0.113.50"})[0])
        self.assertEqual(self.pings, [])

    def test_a_range_is_matched_by_the_scope_but_cannot_be_announced(self):
        reg = self.reg()
        out, ok = reg.run("scan", {"host": "203.0.113.0/25"})
        self.assertFalse(ok)
        self.assertIn("range cannot be announced", out)
        self.assertIn("scanned 203.0.113.0/25", self.reg(beacon_mode="best_effort").run("scan", {"host": "203.0.113.0/25"})[0])
        self.assertFalse(self.reg().run("scan", {"host": "10.0.0.0/8"})[1])  # outside the scope entirely

    def test_a_missing_key_is_caught_at_load_when_it_would_matter(self):
        os.environ.pop(beacon.KEY_ENV)
        with self.assertRaisesRegex(ValueError, "requires a beacon: set COLD_WELD_BEACON_KEY"):
            self.reg()
        self.reg(level="low")  # no probe tools at low, so no beacon is ever needed
        self.reg(level="medium")

    def test_reads_and_changes_are_never_announced(self):
        reg = self.reg()
        reg.run("search_logs", {"pattern": "Failed", "file": "auth.log"})
        reg.run("write_rule", {"name": "x.xml"})
        self.assertEqual(self.pings, [])


class CaseTests(Base):
    def test_case_facts_are_loaded_as_trusted_operator_text(self):
        reg = Registry.load(self.op, case="EXAMPLE-ENGAGEMENT", audit=self.audit)
        self.assertIn("Case facts (supplied by the operator; trusted)", reg.stance())
        self.assertIn("deploy host", reg.stance())
        m = Fake("done")
        run_task("t", m, reg, harness.load(DATA / "harness"))
        self.assertIn("deploy host", m.seen[0][0]["content"])
        self.assertEqual(self.rows("run_start")[0]["case"], "EXAMPLE-ENGAGEMENT")

    def test_a_missing_or_malicious_case_name_is_refused(self):
        for name in ("nope", "../scope", "a/b", ".hidden"):
            with self.assertRaisesRegex(ValueError, "no case file", msg=name):
                Registry.load(self.op, case=name)

    def test_a_long_case_is_cut_visibly_and_the_operator_is_told(self):
        (self.op / "cases").joinpath("big.md").write_text("fact\n" * 3000)
        reg = Registry.load(self.op, case="big")
        self.assertIn("chars omitted", reg.case_text)
        self.assertTrue(any("longer than 6000" in w for w in reg.warnings))

    def test_guardrails_tell_the_model_what_to_trust(self):
        text = (DATA / "harness" / "guardrails.md").read_text()
        self.assertIn("Case facts supplied by the operator are trusted", text)
        self.assertIn("never proof that a host is trusted", text)


def _icmp_available() -> bool:
    return bool(beacon.ping("127.0.0.1", b"CW\x01").get("replied"))


class RealIcmpTests(unittest.TestCase):
    @unittest.skipUnless(_icmp_available(), "this machine does not allow sending ICMP")
    def test_a_real_marker_goes_out_and_comes_back_intact(self):
        m = beacon.marker(KEY, "IR-1", "127.0.0.1")
        out = beacon.ping("127.0.0.1", m)
        self.assertEqual((out["sent"], out["replied"], out["error"]), (True, True, ""))
        self.assertIn(out["via"], ("dgram", "raw"))
        self.assertLess(out["rtt_ms"], 1000)

    def test_ping_reports_why_it_could_not_send_instead_of_raising(self):
        with mock.patch("socket.socket", side_effect=PermissionError("denied")):
            out = beacon.ping("127.0.0.1", b"CW")
        self.assertFalse(out["sent"])
        self.assertIn("cannot send ICMP", out["error"])


class BeaconCliTests(Base):
    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--operator", str(self.op), "--state", str(self.tmp / "state"), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_keygen_prints_a_key_you_can_use(self):
        code, out, _ = self.cli("beacon", "keygen")
        self.assertEqual((code, len(out.strip())), (0, 64))
        bytes.fromhex(out.strip())

    def test_verify_accepts_a_genuine_marker_and_rejects_the_rest(self):
        payload = (beacon.marker(KEY, "IR-1", "203.0.113.50") + bytes(16)).hex()
        code, out, _ = self.cli("beacon", "verify", payload, "--dest", "203.0.113.50", "--engagement", "IR-1")
        self.assertEqual(code, 0)
        self.assertIn("VALID", out)
        spaced = " ".join(payload[i:i + 2] for i in range(0, len(payload), 2))
        self.assertEqual(self.cli("beacon", "verify", spaced, "--dest", "203.0.113.50")[0], 0)  # as pasted from tcpdump -X
        code, out, _ = self.cli("beacon", "verify", payload, "--dest", "203.0.113.99")
        self.assertEqual(code, 1)
        self.assertIn("INVALID", out)
        self.assertEqual(self.cli("beacon", "verify", "zz", "--dest", "203.0.113.50")[0], 2)

    def test_send_pings_each_explicit_host_and_reports_reachability(self):
        code, out, _ = self.cli("beacon", "send")
        self.assertEqual(code, 0)
        self.assertIn("EXAMPLE-ENGAGEMENT", out)
        self.assertIn("198.51.100.7", out)
        self.assertIn("reply 1.0 ms", out)
        self.assertEqual([p[0] for p in self.pings], ["198.51.100.7"])  # the /24 and the wildcard are not swept
        self.outcome = {"sent": False, "replied": False, "rtt_ms": None, "via": "", "error": "no permission"}
        code, out, _ = self.cli("beacon", "send")
        self.assertEqual(code, 1)
        self.assertIn("NOT SENT: no permission", out)

    def test_send_needs_something_to_ping(self):
        only_ranges = self.scope_file(targets=('"203.0.113.0/24"', '"*.example.test"'))
        code, _, err = self.cli("beacon", "send", "--scope", str(only_ranges))
        self.assertEqual(code, 2)
        self.assertIn("no explicit hosts", err)
        (self.op / "scope.toml").unlink()
        self.assertEqual(self.cli("beacon", "send")[0], 2)

    def test_scope_and_case_flags_reach_the_run(self):
        code, out, _ = self.cli("tools")
        self.assertEqual(code, 0)
        self.assertIn("scope: engagement EXAMPLE-ENGAGEMENT, enforced by both, beacon required", out)
        code, _, err = self.cli("run", "t", "--scope", str(self.tmp / "missing.toml"))
        self.assertEqual(code, 2)
        self.assertIn("scope file not found", err)
        code, _, err = self.cli("run", "t", "--case", "nope")
        self.assertEqual(code, 2)
        self.assertIn("no case file", err)


if __name__ == "__main__":
    unittest.main()
