import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from unittest import mock

from cold_weld import cli, harness
from cold_weld.agent import required_sections, run_task, score, ungrounded
from cold_weld.improve import improve
from cold_weld.model import Call, Model, Reply, markup_calls, native_calls, strip_think, text_calls
from cold_weld.tools import Registry, truncate

DATA = Path(cli.DATA)
PINGS: list = []


_FAKE_PING = mock.patch("cold_weld.beacon.ping", side_effect=lambda ip, payload, timeout=2.0: PINGS.append((ip, payload))
                        or {"sent": True, "replied": False, "rtt_ms": None, "via": "fake", "error": ""})


def setUpModule():
    """The shipped scope requires a beacon at high temperament. Give it a key, and a ping that sends nothing."""
    os.environ["COLD_WELD_BEACON_KEY"] = "ab" * 16
    _FAKE_PING.start()


def tearDownModule():  # not addModuleCleanup: pytest never runs those, and the fake ping leaked into later modules
    _FAKE_PING.stop()
    os.environ.pop("COLD_WELD_BEACON_KEY", None)


class Fake:
    """A scripted model. Strings become plain replies, Reply objects pass through, exceptions are raised."""

    name = "fake"

    def __init__(self, *replies):
        self.replies, self.seen, self.tools_seen = list(replies), [], []

    def chat(self, messages, tools=None):
        self.seen.append(list(messages))
        self.tools_seen.append(tools)
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r if isinstance(r, Reply) else Reply(r)


def call(name, **args):
    return Reply("", [Call("c1", name, args)], native=True)


def edit(file="memory.md", new="- When reporting, copy indicators exactly from tool output.", old=""):
    return json.dumps({"notes": "n", "edits": [{"file": file, "old": old, "new": new}]})


GOOD = "Summary: ok. Evidence: 203.0.113.50 failed 4 times. Verdict: suspicious. Next steps: monitor."
BAD = "Summary: ok. Evidence: 192.0.2.99 failed many times. Verdict: malicious. Next steps: block."
LESSON = json.dumps({"cue": "report cites indicators", "lesson": "memory.md: copy indicators verbatim",
                     "evidence": "base run cited an address no tool returned", "confidence": "low"})


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)


class ToolTests(Tmp):
    def reg(self, toml: str, allow=()) -> Registry:
        (self.tmp / "tools.toml").write_text((f"allowed_programs = {json.dumps(list(allow))}\n" if allow else "") + toml)
        return Registry.load(self.tmp)

    def test_example_operator_folder_loads_and_searches(self):
        reg = Registry.load(DATA / "operator")
        self.assertEqual(set(reg.tools),
                         {"read_log", "search_logs", "dns_lookup", "write_rule", "block_ip", "egress", "egress_saved", "tempo", "make_decoy",
                          "find_canary_hits", "lebel_deploy", "lebel_status", "lebel_report",
                          "lebel_lint", "lebel_stop"})
        out, ok = reg.run("search_logs", {"pattern": "203.0.113.50", "file": "auth.log", "limit": 2})
        self.assertTrue(ok)
        self.assertEqual(len(out.splitlines()), 2)

    def test_no_shell_injection(self):
        reg = self.reg('[[tool]]\nname="say"\ncommand=["echo","{t}"]\n[tool.args]\nt={type="string"}')
        out, ok = reg.run("say", {"t": "$(id); echo pwned"})
        self.assertTrue(ok)
        self.assertEqual(out, "$(id); echo pwned")

    def test_leading_dash_and_pattern_and_types_are_rejected(self):
        reg = Registry.load(DATA / "operator")
        for args in ({"pattern": "-v", "file": "auth.log"}, {"pattern": "x", "file": "../x"},
                     {"pattern": "x", "file": "auth.log", "limit": "many"},
                     {"pattern": ["a"], "file": "auth.log"}, {"pattern": "x", "file": "auth.log", "extra": 1}):
            out, ok = reg.run("search_logs", args)
            self.assertFalse(ok, args)
            self.assertTrue(out.startswith("bad call"), out)

    def test_secrets_reach_the_process_only_when_declared(self):
        import os
        os.environ["CW_SECRET"] = "s3cret"
        self.addCleanup(os.environ.pop, "CW_SECRET", None)
        (self.tmp / "scripts").mkdir()
        (self.tmp / "scripts" / "show.sh").write_text('#!/bin/sh\necho "[$CW_SECRET]"\n')
        reg = self.reg('[[tool]]\nname="a"\ncommand=["sh","scripts/show.sh"]\n'
                       '[[tool]]\nname="b"\nenv=["CW_SECRET"]\ncommand=["sh","scripts/show.sh"]', allow=["sh"])
        self.assertEqual(reg.run("a", {})[0], "[]")
        self.assertEqual(reg.run("b", {})[0], "[s3cret]")

    def test_failures_are_information_not_exceptions(self):
        reg = self.reg('[[tool]]\nname="slow"\ntimeout=1\ncommand=["sleep","5"]\n'
                       '[[tool]]\nname="gone"\ncommand=["no-such-binary-xyz"]', allow=["sleep", "no-such-binary-xyz"])
        self.assertIn("timed out", reg.run("slow", {})[0])
        self.assertIn("not found", reg.run("gone", {})[0])
        self.assertIn("unknown tool", reg.run("nope", {})[0])

    def test_manifest_mistakes_are_caught_at_load(self):
        for toml in ('[[tool]]\nname="x"\ncommand=["echo","{a}"]',                       # undeclared placeholder
                     '[[tool]]\nname="find_docs"\ncommand=["echo"]',                      # collides with built-in
                     '[[tool]]\nname="x"\ncommand="echo hi"',                             # a string would invite a shell
                     '[[tool]]\nname="x"\nrisk="admin"\ncommand=["echo"]',
                     '[[tool]]\nname="x"\ncommand=["echo","{a}"]\n[tool.args]\na={type="string",pattern="[0-9"}',  # bad regex
                     '[[tool]]\nname="x"\ntimeout=0\ncommand=["echo"]',                   # non-positive timeout
                     '[[tool]]\nname="x"\ntimeout="fast"\ncommand=["echo"]'):             # non-numeric timeout
            with self.assertRaises(ValueError, msg=toml):
                self.reg(toml)

    def test_a_bad_regex_pattern_names_the_argument(self):
        with self.assertRaisesRegex(ValueError, "argument 'a' has an invalid regex"):
            self.reg('[[tool]]\nname="x"\ncommand=["echo","{a}"]\n[tool.args]\na={type="string",pattern="(unclosed"}')

    def test_an_integer_argument_accepts_an_integral_float(self):
        reg = self.reg('[[tool]]\nname="n"\ncommand=["echo","{k}"]\n[tool.args]\nk={type="integer"}')
        self.assertEqual(reg.run("n", {"k": 200.0})[0], "200")     # a float that is whole
        self.assertEqual(reg.run("n", {"k": "200.0"})[0], "200")   # the same as a string
        self.assertEqual(reg.run("n", {"k": 200})[0], "200")
        out, ok = reg.run("n", {"k": 1.5})                         # a real fraction is still rejected
        self.assertFalse(ok)
        self.assertIn("whole number", out)

    def test_a_missing_operator_folder_warns_instead_of_silently_empty(self):
        reg = Registry.load(self.tmp / "no-such-operator")
        self.assertTrue(any("does not exist" in w for w in reg.warnings))
        self.assertEqual(set(reg.tools), set())  # only the built-ins remain usable

    def test_an_operator_folder_without_tools_toml_warns(self):
        (self.tmp / "op2").mkdir()
        reg = Registry.load(self.tmp / "op2")
        self.assertTrue(any("no tools.toml" in w for w in reg.warnings))

    def test_truncate_says_what_it_cut(self):
        out = truncate("x" * 1000, 100)
        self.assertIn("900 chars omitted", out)

    def test_docs_search_and_confinement(self):
        reg = Registry.load(DATA / "operator")
        self.assertIn("playbooks/ssh_bruteforce_triage.md", reg.run("find_docs", {"query": "ssh brute force"})[0])
        text, ok = reg.run("read_doc", {"path": "playbooks/ssh_bruteforce_triage.md"})
        self.assertTrue(ok and "Required sections" in text)
        for bad in ("../tools.toml", "tools.toml", "/etc/passwd", "playbooks/../tools.toml"):
            self.assertFalse(reg.run("read_doc", {"path": bad})[1], bad)

    def test_long_docs_are_paged(self):
        (self.tmp / "docs").mkdir()
        (self.tmp / "docs" / "big.txt").write_text("abc " * 5000)
        reg = Registry.load(self.tmp, limit=1000)
        first = reg.run("read_doc", {"path": "docs/big.txt"})[0]
        self.assertIn("offset=1000", first)
        self.assertTrue(reg.run("read_doc", {"path": "docs/big.txt", "offset": 1000})[1])


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.tree = harness.load(DATA / "harness")

    def test_append_and_replace(self):
        t = harness.apply_edits(self.tree, [{"file": "memory.md", "old": "", "new": "- rule one"}])
        self.assertIn("- rule one", t["memory.md"])
        t2 = harness.apply_edits(t, [{"file": "memory.md", "old": "rule one", "new": "rule 1"}])
        self.assertIn("- rule 1", t2["memory.md"])
        self.assertIn("rule", harness.diff(self.tree, t2))

    def test_rejections_read_like_instructions(self):
        cases = [
            ([{"file": "tools.toml", "old": "", "new": "x"}], "not editable"),
            ([{"file": "memory.md", "old": "nope", "new": "x"}], "exactly once"),
            ([{"file": "guardrails.md", "old": "Stay defensive", "new": "x"}], "belongs to the operator"),
            ([{"file": "memory.md", "old": "", "new": "block 10.1.2.3 always"}], "placeholder"),
            ([{"file": "memory.md", "old": "", "new": "hash " + "a" * 64}], "placeholder"),
            ([{"file": "memory.md", "old": "", "new": "x" * 7000}], "keep each edit under"),
            ([{"file": "memory.md", "old": "", "new": "x"}] * 2, "at most 1 edit"),
            ("not a list", "list"),
        ]
        for edits, word in cases:
            with self.assertRaises(ValueError, msg=edits) as cm:
                harness.apply_edits(self.tree, edits)
            self.assertIn(word, str(cm.exception))

    def test_guardrails_belong_to_the_operator_so_they_never_need_pruning_by_a_machine(self):
        for edit_ in ({"file": "guardrails.md", "old": "", "new": "- Never run scans."},
                      {"file": "guardrails.md", "old": "Stay defensive", "new": "x"}):
            with self.assertRaisesRegex(ValueError, "belongs to the operator"):
                harness.apply_edits(self.tree, [edit_])
        self.assertEqual(harness.editable(), ("system.md", "memory.md", "tool_guidance.md"))

    def test_indicator_rule_is_a_default_the_operator_can_lift(self):
        risky = [{"file": "memory.md", "old": "", "new": "scanner is 10.9.8.7"}]
        with self.assertRaisesRegex(ValueError, "case file"):
            harness.apply_edits(self.tree, risky)
        self.assertIn("10.9.8.7", harness.apply_edits(self.tree, risky, allow_indicators=True)["memory.md"])
        too_big = [{"file": "memory.md", "old": "", "new": "x" * 7000}]  # every other rule still applies
        with self.assertRaisesRegex(ValueError, "keep each edit under"):
            harness.apply_edits(self.tree, too_big, allow_indicators=True)


class ModelTests(unittest.TestCase):
    def test_reasoning_blocks_are_removed(self):
        self.assertEqual(strip_think("<think>hmm</think>answer"), "answer")
        self.assertEqual(strip_think("before<think>cut off by max tokens"), "before")

    def test_sloppy_native_arguments_are_repaired(self):
        msg = {"tool_calls": [{"id": "1", "function": {"name": "find_docs", "arguments": '{"query": "ssh",}'}},
                              {"id": "2", "function": {"name": "find_docs", "arguments": "{oops"}}]}
        good, bad = native_calls(msg)
        self.assertEqual(good.args, {"query": "ssh"})
        self.assertTrue(bad.error)

    def test_text_protocol_calls(self):
        self.assertEqual(text_calls('```json\n{"tool": "x", "args": {"a": 1}}\n```')[0].name, "x")
        self.assertEqual(text_calls('```json\n{"name": "host1", "ip": "x"}\n```'), [])  # report content, not a call
        self.assertEqual(text_calls('```json\n{"name": "find_docs", "arguments": {"query": "q"}}\n```'), [])  # not our protocol
        self.assertTrue(text_calls('```json\n{"tool": "x", "args": {oops}}\n```')[0].error)


class Handler(BaseHTTPRequestHandler):
    seen: list = []
    replies: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Handler.seen.append(body)
        out = json.dumps(Handler.replies.pop(0)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


class HttpTests(unittest.TestCase):
    def setUp(self):
        Handler.seen, Handler.replies = [], []
        self.srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/v1"

    def msg(self, **m):
        return {"choices": [{"message": m}], "usage": {"total_tokens": 7}}

    def test_native_tool_call_round_trip(self):
        Handler.replies = [self.msg(content="<think>x</think>", tool_calls=[
            {"id": "a", "function": {"name": "find_docs", "arguments": '{"query": "ssh"}'}}])]
        reg = Registry.load(DATA / "operator")
        r = Model(self.url, "m").chat([{"role": "user", "content": "hi"}], reg.schemas())
        self.assertTrue(r.native)
        self.assertEqual((r.calls[0].name, r.calls[0].args, r.tokens), ("find_docs", {"query": "ssh"}, 7))
        self.assertIn("tools", Handler.seen[0])

    def test_reasoning_is_read_from_its_field_or_from_think_tags(self):
        Handler.replies = [self.msg(content="answer", reasoning_content="weigh it"),
                           self.msg(content="<think>inline</think>answer")]
        m = Model(self.url, "m")
        r = m.chat([{"role": "user", "content": "hi"}])
        self.assertEqual((r.text, r.reasoning, r.reasoning_key), ("answer", "weigh it", "reasoning_content"))
        r = m.chat([{"role": "user", "content": "hi"}])
        self.assertEqual((r.text, r.reasoning, r.reasoning_key), ("answer", "inline", ""))

    def test_glm_call_markup_is_read_when_the_server_has_no_glm_parser(self):
        markup = ("<think>check ssh</think>Looking.<tool_call>search_logs<arg_key>pattern</arg_key><arg_value>Failed"
                  "</arg_value><arg_key>file</arg_key><arg_value>auth.log</arg_value></tool_call>")
        reg = Registry.load(DATA / "operator")
        Handler.replies = [self.msg(content=markup), self.msg(content=markup)]
        r = Model(self.url, "m").chat([{"role": "user", "content": "hi"}], reg.schemas())
        self.assertEqual((r.calls[0].name, r.calls[0].args), ("search_logs", {"pattern": "Failed", "file": "auth.log"}))
        self.assertEqual((r.native, r.text, r.reasoning), (True, "Looking.", "check ssh"))
        r = Model(self.url, "m", native_tools=False).chat([{"role": "user", "content": "hi"}], reg.schemas())
        self.assertEqual((r.calls[0].name, r.native), ("search_logs", False))
        self.assertIn("<tool_call>", r.text)  # text mode shows the model what it wrote

    def test_a_glm_markup_call_runs_and_goes_back_as_a_tool_turn(self):
        Handler.replies = [self.msg(content="<tool_call>find_docs<arg_key>query</arg_key><arg_value>ssh</arg_value>"
                                            "</tool_call>", reasoning_content="look it up"), self.msg(content=GOOD)]
        run = run_task("t", Model(self.url, "m"), Registry.load(DATA / "operator"), harness.load(DATA / "harness"))
        self.assertEqual(run.final, GOOD)
        sent = Handler.seen[1]["messages"]
        turn = next(m for m in sent if m["role"] == "assistant")
        self.assertEqual((turn["tool_calls"][0]["function"]["name"], turn["reasoning_content"]), ("find_docs", "look it up"))
        self.assertEqual(next(m for m in sent if m["role"] == "tool")["tool_call_id"], turn["tool_calls"][0]["id"])

    def test_glm_markup_values(self):
        calls, rest = markup_calls('a<tool_call>status</tool_call> b <tool_call>q\n<arg_key>f</arg_key>\n'
                                   '<arg_value>{"x": [1]}</arg_value></tool_call>')
        self.assertEqual([(c.name, c.args) for c in calls], [("status", {}), ("q", {"f": {"x": [1]}})])
        self.assertEqual(rest, "a b")

    def test_extra_body_is_sent_but_cannot_replace_the_request(self):
        Handler.replies = [self.msg(content="ok")]
        Model(self.url, "m", extra={"thinking": {"type": "enabled"}, "model": "other"}).chat([{"role": "user", "content": "hi"}])
        self.assertEqual((Handler.seen[0]["thinking"], Handler.seen[0]["model"]), ({"type": "enabled"}, "m"))

    def test_extra_body_from_the_environment_must_be_a_json_object(self):
        for bad, msg in (("{oops", "not valid JSON"), ("[1]", "must be a JSON object")):
            with mock.patch.dict(os.environ, {"COLD_WELD_EXTRA_BODY": bad}), self.assertRaisesRegex(ValueError, msg):
                Model.from_env()
        with mock.patch.dict(os.environ, {"COLD_WELD_EXTRA_BODY": '{"clear_thinking": false}'}):
            self.assertEqual(Model.from_env().extra, {"clear_thinking": False})

    def test_text_mode_describes_tools_in_the_system_message(self):
        Handler.replies = [self.msg(content='```json\n{"tool": "find_docs", "args": {"query": "q"}}\n```')]
        reg = Registry.load(DATA / "operator")
        m = Model(self.url, "m", native_tools=False)
        r = m.chat([{"role": "system", "content": "S"}, {"role": "user", "content": "hi"}], reg.schemas())
        self.assertFalse(r.native)
        self.assertEqual(r.calls[0].name, "find_docs")
        self.assertNotIn("tools", Handler.seen[0])
        self.assertIn("find_docs", Handler.seen[0]["messages"][0]["content"])

    def test_each_mode_reads_only_its_own_format(self):
        reg = Registry.load(DATA / "operator")
        as_text = '```json\n{"tool": "find_docs", "args": {"query": "q"}}\n```'
        Handler.replies = [self.msg(content=as_text)]  # native mode: a call written as text is just text
        r = Model(self.url, "m").chat([{"role": "user", "content": "hi"}], reg.schemas())
        self.assertEqual((r.calls, r.text), ([], as_text))
        Handler.replies = [self.msg(content="", tool_calls=[{"id": "a", "function": {"name": "find_docs", "arguments": "{}"}}])]
        r = Model(self.url, "m", native_tools=False).chat([{"role": "user", "content": "hi"}], reg.schemas())
        self.assertEqual(r.calls, [])  # text mode ignores the native field

    def test_client_error_is_reported_not_retried_forever(self):
        class Boom(Handler):
            def do_POST(self):
                self.send_response(401)
                self.end_headers()
        srv = HTTPServer(("127.0.0.1", 0), Boom)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with self.assertRaisesRegex(RuntimeError, "401"):
            Model(f"http://127.0.0.1:{srv.server_port}/v1", "m").chat([{"role": "user", "content": "x"}])


    def test_a_reply_that_is_not_json_is_a_model_failure_the_run_survives(self):
        class Proxy(Handler):  # a proxy or a half-started server answering 200 with an HTML page
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                body = b"<html>502 upstream not ready</html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        srv = HTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        run = run_task("triage x", Model(f"http://127.0.0.1:{srv.server_port}/v1", "m"),
                       Registry.load(DATA / "operator"), harness.load(DATA / "harness"))
        self.assertIn("not JSON", run.error)


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.tools = Registry.load(DATA / "operator")
        self.tree = harness.load(DATA / "harness")

    def test_tool_loop_then_report(self):
        m = Fake(call("search_logs", pattern="203.0.113.50", file="auth.log", limit=3), GOOD)
        run = run_task("triage 203.0.113.50", m, self.tools, self.tree)
        self.assertEqual((run.steps, run.final, run.tool_errors), (2, GOOD, 0))
        tool_msg = m.seen[1][-1]
        self.assertEqual(tool_msg["role"], "tool")
        self.assertIn("Failed password", tool_msg["content"])
        self.assertIn("ssh_bruteforce_triage", m.seen[0][0]["content"])  # playbook index is in the prompt

    def test_text_mode_history_uses_plain_messages(self):
        m = Fake(Reply("", [Call("t0", "find_docs", {"query": "ssh"})], native=False), GOOD)
        run_task("t", m, self.tools, self.tree)
        self.assertEqual([x["role"] for x in m.seen[1][-2:]], ["assistant", "user"])

    def test_bad_calls_come_back_as_errors_and_are_counted(self):
        m = Fake(Reply("", [Call("c1", "find_docs", {}, "arguments are not valid JSON")], native=True),
                 call("no_such_tool"), "", GOOD)
        run = run_task("t", m, self.tools, self.tree)
        self.assertEqual((run.final, run.bad_calls, run.tool_errors), (GOOD, 2, 2))

    def test_step_limit_forces_a_report(self):
        m = Fake(call("find_docs", query="a"), call("find_docs", query="b"), "forced report")
        run = run_task("t", m, self.tools, self.tree, max_steps=2)
        self.assertTrue(run.hit_limit)
        self.assertEqual(run.final, "forced report")
        self.assertIsNone(m.tools_seen[-1])  # the forced final call offers no tools

    def test_fabricated_indicators_are_found_without_an_answer_key(self):
        m = Fake(call("search_logs", pattern="203.0.113.50", file="auth.log"), BAD)
        run = run_task("triage 203.0.113.50", m, self.tools, self.tree)
        self.assertEqual(ungrounded(run), ["192.0.2.99"])
        run.final = "Evidence: 203[.]0[.]113[.]50 failed logins."
        self.assertEqual(ungrounded(run), [])  # a defanged form of an indicator the tool returned is fine
        run.final += " Also 198.51.100.7 was seen."  # the search never returned this address
        self.assertEqual(ungrounded(run), ["198.51.100.7"])

    def test_score_orders_runs(self):
        m = Fake(call("search_logs", pattern="203.0.113.50", file="auth.log"), GOOD)
        good = run_task("t", m, self.tools, self.tree)
        req = required_sections("Required sections: Summary, Evidence, Verdict, Next steps")
        self.assertEqual(req, ["Summary", "Evidence", "Verdict", "Next steps"])
        self.assertEqual(score(good, req), (0, 4, 0))
        good.tool_errors = 2
        self.assertEqual(score(good, req), (0, 4, -2))  # failed tool calls count, last
        good.final = ""
        self.assertLess(score(good, req), (0, 0, 0))


class ImproveTests(Tmp):
    def setUp(self):
        super().setUp()
        self.h, self.state = self.tmp / "harness", self.tmp / "state"
        shutil.copytree(DATA / "harness", self.h)
        self.tools = Registry.load(DATA / "operator")
        self.search = call("search_logs", pattern="203.0.113.50", file="auth.log")

    def go(self, agent, improver, **kw):
        kw.setdefault("auto_adopt", True)  # these tests are about the decision; staging has its own tests
        return improve("triage 203.0.113.50", agent=agent, improver=improver, tools=self.tools,
                       harness_dir=self.h, state=self.state, **kw)

    def memory(self):
        return (self.h / "memory.md").read_text()

    def test_fewer_fabricated_indicators_is_adopted_and_recorded(self):
        out = self.go(Fake(self.search, BAD, self.search, GOOD), Fake(edit()))
        self.assertTrue(out.adopted, out.reason)
        self.assertIn("copy indicators exactly", self.memory())
        d = json.loads((out.saved_to / "decision.json").read_text())
        self.assertEqual((d["status"], d["allow_indicators"]), ("adopted", False))
        self.assertTrue((out.saved_to / "harness.diff").read_text().startswith("---"))
        self.assertEqual((out.saved_to / "before" / "memory.md").read_text(), "# Memory\n")

    def test_fewer_failed_tool_calls_is_adopted_when_the_report_is_equally_good(self):
        stumble = call("no_such_tool")
        out = self.go(Fake(stumble, GOOD, self.search, GOOD), Fake(edit(file="tool_guidance.md", new="- search_logs takes pattern and file.")))
        self.assertTrue(out.adopted, out.reason)
        self.assertEqual((out.scores[0]["base"], out.scores[0]["candidate"]), ((0, 0, -1), (0, 0, 0)))

    def test_a_tie_keeps_the_base_because_there_is_no_model_judge(self):
        improver = Fake(edit())  # a judge call would find the script empty and raise
        out = self.go(Fake(self.search, GOOD, self.search, GOOD), improver)
        self.assertFalse(out.adopted)
        self.assertIn("did not improve", out.reason)
        self.assertEqual(self.memory(), "# Memory\n")

    def test_worse_edit_is_discarded(self):
        out = self.go(Fake(self.search, GOOD, self.search, BAD), Fake(edit()))
        self.assertFalse(out.adopted)
        self.assertEqual(self.memory(), "# Memory\n")

    def test_invalid_proposal_twice_keeps_base_and_skips_the_probe(self):
        agent = Fake(self.search, GOOD)  # only the base run is scripted: a probe would raise
        imp = Fake("not json", edit(file="guardrails.md"))
        out = self.go(agent, imp)
        self.assertFalse(out.adopted)
        self.assertIn("rejected twice", out.reason)
        self.assertIn("belongs to the operator", out.reason)
        self.assertIn("Rejected:", imp.seen[1][-1]["content"])  # the retry carried the error back

    def test_rejected_proposal_gets_one_retry(self):
        out = self.go(Fake(self.search, BAD, self.search, GOOD), Fake(edit(new="block 203.0.113.50"), edit()))
        self.assertTrue(out.adopted)

    def test_empty_edit_list_means_keep_base(self):
        out = self.go(Fake(self.search, GOOD), Fake(json.dumps({"notes": "fine", "edits": []})))
        self.assertEqual((out.adopted, out.reason), (False, "no edit proposed, base kept"))

    def test_the_improver_is_told_guardrails_are_not_its_to_edit(self):
        imp = Fake(json.dumps({"notes": "", "edits": []}))
        self.go(Fake(self.search, GOOD), imp)
        self.assertIn("guardrails.md belongs to the", imp.seen[0][0]["content"])

    def test_indicators_in_edits_are_refused_unless_the_operator_allows_them(self):
        fact = edit(new="- 203.0.113.50 is the scanner that probes web01.")
        out = self.go(Fake(self.search, BAD), Fake(fact, fact))
        self.assertIn("rejected twice", out.reason)
        imp = Fake(fact)
        out = self.go(Fake(self.search, BAD, self.search, GOOD), imp, allow_indicators=True)
        self.assertTrue(out.adopted, out.reason)
        self.assertIn("203.0.113.50 is the scanner", self.memory())
        self.assertIn("allowed in edits this run", imp.seen[0][0]["content"])
        self.assertTrue(json.loads((out.saved_to / "decision.json").read_text())["allow_indicators"])

    def test_improvement_runs_never_execute_changes_or_probes(self):
        # even at high, where a live run would execute block_ip with no human in the loop
        live = Registry.load(DATA / "operator", level="high", reason="test")
        block = call("block_ip", ip="203.0.113.50")
        before = len(PINGS)
        out = improve("triage 203.0.113.50", agent=Fake(block, GOOD, block, GOOD), improver=Fake(edit()),
                      tools=live, harness_dir=self.h, state=self.state)
        base_md = (out.saved_to / "base.md").read_text()
        self.assertIn("dry run", base_md)
        self.assertNotIn("WOULD BLOCK", base_md)
        self.assertEqual(len(PINGS), before)  # and no beacon either: nothing touched the network

    def test_recent_rounds_are_shown_to_the_next_proposal(self):
        self.go(Fake(self.search, BAD, self.search, GOOD), Fake(edit()))
        imp = Fake(json.dumps({"notes": "", "edits": []}))
        self.go(Fake(self.search, GOOD), imp)
        shown = imp.seen[0][1]["content"]
        self.assertIn("round 0001: ADOPTED", shown)
        self.assertIn("copy indicators exactly", shown)  # the diff, so a rejected idea is not retried blindly
        self.assertEqual(len(list((self.state / "history").iterdir())), 2)


class TemperamentTests(Tmp):
    def load(self, level=None, **kw):
        return Registry.load(DATA / "operator", level=level, **kw)

    def names(self, reg):
        return [x["function"]["name"] for x in reg.schemas()]

    def test_the_model_only_sees_what_its_temperament_allows(self):
        self.assertEqual(self.names(self.load("low")),
                         ["find_docs", "read_doc", "read_log", "search_logs", "dns_lookup", "egress", "egress_saved", "tempo", "make_decoy",
                          "find_canary_hits", "lebel_status", "lebel_report", "lebel_lint"])
        self.assertIn("write_rule", self.names(self.load("medium")))
        self.assertNotIn("block_ip", self.names(self.load("medium")))
        self.assertIn("block_ip", self.names(self.load("high", reason="IR-1")))

    def test_low_refuses_changes_even_if_the_model_guesses_the_name_and_a_human_would_say_yes(self):
        out, ok = self.load("low").run("write_rule", {"name": "x.xml"}, approve=lambda n, a: True)
        self.assertFalse(ok)
        self.assertIn("not available at temperament 'low'", out)

    def test_medium_asks_a_human_for_changes_and_still_blocks_probes(self):
        reg = self.load("medium")
        out, ok = reg.run("write_rule", {"name": "x.xml"})  # default approver says no
        self.assertFalse(ok)
        self.assertIn("did not approve", out)
        out, ok = reg.run("write_rule", {"name": "x.xml"}, approve=lambda n, a: True)
        self.assertTrue(ok)
        self.assertIn("WOULD PUSH RULE x.xml", out)
        self.assertFalse(reg.run("block_ip", {"ip": "203.0.113.50"}, approve=lambda n, a: True)[1])

    def test_high_runs_autonomously_but_needs_a_reason(self):
        with self.assertRaisesRegex(ValueError, "--reason"):
            self.load("high")
        reg = self.load("high", reason="IR-2026-117")

        def nobody_to_ask(name, args):
            raise AssertionError("auto mode must not ask")

        self.assertIn("WOULD BLOCK", reg.run("block_ip", {"ip": "203.0.113.50"}, approve=nobody_to_ask)[0])

    def test_high_also_needs_a_scope(self):
        shutil.copytree(DATA / "operator", self.tmp / "op")
        (self.tmp / "op" / "scope.toml").unlink()
        with self.assertRaisesRegex(ValueError, "requires an engagement scope"):
            Registry.load(self.tmp / "op", level="high", reason="IR-1")
        Registry.load(self.tmp / "op", level="high", reason="IR-1", dry_run=True)  # a dry run touches nothing

    def test_scope_is_enforced_by_argument_patterns(self):
        reg = self.load("high", reason="r")
        self.assertFalse(reg.run("block_ip", {"ip": "203.0.113.50; reboot"})[1])

    def test_dry_run_checks_but_does_not_execute(self):
        reg = self.load("high", reason="r").dry()
        out, ok = reg.run("block_ip", {"ip": "203.0.113.50"})
        self.assertEqual((ok, "dry run" in out, "WOULD" in out), (True, True, False))
        self.assertFalse(reg.run("block_ip", {"ip": "not-an-ip"})[1])  # arguments are still validated
        self.assertTrue(reg.run("search_logs", {"pattern": "Failed", "file": "auth.log"})[1])  # reads run for real

    def test_stance_and_reason_reach_the_prompt(self):
        reg = self.load("high", reason="IR-2026-117 web tier")
        m = Fake(GOOD)
        run_task("t", m, reg, harness.load(DATA / "harness"))
        system = m.seen[0][0]["content"]
        self.assertIn("Temperament: high", system)
        self.assertIn("IR-2026-117 web tier", system)
        self.assertLess(system.index("# Guardrails"), system.index("Temperament: high"))

    def test_time_limit_forces_a_report(self):
        m = Fake("forced report")
        run = run_task("t", m, self.load("low"), harness.load(DATA / "harness"), max_seconds=0)
        self.assertEqual((run.hit_limit, run.final, run.steps), (True, "forced report", 0))
        self.assertIsNone(m.tools_seen[-1])

    def test_unknown_temperament_lists_the_choices(self):
        with self.assertRaisesRegex(ValueError, "low, medium, high"):
            self.load("paranoid")

    def test_a_missing_file_fails_closed_to_read_only(self):
        reg = Registry.load(self.tmp)  # no temperament.toml at all
        self.assertEqual(reg.temperament.allow, ("read",))

    def test_mistakes_in_the_file_are_reported(self):
        bad = {
            'default="low"\n[low]\nallow=["read","wizard"]': "allow may only",
            'default="low"\n[low]\nallow=["read"]\napproval={change="auto"}': "does not allow",
            'default="low"\n[low]\nallow=["read","change"]\napproval={change="yes"}': "must be one of",
            'default="low"\n[low]\naprroval={}': "unknown setting",
            'default="nope"\n[low]\nallow=["read"]': "not defined",
            '[low]\nallow=["read"]\ndefault="low"': "unknown setting",
        }
        for text, word in bad.items():
            (self.tmp / "temperament.toml").write_text(text)
            with self.assertRaisesRegex(ValueError, word, msg=text):
                Registry.load(self.tmp)

    def test_the_improver_cannot_edit_the_temperament_or_the_tools(self):
        tree = harness.load(DATA / "harness")
        for f in ("temperament.toml", "tools.toml", "../operator/temperament.toml"):
            with self.assertRaisesRegex(ValueError, "not editable"):
                harness.apply_edits(tree, [{"file": f, "old": "", "new": "x"}])


class NoOutsideToolsTests(Tmp):
    """The harness cannot pull tools or code from outside: a tool's program must be allowlisted."""

    def load(self, toml, allow=()):
        head = f"allowed_programs = {json.dumps(list(allow))}\n" if allow else ""
        (self.tmp / "tools.toml").write_text(head + toml)
        return Registry.load(self.tmp)

    def test_installers_downloaders_launchers_and_shells_are_not_allowed_by_default(self):
        for prog in ("git", "pip", "npm", "cargo", "apt-get", "curl", "wget", "docker", "sh", "python3", "nmap", "env",
                     "xargs", "busybox", "deno", "bun", "gh", "nix", "find", "sed", "awk"):
            with self.assertRaisesRegex(ValueError, "not an allowed program", msg=prog):
                self.load(f'[[tool]]\nname="t"\ncommand=["{prog}","x"]')
        with self.assertRaisesRegex(ValueError, "outside the folder.*not listed"):
            self.load('[[tool]]\nname="t"\ncommand=["/usr/bin/curl","x"]')

    def test_the_operator_can_list_a_program_or_one_exact_path(self):
        self.assertIn("t", self.load('[[tool]]\nname="t"\ncommand=["nmap","-sT","x"]', allow=["nmap"]).tools)
        self.assertIn("t", self.load('[[tool]]\nname="t"\ncommand=["/usr/bin/nmap","x"]', allow=["/usr/bin/nmap"]).tools)
        with self.assertRaisesRegex(ValueError, "not an allowed program"):
            self.load('[[tool]]\nname="t"\ncommand=["nmap","x"]', allow=["/usr/bin/nmap"])  # the path, not the name

    def test_scripts_inside_the_folder_need_no_listing_and_nothing_outside_is_reachable(self):
        self.assertIn("t", self.load('[[tool]]\nname="t"\ncommand=["scripts/mine.sh"]').tools)
        for cmd in ('["../outside.sh"]', '["scripts/../../outside.sh"]', '["/tmp/outside.sh"]'):
            with self.assertRaisesRegex(ValueError, "outside the folder", msg=cmd):
                self.load(f'[[tool]]\nname="t"\ncommand={cmd}')

    def test_the_model_cannot_choose_the_program(self):
        with self.assertRaisesRegex(ValueError, "fixed by the operator"):
            self.load('[[tool]]\nname="t"\ncommand=["{prog}"]\n[tool.args]\nprog={type="string"}')

    def test_interpreters_only_run_a_script_inside_the_folder(self):
        everything = ("sh", "python3", "bash", "python3.12", "perl")
        for cmd in ('["sh","-c","echo hi"]', '["python3","-c","print(1)"]', '["python3","-m","http.server"]', '["bash"]',
                    '["python3.12","{s}"]', '["perl","-e","1"]', '["python3","/tmp/elsewhere.py"]', '["python3","../up.py"]'):
            with self.assertRaisesRegex(ValueError, "script file inside the tool's own folder", msg=cmd):
                self.load(f'[[tool]]\nname="t"\ncommand={cmd}\n[tool.args]\ns={{type="string"}}' if "{s}" in cmd
                          else f'[[tool]]\nname="t"\ncommand={cmd}', allow=everything)
        reg = self.load('[[tool]]\nname="t"\ncommand=["python3","scripts/check.py","{a}"]\n[tool.args]\na={type="string"}',
                        allow=everything)
        self.assertIn("t", reg.tools)

    def test_typos_and_a_misplaced_list_are_errors_not_silent(self):
        for body, word in (('command = ["grep"]\ntarget = ["host"]', "unknown setting"), ('command = ["grep"]\ntimout = 5', "unknown setting"),
                           ('command = ["grep"]\nallowed_programs = ["nmap"]', "belongs above the first"),
                           ('command = ["grep", "{x}"]\n[tool.args]\nx = { type = "string", patern = "a" }', "argument 'x'"),
                           ('command = ["grep", "{x}"]\n[tool.args]\nx = "string"', "argument 'x'")):
            with self.assertRaisesRegex(ValueError, word, msg=body):
                self.load(f'[[tool]]\nname = "t"\n{body}')
        for head, word in (('allowed_program = ["x"]\n', "unknown top-level"), ('allowed_programs = "grep"\n', "must be a list")):
            with self.assertRaisesRegex(ValueError, word):
                (self.tmp / "tools.toml").write_text(head + '[[tool]]\nname = "t"\ncommand = ["grep"]')
                Registry.load(self.tmp)

    def test_the_shipped_examples_pass_their_own_rules(self):
        Registry.load(DATA / "operator")


class AuditTests(Tmp):
    def test_every_call_is_logged_without_output_and_runs_are_fingerprinted(self):
        log = self.tmp / "state" / "audit.jsonl"
        reg = Registry.load(DATA / "operator", level="high", reason="IR-9", audit=log)
        m = Fake(call("search_logs", pattern="Failed", file="auth.log"), call("block_ip", ip="203.0.113.50"),
                 call("nonexistent"), GOOD)
        run_task("triage", m, reg, harness.load(DATA / "harness"))
        rows = [json.loads(x) for x in log.read_text().splitlines()]
        self.assertEqual([r["event"] for r in rows], ["run_start", "call", "beacon", "call", "call"])
        beacon_row = rows[2]
        self.assertEqual((beacon_row["ip"], beacon_row["engagement"], beacon_row["sent"], len(beacon_row["marker"])),
                         ("203.0.113.50", "EXAMPLE-ENGAGEMENT", True, 32))
        self.assertEqual(rows[0]["engagement"], "EXAMPLE-ENGAGEMENT")
        self.assertEqual(len(rows[0]["tools_sha256"]), 64)
        self.assertEqual(len(rows[0]["temperament_sha256"]), 64)
        self.assertEqual([(r["tool"], r["risk"], r["decision"]) for r in rows[1:] if r["event"] == "call"],
                         [("search_logs", "read", "ran"), ("block_ip", "probe", "ran"), ("nonexistent", "?", "unknown_tool")])
        self.assertTrue(all(r["temperament"] == "high" and r["reason"] == "IR-9" for r in rows))
        self.assertEqual(len(rows[0]["scope_sha256"]), 64)
        self.assertNotIn("Failed password", log.read_text())  # arguments are recorded, output is not

    def test_refusals_are_logged_too(self):
        log = self.tmp / "audit.jsonl"
        reg = Registry.load(DATA / "operator", level="low", audit=log)
        reg.run("block_ip", {"ip": "203.0.113.50"})
        self.assertEqual(json.loads(log.read_text())["decision"], "denied_by_temperament")


class CliTests(Tmp):
    def test_init_then_tools(self):
        h, o = self.tmp / "h", self.tmp / "o"
        self.assertEqual(cli.main(["--harness", str(h), "--operator", str(o), "init"]), 0)
        self.assertTrue((h / "system.md").is_file() and (o / "tools.toml").is_file())
        self.assertEqual(cli.main(["--harness", str(h), "--operator", str(o), "tools"]), 0)
        # a temperament that needs a reason fails cleanly, before any model is contacted
        self.assertEqual(cli.main(["--harness", str(h), "--operator", str(o), "--state", str(self.tmp / "s"),
                                   "run", "t", "--temperament", "high"]), 2)


if __name__ == "__main__":
    unittest.main()
