"""The canary registry and watcher, and the beacon sensor: what each reports, and what each must never report."""
import contextlib
import io
import json
import os
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cold_weld import beacon, canary, cli, sensor
from cold_weld.agent import Run, checks
from cold_weld.tools import Registry

DATA = Path(__file__).resolve().parent.parent / "cold_weld" / "data"
KEY = bytes(range(32))
ENGAGEMENT = "IR-2026-117"
T0 = 1_764_600_000.0  # a fixed capture time


# ---- building captures ----------------------------------------------------------------------------

def ipv4(src: str, dst: str, proto: int, body: bytes) -> bytes:
    a, b = (bytes(int(x) for x in ip.split(".")) for ip in (src, dst))
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0, a, b) + body


def echo(src: str, dst: str, payload: bytes) -> bytes:
    return ipv4(src, dst, 1, struct.pack("!BBHHH", 8, 0, 0, 1, 1) + payload)


def ethernet(packet: bytes) -> bytes:
    return b"\x00" * 12 + b"\x08\x00" + packet


def pcap(frames, linktype=1, order="<", truncate_last=False) -> bytes:
    out = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for i, (ts, frame) in enumerate(frames):
        incl = len(frame) + (40 if truncate_last and i == len(frames) - 1 else 0)  # claims more than it holds
        out += struct.pack(order + "IIII", int(ts), int((ts % 1) * 1e6), incl, incl) + frame
    return out


def mixed_capture() -> bytes:
    ours = [echo("10.0.0.5", f"203.0.113.{n}", beacon.marker(KEY, ENGAGEMENT, f"203.0.113.{n}", now=T0)) for n in (1, 2, 3)]
    forged = beacon.MAGIC + bytes([beacon.VERSION]) + beacon.tag_of(ENGAGEMENT) + int(T0 // 60).to_bytes(4, "big") + b"\x00" * 6
    frames = [(T0, ethernet(p)) for p in ours] + [
        (T0 + 1, ethernet(echo("10.0.9.66", "203.0.113.1", b"abcdefghijklmnopqrstuvwabcdefghi"))),  # an ordinary ping
        (T0 + 2, ethernet(echo("10.0.9.77", "203.0.113.2", forged))),
        (T0 + 3, ethernet(echo("10.0.9.88", "203.0.113.3", beacon.marker(KEY, ENGAGEMENT, "203.0.113.3", now=T0 - 3 * 86400)))),
        (T0 + 4, ethernet(echo("10.0.0.5", "203.0.113.4", beacon.marker(KEY, "OTHER-ENGAGEMENT", "203.0.113.4", now=T0)))),
        (T0 + 5, ethernet(ipv4("10.0.9.66", "203.0.113.1", 6, b"\x00" * 20))),  # TCP: not an echo
        (T0 + 6, ethernet(echo("10.0.9.66", "203.0.113.9", b"cut"))),  # its record claims more bytes than follow
    ]
    return pcap(frames, truncate_last=True)


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.op, self.state = self.tmp / "operator", self.tmp / "state"
        shutil.copytree(DATA / "operator", self.op)

    def cli(self, *args) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.dict(os.environ, {beacon.KEY_ENV: KEY.hex()}):
            code = cli.main(["--operator", str(self.op), "--state", str(self.state), "--harness",
                             str(DATA / "harness"), *args])
        return code, out.getvalue()


class BeaconSensorTests(Tmp):
    def test_a_mixed_capture_is_classified_exactly(self):
        rep = sensor.scan(sensor.read_pcap(mixed_capture()), KEY, ENGAGEMENT)
        self.assertEqual({k: rep.count(k) for k in sensor.KINDS},
                         {"signed": 3, "unsigned": 1, "invalid": 1, "other_engagement": 1, "stale": 1})
        self.assertEqual((rep.packets, rep.echoes, rep.skipped), (8, 7, 1))
        self.assertEqual(rep.sources["10.0.9.66"].kinds["unsigned"], 1)  # who else is pinging, by host
        self.assertEqual(rep.sources["10.0.9.77"].kinds["invalid"], 1)
        text = sensor.render(rep)
        self.assertIn("UNSIGNED", text)
        self.assertIn("INVALID signature", text)
        self.assertIn("STALE marker", text)
        self.assertFalse(rep.clean)

    def test_the_other_byte_order_and_raw_ip_read_the_same_and_an_all_signed_capture_is_clean(self):
        frames = [(T0, echo("10.0.0.5", f"198.51.100.{n}", beacon.marker(KEY, ENGAGEMENT, f"198.51.100.{n}", now=T0)))
                  for n in (1, 2)]
        rep = sensor.scan(sensor.read_pcap(pcap(frames, linktype=101, order=">")), KEY, ENGAGEMENT)
        self.assertEqual((rep.count("signed"), rep.echoes), (2, 2))
        self.assertTrue(rep.clean)

    def test_the_cli_exits_1_on_findings_0_when_clean_and_names_pcapng(self):
        (self.tmp / "mixed.pcap").write_bytes(mixed_capture())
        frames = [(T0, ethernet(echo("10.0.0.5", "203.0.113.1", beacon.marker(KEY, ENGAGEMENT, "203.0.113.1", now=T0))))]
        (self.tmp / "clean.pcap").write_bytes(pcap(frames))
        (self.tmp / "x.pcapng").write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
        self.assertEqual(self.cli("beacon", "scan", str(self.tmp / "mixed.pcap"), "--engagement", ENGAGEMENT)[0], 1)
        self.assertEqual(self.cli("beacon", "scan", str(self.tmp / "clean.pcap"), "--engagement", ENGAGEMENT)[0], 0)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {beacon.KEY_ENV: KEY.hex()}):
            self.assertEqual(cli.main(["beacon", "scan", str(self.tmp / "x.pcapng")]), 2)
        self.assertIn("editcap", err.getvalue())

    def test_the_agent_tool_appears_only_with_a_captures_folder_and_stays_inside_it(self):
        names = lambda reg: [s["function"]["name"] for s in reg.schemas()]
        self.assertNotIn("beacon_scan", names(Registry.load(self.op)))
        (self.op / "captures").mkdir()
        (self.op / "captures" / "edge.pcap").write_bytes(mixed_capture())
        reg = Registry.load(self.op)
        self.assertIn("beacon_scan", names(reg))
        with mock.patch.dict(os.environ, {beacon.KEY_ENV: KEY.hex()}):
            out, ok = reg.run("beacon_scan", {"file": "edge.pcap"})
            self.assertTrue(ok and "UNSIGNED" in out)
            (self.op / "secret.pcap").write_bytes(mixed_capture())  # a real capture outside the folder
            for bad in ("../secret.pcap", "../tools.toml", "/etc/passwd", "missing.pcap"):
                self.assertFalse(reg.run("beacon_scan", {"file": bad})[1], bad)


    def test_a_later_fragment_is_not_taken_for_a_ping_and_an_undecodable_link_type_is_not_called_clean(self):
        frag = bytearray(echo("10.0.9.66", "203.0.113.1", b"x" * 40))
        frag[6:8] = struct.pack("!H", 185)  # fragment offset 185 (x 8 bytes): payload of a large ping
        rep = sensor.scan(sensor.read_pcap(pcap([(T0, ethernet(bytes(frag)))])), KEY, ENGAGEMENT)
        self.assertEqual((rep.echoes, rep.clean), (0, True))
        loopback = b"\x02\x00\x00\x00" + echo("10.0.9.66", "127.0.0.1", b"probe")  # BSD loopback, link type 0
        rep = sensor.scan(sensor.read_pcap(pcap([(T0, loopback)], linktype=0)), KEY, ENGAGEMENT)
        self.assertFalse(rep.clean)
        self.assertIn("could not be decoded", sensor.render(rep))
        self.assertNotIn("no ICMP echo requests", sensor.render(rep))

    def test_the_agent_tool_reports_a_disk_error_and_refuses_an_oversized_capture_instead_of_crashing(self):
        (self.op / "captures").mkdir()
        (self.op / "captures" / "big.pcap").write_bytes(pcap([]))
        reg = Registry.load(self.op)
        with mock.patch.dict(os.environ, {beacon.KEY_ENV: KEY.hex()}), mock.patch.object(sensor, "MAX_FILE", 10):
            obs, ok = reg.run("beacon_scan", {"file": "big.pcap"})
        self.assertFalse(ok)
        self.assertIn("editcap", obs)
        with mock.patch.object(Path, "read_bytes", side_effect=OSError("I/O error")), \
                mock.patch.dict(os.environ, {beacon.KEY_ENV: KEY.hex()}):
            obs, ok = reg.run("beacon_scan", {"file": "big.pcap"})  # must not raise out of run()
        self.assertEqual((ok, obs), (False, "failed: I/O error"))


class CanaryTests(Tmp):
    ID = "CWWATCH01"

    def watch(self, *sources):
        (self.op / "watch.toml").write_text("sources = " + json.dumps(list(sources)) + "\n")

    def log(self, name: str, text: str, mode="a") -> Path:
        path = self.op / "logs" / name
        path.parent.mkdir(exist_ok=True)
        with path.open(mode) as f:
            f.write(text)
        return path

    def test_an_id_is_registered_only_when_the_issuing_tool_actually_ran(self):
        (self.op / "tools.toml").write_text(
            'allowed_programs = ["false"]\n'
            '[[tool]]\nname = "mint"\nrisk = "change"\ncommand = ["echo", "{canary}"]\nissues_canary = "canary"\n'
            '[tool.args]\ncanary = { type = "string", pattern = "[A-Za-z0-9]{6,32}" }\n'
            '[[tool]]\nname = "mint_fail"\nrisk = "change"\ncommand = ["false", "{canary}"]\nissues_canary = "canary"\n'
            '[tool.args]\ncanary = { type = "string", pattern = "[A-Za-z0-9]{6,32}" }\n')
        yes = lambda n, a: True
        audit = self.state / "audit.jsonl"
        Registry.load(self.op, level="medium", reason="IR", audit=audit, dry_run=True).run("mint", {"canary": "DRYRUN01"}, yes)
        Registry.load(self.op, level="medium", reason="IR", audit=audit).run("mint_fail", {"canary": "FAILED01"}, yes)
        Registry.load(self.op, level="medium", reason="IR", audit=audit).run("mint", {"canary": "REALID01"}, yes)
        self.assertEqual(list(canary.registry(self.state)), ["REALID01"])
        self.assertEqual(canary.registry(self.state)["REALID01"]["source"], "mint")

    def test_a_planted_id_is_reported_once_and_rotation_is_followed(self):
        canary.issue(self.state, self.ID, source="operator", note="fake key in web02:/srv/app/.env")
        self.watch("logs/*.log")
        self.log("access.log", "GET / 200\nGET /x?k=AKIA" + self.ID + "XYZ 200\n")
        hits = canary.scan(self.state, self.op)
        self.assertEqual([h["canary"] for h in hits], [self.ID])
        self.assertIn("web02", hits[0]["note"])
        self.assertEqual(canary.scan(self.state, self.op), [])  # already reported
        self.log("access.log", "GET /again?" + self.ID + "\n")
        self.assertEqual(len(canary.scan(self.state, self.op)), 1)
        path = self.op / "logs" / "access.log"  # rotated: a new file, shorter than the old offset
        path.unlink()
        self.log("access.log", self.ID + " after rotation\n")
        self.assertEqual(len(canary.scan(self.state, self.op)), 1)

    def test_an_unfinished_line_waits_and_an_unregistered_id_never_matches(self):
        canary.issue(self.state, self.ID, source="operator")
        self.watch("logs/*.log")
        self.log("a.log", "partial " + self.ID)  # no newline yet: the writer is mid-line
        self.assertEqual(canary.scan(self.state, self.op), [])
        self.log("a.log", " done\nunrelated CWNOTOURS99 line\n")
        self.assertEqual([h["line"] for h in canary.scan(self.state, self.op)], [f"partial {self.ID} done"])

    def test_one_endless_line_does_not_stall_the_watcher_on_that_log(self):
        canary.issue(self.state, self.ID, source="operator")
        self.watch("logs/*.log")
        self.log("app.log", "x" * 100)  # no newline yet, longer than a read
        with mock.patch.object(canary, "MAX_READ", 32):
            self.assertEqual(canary.scan(self.state, self.op), [])
            self.log("app.log", f"\nGET /?k={self.ID}\n")
            hits = []
            for _ in range(6):  # the backlog drains a read at a time
                hits += canary.scan(self.state, self.op)
        self.assertEqual([h["canary"] for h in hits], [self.ID])

    def test_decoy_lifecycle_lines_are_not_hits_but_requests_are(self):
        canary.issue(self.state, self.ID, source="lebel_deploy")
        self.watch("logs/lebel.jsonl")
        lines = [{"event": "up", "canary": self.ID}, {"event": "recon", "path": "/", "canary": self.ID},
                 {"event": "count", "requests": 9, "canary": self.ID}, {"event": "down", "canary": self.ID}]
        self.log("lebel.jsonl", "".join(json.dumps(x) + "\n" for x in lines))
        self.assertEqual([json.loads(h["line"])["event"] for h in canary.scan(self.state, self.op)], ["recon"])

    def test_cold_welds_own_state_is_never_read_even_if_a_watch_path_points_at_it(self):
        canary.issue(self.state, self.ID, source="operator")  # the audit log and registry now contain the id
        self.watch(str(self.state / "*.jsonl"), str(self.state / "*"))
        self.assertEqual(canary.scan(self.state, self.op), [])

    def test_short_ids_are_refused_so_they_cannot_match_by_chance(self):
        with self.assertRaises(ValueError):
            canary.issue(self.state, "AB12", source="operator")
        self.assertEqual(self.cli("canary", "add", "AB12")[0], 2)

    def test_the_agent_tool_appears_once_logs_are_watched_and_counts_as_evidence(self):
        audit = self.state / "audit.jsonl"
        names = lambda reg: [s["function"]["name"] for s in reg.schemas()]
        self.assertNotIn("canary_hits", names(Registry.load(self.op, audit=audit)))
        canary.issue(self.state, self.ID, source="operator")
        self.watch("logs/*.log")
        self.log("auth.log", f"login with token {self.ID}\n")
        reg = Registry.load(self.op, audit=audit)
        self.assertIn("canary_hits", names(reg))
        out, ok = reg.run("canary_hits", {})
        self.assertTrue(ok and self.ID in out and "1 new" in out)
        run = Run("t", final="Verdict: malicious.", events=[{"kind": "call", "name": "canary_hits", "args": {}}])
        self.assertFalse(any("only documents" in c for c in checks(run, [], set())))

    def test_the_cli_watch_once_exits_1_on_hits_and_0_when_quiet(self):
        self.assertEqual(self.cli("canary", "add", self.ID, "--note", "planted by hand")[0], 0)
        self.watch("logs/*.log")
        self.log("x.log", "nothing here\n")
        self.assertEqual(self.cli("canary", "watch", "--once")[0], 0)
        self.log("x.log", f"used {self.ID}\n")
        code, out = self.cli("canary", "watch", "--once")
        self.assertEqual(code, 1)
        self.assertIn("planted by hand", out)


if __name__ == "__main__":
    unittest.main()
