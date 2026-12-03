"""The three decoy kinds, driven over real sockets: inert answers, telemetry, autoscuttle."""
import hashlib
import json
import socket
import struct
import time
from unittest import mock

from lebel_helpers import HTTP, Tmp, wait_for

from lebel import decoy, ssh_decoy
from lebel.profile import SSH_ALGORITHMS


class HttpDecoyTests(Tmp):
    def test_it_serves_only_profile_bytes_and_never_reflects_input(self):
        d = self.live(self.profile(HTTP.format(name="h")))
        self.assertEqual(d.get("/"), "home")
        self.assertEqual(d.get("/.env"), "KEY=AKIAAHTEST01")
        marker = "REFLECTME<script>"
        out = d.get(f"/nope?q={marker}", ua=marker, headers={"X-Probe": marker})
        self.assertEqual(out, "HTTP404")
        raw = d.raw(f"GET /{marker} HTTP/1.0\r\nUser-Agent: {marker}\r\n\r\n".encode())
        self.assertNotIn(b"REFLECTME", raw)

    def test_every_request_is_one_classified_line(self):
        d = self.live(self.profile(HTTP.format(name="h")))
        d.get("/"), d.get("/.env"), d.get("/nope")
        lines = [e for e in d.events() if e.get("method")]
        self.assertEqual([e["event"] for e in lines], ["recon", "hit", "probe"])
        self.assertTrue(all(e["v"] == 1 and e["hive"] == "test" and e["kind"] == "http" and e["canary"] == "AHTEST01"
                            for e in lines))

    def test_server_header_is_exactly_the_banner(self):
        d = self.live(self.profile(HTTP.format(name="h")))
        self.assertIn(b"\r\nServer: nginx/1.18.0\r\n", d.raw(b"GET / HTTP/1.0\r\n\r\n"))
        d2 = self.live(self.profile(HTTP.format(name="h2").replace('banner = "nginx/1.18.0"', 'banner = ""'),
                                    name="h2.toml"))
        self.assertNotIn(b"Server:", d2.raw(b"GET / HTTP/1.0\r\n\r\n"))

    def test_head_has_no_body_and_methods_are_enforced(self):
        d = self.live(self.profile(HTTP.format(name="h")))
        head = d.raw(b"HEAD / HTTP/1.0\r\n\r\n")
        self.assertIn(b"Content-Length: 4", head)
        self.assertFalse(head.endswith(b"home"))
        self.assertEqual(d.get("/login"), "HTTP405")
        self.assertEqual(d.get("/login", method="POST", data=b"u=a&p=b"), "HTTP401")

    def test_credentials_are_hashed_by_default(self):
        d = self.live(self.profile(HTTP.format(name="h")))
        d.get("/login", method="POST", data=b"password=hunter2",
              headers={"Authorization": "Basic YWRtaW46aHVudGVyMg=="})  # admin:hunter2
        line = next(e for e in d.events() if e.get("path") == "/login")
        self.assertEqual(line["auth_user"], "admin")
        self.assertEqual(line["auth_pass"], {"len": 7, "sha256": hashlib.sha256(b"hunter2").hexdigest()[:16]})
        self.assertNotIn("hunter2", json.dumps(line))
        self.assertEqual(line["body_fp"]["len"], 16)

    def test_plain_capture_keeps_the_values(self):
        d = self.live(self.profile(HTTP.format(name="h") + '[capture]\nsecrets = "plain"\nbody_bytes = 8\n'))
        d.get("/login", method="POST", data=b"password=hunter2", headers={"Authorization": "Basic YTpi"})
        line = next(e for e in d.events() if e.get("path") == "/login")
        self.assertEqual((line["auth_pass"]["value"], line["body"]), ("b", "password"))

    def test_a_planted_canary_coming_back_is_a_hit(self):
        d = self.live(self.profile(HTTP.format(name="h")), canaries=["AHTEST01", "BREADCRUMB77"])
        d.get("/login", method="POST", data=b'{"key":"AKIABREADCRUMB77"}')
        d.get("/nope", headers={"Authorization": "Bearer svc-AHTEST01"})
        lines = [e for e in d.events() if e.get("method")]
        self.assertEqual([(e["event"], e["canary_seen"]) for e in lines],
                         [("hit", ["BREADCRUMB77"]), ("hit", ["AHTEST01"])])

    def test_autoscuttle_shutdown_on_a_404_flood(self):
        d = self.live(self.profile(HTTP.format(name="h") + "[scuttle]\nunknown_paths = 3\n"))
        for p in ("/a", "/b", "/c", "/d"):
            d.get(p)
        scuttles = [e for e in d.events() if e["event"] == "autoscuttle"]
        self.assertEqual(len(scuttles), 1)
        self.assertIn("3 distinct unknown paths", scuttles[0]["reason"])
        self.assertTrue(wait_for(lambda: d.get("/") == "DOWN"))

    def test_autoscuttle_on_a_scanner_user_agent(self):
        d = self.live(self.profile(HTTP.format(name="h")))
        self.assertEqual(d.get("/", ua="Mozilla/5.0 (compatible; Nuclei/3.1)"), "home")  # answered first
        self.assertTrue(any(e["event"] == "autoscuttle" and "nuclei" in e["reason"] for e in d.events()))

    def test_extra_scanner_signatures_are_added(self):
        d = self.live(self.profile(HTTP.format(name="h") + '[scuttle]\nextra_scanners = ["RedTeamKit"]\n'))
        d.get("/", ua="redteamkit/2")
        self.assertTrue(any(e["event"] == "autoscuttle" for e in d.events()))

    def test_rate_threshold(self):
        d = self.live(self.profile(HTTP.format(name="h") + "[scuttle]\nrate_requests = 5\nrate_window = 30\n"))
        for _ in range(5):
            d.get("/")
        self.assertTrue(any(e["event"] == "autoscuttle" and "5 requests" in e["reason"] for e in d.events()))

    def test_ignore_source_keeps_serving_but_drops_that_source(self):
        d = self.live(self.profile(HTTP.format(name="h") + '[scuttle]\naction = "ignore-source"\nunknown_paths = 2\n'))
        d.get("/a"), d.get("/b")
        self.assertEqual(d.get("/"), "DOWN")  # 127.0.0.1 is now ignored: connection closed without an answer
        self.assertTrue(d.thread.is_alive())  # but the listener is still up for everyone else
        trips = [e for e in d.events() if e["event"] == "autoscuttle"]
        self.assertEqual([t["action"] for t in trips], ["ignore-source"])

    def test_log_only_records_once_and_keeps_answering(self):
        d = self.live(self.profile(HTTP.format(name="h") + '[scuttle]\naction = "log-only"\nunknown_paths = 2\n'))
        for p in ("/a", "/b", "/c", "/d"):
            d.get(p)
        self.assertEqual(d.get("/"), "home")
        trips = [e for e in d.events() if e["event"] == "autoscuttle"]
        self.assertEqual(len(trips), 1)  # once per source and kind of trip, though the count in the reason grows

    def test_a_long_scan_under_log_only_does_not_grow_what_the_decoy_remembers(self):
        d = self.live(self.profile(HTTP.format(name="h") + '[scuttle]\naction = "log-only"\nunknown_paths = 3\n'
                                   'rate_requests = 1000\nrate_window = 1\n'))
        with mock.patch.object(decoy, "MAX_SOURCES", 50):
            for i in range(400):  # paths and sources a scanner would spray, straight into the decision
                d.rt.check(f"2001:db8::{i:x}", unknown=f"/p{i}")
        self.assertEqual(len(d.rt.misses), 3)  # nothing more to learn past the threshold
        self.assertLessEqual(len(d.rt.recent), 51)

    def test_log_only_records_a_rate_trip_once_though_its_count_keeps_rising(self):
        d = self.live(self.profile(HTTP.format(name="h") + '[scuttle]\naction = "log-only"\nunknown_paths = 0\n'
                                   'rate_requests = 3\nrate_window = 30\n'))
        for _ in range(8):
            d.get("/")
        trips = [e for e in d.events() if e["event"] == "autoscuttle"]
        self.assertEqual(len(trips), 1, [t["reason"] for t in trips])

    def test_disabled_scuttle_never_trips(self):
        d = self.live(self.profile(HTTP.format(name="h") + "[scuttle]\nenabled = false\nunknown_paths = 1\n"))
        for p in ("/a", "/b", "/c"):
            d.get(p, ua="nmap")
        self.assertFalse(any(e["event"] == "autoscuttle" for e in d.events()))
        self.assertEqual(d.get("/"), "home")


TCP = '''schema = 2
kind = "tcp"
name = "t"
port = 0
framing = "{framing}"
greeting = "220 ready\\r\\n"
[[reply]]
match = "USER"
send = "331 pass\\r\\n"
event = "auth"
[[reply]]
match = "PASS"
secret = true
event = "auth"
send = "230 ok\\r\\n"
[[reply]]
match = "GET"
event = "hit"
bulk = "AKIA{{canary}}"
[[reply]]
match = "QUIT"
send = "221 bye\\r\\n"
close = true
[[reply]]
match = "*"
send = "500 ?\\r\\n"
[scuttle]
unknown_paths = 3
'''


class ConnectionLimitTests(Tmp):
    def test_connections_past_the_limit_are_closed_at_once_and_a_freed_slot_serves_again(self):
        with mock.patch.object(decoy, "MAX_CONNECTIONS", 3):
            d = self.live(self.profile(TCP.format(framing="line")))
            held = []
            for _ in range(3):  # three clients that connect and say nothing
                s = socket.create_connection(("127.0.0.1", d.port), timeout=3)
                self.assertEqual(s.recv(64), b"220 ready\r\n")
                held.append(s)
            extra = socket.create_connection(("127.0.0.1", d.port), timeout=3)
            self.assertEqual(extra.recv(64), b"")  # closed without a greeting: no thread was spent on it
            extra.close()
            held.pop().close()

            def served() -> bool:  # the slot frees once its thread sees the close; until then we are refused
                try:
                    return d.raw(b"QUIT\r\n", wait=0).startswith(b"220 ready")
                except OSError:
                    return False
            self.assertTrue(wait_for(served))
            for s in held:
                s.close()


class TcpDecoyTests(Tmp):
    def test_line_protocol_greeting_replies_and_close(self):
        d = self.live(self.profile(TCP.format(framing="line")))
        out = d.raw(b"USER bob\r\nPASS s3cret\r\nQUIT\r\nUSER never\r\n")
        self.assertEqual(out, b"220 ready\r\n331 pass\r\n230 ok\r\n221 bye\r\n")
        ev = d.events()
        self.assertEqual([e["event"] for e in ev], ["connect", "auth", "auth", "command"])
        self.assertEqual(ev[1]["args"], "bob")
        self.assertEqual(ev[2]["args"]["len"], 6)
        self.assertNotIn("s3cret", d.log.read_text())

    def test_resp_framing_like_redis_cli(self):
        d = self.live(self.profile(TCP.format(framing="resp")))
        out = d.raw(b"*2\r\n$3\r\nGET\r\n$6\r\nAKIAXX\r\n")
        self.assertEqual(out, b"220 ready\r\n$12\r\nAKIAAHTEST01\r\n")
        hit = [e for e in d.events() if e["event"] == "hit"][0]
        self.assertEqual((hit["verb"], hit["args"]), ("GET", "AKIAXX"))

    def test_unknown_commands_count_toward_autoscuttle(self):
        d = self.live(self.profile(TCP.format(framing="line")))
        d.raw(b"A\r\nB\r\nC\r\n")
        self.assertTrue(any(e["event"] == "autoscuttle" and "unknown" in e["reason"] for e in d.events()))
        self.assertTrue(wait_for(lambda: not d.thread.is_alive()))

    def test_an_overlong_line_drops_the_connection(self):
        d = self.live(self.profile(TCP.format(framing="line") + "[capture]\nmax_line = 64\n"))
        out = d.raw(b"USER " + b"x" * 500 + b"\r\nQUIT\r\n")
        self.assertEqual(out, b"220 ready\r\n")

    def test_nothing_a_client_sends_is_echoed(self):
        d = self.live(self.profile(TCP.format(framing="resp")))
        out = d.raw(b"ECHOME please\r\n*1\r\n$7\r\nECHOME2\r\n")
        self.assertNotIn(b"ECHOME", out)


def client_kexinit(kex="curve25519-sha256", enc="aes128-ctr", mac="hmac-sha2-256", comp="none") -> bytes:
    lists = [kex, "ssh-ed25519", enc, enc, mac, mac, comp, comp, "", ""]
    payload = bytes([20]) + b"\x00" * 16 + b"".join(struct.pack(">I", len(x)) + x.encode() for x in lists) \
        + b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - (len(payload) + 5) % 8
    pad += 8 if pad < 4 else 0
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


SSH = 'schema = 2\nkind = "ssh"\nname = "s"\nport = 0\nversion = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"\n'


class SshDecoyTests(Tmp):
    def test_kexinit_round_trip(self):
        pkt = ssh_decoy.build_kexinit(SSH_ALGORITHMS)
        length, pad = struct.unpack(">IB", pkt[:5])
        self.assertEqual(len(pkt), length + 4)
        self.assertEqual((len(pkt)) % 8, 0)
        kex = ssh_decoy.parse_kexinit(pkt[5:5 + length - 1 - pad])
        self.assertTrue(kex["kex"].startswith("curve25519-sha256"))

    def test_records_ident_and_hassh_then_hangs_up(self):
        d = self.live(self.profile(SSH))
        out = d.raw([b"SSH-2.0-TestClient_1.0\r\n", client_kexinit()])
        self.assertTrue(out.startswith(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"))
        self.assertEqual(out[len(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n") + 5], 20)  # our KEXINIT follows
        line = [e for e in d.events() if e["event"] == "handshake"][0]
        algos = "curve25519-sha256;aes128-ctr;hmac-sha2-256;none"
        self.assertEqual(line["ident"], "SSH-2.0-TestClient_1.0")
        self.assertEqual(line["hassh"], hashlib.md5(algos.encode()).hexdigest())
        self.assertEqual(line["hassh_algorithms"], algos)

    def test_non_ssh_traffic_is_a_probe(self):
        d = self.live(self.profile(SSH))
        d.raw(b"GET / HTTP/1.0\r\n\r\n", wait=0.1)
        self.assertEqual([e["event"] for e in d.events()], ["probe"])

    def test_a_scanner_ident_trips_autoscuttle(self):
        d = self.live(self.profile(SSH))
        d.raw([b"SSH-2.0-Nmap-SSH2-Hostkey\r\n", client_kexinit()])
        self.assertTrue(any(e["event"] == "autoscuttle" and "nmap" in e["reason"] for e in d.events()))

    def test_a_malformed_packet_is_recorded_not_fatal(self):
        d = self.live(self.profile(SSH))
        d.raw([b"SSH-2.0-x\r\n", b"\xff\xff\xff\xff\x00garbage"])
        line = [e for e in d.events() if e["event"] == "handshake"][0]
        self.assertIn("kex_error", line)
        s = socket.create_connection(("127.0.0.1", d.port), timeout=2)  # still serving
        self.assertTrue(s.recv(8).startswith(b"SSH-2.0"))
        s.close()
        time.sleep(0.05)


class HttpErrorPageTests(Tmp):
    def test_malformed_requests_and_unknown_methods_get_no_python_fingerprint(self):
        d = self.live(self.profile(HTTP.format(name="h")))
        for raw in (b"PROPFIND / HTTP/1.1\r\nHost: x\r\n\r\n", b"GARBAGE\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n"):
            with self.subTest(raw=raw):
                out = d.raw(raw)
                self.assertNotIn(b"Error code explanation", out)
                self.assertNotIn(b"Error response", out)
                self.assertNotIn(b"Python", out)
                self.assertIn(b"Server: nginx/1.18.0", out)
        probes = [e for e in d.events() if e["event"] == "probe"]
        self.assertEqual(len(probes), 3)
        self.assertEqual(probes[0]["method"], "PROPFIND")
        self.assertEqual(probes[0]["status"], 501)
