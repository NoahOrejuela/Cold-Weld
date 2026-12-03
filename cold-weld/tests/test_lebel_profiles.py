"""Profiles and hives: what loads, what is refused, and that every mistake names its file."""
from lebel_helpers import HTTP, ROOT, Tmp, prof

V1 = 'name = "svc"\nport = 9000\nbanner = "nginx/1.18.0"\n[[route]]\npath = "/"\nbody = "x-{canary}"\n'


class ProfileTests(Tmp):
    def test_a_cold_weld_0_18_profile_still_loads_as_http(self):
        p = self.profile(V1, canary="CWOLD01")
        self.assertEqual((p.kind, p.port, p.banner, p.routes[0].body), ("http", 9000, "nginx/1.18.0", "x-CWOLD01"))

    def test_schema_1_cannot_declare_another_kind(self):
        with self.assertRaisesRegex(prof.ProfileError, "schema 1 profiles are HTTP only"):
            self.profile('kind = "tcp"\nport = 1\ngreeting = "hi"\n')

    def test_an_unknown_setting_is_an_error_not_a_silent_default(self):
        with self.assertRaisesRegex(prof.ProfileError, r"bad.toml route #1: unknown setting.*stauts"):
            self.profile('port = 1\n[[route]]\npath = "/"\nstauts = 404\n', name="bad.toml")

    def test_a_missing_port_names_the_file(self):
        with self.assertRaisesRegex(prof.ProfileError, "noport.toml.*port"):
            self.profile('[[route]]\npath = "/"\n', name="noport.toml")

    def test_a_route_must_start_with_a_slash(self):
        with self.assertRaisesRegex(prof.ProfileError, "must start with '/'"):
            self.profile('port = 1\n[[route]]\npath = "admin"\n')

    def test_a_header_with_a_line_break_is_refused(self):
        with self.assertRaisesRegex(prof.ProfileError, "line break"):
            self.profile('port = 1\n[headers]\nX = "a\\r\\nSet-Cookie: x"\n[[route]]\npath = "/"\n')

    def test_resp_bulk_and_array_lengths_follow_the_filled_canary(self):
        p = self.profile('schema = 2\nkind = "tcp"\nport = 1\nframing = "resp"\n'
                         '[[reply]]\nmatch = "GET"\nbulk = "k-{canary}"\n'
                         '[[reply]]\nmatch = "KEYS"\narray = ["a", "{canary}"]\n', canary="ABCDEFGHIJ")
        self.assertEqual(p.reply_for("get").send, "$12\r\nk-ABCDEFGHIJ\r\n")
        self.assertEqual(p.reply_for("KEYS").send, "*2\r\n$1\r\na\r\n$10\r\nABCDEFGHIJ\r\n")

    def test_a_reply_takes_one_of_send_bulk_array(self):
        with self.assertRaisesRegex(prof.ProfileError, "only one of"):
            self.profile('schema = 2\nkind = "tcp"\nport = 1\n[[reply]]\nmatch = "X"\nsend = "a"\nbulk = "b"\n')

    def test_ssh_version_must_be_ssh2(self):
        with self.assertRaisesRegex(prof.ProfileError, "SSH-2.0-"):
            self.profile('schema = 2\nkind = "ssh"\nport = 1\nversion = "OpenSSH"\n')

    def test_tls_files_must_exist(self):
        with self.assertRaisesRegex(prof.ProfileError, r"\[tls\].*cert"):
            self.profile('port = 1\n[tls]\ncert = "nope.crt"\nkey = "nope.key"\n[[route]]\npath = "/"\n')

    def test_a_profile_canary_overrides_the_hive_canary(self):
        p = self.profile('canary = "OWNID123"\n' + V1, canary="HIVEID99")
        self.assertEqual(p.canary, "OWNID123")
        self.assertEqual(p.routes[0].body, "x-OWNID123")

    def test_every_bundled_template_loads(self):
        for path in sorted((ROOT / "lebel" / "templates").glob("*.toml")):
            if path.name == "hive.toml":
                continue
            with self.subTest(template=path.name):
                p = prof.load_profile(path, "AHTEMPLATE1")
                self.assertNotIn("{canary}", repr(p.routes) + repr(p.replies) + p.greeting)


class HiveTests(Tmp):
    def test_a_hive_reads_hive_toml_and_every_profile(self):
        self.write("hive.toml", 'name = "lab"\nbind = "127.0.0.2"\nlog = "t.jsonl"\ncanary = "LABCANARY1"\n'
                                '[scuttle]\naction = "ignore-source"\nunknown_paths = 3\n')
        self.write("a.toml", HTTP.format(name="a").replace("port = 0", "port = 9001"))
        self.write("b.toml", HTTP.format(name="b").replace("port = 0", "port = 9002"))
        hive = prof.load_hive(self.tmp)
        self.assertEqual((hive.name, hive.bind, hive.canary), ("lab", "127.0.0.2", "LABCANARY1"))
        self.assertEqual(hive.log, str(self.tmp / "t.jsonl"))
        self.assertEqual([p.name for p in hive.profiles], ["a", "b"])
        self.assertTrue(all(p.scuttle.action == "ignore-source" and p.scuttle.unknown_paths == 3
                            for p in hive.profiles))

    def test_command_line_overrides_win(self):
        self.write("hive.toml", 'bind = "127.0.0.2"\ncanary = "LABCANARY1"\n')
        self.write("a.toml", HTTP.format(name="a"))
        hive = prof.load_hive(self.tmp, bind="127.0.0.9", canary="CLICANARY9", log="/tmp/x.jsonl", scuttle=False)
        self.assertEqual((hive.bind, hive.canary, hive.log), ("127.0.0.9", "CLICANARY9", "/tmp/x.jsonl"))
        self.assertFalse(hive.profiles[0].scuttle.enabled)

    def test_a_profile_scuttle_table_overrides_the_hive_default_per_key(self):
        self.write("hive.toml", '[scuttle]\naction = "log-only"\nunknown_paths = 9\n')
        self.write("a.toml", HTTP.format(name="a") + '[scuttle]\nunknown_paths = 2\n')
        p = prof.load_hive(self.tmp).profiles[0]
        self.assertEqual((p.scuttle.action, p.scuttle.unknown_paths), ("log-only", 2))

    def test_without_a_canary_one_is_minted(self):
        self.write("a.toml", HTTP.format(name="a"))
        hive = prof.load_hive(self.tmp)
        self.assertTrue(hive.minted_canary)
        self.assertRegex(hive.canary, r"^LB[0-9A-F]{10}$")

    def test_a_short_canary_is_refused(self):
        self.write("a.toml", HTTP.format(name="a"))
        with self.assertRaisesRegex(prof.ProfileError, "6-64 letters or digits"):
            prof.load_hive(self.tmp, canary="abc")

    def test_two_decoys_on_one_port_is_an_error(self):
        self.write("a.toml", HTTP.format(name="a").replace("port = 0", "port = 9001"))
        self.write("b.toml", HTTP.format(name="b").replace("port = 0", "port = 9001"))
        with self.assertRaisesRegex(prof.ProfileError, "both use port 9001"):
            prof.load_hive(self.tmp, canary="AHTEST0001")

    def test_max_decoys_is_enforced(self):
        self.write("hive.toml", "max_decoys = 1\n")
        self.write("a.toml", HTTP.format(name="a").replace("port = 0", "port = 9001"))
        self.write("b.toml", HTTP.format(name="b").replace("port = 0", "port = 9002"))
        with self.assertRaisesRegex(prof.ProfileError, "max_decoys = 1"):
            prof.load_hive(self.tmp)

    def test_an_empty_folder_is_a_named_error(self):
        with self.assertRaisesRegex(prof.ProfileError, "no profiles"):
            prof.load_hive(self.tmp)
