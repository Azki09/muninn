"""Each sample must give exactly the findings it was built with: none missing and no false alarms.

    python -m unittest discover tests
"""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
from engine.analyze import Capture            # noqa: E402
from engine.tools import Tools                # noqa: E402
from engine.translate import layers, read_line  # noqa: E402
from make_samples import EVIL, PASSWORD, PC, SCENES, scene  # noqa: E402

# sample -> {kind of finding: level}
EXPECT = {
    "office-clean": {},
    "office-problems": {"arp": "bad", "cred": "bad", "scan": "warn", "beacon": "warn", "llmnr": "low", "tls": "low"},
    "arp-spoof": {"arp": "bad"},
    "address-moved": {},
    "ftp-login": {"cred": "bad"},
    "ftp-anonymous": {"cred": "low"},
    "http-login": {"cred": "bad"},
    "mail-login": {"cred": "bad"},
    "telnet": {"remote": "bad"},
    "port-scan": {"scan": "warn"},
    "network-sweep": {"asweep": "warn"},
    "beacon": {"beacon": "warn"},
    "rogue-dhcp": {"dhcp": "warn"},
    "odd-dns": {"dns": "warn"},
    "dns-tunnel": {"tunnel": "warn"},
    "name-poisoning": {"poison": "bad", "llmnr": "low"},
    "old-tls": {"tls": "low"},
}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.tools = Tools(cls.dir)
        if not cls.tools.tshark:
            raise unittest.SkipTest("tshark is not installed")
        cls.files, cls.caps = {}, {}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def open(self, name, fresh=False, **k):
        if name not in self.files:
            self.files[name] = os.path.join(self.dir, name + ".pcap")
            scene(name).save(self.files[name])
        if fresh or name not in self.caps:
            cap = Capture(self.tools, self.files[name], name, tempfile.mkdtemp(dir=self.dir), **k)
            cap.analyze()
            if fresh:
                return cap
            self.caps[name] = cap
        return self.caps[name]


class Findings(Base):
    def test_each_sample(self):
        self.assertEqual(set(SCENES), set(EXPECT))
        for name, want in EXPECT.items():
            with self.subTest(name):
                got = {f["id"].split(":")[0]: f["v"] for f in self.open(name).result["finds"]}
                self.assertEqual(got, want)

    def test_every_finding_has_evidence(self):
        for name in EXPECT:
            cap = self.open(name)
            for i, e in enumerate(cap.result["events"]):
                with self.subTest(f"{name}: {e['title']}"):
                    self.assertGreater(cap.packets(ev=i)["total"], 0)
                    self.assertIsNotNone(cap.packet(e["no"]))
            for f in cap.result["finds"]:
                self.assertIn("ev", f)

    def test_spoofing_names_the_right_device(self):
        r = self.open("office-problems").result
        f = next(f for f in r["finds"] if f["id"].startswith("arp"))
        self.assertIn(EVIL, f["who"])
        self.assertIn(PC, f["who"])
        self.assertEqual(r["gateways"], ["192.168.1.1"])
        self.assertIn("went to that second device", f["saw"])

    def test_scan_numbers(self):
        f = next(f for f in self.open("port-scan").result["finds"])
        self.assertIn("214 different ports", f["saw"])
        self.assertIn("21, 445 and 5000", f["saw"])

    def test_passwords_never_leave_the_engine(self):
        for name in ("ftp-login", "http-login", "mail-login", "telnet", "office-problems"):
            with self.subTest(name):
                cap = self.open(name)
                self.assertNotIn(PASSWORD, json.dumps(cap.result))
                db = sqlite3.connect(cap.db)
                text = json.dumps(db.execute("SELECT * FROM pk").fetchall())
                nos = [x[0] for x in db.execute("SELECT no FROM pk WHERE lev='bad' AND kind NOT IN ('arp-r','tls-ch') LIMIT 60")]
                db.close()
                for secret in (PASSWORD, "YWRtaW46VHIwdWI0ZG9yLWRlbW8="):
                    self.assertNotIn(secret, text)
                if name != "office-problems":
                    for no in nos:
                        shown = json.dumps(layers(self.tools, cap.path, no))
                        self.assertNotIn(PASSWORD, shown)
                        self.assertNotIn("YWRtaW46VHIwdWI0ZG9yLWRlbW8=", shown)

    def test_splitting_gives_the_same_result(self):
        one = self.open("office-problems").result
        cap = self.open("office-problems", fresh=True, split_bytes=0, split_packets=700)
        two = cap.result
        self.assertEqual(one["packets"], two["packets"])
        self.assertEqual([(f["id"], f["saw"]) for f in one["finds"]], [(f["id"], f["saw"]) for f in two["finds"]])
        self.assertEqual(cap.packet(two["packets"])["no"], two["packets"])


class Files(Base):
    def test_damaged_file_is_read_as_far_as_possible(self):
        self.open("ftp-login")
        bad = os.path.join(self.dir, "cut.pcap")
        with open(self.files["ftp-login"], "rb") as a, open(bad, "wb") as b:
            b.write(a.read()[:-30])
        cap = Capture(self.tools, bad, "cut.pcap", tempfile.mkdtemp(dir=self.dir))
        cap.analyze()
        self.assertIn("damaged", cap.result["limits"][0])

    def test_wrong_file_gives_a_readable_error(self):
        bad = os.path.join(self.dir, "notes.pcap")
        with open(bad, "w") as f:
            f.write("this is not a capture")
        cap = Capture(self.tools, bad, "notes.pcap", tempfile.mkdtemp(dir=self.dir))
        cap._run()
        self.assertIn("does not look like a capture file", cap.error)


class Translator(Base):
    def test_lines(self):
        got = dict(read_line("49152 → 3389 [SYN] Seq=0 Win=1024 Len=0 MSS=1460"))
        self.assertIn("Remote Desktop", got["49152 → 3389"])
        self.assertIn("Can we talk", got["[SYN]"])
        self.assertIn("Nmap", got["Win=1024"])

    def test_every_packet_has_plain_words(self):
        rows = self.open("office-problems").packets(limit=10_000)["rows"]
        self.assertFalse([r for r in rows if not r["plain"]])
        self.assertFalse([r["proto"] for r in rows if "no translation" in r["plain"]])

    def test_search(self):
        cap = self.open("office-problems")
        self.assertEqual(cap.packets(q="port 21")["total"], cap.packets(q="port 21", dev=PC)["total"] + 2)
        self.assertEqual(cap.packets(q="%")["total"], 0)
        self.assertGreater(cap.packets(q="ftp user")["total"], 0)


if __name__ == "__main__":
    unittest.main()
