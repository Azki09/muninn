"""Recording from the app, with a stand-in for dumpcap: start, stop, save, discard and the ways it can fail."""
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
from app import make_server
from engine.live import Live, _old_list, explain
from engine.tools import Tools
from make_samples import scene

FAKE = os.path.join(HERE, "fake_dumpcap.py")


class LiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.sample = os.path.join(cls.dir.name, "sample.pcap")
        scene("office-problems").save(cls.sample)
        cls.server = make_server(0)
        cls.port, cls.state = cls.server.server_address[1], cls.server.state
        cls.state.tools.env["FAKE_SAMPLE"] = cls.sample
        cls.state.tools.dumpcap = FAKE
        cls.state.tools.dumpcap_cmd = lambda: [sys.executable, FAKE]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.state.close()
        assert not os.path.exists(cls.state.work), "temporary files were left behind"
        cls.dir.cleanup()

    def setUp(self):
        self.state.tools.env.pop("FAKE_MODE", None)

    def tearDown(self):
        live = self.state.live
        if live and live.running:
            live.stop(discard=True)
            live.kill()

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        c.request(method, path, json.dumps(body) if body is not None else None, {"X-Token": self.state.token})
        r = c.getresponse()
        data = json.loads(r.read())
        c.close()
        return r.status, data

    def start(self, **kw):
        body = {"iface": "\\Device\\Fake_Wifi", "from": "normal", "secs": 0, "permit": True, "save": False}
        body.update(kw)
        return self.call("POST", "/api/live-start", body)

    def until(self, test, what, limit=60):
        end = time.time() + limit
        while time.time() < end:
            s = self.call("GET", "/api/status")[1]
            if test(s):
                return s
            time.sleep(0.2)
        self.fail(f"waited too long for: {what}")

    def test_interfaces_and_activity(self):
        status, out = self.call("GET", "/api/interfaces")
        self.assertEqual(status, 200)
        byname = {i["name"]: i for i in out["list"]}
        self.assertEqual(byname["Wi-Fi"]["real"], ["192.168.1.42"], "link-local addresses are not real ones")
        self.assertEqual(byname["Ethernet 2"]["real"], [])
        self.assertTrue(byname["Loopback"]["loopback"])
        self.assertTrue(out["folder"].endswith("captures"))
        rates = self.call("GET", "/api/activity")[1]
        self.assertGreater(rates["\\Device\\Fake_Wifi"], 0)
        self.assertEqual(rates["\\Device\\Fake_Off"], 0)

    def test_permission_and_choices_are_checked(self):
        before = self.state.live
        self.assertEqual(self.start(permit=False)[0], 400)
        self.assertEqual(self.call("POST", "/api/live-start", {"iface": "\\Device\\Nope", "permit": True})[0], 400)
        self.assertEqual(self.start(secs=-5)[0], 400)
        self.assertEqual(self.start(secs=10 ** 9)[0], 400)
        self.assertIs(self.state.live, before, "nothing was started")

    def test_record_stop_and_analyze(self):
        status, out = self.start()
        self.assertEqual(status, 200, out)
        self.assertIsNone(out["file"], "not saved: no path is shown")
        s = self.until(lambda s: s["live"]["packets"] > 0, "the packet counter")
        self.assertEqual(self.call("POST", "/api/open-path", {"path": self.sample})[0], 400, "a file cannot be opened while recording")
        self.assertEqual(self.start()[0], 400, "only one recording at a time")
        self.call("POST", "/api/live-stop", {})
        s = self.until(lambda s: s["job"] and s["job"]["ready"], "the analysis")
        self.assertEqual(s["live"]["phase"], "handed")
        audit = self.call("GET", "/api/audit")[1]
        self.assertTrue(audit["finds"])
        self.assertEqual(audit["live"]["iface"], "Wi-Fi")
        self.assertTrue(audit["live"]["stopped"] and audit["live"]["consent"])
        self.assertTrue(any("normal connection" in x for x in audit["limits"]))
        temp = os.path.dirname(self.state.live.path)
        self.assertTrue(temp.startswith(self.state.work))
        self.call("POST", "/api/cancel", {})
        self.assertFalse(os.path.exists(temp), "an unsaved recording is deleted with its analysis")

    def test_saved_recording_stays(self):
        folder = os.path.join(self.dir.name, "new", "audits")
        self.assertEqual(self.start(save=True, folder=f'"{folder}"', secs=1, **{"from": "mirror"})[0], 200)
        s = self.until(lambda s: s["job"] and s["job"]["ready"] and s["live"]["phase"] == "handed", "the automatic stop")
        path = s["live"]["file"]
        self.assertEqual(os.path.dirname(path), folder, "the folder is created when missing")
        self.assertRegex(os.path.basename(path), r"^audit-\d{4}-\d\d-\d\d_\d{4}-WiFi\.pcapng$")
        audit = self.call("GET", "/api/audit")[1]
        self.assertFalse(audit["live"]["stopped"], "it stopped by itself")
        self.assertFalse(any("normal connection" in x for x in audit["limits"]))
        self.call("POST", "/api/cancel", {})
        self.assertTrue(os.path.exists(path), "a saved recording is the user's file")
        self.assertEqual(self.start(save=True, folder=folder, secs=1)[0], 200)
        s = self.until(lambda s: s["live"]["phase"] == "handed", "the second recording")
        self.assertNotEqual(s["live"]["file"], path, "a second recording in the same minute gets its own name")

    def test_discard_deletes_even_a_saved_file(self):
        folder = os.path.join(self.dir.name, "discard")
        self.start(save=True, folder=folder)
        self.until(lambda s: s["live"]["packets"] > 0, "the packet counter")
        path = self.state.live.path
        self.call("POST", "/api/live-stop", {"discard": True})
        self.until(lambda s: s["live"]["phase"] == "discarded", "the discard")
        self.assertFalse(os.path.exists(path))

    def test_nothing_arrives(self):
        self.state.tools.env["FAKE_MODE"] = "empty"
        self.start()
        self.call("POST", "/api/live-stop", {})
        s = self.until(lambda s: s["live"]["phase"] == "error", "the error")
        self.assertIn("Nothing was recorded", s["live"]["error"])
        self.assertFalse(os.path.exists(self.state.live.path))

    def test_dumpcap_fails(self):
        self.state.tools.env["FAKE_MODE"] = "fail"
        self.start(save=True, folder=os.path.join(self.dir.name, "fail"))
        s = self.until(lambda s: s["live"]["phase"] == "error", "the error")
        self.assertIn("not available any more", s["live"]["error"])
        self.assertFalse(os.path.exists(self.state.live.path), "an empty file must not stay in the user's folder")

    def test_command(self):
        iface = dict(id="\\Device\\X", name="X", real=[])
        tools = type("T", (), {"dumpcap_cmd": lambda self: ["dumpcap"]})()
        normal = Live(tools, iface, False, 600, "out.pcapng", False, "", None).command()
        self.assertEqual(normal, ["dumpcap", "-i", "\\Device\\X", "-w", "out.pcapng", "-a", "filesize:500000", "-a", "duration:600", "-p"])
        mirror = Live(tools, iface, True, 0, "out.pcapng", False, "", None).command()
        self.assertNotIn("-p", mirror)
        self.assertFalse(any(a.startswith("duration") for a in mirror), "until I stop: only the size limit")

    def test_older_wireshark(self):
        # dumpcap before 4.2 lists interfaces as tab-separated lines, not JSON (copied from Debian 12, Wireshark 4.0)
        old = "1. eth0\t\t\t0\t172.17.0.2\tnetwork\t\n2. any\t\t\t0\t\tnetwork\t\n3. lo\t\tLoopback\t0\t127.0.0.1,::1\tloopback\t\n"
        got = _old_list(old)
        self.assertEqual(list(got[0]), ["eth0"])
        self.assertEqual(got[2]["lo"], dict(vendor_description="", friendly_name="Loopback", addrs=["127.0.0.1", "::1"],
                                            loopback=True, extcap=False))
        self.assertIsNone(_old_list("dumpcap: something went wrong"))
        # before 4.2 the column fields had capitals; the new spelling returns nothing there
        tools = Tools.__new__(Tools)
        tools.version = "4.0.17"
        self.assertEqual(tools.column("_ws.col.info"), "_ws.col.Info")
        self.assertEqual(tools.column("ip.src"), "ip.src")
        tools.version = "4.2.0"
        self.assertEqual(tools.column("_ws.col.info"), "_ws.col.info")
        self.assertNotIn("nothing", explain(""))


if __name__ == "__main__":
    unittest.main()
