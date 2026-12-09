"""The local server: who may use it, how files get in, and that nothing is left behind."""
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
from app import PREFIX, make_server, sweep
from make_samples import scene


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.file = os.path.join(cls.dir.name, "office.pcap")
        scene("office-problems").save(cls.file)
        cls.server = make_server(0)
        cls.port, cls.state = cls.server.server_address[1], cls.server.state
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.state.close()
        assert not os.path.exists(cls.state.work), "temporary files were left behind"
        cls.dir.cleanup()

    def call(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        h = {"X-Token": self.state.token, **{k.replace("_", "-"): v for k, v in headers.items()}}
        c.request(method, path, json.dumps(body) if isinstance(body, dict) else body, h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, json.loads(data) if r.getheader("Content-Type").startswith("application/json") else data, r

    def wait(self):
        for _ in range(240):
            job = self.call("GET", "/api/status")[1]["job"]
            if job["ready"] or job["error"]:
                return job
            time.sleep(0.25)
        self.fail("the analysis did not finish")

    def test_only_this_page_may_use_it(self):
        self.assertEqual(self.call("GET", "/api/status")[0], 200)
        for bad in ({"X_Token": "wrong"}, {"X_Token": ""}, {"Host": "evil.example"}, {"Origin": "http://evil.example"}):
            self.assertEqual(self.call("GET", "/api/status", **bad)[0], 403, bad)
            self.assertEqual(self.call("POST", "/api/open-path", {"path": self.file}, **bad)[0], 403, bad)
        self.assertEqual(self.call("GET", "/", Host="evil.example")[0], 403)

    def test_page_is_self_contained(self):
        status, html, r = self.call("GET", "/")
        html = html.decode()
        self.assertEqual(status, 200)
        self.assertNotIn("{{", html)
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
        self.assertFalse(re.findall(r"""(?:src|href)=["']https?:|url\(["']?https?:|@import""", html))
        fonts = set(re.findall(r"/fonts/[\w-]+\.woff2", html))
        self.assertEqual(len(fonts), 5)
        for f in fonts:
            self.assertEqual(self.call("GET", f)[0], 200, f)
        for path in ("/app.py", "/fonts/../app.py", "/fonts/..%2fapp.py", "/api/nothing"):
            self.assertEqual(self.call("GET", path)[0], 404, path)

    def test_open_path_then_read(self):
        self.assertEqual(self.call("POST", "/api/open-path", {"path": f'"{self.file}"'})[0], 200)   # Windows copies paths with quotes
        self.assertTrue(self.wait()["ready"])
        self.assertEqual(len(self.call("GET", "/api/audit")[1]["finds"]), 6)
        page = self.call("GET", "/api/packets?lev=bad&limit=2")[1]
        self.assertEqual(len(page["rows"]), 2)
        one = self.call("GET", f"/api/packet?no={page['rows'][0]['no']}")[1]
        self.assertTrue(one["tokens"] and one["layers"])
        self.assertEqual(self.call("GET", "/api/packet?no=99999999")[0], 400)
        self.assertEqual(self.call("GET", "/api/packet?no=x")[0], 400)
        self.assertTrue(os.path.exists(self.file), "the user's own file must never be deleted")

    def test_upload_and_replace(self):
        with open(self.file, "rb") as f:
            data = f.read()
        self.assertEqual(self.call("POST", "/api/upload?name=..%5C..%5Cmine.pcap", data)[0], 200)
        self.assertEqual(self.wait()["name"], "mine.pcap")
        folder = self.state.capture.folder
        self.call("POST", "/api/cancel", {})
        self.assertFalse(os.path.exists(folder), "the copy must be deleted")
        self.assertIsNone(self.call("GET", "/api/status")[1]["job"])
        self.assertEqual(self.call("GET", "/api/audit")[0], 400)

    def test_wrong_files_are_explained(self):
        for path, body in (("/api/open-path", {"path": "nope.pcap"}), ("/api/open-path", {"path": __file__}), ("/api/open-path", {"path": ""}),
                           ("/api/upload?name=a.exe", b"x"), ("/api/upload?name=a.pcap", b"")):
            status, out, _ = self.call("POST", path, body)
            self.assertEqual(status, 400, path)
            self.assertTrue(out["error"])
        self.call("POST", "/api/upload?name=a.pcap", b"this is not a capture")
        self.assertTrue(self.wait()["error"])

    def test_cancel_while_working(self):
        self.call("POST", "/api/open-path", {"path": self.file})
        folder = self.state.capture.folder
        self.assertEqual(self.call("POST", "/api/cancel", {})[0], 200)
        self.assertFalse(os.path.exists(folder))
        self.assertTrue(os.path.exists(self.file))

    def test_killed_run_is_cleaned_by_the_next_one(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        p = subprocess.Popen([sys.executable, "-u", "-c", "import app; s = app.State(); print(s.work); input()"], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        work = p.stdout.readline().strip()
        self.assertTrue(os.path.basename(work).startswith(PREFIX))
        sweep()
        self.assertTrue(os.path.isdir(work), "a running app must not lose its files")
        p.kill()
        p.communicate()
        sweep()
        self.assertFalse(os.path.exists(work))
        self.assertTrue(os.path.isdir(self.state.work))


if __name__ == "__main__":
    unittest.main()
