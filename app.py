#!/usr/bin/env python3
"""Muninn: the memory of your network, in plain words.

Record your network or open a Wireshark capture, and get a network audit a beginner can read.

    python app.py [capture.pcapng] [--port 8737] [--no-browser] [--version]

Only the Python standard library and an installed Wireshark (tshark) are needed.
The page is served to this computer only, and nothing is sent anywhere.
"""
import argparse
import glob
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from engine import live as rec
from engine.analyze import Capture
from engine.tools import NO_WINDOW, ToolError, Tools
from engine.translate import layers, read_line

APP_NAME = "Muninn"               # Odin's raven of memory
VERSION = "1.0.0"
PREFIX = "muninn-"
HERE = os.path.dirname(os.path.abspath(__file__))
KINDS = (".pcap", ".pcapng", ".cap", ".pcap.gz", ".pcapng.gz", ".ntar", ".dmp")
CAPTURES = os.path.join(HERE, "captures")      # where recordings are saved unless the user picks another folder
NEED_FREE = 600_000_000                         # a recording can reach 500 MB
# The classic folder window. It runs in its own Python process because tkinter needs a main thread of its own.
PICKER = ("import sys, tkinter, tkinter.filedialog as f\n"
          "r = tkinter.Tk(); r.withdraw(); r.attributes('-topmost', True)\n"
          "sys.stdout.write(f.askdirectory(parent=r, initialdir=sys.argv[1], title=sys.argv[2], mustexist=False) or '')\n")
CSP = "default-src 'none'; script-src 'nonce-{n}'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


def hold(path, mode):
    """Open and lock a file. Returns None if it is missing or a running app holds it. The system frees the lock even if the app is killed."""
    try:
        f = open(path, mode)
    except OSError:
        return None
    try:
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        f.close()
        return None


def sweep():
    """Delete what earlier runs left when they were killed: copies of captures should not stay on the disk."""
    for folder in glob.glob(os.path.join(glob.escape(tempfile.gettempdir()), PREFIX + "*")):
        f = hold(os.path.join(folder, "lock"), "r+")
        if f:
            f.close()
            shutil.rmtree(folder, ignore_errors=True)


class State:
    def __init__(self):
        sweep()
        self.work = tempfile.mkdtemp(prefix=PREFIX)               # everything the app writes lives here and is deleted at the end
        self.held = hold(os.path.join(self.work, "lock"), "w")
        self.tools = Tools(self.work)
        self.token = secrets.token_urlsafe(32)
        self.capture = None
        self.live = None
        self.closing = False
        self.lock = threading.Lock()

    def open(self, path, name, folder=None, meta=None):
        self.tools.check()
        cap = Capture(self.tools, path, name, folder or tempfile.mkdtemp(dir=self.work), meta=meta)
        with self.lock:
            old, self.capture = self.capture, cap
            cap.start()
        if old:
            old.close()

    def recording(self):
        return bool(self.live and self.live.running)

    def not_recording(self):
        if self.recording():
            raise ToolError("A recording is running. Stop it first.")

    # ---- recording

    def start_live(self, b):
        self.tools.check()
        self.tools.need_dumpcap()
        if b.get("permit") is not True:
            raise ToolError("Confirm first that you own this network or have permission to audit it.")
        iface = next((i for i in rec.interfaces(self.tools) if i["id"] == b.get("iface")), None)
        if not iface:
            raise ToolError("That interface is not available any more. Choose another one.")
        secs = int(b.get("secs", 600))
        if not 0 <= secs <= rec.MAX_SECS:
            raise ToolError("Choose a length between 1 minute and 30 days, or 'until I stop'.")
        stamp = time.strftime("%Y-%m-%d_%H%M")
        if b.get("save"):
            folder = os.path.abspath(os.path.expanduser(str(b.get("folder") or CAPTURES).strip().strip('"')))
            try:
                os.makedirs(folder, exist_ok=True)
            except OSError as e:
                raise ToolError(f"That folder could not be used ({e.strerror}). Choose another one.")
        else:
            folder = tempfile.mkdtemp(dir=self.work)          # deleted with the analysis, or when the app closes
        if shutil.disk_usage(folder).free < NEED_FREE:
            raise ToolError("There is not enough free space in that folder. A recording can take up to 500 MB.")
        base = f"audit-{stamp}-{re.sub(r'[^A-Za-z0-9]+', '', iface['name'])[:24] or 'capture'}"
        path, n = os.path.join(folder, base + ".pcapng"), 2
        while os.path.exists(path):
            path, n = os.path.join(folder, f"{base}-{n}.pcapng"), n + 1
        try:
            open(path, "xb").close()                          # proves the folder is writable, and claims the name
        except OSError as e:
            raise ToolError(f"The app cannot write in that folder ({e.strerror}). Choose another one.")
        consent = time.strftime("%Y-%m-%dT%H:%M:%S")
        live = rec.Live(self.tools, iface, b.get("from") == "mirror", secs, path, bool(b.get("save")), consent, self._ended)
        with self.lock:
            if self.recording():
                os.remove(path)
                raise ToolError("A recording is already running.")
            self.live = live
            try:
                live.start()
            except OSError as e:
                live.phase, live.error = "error", rec.explain(str(e))
                self._drop(live)
                raise ToolError(live.error)
        return live.status()

    def _drop(self, live):
        """Delete what a recording wrote. A temporary folder goes with it."""
        try:
            os.remove(live.path)
        except OSError:
            pass
        if not live.saved:
            shutil.rmtree(os.path.dirname(live.path), ignore_errors=True)

    def _ended(self, live):
        """dumpcap has stopped: by itself, by the Stop button, or because it failed."""
        if live.discarded:
            live.phase = "discarded"
            return self._drop(live)
        if self.closing:                       # the app is closing: a saved recording stays, nothing gets analyzed
            live.phase = "stopped"
            return
        if live.packets == 0 and live.size() < 4096:
            err = rec._first("\n".join(live.log))
            live.error = rec.explain(err) if live.code and not live.stopping else \
                "Nothing was recorded: no packets reached this interface. Check that it is the one connected to the network."
            live.phase = "error"
            return self._drop(live)
        meta = dict(iface=live.iface["name"], mirror=live.promisc, consent=live.consent, stopped=live.stopping,
                    saved=live.path if live.saved else None, began=live.began, ended=live.ended)
        try:
            self.open(live.path, os.path.basename(live.path), None if live.saved else os.path.dirname(live.path), meta)
            live.phase = "handed"
        except ToolError as e:
            live.phase, live.error = "error", str(e)

    def open_path(self, text):
        self.not_recording()
        path = os.path.abspath(os.path.expanduser(text.strip().strip('"')))
        if not os.path.isfile(path):
            raise ToolError("There is no file with that path. Check it and try again.")
        if not path.lower().endswith(KINDS):
            raise ToolError("That is not a capture file. Use a .pcap or .pcapng file.")
        self.open(path, os.path.basename(path))

    def close(self):
        self.closing = True
        if self.live:
            self.live.discarded = self.live.discarded or not self.live.saved
            self.live.stop()
            self.live.kill()
        if self.capture:
            self.capture.close()
        if self.held:
            self.held.close()
        shutil.rmtree(self.work, ignore_errors=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "Muninn"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 120

    @property
    def state(self):
        return self.server.state

    def log_message(self, *a):
        pass

    # ---- safety: only this computer, only this page

    def allowed(self, api):
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host", "") not in hosts:                              # stops DNS rebinding
            return False
        origin = self.headers.get("Origin")
        if origin and origin not in {"http://" + h for h in hosts}:
            return False
        return not api or hmac.compare_digest(self.headers.get("X-Token", "").encode(), self.state.token.encode())

    def send(self, code, body, kind="application/json", extra=()):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + ("; charset=utf-8" if kind.startswith(("text", "application/json")) else ""))
        self.send_header("Content-Length", str(len(data)))
        for k, v in (("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), *extra):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def fail(self, code, text):
        self.close_connection = True                                               # an unread body must not be taken for the next request
        self.send(code, {"error": text}, extra=[("Connection", "close")])

    def do_GET(self):
        url = urlsplit(self.path)
        api = url.path.startswith("/api/")
        if not self.allowed(api):
            return self.fail(403, "Not allowed. Open the page from the address the app printed.")
        if url.path == "/":
            return self.page()
        m = re.fullmatch(r"/fonts/([\w-]+\.woff2)", url.path)
        if m and os.path.isfile(os.path.join(HERE, "fonts", m.group(1))):
            with open(os.path.join(HERE, "fonts", m.group(1)), "rb") as f:
                return self.send(200, f.read(), "font/woff2")
        if not api:
            return self.fail(404, "Not found")
        self.answer(getattr(self, "get_" + url.path[5:].replace("-", "_"), None), {k: v[0] for k, v in parse_qs(url.query).items()})

    def do_POST(self):
        url = urlsplit(self.path)
        if not url.path.startswith("/api/") or not self.allowed(True):
            return self.fail(403, "Not allowed. Open the page from the address the app printed.")
        self.answer(getattr(self, "post_" + url.path[5:].replace("-", "_"), None), {k: v[0] for k, v in parse_qs(url.query).items()})

    def answer(self, fn, args):
        if not fn:
            return self.fail(404, "Not found")
        try:
            self.send(200, fn(args))
        except ToolError as e:
            self.fail(400, str(e))
        except (ValueError, KeyError):
            self.fail(400, "The request was not valid.")
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except (OSError, subprocess.SubprocessError) as e:
            self.fail(500, f"It could not be done: {e}")

    def body_json(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > 100_000:
            raise ValueError
        return json.loads(self.rfile.read(n) or b"{}")

    def page(self):
        nonce = secrets.token_urlsafe(16)
        with open(os.path.join(HERE, "index.html"), encoding="utf-8") as f:
            html = f.read()
        html = html.replace("{{NONCE}}", nonce).replace("{{TOKEN}}", self.state.token).replace("{{APP}}", APP_NAME)
        self.send(200, html.encode(), "text/html", [("Content-Security-Policy", CSP.format(n=nonce))])

    # ---- api

    def ready(self):
        cap = self.state.capture
        if not cap or not cap.result:
            raise ToolError("Open a capture first.")
        return cap

    def get_status(self, a):
        t, cap, live = self.state.tools, self.state.capture, self.state.live
        return {"tshark": t.version, "wireshark": bool(t.wireshark), "dumpcap": bool(t.dumpcap),
                "job": cap.status() if cap else None, "live": live.status() if live else None}

    # ---- recording

    def get_interfaces(self, a):
        return {"list": rec.interfaces(self.state.tools), "folder": CAPTURES}

    def get_activity(self, a):
        return rec.activity(self.state.tools) if self.state.tools.dumpcap else {}

    def post_live_start(self, a):
        return self.state.start_live(self.body_json())

    def post_live_stop(self, a):
        live = self.state.live
        if not live:
            raise ToolError("Nothing is being recorded.")
        live.stop(bool(self.body_json().get("discard")))
        return {"ok": True}

    def post_browse(self, a):
        """Show the system's own folder window and return the folder picked, or an empty text."""
        start = str(self.body_json().get("folder") or CAPTURES)
        while start and not os.path.isdir(start) and os.path.dirname(start) != start:
            start = os.path.dirname(start)
        try:
            r = subprocess.run([sys.executable, "-I", "-c", PICKER, start or HERE, "Where to save the capture"],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=900)
        except subprocess.TimeoutExpired:
            return {"folder": ""}
        if r.returncode:
            raise ToolError("The folder window is not available on this computer. Type the folder in the box instead.")
        out = r.stdout.decode("utf-8", "replace").strip()
        return {"folder": os.path.normpath(out) if out else ""}

    def post_reveal(self, a):
        """Show the saved recording in the file manager."""
        live = self.state.live
        path = live.path if live and live.saved else None
        if not path or not os.path.exists(path):
            raise ToolError("The file is not there any more.")
        if sys.platform == "win32":
            subprocess.Popen(f'explorer /select,"{path}"')
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", path])
        else:
            subprocess.Popen(["xdg-open", os.path.dirname(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"ok": True}

    def get_audit(self, a):
        return self.ready().result

    def get_packets(self, a):
        return self.ready().packets(max(0, int(a.get("offset", 0))), max(1, min(500, int(a.get("limit", 100)))), a.get("q", "")[:200], a.get("lev", ""), int(a["ev"]) if a.get("ev") else None, a.get("dev", ""))

    def get_packet(self, a):
        cap, no = self.ready(), int(a["no"])
        row = cap.packet(no)
        if not row:
            raise ToolError("That packet does not exist.")
        row["tokens"] = read_line(row["info"], self.state.tools.vendor)
        row["layers"] = layers(self.state.tools, cap.path, no)
        return row

    def post_open_path(self, a):
        self.state.open_path(str(self.body_json().get("path", "")))
        return {"ok": True}

    def post_upload(self, a):
        """The browser sends the file; it is copied to the app's temporary folder."""
        size = int(self.headers.get("Content-Length", 0))
        name = os.path.basename(unquote(a.get("name", "")).replace("\\", "/")) or "capture"
        if not name.lower().endswith(KINDS):
            raise ToolError("That is not a capture file. Use a .pcap or .pcapng file.")
        self.state.tools.check()
        self.state.not_recording()
        if size < 1:
            raise ToolError("The file is empty.")
        if shutil.disk_usage(self.state.work).free < 2 * size:
            raise ToolError("There is not enough free disk space to copy this file. Paste its path instead.")
        folder = tempfile.mkdtemp(dir=self.state.work)
        path = os.path.join(folder, "capture" + (".gz" if name.lower().endswith(".gz") else ".pcapng"))
        try:
            with open(path, "wb") as f:
                left = size
                while left:
                    b = self.rfile.read(min(1 << 20, left))
                    if not b:
                        raise ConnectionError("upload interrupted")
                    f.write(b)
                    left -= len(b)
            self.state.open(path, name, folder)
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        return {"ok": True}

    def post_cancel(self, a):
        with self.state.lock:
            cap, self.state.capture = self.state.capture, None
        if cap:
            cap.close()
        return {"ok": True}

    def post_wireshark(self, a):
        """Open the same file in Wireshark, at a packet or with a filter."""
        cap, t, b = self.state.capture, self.state.tools, self.body_json()
        if not cap:
            raise ToolError("Open a capture first.")
        if not t.wireshark:
            raise ToolError("Wireshark's window program was not found, only its command line tools.")
        args = [t.wireshark, "-r", cap.path]
        if b.get("no"):
            args += ["-g", str(int(b["no"]))]
        subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)
        return {"ok": True}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"      # on Windows this would let another program share the port


def make_server(port=0):
    server = Server(("127.0.0.1", port), Handler)
    server.state = State()
    return server


def main():
    ap = argparse.ArgumentParser(description=f"{APP_NAME}: the memory of your network, in plain words.")
    ap.add_argument("file", nargs="?", help="capture to open (.pcap or .pcapng)")
    ap.add_argument("--port", type=int, default=8737, help="port on 127.0.0.1 (default 8737; any free one if taken)")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser")
    ap.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    args = ap.parse_args()
    for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):     # closing the terminal window must clean up like Ctrl+C
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), signal.default_int_handler)
    try:
        server = make_server(args.port)
    except OSError:
        server = make_server(0)                        # the port is taken: use any free one
    state = server.state
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"{APP_NAME} is ready at {url}  (Ctrl+C to stop)")
    if not state.tools.tshark:
        print("Wireshark was not found. Install it from https://www.wireshark.org and include tshark.")
    try:
        if args.file:
            try:
                state.open_path(args.file)
            except ToolError as e:
                print(e)
        if not args.no_browser:
            webbrowser.open(url)
        server.serve_forever()
    except KeyboardInterrupt:
        print("Closing and deleting temporary files.")
    finally:
        server.server_close()
        state.close()


if __name__ == "__main__":
    main()
