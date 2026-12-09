"""Record from a network interface with dumpcap.

dumpcap is the program Wireshark itself uses to capture. It writes straight to the file,
so a slow analysis can never make it drop packets. The analysis starts when it stops.
"""
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

from .tools import NO_WINDOW, ToolError

LIMIT_KB = 500_000              # every recording stops by itself at 500 MB
MAX_SECS = 30 * 86400           # the longest length that can be asked for
QUIET_AFTER = 10                # seconds without packets before the page asks about the interface
NOT_REAL = ("169.254.", "fe80:", "127.", "::1")


def _first(err):
    """The line of dumpcap's error output that explains the problem."""
    lines = [x.strip() for x in err.splitlines() if x.strip()]
    keep = [x for x in lines if not x.startswith(("Capturing on", "File:", "Packets", "Running as user"))]
    return (keep or lines or [""])[0]


def explain(err):
    """Turn dumpcap's error into something a beginner can act on."""
    low = err.lower()
    if "permission" in low or "operation not permitted" in low or "access is denied" in low:
        if sys.platform == "win32":
            return "Windows did not allow the capture. Reinstall Npcap from the Wireshark installer, or run the app as administrator once to check. dumpcap says: " + err
        return "This user may not capture. Add it to the wireshark group (sudo usermod -aG wireshark $USER), log out and in again, then retry. dumpcap says: " + err
    if "npcap" in low or "wpcap" in low or "packet.dll" in low:
        return "Npcap, the part of Wireshark that captures on Windows, is missing or stopped. Reinstall Wireshark and tick Npcap. dumpcap says: " + err
    if "no such device" in low or "no device" in low or "doesn't exist" in low or "no interfaces" in low or "error opening adapter" in low:
        return "That interface is not available any more. It may have been unplugged or turned off. Choose another one. dumpcap says: " + err
    if not err:
        return "The recording could not start, and dumpcap gave no reason. Check that Wireshark is installed with its capture tools."
    return "The recording could not start. dumpcap says: " + err


def _old_list(text):
    """Before Wireshark 4.2, dumpcap -D -M printed one line per interface with tabs instead of JSON:
    '1. name<TAB>vendor<TAB>friendly name<TAB>type<TAB>address,address<TAB>loopback or network<TAB>extcap'."""
    data = []
    for line in text.splitlines():
        m = re.match(r"\d+\.\s(.*)", line)
        if not m:
            continue
        part = (m.group(1).split("\t") + [""] * 7)[:7]
        data.append({part[0]: dict(vendor_description=part[1], friendly_name=part[2],
                                   addrs=[a for a in part[4].split(",") if a], loopback=part[5] == "loopback", extcap=bool(part[6]))})
    return data or None


def interfaces(tools):
    """The interfaces dumpcap can record on, with the addresses that tell them apart."""
    tools.need_dumpcap()
    r = tools.run(tools.dumpcap_cmd() + ["-D", "-M"], timeout=60)
    text = r.stdout.decode("utf-8", "replace")
    try:
        data = json.loads(text or "[]")
    except ValueError:
        data = _old_list(text)
    if not isinstance(data, list):
        raise ToolError(explain(_first(r.stderr.decode("utf-8", "replace"))))
    out = []
    for item in data:
        for dev, d in (item.items() if isinstance(item, dict) else ()):
            addrs = [str(a) for a in d.get("addrs") or []]
            out.append(dict(id=dev, name=d.get("friendly_name") or dev, desc=d.get("vendor_description") or "",
                            addrs=addrs, real=[a for a in addrs if not a.lower().startswith(NOT_REAL)],
                            loopback=bool(d.get("loopback")), extcap=bool(d.get("extcap"))))
    if not out:
        raise ToolError(explain(_first(r.stderr.decode("utf-8", "replace")) or "no interfaces"))
    return out


def activity(tools, secs=3.2):
    """Packets per second on each interface right now, from its counters. Nothing is recorded."""
    try:
        p = subprocess.Popen(tools.dumpcap_cmd() + ["-S", "-M"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=tools.env, creationflags=NO_WINDOW)
    except OSError:
        return {}
    timer = threading.Timer(secs, p.kill)
    timer.start()
    seen = {}
    try:
        for raw in p.stdout:
            part = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
            if len(part) >= 2 and part[1].strip().isdigit():
                now, n = time.monotonic(), int(part[1])
                s = seen.setdefault(part[0], [now, n, now, n])
                s[2], s[3] = now, n
    finally:
        timer.cancel()
        p.kill()
        p.wait()
        p.stdout.close()
    return {k: round((v[3] - v[1]) / (v[2] - v[0]), 1) if v[2] > v[0] else 0.0 for k, v in seen.items()}


class Live:
    """One recording, from start to the moment the file is handed to the analysis."""

    def __init__(self, tools, iface, promisc, secs, path, saved, consent, on_end):
        self.tools, self.iface, self.promisc, self.secs = tools, iface, promisc, secs
        self.path, self.saved, self.consent, self.on_end = path, saved, consent, on_end
        self.phase, self.packets, self.error = "recording", 0, None
        self.stopping = self.discarded = False
        self.began = self.ended = self.code = None
        self.log = []
        self.proc = None
        self.thread = None

    def command(self):
        args = self.tools.dumpcap_cmd() + ["-i", self.iface["id"], "-w", self.path, "-a", f"filesize:{LIMIT_KB}"]
        if self.secs:
            args += ["-a", f"duration:{self.secs}"]
        if not self.promisc:
            args.append("-p")          # a normal connection: only this computer's traffic and what is sent to everyone
        return args

    def start(self):
        self.proc = subprocess.Popen(self.command(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                     env=self.tools.env, creationflags=NO_WINDOW)
        self.began = time.time()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        buf = b""
        try:
            while True:
                b = self.proc.stderr.read1(4096)
                if not b:
                    break
                parts = re.split(rb"[\r\n]", buf + b)      # dumpcap rewrites its counter on one line with \r
                buf = parts.pop()
                for line in parts:
                    self._line(line.decode("utf-8", "replace"))
            self._line(buf.decode("utf-8", "replace"))
        finally:
            self.proc.stderr.close()
            self.code = self.proc.wait()
            self.ended = time.time()
            self.on_end(self)

    def _line(self, s):
        s = s.strip()
        if not s:
            return
        m = re.match(r"Packets(?: captured)?:\s*(\d+)", s)
        if m:
            self.packets = max(self.packets, int(m.group(1)))
        else:
            self.log = (self.log + [s])[-20:]

    @property
    def running(self):
        return self.phase in ("recording", "stopping")

    def stop(self, discard=False):
        """Stop dumpcap. The file it wrote stays valid."""
        self.discarded = self.discarded or discard
        if not self.running or not self.proc:
            return
        self.stopping, self.phase = True, "stopping"
        if self.proc.poll() is None:
            if sys.platform == "win32":
                self.proc.terminate()
            else:
                self.proc.send_signal(signal.SIGINT)      # dumpcap closes the file cleanly on Ctrl+C

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(10)

    def size(self):
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0

    def status(self):
        now = self.ended or time.time()
        elapsed = now - self.began if self.began else 0
        return dict(phase=self.phase, iface=self.iface["name"], addr=(self.iface["real"] or [""])[0], mirror=self.promisc,
                    secs=self.secs, elapsed=round(elapsed, 1), packets=self.packets, bytes=self.size(), limit=LIMIT_KB * 1000,
                    quiet=self.phase == "recording" and elapsed >= QUIET_AFTER and self.packets == 0 and self.size() < 4096,
                    file=self.path if self.saved else None, name=os.path.basename(self.path), consent=self.consent, error=self.error)
