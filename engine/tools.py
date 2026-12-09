"""Find the Wireshark command line tools and ask them what they support."""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

# Keeps console windows from popping up on Windows.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

PLACES = [
    os.environ.get("WIRESHARK_DIR", ""),
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Wireshark"),
    r"C:\Program Files (x86)\Wireshark",
    "/Applications/Wireshark.app/Contents/MacOS",
    "/usr/bin", "/usr/local/bin", "/usr/sbin",
]


SUFFIX = re.compile(r"(?:[\s,.]+(?:co|ltd|limited|inc|incorporated|corp|corporation|corporate|gmbh|llc|ag|s\.?a|b\.?v|technologies|technology|electronics|foundation|company)\b\.?)+$", re.I)


class ToolError(Exception):
    """A problem the user can read and fix."""


def find(name):
    exe = name + (".exe" if sys.platform == "win32" else "")
    for place in PLACES:
        if place and os.path.isfile(os.path.join(place, exe)):
            return os.path.join(place, exe)
    return shutil.which(name)


class Tools:
    def __init__(self, workdir):
        self.tshark, self.editcap, self.capinfos, self.wireshark, self.dumpcap = (find(n) for n in ("tshark", "editcap", "capinfos", "wireshark", "dumpcap"))
        self.version = None
        self.missing = []          # positions of fields this tshark version does not know
        self._vendors = None
        # An empty profile, so the user's own columns and preferences cannot change the results.
        self.profile = os.path.join(workdir, "profile")
        os.makedirs(self.profile, exist_ok=True)
        self.env = dict(os.environ, WIRESHARK_CONFIG_DIR=self.profile)
        if self.tshark:
            out = self.run([self.tshark, "--version"]).stdout.decode("utf-8", "replace")
            m = re.search(r"(\d+\.\d+\.\d+)", out)
            self.version = m.group(1) if m else "unknown"

    def run(self, args, timeout=120):
        """Run a tool with a list of arguments. Never through a shell."""
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=self.env, timeout=timeout, creationflags=NO_WINDOW)

    def check(self):
        if not self.tshark:
            raise ToolError("Wireshark was not found. Install it from wireshark.org (tshark must be included), "
                            "or set WIRESHARK_DIR to its folder, then restart the app.")

    def need_dumpcap(self):
        if not self.dumpcap:
            raise ToolError("dumpcap, the part of Wireshark that records, was not found. Reinstall Wireshark with its capture "
                            "tools, then restart the app. You can still open capture files.")

    def dumpcap_cmd(self):
        """The start of every dumpcap command. The tests put a stand-in here so they never record a real network."""
        return [self.dumpcap]

    def probe_fields(self, fields):
        """Return the fields this version supports and remember the gaps."""
        self.check()
        fd, path = tempfile.mkstemp(suffix=".pcap", dir=self.profile)
        with os.fdopen(fd, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        try:
            args = [self.tshark, "-n", "-r", path, "-T", "fields"]
            for name in fields:
                args += ["-e", name]
            err = self.run(args).stderr.decode("utf-8", "replace")
        finally:
            os.remove(path)
        bad = set(re.findall(r"^\s+(\S+)\s*$", err.split("aren't valid", 1)[1], re.M)) if "aren't valid" in err else set()
        self.missing = [i for i, name in enumerate(fields) if name in bad]
        return [self.column(name) for name in fields if name not in bad]

    def column(self, name):
        """Before Wireshark 4.2 the column fields had capitals (_ws.col.Info). Old versions accept the new spelling
        without complaint and return nothing, so the name is changed by version."""
        if not name.startswith("_ws.col."):
            return name
        try:
            old = tuple(int(x) for x in self.version.split(".")[:2]) < (4, 2)
        except (AttributeError, ValueError):
            old = False
        return "_ws.col." + {"info": "Info", "protocol": "Protocol"}.get(name[8:], name[8:]) if old else name

    def vendor(self, mac):
        """Who made a network card, from Wireshark's own list."""
        if not mac or len(mac) < 17:
            return ""
        if int(mac[1], 16) & 2:
            return "Hidden (private address)"
        if self._vendors is None:
            self._vendors = {}
            out = self.run([self.tshark, "-G", "manuf"]).stdout.decode("utf-8", "replace")
            for line in out.splitlines():
                part = [x.strip() for x in line.split("\t")]
                if len(part) >= 3 and len(part[0]) == 8:
                    self._vendors[part[0].lower()] = SUFFIX.sub("", part[2]).strip(" ,.") or part[2]
        return self._vendors.get(mac[:8].lower(), "Unknown maker")
