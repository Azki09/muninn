"""Run tshark over a capture, feed the rules and store a searchable packet table.

tshark does the slow part. Big files are split so several tshark processes work at once,
but the packets still reach the rules in order, so nothing has to be merged afterwards.
"""
import glob
import io
import math
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .rules import FIELDS, LEVELS, Audit, num
from .tools import NO_WINDOW, ToolError
from .translate import plain

SPLIT_BYTES = 100_000_000       # files larger than this are split
SPLIT_PACKETS = 100_000         # most packets in one part
WORKERS = max(1, min(4, (os.cpu_count() or 2) // 2))
SPEED = 30_000                  # packets per second, used only for the first estimate
COLS = "no, t, src, dst, sport, dport, dmac, proto, len, kind, info"


class Cancelled(Exception):
    pass


class Capture:
    """One opened file: its analysis, its packet table and its progress."""

    def __init__(self, tools, path, name, folder, split_bytes=SPLIT_BYTES, split_packets=SPLIT_PACKETS, meta=None):
        self.tools, self.path, self.name, self.folder = tools, path, name, folder
        self.meta = meta                # set when the file comes from a recording made in the app
        self.split_bytes, self.split_packets = split_bytes, split_packets
        self.db = os.path.join(folder, "packets.db")
        self.stage, self.done, self.total, self.error, self.result = "Opening the file", 0, 0, None, None
        self.names = {}
        self.began = time.time()
        self.stop = threading.Event()
        self.procs = set()
        self.lock = threading.Lock()
        self.thread = None

    # ---- life of the job

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.analyze()
        except Cancelled:
            self.error = "Cancelled."
        except ToolError as e:
            self.error = str(e)
        except (OSError, sqlite3.Error, subprocess.SubprocessError) as e:
            self.error = f"The file could not be analyzed: {e}"
        except Exception as e:                       # a bug must reach the screen, not leave the progress bar waiting
            self.error = f"The app failed while analyzing this file ({type(e).__name__}: {e})."
            raise

    def close(self):
        self.stop.set()
        with self.lock:
            for p in list(self.procs):
                p.kill()
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(15)
        shutil.rmtree(self.folder, ignore_errors=True)

    def status(self):
        left = None
        if self.total and not self.result:
            spent = time.time() - self.began
            left = (self.total - self.done) * spent / self.done if self.done > 20_000 else self.total / SPEED
        return dict(name=self.name, stage=self.stage, done=self.done, total=self.total, left=left, error=self.error, ready=self.result is not None)

    # ---- reading

    def _popen(self, args, stdout, stderr):
        with self.lock:
            if self.stop.is_set():
                raise Cancelled
            p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, env=self.tools.env, creationflags=NO_WINDOW)
            self.procs.add(p)
        return p

    def _wait(self, p):
        code = p.wait()
        with self.lock:
            self.procs.discard(p)
        if self.stop.is_set():
            raise Cancelled
        return code

    def _command(self, path, fields):
        args = [self.tools.tshark, "-n", "-r", path, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|"]
        for f in fields:
            args += ["-e", f]
        return args

    def _part(self, path, fields):
        """Decode one part into a text file. Runs in a worker thread."""
        with open(path + ".tsv", "wb") as out, open(path + ".err", "wb") as err:
            code = self._wait(self._popen(self._command(path, fields), out, err))
        with open(path + ".err", encoding="utf-8", errors="replace") as f:
            return path, code, f.read()

    def _sources(self, fields):
        """Yield (packet number offset, iterator of lines, function that returns (exit code, errors))."""
        size = os.path.getsize(self.path)
        room = shutil.disk_usage(self.folder).free > 3 * size
        if size > self.split_bytes and self.tools.editcap and room:
            self.stage = "Splitting the file"
            parts = os.path.join(self.folder, "part")
            each = self.split_packets
            if self.total:                            # as many parts as fill every worker, so none waits while the last part is read
                rounds = math.ceil(self.total / (each * WORKERS))
                each = math.ceil(self.total / (rounds * WORKERS))
            with open(parts + ".log", "wb") as log:
                code = self._wait(self._popen([self.tools.editcap, "-c", str(each), self.path, parts + ".pcapng"], subprocess.DEVNULL, log))
            files = sorted(glob.glob(glob.escape(parts) + "_*.pcapng"))
            # A file cut in the middle makes editcap fail after writing the good packets. Reading it whole gives a clearer result.
            if code == 0 and len(files) > 1:
                self.stage = "Reading the packets"
                with ThreadPoolExecutor(WORKERS) as pool:
                    jobs = [pool.submit(self._part, f, fields) for f in files]
                    try:
                        for i, job in enumerate(jobs):
                            path, code, err = job.result()
                            with open(path + ".tsv", encoding="utf-8", errors="replace", newline="\n") as lines:
                                yield i * each, lines, lambda c=code, e=err: (c, e)
                            for x in (path, path + ".tsv", path + ".err"):
                                os.remove(x)
                    finally:
                        for j in jobs:
                            j.cancel()
                return
            for f in files:
                os.remove(f)
        self.stage = "Reading the packets"
        errfile = os.path.join(self.folder, "tshark.err")
        with open(errfile, "wb") as err:
            p = self._popen(self._command(self.path, fields), subprocess.PIPE, err)

            def finish():
                code = self._wait(p)
                with open(errfile, encoding="utf-8", errors="replace") as f:
                    return code, f.read()
            with io.TextIOWrapper(p.stdout, encoding="utf-8", errors="replace", newline="\n") as lines:
                yield 0, lines, finish

    def analyze(self):
        fields = self.tools.probe_fields(FIELDS)
        gaps, width = self.tools.missing, len(FIELDS)
        if self.tools.capinfos:
            out = self.tools.run([self.tools.capinfos, "-c", "-M", "-T", "-r", self.path], timeout=600).stdout.decode("utf-8", "replace")
            m = re.search(r"(\d+)\s*$", out.strip())
            self.total = int(m.group(1)) if m else 0
        audit = Audit(self.tools.vendor)
        db = sqlite3.connect(self.db)
        try:
            db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-64000;")
            db.execute("CREATE TABLE pk (no INTEGER PRIMARY KEY, t REAL, src TEXT, dst TEXT, sport TEXT, dport TEXT, dmac TEXT, proto TEXT, len INTEGER, kind TEXT, info TEXT, ev INTEGER, lev TEXT)")
            insert = f"INSERT OR REPLACE INTO pk ({COLS}) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
            batch, trouble = [], ""
            for offset, lines, finish in self._sources(fields):
                for line in lines:
                    c = line.rstrip("\r\n").split("\t", width - len(gaps) - 1)
                    for i in gaps:
                        c.insert(i, "")
                    if len(c) != width:
                        audit.skipped += 1
                        continue
                    try:
                        batch.append(audit.feed(c, offset))
                    except (ValueError, IndexError):          # a malformed packet must not stop the audit
                        audit.skipped += 1
                    if len(batch) >= 5000:
                        db.executemany(insert, batch)
                        batch.clear()
                        self.done = audit.n
                        if self.stop.is_set():
                            raise Cancelled
                code, err = finish()
                if code:
                    trouble = trouble or next((x for x in err.splitlines() if x.strip() and "Running as user" not in x), f"tshark stopped with code {code}")
            db.executemany(insert, batch)
            self.done = audit.n
            if not audit.n:
                raise ToolError("This does not look like a capture file, or it has no packets. Open a .pcap or .pcapng file." + (f" tshark says: {trouble}" if trouble else ""))
            self.stage = "Applying the rules"
            result = audit.finish()
            self._mark(db, result["events"])
            db.commit()
        finally:
            db.close()
        if trouble and self.meta and self.meta.get("stopped"):
            result["limits"].insert(0, "You stopped the recording by hand, so the very last packet may be cut. Everything before it was checked.")
        elif trouble:
            result["limits"].insert(0, f"The file is damaged or was cut, so only the readable part was checked. tshark says: {trouble.replace(self.path, self.name)}")
        if self.meta and not self.meta.get("mirror"):
            result["limits"].insert(0, "It was recorded from a normal connection: it shows this computer's traffic and what is sent to everyone, not what other devices say to each other.")
        self.names = result.pop("names")
        result["file"] = dict(name=self.name, size=os.path.getsize(self.path))
        result["live"] = self.meta
        result["took"] = round(time.time() - self.began, 1)
        self.result = result
        self.stage = "Ready"

    @staticmethod
    def _mark(db, events):
        """Write on each packet which event it belongs to. The most serious event wins."""
        db.execute("CREATE INDEX pk_kind ON pk (kind)")
        db.execute("CREATE INDEX pk_pair ON pk (src, dst)")
        for lev in LEVELS:
            for i, e in enumerate(events):
                if e["v"] == lev:
                    for cond, params in e.pop("where"):
                        db.execute(f"UPDATE pk SET ev=?, lev=? WHERE {cond}", (i, lev, *params))
        db.execute("CREATE INDEX pk_ev ON pk (ev)")
        # A packet can match two events and counts only for the more serious one, so count again and start on a packet that is really there.
        found = {ev: (n, first) for ev, n, first in db.execute("SELECT ev, count(*), min(no) FROM pk WHERE ev IS NOT NULL GROUP BY ev")}
        for i, e in enumerate(events):
            e["n"], first = found.get(i, (0, e["no"]))
            if not db.execute("SELECT 1 FROM pk WHERE no=? AND ev=?", (e["no"], i)).fetchone():
                e["no"] = first
            if e["v"] == "noise":
                e["meta"] = num(e["n"], "packet")
                e["text"] = e["text"].format(n=f"{e['n']:,}")

    # ---- reading the stored table

    def packets(self, offset=0, limit=100, q="", lev="", ev=None, dev=""):
        cond, args = [], []
        if lev:
            cond.append("lev IS ?")
            args.append(None if lev == "none" else lev)
        if ev is not None:
            cond.append("ev=?")
            args.append(ev)
        if dev:
            cond.append("(src=? OR dst=?)")
            args += [dev, dev]
        m = re.fullmatch(r"port (\d+)", q.strip().lower())
        if m:
            cond.append("(sport=? OR dport=?)")
            args += [m.group(1)] * 2
        else:
            for word in q.split()[:6]:
                like = "%" + re.sub(r"([\\%_])", r"\\\1", word) + "%"
                cond.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in ("src", "dst", "proto", "info")) + ")")
                args += [like] * 4
        where = " WHERE " + " AND ".join(cond) if cond else ""
        db = sqlite3.connect(self.db)
        db.row_factory = sqlite3.Row
        try:
            total = db.execute("SELECT count(*) FROM pk" + where, args).fetchone()[0]
            rows = db.execute(f"SELECT {COLS}, ev, lev FROM pk{where} ORDER BY no LIMIT ? OFFSET ?", (*args, limit, offset)).fetchall()
        finally:
            db.close()
        return dict(total=total, offset=offset, rows=[self._row(r) for r in rows])

    def _row(self, r):
        d = dict(r)
        d["plain"] = plain(d)
        d["sname"], d["dname"] = self.names.get(d["src"], ""), self.names.get(d["dst"], "")
        return d

    def packet(self, no):
        db = sqlite3.connect(self.db)
        db.row_factory = sqlite3.Row
        try:
            r = db.execute(f"SELECT {COLS}, ev, lev FROM pk WHERE no=?", (no,)).fetchone()
        finally:
            db.close()
        return self._row(r) if r else None
