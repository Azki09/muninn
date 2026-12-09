"""The audit rules.

Audit.feed() sees every packet once, in order, and keeps only summaries (who, how much, when).
Audit.finish() turns the summaries into findings, a story, a device list and answers.
Every rule is fixed: the same capture always gives the same result. All limits are in LIMITS.

Levels: bad = Act now, warn = Investigate, low = Improve, ok = Good sign, noise = Ignore.
"""
import ipaddress
import re
import statistics
from collections import Counter, defaultdict

LIMITS = {
    "scan_ports": 25,          # different ports on one device ...
    "scan_window": 60,         # ... within this many seconds is a port scan
    "scan_slow": 100,          # or this many ports over the whole capture
    "sweep_hosts": 25,         # one port tried on this many local devices within the window
    "arp_sweep": 60,           # ARP questions for this many different addresses within the window
    "beacon_min": 8,           # connections needed before a rhythm means anything
    "beacon_gap": 5,           # shortest rhythm considered, in seconds
    "beacon_jitter": 0.10,     # typical deviation from the rhythm
    "beacon_time": 120,        # shorter captures cannot show a rhythm
    "tunnel_names": 25,        # long, always different names under one domain
    "tunnel_len": 30,          # what counts as a long name
    "nx_domains": 20,          # different domains that do not exist, asked by one device
    "resend_ok": 0.05,         # share of resent TCP packets that is still unremarkable
    "unsolicited": 3,          # ARP answers nobody asked for
    "remember": 500_000,       # most entries any one summary may hold
}

# tshark fields, in the order feed() unpacks them. Info must stay last.
FIELDS = """frame.number frame.time_epoch frame.len eth.src eth.dst ip.src ip.dst ipv6.src ipv6.dst
tcp.srcport tcp.dstport udp.srcport udp.dstport tcp.flags icmp.type icmpv6.type
arp.opcode arp.src.proto_ipv4 arp.src.hw_mac arp.dst.proto_ipv4
dns.flags.response dns.flags.rcode dns.qry.name dns.a dns.aaaa dns.resp.name
tls.handshake.type tls.handshake.version tls.handshake.extensions.supported_version tls.handshake.extensions_server_name
ftp.request.command ftp.request.arg ftp.response.code http.authorization http.request.method http.host urlencoded-form.key
pop.request.command imap.request.command smtp.auth.password ldap.simple
nbns.flags.response nbns.name dhcp.option.dhcp dhcp.option.dhcp_server_id dhcp.option.hostname dhcp.ip.your dhcp.hw.mac_addr
tcp.analysis.retransmission _ws.col.protocol _ws.col.info""".split()

LEVELS = ["noise", "ok", "low", "warn", "bad"]          # weakest first
NOISE = {"arp-q", "arp-r", "mdns", "ssdp", "retx", "rst"}
BROADCAST = "ff:ff:ff:ff:ff:ff"
SHARED_MACS = ("00:00:5e:00:01", "00:00:0c:07:ac", "00:07:b4", "00:05:73:a0")   # VRRP, HSRP, GLBP: routers that share an address on purpose
RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
             "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe"}
LOCAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")]
PASSKEY = re.compile(r"pass|pwd|contras|clave|secret", re.I)
HIDE = "••••••••"
URL_SECRET = re.compile(r"([?&;][^=&\s]*(?:pass|pwd|contras|clave|token|secret|apikey|api_key|auth|session)[^=&\s]*=)[^&\s]+", re.I)
TUNNELS = {"WireGuard", "ESP", "OpenVPN", "ISAKMP", "GRE", "L2TP"}


def where_is(ip):
    """'l' local, 'e' Internet, 'm' sent to a group or to nobody."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "m"
    if a.is_multicast or a.is_unspecified or ip == "255.255.255.255":
        return "m"
    return "l" if any(a.version == n.version and a in n for n in LOCAL_NETS) else "e"


def num(n, word, plural=None):
    return f"{n:,} {word if n == 1 else plural or word + 's'}"


def times(n):
    return "once" if n == 1 else "twice" if n == 2 else f"{n:,} times"


def size(b):
    for unit in ("bytes", "KB", "MB", "GB"):
        if b < 1000 or unit == "GB":
            return f"{b:,.0f} {unit}" if unit == "bytes" or b >= 100 else f"{b:.1f} {unit}"
        b /= 1000


def listed(items, most=3):
    items = [str(x) for x in items]
    if len(items) > most:
        return ", ".join(items[:most]) + f" and {len(items) - most} more"
    return " and ".join([", ".join(items[:-1]), items[-1]]) if len(items) > 1 else "".join(items)


def mask(kind, proto, info):
    """Take passwords out of a Wireshark line before it is stored or shown."""
    if kind == "smtp-auth":
        return "C: AUTH (login hidden by the app)"
    if proto in ("FTP", "POP"):
        return re.sub(r"\bPASS\b\s+\S.*", "PASS " + HIDE, info, flags=re.I)
    if proto == "IMAP":
        return re.sub(r"(\bLOGIN\s+\S+)\s+\S.*", r"\1 " + HIDE, info, flags=re.I)
    if "=" in info and proto.startswith("HTTP"):
        return URL_SECRET.sub(r"\1" + HIDE, info)
    return info


def busiest(times, window):
    """Most entries of {key: time} that fall inside one window, and when that window starts."""
    ts = sorted(times)
    best, start, a = 0, 0.0, 0
    for b, t in enumerate(ts):
        while t - ts[a] > window:
            a += 1
        if b - a + 1 > best:
            best, start = b - a + 1, ts[a]
    return best, start


def rhythm(times):
    """(interval, number of starts) when the starts follow a steady beat, else None."""
    ts = []
    for t in sorted(times):
        if not ts or t - ts[-1] > 1:          # parallel connections count once
            ts.append(t)
    if len(ts) < LIMITS["beacon_min"]:
        return None
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    mid = statistics.median(gaps)
    if mid < LIMITS["beacon_gap"]:
        return None
    off = [abs(g - mid) / mid for g in gaps]
    if statistics.median(off) > LIMITS["beacon_jitter"] or sum(o <= 0.25 for o in off) < 0.8 * len(off):
        return None
    return mid, ts


def base_domain(name):
    p = name.rstrip(".").lower().split(".")
    k = 3 if len(p) > 2 and len(p[-1]) == 2 and len(p[-2]) <= 3 else 2
    return ".".join(p[-k:]), ".".join(p[:-k])


class Audit:
    def __init__(self, vendor=lambda mac: ""):
        self.vendor = vendor
        self.n = self.bytes = self.skipped = 0
        self.t0 = self.t1 = None
        self.place = {}                                  # ip -> l / e / m
        self.flag = {}                                   # tcp.flags text -> (syn, synack, rst)
        self.dev = {}                                    # local ip -> [packets, bytes out, mac, bytes in, first time]
        self.mac_last, self.mac_ips = {}, defaultdict(set)
        self.claim = defaultdict(dict)                   # ip -> mac -> [n, unsolicited, first no, first t, last t, told]
        self.asked, self.arp_ask = {}, defaultdict(dict)
        self.out = {}                                    # (local ip, next hop mac) -> [n, first no, first t]
        self.ports = defaultdict(dict)                   # (src, dst) -> port -> (t, no)
        self.opened = defaultdict(set)                   # (server, client) -> ports that answered
        self.sweep = defaultdict(dict)                   # (src, port) -> local dst -> (t, no)
        self.starts = {}                                 # (src, dst, port) -> [last source port, first no, times]
        self.creds = {}                                  # (type, client, server, port) -> {...}
        self.serves = defaultdict(set)                   # local ip -> ports it answers on
        self.tls = {}                                    # (client, name) -> [n, first no, first t, server]
        self.pair = Counter()                            # (local, remote) -> bytes
        self.old_tls = {}                                # server -> [version, n, first no, first t, client, port]
        self.llmnr = {}                                  # client -> [n, first no, first t, names]
        self.llmnr_ans = defaultdict(lambda: [0, 0, 0.0, set()])
        self.dns = defaultdict(Counter)                  # client -> server -> n
        self.dns_first = {}                              # (client, server) -> (no, t)
        self.dns_n, self.dns_names = 0, set()
        self.long = {}                                   # (client, domain) -> [names, first no, first t]
        self.nx = {}                                     # client -> [domains, first no, first t]
        self.dhcp, self.joins, self.host = {}, {}, {}
        self.name = {}                                   # ip -> name from DNS, TLS or HTTP
        self.proto, self.tl = Counter(), defaultdict(Counter)
        self.kinds = {}                                  # kind -> [n, first no, first t, {ip}]
        self.telnet, self.vnc = {}, {}
        self.tcp_n = 0
        self.capped = False

    # ---------------------------------------------------------------- reading

    def room(self, d, key):
        """May this summary take a new entry? Protects memory from floods."""
        if key in d or len(d) < LIMITS["remember"]:
            return True
        self.capped = True
        return False

    def feed(self, c, offset=0):
        """One packet as a list of tshark fields. Returns the row stored for the packet table."""
        (no, t, ln, smac, dmac, s4, d4, s6, d6, ts, td, us, ud, fl, ict, ic6,
         aop, aip, amac, atgt, dr, rcode, qn, da, da6, rn, hst, hsv, hssv, sni,
         fc, fa, fr, auth, hm, hh, fkey, popc, imapc, smtpp, ldaps,
         nbr, nbn, dht, dhsid, dhhost, dhyi, dhmac, rt, proto, info) = c
        no, t, ln = int(no) + offset, float(t), int(ln)
        if self.t0 is None:
            self.t0 = self.t1 = t
        if t > self.t1:
            self.t1 = t
        t -= self.t0
        self.n += 1
        self.bytes += ln
        src, dst = s4 or s6, d4 or d6
        if "|" in src or "|" in dst or "|" in ts or "|" in us:       # tunnels and ICMP errors carry a second header
            src, dst, ts, td, us, ud, fl = (x.split("|", 1)[0] for x in (src, dst, ts, td, us, ud, fl))
        if ict or ic6:
            ts = td = us = ud = fl = ""
        sp, dp = ts or us, td or ud
        ps = self.place.get(src) or self.place.setdefault(src, where_is(src)) if src else ""
        pd = self.place.get(dst) or self.place.setdefault(dst, where_is(dst)) if dst else ""
        if dmac == BROADCAST and pd == "l":                          # 192.168.1.255 and friends
            self.place[dst] = pd = "m"
            self.dev.pop(dst, None)
        if smac:
            self.mac_last[smac] = t
        kind = ""

        if ps == "l":
            d = self.dev.get(src)
            if d is None and self.room(self.dev, src):
                d = self.dev[src] = [0, 0, smac, 0, t]
            if d:
                d[0] += 1
                d[1] += ln
            if smac:
                self.mac_ips[smac].add(src)
            if pd == "e":
                o = self.out.get((src, dmac))
                if o:
                    o[0] += 1
                elif self.room(self.out, (src, dmac)):
                    self.out[src, dmac] = [1, no, t]
        if pd == "l":
            d = self.dev.get(dst)
            if d:
                d[3] += ln
        if ps == "l" and pd in "le" and pd:
            if self.room(self.pair, (src, dst)):
                self.pair[src, dst] += ln
        if pd == "l" and ps == "e" and self.room(self.pair, (dst, src)):
            self.pair[dst, src] += ln

        if fl:
            self.tcp_n += 1
            f = self.flag.get(fl)
            if f is None:
                v = int(fl, 16)
                f = self.flag[fl] = (v & 0x12 == 2, v & 0x12 == 0x12, bool(v & 4))
            if rt:
                kind = "retx"
            elif f[0]:
                kind = "syn"
                self._syn(no, t, src, dst, sp, dp, ps, pd)
            elif f[1]:
                kind = "synack"
                if (dst, src) in self.ports:
                    self.opened[src, dst].add(sp)
                if ps == "l":
                    self.serves[src].add(int(sp))
            elif f[2]:
                kind = "rst"

        if aop:
            kind = self._arp(no, t, aop, aip, amac, atgt, dmac)
        elif proto == "MDNS":
            kind = "mdns"
            host = next((x for x in rn.split("|") if x.endswith(".local") and "_" not in x), "") if rn and ps == "l" else ""
            if host:
                self.host.setdefault(src, host[:-6])
        elif proto == "SSDP":
            kind = "ssdp"
        elif proto == "LLMNR" or proto == "NBNS":
            kind = self._llmnr(no, t, src, dst, ps, proto, dr or nbr, qn or nbn)
        elif proto == "DNS" and dr:
            kind = self._dns(no, t, src, dst, ps, pd, sp, dp, dr, rcode, qn.split("|", 1)[0], da, da6)
        elif dht:
            kind = "dhcp"
            self._dhcp(no, t, src, smac, dht, dhsid, dhhost, dhyi, dhmac)
        elif hst:
            if hst[0] == "1" and hst.split("|", 1)[0] == "1":
                kind = "tls-ch"
                if sni:
                    sni = sni.split("|", 1)[0]
                    self.name[dst] = sni
                if ps == "l":
                    k = (src, sni or dst)
                    x = self.tls.get(k)
                    if x:
                        x[0] += 1
                    elif self.room(self.tls, k):
                        self.tls[k] = [1, no, t, dst]
            elif hst.split("|", 1)[0] == "2":
                kind = "tls-sh"
                v = int(hsv.split("|", 1)[0] or "0x303", 16)
                if v < 0x303 and not hssv:
                    x = self.old_tls.get(src)
                    if x:
                        x[1] += 1
                    else:
                        self.old_tls[src] = [v, 1, no, t, dst, sp]
        elif proto == "FTP":
            kind = self._ftp(no, t, src, dst, sp, dp, fc, fa, fr)
        elif proto == "TELNET":
            kind = "telnet"
            cl, sv, pt = (src, dst, dp) if dp == "23" or sp != "23" else (dst, src, sp)
            x = self.telnet.setdefault((cl, sv, pt), [0, no, t])
            x[0] += 1
        elif proto in ("VNC", "RLOGIN"):
            kind = "vnc"
            a, b = (dst, src) if int(sp or 0) < int(dp or 0) else (src, dst)
            x = self.vnc.setdefault((a, b, proto), [0, no, t])
            x[0] += 1
        elif popc.upper() == "PASS":
            kind = "pop-pass"
            self._cred("POP3 mail", no, t, src, dst, dp)
        elif imapc.upper() == "LOGIN":
            kind = "imap-login"
            self._cred("IMAP mail", no, t, src, dst, dp)
        elif smtpp:
            kind = "smtp-auth"
            self._cred("SMTP mail", no, t, src, dst, dp)
        elif ldaps:
            kind = "ldap-bind"
            self._cred("LDAP", no, t, src, dst, dp)
        elif hm:
            kind = "http-req"
            if hh:
                self.name.setdefault(dst, hh.split("|", 1)[0].split(":")[0])
            if auth[:6].lower() in ("basic ", "bearer"):
                kind = "http-cred"
                self._cred("HTTP login", no, t, src, dst, dp)
            elif fkey and any(PASSKEY.search(k) for k in fkey.split("|")):
                kind = "http-cred"
                self._cred("HTTP form", no, t, src, dst, dp)
        elif not kind and proto in ("ICMP", "ICMPv6"):
            kind = "ping" if ict in ("0", "8") or ic6 in ("128", "129") else ""

        if kind:
            k = self.kinds.get(kind)
            if k is None:
                k = self.kinds[kind] = [0, no, t, set()]
            k[0] += 1
            if len(k[3]) < 200 and ps == "l":
                k[3].add(src)
        self.proto[proto] += 1
        self.tl[int(t)][self._color(kind, proto)] += 1
        return (no, t, src or smac, dst or dmac, sp, dp, dmac, proto, ln, kind, mask(kind, proto, info))

    @staticmethod
    def _color(kind, proto):
        if kind in ("mdns", "ssdp", "dhcp"):
            return "local"
        if proto in ("DNS", "LLMNR", "NBNS"):
            return "dns"
        if proto.startswith(("TLS", "SSL", "QUIC", "DTLS")):
            return "tls"
        if proto.startswith("HTTP") or proto in ("FTP", "FTP-DATA", "TELNET", "POP", "IMAP", "SMTP", "VNC"):
            return "http"
        return "arp" if proto == "ARP" else "tcp"

    def _syn(self, no, t, src, dst, sp, dp, ps, pd):
        if self.room(self.ports, (src, dst)):
            self.ports[src, dst].setdefault(dp, (t, no))
        if pd == "l" and self.room(self.sweep, (src, dp)):
            self.sweep[src, dp].setdefault(dst, (t, no))
        if ps == "l" and pd == "e":
            k = (src, dst, dp)
            x = self.starts.get(k)
            if x is None:
                if self.room(self.starts, k):
                    self.starts[k] = [sp, no, [t]]
            elif x[0] != sp and len(x[2]) < 5000:
                x[0] = sp
                x[2].append(t)

    def _arp(self, no, t, op, ip, mac, tgt, dmac):
        if ip and ip != "0.0.0.0" and mac:
            x = self.claim[ip].get(mac)
            if x is None:
                x = self.claim[ip][mac] = [0, 0, no, t, t, set()]
            x[0] += 1
            x[4] = t
            if op == "2":
                if t - self.asked.get(ip, -99) > 3:              # nobody asked for this address recently
                    x[1] += 1
                    x[5].add(dmac)
                    if x[1] == 1:
                        x[2], x[3] = no, t
        if op == "1" and tgt != ip:
            self.asked[tgt] = t
            if self.room(self.arp_ask[mac], tgt):
                self.arp_ask[mac].setdefault(tgt, (t, no))
        return "arp-r" if op == "2" else "arp-q"

    def _llmnr(self, no, t, src, dst, ps, proto, resp, name):
        name = name.split("|", 1)[0].split("<")[0].strip()
        if resp in ("1", "True"):
            x = self.llmnr_ans[src]
            if not x[0]:
                x[1], x[2] = no, t
            x[0] += 1
            x[3].add(name.lower())
            return "llmnr-r"
        if ps == "l":
            x = self.llmnr.setdefault(src, [0, no, t, set()])
            x[0] += 1
            if len(x[3]) < 50 and name:
                x[3].add(name)
        return "llmnr-q"

    def _dns(self, no, t, src, dst, ps, pd, sp, dp, dr, rcode, qn, da, da6):
        if dr in ("0", "False"):
            self.dns_n += 1
            if len(self.dns_names) < 100_000:
                self.dns_names.add(qn)
            if ps == "l" and dp == "53":
                self.dns[src][dst] += 1
                self.dns_first.setdefault((src, dst), (no, t))
                base, sub = base_domain(qn)
                if len(sub) >= LIMITS["tunnel_len"] and not base.endswith(".arpa") and not base.endswith("local"):
                    x = self.long.setdefault((src, base), [set(), no, t])
                    if len(x[0]) < 5000:
                        x[0].add(sub)
            return "dns-q"
        if rcode == "3" and pd == "l":
            base, _ = base_domain(qn)
            if "." in base and not base.endswith((".arpa", ".local", ".lan", ".home")):
                x = self.nx.setdefault(dst, [set(), no, t])
                if len(x[0]) < 5000:
                    x[0].add(base)
        for ip in (da + "|" + da6).split("|"):
            if ip and self.room(self.name, ip):
                self.name.setdefault(ip, qn)
        return "dns-r"

    def _dhcp(self, no, t, src, smac, typ, sid, host, yi, mac):
        typ, mac = typ.split("|", 1)[0], mac.split("|", 1)[0]
        if typ in ("2", "5") and sid:
            x = self.dhcp.setdefault(sid, [0, no, t, smac])
            x[0] += 1
        if typ == "3":
            j = self.joins.setdefault(mac, [no, t, "", src == "0.0.0.0", ""])
            if host:
                j[4] = host
        elif typ == "5" and mac in self.joins:
            self.joins[mac][2] = yi
            if self.joins[mac][4]:
                self.host[yi] = self.joins[mac][4]

    def _cred(self, what, no, t, cl, sv, port, user=""):
        x = self.creds.setdefault((what, cl, sv, port), {"n": 0, "no": no, "t": t, "users": set(), "ok": False})
        x["n"] += 1
        if user:
            x["users"].add(user)
        return x

    def _ftp(self, no, t, src, dst, sp, dp, cmd, arg, code):
        cmd = cmd.upper()
        if cmd == "USER":
            self._cred("FTP", no, t, src, dst, dp, arg)["n"] -= 1
            return "ftp-user"
        if cmd == "PASS":
            x = self._cred("FTP", no, t, src, dst, dp)
            if x["n"] == 1:
                x["no"] = no                                     # the story opens on the password itself
            return "ftp-pass"
        if code == "230" and ("FTP", dst, src, sp) in self.creds:
            self.creds["FTP", dst, src, sp]["ok"] = True
            return "ftp-ok"
        return "ftp"

    # ---------------------------------------------------------------- conclusions

    def who(self, ip):
        """Short readable name for a device."""
        if ip in self.gateways:
            return "router"
        return self.host.get(ip) or (self.name.get(ip) if self.place.get(ip) == "e" else "") or ip

    def add(self, fid, v, title, who, saw, means, inn, check, rec, sure, act, att="", links=(), devs=(), lead=""):
        """devs = {address: what it did, or (what it did, level)}, or a list when the title already says it. lead = the device that caused it, if any."""
        devs = {d: t if isinstance(t, tuple) else (t, v) for d, t in (devs.items() if isinstance(devs, dict) else ((d, title) for d in devs))}
        self.finds.append(dict(id=fid, lead=lead, v=v, title=title, who=who, saw=saw, means=means, inn=inn, check=check, rec=rec, sure=sure, act=act, att=att, links=list(links), devs=devs))

    def event(self, no, t, c, v, title, text, tags, meta, devs, worry, where, find=None, k=0, flag="", more=None):
        """where = list of (sql condition, parameters) that select the packets of this event."""
        self.events.append(dict(no=no, t=t, c=c, v=v, title=title, text=text, tags=tags, meta=meta, d=list(devs), worry=worry, where=where, fid=find, k=k, flag=flag, more=more))

    def finish(self):
        self.finds, self.events = [], []
        self.t0 = self.t0 or 0.0
        self.secs = max(0.0, (self.t1 or self.t0) - self.t0)
        self.devices = {ip: d for ip, d in self.dev.items() if self.place.get(ip) == "l"}
        self._gateways()
        self._vantage()
        for rule in (self._r_arp, self._r_creds, self._r_telnet, self._r_scan, self._r_beacon, self._r_dhcp, self._r_dns, self._r_tunnel, self._r_llmnr, self._r_tls):
            rule()
        self._story()
        order = {v: -i for i, v in enumerate(LEVELS)}
        self.finds.sort(key=lambda f: order[f["v"]])
        self.events.sort(key=lambda e: (e["t"], e["no"]))
        index = {f["id"]: i for i, f in enumerate(self.finds)}
        for i, e in enumerate(self.events):
            fid = e.pop("fid")
            e["f"] = index.get(fid)
            if fid in index and "ev" not in self.finds[index[fid]]:
                self.finds[index[fid]]["ev"] = i
        for x in self.ignore:
            x["ev"] = next(i for i, e in enumerate(self.events) if e["v"] == "noise" and e["title"] == x["title"])
        return self._result()

    def _gateways(self):
        """The router is the local address behind the hardware address that carries Internet traffic."""
        carry = Counter()
        for (_, mac), x in self.out.items():
            carry[mac] += x[0]
        self.gateways, self.gw_mac = set(), {}
        owner = {}
        for ip, macs in self.claim.items():
            for mac in macs:
                owner.setdefault(mac, set()).add(ip)
        for mac, n in carry.most_common(3):
            if n < 0.05 * sum(carry.values()):
                continue
            # A spoofing device also carries traffic, so prefer an address that several devices ask for or that gives out DHCP or DNS.
            ips = [ip for ip in owner.get(mac, set()) | {i for i in self.mac_ips.get(mac, ()) if self.place.get(i) == "l"}]
            hint = [ip for ip in ips if ip in self.dhcp or any(ip in s for s in self.dns.values()) or ip.endswith((".1", ".254"))]
            for ip in (hint or (ips if len(ips) == 1 else []))[:1]:
                self.gateways.add(ip)
                self.gw_mac.setdefault(ip, mac)
        for ip in self.gateways:
            self.devices.setdefault(ip, [0, 0, next(iter(self.claim.get(ip, {})), self.gw_mac[ip]), 0, 0.0])

    def _vantage(self):
        part = Counter()
        total = 0
        for (a, b), n in self.pair.items():
            total += n
            part[a] += n
            if self.place.get(b) == "l":
                part[b] += n
        top = part.most_common(1)
        self.only = top[0][0] if top and total and top[0][1] >= 0.98 * total and len(self.devices) > 0 else None

    def _r_arp(self):
        for ip, macs in self.claim.items():
            macs = {m: x for m, x in macs.items() if not m.startswith(SHARED_MACS)}
            if len(macs) < 2:
                continue
            byage = sorted(macs, key=lambda m: macs[m][3])
            # The impostor is the one that also owns another address. Otherwise, the one that arrived later.
            other = {m: [i for i in self.mac_ips.get(m, ()) if i != ip and self.place.get(i) == "l"] + [i for i, c in self.claim.items() if i != ip and m in c and len(c) == 1] for m in macs}
            liars = [m for m in byage if other[m]]
            bad = liars[-1] if liars and len(liars) < len(macs) else byage[-1]
            real = next(m for m in byage if m != bad)
            x = macs[bad]
            if self.mac_last.get(real, 0) < x[3]:
                continue                                          # the old device left: the address simply changed hands
            gw = ip in self.gateways
            strong = gw or x[1] >= LIMITS["unsolicited"]
            me = next((i for i in other[bad]), "")
            src = self.who(me) if me else bad
            victims = sorted(((i, o) for (i, m), o in self.out.items() if m == bad and i not in other[bad] and i != ip), key=lambda z: -z[1][0])
            told = [next((i for i in self.mac_ips.get(m, ()) if self.place.get(i) == "l"), m) for m in x[5] if m != BROADCAST]
            vic = [v for v, _ in victims] or told
            role = "router" if gw else self.who(ip)
            vendor = self.vendor(bad)
            saw = f"Two hardware addresses claim {ip} ({'the router' if gw else role}): {real} and {bad} ({vendor}). The second one sent {num(x[0], 'ARP message')} about it, {x[1]:,} of them answers nobody asked for."
            if victims:
                saw += f" Internet traffic from {listed([self.who(v) for v in vic])} then went to that second device."
            fid = "arp:" + ip
            title = (f"Someone may be intercepting {self.who(vic[0]) if len(vic) == 1 else 'several devices' if vic else 'the network'}" if gw and strong else f"Two devices claim the address {ip}")
            self.add(fid, "bad" if strong else "warn", title, f"{src} → {listed([self.who(v) for v in vic]) or 'everyone'}", saw,
                     "This matches ARP spoofing: a device pretends to be another one, usually the router, so that traffic passes through it. It can then read anything unencrypted and see which sites are visited.",
                     "Sometimes. A replaced router, a backup router or two devices configured with the same address also cause this." + (" Traffic really changed its path here, which makes an accident less likely." if victims else " Check the hardware addresses before accusing anyone."),
                     [["See who claims an address twice", "arp.duplicate-address-detected"], [f"On an affected computer, see which hardware address it believes in. The other one is {real}", "arp -a"], ["See the traffic that goes to the second device", f"eth.dst == {bad}" + (f" && ip.dst != {me}" if me and ":" not in me else "")]],
                     ["Find the device and disconnect it. Do not wipe it, because it is evidence.", "Change passwords used on the affected devices since then.", "Turn on Dynamic ARP Inspection if the switch supports it."],
                     "High. The false answers and the changed path agree" if victims else "Medium. Two devices claim the address, but no traffic was seen changing its path",
                     [f"Find {src} and disconnect it" if strong else f"Find out which device should be {ip}", f"It seems to be posing as {'the router' if gw else role}." if strong else "Two devices answer for that address."],
                     "T1557.002, ARP Cache Poisoning",
                     [[me or bad, ip, "bad", "poses as the " + ("router" if gw else "device")]] + [[v, me or bad, "bad", "traffic goes this way"] for v in vic[:3]],
                     {**{v: ("Its Internet traffic goes through another device" if victims else "Received the false answers") for v in vic}, **({me: f"Says it is {'the router' if gw else ip}"} if me else {}), ip: ("Another device claims its address", "ok")}, me or bad)
            self.event(x[2], x[3], "arp", "bad" if strong else "warn", f"A second device says it is {'the router' if gw else ip}", f"{src} says \"{ip} is me\". {num(x[0], 'time')} in this capture.", ["ARP"], num(x[0], "packet"), [i for i in [me, ip, *vic[:5]] if i],
                       ["Yes, this comes first." if strong else "Yes, check which one is real.", "Whoever is believed to be the router receives everyone's traffic. This is how ARP spoofing starts."],
                       [("kind IN ('arp-r','arp-q') AND src=? AND info LIKE ?", (bad, f"%{ip}%"))], fid, 0, "duplicate address")
            if victims:
                n = sum(o[0] for _, o in victims)
                _, o = min(victims, key=lambda z: z[1][2])
                self.event(o[1], max(o[2], x[3]), "tls", "bad", f"Traffic from {listed([self.who(v) for v in vic])} goes through that device", f"Packets for the Internet carry the hardware address of {src} instead of {'the router' if gw else 'the real device'}.", ["Ethernet"], num(n, "packet"), [i for i in [*vic[:5], me] if i],
                           ["Yes. The trick worked.", "The false answer was the attempt and this is the effect. Two separate facts pointing the same way are much stronger than one."],
                           [("dmac=? AND src=?", (bad, v)) for v in vic[:50]], fid, 2, "wrong path", {"layer": "eth"})
        for mac, asks in self.arp_ask.items():
            best, start = busiest([x[0] for x in asks.values()], LIMITS["scan_window"])
            if best < LIMITS["arp_sweep"]:
                continue
            me = next((i for i in self.mac_ips.get(mac, ()) if self.place.get(i) == "l"), next((i for i, c in self.claim.items() if mac in c), mac))
            if me in self.gateways:
                continue
            first = min((x for x in asks.values() if x[0] >= start), key=lambda z: z[0])
            self._sweep_finding("asweep:" + mac, me, f"asked for {best} different addresses in under a minute, using ARP", best, first, [("kind='arp-q' AND src=?", (mac,))], "arp", f"arp.opcode == 1 && eth.src == {mac}")

    def _sweep_finding(self, fid, src, did, n, first, where, c, filt):
        w = self.who(src)
        self.add(fid, "warn", f"{w} went through the network looking for devices", f"{w} → local network", f"{w} {did}.",
                 "It was making a list of who is here. Attackers do this soon after getting in, before choosing a target.",
                 "Often, yes. IT inventory tools, printer setup programs and scanners like Nmap do the same. Ask before you accuse.",
                 [["See every address it tried", filt]], [f"Ask who uses {w} and whether a scan was planned.", "If nobody knows, look at what else that device did in the Story."],
                 "High that it was a sweep. Who did it and why is unknown", [f"Ask who uses {w}", "It searched the network for other devices."], "T1018, Remote System Discovery", (), {src: "Searched the network for other devices"}, src)
        self.event(first[1], first[0], c, "warn", f"{w} searched the network for devices", f"It {did}.", ["ARP" if c == "arp" else "TCP"], num(n, "address", "addresses"), [src], ["Yes, unless it is your own scanner.", "One computer asking for everyone in a row is making a map of the network. Ask who runs it."], where, fid, 0, "network sweep")

    def _r_creds(self):
        groups = defaultdict(list)
        for (what, cl, sv, port), x in self.creds.items():
            if x["n"] > 0:
                groups[what, sv, port].append((cl, x))
        safer = {"FTP": "SFTP or FTPS", "HTTP login": "HTTPS", "HTTP form": "HTTPS", "POP3 mail": "POP3 with TLS (port 995)", "IMAP mail": "IMAP with TLS (port 993)", "SMTP mail": "SMTP with TLS (port 587)", "LDAP": "LDAPS (port 636)"}
        filt = {"FTP": 'ftp.request.command == "USER" || ftp.request.command == "PASS"', "HTTP login": "http.authorization", "HTTP form": 'http.request.method == "POST" && urlencoded-form.key', "POP3 mail": 'pop.request.command == "PASS"', "IMAP mail": 'imap.request.command == "LOGIN"', "SMTP mail": "smtp.auth.password", "LDAP": "ldap.simple"}
        kinds = {"FTP": "'ftp-user','ftp-pass','ftp-ok'", "HTTP login": "'http-cred'", "HTTP form": "'http-cred'", "POP3 mail": "'pop-pass'", "IMAP mail": "'imap-login'", "SMTP mail": "'smtp-auth'", "LDAP": "'ldap-bind'"}
        for (what, sv, port), cls in groups.items():
            cls.sort(key=lambda z: z[1]["t"])
            users = sorted({u for _, x in cls for u in x["users"]})
            anon = what == "FTP" and users and all(u.lower() in ("anonymous", "ftp") for u in users)
            v = "low" if anon else "bad"
            ok = any(x["ok"] for _, x in cls)
            x = cls[0][1]
            s, names = self.who(sv), listed([self.who(c) for c, _ in cls])
            n = sum(x["n"] for _, x in cls)
            fid = f"cred:{what}:{sv}:{port}"
            user = f" User: {listed(users)}." if users else ""
            self.add(fid, v, f"{s} accepts files from anyone, without encryption" if anon else f"A password for {s} travels readable", f"{names} → {s}",
                     f"{names} logged in to {s} with {what}, port {port}, {times(n)}.{user} The {'connection is' if anon else 'password is'} in plain text" + (" and the server accepted it." if ok else "."),
                     "Anyone who can see this traffic can read and change the files." if anon else "Anyone who can see this traffic can copy the password and use it.",
                     "Yes, public file servers work like this. Check that nothing private is there." if anon else "The login itself may be legitimate. The exposure is real either way.",
                     [["See the login", filt[what]], ["See whether other devices do the same", "ftp || telnet || pop || imap || http.authbasic"]],
                     (["Check what the server shares and close it if nobody needs it."] if anon else ["Change this password, and change it anywhere it was reused."]) + [f"Use {safer[what]} instead."],
                     "High. The login is readable in the capture", [f"Check what {s} shares" if anon else f"Change the password used on {s}", "It accepts anonymous logins." if anon else "It was readable" + (", and it works." if ok else ".")],
                     "" if anon else "T1040, Network Sniffing", [[c, sv, v, "anonymous FTP" if anon else "readable password"] for c, _ in cls[:3]],
                     {sv: "Accepts anonymous visitors" if anon else "Accepts a login without encryption", **{c: f"Logged in to {s} without encryption" for c, _ in cls}})
            self.event(x["no"], x["t"], "http", v, "Anonymous FTP login" if anon else "A password crossed the network readable", f"{names} logged in to {s} with {what}, which has no encryption.{user}", [what.split()[0]], num(n, "login"), [sv] + [c for c, _ in cls[:6]],
                       ["Only a little." if anon else "Yes.", "No secret was exposed, but the content is readable." if anon else "You are looking at a real login. Anyone with the same view of the network can read it too."],
                       [(f"kind IN ({kinds[what]}) AND ((src=? AND dst=?) OR (src=? AND dst=?))", (c, sv, sv, c)) for c, _ in cls[:50]], fid, 0, "" if anon else "password visible")

    def _r_telnet(self):
        for table, what in ((self.telnet, "Telnet"), (self.vnc, "")):
            for (cl, sv, extra), x in table.items():
                name = what or ("VNC" if extra == "VNC" else "rlogin")
                v = "bad" if name != "VNC" else "warn"
                a, s = self.who(cl), self.who(sv)
                fid = f"remote:{name}:{cl}:{sv}"
                if fid in [f["id"] for f in self.finds]:
                    continue
                self.add(fid, v, f"{s} is controlled without encryption", f"{a} → {s}", f"{a} used {name} with {s}: {num(x[0], 'packet')}.",
                         "VNC shows and controls a screen. Without extra protection, someone watching can follow what happens on it." if name == "VNC" else f"{name} sends every key one by one in plain text, including the user and the password.",
                         "Yes, if VNC runs inside a VPN or uses its own encryption. Check it." if name == "VNC" else "The session may be legitimate, and old switches or routers may offer nothing else. The exposure is real either way.",
                         [["See the session", name.lower()], ["Read the conversation: right click a packet, then Follow, TCP Stream", f"ip.addr == {sv} && tcp" if ":" not in sv else f"ipv6.addr == {sv} && tcp"]],
                         [f"Use {'VNC through SSH or a VPN' if name == 'VNC' else 'SSH'} instead.", f"Turn {name} off on {s}." if name != "VNC" else "Protect it with a strong password."] + (["Change the password used in this session."] if name != "VNC" else []),
                         "Medium. The protocol is certain, its protection is not" if name == "VNC" else "High. The session is readable in the capture", [f"Turn off {name} on {s}" if name != "VNC" else f"Check how VNC is protected on {s}", "Everything typed there is readable." if name != "VNC" else "It may be readable."],
                         "T1021.005, Remote Services: VNC" if name == "VNC" else "T1040, Network Sniffing", [[cl, sv, v, name]], {cl: f"Controls {s} with {name}", sv: f"Can be controlled with {name}"})
                self.event(x[1], x[2], "http", v, f"{a} controlled {s} with {name}", "The screen may be visible to others." if name == "VNC" else "Every key travels in plain text, including passwords.", [name], num(x[0], "packet"), [cl, sv],
                           ["Yes, check how it is protected." if name == "VNC" else "Yes.", "Remote control is powerful, so it should always be encrypted."], [("kind=? AND ((src=? AND dst=?) OR (src=? AND dst=?))", ("vnc" if not what else "telnet", cl, sv, sv, cl))], fid, 0, "readable session")

    def _r_scan(self):
        for (src, dst), ports in self.ports.items():
            if len(ports) < LIMITS["scan_ports"]:
                continue
            best, start = busiest([x[0] for x in ports.values()], LIMITS["scan_window"])
            if best < LIMITS["scan_ports"] and len(ports) < LIMITS["scan_slow"]:
                continue
            a, s = self.who(src), self.who(dst)
            ts = [x[0] for x in ports.values()]
            first = min(ports.values())
            span = max(ts) - min(ts)
            opened = sorted(int(p) for p in self.opened.get((dst, src), ()))
            # A server answering FTP data or similar on many ports is a conversation, not a scan: most scanned ports never answer.
            if len(opened) > 0.5 * len(ports):
                continue
            v6 = ":" in src
            ipf = "ipv6" if v6 else "ip"
            fid = f"scan:{src}:{dst}"
            took = f"{span:.0f} seconds" if span >= 2 else "under 2 seconds"
            op = f"Ports {listed(opened, 6)} answered." if len(opened) > 1 else f"Port {opened[0]} answered." if opened else "None of them answered as open."
            self.add(fid, "warn", f"{a} scanned {s}", f"{a} → {s}", f"{a} tried {len(ports):,} different ports on {s} in {took}. {op}",
                     "It was looking for services it could use. Scanning is often the step before an attack.", "Often, yes. IT teams scan their own network, and so do inventory tools. Ask before you accuse.",
                     [["See every port it tried", f"{ipf}.src == {src} && {ipf}.dst == {dst} && tcp.flags.syn == 1 && tcp.flags.ack == 0"], ["See which ports were open", f"{ipf}.src == {dst} && {ipf}.dst == {src} && tcp.flags.syn == 1 && tcp.flags.ack == 1"]],
                     [f"Ask who uses {a} and whether a scan was planned.", f"Close the services {s} does not need."], "High that it was a scan. Who did it and why is unknown",
                     [f"Ask who uses {a}", f"It scanned {s}."], "T1046, Network Service Discovery", [[src, dst, "warn", "port scan"]], {src: f"Scanned {s}", dst: f"Was scanned by {a}"}, src)
            self.event(first[1], first[0], "tcp", "warn", f"{a} tried {len(ports):,} ports on {s}", f"It sent a SYN to each one, in {took}. {op}", ["TCP"], num(len(ports), "port"), [src, dst],
                       ["Yes, unless it is your own scanner.", "One computer trying many ports in seconds is looking for a way in, or making an inventory. Ask who runs it."],
                       [("kind='syn' AND src=? AND dst=?", (src, dst)), ("kind IN ('synack','rst') AND src=? AND dst=?", (dst, src))], fid, 0, "port scan")
        for (src, port), dsts in self.sweep.items():
            if len(dsts) < LIMITS["sweep_hosts"]:
                continue
            best, start = busiest([x[0] for x in dsts.values()], LIMITS["scan_window"])
            if best >= LIMITS["sweep_hosts"]:
                self._sweep_finding(f"sweep:{src}:{port}", src, f"tried port {port} on {best} local devices in under a minute", best, min(dsts.values()), [("kind='syn' AND src=? AND dport=?", (src, port))], "tcp", f"{'ipv6' if ':' in src else 'ip'}.src == {src} && tcp.dstport == {port} && tcp.flags.syn == 1 && tcp.flags.ack == 0")

    def _r_beacon(self):
        self.beats = []
        for (src, dst, port), (_, no, times) in self.starts.items():
            r = rhythm(times) if len(times) >= LIMITS["beacon_min"] else None
            if not r:
                continue
            gap, ts = r
            a, nm = self.who(src), self.name.get(dst, "")
            every = f"{gap:.0f} seconds" if gap < 120 else f"{gap / 60:.0f} minutes"
            fid = f"beacon:{src}:{dst}:{port}"
            self.add(fid, "warn", f"{a} contacts the same server on a schedule", f"{a} → {nm or dst}", f"{num(len(ts), 'connection')} to {dst}" + (f" ({nm})" if nm else "") + f", port {port}, one about every {every}." + ("" if nm else " No name was seen for that address."),
                     "It could be a normal service checking for news. It could also be a beacon: infected devices check in regularly to ask for orders.",
                     "Quite possibly. Cameras, backups, chat and update programs do this. The rhythm alone proves nothing, so find out who owns the server.",
                     [["Find the owner of the address", f"whois {dst}"], ["See the calls and their times", f"{'ipv6' if ':' in dst else 'ip'}.dst == {dst} && tcp.flags.syn == 1"]],
                     [f"Look for the program on {a} that makes these calls.", "If nobody can explain it, disconnect the device and investigate."],
                     "Low. The rhythm is certain, but the server has a name you can look up" if nm else "Medium. The rhythm is certain, the reason is not", [f"Find out who owns {nm or dst}", f"{a} contacts it every {every}."], "T1071, Application Layer Protocol", [[src, dst, "warn", "every " + every]], {src: f"Contacts {nm or dst} every {every}"}, src)
            self.event(no, times[0], "tcp", "warn", f"{a} contacts the same server every {every}", f"{num(len(ts), 'connection')} to {nm or dst}, port {port}.", ["TCP"], num(len(ts), "connection"), [src],
                       ["Yes. Find out who owns that server.", "People are irregular and programs are punctual. A fixed rhythm may be a normal service, or malware asking for orders (a beacon)."], [("kind='syn' AND src=? AND dst=? AND dport=?", (src, dst, port))], fid, 1, "regular rhythm")
            self.beats.append({"fid": fid, "label": f"{a} contacting {nm or dst} every {every}", "t": ts[:400]})
        self.beats = self.beats[:3]

    def _r_dhcp(self):
        if len(self.dhcp) < 2:
            return
        order = sorted(self.dhcp, key=lambda i: (i not in self.gateways, self.dhcp[i][2]))
        good, odd = order[0], order[1:]
        x = self.dhcp[odd[0]]
        self.add("dhcp", "warn", "More than one device hands out addresses", f"{listed(odd)} → everyone", f"DHCP answers came from {listed(order)}. Usually one device does this, most often the router.",
                 "Whoever answers DHCP also says who the router and the DNS server are. A false one can redirect every device that joins.", "Often, yes. Someone may have plugged in a home router the wrong way, and large networks use two servers on purpose.",
                 [["See who answers", "dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5"]], [f"Find out what {listed(odd)} is.", "Turn on DHCP snooping if the switch supports it."], "High that both answered. Whether it was planned is unknown",
                 [f"Find out what {odd[0]} is", "It also hands out addresses."], "T1557.003, DHCP Spoofing", [[odd[0], good, "warn", "second DHCP server"]], {**{i: "Also hands out addresses" for i in odd}, good: ("Hands out addresses, as expected", "ok")}, odd[0])
        self.event(x[1], x[2], "local", "warn", "A second device hands out addresses", f"{odd[0]} answered a DHCP request. {good} does too.", ["DHCP"], num(x[0], "answer"), order, ["Yes, check whether it was planned.", "A false DHCP server can tell new devices to use a false router."], [("kind='dhcp' AND src=?", (i,)) for i in odd], "dhcp", 0, "second server")

    def _r_dns(self):
        servers = {s for c in self.dns.values() for s in c}
        use = Counter(s for c, x in self.dns.items() if c not in servers for s in x)
        self.dns_main = [s for s, _ in use.most_common(2)]
        if len(use) < 2:
            return
        main = use.most_common(1)[0][0]
        for s in use:
            if s == main or s in RESOLVERS or self.place.get(s) != "e":
                continue
            cl = [c for c, x in self.dns.items() if s in x and c not in servers]
            if use[s] * 2 >= use[main]:
                continue
            no, t = min((self.dns_first[c, s] for c in cl), key=lambda z: z[1])
            n = sum(self.dns[c][s] for c in cl)
            names = listed([self.who(c) for c in cl])
            fid = "dns:" + s
            self.add(fid, "warn", f"{names} asks an unusual DNS server", f"{names} → {s}", f"{num(n, 'question')} went to {s}. The other devices use {main}.",
                     "Whoever answers DNS decides where each name leads. Malware sometimes changes this setting to send people to false sites.", "Often, yes. Some programs, VPNs and people choose their own DNS server.",
                     [["Find the owner of the address", f"whois {s}"], ["See the questions", f"dns && {'ipv6' if ':' in s else 'ip'}.dst == {s}"]], [f"Check the DNS setting on {names}.", "Consider allowing only your own DNS server in the firewall."], "Medium. The server is different, the reason is not known", [f"Check the DNS setting on {names}", "It uses a different server from the rest."], "", [[cl[0], s, "warn", "unusual DNS"]], {c: f"Asks the DNS server {s}" for c in cl})
            self.event(no, t, "dns", "warn", f"{names} asked an unusual DNS server", f"{s} is not the server the rest of the network uses ({main}).", ["DNS"], num(n, "question"), cl[:6], ["Yes, check who chose it.", "The DNS server decides where each name leads."], [("kind='dns-q' AND dst=?", (s,)), ("kind='dns-r' AND src=?", (s,))], fid, 1, "unusual server")

    def _r_tunnel(self):
        for (cl, base), (names, no, t) in self.long.items():
            if len(names) < LIMITS["tunnel_names"]:
                continue
            a = self.who(cl)
            fid = f"tunnel:{cl}:{base}"
            ex = min(names)
            self.add(fid, "warn", f"{a} looks up long, strange names", f"{a} → {base}", f"{num(len(names), 'different long name')} under {base}, for example {ex[:40]}….{base}.",
                     "Data can be hidden inside DNS names to take it out of a network without being noticed. This is called a DNS tunnel.", "Often, yes. Antivirus programs and some large services also use long, changing names. Look up the domain first.",
                     [["See the names", f'dns.qry.name contains "{base}"'], ["Find the owner of the domain", f"whois {base}"]], [f"If you do not recognize {base}, block it and examine {a}."], "Medium. The names are unusual, the content is unknown", [f"Find out what {base} is", f"{a} sends it long, changing names."], "T1071.004, Application Layer Protocol: DNS", (), {cl: f"Looks up long, changing names under {base}"}, cl)
            self.event(no, t, "dns", "warn", f"{a} looks up long, strange names", f"{num(len(names), 'different name')} under {base}.", ["DNS"], num(len(names), "name"), [cl], ["Yes, look up the domain.", "Normal names are short and repeat. Long names that never repeat may be carrying data."], [("kind='dns-q' AND src=? AND info LIKE ?", (cl, f"%{base}%"))], fid, 0, "possible tunnel")
        for cl, (doms, no, t) in self.nx.items():
            if len(doms) < LIMITS["nx_domains"]:
                continue
            a = self.who(cl)
            fid = "nx:" + cl
            self.add(fid, "warn", f"{a} looks for many sites that do not exist", f"{a} → DNS", f"{num(len(doms), 'different domain')} did not exist, for example {listed(sorted(doms))}.",
                     "Some malware invents names every day until one of them works, to find whoever controls it.", "Sometimes. A wrong setting, an old program or a browser testing the connection also cause failures, usually fewer.",
                     [["See the failed lookups", "dns.flags.rcode == 3"]], [f"Look at the names. If they seem random, examine {a} with an antivirus."], "Medium. The failures are certain, the cause is not", [f"Look at the names {a} asks for", "Many of them do not exist."], "T1568.002, Domain Generation Algorithms", (), {cl: "Looks for many sites that do not exist"}, cl)
            self.event(no, t, "dns", "warn", f"{a} asks for sites that do not exist", f"{num(len(doms), 'different domain')} failed.", ["DNS"], num(len(doms), "domain"), [cl], ["Yes, read the names.", "A few failures are normal. Dozens of random-looking names are not."], [("kind='dns-r' AND dst=? AND info LIKE '%No such name%'", (cl,))], fid, 0, "failed names")

    def _r_llmnr(self):
        for src, x in self.llmnr_ans.items():
            if len(x[3]) < 3 or src in self.gateways:
                continue
            a = self.who(src)
            fid = "poison:" + src
            self.add(fid, "bad", f"{a} answers to names that are not its own", f"{a} → Windows devices", f"{a} answered {num(x[0], 'local question')} for {len(x[3])} different names: {listed(sorted(x[3]))}.",
                     "A device should answer only to its own name. Answering to everything is how tools like Responder collect Windows login attempts.", "Rarely. A name server for old Windows networks (WINS) could do it. Ask who runs it.",
                     [["See the answers", "(llmnr && dns.flags.response == 1) || nbns.flags.response == 1"]], ["Find the device and disconnect it.", "Turn off LLMNR and NetBIOS name resolution by policy.", "Change the passwords of people who used Windows during that time."], "High. One device has one name, not several", [f"Find {a} and disconnect it", "It answers to names that are not its own."], "T1557.001, LLMNR/NBT-NS Poisoning", (), {src: "Answers to names that are not its own"}, src)
            self.event(x[1], x[2], "dns", "bad", f"{a} answers to names that are not its own", f"It answered for {listed(sorted(x[3]))}.", ["LLMNR"], num(x[0], "answer"), [src], ["Yes.", "A device has one name. One that answers to all of them is collecting logins."], [("kind='llmnr-r' AND src=?", (src,))], fid, 0, "false answers")
        if self.llmnr:
            n = sum(x[0] for x in self.llmnr.values())
            names = sorted({y for x in self.llmnr.values() for y in x[3]})
            devs = sorted(self.llmnr, key=lambda i: -self.llmnr[i][0])
            first = min(self.llmnr.values(), key=lambda x: x[2])
            self.add("llmnr", "low", "Windows asks the whole network for names", listed([self.who(d) for d in devs]), f"{num(n, 'question')} from {num(len(devs), 'device')}, sent to everyone" + (f", looking for {listed(names)}." if names else "."),
                     "Any device can answer, also one that lies, and receive a login attempt from the computer that asked.", "Yes, Windows commonly behaves like this. It is a weakness, not an incident.", [["See the questions and any answer", "llmnr || nbns"]],
                     ["Turn off LLMNR and NetBIOS name resolution by policy.", "Remove shortcuts to servers that no longer exist."], "High", ["Turn off LLMNR and NetBIOS names", "Windows asks everyone for names."], "T1557.001, LLMNR/NBT-NS Poisoning", (), {d: "Asks the whole network for names" for d in devs})
            self.event(first[1], first[2], "dns", "low", "Windows asked everyone for a name", f"DNS did not help, so {listed([self.who(d) for d in devs])} asked the whole network.", ["LLMNR"], num(n, "question"), devs[:10], ["Not urgent, but fix it.", "Any device can answer \"that's me\" and collect a login attempt."], [("kind='llmnr-q'", ())], "llmnr")

    def _r_tls(self):
        ver = {0x300: "SSL 3.0", 0x301: "TLS 1.0", 0x302: "TLS 1.1"}
        if not self.old_tls:
            return
        sv = sorted(self.old_tls, key=lambda s: self.old_tls[s][3])
        x = self.old_tls[sv[0]]
        names = listed([self.who(s) for s in sv])
        vs = listed(sorted({ver.get(self.old_tls[s][0], "SSL 2.0") for s in sv}))
        self.add("tls", "low", f"{names} {'uses' if len(sv) == 1 else 'use'} retired encryption", names, f"{num(len(sv), 'server')} answered with {vs}.", "These versions have known weaknesses. TLS 1.0 and 1.1 were officially retired in 2021.", "Yes, it is common in old devices such as printers and cameras.",
                 [["See servers that choose old versions", "tls.handshake.type == 2 && tls.handshake.version < 0x0303"]], ["Update the device or its software.", "If that is impossible, limit who can reach it."], "High", [f"Update {names}", "Its encryption is retired."], "", (), {s: "Uses retired encryption" for s in sv if self.place.get(s) == "l"})
        self.event(x[2], x[3], "tls", "low", f"{names} answered with old encryption", f"It chose {vs}. Today you expect TLS 1.2 or 1.3.", [vs.split(",")[0]], num(sum(self.old_tls[s][1] for s in sv), "connection"), [i for s in sv[:4] for i in (s, self.old_tls[s][4]) if self.place.get(i) == "l"],
                   ["Not urgent, but fix it.", "Old encryption has known weaknesses. Put it in the report as maintenance."], [("kind='tls-sh' AND src=?", (s,)) for s in sv[:100]], "tls")

    # ---------------------------------------------------------------- story, devices and answers

    def _story(self):
        K = self.kinds
        for mac, (no, t, ip, new, host) in sorted(self.joins.items(), key=lambda z: z[1][1])[:6]:
            if ip and new:
                nm = host or self.who(ip)
                self.event(no, t, "local", "ok", f"{nm if nm != ip else 'A device'} joined the network", f"It asked for an address with DHCP and got {ip}. Maker: {self.vendor(mac)}.", ["DHCP"], "DHCP", [ip], ["A quick look.", "Joining is normal. In an audit, write down every device that joins and ask whether someone recognizes it."], [("kind='dhcp' AND info LIKE '%Request%' AND no=?", (no,))])
        if "dns-q" in K and self.dns_n:
            x = K["dns-q"]
            self.event(x[1], x[2], "dns", "ok", f"Devices looked up {num(len(self.dns_names), 'name')}", f"They asked {listed([self.who(s) if self.who(s) == s else self.who(s) + ' (' + s + ')' for s in self.dns_main]) or 'a DNS server'}.", ["DNS"], num(self.dns_n, "question"), sorted(x[3])[:30], ["No.", "Every visit starts with a question like this. Random-looking names or an unknown DNS server would deserve attention, and the app checks for both."], [("kind IN ('dns-q','dns-r')", ())])
        top = sorted(self.tls.items(), key=lambda z: -self.pair.get((z[0][0], z[1][3]), 0))[:5]
        for (cl, nm), (n, no, t, sv) in top:
            self.event(no, t, "tls", "ok", f"{self.who(cl)} opened an encrypted connection to {nm}", "You can see the name of the site but not the content.", ["TLS"], f"{num(n, 'connection')} · {size(self.pair.get((cl, sv), 0))}", [cl], ["No.", "This is what healthy looks like. Learn this pattern well, because it makes the strange ones stand out."], [("kind='tls-ch' AND src=? AND dst=?", (cl, sv))])
        self.ignore = []

        def noise(kind, c, title, text, tags, skip, look, why, matter, kinds=None):
            xs = [K[k] for k in (kinds or [kind]) if k in K]
            if not xs:
                return
            x = min(xs, key=lambda z: z[2])
            n = sum(z[0] for z in xs)
            ks = ",".join(f"'{k}'" for k in (kinds or [kind]))
            devs = sorted(set().union(*(z[3] for z in xs)))
            self.event(x[1], x[2], c, "noise", title, text, tags, num(n, "packet"), devs[:60], ["No, skip it.", skip], [(f"kind IN ({ks})", ())])
            self.ignore.append({"title": title, "look": look, "why": why, "matter": matter})
        share = K["retx"][0] / self.tcp_n if "retx" in K and self.tcp_n else 0
        self.resend = share
        if share and share <= LIMITS["resend_ok"]:
            noise("retx", "tcp", "Some packets were sent again", f"{{n}} TCP packets were repeated, {share:.1%} of all TCP.", ["TCP"], "Wireshark paints these in alarming colors, but a few percent is normal. It is about quality, not security.", "Black rows with red letters", "Resent packets. Normal while they stay under a few percent.", "They pass about 10%, or they start together with another finding.")
        elif share:
            x = K["retx"]
            self.event(x[1], x[2], "tcp", "low", "Many packets had to be sent again", f"{x[0]:,} TCP packets were repeated, {share:.0%} of all TCP.", ["TCP"], num(x[0], "packet"), sorted(x[3])[:60], ["Not for security.", "It points to a weak Wi-Fi signal, a busy connection, or a capture that missed packets. People will notice it as slowness."], [("kind='retx'", ())])
        noise("mdns", "local", "Devices announced themselves", "{n} messages where TVs, printers, phones and computers say they are here.", ["mDNS", "SSDP"], "They do this all day. It would matter if a server announced a service it should not offer.", "Constant announcements (mDNS, SSDP)", "TVs, printers and phones saying they exist.", "A device you do not recognize announces itself, or a server offers something it should not.", ["mdns", "ssdp"])
        noise("arp-q", "arp", "Devices asked who has an address", "{n} ARP questions and answers, the normal way to find a neighbor.", ["ARP"], "Questions are normal. Answers that nobody asked for are not, and the app checks for them.", "\"Who has...?\" ARP questions", "Devices looking for each other.", "You see answers without questions, or one device asks for every address in order.", ["arp-q", "arp-r"])
        noise("rst", "tcp", "Some connections ended with a reset", "{n} connections were closed with RST instead of a polite goodbye.", ["TCP"], "Programs and servers do this to finish quickly. Hundreds in seconds would look like a scan.", "Resets (RST)", "Connections closed quickly, or a port that is closed.", "Hundreds in a few seconds between two devices. That is what a scan looks like.")
        noise("http-req", "http", "Some web requests were not encrypted", "{n} HTTP requests. Systems use them to test the connection and check certificates.", ["HTTP"], "No login was found in them. It would matter if the page had a form or private information.", "Plain HTTP requests", "Connection tests and certificate checks often use them.", "The page has a login, a form or private information.")

    def _devices(self):
        worst = {}
        for f in self.finds:
            for ip, (text, v) in f["devs"].items():
                if ip not in worst or LEVELS.index(v) > LEVELS.index(worst[ip][0]):
                    worst[ip] = (v, text)
        names = defaultdict(list)
        for (cl, nm), x in sorted(self.tls.items(), key=lambda z: -self.pair.get((z[0][0], z[1][3]), 0)):
            names[cl].append(nm)
        out = []
        for ip, d in self.devices.items():
            mac = next((m for m, c in sorted(self.claim.get(ip, {}).items(), key=lambda z: z[1][3])), d[2])
            behind = d[2] in self.gw_mac.values() and ip not in self.gateways
            did = worst[ip][1] if ip in worst else ""
            if not did:
                did = "Connects the network to the Internet" if ip in self.gateways else ("Connected to " + listed(names[ip]) if names[ip] else "Sent " + size(d[1]) if d[1] > 50_000 else "Little traffic")
            ports = sorted(p for p in self.serves.get(ip, ()) if p < 49152)
            out.append(dict(ip=ip, name="Router" if ip in self.gateways else self.host.get(ip, ""), mac="" if behind else mac, maker="Behind the router" if behind else self.vendor(mac), did=did, ports=ports[:12], out=d[1], inn=d[3], v=worst[ip][0] if ip in worst else "ok" if ip in self.gateways or d[1] > 50_000 else "noise"))
        out.sort(key=lambda d: (-LEVELS.index(d["v"]), -(d["out"] + d["inn"])))
        return out

    def _checks(self):
        ids = {f["id"].split(":")[0]: f for f in reversed(self.finds)}
        me = self.only
        own = f" in the traffic of {me}" if me else ""
        short = self.secs < LIMITS["beacon_time"]

        def row(keys, name, clean, seen=True):
            hit = [f for f in self.finds if f["id"].split(":")[0] in keys]
            if hit:
                return [hit[0]["v"], name, hit[0]["title"] + (f", and {len(hit) - 1} more" if len(hit) > 1 else "")]
            return ["ok", name, clean] if seen else ["na", name, "Nothing of this kind in the capture"]
        K = self.kinds
        rows = [
            row({"arp"}, "Two devices, one address", "Each address has one owner", "arp-q" in K or "arp-r" in K),
            row({"cred"}, "Readable passwords", "None seen" + own),
            row({"remote"}, "Remote control in plain text", "No Telnet or VNC" + own),
            row({"scan", "sweep", "asweep"}, "Scans", "None seen" + (f" against or from {me}" if me else "")),
            row({"beacon"}, "Regular calls to outside", "No steady rhythm" + own),
            row({"dns"}, "Unexpected DNS servers", "Nothing unusual", bool(self.dns)),
            row({"tunnel", "nx"}, "Strange DNS names", "No long or random names", bool(self.dns)),
            row({"dhcp"}, "Second DHCP server", "Only one answered", bool(self.dhcp)),
            row({"poison", "llmnr"}, "Weak name resolution", "No LLMNR or NetBIOS questions"),
            row({"tls"}, "Outdated encryption", "TLS 1.2 or newer", "tls-sh" in K),
        ]
        if short and rows[4][0] == "ok":
            rows[4] = ["na", rows[4][1], "The capture is too short to show a rhythm"]
        rows.append(["na", "Content of encrypted traffic", "Cannot be checked from a capture"])
        return rows

    def _answers(self, devs, checks):
        by = lambda *keys: [f for f in self.finds if f["id"].split(":")[0] in keys]
        serious = [f for f in self.finds if f["v"] in ("bad", "warn")]
        seen = f"Only traffic of {self.only} is visible here, so the rest of the network was not checked." if self.only else "That is true for what this capture can show. Read its limits at the end."

        def ans(fs, yes, no):
            return [yes(fs), " ".join(f["saw"] for f in fs[:2])] if fs else [no, seen]
        people = Counter(f["lead"] for f in serious if f["lead"])
        lead = people.most_common(1)[0] if people else None
        if serious:
            f = serious[0]
            start = f"Start with one device: {self.who(lead[0])}." if lead and lead[1] > 1 else f["title"] + "."
            allq = [("Yes. " if f["v"] == "bad" else "There is something to check. ") + start, (f"It appears in {lead[1]} findings. " if lead and lead[1] > 1 else "") + f["saw"]]
        elif self.finds:
            allq = ["Nothing alarming, with some things to improve.", listed([f["title"] for f in self.finds]) + ". " + seen]
        else:
            allq = ["Nothing alarming in this capture.", seen]
        odd = [d for d in devs if d["v"] in ("bad", "warn")]
        return [
            ["Is anything wrong on this network?", *allq],
            ["Who is connected?", f"{num(len(devs), 'device')} " + ("sent something." if not odd else f"sent something. Look first at {listed([d['name'] or d['ip'] for d in odd])}."), "Open Devices for the full list, and ask whether someone recognizes each one. Devices that stayed silent do not appear."],
            ["Is someone intercepting traffic?", *ans(by("arp", "dhcp", "dns", "poison"), lambda f: "Possibly. " + f[0]["title"] + ".", "No sign of it." if checks[0][0] != "na" else "No sign of it, but there was no ARP traffic to check.")],
            ["Do passwords travel readable?", *ans(by("cred", "remote"), lambda f: f"Yes. {f[0]['title']}.", "None were seen.")],
            ["Is a device calling home?", *ans(by("beacon", "tunnel", "nx"), lambda f: f"Maybe. {f[0]['title']}.", "No steady rhythm or strange names were seen." if checks[4][0] != "na" else "The capture is too short to tell.")],
            ["Is someone looking for a way in?", *ans(by("scan", "sweep", "asweep"), lambda f: f"Someone was looking around. {f[0]['title']}.", "No scan was seen.")],
        ]

    def _limits(self):
        m = self.secs / 60
        span = num(max(1, round(self.secs)), "second") if m < 2 else f"{m:.0f} minutes" if m < 120 else f"{m / 60:.1f} hours"
        out = [f"It covers {span}. A device that was off, or something that happened at another time, is not here."]
        if self.only:
            out.append(f"Almost all the traffic belongs to {self.only}, so this was probably recorded on that computer or on a normal connection. Other devices appear only when they speak to everyone. A clean result does not mean the network is clean.")
        vpn = sum(n for p, n in self.proto.items() if p in TUNNELS)
        if vpn > 0.5 * max(self.n, 1):
            out.append("Most of the traffic is inside a VPN or another encrypted tunnel, so what happens in it cannot be checked.")
        if self.proto.get("802.11", 0) > 0.3 * max(self.n, 1):
            out.append("This is a raw Wi-Fi recording. Most of its content is encrypted by the Wi-Fi itself.")
        out += ["Encrypted content stays hidden. You see who talks to whom, how much and when.", "An address identifies a device, not the person behind it."]
        if self.capped:
            out.append("The capture has so many different conversations that some were left out of the summaries.")
        if self.skipped:
            out.append(f"{num(self.skipped, 'packet')} could not be read.")
        return out

    def _result(self):
        devs = self._devices()
        checks = self._checks()
        n = 60
        step = max(self.secs / n, 1e-9) if self.secs >= n else 1
        bars = [Counter() for _ in range(n if self.secs >= n else int(self.secs) + 1)]
        for s, c in self.tl.items():
            bars[max(0, min(len(bars) - 1, int(s / step)))].update(c)
        index = {f["id"]: f.get("ev") for f in self.finds}
        steps, done = [], set()
        for f in self.finds:
            if f["v"] in ("bad", "warn") and f["act"][0] not in done and len(steps) < 3:
                done.add(f["act"][0])
                steps.append([*f["act"], f["ev"]])
        remote = Counter()
        for (a, b), z in self.pair.items():
            if self.place.get(b) == "e":
                remote[self.name.get(b) or b] += z
        flagged = {x for f in self.finds for l in f["links"] for x in l[:2] if self.place.get(x) == "e"}
        return dict(
            packets=self.n, bytes=self.bytes, start=self.t0, secs=self.secs, finds=self.finds, events=self.events,
            devices=devs[:300], device_count=len(devs), checks=checks, answers=self._answers(devs, checks), limits=self._limits(), first=steps, ignore=self.ignore,
            span=step * len(bars), bars=[dict(b) for b in bars], beats=[dict(b, ev=index[b.pop("fid")]) for b in self.beats],
            remote=[r for r, _ in remote.most_common(4)], flagged=[[x, self.name.get(x) or x] for x in sorted(flagged)][:3],
            names={ip: nm for ip, nm in list(self.name.items())[:20000]}, only=self.only, gateways=sorted(self.gateways))
