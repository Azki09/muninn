"""Build small captures with known problems, and some without any. Nothing is sent to a network.

    python tests/make_samples.py [folder]      (default: samples/demo)

All addresses on the "Internet" are reserved for documentation, and every password is invented.
"""
import os
import random
import struct
import sys

ME, PC, NAS, TV, CAM, PRN, RT, EVIL, PHONE = (f"192.168.1.{n}" for n in (42, 23, 20, 30, 51, 60, 1, 66, 71))
MAC = {RT: "50:c7:bf:3e:22:10", PC: "f8:bc:12:7a:40:9e", NAS: "00:11:32:9c:1f:08", TV: "8c:79:f5:10:22:6b", CAM: "44:19:b6:20:5e:71", PRN: "3c:d9:2b:61:aa:17", EVIL: "b8:27:eb:5a:09:c4", PHONE: "da:31:7c:02:b4:e9", ME: "d4:d8:53:28:7c:3d"}
ALL = "ff:ff:ff:ff:ff:ff"
WEB, MAIL, ODD = "198.51.100.24", "198.51.100.80", "203.0.113.77"
PASSWORD = "Tr0ub4dor-demo"


def mac(x): return bytes(int(p, 16) for p in x.split(":"))
def ipb(x): return bytes(int(p) for p in x.split("."))


def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def qname(n): return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


class Cap:
    def __init__(self, seed=1):
        self.p, self.r, self.port, self.route = [], random.Random(seed), 50000, {}

    def raw(self, t, dst, src, typ, body):
        f = mac(dst) + mac(src) + struct.pack("!H", typ) + body
        self.p.append((t, f + b"\0" * (60 - len(f))))

    def ip(self, t, s, d, proto, body, dmac=None, ttl=64, smac=None):
        h = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(body), self.r.randrange(65536), 0x4000, ttl, proto, 0, ipb(s), ipb(d))
        h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
        self.raw(t, dmac or MAC.get(d) or self.route.get(s) or MAC[RT], smac or MAC.get(s) or MAC[RT], 0x800, h + body)

    def udp(self, t, s, d, sp, dp, body, dmac=None, **k):
        self.ip(t, s, d, 17, struct.pack("!4H", sp, dp, 8 + len(body), 0) + body, dmac, **k)

    def tcp(self, t, s, d, sp, dp, flags, seq=0, ack=0, body=b"", win=64240, **k):
        h = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 80, flags, win, 0, 0)
        pseudo = ipb(s) + ipb(d) + struct.pack("!BBH", 0, 6, len(h) + len(body))
        c = csum(pseudo + h + body)
        self.ip(t, s, d, 6, h[:16] + struct.pack("!H", c) + h[18:] + body, **k)

    def talk(self, t, c, s, port, says=(), gap=0.02, end="fin"):
        """A whole TCP conversation. says = [(True if the client speaks, bytes)]"""
        self.port += 1
        sp, a, b = self.port, 1000, 5000
        self.tcp(t, c, s, sp, port, 2, a)
        self.tcp(t + gap, s, c, port, sp, 0x12, b, a + 1)
        a, b, t = a + 1, b + 1, t + 2 * gap
        self.tcp(t, c, s, sp, port, 0x10, a, b)
        for mine, data in says:
            t += gap
            if mine:
                self.tcp(t, c, s, sp, port, 0x18, a, b, data)
                a += len(data)
                self.tcp(t + gap / 2, s, c, port, sp, 0x10, b, a)
            else:
                self.tcp(t, s, c, port, sp, 0x18, b, a, data)
                b += len(data)
                self.tcp(t + gap / 2, c, s, sp, port, 0x10, a, b)
        t += gap
        if end == "rst":
            self.tcp(t, s, c, port, sp, 4, b)
        else:
            self.tcp(t, c, s, sp, port, 0x11, a, b)
            self.tcp(t + gap, s, c, port, sp, 0x11, b, a + 1)
            self.tcp(t + 2 * gap, c, s, sp, port, 0x10, a + 1, b + 1)
        return t

    def dns(self, t, c, name, answer=None, server=RT, port=53, rcode=0):
        i, sp = self.r.randrange(65536), self.r.randrange(49152, 65000)
        q = qname(name) + struct.pack("!HH", 1, 1)
        self.udp(t, c, server, sp, port, struct.pack("!6H", i, 0x100, 1, 0, 0, 0) + q)
        ans = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ipb(answer)) if answer else b""
        self.udp(t + 0.018, server, c, port, sp, struct.pack("!6H", i, 0x8180 | rcode, 1, 1 if answer else 0, 0, 0) + q + ans)

    def arp(self, t, op, sip, smac, tip, tmac="00:00:00:00:00:00", to=None):
        self.raw(t, to or (ALL if op == 1 else tmac), smac, 0x806, struct.pack("!HHBBH", 1, 0x800, 6, 4, op) + mac(smac) + ipb(sip) + mac(tmac) + ipb(tip))

    def who(self, t, a, b):
        self.arp(t, 1, a, MAC[a], b)
        self.arp(t + 0.001, 2, b, MAC[b], a, MAC[a])

    def tls(self, t, c, s, name, version=0x303, size=3000, port=443):
        n = name.encode()
        sni = struct.pack("!HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
        new = version >= 0x304
        ext = sni + (struct.pack("!HHBH", 43, 3, 2, 0x304) if new else b"")
        leg = min(version, 0x303)
        rnd = bytes(self.r.randrange(256) for _ in range(32))
        ch = struct.pack("!H", leg) + rnd + b"\0" + struct.pack("!HHH", 4, 0x1301, 0x002F) + b"\1\0" + struct.pack("!H", len(ext)) + ext
        sx = struct.pack("!HHH", 43, 2, 0x304) if new else b""
        sh = struct.pack("!H", leg) + rnd + b"\0" + struct.pack("!HB", 0x1301 if new else 0x002F, 0) + (struct.pack("!H", len(sx)) + sx if sx else b"")
        hs = lambda k, b: struct.pack("!BHH", 22, leg if k == 2 else 0x301, len(b) + 4) + bytes([k]) + struct.pack("!I", len(b))[1:] + b
        data = lambda k: struct.pack("!BHH", 23, leg, k) + bytes(self.r.randrange(256) for _ in range(k))
        says = [(True, hs(1, ch)), (False, hs(2, sh)), (True, data(120))]
        while size > 0:
            says.append((False, data(min(1200, size))))
            size -= 1200
        self.talk(t, c, s, port, says)

    def dhcp(self, t, typ, client, ip="0.0.0.0", server=None, host=b""):
        op = 1 if typ in (1, 3) else 2
        b = struct.pack("!BBBBIHH4s4s4s4s", op, 1, 6, 0, 0x3A5F1C22, 0, 0, b"\0" * 4, ipb(ip if op == 2 else "0.0.0.0"), b"\0" * 4, b"\0" * 4) + mac(client) + b"\0" * 202 + b"\x63\x82\x53\x63" + bytes([53, 1, typ])
        if op == 1 and ip != "0.0.0.0":
            b += b"\x32\4" + ipb(ip)
        if server:
            b += b"\x36\4" + ipb(server)
        if host:
            b += bytes([12, len(host)]) + host
        b += b"\xff"
        if op == 1:
            self.udp(t, "0.0.0.0", "255.255.255.255", 68, 67, b, ALL, smac=client)
        else:
            self.udp(t, server, "255.255.255.255", 67, 68, b, ALL)

    def mdns(self, t, dev, name):
        n, srv = qname(name + ".local"), qname("_googlecast._tcp.local")
        self.udp(t, dev, "224.0.0.251", 5353, 5353, struct.pack("!6H", 0, 0x8400, 0, 2, 0, 0) + srv + struct.pack("!HHIH", 12, 1, 120, len(n)) + n + n + struct.pack("!HHIH", 1, 0x8001, 120, 4) + ipb(dev), "01:00:5e:00:00:fb", ttl=255)

    def llmnr(self, t, c, name, liar=None):
        i, sp = self.r.randrange(65536), self.r.randrange(49152, 65000)
        q = qname(name) + struct.pack("!HH", 1, 1)
        self.udp(t, c, "224.0.0.252", sp, 5355, struct.pack("!6H", i, 0, 1, 0, 0, 0) + q, "01:00:5e:00:00:fc", ttl=1)
        if liar:
            self.udp(t + 0.004, liar, c, 5355, sp, struct.pack("!6H", i, 0x8000, 1, 1, 0, 0) + q + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + ipb(liar))

    # ---- scenes

    def office(self, secs=600):
        """Ordinary traffic. A good audit stays calm here."""
        r = self.r
        self.dhcp(4, 3, MAC[PHONE], PHONE, host=b"Ana-phone")
        self.dhcp(4.02, 5, MAC[PHONE], PHONE, RT)
        for d in (PC, NAS, TV, CAM, PRN, PHONE, ME):
            for t in range(r.randrange(1, 20), secs, 60):
                self.who(t + r.random(), d, RT)
        for t in range(20, secs, 25):
            self.mdns(t + r.random(), TV, "Meeting-Room-TV")
        sites = [("outlook.example.com", MAIL), ("www.example.com", WEB), ("news.example.net", "198.51.100.33"), ("video.example.org", "203.0.113.10")]
        for c in (PC, PHONE, ME):
            t = r.uniform(8, 15)
            while t < secs - 20:
                n, a = r.choice(sites)
                self.dns(t, c, n, a)
                self.tls(t + 0.1, c, a, n, 0x304 if r.random() < 0.7 else 0x303, r.randrange(2000, 30000))
                t += r.expovariate(1 / 18) + 0.5
        for t in (100, 333):
            self.dns(t, PC, "check.example.com", WEB)
            self.talk(t + 0.1, PC, WEB, 80, [(True, b"GET /ok.txt HTTP/1.1\r\nHost: check.example.com\r\n\r\n"), (False, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")], end="rst")
        self.dns(140, PHONE, "typo.example.com", rcode=3)
        return self

    def spoof(self, start=320, end=600):
        t = start
        while t < end:
            self.arp(t, 2, RT, MAC[EVIL], PC, MAC[PC])
            t += 4.4
        self.who(start - 30, EVIL, NAS)

    def redirect(self, start=331, end=600):
        t = start
        self.route[PC] = MAC[EVIL]
        while t < end:
            self.tls(t, PC, WEB, "www.example.com", 0x304, 4000)
            t += self.r.uniform(6, 20)
        self.route.pop(PC)

    def ftp(self, t=130, user=b"backup", ok=True):
        self.talk(t, PC, NAS, 21, [(False, b"220 NAS FTP server ready.\r\n"), (True, b"USER " + user + b"\r\n"), (False, b"331 Password required.\r\n"), (True, b"PASS " + PASSWORD.encode() + b"\r\n"), (False, b"230 Login successful.\r\n" if ok else b"530 Login incorrect.\r\n"), (True, b"QUIT\r\n"), (False, b"221 Goodbye.\r\n")])

    def scan(self, t=220, n=214):
        ports = [21, 445, 5000] + self.r.sample([p for p in range(1, 10000) if p not in (21, 445, 5000)], n - 3)
        for p in ports:
            t += 9 / n
            self.tcp(t, EVIL, NAS, 49152, p, 2, 1, win=1024, ttl=51)
            self.tcp(t + 0.0004, NAS, EVIL, p, 49152, 0x12 if p in (21, 445, 5000) else 0x14, 0, 2, win=0 if p not in (21, 445, 5000) else 29200)

    def beacon(self, secs=600, every=30):
        for t in range(every, secs, every):
            self.talk(t + self.r.uniform(0, 0.3), CAM, ODD, 8443, [(True, bytes(self.r.randrange(256) for _ in range(156)))])

    def save(self, path):
        self.p.sort(key=lambda x: x[0])
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, b in self.p:
                us = round(t * 1e6)
                f.write(struct.pack("<IIII", 1_780_000_000 + us // 10**6, us % 10**6, len(b), len(b)) + b)


def scene(name):
    c = Cap(7)
    if name == "office-clean":
        c.office()
    elif name == "office-problems":
        c.office(); c.spoof(); c.redirect(); c.ftp(); c.scan(); c.beacon()
        c.llmnr(65, PC, "FILESRV"); c.llmnr(66, PC, "FILESRV")
        c.tls(255, PC, PRN, "printer", 0x301, 900)
    elif name == "arp-spoof":
        c.office(); c.spoof(); c.redirect()
    elif name == "address-moved":          # the old device leaves and another one gets its address: not an attack
        for t in (1, 20, 40):
            c.arp(t, 1, "192.168.1.90", "3c:d9:2b:00:00:01", RT)
        for t in (100, 120, 140):
            c.arp(t, 1, "192.168.1.90", "3c:d9:2b:00:00:02", RT)
        c.office(200)
    elif name == "ftp-login":
        c.ftp(5)
    elif name == "ftp-anonymous":
        c.ftp(5, b"anonymous")
    elif name == "http-login":
        body = b"user=ana&password=" + PASSWORD.encode()
        c.talk(1, PC, WEB, 80, [(True, b"POST /login HTTP/1.1\r\nHost: old.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body), (False, b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n")])
        c.talk(3, PC, PRN, 80, [(True, b"GET /admin?token=" + PASSWORD.encode() + b" HTTP/1.1\r\nHost: 192.168.1.60\r\nAuthorization: Basic YWRtaW46VHIwdWI0ZG9yLWRlbW8=\r\n\r\n"), (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
    elif name == "mail-login":
        c.talk(1, PC, MAIL, 110, [(False, b"+OK ready\r\n"), (True, b"USER ana\r\n"), (False, b"+OK\r\n"), (True, b"PASS " + PASSWORD.encode() + b"\r\n"), (False, b"+OK logged in\r\n")])
        c.talk(3, PC, MAIL, 143, [(False, b"* OK IMAP ready\r\n"), (True, b"a1 LOGIN ana " + PASSWORD.encode() + b"\r\n"), (False, b"a1 OK done\r\n")])
    elif name == "telnet":
        c.talk(1, PC, RT, 23, [(False, b"login: ")] + [(True, bytes([x])) for x in b"admin\r\n"] + [(False, b"Password: ")] + [(True, bytes([x])) for x in PASSWORD.encode() + b"\r\n"] + [(False, b"router> ")])
    elif name == "port-scan":
        c.office(300); c.scan()
    elif name == "network-sweep":
        c.office(120)
        for i in range(2, 200):
            c.arp(30 + i * 0.05, 1, EVIL, MAC[EVIL], f"192.168.1.{i}")
    elif name == "beacon":
        c.office(); c.beacon()
    elif name == "rogue-dhcp":
        c.office(120)
        c.dhcp(60, 1, "02:00:00:00:00:09")
        c.dhcp(60.01, 2, "02:00:00:00:00:09", "192.168.1.99", RT)
        c.dhcp(60.02, 2, "02:00:00:00:00:09", "10.9.9.9", EVIL)
    elif name == "odd-dns":
        c.office(120)
        for i in range(12):
            c.dns(40 + i * 3.3, CAM, "update.example.com", ODD, ODD)
    elif name == "dns-tunnel":
        c.office(120)
        for i in range(60):
            c.dns(20 + i * c.r.uniform(0.9, 1.1), PC, "".join(c.r.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(48)) + ".t.example.net", ODD)
    elif name == "name-poisoning":
        c.office(120)
        for i, n in enumerate(("FILESRV", "PRINTSRV", "INTRANET", "WPAD")):
            c.llmnr(30 + i, PC, n, EVIL)
    elif name == "old-tls":
        c.tls(1, PC, PRN, "printer", 0x301, 900)
    else:
        raise KeyError(name)
    return c


SCENES = ["office-clean", "office-problems", "arp-spoof", "address-moved", "ftp-login", "ftp-anonymous", "http-login", "mail-login", "telnet", "port-scan", "network-sweep", "beacon", "rogue-dhcp", "odd-dns", "dns-tunnel", "name-poisoning", "old-tls"]

if __name__ == "__main__":
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "demo")
    os.makedirs(folder, exist_ok=True)
    for s in SCENES:
        scene(s).save(os.path.join(folder, s + ".pcap"))
    print(f"{len(SCENES)} captures in {folder}")
