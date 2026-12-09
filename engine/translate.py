"""The translator: Wireshark's one-line summary and packet layers in plain words."""
import os
import re
import tempfile
import xml.etree.ElementTree as ET

from .rules import HIDE, where_is

PORTS = {"20": "FTP data", "21": "FTP", "22": "SSH", "23": "Telnet", "25": "mail (SMTP)", "53": "DNS", "67": "DHCP server", "68": "DHCP client", "80": "web without encryption (HTTP)", "88": "Windows login (Kerberos)", "110": "mail (POP3)",
         "123": "clock (NTP)", "135": "Windows RPC", "137": "NetBIOS names", "138": "NetBIOS", "139": "NetBIOS files", "143": "mail (IMAP)", "161": "device monitoring (SNMP)", "389": "directory (LDAP)", "443": "encrypted web (HTTPS)", "445": "Windows files (SMB)",
         "465": "encrypted mail", "514": "logs (syslog)", "515": "printing", "554": "video (RTSP)", "587": "mail with TLS", "631": "printing (IPP)", "636": "encrypted directory (LDAPS)", "853": "encrypted DNS", "993": "encrypted mail (IMAP)", "995": "encrypted mail (POP3)",
         "1433": "SQL Server", "1883": "smart devices (MQTT)", "1900": "SSDP", "3306": "MySQL", "3389": "Windows Remote Desktop", "5060": "calls (SIP)", "5353": "mDNS", "5355": "LLMNR", "5432": "PostgreSQL", "5900": "VNC", "8080": "alternative web", "8443": "alternative HTTPS", "9100": "printing", "51820": "WireGuard VPN"}

PROTO = {
    "Ethernet": "Hardware addresses. They only matter inside this network.", "IPv4": "Who sent it and who should receive it.", "IPv6": "The newer kind of Internet address: who sent it and who should receive it.",
    "TCP": "Reliable delivery: every piece is confirmed, and sent again if it is lost.", "UDP": "Sends and does not wait for confirmation. Fast, and fine for short questions and live video.",
    "ARP": "Links IP addresses to hardware addresses. It cannot check who is telling the truth.", "DNS": "Turns names into addresses.", "MDNS": "Local names without a server. Devices use it to announce themselves.", "LLMNR": "The Windows backup plan when DNS fails. It trusts whoever answers.",
    "NBNS": "The oldest way Windows finds names on the local network. It trusts whoever answers.", "SSDP": "How devices look for TVs, speakers and routers nearby.", "DHCP": "How devices get an address when they join.", "ICMP": "Messages about the network itself, such as ping and \"cannot reach\".", "ICMPv6": "Messages about the network itself. In IPv6 it also does the work of ARP.",
    "TLS": "The encryption behind https://. The first messages are readable, the content is not.", "QUIC": "A newer, faster way to send encrypted web traffic. Google and YouTube use it a lot.", "HTTP": "The web without encryption. Everything is readable.", "HTTP2": "A newer version of the web protocol.", "FTP": "File transfer with no encryption. Even the password is readable.", "FTP-DATA": "The content of a file sent with FTP, readable.",
    "TELNET": "Remote control with no encryption. Every key is readable.", "SSH": "Encrypted remote control. The safe replacement for Telnet.", "SMB": "Windows shared files, the old version. It should be turned off.", "SMB2": "Windows shared files.", "NTP": "Sets the clock.", "SNMP": "Monitors devices such as switches and printers.", "POP": "Downloads mail. Readable unless it uses TLS.", "IMAP": "Reads mail. Readable unless it uses TLS.", "SMTP": "Sends mail. Readable unless it uses TLS.",
    "IGMP": "Devices joining groups to receive shared traffic, such as video. Normal background.", "LDAP": "Asks a directory about users and computers, common in companies.", "KRB5": "The Windows login system in companies.", "RDP": "Windows Remote Desktop.", "VNC": "Shows and controls a screen from far away.", "STP": "Switches talking to each other to avoid loops. Normal background.", "LLDP": "Network equipment introducing itself to its neighbor.", "WireGuard": "A VPN. The content is encrypted.", "ESP": "An encrypted VPN tunnel (IPsec).", "OpenVPN": "A VPN. The content is encrypted.", "RTP": "Live audio or video.", "STUN": "Helps calls find a path between two people.", "802.11": "Wi-Fi itself.",
    "DHCPv6": "How devices get an IPv6 address when they join.", "MQTT": "Short messages between smart devices. Readable unless it uses TLS.", "SIP": "Starts and ends calls.", "BROWSER": "Old Windows announcements of shared computers.", "Data": "Content that Wireshark does not decode.",
}


def proto_text(p):
    p = p or ""
    if p.startswith(("TLS", "SSL", "DTLS")):
        return PROTO["TLS"]
    return PROTO.get(p) or PROTO.get(p.split("/")[0], "")


def port(p):
    return PORTS.get(str(p), "")


def plain(r):
    """One packet in plain words, from its kind and Wireshark's line."""
    k, info, pr = r["kind"], r["info"] or "", r["proto"] or ""
    service = port(r["dport"]) or f"port {r['dport']}"
    quoted = re.search(r"(?:SNI=|Host: )([^\s)]+)", info)
    name = ""
    if k in ("dns-q", "dns-r", "llmnr-q", "llmnr-r"):
        m = re.search(r"0x[0-9a-f]+ (?:No such name |Server failure |Refused )?(\w+) (\S+)", info)
        name = m.group(2) if m else "a name"
    if k == "dns-q":
        return f"Where is {name}?"
    if k == "dns-r":
        return f"{name} does not exist" if "No such name" in info else f"The DNS server could not answer about {name}" if "failure" in info or "Refused" in info else f"Here is the answer about {name}"
    if k == "llmnr-q":
        return f"Does anybody know {name}?" if name else "Does anybody know this name?"
    if k == "llmnr-r":
        return f"\"{name} is me\"" if name else "\"That name is me\""
    if k in ("arp-q", "arp-r"):
        m = re.search(r"Who has (\S+?)\? ", info)
        if m:
            return f"Who has {m.group(1)}?"
        m = re.search(r"(\S+) is at (\S+)", info)
        if m:
            return f"\"{m.group(1)} is me\""
        return "A device announces its own address" if "nnouncement" in info or "ratuitous" in info else "Is anybody using this address?" if "robe" in info else "ARP message"
    if k == "tls-ch":
        return f"Starts encryption with {quoted.group(1)}" if quoted else "Starts an encrypted connection"
    simple = {"ftp-pass": "The password, with no protection", "ftp-ok": "Login accepted: the password works", "pop-pass": "A mail password, with no protection", "imap-login": "A mail login, with no protection", "smtp-auth": "A mail login, with no protection", "ldap-bind": "A directory login, with no protection",
              "http-cred": "A login sent to a website without encryption", "telnet": "Remote control, every key readable", "vnc": "Remote control of a screen", "tls-sh": "The server accepts and chooses the encryption", "mdns": "A device announces or looks for something nearby", "ssdp": "A device looks for TVs, speakers or routers",
              "retx": "Sent again, because no reply arrived in time", "rst": "The connection is closed at once", "ping": "Ping: are you there?" if "request" in info else "Ping answer: I am here"}
    if k in simple:
        return simple[k]
    if k == "syn":
        return f"May I connect to {service}?"
    if k == "synack":
        return f"Yes, {port(r['sport']) or 'port ' + str(r['sport'])} is open"
    if k == "ftp-user":
        return "\"I am the user " + info.split("USER", 1)[-1].strip() + "\""
    if k == "ftp":
        return "An FTP command or answer, readable"
    if k == "dhcp":
        for word, text in (("Discover", "A device looks for someone who gives addresses"), ("Offer", "The server offers an address"), ("Request", "A device asks to use an address"), ("ACK", "The server confirms the address"), ("NAK", "The server refuses the address"), ("Release", "A device gives its address back"), ("Inform", "A device asks for network settings")):
            if word in info:
                return text
    if k == "http-req":
        return "Asks a website for something, without encryption"
    if pr == "TCP":
        if "Keep-Alive" in info:
            return "Are you still there?"
        if "Dup ACK" in info:
            return "Something is missing, please send it again"
        if "[FIN" in info:
            return "I am finished, goodbye"
        if "Len=0" in info:
            return "Received, go on"
        return "A piece of a longer message"
    if pr.startswith(("TLS", "SSL", "DTLS")):
        return "Encrypted content" if "Application Data" in info else "Part of starting or ending the encryption"
    if pr == "QUIC":
        return "Encrypted web traffic"
    if pr.startswith("HTTP"):
        return "A website answers, without encryption" if "HTTP/1" in info[:8] else "Web content, without encryption"
    return proto_text(pr) or f"{pr} message. The app has no translation for it yet"


T = [  # (pattern, meaning). The first that matches at each point of the line wins.
    (r"\[TCP (?:Fast |Spurious )?Retransmission\]", "Wireshark's own note: this was sent before. A few are normal."),
    (r"\[TCP Dup ACK [^\]]*\]", "Wireshark's own note: the receiver repeats its last confirmation, because something is missing."),
    (r"\[TCP Out-Of-Order\]", "Wireshark's own note: it arrived in a different order. Normal on the Internet."),
    (r"\[TCP Keep-Alive(?: ACK)?\]", "Wireshark's own note: only checks that the other side is still there."),
    (r"\[TCP (?:Previous segment not captured|ACKed unseen segment)\]", "Wireshark's own note: a packet is missing from the capture, not necessarily from the network."),
    (r"\[TCP Port numbers reused\]", "Wireshark's own note: the same ports were used before. Common in scans and busy programs."),
    (r"\[TCP [^\]]*\]", "Wireshark's own note about how the connection is going."),
    (r"\((?:duplicate use of [^)]*)\)", "Wireshark noticed that two devices claim one address. Always look into this."),
    (r"\d+ → \d+", "@ports"),
    (r"\[SYN(?:, ECE, CWR|, ECE|, CWR)?\]", "\"Can we talk?\" The first step of every TCP connection."),
    (r"\[SYN, ACK[^\]]*\]", "\"Yes, go ahead.\" The port is open."),
    (r"\[RST, ACK\]", "\"Closed.\" The port is closed, or the connection ends at once."),
    (r"\[RST\]", "\"Finished, closing now.\" Abrupt but common."),
    (r"\[FIN[^\]]*\]", "\"I have nothing more to send.\" The polite way to finish."),
    (r"\[PSH, ACK\]", "Carries data, and asks to deliver it right away."),
    (r"\[ACK\]", "Confirms what arrived so far."),
    (r"\[(?:<None>|None)\]", "No flags at all. Normal programs never do this, some scanners do."),
    (r"Seq=\d+", "Position of this piece in the conversation."), (r"Ack=\d+", "Everything before this position arrived."), (r"Win=1024(?= Len=0)", "Room for more data. 1024 is unusually small, and scanners such as Nmap often use it."), (r"Win=\d+", "How much more data it can receive."),
    (r"Len=0", "Carries no data, only control."), (r"Len=\d+", "Bytes of data it carries."), (r"MSS=\d+", "Largest piece it accepts."), (r"(?:WS=\d+|SACK_PERM(?:=1)?|TSval=\d+|TSecr=\d+)(?: (?:WS=\d+|SACK_PERM(?:=1)?|TSval=\d+|TSecr=\d+))*", "Options both sides agree on. You can skip them."),
    (r"Who has [\d.]+\?", "A question, sent to everyone."), (r"Tell [\d.]+", "Who wants the answer."), (r"[\d.]+ is at", "\"This address belongs to...\""), (r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", "@mac"),
    (r"ARP Announcement for|Gratuitous ARP for", "The device tells everyone its address without being asked. Normal when it joins."), (r"ARP Probe", "Checks whether an address is free before using it."),
    (r"Standard query response", "An answer."), (r"Standard query", "A question. An answer would say \"response\"."), (r"0x[0-9a-f]{4}\b", "Matches the question with its answer."), (r"No such name", "The name does not exist."), (r"Server failure|Refused", "The server could not or did not want to answer."),
    (r"\b(?:A|AAAA|PTR|HTTPS|SRV|TXT|MX|CNAME|NS|SOA|ANY|OPT|NSEC) (?=\S)", "@record"),
    (r"Name query(?: response)?(?: NB)?|Registration NB|Refresh NB", "NetBIOS, the old Windows way to find or announce names."),
    (r"Client Hello", "The first message of an encrypted connection."), (r"\(SNI=[^)]*\)", "The site name. It usually travels readable even when the content does not."), (r"Server Hello Done", "The server ends its turn."), (r"Server Hello", "The server picks the version and the encryption."), (r"Certificate(?: Verify| Request| Status)?", "The identity of the server, or of the client."),
    (r"(?:Client |Server )?Key Exchange", "Both sides agree on a secret key."), (r"Change Cipher Spec", "From here on, everything is encrypted."), (r"Encrypted (?:Extensions|Handshake Message|Alert)", "Already encrypted."), (r"Application Data", "The content, encrypted. You cannot read it, and that is good."), (r"New Session Ticket", "Lets them reconnect faster later."), (r"Finished", "The encryption is ready."),
    (r"Protected Payload \(KP0\)|Protected Payload", "The content, encrypted."), (r"(?:Initial|Handshake|0-RTT)(?=,)", "The start of a QUIC connection."), (r"DCID=\w+|SCID=\w+|PKN: \d+", "Numbers that identify the connection and the packet."),
    (r"Request: PASS \S+|C: PASS \S+", "The password. Wireshark shows it in full. The app hides it, because a report only needs to prove it was visible."), (r"Request: USER \S+|C: USER \S+", "The user name, readable."), (r"Request:", "Sent by the client."), (r"Response: 230[^\r\n]*", "Login accepted, so the password works."), (r"Response: 530[^\r\n]*", "Login rejected."), (r"Response:", "Sent by the server."),
    (r"DHCP (?:Discover|Offer|Request|ACK|NAK|Release|Inform|Decline)", "@dhcp"), (r"Transaction ID 0x[0-9a-f]+", "Matches the request with its answer."),
    (r"Echo \(ping\) request", "\"Are you there?\""), (r"Echo \(ping\) reply", "\"Yes, I am here.\""), (r"Destination unreachable(?: \([^)]*\))?", "It could not be delivered. The text says why."), (r"Time-to-live exceeded(?: \([^)]*\))?", "It crossed too many routers. Traceroute causes this on purpose."), (r"id=0x[0-9a-f]+|seq=\d+/\d+|hop limit=\d+", "Counters to match question and answer."), (r"ttl=\d+", "How many routers it may still cross."), (r"\((?:reply|request) in \d+\)|\(no response found!\)", "Wireshark's own note: where the other half is."),
    (r"Neighbor Solicitation", "\"Who has this address?\" The IPv6 version of ARP."), (r"Neighbor Advertisement", "\"That address is me.\" The IPv6 version of ARP."), (r"Router Advertisement", "A router introduces itself to the network."), (r"Router Solicitation", "A device looks for a router."),
    (r"(?:GET|POST|PUT|HEAD|DELETE|OPTIONS|CONNECT|PATCH) \S+", "What it asks the website for, readable."), (r"HTTP/1\.[01] 2\d\d[^\r\n(]*", "The website answers that all is well."), (r"HTTP/1\.[01] 3\d\d[^\r\n(]*", "The website sends you to another address, often the encrypted one."), (r"HTTP/1\.[01] 4\d\d[^\r\n(]*", "The website rejects the request."), (r"HTTP/1\.[01] 5\d\d[^\r\n(]*", "The website has a problem."), (r"HTTP/1\.[01]", "The version of the web protocol."), (r"M-SEARCH \S+", "\"Is there a TV, speaker or router here?\""), (r"NOTIFY \S+", "\"I am here and I offer this.\""),
    (r"Membership (?:Report|Query)[^\r\n]*|Leave [Gg]roup[^\r\n]*", "Joins or leaves a group that receives shared traffic."),
]
RX = [(re.compile(p), m) for p, m in T]
RECORD = {"A": "Asks for, or gives, an IPv4 address.", "AAAA": "Asks for, or gives, an IPv6 address.", "PTR": "Asks which name or service is behind an address.", "HTTPS": "Asks how to connect with encryption.", "SRV": "Where a service is.", "TXT": "Free text. Used for settings, and sometimes to hide data.", "MX": "Who receives the mail.", "CNAME": "Another name for the same thing.", "NS": "Who answers for this domain.", "SOA": "Who is responsible for this domain.", "ANY": "Asks for everything.", "OPT": "Extra options.", "NSEC": "Which records exist."}
DHCP = {"Discover": "\"Is there anyone who gives addresses?\"", "Offer": "\"You can use this one.\"", "Request": "\"I would like to use this address, please.\"", "ACK": "\"Agreed, it is yours.\"", "NAK": "\"No, you cannot use that one.\"", "Release": "\"I am leaving, you can have it back.\"", "Inform": "\"I have an address, tell me the rest.\"", "Decline": "\"Somebody already uses that one.\""}


def read_line(info, vendor=lambda m: ""):
    """Split Wireshark's Info line into [text, meaning] pieces, in order."""
    out, i, plain_from, seen = [], 0, 0, set()

    def rest(a, b):
        text = info[a:b].strip(" ,-")
        if text:
            name = re.fullmatch(r"(?=.*[a-zA-Z])[\w.-]+\.[\w-]+\.?", text) or (out and out[-1][1] in RECORD.values())
            out.append([text, "The name or address this is about." if name or re.fullmatch(r"[0-9a-fA-F.:]+", text) else ""])
    while i < len(info) and len(out) < 40:
        for rx, mean in RX:
            m = rx.match(info, i)
            if m and m.end() > i:
                rest(plain_from, i)
                text = m.group(0).strip()
                if mean == "@ports":
                    a, b = text.split(" → ")
                    mean = f"From port {a}" + (f" ({port(a)})" if port(a) else "") + f" to port {b}" + (f" ({port(b)})" if port(b) else "") + "."
                elif mean == "@mac":
                    mean = f"A hardware address. Made by {vendor(text)}."
                elif mean == "@record":
                    mean = RECORD[text]
                elif mean == "@dhcp":
                    mean = DHCP[text.split()[1]]
                if (text, mean) not in seen:
                    seen.add((text, mean))
                    out.append([text, mean])
                i = plain_from = m.end()
                break
        else:
            i += 1
    rest(plain_from, len(info))
    return out


# ---------------------------------------------------------------- the layers of one packet

SECRET = re.compile(r"^(ftp\.request\.arg|pop\.request\.parameter|imap\.request|http\.auth|http\.proxy_auth|http\.cookie|http\.set_cookie|urlencoded-form\.value|smtp\.auth|smtp\.command_line|ldap\.simple|telnet\.data|snmp\.community|http\.request\.uri|http\.file_data|json\.value|http\.referer|http\.location|http\.request\.full_uri|http\.request\.line|http\.response\.line|mime_multipart)", re.I)
SAFE_LAYERS = {"eth", "ip", "ipv6", "tcp", "udp", "arp", "dns", "mdns", "llmnr", "nbns", "tls", "quic", "dhcp", "icmp", "icmpv6", "sll", "vlan", "igmp", "ntp", "ssh", "stp", "lldp", "wg", "esp"}
NOTE = {
    "eth.src": ("From", "@mac"), "eth.dst": ("To", "@mac"), "ip.src": ("From", "@ip"), "ip.dst": ("To", "@ip"), "ipv6.src": ("From", "@ip"), "ipv6.dst": ("To", "@ip"), "ip.ttl": ("TTL", "@ttl"), "ipv6.hlim": ("Hop limit", "@ttl"), "tcp.srcport": ("From port", "@port"), "tcp.dstport": ("To port", "@port"), "udp.srcport": ("From port", "@port"), "udp.dstport": ("To port", "@port"),
    "tcp.stream": ("Conversation", "Wireshark's number for this conversation."), "tcp.flags": ("Flags", ""), "tcp.len": ("Data", "Bytes it carries."), "arp.opcode": ("Type", "1 is a question and 2 is an answer."), "arp.src.hw_mac": ("Says it is", "@mac"), "arp.src.proto_ipv4": ("With address", "@ip"), "arp.dst.proto_ipv4": ("Looking for", "@ip"),
    "dns.qry.name": ("Name", "What it asks about."), "dns.qry.type": ("Type", ""), "dns.a": ("Answer", "An IPv4 address."), "dns.aaaa": ("Answer", "An IPv6 address."), "dns.cname": ("Other name", ""), "dns.flags.rcode": ("Result", "0 means no error."), "dns.resp.name": ("About", ""),
    "tls.record.version": ("Outer version", "Often an old number, for compatibility. It does not mean old encryption."), "tls.handshake.type": ("Message", ""), "tls.handshake.version": ("Version", "With TLS 1.3 this still says 1.2. The real one is in the next line."), "tls.handshake.extensions.supported_version": ("Supported", "0x0304 is TLS 1.3 and 0x0303 is TLS 1.2."), "tls.handshake.extensions_server_name": ("Site name", "Readable even when the content is not."), "tls.handshake.ciphersuite": ("Encryption", ""),
    "dhcp.option.dhcp": ("Message", ""), "dhcp.option.hostname": ("Device name", "The device says this about itself."), "dhcp.option.requested_ip_address": ("Wants", ""), "dhcp.ip.your": ("Gets", ""), "dhcp.option.dhcp_server_id": ("Server", "Who hands out addresses."), "dhcp.option.vendor_class_id": ("System", "A hint about the device."),
    "ftp.request.command": ("Command", ""), "ftp.response.code": ("Code", "230 is login accepted and 530 is rejected."), "http.host": ("Website", ""), "http.request.method": ("Action", "GET asks for a page and POST sends data."), "http.user_agent": ("Program", "The program says this about itself. It can lie."), "http.response.code": ("Result", "200 is fine, 3xx sends you elsewhere, 4xx is rejected."), "http.server": ("Server program", ""), "http.content_type": ("Content", ""),
    "icmp.type": ("Type", "8 is a ping question and 0 its answer."), "icmp.code": ("Code", ""),
}
SHORT = {"eth": "Ethernet", "ip": "IPv4", "ipv6": "IPv6", "tcp": "TCP", "udp": "UDP", "arp": "ARP", "dns": "DNS", "mdns": "mDNS", "llmnr": "LLMNR", "nbns": "NBNS", "tls": "TLS", "quic": "QUIC", "http": "HTTP", "dhcp": "DHCP", "ftp": "FTP", "icmp": "ICMP", "icmpv6": "ICMPv6", "ssdp": "SSDP", "data": "Data", "telnet": "Telnet"}


def _value(f):
    show = f.get("showname") or f.get("show") or ""
    return show.split(": ", 1)[1] if ": " in show else (f.get("show") or show)


def layers(tools, path, no):
    """Decode one packet again, this time with all its layers."""
    fd, one = tempfile.mkstemp(suffix=".pcapng", dir=tools.profile)
    os.close(fd)
    try:
        src = path
        args = []
        if tools.editcap and os.path.getsize(path) > 20_000_000:      # take the packet out first: reading a big file again is slow
            tools.run([tools.editcap, "-r", path, one, str(no)], timeout=600)
            src = one
        else:
            args = ["-Y", f"frame.number == {int(no)}", "-c", str(int(no))]
        out = tools.run([tools.tshark, "-n", "-r", src, *args, "-T", "pdml"], timeout=600).stdout
    finally:
        os.remove(one)
    try:
        packet = ET.fromstring(out).find("packet")
    except ET.ParseError:
        packet = None
    if packet is None:
        return []
    secrets = {v for f in packet.iter("field") if SECRET.match(f.get("name", "")) for v in (f.get("show", ""),) if len(v) > 2}
    result = []
    for p in packet.findall("proto"):
        name = p.get("name", "")
        if name in ("geninfo", "frame", "fake-field-wrapper", "_ws.malformed") or not name:
            continue
        readable = name in SAFE_LAYERS
        items, seen = [], set()
        for f in p.iter("field"):
            key = f.get("name", "")
            if key not in NOTE:
                continue
            label, note = NOTE[key]
            v = _value(f)
            raw = f.get("show", "")
            if key.startswith(("eth.", "arp.src.hw")):
                v, note = raw, (tools.vendor(raw) if raw != "ff:ff:ff:ff:ff:ff" else "Everyone.")
            elif note == "@ip":
                v, note = raw, {"l": "On the local network.", "e": "On the Internet.", "m": "A group or everyone."}[where_is(raw)]
            elif note == "@ttl":
                v = raw
                note = "It probably started at 64 (Linux, phones, small devices)." if int(raw) <= 64 else "It probably started at 128 (Windows)." if int(raw) <= 128 else "It probably started at 255 (network equipment)."
                if int(raw) in (64, 128, 255):
                    note = {64: "64 is typical of Linux, phones and small devices.", 128: "128 is typical of Windows.", 255: "255 is typical of network equipment and mDNS."}[int(raw)]
            elif note == "@port":
                v, note = raw, (port(raw)[0].upper() + port(raw)[1:] + "." if port(raw) else "A temporary port." if int(raw) >= 1024 else "")
            elif key == "tcp.flags":
                m = re.search(r"\(([^)]*)\)", v)
                v = m.group(1) if m else v
            if (label, v) not in seen and len(items) < 14:
                seen.add((label, v))
                items.append([label, v, note])
        tree = []
        if readable:
            tree = [f.get("showname") or f.get("show") for f in p.findall("field") if f.get("hide") != "yes" and (f.get("showname") or f.get("show"))][:60]
        else:
            # Other layers may hold secrets: list the names of the fields, and only values that are known to be harmless.
            for f in p.findall("field"):
                t = f.get("showname") or f.get("show") or ""
                if SECRET.match(f.get("name", "")) or any(s in t for s in secrets) or not f.get("name") or f.find("field") is not None:
                    t = (f.get("name") or "line") + ": " + HIDE
                tree.append(t)
            tree = tree[:60]
        size = int(p.get("size") or 0)
        title = SHORT.get(name, name.upper())
        result.append(dict(id=name, name=title, size=size, text=proto_text(title) or proto_text(title.upper()) or (p.get("showname") or "")[:120], fields=items, tree=tree))
    # tshark repeats a layer for each message inside it. Show each one once, with the fields together.
    merged = []
    for l in result:
        same = next((m for m in merged if m["id"] == l["id"]), None)
        if same:
            same["fields"] += [f for f in l["fields"] if f not in same["fields"]]
            same["tree"] += l["tree"]
            same["size"] += l["size"]
        else:
            merged.append(l)
    for l in merged:
        l["fields"], l["tree"] = l["fields"][:14], l["tree"][:60]
    return merged
