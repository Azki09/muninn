# Changelog

All notable changes to this project are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-09

First public release.

### Added
- Open a capture file (.pcap, .pcapng and their compressed forms): drop it on
  the page, choose it, or paste its path to open a large file without a copy.
- Record from a network interface with Wireshark's own dumpcap: a sentence
  builder (interface, normal connection or mirror port, length), an optional
  save folder with a Browse window, a permission checkbox, live time, packets,
  size and packets per second, a warning when nothing arrives, and "Stop and
  analyze" or "Discard". Every recording stops by itself at 500 MB.
- An audit in plain words: Summary (answers the question you ask, with steps
  and evidence), Story (what happened, in order), Devices and Packets.
- Ten checks: two devices with one address (ARP spoofing), readable passwords,
  remote control in plain text, scans, regular calls to outside, unexpected
  DNS servers, strange DNS names, a second DHCP server, weak name resolution
  (LLMNR, NetBIOS) and outdated encryption.
- "Read the line with me": every packet line translated piece by piece, with
  the layers inside the packet and what an analyst does next.
- "What this audit cannot tell you": the limits of each capture, written out.
- Open the capture, or one packet, in Wireshark.
- Light and dark themes.

### Security
- The server listens on 127.0.0.1 only and every request carries a secret that
  only its own page receives. Tools run with a list of arguments, never
  through a shell. Nothing is sent anywhere.
- Temporary files live in one folder that is deleted when the app closes, and
  folders left by a killed run are deleted at the next start.

### Tested on
- Windows 11 with Wireshark 5.0 and Python 3.13, including real recordings.
- Debian 12 (Wireshark 4.0, Python 3.11) and Ubuntu 24.04 (Wireshark 4.2,
  Python 3.12), in Docker.

[1.0.0]: https://github.com/Azki09/muninn/releases/tag/v1.0.0
