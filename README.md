<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/muninn-dark.svg">
    <img src="assets/muninn.svg" alt="Muninn, a raven" width="120">
  </picture>
</p>

<h1 align="center">Muninn</h1>

<p align="center"><b>The memory of your network, in plain words.</b></p>

Odin had a raven for memory. Every day Muninn flew over the whole world and
came back to tell him everything it had seen. Now your network has one too.

Muninn records your network, or opens a Wireshark capture, and tells you what
it saw: who is on the network, what each device did, what deserves your
attention and what is harmless noise. Every packet comes with an explanation,
so you learn to read traffic the way an analyst does.

Made for students and future cybersecurity engineers learning to audit
networks. It runs on your computer and nothing leaves it.

> **Capture only networks you own or have written permission to audit.**
> Captures can hold passwords and other people's private data, and recording
> someone else's traffic can be illegal where you live.

![The audit of a capture: a timeline, the answer to "Is anything wrong on this network?" and the list of checks](docs/screenshots/audit.png)

## What you get

- **Record or open.** Record from a network interface with Wireshark's own
  recorder, or open a `.pcap` or `.pcapng` file from Wireshark, a lab or a
  colleague.
- **An audit you can read.** The Summary answers the question you ask, such as
  "Is anything wrong on this network?", with the steps to take and the
  evidence for each one.
- **Ten checks:** two devices with one address (ARP spoofing), readable
  passwords, remote control in plain text, scans, regular calls to outside,
  unexpected DNS servers, strange DNS names, a second DHCP server, weak name
  resolution (LLMNR, NetBIOS) and outdated encryption.
- **What to ignore.** The usual noise that fills the screen and looks
  alarming is named, with the reason it is harmless and when it would matter.
- **Read the line with me.** Any packet line, translated piece by piece, with
  the layers inside the packet and what an analyst does next.
- **Honest limits.** Every audit says what it cannot tell you: what a normal
  connection does not see, what a short capture misses, what encryption hides.
- **Open in Wireshark** at the same packet, when you want to go deeper.

| Story and the packet translator | Recording |
|---|---|
| ![The Story of a capture, with one packet translated in the side panel](docs/screenshots/story.png) | ![A recording in progress: time, packets, size and packets per second](docs/screenshots/recording.png) |

## Requirements

- **Wireshark**, installed separately, with its command-line tools (tshark
  and dumpcap). Muninn does not include Wireshark.
- **Python 3.11 or newer.** Nothing else to install: no pip packages, no build.
- A web browser.

## Install and run

### Windows

1. Install Wireshark and Python. From PowerShell, with winget:

   ```
   winget install --id WiresharkFoundation.Wireshark -e
   winget install --id Python.Python.3.13 -e
   ```

   Or download them from [wireshark.org](https://www.wireshark.org/download.html)
   and [python.org](https://www.python.org/downloads/). In Wireshark's
   installer keep **Npcap** ticked: it is what lets Wireshark record. In
   Python's installer tick **Add python.exe to PATH**. If the app later says
   Npcap is missing, install it from [npcap.com](https://npcap.com/#download).

2. Download Muninn. With Git:

   ```
   git clone https://github.com/Azki09/muninn.git
   cd muninn
   ```

   Or without Git, in PowerShell:

   ```
   Invoke-WebRequest https://github.com/Azki09/muninn/archive/refs/heads/main.zip -OutFile muninn.zip
   Expand-Archive muninn.zip -DestinationPath .
   cd muninn-main
   ```

   (Or the green **Code** button on this page, then **Download ZIP**.)

3. Start it:

   ```
   python app.py
   ```

   If Windows says Python was not found, open a new terminal, or use
   `py app.py`.

Your browser opens at `http://127.0.0.1:8737`. Keep the terminal window open
while you use the app; closing it stops the app and deletes its temporary
files.

### Linux

1. Install Wireshark's command-line tools and Python:

   ```
   sudo apt install tshark python3          # Debian, Ubuntu, Kali, Mint
   sudo dnf install wireshark-cli python3   # Fedora
   sudo pacman -S wireshark-cli python      # Arch
   ```

   For the Browse button of the save folder, also install tkinter
   (`python3-tk` on Debian and Ubuntu). Without it you can type the folder.

2. Allow your user to record without root, then log out and in again:

   ```
   sudo usermod -aG wireshark $USER
   ```

   On Debian and Ubuntu, if the installer asked "Should non-superusers be able
   to capture packets?" and you answered No, run
   `sudo dpkg-reconfigure wireshark-common` and answer Yes. Opening capture
   files works without this step.

3. Download Muninn. With Git:

   ```
   git clone https://github.com/Azki09/muninn.git
   cd muninn
   ```

   Or without Git:

   ```
   curl -L https://github.com/Azki09/muninn/archive/refs/heads/main.tar.gz | tar xz
   cd muninn-main
   ```

4. Start it:

   ```
   python3 app.py
   ```

## What a recording can see

![Setting up a recording: interface, normal connection or mirror port, and length](docs/screenshots/listen.png)

Where you record from decides what the audit can see, and the app says so
before you start:

- **A normal connection** (your Wi-Fi or cable): your own computer's traffic,
  plus what other devices send to everyone. Enough to check your own
  computer and to spot some attacks against it.
- **A mirror port** (a switch port that copies the traffic of other ports):
  what the devices on the network say to each other. This is what a real
  network audit uses.

Recordings are written straight to disk by dumpcap, Wireshark's own recorder,
so the analysis can never make it lose packets. A recording is deleted when
you close the app unless you tick **Save the capture**. Every recording
stops by itself at 500 MB.

## How it works

`app.py` serves the page to your browser from `127.0.0.1` and runs the
Wireshark tools on your computer: `dumpcap` to record, `tshark` to decode
each packet, `capinfos` and `editcap` to measure and split large files. The
checks in `engine/` turn the decoded packets into findings, and every finding
keeps the packets that prove it.

## Platforms

| Platform | Status |
|----------|--------|
| Windows  | Supported. Tested on Windows 11 with Wireshark 5.0 and Python 3.13, including real recordings. |
| Linux    | Supported. Tested in Docker on Debian 12 (Wireshark 4.0, Python 3.11) and Ubuntu 24.04 (Wireshark 4.2, Python 3.12), including recordings. |
| macOS    | Not tested yet. |

## Security

Muninn runs a small server on your computer that only your browser can reach:

- It listens on `127.0.0.1` only, never on your network.
- Every request must carry a secret that only its own page receives, so other
  web sites open in your browser cannot use it.
- It runs the Wireshark tools with a list of arguments, never through a
  shell.
- It sends nothing anywhere. Its temporary files live in one folder that is
  deleted when the app closes.
- A recording needs you to confirm that you own the network or have
  permission to audit it. The confirmation and its date are kept with the
  audit.

Found a security problem? Please open an issue without the details and ask
for a private contact, or write to the author through GitHub.

## Options

```
python app.py capture.pcapng   open a capture at start
python app.py --port 9000      use another port
python app.py --no-browser     do not open the browser
python app.py --version        show the version
```

## Tests

```
python -m unittest discover tests
```

The tests need Wireshark installed. They use the synthetic captures in
`samples/demo` (generated by `tests/make_samples.py`) and a stand-in for
dumpcap, so they never record a real network.

## License

MIT, see [LICENSE](LICENSE). Wireshark is not part of this project and has its
own license; see [NOTICE](NOTICE).
