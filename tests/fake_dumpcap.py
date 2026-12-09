"""A stand-in for dumpcap, so the tests never record a real network.

It answers -D -M and -S -M like dumpcap 4.x/5.x, and for a recording copies FAKE_SAMPLE to the -w file
while printing the same packet counter dumpcap prints. FAKE_MODE=empty records nothing, FAKE_MODE=fail
fails like a missing interface.
"""
import json
import os
import shutil
import sys
import time

args = sys.argv[1:]
mode = os.environ.get("FAKE_MODE", "")

if "-D" in args:
    print(json.dumps([
        {"\\Device\\Fake_Wifi": {"friendly_name": "Wi-Fi", "vendor_description": "Test card", "type": 5, "addrs": ["192.168.1.42", "fe80::1"], "loopback": False, "extcap": ""}},
        {"\\Device\\Fake_Off": {"friendly_name": "Ethernet 2", "vendor_description": "Unplugged card", "type": 0, "addrs": ["169.254.3.4"], "loopback": False, "extcap": ""}},
        {"\\Device\\Fake_Loop": {"friendly_name": "Loopback", "vendor_description": None, "type": 0, "addrs": ["127.0.0.1"], "loopback": True, "extcap": ""}},
    ]))
    sys.exit(0)

if "-S" in args:
    n = 0
    while True:
        print(f"\\Device\\Fake_Wifi\t{n}\t0\n\\Device\\Fake_Off\t0\t0", flush=True)
        n += 40
        time.sleep(0.5)

if mode == "fail":
    sys.stderr.write("Capturing on 'Wi-Fi'\ndumpcap: There is no device named \"\\Device\\Fake_Wifi\".\n")
    sys.exit(2)

out = args[args.index("-w") + 1]
secs = next((float(a.split(":")[1]) for a in args if a.startswith("duration:")), 0)
sys.stderr.write(f"Capturing on 'Wi-Fi'\nFile: {out}\n")
sys.stderr.flush()
if mode != "empty":
    shutil.copyfile(os.environ["FAKE_SAMPLE"], out)
began, n = time.time(), 0
while not secs or time.time() - began < secs:
    if mode != "empty":
        n += 25
        sys.stderr.write(f"\rPackets: {n} ")
        sys.stderr.flush()
    time.sleep(0.2)
sys.stderr.write(f"\nPackets captured: {n}\n")
