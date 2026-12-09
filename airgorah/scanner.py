"""
Nearby WiFi scanning on Windows.

Primary path: `netsh wlan show networks mode=bssid` — works on any
Windows laptop with WiFi, no admin, no extra drivers. It gives the
same AP table the original Airgorah shows: SSID, BSSID, signal,
radio type, channel, authentication, encryption.

Also lists the machine's wireless interfaces and the currently
connected network (profile / own BSSID), which the client-discovery
module uses when auditing your own access point.
"""

import re
import subprocess


def _run_netsh(args):
    out = subprocess.run(
        ["netsh", "wlan"] + args,
        capture_output=True, text=True, timeout=30,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return out.stdout or ""


def list_interfaces():
    text = _run_netsh(["show", "interfaces"])
    ifaces = []
    current = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key, val = key.strip().lower(), val.strip()
        if key == "name" and val:
            if current:
                ifaces.append(current)
            current = {"name": val}
        elif key in ("description", "state", "ssid", "bssid", "channel",
                     "signal", "radio type", "authentication"):
            current[key] = val
    if current:
        ifaces.append(current)
    return ifaces


def scan_networks():
    """Return a list of AP dicts: ssid, bssid, signal (%), channel,
    radio, authentication, encryption."""
    text = _run_netsh(["show", "networks", "mode=bssid"])
    aps = []
    ssid = None
    auth = enc = None
    bssid_block = None

    def flush():
        if bssid_block:
            aps.append(bssid_block)

    for raw in text.splitlines():
        line = raw.rstrip()
        m = re.match(r"^SSID \d+ : (.*)$", line)
        if m:
            flush()
            bssid_block = None
            ssid = m.group(1)
            auth = enc = None
            continue
        m = re.match(r"^\s+Authentication\s*: (.*)$", line)
        if m and bssid_block is None:
            auth = m.group(1).strip()
            continue
        m = re.match(r"^\s+Encryption\s*: (.*)$", line)
        if m and bssid_block is None:
            enc = m.group(1).strip()
            continue
        m = re.match(r"^\s+BSSID \d+\s*: (.*)$", line)
        if m:
            flush()
            bssid_block = {
                "ssid": ssid or "",
                "bssid": m.group(1).strip().upper(),
                "authentication": auth or "",
                "encryption": enc or "",
                "signal": None,
                "channel": None,
                "radio": "",
            }
            continue
        if bssid_block is not None:
            m = re.match(r"^\s+Signal\s*: (\d+)%", line)
            if m:
                bssid_block["signal"] = int(m.group(1))
                continue
            m = re.match(r"^\s+Channel\s*: (\d+)", line)
            if m:
                bssid_block["channel"] = int(m.group(1))
                continue
            m = re.match(r"^\s+Radio type\s*: (.*)$", line)
            if m:
                bssid_block["radio"] = m.group(1).strip()
                continue
    flush()
    return aps
