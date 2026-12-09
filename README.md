# Airgorah — Windows edition

A WiFi security auditing software, rebuilt for **Windows laptops**.
Same idea and feature set as the original Linux project
([martin-olivier/airgorah](https://github.com/martin-olivier/airgorah),
MIT), re-implemented in Python (standard library + optional scapy)
because the original is Rust/GTK4 and Linux-only.

## What it does

| Original function | Windows status |
|---|---|
| Interface picker at launch | ✅ Dropdown of the machine's wireless interfaces |
| Scan nearby APs (SSID, BSSID, signal, channel, security), sortable | ✅ Any Windows laptop (`netsh wlan`) |
| Band (2.4/5 GHz) + channel filters | ✅ Applied to the scan results |
| Clients of the selected AP | ✅ Your network via ARP; any AP passively from a capture file |
| Save capture to .pcap | ⚠️ Needs Npcap + a monitor-mode adapter |
| Capture WPA handshakes **and PMKIDs** | ⚠️ Same monitor-mode requirement; both extract from .pcap |
| Deauth — broadcast or one selected client | ⚠️ Needs monitor mode + an injection-capable adapter |
| Decrypt password — **wordlist or bruteforce** (charset + length) | ✅ Pure Python, verified against the IEEE 802.11 test vector |
| Settings: change adapter MAC address | ✅ Registry method, admin run; restorable |
| Settings file | ✅ `%APPDATA%\airgorah\config.json` (interface + wordlist remembered) |

## Legal

Airgorah is designed for testing and discovering flaws in networks
**you own**. Performing attacks on WiFi networks you do not own is
illegal in almost all countries. (Same notice as the original.)

## Requirements

- Windows 10/11 laptop with WiFi, Python 3.10+.
- For capture/deauth only: [Npcap](https://npcap.com) (tick
  "Support raw 802.11 traffic" during install) and a wireless
  adapter whose driver exposes monitor mode. Most built-in laptop
  cards do **not**; many USB adapters (Atheros / MediaTek chipsets)
  do. The app detects what your machine supports and disables the
  buttons that cannot work, telling you why in the status bar.

## Run

```
pip install -r requirements.txt   # only needed for capture/deauth
python airgorah.py
```

## Just want to crack a capture file?

`wifi_crack.py` is a single-file cracker — no app needed. It finds
**every network** in a capture file by itself and tries the
wordlist against each one's handshake or PMKID:

```
python wifi_crack.py capture.pcap rockyou.txt
```

One network only:
`python wifi_crack.py capture.pcap "MyWiFi" AA:BB:CC:DD:EE:FF rockyou.txt`

## Tests

```
python tests/test_crack.py     # WPA crypto: IEEE spec vector + handshake round-trip
python tests/test_scanner.py   # netsh output parsing (canned Windows 11 sample)
python tests/test_endtoend.py  # real-layout pcap: auto-crack via handshake + PMKID
```

## Layout

- `airgorah/scanner.py` — AP scanning via netsh
- `airgorah/capture.py` — capability detection, ARP clients, monitor capture
- `airgorah/deauth.py` — deauth bursts (own AP, monitor adapters only)
- `airgorah/crack.py` — WPA/WPA2-PSK dictionary cracking + pcap handshake extraction
- `airgorah/gui.py` — the window (tkinter, dark theme like the original)
- `wifi_crack.py` — standalone whole-file cracker (every network in a .pcap)
