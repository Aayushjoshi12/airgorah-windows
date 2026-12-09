# Airgorah — Windows edition

A WiFi security auditing software, rebuilt for **Windows laptops**.
Same idea and feature set as the original Linux project
([martin-olivier/airgorah](https://github.com/martin-olivier/airgorah),
MIT), re-implemented in Python (standard library + optional scapy)
because the original is Rust/GTK4 and Linux-only.

## ⭐ The main tool: `wifi_crack.py`

The cracker is the headline of this repo. One file, no install.

**One-click:** put `CRACK.bat`, `wifi_crack.py` and `rockyou.txt`
in one folder and double-click `CRACK.bat` (or drag a `.pcap`
file onto it). It asks for anything missing and cracks with smart
rules on all CPU cores.

From the command line:

```
python wifi_crack.py capture.pcap rockyou.txt
```

It finds **every network in the capture by itself** and attacks
each handshake/PMKID with:

- **wordlist** — every password in the list
- **rules** — wordlist + smart mutations (Capitalize, UPPER, leet,
  `+123`, `+year`, `+!`) — how most real passwords fall
- **bruteforce** — every combination of a charset + length range
- **mask** — hashcat-style, e.g. `?l?l?l?l?d?d?d?d`
- **export** — writes hashcat `.hc22000` hashes for GPU cracking
- **multi-core** — `--jobs 4` uses all your CPU cores

## The app: capture & scan service

The Airgorah window app is the cracker's helper service: it scans
networks, lists clients, changes the adapter MAC, and records the
capture files (`.pcap`) that `wifi_crack.py` eats.

## What the app does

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
| Cut a device's internet on **your own** LAN (NetCut, ARP) | ✅ **No adapter needed** — normal connection + Npcap (free software) |
| Settings: change adapter MAC address | ✅ Registry method, admin run; restorable |
| Settings file | ✅ `%APPDATA%\airgorah\config.json` (interface + wordlist remembered) |

## Legal

Airgorah is designed for testing and discovering flaws in networks
**you own**. Performing attacks on WiFi networks you do not own is
illegal in almost all countries. (Same notice as the original.)

## One-click setup

Double-click **`SETUP.bat`** — it checks Python, installs scapy,
checks Npcap, and opens the app. When the app opens it immediately
shows **all nearby networks** in the list: select one to capture,
decrypt, or work on; select a device from your own network's
client list to NetCut it (no adapter needed).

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

## Cracker — one network only

```
python wifi_crack.py capture.pcap "MyWiFi" AA:BB:CC:DD:EE:FF rockyou.txt
```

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
