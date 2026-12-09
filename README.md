# Airgorah — Windows edition

A WiFi security auditing software, rebuilt for **Windows laptops**.
Same idea and feature set as the original Linux project
([martin-olivier/airgorah](https://github.com/martin-olivier/airgorah),
MIT), re-implemented in Python (standard library + optional scapy)
because the original is Rust/GTK4 and Linux-only.

## What it does

| Feature | Windows status |
|---|---|
| Scan nearby access points (SSID, BSSID, signal, channel, security) | ✅ Works on any Windows laptop (`netsh wlan`) |
| List clients on **your own** network | ✅ Via the ARP table |
| Capture WPA handshakes / PMKID | ⚠️ Needs Npcap + a monitor-mode adapter |
| Deauthentication (your own AP) | ⚠️ Needs monitor mode + an injection-capable adapter |
| Crack AP password from a captured handshake (dictionary) | ✅ Pure Python, verified against the IEEE 802.11 test vector |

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

## Tests

```
python tests/test_crack.py     # WPA crypto: IEEE spec vector + handshake round-trip
python tests/test_scanner.py   # netsh output parsing (canned Windows 11 sample)
```

## Layout

- `airgorah/scanner.py` — AP scanning via netsh
- `airgorah/capture.py` — capability detection, ARP clients, monitor capture
- `airgorah/deauth.py` — deauth bursts (own AP, monitor adapters only)
- `airgorah/crack.py` — WPA/WPA2-PSK dictionary cracking + pcap handshake extraction
- `airgorah/gui.py` — the window (tkinter, dark theme like the original)
