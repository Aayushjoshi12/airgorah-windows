"""
Traffic capture + client discovery + deauthentication on Windows.

THE PLATFORM TRUTH (same as the original's Linux requirement, only
stricter): passive capture of other devices' WiFi frames, handshake
capture and deauth injection all need MONITOR MODE + packet
injection. On Windows that means:

  * Npcap installed (https://npcap.com) with "Support raw 802.11
    traffic" enabled, AND
  * a wireless adapter whose Windows driver exposes monitor mode
    (most built-in laptop cards do NOT; many USB adapters with
    Atheros/MediaTek chipsets do).

This module detects what the machine actually supports and enables
only the features that can work, exactly like the original disables
buttons when the card lacks a capability:

  capabilities() -> {
      "npcap": bool,          # Npcap driver present
      "monitor": bool,        # an adapter reports monitor mode
      "injection": bool,      # monitor adapter also injects
  }

Client discovery WITHOUT monitor mode (auditing your own AP):
  clients_via_arp() reads the Windows ARP table + DHCP leases view —
  the devices your own router/AP has seen. That covers the common
  home-audit case: "what is connected to MY network".
"""

import os
import re
import socket
import subprocess
import sys


def npcap_installed():
    if sys.platform != "win32":
        return False
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    return any(os.path.exists(os.path.join(windir, "System32", p))
               for p in ("Npcap\\wpcap.dll", "wpcap.dll"))


def capabilities():
    caps = {"npcap": npcap_installed(), "monitor": False, "injection": False}
    if not caps["npcap"]:
        return caps
    try:
        from scapy.arch.windows import get_windows_if_list
        for iface in get_windows_if_list():
            name = (iface.get("name") or "") + (iface.get("description") or "")
            if re.search(r"wi-?fi|wireless|802\.11|wlan", name, re.I):
                # Npcap exposes monitor mode only when the driver allows
                # it; a real probe happens on first capture attempt.
                caps["monitor"] = True
    except Exception:
        pass
    # Injection cannot be probed safely without sending frames; the
    # GUI labels it "adapter-dependent" and deauth.py fails cleanly
    # if the driver refuses.
    caps["injection"] = caps["monitor"]
    return caps


def _own_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()


def ping_sweep():
    """
    Ping every address on this machine's /24 so the ARP table
    fills with ALL live devices, not just ones talked to lately.
    Best effort, ~2 seconds.
    """
    own = _own_ip()
    if not own:
        return
    base = own.rsplit(".", 1)[0]
    from concurrent.futures import ThreadPoolExecutor

    def ping(i):
        ip = f"{base}.{i}"
        if ip == own:
            return
        try:
            subprocess.run(
                ["ping", "-n", "1", "-w", "120", ip],
                capture_output=True, timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=60) as ex:
        list(ex.map(ping, range(1, 255)))


def clients_via_arp(sweep=True):
    """Devices visible to THIS machine: ARP table entries.
    Returns [{ip, mac, type}]. With sweep (default), the whole
    subnet is pinged first so quiet devices show up too."""
    if sweep:
        ping_sweep()
    out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                         timeout=15,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    clients = []
    for line in (out.stdout or "").splitlines():
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)", line)
        if not m:
            continue
        ip = m.group(1)
        mac = m.group(2).upper().replace("-", ":")
        # Skip non-devices: broadcast (.255 / FF:FF…), multicast
        # (224–239.x / 01:00:5E…), link-local noise.
        if ip.endswith(".255") or mac == "FF:FF:FF:FF:FF:FF":
            continue
        if 224 <= int(ip.split(".")[0]) <= 239 or mac.startswith("01:00:5E"):
            continue
        clients.append({"ip": ip, "mac": mac, "type": m.group(3)})
    return clients


# High-confidence OUI (first 3 MAC bytes) vendors only — a wrong
# guess is worse than none.
_OUI_VENDORS = {
    "00:03:93": "Apple", "AC:BC:32": "Apple", "F0:99:BF": "Apple",
    "00:25:00": "Apple", "00:1A:11": "Google",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi", "00:50:56": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
}


def mac_kind(mac):
    """
    'randomized' for the privacy MACs phones use per-network
    (locally-administered bit set), else the vendor if known,
    else ''.
    """
    try:
        first = int(mac.split(":")[0], 16)
    except Exception:
        return ""
    if first & 0x02:
        return "randomized MAC (phone privacy)"
    return _OUI_VENDORS.get(mac[:8].upper(), "")


def parse_nbtstat_name(text):
    """The <00> UNIQUE name out of `nbtstat -A <ip>` output."""
    m = re.search(r"^\s*(\S+)\s+<00>\s+UNIQUE", text or "", re.M)
    return m.group(1) if m else None


def describe_client(ip, mac):
    """
    A human label for a LAN device: its network name when the
    router/NetBIOS gives one (e.g. 'Galaxy-S21', 'DESKTOP-PC'),
    plus the MAC kind. '' when nothing is known.
    """
    name = None
    try:
        socket.setdefaulttimeout(1.0)
        host = socket.gethostbyaddr(ip)[0]
        if host and host != ip:
            name = host.split(".")[0]
    except Exception:
        pass
    if not name and sys.platform == "win32":
        try:
            out = subprocess.run(["nbtstat", "-A", ip],
                                 capture_output=True, text=True,
                                 timeout=4)
            name = parse_nbtstat_name(out.stdout or "")
        except Exception:
            pass
    kind = mac_kind(mac) if mac else ""
    bits = [b for b in (name, kind) if b]
    return " · ".join(bits)


def clients_from_pcap(pcap_path, ap_bssid):
    """
    Passive client discovery (the original's clients list): parse a
    monitor-mode capture and return the station MACs seen talking
    to/from `ap_bssid` in 802.11 data frames.
    Returns a sorted list of MAC strings.
    """
    import struct as _struct
    from .crack import _iter_pcap_frames
    ap = bytes(int(x, 16) for x in ap_bssid.replace("-", ":").split(":"))
    stations = set()
    for linktype, frame in _iter_pcap_frames(pcap_path):
        pkt = frame
        if linktype == 127:
            if len(pkt) < 4:
                continue
            rt_len = _struct.unpack("<H", pkt[2:4])[0]
            pkt = pkt[rt_len:]
        elif linktype != 1:
            continue
        if len(pkt) < 22 or (pkt[0] >> 2 & 0xF) != 2:
            continue
        addr1, addr2, addr3 = pkt[4:10], pkt[10:16], pkt[16:22]
        # In infrastructure data frames the BSSID is addr1, addr2 or
        # addr3 depending on ToDS/FromDS; the station is the other
        # unicast address of the pair.
        if addr3 == ap:
            for sta in (addr1, addr2):
                if sta != ap and not (sta[0] & 1):  # unicast only
                    stations.add(sta)
        elif addr1 == ap and not (addr2[0] & 1):
            stations.add(addr2)
        elif addr2 == ap and not (addr1[0] & 1):
            stations.add(addr1)
    fmt = lambda m: ":".join(f"{b:02X}" for b in m)
    return sorted(fmt(s) for s in stations)


def set_mac_address(adapter_name, new_mac, log=print):
    """
    Change a network adapter's MAC address (the original's settings
    option). Windows way: set the NetworkAddress value in the
    adapter's registry class key, then restart the adapter.
    Requires an elevated (admin) process. Pass new_mac=None to
    restore the burned-in address. Returns True on success.
    """
    if sys.platform != "win32":
        raise RuntimeError("MAC change here is Windows-only")
    import winreg
    base = (r"SYSTEM\CurrentControlSet\Control\Class"
            r"\{4d36e972-e325-11ce-bfc1-08002be10318}")
    target = None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            for i in range(100):
                try:
                    sub = f"{i:04d}"
                    with winreg.OpenKey(root, sub) as k:
                        try:
                            desc = winreg.QueryValueEx(k, "DriverDesc")[0]
                        except FileNotFoundError:
                            continue
                        if adapter_name.lower() in str(desc).lower():
                            target = (root, sub)
                            break
                except FileNotFoundError:
                    break
    except PermissionError as e:
        raise RuntimeError("reading adapter registry needs admin") from e
    if target is None:
        raise RuntimeError(f"adapter '{adapter_name}' not found in registry")
    root, sub = target
    try:
        with winreg.OpenKey(root, sub, 0, winreg.KEY_SET_VALUE) as k:
            if new_mac is None:
                try:
                    winreg.DeleteValue(k, "NetworkAddress")
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(k, "NetworkAddress", 0, winreg.REG_SZ,
                                  new_mac.replace(":", "").replace("-", ""))
    except PermissionError as e:
        raise RuntimeError("changing the MAC address needs an admin "
                           "(elevated) run of the app") from e
    log(f"[*] MAC for {adapter_name} set to "
        f"{new_mac or 'hardware default'} — restarting adapter…")
    for verb in ("disable", "enable"):
        subprocess.run(["netsh", "interface", "set", "interface",
                        f"name={adapter_name}", verb],
                       capture_output=True, text=True, timeout=30)
    log("[*] Adapter restarted")
    return True


def start_capture(bssid, channel, out_path, log=print):
    """
    Start a monitor-mode capture filtered to one AP (for handshake
    capture). Requires capabilities()['monitor']. Writes a .pcap
    that crack.py can read. Returns a stop() callable.
    """
    from scapy.all import sniff, wrpcap  # Npcap-backed on Windows
    from scapy.config import conf

    iface = None
    for i in conf.ifaces.values():
        name = (getattr(i, "name", "") or "") + (getattr(i, "description", "") or "")
        if re.search(r"wi-?fi|wireless|802\.11|wlan", name, re.I):
            iface = i
            break
    if iface is None:
        raise RuntimeError("no wireless interface visible to Npcap")

    log(f"[*] Capturing on {iface} channel {channel}, AP {bssid} -> {out_path}")
    log("[!] The adapter must already be in monitor mode on that channel "
        "(Npcap '802.11 monitor' WLAN setting). Capture runs until stopped.")
    captured = []

    def _collect(pkt):
        captured.append(pkt)

    stop_flag = {"stop": False}

    import threading

    def _run():
        sniff(iface=iface, prn=_collect, store=False,
              stop_filter=lambda p: stop_flag["stop"])

    t = threading.Thread(target=_run, daemon=True)
    t.start()

    def stop():
        stop_flag["stop"] = True
        t.join(timeout=5)
        if captured:
            wrpcap(out_path, captured)
        log(f"[*] Capture stopped, {len(captured)} packets saved")
        return len(captured)

    return stop
