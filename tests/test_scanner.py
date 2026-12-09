"""Scanner parsing test against a canned Windows 11 netsh output.
Run: python tests/test_scanner.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from airgorah import scanner

SAMPLE = """\
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 00:13:18:2B:3C:4D
         Signal             : 88%
         Radio type         : 802.11ax
         Channel            : 6
    BSSID 2                 : 00:13:18:2B:3C:4E
         Signal             : 40%
         Radio type         : 802.11ax
         Channel            : 11

SSID 2 : CoffeeShop
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : AA:BB:CC:DD:EE:FF
         Signal             : 55%
         Radio type         : 802.11n
         Channel            : 1
"""


def test_parse():
    scanner._run_netsh_orig = scanner._run_netsh
    scanner._run_netsh = lambda args: SAMPLE
    try:
        aps = scanner.scan_networks()
    finally:
        scanner._run_netsh = scanner._run_netsh_orig
    assert len(aps) == 3, aps
    home = [a for a in aps if a["ssid"] == "HomeNet"]
    assert len(home) == 2
    assert home[0]["bssid"] == "00:13:18:2B:3C:4D"
    assert home[0]["signal"] == 88 and home[0]["channel"] == 6
    assert home[0]["authentication"] == "WPA2-Personal"
    assert home[0]["encryption"] == "CCMP"
    assert home[1]["channel"] == 11 and home[1]["signal"] == 40
    coffee = [a for a in aps if a["ssid"] == "CoffeeShop"][0]
    assert coffee["authentication"] == "Open" and coffee["channel"] == 1
    print("netsh parse OK:", len(aps), "APs")


if __name__ == "__main__":
    test_parse()
