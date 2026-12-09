"""Run: python tests/test_netcut.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from airgorah.netcut import parse_default_gateway

SAMPLE = """
Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 192.168.1.42
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1

Wireless LAN adapter Wi-Fi:

   IPv4 Address. . . . . . . . . . . : 10.0.0.5
   Default Gateway . . . . . . . . . : 10.0.0.1
"""


def test_gateway_parse():
    assert parse_default_gateway(SAMPLE) == "192.168.1.1"
    assert parse_default_gateway("nothing here") is None


if __name__ == "__main__":
    test_gateway_parse()
    print("netcut gateway parse OK")
