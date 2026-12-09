"""Run: python tests/test_netcut.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from airgorah.netcut import (parse_default_gateway,
                             parse_route_gateway)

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


IPV6_FIRST = """
Wireless LAN adapter Wi-Fi:

   IPv4 Address. . . . . . . . . . . : 192.168.1.65
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : fe80::1%12
                                       192.168.1.1
   DNS Servers . . . . . . . . . . . : 8.8.8.8
"""

ROUTE = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.65     30
"""


def test_gateway_parse():
    assert parse_default_gateway(SAMPLE) == "192.168.1.1"
    assert parse_default_gateway(IPV6_FIRST) == "192.168.1.1"
    assert parse_default_gateway("nothing here") is None
    assert parse_route_gateway(ROUTE) == "192.168.1.1"
    assert parse_route_gateway("nothing") is None


if __name__ == "__main__":
    test_gateway_parse()
    print("netcut gateway parse OK")
