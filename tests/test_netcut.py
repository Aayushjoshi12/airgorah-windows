"""Run: python tests/test_netcut.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from airgorah.netcut import (parse_default_gateway,
                             parse_ipv6_neighbors, parse_link_local,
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


NBTSTAT = """
    Node IpAddress: [192.168.1.65] Scope Id: []

           NetBIOS Remote Machine Name Table

       Name               Type         Status
    ---------------------------------------------
    DESKTOP-ABC123  <00>  UNIQUE      Registered
    WORKGROUP       <00>  GROUP       Registered
"""


def test_gateway_parse():
    assert parse_default_gateway(SAMPLE) == "192.168.1.1"
    assert parse_default_gateway(IPV6_FIRST) == "192.168.1.1"
    assert parse_default_gateway("nothing here") is None
    assert parse_route_gateway(ROUTE) == "192.168.1.1"
    assert parse_route_gateway("nothing") is None


def test_device_identify():
    from airgorah.capture import mac_kind, parse_nbtstat_name
    # 1A / 82 / 76 first bytes have the privacy bit set
    assert "randomized" in mac_kind("1A:FC:67:BF:63:05")
    assert "randomized" in mac_kind("82:CF:38:28:D5:0E")
    assert mac_kind("B8:27:EB:00:00:01") == "Raspberry Pi"
    assert mac_kind("94:BB:43:0A:C5:28") == ""
    assert parse_nbtstat_name(NBTSTAT) == "DESKTOP-ABC123"
    assert parse_nbtstat_name("nothing") is None


NEIGHBORS = """
Interface 12: Wi-Fi

Internet Address                              Physical Address   Type
----------------------------------------------------------------------
fe80::1                                       e4-72-9d-13-c3-40  Router
2405:8e41:1:2::123                            02-84-cc-1c-2a-23  Stale
fe80::84cc:1cff:fe2a:2300                     02-84-cc-1c-2a-23  Probe
ff02::1                                       33-33-00-00-00-01  Permanent
"""

IPCFG6 = """
   Link-local IPv6 Address . . . . . : fe80::a1b2:c3d4:e5f6:7890%12
   IPv4 Address. . . . . . . . . . . : 192.168.1.65
"""


def test_ipv6_parse():
    rows = parse_ipv6_neighbors(NEIGHBORS)
    assert ("fe80::1", "E4:72:9D:13:C3:40", "Router") in rows
    assert ("2405:8e41:1:2::123", "02:84:CC:1C:2A:23", "Stale") in rows
    assert parse_link_local(IPCFG6) == "fe80::a1b2:c3d4:e5f6:7890"
    assert parse_link_local("nothing") is None


if __name__ == "__main__":
    test_gateway_parse()
    test_device_identify()
    test_ipv6_parse()
    print("netcut gateway parse + device identify + IPv6 parse OK")
