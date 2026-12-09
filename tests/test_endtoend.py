"""End-to-end: build a REAL-layout radiotap pcap (beacon + EAPOL
message 1 with PMKID + message 2 with a valid MIC) and prove the
whole-file cracker finds the password — via the handshake when
message 2 is present, and via the PMKID when it is not.

This guards the EAPOL field offsets (nonce lives at bytes 17:49 of
the EAPOL-Key payload, MIC at 81:97, key data length at 97:99).

Run: python tests/test_endtoend.py
"""
import hashlib
import hmac as hm
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from airgorah.crack import compute_mic, derive_pmk, derive_ptk
import wifi_crack

SSID, PW = "HomeNet", "sunshine42"
AP = bytes.fromhex("aabbccddeeff")
STA = bytes.fromhex("112233445566")
AN, SN = bytes(range(32)), bytes(range(32, 64))


def _rt(payload):
    return struct.pack("<BBHI", 0, 0, 8, 0) + payload


def _beacon():
    body = b"\x80\x00" + b"\x00\x00" + b"\xff" * 6 + AP + AP + b"\x00\x00"
    body += b"\x00" * 8 + struct.pack("<HH", 100, 0x0431)
    body += bytes([0, len(SSID)]) + SSID.encode()
    body += bytes([1, 4, 0x82, 0x84, 0x8b, 0x96])
    return _rt(body)


def _eapol(key_info, nonce, mic=b"\x00" * 16, kde=b""):
    e = bytearray(99 + len(kde))
    e[0] = 1
    e[1] = 3
    struct.pack_into(">H", e, 2, len(e) - 4)
    e[4] = 2
    struct.pack_into(">H", e, 5, key_info)
    e[17:49] = nonce
    e[81:97] = mic
    struct.pack_into(">H", e, 97, len(kde))
    e[99:] = kde
    return bytes(e)


def _data(addr1, addr2, flags, eapol):
    body = bytes([0x08, flags]) + b"\x00\x00" + addr1 + addr2 + AP
    body += b"\x00\x00" + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + eapol
    return _rt(body)


def _write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for fr in frames:
            f.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)))
            f.write(fr)


def test_endtoend():
    pmk = derive_pmk(PW, SSID)
    ptk = derive_ptk(pmk, AP, STA, AN, SN)
    pmkid = hm.new(pmk, b"PMK Name" + AP + STA, hashlib.sha1).digest()[:16]
    kde = b"\xdd\x10\x00\x0f\xac\x04" + pmkid
    msg1 = _data(STA, AP, 0x02, _eapol(0x0300, AN, kde=kde))
    e2 = _eapol(0x0100, SN)
    msg2 = _data(AP, STA, 0x01, _eapol(0x0100, SN, mic=compute_mic(ptk, e2)))

    with tempfile.TemporaryDirectory() as d:
        words = os.path.join(d, "words.txt")
        with open(words, "w") as f:
            f.write("aaaaaaaa\npassword123\nsunshine42\nzzzzzzzz\n")

        both = os.path.join(d, "both.pcap")
        _write_pcap(both, [_beacon(), msg1, msg2])
        t = wifi_crack.find_target(both, SSID, "AA:BB:CC:DD:EE:FF")
        assert t is not None and t.check(PW) and not t.check("wrong-pass")
        assert t.hc22000().startswith("WPA*02*")
        found = wifi_crack.crack([(SSID, t)],
                                 wifi_crack.wordlist_gen(words))
        assert found[SSID] == PW

        # whole-file auto mode finds the same network by itself
        auto = wifi_crack.find_targets(both)
        assert list(auto) == [AP] and auto[AP][1].check(PW)

        pmkid_only = os.path.join(d, "pmkid.pcap")
        _write_pcap(pmkid_only, [_beacon(), msg1])
        t = wifi_crack.find_target(pmkid_only, SSID, "AA:BB:CC:DD:EE:FF")
        assert t is not None and t.kind == "pmkid" and t.check(PW)
        found = wifi_crack.crack([(SSID, t)],
                                 wifi_crack.wordlist_gen(words))
        assert found[SSID] == PW

        assert wifi_crack.beacon_ssids(both) == {AP: SSID}


if __name__ == "__main__":
    test_endtoend()
    print("End-to-end pcap crack OK (handshake + PMKID, real offsets)")
