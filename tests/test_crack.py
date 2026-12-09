"""Run: python -m pytest tests/  (or plain: python tests/test_crack.py)"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from airgorah.crack import Handshake, crack, derive_pmk, derive_ptk, compute_mic


def test_pmk_matches_ieee_spec_vector():
      # IEEE 802.11 spec test vector: passphrase "password", SSID "IEEE"
      pmk = derive_pmk("password", "IEEE")
      assert pmk.hex() == (
          "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
      ), pmk.hex()


def test_full_handshake_roundtrip():
      ssid, password = "MyHomeWiFi", "correct horse battery"
      ap, sta = bytes.fromhex("0013182b3c4d"), bytes.fromhex("aabbccddeeff")
      anonce, snonce = bytes(range(32)), bytes(range(32, 64))
      # Synthetic EAPOL-Key frame (message 2 shape), MIC field at 81:97
      eapol = bytearray(99)
      eapol[0] = 2      # EAPOL version
    eapol[1] = 3      # type: key
    eapol[5:7] = (0x010A).to_bytes(2, "big")   # key info: MIC set
    eapol[13:45] = snonce
    pmk = derive_pmk(password, ssid)
    ptk = derive_ptk(pmk, ap, sta, anonce, snonce)
    mic = compute_mic(ptk, bytes(eapol))
    hs = Handshake(ssid, ap, sta, anonce, snonce, bytes(eapol), mic)
    assert hs.check(password)
    assert not hs.check("wrong password 1")
    
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
              f.write("aaaaaaaa\nletmein123\ncorrect horse battery\nzzzzzzzz\n")
              path = f.name
          try:
                    assert crack(hs, path, log=lambda *a: None) == password
finally:
          os.unlink(path)


def test_pmkid_roundtrip_and_bruteforce():
      import hashlib
      import hmac as hmac_mod

    from airgorah.crack import Pmkid, bruteforce, crack_pmkid, derive_pmk

    ssid, password = "CafeWiFi", "mocha2024x"
    ap, sta = bytes.fromhex("0023eb112233"), bytes.fromhex("d8a01d445566")
    pmk = derive_pmk(password, ssid)
    expected = hmac_mod.new(pmk, b"PMK Name" + ap + sta,
                                                        hashlib.sha1).digest()[:16]
    entry = Pmkid(ssid, ap, sta, expected)
    assert entry.check(password)
    assert not entry.check("latte-2024-y")
    
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
              f.write("aaaaaaaa\nmocha2024x\nzzzzzzzz\n")
              path = f.name
          try:
                    assert crack_pmkid(entry, path, log=lambda *a: None) == password
finally:
          os.unlink(path)

    # Bruteforce: tiny space, digits length 2-3, target "427"
      found = bruteforce(lambda w: w == "427", "digits", 2, 3,
                                                log=lambda *a: None)
    assert found == "427", found


if __name__ == "__main__":
      test_pmk_matches_ieee_spec_vector()
      print("PMK spec vector OK")
      test_full_handshake_roundtrip()
      print("Handshake round-trip + wordlist crack OK")
      test_pmkid_roundtrip_and_bruteforce()
      print("PMKID round-trip + bruteforce OK")
