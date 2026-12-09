"""
WPA/WPA2-PSK dictionary cracking core (offline audit of YOUR OWN captures).

Pure Python, no dependencies. Given a captured 4-way handshake (from a
.pcap produced by capture.py, or the fields extracted from one) and a
wordlist, it tries each passphrase:

  PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)
  PTK = PRF-512(PMK, "Pairwise key expansion", MACs + nonces)
  MIC = HMAC-SHA1(KCK, EAPOL frame with MIC field zeroed)[:16]

and reports the passphrase whose computed MIC matches the captured one.

This is the same offline audit hashcat/aircrack-ng perform; it only
works on handshakes you captured from networks you own or are
authorized to test.
"""

import hashlib
import hmac as hmac_mod
import struct


def derive_pmk(passphrase: str, ssid: str) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha1", passphrase.encode("utf-8"), ssid.encode("utf-8"), 4096, 32
    )


def _prf512(pmk: bytes, label: bytes, data: bytes) -> bytes:
    out = b""
    for i in range(4):
        out += hmac_mod.new(pmk, label + b"\x00" + data + bytes([i]),
                            hashlib.sha1).digest()
    return out[:64]


def derive_ptk(pmk: bytes, ap_mac: bytes, sta_mac: bytes,
               anonce: bytes, snonce: bytes) -> bytes:
    data = (min(ap_mac, sta_mac) + max(ap_mac, sta_mac) +
            min(anonce, snonce) + max(anonce, snonce))
    return _prf512(pmk, b"Pairwise key expansion", data)


def compute_mic(ptk: bytes, eapol_frame: bytes) -> bytes:
    """eapol_frame: EAPOL payload (from the version field on), MIC zeroed."""
    kck = ptk[:16]
    return hmac_mod.new(kck, eapol_frame, hashlib.sha1).digest()[:16]


def mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.replace("-", ":").split(":"))


class Handshake:
    """The fields of one captured WPA 4-way handshake needed to verify a MIC."""

    def __init__(self, ssid, ap_mac, sta_mac, anonce, snonce,
                 eapol_frame, mic):
        self.ssid = ssid
        self.ap_mac = mac_bytes(ap_mac) if isinstance(ap_mac, str) else ap_mac
        self.sta_mac = mac_bytes(sta_mac) if isinstance(sta_mac, str) else sta_mac
        self.anonce = anonce
        self.snonce = snonce
        self.eapol_frame = eapol_frame  # MIC field must already be zeroed
        self.mic = mic

    def check(self, passphrase: str) -> bool:
        pmk = derive_pmk(passphrase, self.ssid)
        ptk = derive_ptk(pmk, self.ap_mac, self.sta_mac,
                         self.anonce, self.snonce)
        return compute_mic(ptk, self.eapol_frame) == self.mic


def crack(handshake: Handshake, wordlist_path: str, log=print):
    """Try every word in the list. Returns the passphrase or None."""
    tried = 0
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            word = line.rstrip("\n").rstrip("\r")
            if len(word) < 8 or len(word) > 63:
                continue
            tried += 1
            if handshake.check(word):
                log(f"[+] Password found after {tried} tries: {word}")
                return word
    log(f"[-] Wordlist exhausted ({tried} candidates), password not found")
    return None


# --- minimal .pcap EAPOL extraction -------------------------------------
# Reads a pcap written in monitor mode (radiotap + 802.11, or Ethernet
# after decryption-free capture on an open relay) and pulls out the
# first usable handshake message 2 (it carries SNonce + MIC).

def _iter_pcap_frames(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        return
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError("not a pcap file")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _ts_s, _ts_u, incl, _orig = struct.unpack(endian + "IIII",
                                                  data[off:off + 16])
        off += 16
        frame = data[off:off + incl]
        off += incl
        yield linktype, frame


def extract_handshake(pcap_path, ssid, ap_mac):
    """
    Best-effort extraction of message 2 of the 4-way handshake for
    `ap_mac` from a radiotap pcap. Returns a Handshake or None.
    (Full 802.11 parsing is long; this handles the common QoS/non-QoS
    data frames carrying LLC/SNAP EAPOL.)
    """
    ap = mac_bytes(ap_mac)
    for linktype, frame in _iter_pcap_frames(pcap_path):
        pkt = frame
        if linktype == 127:  # radiotap
            if len(pkt) < 4:
                continue
            rt_len = struct.unpack("<H", pkt[2:4])[0]
            pkt = pkt[rt_len:]
        elif linktype != 1:  # only radiotap / ethernet supported
            continue
        if len(pkt) < 36:
            continue
        # 802.11 data frame: FC(2) Dur(2) A1(6) A2(6) A3(6) Seq(2) [QoS(2)]
        fc = pkt[0]
        if (fc >> 2 & 0xF) != 2:  # not a data frame
            continue
        hdr_len = 24
        if (fc >> 4) & 0x8:  # QoS subtype bit pattern (subtype >= 8)
            hdr_len = 26
        addr1, addr2 = pkt[4:10], pkt[10:16]
        payload = pkt[hdr_len:]
        if len(payload) < 8:
            continue
        if payload[:6] != b"\xaa\xaa\x03\x00\x00\x00" or payload[6:8] != b"\x88\x8e":
            continue  # not EAPOL
        eapol = payload[8:]
        if len(eapol) < 99 or eapol[1] != 3:  # EAPOL-Key
            continue
        key_info = struct.unpack(">H", eapol[5:7])[0]
        is_msg2 = (key_info & 0x100) and not (key_info & 0x200)  # MIC set, no Ack
        if not is_msg2:
            continue
        sta = addr2 if addr1 == ap else addr1
        if ap not in (addr1, addr2):
            continue
        snonce = eapol[17:49]
        mic = eapol[81:97]
        zeroed = bytearray(eapol)
        zeroed[81:97] = b"\x00" * 16
        # ANonce is not in message 2; caller must pair with message 1/3.
        # We store snonce in both slots' structure via attribute swap:
        hs = Handshake(ssid, ap, sta, b"", snonce, bytes(zeroed), mic)
        hs.anonce = None  # filled by pair_anonce()
        return hs
    return None


# --- PMKID ----------------------------------------------------------------
# PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AP MAC || STA MAC).
# It rides in EAPOL message 1 (and sometimes 2) inside a vendor KDE
# in the Key Data field: DD 10 00-0F-AC 04 <16 bytes>. Capturing it
# needs no client at all — one frame from the AP is enough, which is
# why the original tool lists PMKID capture next to handshakes.

PMKID_KDE = b"\xdd\x10\x00\x0f\xac\x04"


class Pmkid:
    def __init__(self, ssid, ap_mac, sta_mac, pmkid):
        self.ssid = ssid
        self.ap_mac = mac_bytes(ap_mac) if isinstance(ap_mac, str) else ap_mac
        self.sta_mac = mac_bytes(sta_mac) if isinstance(sta_mac, str) else sta_mac
        self.pmkid = pmkid

    def check(self, passphrase: str) -> bool:
        pmk = derive_pmk(passphrase, self.ssid)
        data = b"PMK Name" + self.ap_mac + self.sta_mac
        digest = hmac_mod.new(pmk, data, hashlib.sha1).digest()[:16]
        return digest == self.pmkid


def crack_pmkid(pmkid: Pmkid, wordlist_path: str, log=print):
    """Same dictionary run as handshakes — Pmkid has a .check()."""
    return crack(pmkid, wordlist_path, log=log)


def extract_pmkid(pcap_path, ssid, ap_mac):
    """Scan a pcap for a PMKID KDE for `ap_mac`. Returns Pmkid or None."""
    ap = mac_bytes(ap_mac)
    for linktype, frame in _iter_pcap_frames(pcap_path):
        pkt = frame
        if linktype == 127:
            if len(pkt) < 4:
                continue
            rt_len = struct.unpack("<H", pkt[2:4])[0]
            pkt = pkt[rt_len:]
        elif linktype != 1:
            continue
        if len(pkt) < 36 or (pkt[0] >> 2 & 0xF) != 2:
            continue
        hdr_len = 26 if (pkt[0] >> 4) & 0x8 else 24
        addr1, addr2, addr3 = pkt[4:10], pkt[10:16], pkt[16:22]
        if ap not in (addr1, addr2, addr3):
            continue
        payload = pkt[hdr_len:]
        if len(payload) < 8 or payload[:6] != b"\xaa\xaa\x03\x00\x00\x00" \
                or payload[6:8] != b"\x88\x8e":
            continue
        eapol = payload[8:]
        if len(eapol) < 99 or eapol[1] != 3:
            continue
        kd_len = struct.unpack(">H", eapol[97:99])[0]
        key_data = eapol[99:99 + kd_len]
        idx = key_data.find(PMKID_KDE)
        if idx < 0:
            continue
        pmkid_bytes = key_data[idx + len(PMKID_KDE): idx + len(PMKID_KDE) + 16]
        if len(pmkid_bytes) != 16:
            continue
        # The station is whichever address is not the AP.
        sta = addr1 if addr2 == ap else addr2
        return Pmkid(ssid, ap, sta, pmkid_bytes)
    return None


# --- bruteforce ------------------------------------------------------------
# The original's decrypt window also offers bruteforce with charset
# and length parameters instead of a wordlist.

import itertools
import string as _string

CHARSETS = {
    "digits": _string.digits,
    "lower": _string.ascii_lowercase,
    "upper": _string.ascii_uppercase,
    "alpha": _string.ascii_letters,
    "alnum": _string.ascii_letters + _string.digits,
    "all": _string.ascii_letters + _string.digits + "!@#$%^&*_-",
}


def bruteforce(check_fn, charset, min_len, max_len, log=print,
               should_stop=None):
    """Try every combination. WPA passphrases are 8..63 chars; this
    is only practical for short lengths / small charsets — the log
    says how big the space is before starting."""
    chars = CHARSETS.get(charset, charset)
    total = sum(len(chars) ** n for n in range(min_len, max_len + 1))
    log(f"[*] Bruteforce space: {total:,} candidates "
        f"({charset}, lengths {min_len}-{max_len})")
    tried = 0
    for n in range(min_len, max_len + 1):
        for combo in itertools.product(chars, repeat=n):
            if should_stop and should_stop():
                log("[*] Bruteforce stopped")
                return None
            word = "".join(combo)
            tried += 1
            if check_fn(word):
                log(f"[+] Password found after {tried:,} tries: {word}")
                return word
    log(f"[-] Bruteforce exhausted ({tried:,} candidates)")
    return None


def pair_anonce(pcap_path, hs: Handshake):
    """Find ANonce from message 1 or 3 of the same exchange and complete hs."""
    ap = hs.ap_mac
    for linktype, frame in _iter_pcap_frames(pcap_path):
        pkt = frame
        if linktype == 127:
            if len(pkt) < 4:
                continue
            rt_len = struct.unpack("<H", pkt[2:4])[0]
            pkt = pkt[rt_len:]
        elif linktype != 1:
            continue
        if len(pkt) < 36 or (pkt[0] >> 2 & 0xF) != 2:
            continue
        hdr_len = 26 if (pkt[0] >> 4) & 0x8 else 24
        addr1, addr2 = pkt[4:10], pkt[10:16]
        if ap not in (addr1, addr2):
            continue
        payload = pkt[hdr_len:]
        if len(payload) < 8 or payload[:6] != b"\xaa\xaa\x03\x00\x00\x00" \
                or payload[6:8] != b"\x88\x8e":
            continue
        eapol = payload[8:]
        if len(eapol) < 99 or eapol[1] != 3:
            continue
        key_info = struct.unpack(">H", eapol[5:7])[0]
        if key_info & 0x200:  # Key Ack set -> message 1 or 3, carries ANonce
            hs.anonce = eapol[17:49]
            return hs
    return None
