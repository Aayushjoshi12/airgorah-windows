"""
wifi_crack.py — THE WiFi password cracker (for networks you own).

This is the main tool. The Airgorah app (airgorah.py) is its helper
service: use the app to scan and to record a capture file, then
crack the capture here.

Give it a capture file (.pcap) from ANY network in the file — it
finds every network by itself and cracks each one that has a
captured handshake or PMKID. Attack modes:

  wordlist    try every password in a list (rockyou.txt etc.)
  rules       wordlist + smart changes (Capitalize, UPPER, leet,
              +123, +year, +! ...) — how most real passwords fall
  bruteforce  every combination of a charset + length range
  mask        hashcat-style mask, e.g. ?l?l?l?l?d?d?d?d
  export      write hashcat .hc22000 hashes so a GPU machine with
              hashcat can do the heavy work at full speed

Examples:
  python wifi_crack.py capture.pcap rockyou.txt
  python wifi_crack.py capture.pcap rockyou.txt --rules full --jobs 4
  python wifi_crack.py capture.pcap --bruteforce digits 8 10
  python wifi_crack.py capture.pcap --mask ?l?l?l?l?d?d?d?d
  python wifi_crack.py capture.pcap --export hashes.hc22000
  python wifi_crack.py capture.pcap "MyWiFi" AA:BB:CC:DD:EE:FF rockyou.txt

Honest limits (true for every cracker on earth, hashcat included):
a long random password (16+ mixed chars) will not fall in any
realistic time, and WPA3 cannot be cracked this way at all. What
this tool does is run the same attacks the professionals run.

Self-test (no capture needed):  python wifi_crack.py --selftest
"""

import hashlib
import hmac as hmac_mod
import itertools
import string
import struct
import sys

# ---------- WPA maths ----------
def derive_pmk(password, ssid):
    return hashlib.pbkdf2_hmac("sha1", password.encode(), ssid.encode(),
                               4096, 32)


def derive_ptk(pmk, ap, sta, anonce, snonce):
    data = (min(ap, sta) + max(ap, sta) +
            min(anonce, snonce) + max(anonce, snonce))
    out = b""
    for i in range(4):
        out += hmac_mod.new(pmk, b"Pairwise key expansion" + b"\x00" +
                            data + bytes([i]), hashlib.sha1).digest()
    return out[:64]


def mac_bytes(mac):
    return bytes(int(x, 16) for x in mac.replace("-", ":").split(":"))


def fmt_mac(b):
    return ":".join(f"{x:02X}" for x in b)


class Target:
    """One crackable thing: a handshake or a PMKID for one network."""

    def __init__(self, kind, ssid, ap, sta, anonce=None, snonce=None,
                 eapol=None, mic=None, pmkid=None, keyver=2, msg_pair=0):
        self.kind, self.ssid, self.ap, self.sta = kind, ssid, ap, sta
        self.anonce, self.snonce = anonce, snonce
        self.eapol, self.mic, self.pmkid = eapol, mic, pmkid
        self.keyver, self.msg_pair = keyver, msg_pair

    def check(self, password):
        pmk = derive_pmk(password, self.ssid)
        if self.kind == "pmkid":
            got = hmac_mod.new(pmk, b"PMK Name" + self.ap + self.sta,
                               hashlib.sha1).digest()[:16]
            return got == self.pmkid
        ptk = derive_ptk(pmk, self.ap, self.sta, self.anonce, self.snonce)
        got = hmac_mod.new(ptk[:16], self.eapol, hashlib.sha1).digest()[:16]
        return got == self.mic

    def hc22000(self):
        essid = self.ssid.encode().hex()
        ap, sta = self.ap.hex(), self.sta.hex()
        if self.kind == "pmkid":
            return f"WPA*01*{self.pmkid.hex()}*{ap}*{sta}*{essid}"
        return (f"WPA*02*{self.mic.hex()}*{self.keyver}*{ap}*{sta}*"
                f"{essid}*{self.anonce.hex()}*{self.eapol.hex()}*"
                f"{self.msg_pair:02x}")


# ---------- reading the capture ----------
def iter_frames(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] == b"\xd4\xc3\xb2\xa1":
        en = "<"
    elif data[:4] == b"\xa1\xb2\xc3\xd4":
        en = ">"
    else:
        raise ValueError("not a .pcap file")
    linktype = struct.unpack(en + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _s, _u, incl, _o = struct.unpack(en + "IIII", data[off:off + 16])
        off += 16
        yield linktype, data[off:off + incl]
        off += incl


def _strip(linktype, frame):
    pkt = frame
    if linktype == 127:
        if len(pkt) < 4:
            return None
        pkt = pkt[struct.unpack("<H", pkt[2:4])[0]:]
    elif linktype != 1:
        return None
    return pkt


def beacon_ssids(path):
    found = {}
    for linktype, frame in iter_frames(path):
        pkt = _strip(linktype, frame)
        if pkt is None or len(pkt) < 36 or pkt[0] != 0x80:
            continue
        bssid = pkt[16:22]
        tags, i = pkt[36:], 0
        while i + 2 <= len(tags):
            tag, ln = tags[i], tags[i + 1]
            if tag == 0 and ln:
                try:
                    found[bssid] = tags[i + 2:i + 2 + ln].decode()
                except UnicodeDecodeError:
                    pass
                break
            i += 2 + ln
    return found


def _eapol_frames(path, ap):
    for linktype, frame in iter_frames(path):
        pkt = _strip(linktype, frame)
        if pkt is None or len(pkt) < 36 or (pkt[0] >> 2 & 0xF) != 2:
            continue
        hdr = 26 if (pkt[0] >> 4) & 0x8 else 24
        a1, a2 = pkt[4:10], pkt[10:16]
        if ap not in (a1, a2):
            continue
        payload = pkt[hdr:]
        if len(payload) < 8 or payload[:6] != b"\xaa\xaa\x03\x00\x00\x00" \
                or payload[6:8] != b"\x88\x8e":
            continue
        eapol = payload[8:]
        if len(eapol) >= 99 and eapol[1] == 3:
            yield (a2 if a1 == ap else a1), eapol


def find_targets(path):
    """{bssid_bytes: (ssid, Target)} — best target per network
    (handshake preferred, PMKID otherwise)."""
    out = {}
    for ap, ssid in beacon_ssids(path).items():
        t = _target_for(path, ssid, ap)
        if t is not None:
            out[ap] = (ssid, t)
    return out


def _target_for(path, ssid, ap):
    msg2 = None
    anonce = None
    anonce_from_msg3 = False
    pmkid_hit = None
    for sta, eapol in _eapol_frames(path, ap):
        ki = struct.unpack(">H", eapol[5:7])[0]
        if ki & 0x200:  # message 1 or 3
            anonce = eapol[17:49]
            anonce_from_msg3 = bool(ki & 0x100)
        if (ki & 0x100) and not (ki & 0x200):  # message 2
            msg2 = (sta, eapol, ki & 0x7)
        kd_len = struct.unpack(">H", eapol[97:99])[0]
        key_data = eapol[99:99 + kd_len]
        idx = key_data.find(b"\xdd\x10\x00\x0f\xac\x04")
        if idx >= 0 and pmkid_hit is None:
            pmkid_hit = (sta, key_data[idx + 6:idx + 22])
    if msg2 and anonce:
        sta, eapol, keyver = msg2
        zeroed = bytearray(eapol)
        mic = bytes(zeroed[81:97])
        zeroed[81:97] = b"\x00" * 16
        return Target("hs", ssid, ap, sta, anonce=anonce,
                      snonce=eapol[17:49], eapol=bytes(zeroed), mic=mic,
                      keyver=keyver, msg_pair=2 if anonce_from_msg3 else 0)
    if pmkid_hit:
        sta, pmkid = pmkid_hit
        return Target("pmkid", ssid, ap, sta, pmkid=pmkid)
    return None


def find_target(path, ssid, bssid):
    """Single-network lookup (kept for the app/tests)."""
    return _target_for(path, ssid, mac_bytes(bssid))


# ---------- candidate generators ----------
def wordlist_gen(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.rstrip("\r\n")
            if 8 <= len(w) <= 63:
                yield w


_LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0",
                       "s": "5", "t": "7", "A": "4", "E": "3",
                       "I": "1", "O": "0", "S": "5", "T": "7"})
_SUFFIXES = ([""] + [str(d) for d in range(10)] +
             ["12", "123", "1234", "12345", "123456", "!", "@", "#",
              "007", "69", "99", "786"] +
             [str(y) for y in range(1990, 2027)])


def _variants(word, level):
    seen = set()
    bases = [word]
    if level in ("basic", "full"):
        bases += [word.lower(), word.upper(), word.capitalize(),
                  word.translate(_LEET)]
    for base in bases:
        if base not in seen and 8 <= len(base) <= 63:
            seen.add(base)
            yield base
        if level == "full":
            for suf in _SUFFIXES[1:]:
                cand = base + suf
                if cand not in seen and 8 <= len(cand) <= 63:
                    seen.add(cand)
                    yield cand


def rules_gen(path, level):
    for w in wordlist_gen(path):
        yield from _variants(w, level)


CHARSETS = {
    "digits": string.digits,
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "alpha": string.ascii_letters,
    "alnum": string.ascii_letters + string.digits,
    "all": string.ascii_letters + string.digits + "!@#$%^&*_-",
}


def bruteforce_gen(charset, min_len, max_len):
    chars = CHARSETS.get(charset, charset)
    for n in range(min_len, max_len + 1):
        for combo in itertools.product(chars, repeat=n):
            yield "".join(combo)


_MASK_SETS = {"l": string.ascii_lowercase, "u": string.ascii_uppercase,
              "d": string.digits, "s": "!@#$%^&*_-.",
              "a": string.ascii_letters + string.digits + "!@#$%^&*_-"}


def mask_gen(mask):
    pools = []
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask) and mask[i + 1] in _MASK_SETS:
            pools.append(_MASK_SETS[mask[i + 1]])
            i += 2
        elif mask[i] == "?" and i + 1 < len(mask) and mask[i + 1] == "?":
            pools.append("?")
            i += 2
        else:
            pools.append(mask[i])
            i += 1
    for combo in itertools.product(*pools):
        yield "".join(combo)


# ---------- the run ----------
_TARGETS = None


def _init_targets(targets):
    global _TARGETS
    _TARGETS = targets


def _check_chunk(chunk):
    hits = []
    for word in chunk:
        for name, target in _TARGETS:
            if target.check(word):
                hits.append((name, word))
    return hits


def crack(targets, candidates, jobs=1, label="candidates"):
    """targets: [(display_name, Target)]. Returns {name: password}."""
    targets = list(targets)
    found = {}
    tried = 0
    if jobs and jobs > 1:
        import multiprocessing as mp
        chunk = []
        with mp.Pool(jobs, initializer=_init_targets,
                     initargs=(targets,)) as pool:
            def gen():
                for w in candidates:
                    chunk.append(w)
                    if len(chunk) >= 2000:
                        yield list(chunk)
                        chunk.clear()
                if chunk:
                    yield list(chunk)
            for hits in pool.imap_unordered(_check_chunk, gen()):
                tried += 2000
                for name, word in hits:
                    if name not in found:
                        found[name] = word
                        print(f"[+] {name}: PASSWORD FOUND: {word}")
                if len(found) == len(targets):
                    pool.terminate()
                    break
    else:
        for word in candidates:
            tried += 1
            if tried % 20000 == 0:
                print(f"    …{tried:,} {label} tried")
            for name, target in targets:
                if name not in found and target.check(word):
                    found[name] = word
                    print(f"[+] {name}: PASSWORD FOUND: {word}")
            if len(found) == len(targets):
                break
    print(f"[*] Done. {tried:,} {label} tried, "
          f"{len(found)}/{len(targets)} networks cracked.")
    return found


def export_hc22000(path, out_path):
    targets = find_targets(path)
    if not targets:
        print("[!] Nothing crackable in this capture file.")
        return
    with open(out_path, "w") as f:
        for ap, (ssid, t) in targets.items():
            f.write(t.hc22000() + "\n")
            print(f"[*] {ssid} ({fmt_mac(ap)}): {t.kind} -> hash written")
    print(f"[+] {len(targets)} hash(es) in {out_path}")
    print("    GPU run:  hashcat -m 22000 " + out_path + " rockyou.txt -r rules/best64.rule")


def selftest():
    ssid, password = "TestWiFi", "hunter2-hunter2"
    ap, sta = bytes.fromhex("0023eb112233"), bytes.fromhex("d8a01d445566")
    anonce, snonce = bytes(range(32)), bytes(range(32, 64))
    eapol = bytearray(99)
    eapol[1] = 3
    eapol[5:7] = (0x010A).to_bytes(2, "big")
    eapol[17:49] = snonce
    pmk = derive_pmk(password, ssid)
    ptk = derive_ptk(pmk, ap, sta, anonce, snonce)
    mic = hmac_mod.new(ptk[:16], bytes(eapol), hashlib.sha1).digest()[:16]
    t = Target("hs", ssid, ap, sta, anonce=anonce, snonce=snonce,
               eapol=bytes(eapol), mic=mic)
    assert t.check(password) and not t.check("wrong-password")
    assert t.hc22000().startswith("WPA*02*")
    pmkid = hmac_mod.new(pmk, b"PMK Name" + ap + sta,
                         hashlib.sha1).digest()[:16]
    t2 = Target("pmkid", ssid, ap, sta, pmkid=pmkid)
    assert t2.check(password) and not t2.check("wrong-password")
    assert list(mask_gen("?d?d"))[:3] == ["00", "01", "02"]
    assert "Password1" in list(_variants("password", "full"))
    print("Self-test OK — handshake, PMKID, mask and rules all work.")


def _split_flags(argv):
    args, flags = [], {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--rules", "--jobs", "--bruteforce", "--mask",
                 "--export"):
            if a == "--bruteforce":
                flags[a] = argv[i + 1:i + 4]
                i += 4
            else:
                flags[a] = argv[i + 1]
                i += 2
        else:
            args.append(a)
            i += 1
    return args, flags


def main(argv):
    if len(argv) == 2 and argv[1] == "--selftest":
        selftest()
        return
    args, flags = _split_flags(argv[1:])
    if not args:
        print(__doc__)
        return
    pcap = args[0]

    if "--export" in flags:
        export_hc22000(pcap, flags["--export"])
        return

    # targets: one network (explicit) or every network in the file
    if len(args) >= 4:
        ssid, bssid, wordlist = args[1], args[2], args[3]
        t = find_target(pcap, ssid, bssid)
        if t is None:
            print("[!] No handshake/PMKID for that network in the file.")
            return
        named = [(ssid, t)]
        default_list = wordlist
    else:
        all_t = find_targets(pcap)
        if not all_t:
            print("[!] No crackable networks in this file (need a "
                  "handshake or PMKID).")
            return
        named = [(ssid, t) for _ap, (ssid, t) in all_t.items()]
        for ssid, t in named:
            print(f"[*] {ssid}: {t.kind} captured")
        default_list = args[1] if len(args) > 1 else None

    jobs = int(flags.get("--jobs", "1"))
    if "--bruteforce" in flags:
        cs, lo, hi = flags["--bruteforce"]
        crack(named, bruteforce_gen(cs, int(lo), int(hi)), jobs,
              "combinations")
    elif "--mask" in flags:
        crack(named, mask_gen(flags["--mask"]), jobs, "combinations")
    else:
        if not default_list:
            print(__doc__)
            return
        if "--rules" in flags:
            crack(named, rules_gen(default_list, flags["--rules"]),
                  jobs, "candidates (with rules)")
        else:
            crack(named, wordlist_gen(default_list), jobs)


if __name__ == "__main__":
    main(sys.argv)
