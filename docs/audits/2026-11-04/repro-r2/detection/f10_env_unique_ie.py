"""The environment detector needs >=60% of same-SSID APs to share the exact
IE hash. The hash includes full vendor-IE bodies, and real APs put per-device
data there (WPS IE: UUID-E / serial / device name; Cisco/Aruba IEs: AP name).
Then no majority forms and a twin running stock hostapd on an Alfa card is
only checked by the much weaker OUI/shape distances -> nothing fires."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
BRCM = bytes.fromhex("00101802000000")
def legit_fp(uuid_byte):
    wps = bytes.fromhex("0050f204104a0001101044000102103b00010310470010") + bytes([uuid_byte]) * 16
    return build_ie_fingerprint(elts((0, b"Corp"), (1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24"), (3, b"\x06"),
        (42, b"\x00"), (48, RSN), (50, b"\x30\x48\x60\x6c"), (45, b"\xef\x19" + bytes(24)), (61, b"\x06" + bytes(21)),
        (127, b"\x04\x00\x08"), (221, wps), (221, BRCM), (221, VEND)))
twin = build_ie_fingerprint(elts((0, b"Corp"), (1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24"), (3, b"\x0b"),
        (42, b"\x00"), (50, b"\x30\x48\x60\x6c"), (45, b"\x2c\x01" + bytes(24)), (61, b"\x0b" + bytes(21)), (221, VEND)))  # OPEN, no RSN
def run(unique):
    p = pipeline()
    aps = [(f"00:11:22:cc:00:0{n}", legit_fp(n if unique else 0)) for n in (1, 2, 3)] + [("02:de:ad:be:ef:02", twin)]
    for n, (b, fp) in enumerate(aps):
        for i in range(60):
            p.add_frame(bf(START + i * 0.1024 + n * 0.01, b, "CorpNet", fp=fp, seq=i, tsf0=10**9 * (n + 1)))
    show(p.evaluate(), f"3 identical-model APs, per-device WPS UUID={unique}; + OPEN (no RSN) hostapd twin 02:de:ad:be:ef:02")
run(False)
run(True)
