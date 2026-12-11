"""Identity and environment are combined as independent modules, but for a
new same-SSID AP with different hardware they are two views of one fact.
A user who adds a newer-model node to an enrolled 3-node mesh gets an
'evil_twin' verdict without any deauth or other attack evidence."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
nodes = [f"00:11:22:cc:00:0{n}" for n in (1, 2, 3)]
e = pipeline()
for n, b in enumerate(nodes):
    for i in range(80):
        e.add_frame(bf(START - 900 + i * 0.1024 + n * 0.01, b, "CorpNet", seq=i, tsf0=10**9 * (n + 1), fp=ie24()))
profiles = enroll(e.evaluate().access_points, min_frames=50)
newer = build_ie_fingerprint(elts((0, b"Corp"), (1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24"), (3, b"\x06"), (42, b"\x00"),
    (48, RSN), (50, b"\x30\x48\x60\x6c"), (45, b"\xef\x19" + bytes(24)), (61, b"\x06" + bytes(21)),
    (127, b"\x04\x00\x08\x00\x00\x00\x00\x40"), (255, b"\x23" + bytes(20)), (221, VEND)))  # same vendor, adds HE caps + longer ExtCaps
p = pipeline(profiles)
for n, b in enumerate(nodes + ["00:11:22:cc:00:04"]):
    for i in range(60):
        p.add_frame(bf(START + i * 0.1024 + n * 0.01, b, "CorpNet", seq=i, tsf0=10**9 * (n + 1), fp=newer if n == 3 else ie24()))
r = p.evaluate()
show(r, "enrolled 3-node network + newly added Wi-Fi 6 node of the same vendor")
