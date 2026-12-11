"""Network-level linking has no time check. Offline analysis (analyze_pcap ->
evaluate() with evidence_window=None) links a deauth storm at 09:00 with an
AP that first appears at 17:00. Live mode links anything within 300 s,
including an AP that appeared long after the storm ended."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
HOME, NEWNODE = "00:11:22:aa:00:01", "00:11:22:aa:00:02"
e = pipeline()
for i in range(80):
    e.add_frame(bf(START - 600 + i * 0.1024, HOME, "HomeNet", seq=i))
profiles = enroll(e.evaluate().access_points, min_frames=50)
p = pipeline(profiles)
for i in range(100):
    p.add_frame(bf(START + i * 0.1024, HOME, "HomeNet", seq=i))
for k in range(150):  # 3-second broadcast deauth storm at t=+2 s
    t = START + 2 + k * 0.02
    p.add_frame(DisruptionFrame(t, "deauthentication", HOME, HOME, "ff:ff:ff:ff:ff:ff", 6, 7))
LATER = START + 8 * 3600   # eight hours later the user adds a second (legit) node of the same mesh
for i in range(100):
    p.add_frame(bf(LATER + i * 0.1024, HOME, "HomeNet", seq=100 + i))  # keep seq continuity loosely
    p.add_frame(bf(LATER + 0.03 + i * 0.1024, NEWNODE, "HomeNet", seq=i, tsf0=7_000_000, skew=4.0))
r = p.evaluate()   # what analyze_pcap() does
show(r, "offline analysis of the 8-hour capture")
for a in r.alerts:
    print("  explanation:", a.explanation)
