"""sequence_backward_jump compares a lifetime counter of the live session with
the counter of the (short) enrollment session. (a) The AP drops out of
earshot for ~4 minutes: its 12-bit counter advances >2048 and the return looks
like a backward jump. (b) one reboot during a multi-day run. Either way the
signal never goes away while the AP stays on air."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
AP = "00:11:22:aa:00:01"
# enrollment: 80 clean beacons
e = pipeline()
for i in range(80):
    e.add_frame(bf(START - 600 + i * 0.1024, AP, "HomeNet", seq=i))
profiles = enroll(e.evaluate().access_points, min_frames=50)
print("enrolled backward_jumps =", profiles[0].sequence_backward_jumps)

# (a) 100 beacons, then not heard for 250 s (AP keeps beaconing, ~2441 beacons), then heard again
p = pipeline(profiles)
seq = 0; t = START
for i in range(100):
    p.add_frame(bf(t, AP, "HomeNet", seq=seq)); t += 0.1024; seq += 1
gap = 250.0
seq += int(gap / 0.1024); t += gap
for i in range(100):
    p.add_frame(bf(t, AP, "HomeNet", seq=seq)); t += 0.1024; seq += 1
show(p.evaluate(), f"(a) same AP, unheard for {gap:.0f}s (no reboot, no TSF change)")

# (b) persists: 6 hours later, no further anomalies, still reported
for i in range(300):
    p.add_frame(bf(t + 6 * 3600 + i * 0.1024, AP, "HomeNet", seq=seq + i))
r = p.evaluate(now=t + 6 * 3600 + 31, evidence_window=300)
show(r, "(a) +6 h later, live-style evaluation with evidence_window=300 s")
# (c) the persistent MEDIUM adds up with an unrelated short legit deauth burst on the same AP
for k in range(110):
    tt = t + 6 * 3600 + 32 + k * 0.05
    p.add_frame(DisruptionFrame(tt, "deauthentication", AP, AP, "ff:ff:ff:ff:ff:ff", 6, 3))
show(p.evaluate(), "(c) + a deauth burst on the trusted AP")
