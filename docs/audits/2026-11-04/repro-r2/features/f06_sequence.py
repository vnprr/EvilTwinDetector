"""SequenceAnalyzer: probe responses with a separate counter; lifetime-cumulative backward jumps;
channel-hopping gaps >= 2048 frames; timing analyzer with the same hop gaps."""
import sys; sys.path.insert(0, "tests")
from builders import beacon, START
from wiguard.features import APTracker
from wiguard.features.sequence import SequenceAnalyzer
from wiguard.features.timing import BeaconTimingAnalyzer

# (a) beacons numbered by one counter, probe responses by another (hardware-generated beacons)
t = APTracker(clock_min_samples=10)
pr_seq = 3000
for i in range(200):
    t.add(beacon(i, sequence_number=(i) % 4096))
    if i % 10 == 5:
        pr_seq = (pr_seq + 1) % 4096
        t.add(beacon(i, sequence_number=pr_seq, kind="probe_response", at=START + i * 0.1024 + 0.01))
s = t.summaries()[0]
print("(a) one genuine AP, separate beacon/probe counters:", s.sequence)

# (b) lifetime-cumulative: a single legitimate AP reboot per day -> counter only grows
a = SequenceAnalyzer()
for day in range(3):
    for k in range(5000):
        a.add(k % 4096)        # monotonic, wraps once
    # AP reboots -> counter restarts at 0 on the next iteration
print("(b) 3 reboots in 3 days ->", a.stats())

# (c) channel hopping: AP heard every ~22 s, sends ~110 mgmt/data frames/s on the shared counter
a = SequenceAnalyzer()
seq = 0
for visit in range(50):
    for j in range(5):  # 5 beacons heard during a 0.5 s dwell
        a.add(seq); seq = (seq + 11) % 4096
    seq = (seq + 22 * 110) % 4096   # frames sent while we were on other channels
print("(c) hop gap of 2420 frames, no restart, single device ->", a.stats())
