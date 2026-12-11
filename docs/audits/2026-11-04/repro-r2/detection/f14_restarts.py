"""Duplicate-BSSID clock split vs. legitimate restarts: one AP that reboots
several times inside the 300-sample window (crash loop / repeated firmware
watchdog / power glitches). Each boot is a contiguous segment in time, never
interleaved, yet the 'largest gap' split assigns non-adjacent segments to the
same band and the transition count reaches min_transitions=4."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
A = "00:11:22:aa:00:01"
for boots in (2, 3, 4, 5, 6):
    p = pipeline()
    t = START; seq = 0
    per = 300 // boots
    for b in range(boots):
        boot_t = t
        for i in range(per):
            # after each boot, TSF restarts near 0 (boot takes ~40 s, so TSF ~ 0 at first beacon + i*interval)
            p.add_frame(bf(t, A, "HomeNet", tsf=int((t - boot_t) * 1e6 + 1000 * b), seq=i))
            t += 0.1024
        t += 40.0   # reboot time, AP silent
    evs = p.duplicate.evaluate()
    print(f"{boots} boots ({per} beacons each):", [ (e.signal_names, e.signals[0].details.get('cluster_transitions')) for e in evs] or "no duplicate event")
