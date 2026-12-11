"""Rates are computed per (kind, BSSID) stream and every threshold is applied
per kind, so an attacker alternating deauthentication and disassociation
(mdk3/mdk4 'd' mode style) splits one flood into two sub-threshold streams."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
AP = "00:11:22:aa:00:01"
for mixed in (False, True):
    p = pipeline()
    for i in range(100):
        p.add_frame(bf(START + i * 0.1024, AP, "HomeNet", seq=i))
    for k in range(int(9 * 60)):   # 9 broadcast frames/s for 60 s
        t = START + 1 + k / 9
        kind = ("deauthentication", "disassociation")[k % 2] if mixed else "deauthentication"
        p.add_frame(DisruptionFrame(t, kind, AP, AP, "ff:ff:ff:ff:ff:ff", 6, 7))
    r = p.evaluate()
    print(f"mixed={mixed}: per-stream broadcast rates", [(s.kind, s.broadcast_rate_per_s) for s in r.disruption])
    show(r, f"9 broadcast frames/s for 60 s, {'alternating deauth/disassoc' if mixed else 'deauth only'}")
