"""Unicast deauth/disassoc frames are retransmitted (Retry bit, same sequence
number) until ACKed. parse_frame ignores the Retry bit and the counter does
not de-duplicate, so one logical frame counts up to N times.
Scenario: a legit AP (no PMF) is rebooted/reconfigured and kicks its 12
associated clients with one unicast deauth each; half of them are dozing and
each frame is retried 15 times (typical long-retry limits are 7..15)."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
from scapy.layers.dot11 import Dot11, Dot11Deauth, RadioTap
AP = "00:11:22:aa:00:01"
p = pipeline()
for i in range(100):
    p.add_frame(bf(START + i * 0.1024, AP, "HomeNet", seq=i))
t = START + 11.0
logical = 0
for c in range(12):
    client = f"aa:bb:cc:00:00:{c:02x}"
    tries = 15 if c % 2 else 1
    for r in range(tries):
        pkt = (RadioTap(present="Channel+dBm_AntSignal", ChannelFrequency=2437, ChannelFlags="2GHz+CCK", dBm_AntSignal=-50)
               / Dot11(type=0, subtype=12, FCfield="retry" if r else 0, addr1=client, addr2=AP, addr3=AP, SC=(500 + c) << 4)
               / Dot11Deauth(reason=3))
        pkt.time = t; t += 0.004
        p.process(pkt)
    logical += 1
r = p.evaluate()
print(f"logical deauth frames sent: {logical}; frames counted: {r.frames.disruption}; over {t-START-11:.2f}s")
for s in r.disruption:
    print(f"  stream {s.kind} {s.bssid}: total={s.total} unicast_rate={s.unicast_rate_per_s}/s")
show(r, "legit AP kicking 12 clients")
