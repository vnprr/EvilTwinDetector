"""One legit AP (one radio, one clock) changes channel A -> B -> A inside the
300-sample window (DFS radar fallback and return, or periodic auto-channel).
_channel_conflict only compares the first/last timestamps per channel, so
channel A's span 'contains' channel B's span and it reports two radios."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
AP = "00:11:22:aa:00:01"
p = pipeline()
seq = 0
t = START
for ch, n in ((52, 100), (36, 100), (52, 100)):   # strictly sequential, never simultaneous
    for _ in range(n):
        p.add_frame(bf(t, AP, "HomeNet", ch=ch, seq=seq, skew=-7.5))
        t += 0.1024; seq += 1
show(p.evaluate(), "single AP: ch52 -> ch36 -> ch52 (no overlap in time)")
for e in p.evaluate().events:
    for s in e.signals:
        print("  ", s.name, dict(s.details))
# Same thing with only one switch (A -> B): correctly silent
p2 = pipeline(); t = START; seq = 0
for ch, n in ((52, 150), (36, 150)):
    for _ in range(n):
        p2.add_frame(bf(t, AP, "HomeNet", ch=ch, seq=seq, skew=-7.5)); t += 0.1024; seq += 1
show(p2.evaluate(), "control: single switch ch52 -> ch36")
