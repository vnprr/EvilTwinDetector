"""Fuzz parse_frame with random/truncated frames and look for exceptions."""
import random, traceback, collections
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Deauth, Dot11ProbeResp
from scapy.config import conf
from wiguard.features.frames import parse_frame
from wiguard.features import APTracker, DisruptionCounter
random.seed(1)
base_beacon = bytes(RadioTap(present="Flags+Channel+dBm_AntSignal", ChannelFrequency=5180, ChannelFlags=0x140, dBm_AntSignal=-50)
    / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="00:11:22:33:44:55", addr3="00:11:22:33:44:55")
    / Dot11Beacon(timestamp=2**40, beacon_interval=100) / Dot11Elt(ID=0, info=b"Net") / Dot11Elt(ID=61, info=b"\x24" + b"\x00"*21))
base_deauth = bytes(RadioTap() / Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff", addr2="00:11:22:33:44:55", addr3="00:11:22:33:44:55") / Dot11Deauth(reason=7))
errors = collections.Counter(); examples = {}
tracker = APTracker(); dc = DisruptionCounter()
n = 0
for base in (base_beacon, base_deauth):
    for i in range(20000):
        b = bytearray(base)
        mode = random.random()
        if mode < 0.3:
            b = b[: random.randrange(1, len(b))]
        elif mode < 0.7:
            for _ in range(random.randint(1, 4)):
                b[random.randrange(len(b))] = random.randrange(256)
        else:
            b = b[:random.randrange(8, len(b))] + bytes(random.randrange(256) for _ in range(random.randrange(0, 40)))
        try:
            p = RadioTap(bytes(b)); p.time = 1000.0 + i
        except Exception as e:
            continue  # scapy itself; sniff would also fail? record
        n += 1
        try:
            f = parse_frame(p)
            if f is not None:
                (tracker.add if hasattr(f, "ie") else dc.add)(f)
        except Exception as e:
            k = f"{type(e).__name__}: {str(e)[:80]}"
            errors[k] += 1
            examples.setdefault(k, (bytes(b).hex(), traceback.format_exc().splitlines()[-3:]))
print("packets tried:", n)
for k, c in errors.most_common():
    print(c, k); print("   ", examples[k][0][:160]); print("   ", examples[k][1])
for s in tracker.summaries(): pass
print("summaries ok:", len(tracker))
