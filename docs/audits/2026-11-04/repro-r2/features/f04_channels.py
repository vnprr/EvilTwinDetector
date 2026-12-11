"""Channel mapping: 6 GHz, 4.9 GHz, and DS/HT-Operation precedence."""
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Deauth
from wiguard.features.frames import frequency_to_channel, parse_frame
for f in (2412, 2467, 2472, 2484, 4920, 4940, 5180, 5825, 5885, 5955, 5975, 6115, 7115):
    print(f, "->", frequency_to_channel(f))
def bcn(freq, elts):
    p = RadioTap(present="Channel", ChannelFrequency=freq, ChannelFlags=0x140)/Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="02:00:00:00:00:01", addr3="02:00:00:00:00:01")/Dot11Beacon(timestamp=1, beacon_interval=100)
    for e in elts: p = p / e
    p = RadioTap(bytes(p)); p.time = 1.0
    return parse_frame(p)
# 6 GHz AP (no DS param, no HT operation; HE Operation ext element carries 6GHz info)
he_op = Dot11Elt(ID=255, info=bytes([36]) + b"\x00"*6 + bytes([5, 0x03, 0x07, 0x0f, 0x00]))
print("6GHz beacon ch1 (5955 MHz) channel:", bcn(5955, [Dot11Elt(ID=0, info=b"Net"), he_op]).channel)
# 2.4 GHz AP whose DS Param says 6 heard while tuned to ch 4 (adjacent-channel leakage) -> DS wins
print("2.4 leakage: radiotap 2427, DS=6 ->", bcn(2427, [Dot11Elt(ID=0, info=b"Net"), Dot11Elt(ID=3, info=b"\x06")]).channel)
# a deauth heard via leakage: only radiotap
d = RadioTap(present="Channel", ChannelFrequency=2427, ChannelFlags=0xa0)/Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff", addr2="02:00:00:00:00:01", addr3="02:00:00:00:00:01")/Dot11Deauth(reason=7)
d = RadioTap(bytes(d)); d.time = 1.0
print("deauth leakage channel:", parse_frame(d).channel)
