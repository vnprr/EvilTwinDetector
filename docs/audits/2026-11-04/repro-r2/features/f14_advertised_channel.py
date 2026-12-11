"""A cloned-BSSID twin that copies the victim's beacon body verbatim (DS Parameter Set = 6)
but transmits on channel 1 / on 5 GHz: the physical channel is discarded by parse_frame."""
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt
from wiguard.features.frames import parse_frame
from wiguard.detection import DuplicateBSSIDDetector
B = "00:11:22:33:44:55"
def bcn(freq, t, tsf, seq):
    p = (RadioTap(present="Channel+dBm_AntSignal", ChannelFrequency=freq, ChannelFlags=0xa0, dBm_AntSignal=-50)
         / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=B, addr3=B, SC=seq << 4)
         / Dot11Beacon(timestamp=tsf, beacon_interval=100) / Dot11Elt(ID=0, info=b"HomeNet") / Dot11Elt(ID=3, info=b"\x06"))
    p = RadioTap(bytes(p)); p.time = t
    return parse_frame(p)
det = DuplicateBSSIDDetector()
chans = set()
for visit in range(12):                     # channel-hopping sensor visits ch6 then ch1 every cycle
    base = 1000 + visit * 21.3
    for k in range(5):
        f = bcn(2437, base + k * 0.1024, int(10**9 + (base + k * 0.1024 - 1000) * 1e6), (visit * 200 + k) % 4096)
        det.add(f); chans.add(f.channel)
    for k in range(5):                      # twin: same clock offset (copied/relayed TSF), other channel
        f = bcn(2412, base + 3 + k * 0.1024, int(10**9 + (base + 3 + k * 0.1024 - 1000) * 1e6), (visit * 200 + 50 + k) % 4096)
        det.add(f); chans.add(f.channel)
print("channels recorded for the BSSID:", chans, "(heard on 2437 and 2412 MHz)")
print("duplicate-BSSID signals:", [s.name for e in det.evaluate() for s in e.signals])
