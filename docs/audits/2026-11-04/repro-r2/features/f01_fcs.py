"""Radiotap FCS flag / Dot11FCS handling and bad-FCS frames."""
from scapy.layers.dot11 import RadioTap, Dot11, Dot11FCS, Dot11Beacon, Dot11Elt, Dot11Deauth
from wiguard.features.frames import parse_frame, _information_elements

def beacon_body():
    return (Dot11Beacon(timestamp=123456789, beacon_interval=100, cap=0x431)
            / Dot11Elt(ID=0, info=b"HomeNet") / Dot11Elt(ID=1, info=b"\x82\x84\x8b\x96")
            / Dot11Elt(ID=3, info=b"\x06") / Dot11Elt(ID=48, info=b"\x01\x00" + b"\x00\x0f\xac\x04"*2 + b"\x01\x00\x00\x0f\xac\x02\x00\x00"))

hdr = dict(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="00:11:22:33:44:55", addr3="00:11:22:33:44:55")
plain = RadioTap(present="Flags+Channel+dBm_AntSignal", Flags=0, ChannelFrequency=2437, ChannelFlags=0xa0, dBm_AntSignal=-40) / Dot11(**hdr) / beacon_body()
fcs = RadioTap(present="Flags+Channel+dBm_AntSignal", Flags="FCS", ChannelFrequency=2437, ChannelFlags=0xa0, dBm_AntSignal=-40) / Dot11FCS(**hdr) / beacon_body()
for name, pkt in (("plain", plain), ("fcs", fcs)):
    p = RadioTap(bytes(pkt)); p.time = 1.0
    f = parse_frame(p)
    print(name, "layer:", type(p.payload).__name__, "parsed:", f is not None,
          "ie_ids:", f.ie.ie_ids if f else None, "hash:", f.ie.hash[:12] if f else None)

# Bad FCS frame (radiotap Flags badFCS = 0x40): corrupted body bits
raw = bytearray(bytes(fcs))
p = RadioTap(bytes(raw)); 
bad = RadioTap(present="Flags+Channel+dBm_AntSignal", Flags="FCS+badFCS", ChannelFrequency=2437, ChannelFlags=0xa0, dBm_AntSignal=-40) / Dot11FCS(**hdr, SC=0x7770) / beacon_body()
b = bytearray(bytes(bad))
# flip one bit inside the timestamp field (bit error in the air)
ts_off = len(bytes(bad)) - len(bytes(bad[Dot11Beacon])) - 0
b[ts_off + 5] ^= 0x10
pb = RadioTap(bytes(b)); pb.time = 2.0
print("badFCS flags:", pb.Flags, "-> parsed:", parse_frame(pb))
