"""Realistic multi-namespace radiotap header (as rtw88/ath9k/iwlwifi emit) and protected deauth."""
import struct
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Deauth
from wiguard.features.frames import parse_frame
w0 = (1<<0)|(1<<1)|(1<<2)|(1<<3)|(1<<5)|(1<<14)|(1<<29)|(1<<31)
w1 = (1<<5)|(1<<11)|(1<<29)|(1<<31)
w2 = (1<<5)|(1<<11)
fields = struct.pack("<Q", 0x1122334455) + bytes([0x10, 0x0c]) + struct.pack("<HH", 2437, 0x00a0) + struct.pack("<b", -42) + b"\x00" + struct.pack("<H", 0) + struct.pack("<bB", -44, 0) + struct.pack("<bB", -46, 1)
hdr_len = 8 + 8 + len(fields)
rt = struct.pack("<BBHIII", 0, 0, hdr_len, w0, w1, w2) + fields
dot11 = bytes(Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="00:11:22:33:44:55", addr3="00:11:22:33:44:55", SC=0x10)/Dot11Beacon(timestamp=10**9, beacon_interval=100)/Dot11Elt(ID=0, info=b"Net")/Dot11Elt(ID=3, info=b"\x06"))
fcs = struct.pack("<I", 0xdeadbeef)  # Flags has FCS bit (0x10) set
p = RadioTap(rt + dot11 + fcs); p.time = 5.0
print("radiotap: sig", p.dBm_AntSignal, "freq", p.ChannelFrequency, "tsft", p.getfieldval("mac_timestamp") if "mac_timestamp" in [f.name for f in p.fields_desc] else None)
print("parsed:", parse_frame(p))
# protected (PMF) unicast deauth
pd = RadioTap()/Dot11(type=0, subtype=12, FCfield="protected", addr1="aa:bb:cc:dd:ee:ff", addr2="00:11:22:33:44:55", addr3="00:11:22:33:44:55")/Dot11Deauth(reason=7)
pd = RadioTap(bytes(pd)); pd.time = 6.0
print("protected deauth layers:", pd.summary(), "->", parse_frame(pd))
