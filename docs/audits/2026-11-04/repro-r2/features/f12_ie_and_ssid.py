"""IE fingerprint stability and SSID decoding, through parse_frame on real scapy frames."""
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt
from wiguard.features.frames import parse_frame
def bcn(elts, bssid="00:11:22:33:44:55"):
    p = RadioTap()/Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)/Dot11Beacon(timestamp=1, beacon_interval=100)
    for e in elts: p = p / e
    p = RadioTap(bytes(p)); p.time = 1.0
    return parse_frame(p)
rates = Dot11Elt(ID=1, info=b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
rsn = Dot11Elt(ID=48, info=bytes.fromhex("0100000fac040100000fac040100000fac020c00"))
def wmm(count):  # WMM Parameter Element; QoS Info low nibble = EDCA Parameter Set Update Count
    return Dot11Elt(ID=221, info=bytes.fromhex("0050f2020101") + bytes([0x80 | count]) + b"\x00" + bytes.fromhex("03a40000""27a40000""42435e00""62322f00"))
def wps(selected_registrar):  # Microsoft WPS IE: state configured; Selected Registrar toggles on PBC
    attrs = bytes.fromhex("104a000110""1044000102")
    if selected_registrar:
        attrs += bytes.fromhex("1041000101""10120002""0004""105300020688")
    return Dot11Elt(ID=221, info=bytes.fromhex("0050f204") + attrs)
base = [Dot11Elt(ID=0, info=b"HomeNet"), rates, Dot11Elt(ID=3, info=b"\x06"), rsn]
h = lambda f: f.ie.hash[:16]
print("WMM EDCA count 1 vs 2   :", h(bcn(base + [wmm(1)])), h(bcn(base + [wmm(2)])))
print("WPS idle vs PBC pressed :", h(bcn(base + [wps(False)])), h(bcn(base + [wps(True)])))
print("   ie_ids idle / PBC     :", bcn(base + [wps(False)]).ie.ie_ids, bcn(base + [wps(True)]).ie.ie_ids)
# Extension elements (ID 255): HE caps vs EHT caps vs HE op collapse to the same id, content ignored
he_caps = Dot11Elt(ID=255, info=bytes([35]) + b"\x01"*20)
eht_caps = Dot11Elt(ID=255, info=bytes([108]) + b"\x02"*10)
he_op = Dot11Elt(ID=255, info=bytes([36]) + b"\x00"*6)
mu_edca = Dot11Elt(ID=255, info=bytes([38]) + b"\x00"*13)
a = bcn(base + [he_caps, he_op]); b = bcn(base + [eht_caps, mu_edca])
print("HE(caps,op) vs EHT caps+MU-EDCA (different radios): same hash?", a.ie.hash == b.ie.hash, a.ie.ie_ids)
# SSIDs
for raw in (b"", b"\x00\x00\x00\x00", b"Caf\xe9", b"Caf\xe8", b"Net\x00\x00", b"   "):
    print(f"SSID {raw!r:22} -> {bcn([Dot11Elt(ID=0, info=raw)]).ssid!r}")
