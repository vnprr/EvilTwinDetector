"""Generate pcaps with crafted SSIDs. usage: mkpcap.py out.pcap SSID [count] [bssid]"""
import sys
from scapy.utils import wrpcap
from wiguard.evaluation.synthetic import SimulatedAP, START
out, ssid = sys.argv[1], sys.argv[2].encode().decode('unicode_escape')
count = int(sys.argv[3]) if len(sys.argv) > 3 else 60
bssid = sys.argv[4] if len(sys.argv) > 4 else "02:aa:bb:cc:dd:01"
ap = SimulatedAP(bssid, ssid)
wrpcap(out, ap.beacons(start=START, count=count))
print("wrote", out, repr(ssid))
