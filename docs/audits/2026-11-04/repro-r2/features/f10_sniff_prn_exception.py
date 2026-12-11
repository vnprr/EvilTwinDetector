"""What real scapy 2.8 sniff() does when prn raises (the engine relies on it propagating)."""
import tempfile, logging
from scapy.all import RadioTap, Dot11, Dot11Beacon, wrpcap, sniff
logging.basicConfig(level=logging.WARNING)
path = tempfile.mktemp(suffix=".pcap")
wrpcap(path, [RadioTap()/Dot11(type=0, subtype=8)/Dot11Beacon() for _ in range(10)])
seen = []
def prn(p):
    seen.append(p)
    if len(seen) == 3:
        raise RuntimeError("pipeline/DB failure inside on_packet")
try:
    sniff(offline=path, prn=prn, store=False, chainCC=True)
    print("sniff returned normally; packets handed to prn:", len(seen), "of 10 -> exception swallowed, rest of the dwell dropped")
except RuntimeError as e:
    print("propagated:", e)
