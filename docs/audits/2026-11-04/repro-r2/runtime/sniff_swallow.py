"""scapy's sniff() swallows exceptions raised by prn: the socket is closed and the dwell ends silently."""
import sqlite3, sys
from scapy.sendrecv import sniff
seen = 0
def prn(p):
    global seen; seen += 1
    if seen == 3: raise sqlite3.OperationalError("database is locked")   # e.g. Sensor.flush inside on_packet
r = sniff(offline=sys.argv[1], prn=prn, store=False, chainCC=True)
print(f"sniff returned normally after {seen} packets (pcap has many more); no exception reached the caller")
