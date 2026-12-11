"""Legit dual-band / tri-band networks: 2.4 GHz and 5 GHz radios of the SAME
network always carry different IE sets. The environment detector compares them
as peers and flags the minority band as an impersonator."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
from wiguard.detection import DeauthStormDetector

def run(aps, label, storm_on=None):
    p = pipeline()
    for n, (bssid, ch, fp, skew) in enumerate(aps):
        for i in range(60):
            p.add_frame(bf(START + i * 0.1024 + n * 0.01, bssid, "HomeMesh", ch=ch, fp=fp, skew=skew, seq=i,
                           tsf0=1_000_000_000 * (n + 1)))
    if storm_on:
        for k in range(150):
            t = START + 2 + k * 0.02
            p.add_frame(DisruptionFrame(t, "deauthentication", storm_on, storm_on, "ff:ff:ff:ff:ff:ff", 6, 7))
    show(p.evaluate(), label)

a24, a5 = ie24(), ie5()
# 3 mesh nodes; sensor hears all three 2.4 GHz radios but only two 5 GHz radios (5 GHz range is shorter).
mesh = [("00:11:22:00:00:01", 6, a24, 3.0), ("00:11:22:00:00:02", 6, a24, -4.0), ("00:11:22:00:00:03", 6, a24, 9.0),
        ("00:11:22:00:01:01", 36, a5, 3.0), ("00:11:22:00:01:02", 36, a5, -4.0)]
run(mesh, "3-node dual-band mesh, all legit (no enrollment)")
# Tri-band router: one 2.4 GHz radio + two 5 GHz radios, all same SSID, same device.
tri = [("00:11:22:00:00:01", 6, a24, 3.0), ("00:11:22:00:01:01", 36, a5, 3.0), ("00:11:22:00:02:01", 149, a5, 3.0)]
run(tri, "single tri-band router, all legit")
# Same mesh + a deauth storm against node 1's 2.4 GHz BSSID (e.g. a neighbour's WIPS, or any attack on another BSSID)
run(mesh, "mesh + deauth storm on node 1 (2.4 GHz)", storm_on="00:11:22:00:00:01")
