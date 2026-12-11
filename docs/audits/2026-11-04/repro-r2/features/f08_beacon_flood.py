"""Beacon flood with random BSSIDs (mdk4 'b'): unbounded per-BSSID state in APTracker and the
duplicate detector, and the cost of one pipeline flush (APTracker.summaries + evaluate)."""
import random, time, tracemalloc, sys
sys.path.insert(0, "tests")
from builders import beacon, ie
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
random.seed(0)
def rmac(): return "02:" + ":".join(f"{random.randrange(256):02x}" for _ in range(5))
p = DetectionPipeline(WiGuardConfig())
tracemalloc.start()
n_bssid = 20000
for k in range(n_bssid):
    b = rmac()
    for i in range(3):
        p.add_frame(beacon(i, bssid=b, ssid=f"free-{k}", fingerprint=ie(str(random.random()))))
cur, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
print(f"{n_bssid} fake BSSIDs x 3 beacons: {cur/2**20:.1f} MiB retained, never evicted")
t0 = time.perf_counter(); s = p.aps.summaries(); t1 = time.perf_counter()
r = p.evaluate(); t2 = time.perf_counter()
print(f"APTracker.summaries(): {t1-t0:.2f} s; full evaluate(): {t2-t1:.2f} s (runs inside the sniff callback every flush)")

# same BSSID, random SSID + random vendor IE per frame -> per-profile Counters grow without bound
p = DetectionPipeline(WiGuardConfig())
from wiguard.features import IEFingerprint
for i in range(50000):
    fp = IEFingerprint(ie_ids=(0, 221), key_ie_ids=(221,), vendor_ouis=(f"{random.randrange(2**24):06x}",), hash=f"{random.random()}")
    p.add_frame(beacon(i, ssid=f"s{random.random()}", fingerprint=fp))
s = p.aps.summaries()[0]
print("one BSSID, 50000 beacons: ie_fingerprints in summary:", len(s.ie_fingerprints), "vendor_ouis:", len(s.vendor_ouis), "ssids tracked:", len(next(iter(p.aps))._ssids))
