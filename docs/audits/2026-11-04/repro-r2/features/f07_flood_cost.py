"""Per-frame cost of DisruptionCounter.add (+ DeauthStormDetector.add) under a deauth flood with
randomised source MACs (mdk4/aireplay variants), as wired in DetectionPipeline.add_frame."""
import random, time, tracemalloc
from wiguard.features.frames import DisruptionFrame
from wiguard.features import DisruptionCounter
from wiguard.detection import DeauthStormDetector
random.seed(0)
def rmac(): return ":".join(f"{random.randrange(256):02x}" for _ in range(6))
for n in (2000, 8000, 32000):
    dc, det = DisruptionCounter(), DeauthStormDetector()
    frames = [DisruptionFrame(1000 + i / 1000, "deauthentication", "00:11:22:33:44:55", rmac(), "ff:ff:ff:ff:ff:ff", 6, 7) for i in range(n)]
    t0 = time.perf_counter()
    for f in frames:
        det.add(dc.add(f))
    dt = time.perf_counter() - t0
    print(f"{n:6d} frames (1000/s for {n/1000:.0f} s): {dt:7.2f} s total, {dt / n * 1e6:8.1f} us/frame (last frames ~{dt / n * 2e6:.0f} us)")
# same, with source fixed
dc, det = DisruptionCounter(), DeauthStormDetector()
t0 = time.perf_counter()
for i in range(32000):
    det.add(dc.add(DisruptionFrame(1000 + i / 1000, "deauthentication", "00:11:22:33:44:55", "00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff", 6, 7)))
print(f"32000 frames, single source: {time.perf_counter() - t0:.2f} s")
