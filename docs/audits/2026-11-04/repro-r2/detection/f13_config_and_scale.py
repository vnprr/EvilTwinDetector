"""(a) config accepts duplicate_bssid.min_samples > features.window_size, which
silently disables the clock-split detector. (b) majority_ratio float
rounding: ratio 0.7 with 10 APs demands 8 supporters, not 7. (c) evaluate()
cost with many APs (flush runs inside the capture callback)."""
import sys, os, time; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from math import ceil
from common import *
from wiguard.detection import DuplicateBSSIDDetector
cfg = WiGuardConfig().with_overrides({"detection.duplicate_bssid.min_samples": 400})
print("(a) accepted: window_size", cfg.features.window_size, "min_samples", cfg.detection.duplicate_bssid.min_samples)
p = DetectionPipeline(cfg)
A = "00:11:22:aa:00:01"
for i in range(1000):  # a twin with a totally different clock interleaved 1:1
    p.add_frame(bf(START + i * 0.0512, A, "HomeNet", tsf0=(5e9 if i % 2 else 1e6), seq=i))
print("    duplicate events with min_samples=400:", p.duplicate.evaluate())
p2 = pipeline()
for i in range(1000):
    p2.add_frame(bf(START + i * 0.0512, A, "HomeNet", tsf0=(5e9 if i % 2 else 1e6), seq=i))
print("    duplicate events with defaults:", [e.signal_names for e in p2.duplicate.evaluate()])
print("(b) ceil(10*0.7) =", ceil(10 * 0.7), " ceil(20*0.7)=", ceil(20*0.7), " 10*0.7 =", repr(10 * 0.7))
for n_aps in (500, 2000):
    p3 = pipeline()
    for n in range(n_aps):
        b = f"00:11:{n >> 16 & 255:02x}:{n >> 8 & 255:02x}:{n & 255:02x}:01"
        for i in range(300):
            p3.add_frame(bf(START + i * 0.1024 + n * 1e-5, b, f"Net{n % 50}", seq=i, tsf0=10**9 + n * 10**6, skew=n % 20))
    t0 = time.perf_counter(); p3.evaluate(); dt = time.perf_counter() - t0
    print(f"(c) {n_aps} APs x 300 frames: one evaluate() = {dt:.2f}s")
