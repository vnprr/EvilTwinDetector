"""Config cross-field gaps that silently disable feature-driven detectors."""
import sys; sys.path.insert(0, "tests")
from builders import beacon
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
cfg = WiGuardConfig.model_validate({"features": {"window_size": 20, "clock_min_samples": 10},
                                    "capture": {"channels": [6, 15, 34, 196, 6]}})
print("accepted: window_size=20 < duplicate_bssid.min_samples=%d; channels=%s" % (cfg.detection.duplicate_bssid.min_samples, cfg.capture.channels))
p = DetectionPipeline(cfg)
# two interleaved clocks 50 ms apart, same BSSID: a textbook cloned-BSSID twin
for i in range(400):
    p.add_frame(beacon(i, tsf_offset_us=1e9 if i % 2 else 1e9 + 50_000, skew_ppm=0 if i % 2 else 40))
print("duplicate-BSSID events with window_size=20:", [s.name for e in p.duplicate.evaluate() for s in e.signals])
p2 = DetectionPipeline(WiGuardConfig())
for i in range(400):
    p2.add_frame(beacon(i, tsf_offset_us=1e9 if i % 2 else 1e9 + 50_000, skew_ppm=0 if i % 2 else 40))
print("same frames, defaults:", [s.name for e in p2.duplicate.evaluate() for s in e.signals])
