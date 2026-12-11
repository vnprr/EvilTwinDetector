"""Same frames: analyze (evaluation harness semantics) vs sensor/replay semantics."""
from builders import START, beacon, deauth, ie
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.detection import enroll
cfg = WiGuardConfig(); A, T = "00:11:22:00:00:0a", "02:66:66:00:00:01"
base = DetectionPipeline(cfg)
for i in range(600): base.add_frame(beacon(i, bssid=A, ssid="Corp"))
prof = enroll(base.evaluate().access_points, min_frames=50, enrolled_at=START)
p = DetectionPipeline(cfg, prof)
t0 = START + 5000
fr = [beacon(i, bssid=A, ssid="Corp", at=t0 + i * 0.1024) for i in range(12000)]       # ~20 min
fr += [deauth(t0 + k * 0.02, bssid=A) for k in range(1500)]                               # storm at minute 0
fr += [beacon(i, bssid=T, ssid="Corp", at=t0 + 900 + i * 0.1024, fingerprint=ie("t")) for i in range(3000)]  # twin from minute 15
for f in sorted(fr, key=lambda f: f.timestamp): p.add_frame(f)
for label, kw in (("analyze / fixtures evaluate", {}), ("sensor / replay (window 300 s)", {"now": p.last_timestamp, "evidence_window": 300.0})):
    a = next(a for a in p.evaluate(**kw).alerts if a.bssid == T)
    print(f"{label:32s}: twin -> {a.classification.value} {a.score}")
