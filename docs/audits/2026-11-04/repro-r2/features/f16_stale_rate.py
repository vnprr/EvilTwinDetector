"""PipelineResult.disruption reports the window rate as of each stream's last frame, not 'now'."""
import sys; sys.path.insert(0, "tests")
from builders import deauth
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
p = DetectionPipeline(WiGuardConfig())
for i in range(500): p.add_frame(deauth(1000 + i / 50))
r = p.evaluate(now=1000 + 3600, evidence_window=300)
d = r.disruption[0]
print(f"evaluated 1 h after the storm ended: rate_per_s={d.rate_per_s} broadcast_rate_per_s={d.broadcast_rate_per_s}; events={len(r.events)}")
