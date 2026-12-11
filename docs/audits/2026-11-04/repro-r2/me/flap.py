import os, tempfile
from builders import START, event
from wiguard.detection import Module, Severity
from wiguard.pipeline import PipelineResult, FrameCounts
from wiguard.runtime import StateWriter
d = tempfile.mkdtemp(dir=os.environ["W"]); path = os.path.join(d, "s.db")
with StateWriter.open(path) as w:
    for i in range(1000):  # 1000 flushes x 5 s = 83 min
        names = "clock_skew_changed" if i % 2 else "sequence_backward_jump"
        ev = event(Module.IDENTITY, Severity.HIGH, bssid="00:11:22:00:00:0b", name=names)
        r = PipelineResult(evaluated_at=START + 5 * i, frames=FrameCounts(), access_points=[], disruption=[], events=[ev], alerts=[])
        w.record(r, observed_at=START + 5 * i, resolve_after=300)
    c = w._db.execute
    print("detection_events rows:", c("select count(*) from detection_events").fetchone()[0],
          "timeline rows:", c("select count(*) from timeline").fetchone()[0], "db bytes:", os.path.getsize(path))
