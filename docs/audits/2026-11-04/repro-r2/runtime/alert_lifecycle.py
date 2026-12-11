import sys, warnings; warnings.filterwarnings("ignore")
sys.path.insert(0, sys.argv[2])
from pathlib import Path
from builders import event, START
from wiguard.correlation import CorrelationEngine
from wiguard.detection import Module
from wiguard.pipeline import PipelineResult, FrameCounts
from wiguard.runtime import StateWriter
from fastapi.testclient import TestClient
from wiguard.api import create_app
db = Path(sys.argv[1]); db.unlink(missing_ok=True)
eng = CorrelationEngine()
def res(*evs):
    return PipelineResult(evaluated_at=0, frames=FrameCounts(), access_points=[], disruption=[],
                          events=list(evs), alerts=eng.correlate(list(evs), ssid_of={}))
both = (event(Module.IDENTITY, name="unknown_bssid_for_trusted_ssid"), event(Module.ENVIRONMENT, name="vendor_oui_outlier"))
with StateWriter.open(db) as w:
    w.record(res(*both), observed_at=START, resolve_after=300)
    w.record(res(both[1]), observed_at=START + 5, resolve_after=300)       # identity evidence aged out
    a = w.alert(1)
    print("alert 1 after evidence weakened: classification =", a["classification"], "score =", a["score"])
    print("   explanation:", a["explanation"])
    w.record(res(), observed_at=START + 400, resolve_after=300)          # resolved
    w.record(res(*both), observed_at=START + 1000, resolve_after=300)    # same AP, new incident -> alert 2
c = TestClient(create_app(state_path=db))
tl = c.get("/api/alerts/1").json()["timeline"]
print("/api/alerts/1 timeline:", [(e["kind"], e["alert_id"]) for e in tl])
