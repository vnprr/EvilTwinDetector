"""Live sensor DB + `wiguard replay` with the default --state-path (same file)."""
import sys, time, warnings; warnings.filterwarnings("ignore")
from pathlib import Path
from scapy.utils import rdpcap
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.runtime import StateWriter, replay_pcap
from fastapi.testclient import TestClient
from wiguard.api import create_app
F = Path(sys.argv[1]); db = Path(sys.argv[2]); db.unlink(missing_ok=True)
cfg = WiGuardConfig().with_overrides({"runtime.state_path": str(db),
      "detection.identity.trusted_profiles_path": str(db.parent / "p.json")})
# 1) "live" sensor flushes: the classic attack, re-timed to wall-clock now
pkts = rdpcap(str(F / "classic_evil_twin.pcap")); shift = time.time() - float(pkts[-1].time)
pipe = DetectionPipeline.from_config(cfg)
with StateWriter.open(db) as w:
    for p in pkts:
        p.time = float(p.time) + shift; pipe.process(p)
    now = time.time()
    w.record(pipe.evaluate(now=now, evidence_window=300), observed_at=now, resolve_after=300)
    w.set_status({"mode": "live", "observed_at": now, "flush_interval_seconds": 5})
    print("live:", [(a["id"], a["bssid"], a["status"], round(now - a["last_seen"], 1)) for a in w.alerts()])
# 2) operator replays an old capture with the defaults (same state_path)
with StateWriter.open(db) as w:
    replay_pcap(F / "classic_evil_twin.pcap", cfg, w, step_seconds=1)
    print("after replay:", [(a["id"], a["status"], a["updates"], f"last_seen {(now - a['last_seen'])/86400:.0f} days before first_seen" if a["last_seen"] < a["first_seen"] else "") for a in w.alerts()])
print("API /api/sensor:", TestClient(create_app(cfg)).get("/api/sensor").json()["state"])
# 3) next live flush, attacker still present in the air? say the live pipeline saw nothing new for 0 s
with StateWriter.open(db) as w:
    now2 = time.time() + 1
    s = w.record(DetectionPipeline.from_config(cfg).evaluate(now=now2, evidence_window=300), observed_at=now2, resolve_after=300)
    print("next live flush (fresh pipeline, 1 s later): resolved", s.alerts_resolved, "alerts:", [(a["id"], a["status"]) for a in w.alerts()])
