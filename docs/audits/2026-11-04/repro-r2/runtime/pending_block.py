"""Rollback-journal mode: one slow reader -> writer waits in PENDING -> every other API request stalls 5 s then 500s."""
import sqlite3, sys, threading, time, warnings; warnings.filterwarnings("ignore")
sys.path.insert(0, sys.argv[2])
from pathlib import Path
from builders import beacon, START
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.runtime import StateWriter
from fastapi.testclient import TestClient
from wiguard.api import create_app
db = Path(sys.argv[1]); db.unlink(missing_ok=True)
cfg = WiGuardConfig().with_overrides({"detection.identity.trusted_profiles_path": str(db.with_suffix(".json"))})
pipe = DetectionPipeline.from_config(cfg)
for i in range(20): pipe.add_frame(beacon(i))
w = StateWriter.open(db); w.record(pipe.evaluate(), observed_at=START, resolve_after=300)
slow = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
slow.execute("BEGIN"); slow.execute("SELECT count(*) FROM alerts").fetchone()   # slow reader (SHARED)
def write():
    t = time.perf_counter()
    try: w.record(pipe.evaluate(), observed_at=START + 5, resolve_after=300); print("writer ok")
    except Exception as e: print(f"writer: {type(e).__name__}: {e} after {time.perf_counter()-t:.1f}s")
th = threading.Thread(target=write); th.start(); time.sleep(0.5)
c = TestClient(create_app(state_path=db), raise_server_exceptions=False)
t = time.perf_counter(); r = c.get("/api/stats"); print(f"/api/stats during writer commit wait: {r.status_code} after {time.perf_counter()-t:.1f}s")
th.join(); slow.rollback()
