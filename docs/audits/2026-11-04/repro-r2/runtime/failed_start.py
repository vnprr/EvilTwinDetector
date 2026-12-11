"""Sensor that fails preflight (e.g. not root) still writes a fresh 'live' status."""
import sys, time, warnings; warnings.filterwarnings("ignore")
from pathlib import Path
import wiguard.capture.adapter as ad
def preflight(self, *, require_internal_connected=True):
    raise ad.AdapterError("monitor-mode capture must run as root")   # what a non-root start hits
ad.MonitorAdapter.preflight = preflight
from wiguard.config import WiGuardConfig
from wiguard.runtime import Sensor
db = Path(sys.argv[1]) / "fresh" / "wiguard.db"
import shutil; shutil.rmtree(db.parent, ignore_errors=True)
cfg = WiGuardConfig().with_overrides({"runtime.state_path": str(db),
      "detection.identity.trusted_profiles_path": str(db.parent / "p.json")})
try:
    Sensor(cfg).run(duration_seconds=5)
except ad.AdapterError as e:
    print("sensor start failed:", e)
print("db created anyway:", db.exists())
from fastapi.testclient import TestClient
from wiguard.api import create_app
r = TestClient(create_app(cfg)).get("/api/sensor").json()
print("API /api/sensor state:", r["state"], "|", r["detail"], "| capture:", r["status"]["capture"])
