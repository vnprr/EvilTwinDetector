"""Beacon flood with random BSSIDs (mdk4 -b style): cost of one flush grows with every BSSID ever heard."""
import sys, time, random, warnings; warnings.filterwarnings("ignore")
sys.path.insert(0, sys.argv[2])  # tests/ for builders
from pathlib import Path
from builders import beacon, START
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.runtime import StateWriter
db = Path(sys.argv[1]); db.unlink(missing_ok=True)
cfg = WiGuardConfig().with_overrides({"detection.identity.trusted_profiles_path": str(db.with_suffix(".json"))})
pipe = DetectionPipeline.from_config(cfg)
w = StateWriter.open(db)
total = 0
for n in (1000, 5000, 20000):
    for i in range(total, n):
        b = ":".join(f"{random.randrange(256):02x}" for _ in range(6))
        pipe.add_frame(beacon(i, bssid=b, ssid=f"FreeWiFi{i}"))
    total = n
    t = time.perf_counter(); res = pipe.evaluate(now=START + 10, evidence_window=300); te = time.perf_counter() - t
    t = time.perf_counter(); w.record(res, observed_at=START + 10, resolve_after=300); tr = time.perf_counter() - t
    print(f"{n:6d} BSSIDs heard: evaluate {te:5.2f} s, record {tr:5.2f} s per flush (flush interval 5 s); db {db.stat().st_size/1e6:.1f} MB")
