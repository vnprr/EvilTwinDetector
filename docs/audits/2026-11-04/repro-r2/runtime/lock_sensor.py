"""A reader holding a read transaction for >5 s kills the (simulated) live sensor."""
import sqlite3, sys, threading, time, warnings, logging
warnings.filterwarnings("ignore")
from pathlib import Path
from scapy.utils import rdpcap
from wiguard.config import WiGuardConfig
from wiguard.runtime import Sensor, StateWriter
from wiguard.runtime.reader import StateReader

db = Path(sys.argv[1]); db.unlink(missing_ok=True)
pkts = rdpcap(sys.argv[2])
cfg = WiGuardConfig().with_overrides({"runtime.state_path": str(db), "runtime.flush_interval_seconds": 0.5,
       "detection.identity.trusted_profiles_path": str(db.with_suffix(".json"))})
StateWriter.open(db).close()

def fake_run(self, on_packet, *, duration_seconds=None, on_hop=None, save_to=None):
    # stand-in for ChannelHoppingCapture.run: no adapter, no iw/ip
    t0 = time.time()
    i = 0
    while time.time() - t0 < duration_seconds:
        p = pkts[i % len(pkts)]; p.time = time.time(); on_packet(p); i += 1
        time.sleep(0.01)
    return self.stats

import wiguard.capture.engine as eng
eng.ChannelHoppingCapture.run = fake_run

def long_reader():
    # e.g. the API streaming a large export, the sqlite3 shell, DB Browser...
    con = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
    con.execute("BEGIN"); con.execute("SELECT count(*) FROM timeline").fetchone()
    print(f"[reader] holding SHARED lock for 7 s", flush=True)
    time.sleep(7); con.rollback(); con.close()
    print("[reader] released", flush=True)

threading.Timer(1.0, long_reader).start()
s = Sensor(cfg)
t = time.time()
try:
    s.run(duration_seconds=12)
    print("sensor finished normally")
except Exception as e:
    print(f"[sensor] died after {time.time()-t:.1f}s: {type(e).__module__}.{type(e).__name__}: {e}")
