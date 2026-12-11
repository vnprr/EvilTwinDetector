import sys, time, warnings; warnings.filterwarnings("ignore")
from pathlib import Path
import wiguard.capture.adapter as ad
# Neutralise every adapter action: nothing touches a real interface.
ad.MonitorAdapter.preflight = lambda self, **k: None
ad.MonitorAdapter.enter_monitor = lambda self: print("enter_monitor (fake)", flush=True)
ad.MonitorAdapter.restore_managed = lambda self: print("restore_managed (fake) CALLED", flush=True)
ad.MonitorAdapter.set_channel = lambda self, ch: None
ad.MonitorAdapter.internal_connected = lambda self: True
import wiguard.capture.engine as eng
eng.sniff = lambda **kw: time.sleep(kw["timeout"])
from wiguard.config import WiGuardConfig
from wiguard.runtime import Sensor
db = Path(sys.argv[1])
cfg = WiGuardConfig().with_overrides({"runtime.state_path": str(db), "capture.monitor_settle_seconds": 0,
      "detection.identity.trusted_profiles_path": str(db.with_suffix(".json"))})
try:
    Sensor(cfg).run()
finally:
    print("Sensor.run finally reached", flush=True)
