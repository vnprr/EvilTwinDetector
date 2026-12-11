"""Capture-engine behaviour with a mocked adapter (no iw/ip is executed)."""
import time
import wiguard.capture.engine as engine
from wiguard.capture.adapter import MonitorAdapter, AdapterError
from wiguard.config import CaptureSettings

calls = {"set_channel": 0, "sniff": 0}
MonitorAdapter.preflight = lambda self, **kw: None
MonitorAdapter.enter_monitor = lambda self: None
MonitorAdapter.restore_managed = lambda self: None

print("N5 adapter vanished (USB re-enumeration): every `iw set channel` fails")
def failing_set_channel(self, ch):
    calls["set_channel"] += 1
    return "command failed: No such device (-19)"
MonitorAdapter.set_channel = failing_set_channel
MonitorAdapter.internal_connected = lambda self: True
engine.sniff = lambda **kw: calls.__setitem__("sniff", calls["sniff"] + 1)
hops = []
cap = engine.ChannelHoppingCapture(CaptureSettings(interface="mon0", internal_interface="wlo1"))
t = time.monotonic()
stats = cap.run(lambda p: None, duration_seconds=1.0, on_hop=lambda ch, err: hops.append(err))
print(f"  1 s run: set_channel calls={calls['set_channel']}, sniff calls={calls['sniff']}, "
      f"hops={stats.hops}, failed={stats.failed_hops}, exception=None, returned normally")
print("  -> in production each failing call is a real `iw` subprocess; the sensor keeps flushing")
print("     status 'live' (on_hop -> tick) while capturing nothing, and never re-enters monitor mode")

print("N6 internal Wi-Fi drops during a scan: the scan result is discarded")
MonitorAdapter.set_channel = lambda self, ch: None
state = {"n": 0}
def connected(self):
    return False  # checked only after the run in this mock
MonitorAdapter.internal_connected = connected
got = []
def fake_sniff(**kw):
    kw["prn"]("pkt")
engine.sniff = fake_sniff
cap = engine.ChannelHoppingCapture(CaptureSettings(interface="mon0", internal_interface="wlo1", channels=(1, 6)))
try:
    cap.run(got.append, duration_seconds=0.3)
    print("  returned normally")
except AdapterError as e:
    print(f"  packets delivered to pipeline={len(got)}, but run() raised AdapterError: {e}")
    print("  -> `wiguard scan` never reaches _output(); `enroll --duration` never saves profiles")

print("N6b the post-run check masks the original exception")
def boom(**kw):
    raise OSError(100, "Network is down")
engine.sniff = boom
try:
    cap.run(got.append, duration_seconds=0.3)
except Exception as e:
    print(f"  raised {type(e).__name__}: {e}; __context__={type(e.__context__).__name__}: {e.__context__}")
