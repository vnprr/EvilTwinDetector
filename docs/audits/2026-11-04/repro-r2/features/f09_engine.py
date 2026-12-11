"""ChannelHoppingCapture lifecycle with a fake adapter and fake sniff (no interface is touched)."""
import time, os, tempfile, gc, warnings
from pathlib import Path
import wiguard.capture.engine as eng
from wiguard.capture.adapter import AdapterError, MonitorAdapter
from wiguard.config import CaptureSettings

calls = []
class FakeAdapter(MonitorAdapter):
    fail_channels = False; fail_enter = False; restored = 0
    def preflight(self, **kw): calls.append("preflight")
    def enter_monitor(self):
        calls.append("ip link down")          # what the real enter_monitor does first
        if self.fail_enter: raise AdapterError("iw dev x set type monitor failed (-16): Device or resource busy")
    def restore_managed(self): FakeAdapter.restored += 1; calls.append("restore")
    def internal_connected(self): return True
    def set_channel(self, ch):
        calls.append("iw"); return "command failed: No such device (-19)" if self.fail_channels else None

def make(**kw):
    c = eng.ChannelHoppingCapture(CaptureSettings(monitor_settle_seconds=0.0, channel_settle_seconds=0.0, **kw))
    c.adapter = FakeAdapter(c.settings.interface, c.settings.internal_interface)
    return c

# 1) adapter unplugged / every channel fails -> hot loop spawning `iw` with no sleep
c = make(); c.adapter.fail_channels = True
eng.sniff = lambda **kw: None
t0 = time.monotonic(); calls.clear()
c.run(lambda p: None, duration_seconds=1.0)
print(f"1) all channels failing: {c.stats.hops} iw invocations in 1 s, failed_hops={c.stats.failed_hops}; with duration=None this never ends")

# 2) enter_monitor fails after `ip link set down`: no restore, pcap writer left open
c = make(); c.adapter.fail_enter = True; FakeAdapter.restored = 0
out = Path(tempfile.mkdtemp()) / "cap.pcap"
try:
    c.run(lambda p: None, duration_seconds=1.0, save_to=out)
except AdapterError as e:
    print("2) enter_monitor failed:", e, "| restore_managed called:", FakeAdapter.restored, "times | pcap created:", out.exists(), "size", out.stat().st_size)

# 3) Ctrl+C during the monitor settle sleep (outside try/finally)
c = make(); FakeAdapter.restored = 0
real_sleep = eng.time.sleep
def boom(s): raise KeyboardInterrupt
eng.time.sleep = boom
try:
    c.run(lambda p: None, duration_seconds=1.0)
except KeyboardInterrupt:
    print("3) KeyboardInterrupt during monitor_settle sleep escaped; restore_managed called:", FakeAdapter.restored)
eng.time.sleep = real_sleep

# 4) exception from on_packet (pipeline/DB error) aborts the whole capture
def fake_sniff(prn, **kw): prn(object())
eng.sniff = fake_sniff
c = make()
def bad(p): raise ValueError("sqlite3.OperationalError: database is locked")
try:
    c.run(bad, duration_seconds=5.0)
except ValueError as e:
    print("4) one failing callback ends the capture:", e, "| hops done:", c.stats.hops)

# 5) internal Wi-Fi check in finally masks the original exception
class Disconnected(FakeAdapter):
    def internal_connected(self): return False
c = make(require_internal_connected=False)
c.settings = c.settings.model_copy(update={"require_internal_connected": True})
c.adapter = Disconnected(c.settings.interface, c.settings.internal_interface)
c.adapter.preflight = lambda **kw: None
try:
    c.run(bad, duration_seconds=5.0)
except Exception as e:
    print("5) original ValueError replaced by:", type(e).__name__, e, "| __context__:", type(e.__context__).__name__)
