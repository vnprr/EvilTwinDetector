"""Deauth storm under the DEFAULT channel-hopping config: frames are only heard
while the sensor dwells on the AP's channel, but rates divide by the full
10 s window, so a real storm is diluted below every threshold."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
cfg = WiGuardConfig()
nch = len(cfg.capture.channels)
cycle = nch * (cfg.capture.dwell_seconds + cfg.capture.channel_settle_seconds)
dwell = cfg.capture.dwell_seconds
print(f"channels={nch} dwell={dwell}s cycle={cycle:.2f}s window={cfg.features.disruption_window_seconds}s")
AP = "00:11:22:aa:00:01"
for fps in (50, 100, 150, 250):
    for hopping in (False, True):
        p = pipeline()
        for i in range(60 * 10):  # beacons so the AP has an SSID
            p.add_frame(bf(START + i * 0.1024, AP, "HomeNet", seq=i))
        n = 0
        dur = 120.0
        k = 0
        while k * (1 / fps) < dur:
            t = START + 1 + k / fps
            k += 1
            # sensor on channel 6 during [c*cycle, c*cycle+dwell) of every cycle (phase 0)
            if hopping and ((t - START) % cycle) >= dwell:
                continue
            n += 1
            p.add_frame(DisruptionFrame(t, "deauthentication", AP, AP, "ff:ff:ff:ff:ff:ff", 6, 7))
        r = p.evaluate()
        deauth = [e for e in r.events if e.module.value == "deauth_storm"]
        print(f"attack {fps:3d} fps for {dur:.0f}s hopping={hopping!s:5}: heard {n:5d} frames, "
              f"deauth events={len(deauth)} signals={[list(e.signal_names) for e in deauth]} "
              f"peak_rate={deauth[0].context['peak_rate_per_s'] if deauth else max(s.rate_per_s for s in r.disruption):.2f}/s")
