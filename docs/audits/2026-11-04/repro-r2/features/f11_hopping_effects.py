"""Effects of the default 38-channel hopping schedule on (a) deauth rate estimation and
(b) clock-skew noise when the local clock is packet.time (host timestamp, USB jitter)."""
import random, statistics
from wiguard.config import CaptureSettings
from wiguard.features import DisruptionCounter
from wiguard.features.frames import DisruptionFrame
from wiguard.features.clock import ClockSkewEstimator
from wiguard.detection import DeauthStormDetector
s = CaptureSettings()
per_hop = s.dwell_seconds + s.channel_settle_seconds + 0.01   # + ~10 ms for `iw`
cycle = per_hop * len(s.channels)
print(f"channels={len(s.channels)} dwell={s.dwell_seconds}s -> revisit every {cycle:.1f} s, duty cycle {s.dwell_seconds / cycle:.1%}")
# (a) continuous broadcast deauth flood on channel 6 at R frames/s, observed only while tuned to ch 6
for R in (50, 100, 150, 300):
    dc, det = DisruptionCounter(window_seconds=10.0), DeauthStormDetector()
    peak = 0.0
    for visit in range(10):
        t0 = 1000 + visit * cycle
        for k in range(int(R * s.dwell_seconds)):
            st = dc.add(DisruptionFrame(t0 + k / R, "deauthentication", "00:11:22:33:44:55", "00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff", 6, 7))
            det.add(st); peak = max(peak, st.rate_per_s)
    ev = det.evaluate()
    print(f"  attack {R:3d} deauth/s on ch6: peak measured rate {peak:5.1f}/s (threshold 10) signals={[x.name for e in ev for x in e.signals]}")
# (b) skew noise: true skew 0 ppm, host timestamp jitter 0..2 ms (USB URB aggregation), 50 samples = 10 visits x 5
random.seed(3)
ests = []
for trial in range(300):
    e = ClockSkewEstimator(min_samples=50, window_size=300)
    for visit in range(10):
        for k in range(5):
            true_t = visit * cycle + k * 0.1024
            e.add(1.7e9 + true_t + random.uniform(0, 0.002), 10**10 + int(true_t * 1e6))
    ests.append(e.estimate().skew_ppm)
print(f"(b) skew estimate at min_samples with 0-2 ms host jitter: stdev {statistics.pstdev(ests):.2f} ppm, |err|>5ppm in {sum(abs(x)>5 for x in ests)/len(ests):.0%} of trials (identity threshold 5 ppm)")
