"""ClockSkewEstimator: float precision with large TSF, single-outlier poisoning, reset-based evasion."""
from wiguard.features.clock import ClockSkewEstimator
T0 = 1_767_225_600.0
def feed(est, n, tsf0, skew_ppm=12.0, start=0, period=0.1024):
    for i in range(start, start + n):
        t = T0 + i * period
        est.add(t, tsf0 + int((t - T0) * 1e6 * (1 + skew_ppm / 1e6)))

# 1) precision: same 12 ppm clock, TSF starting near 0 vs near 2**62 / 2**63
for tsf0 in (10**9, 2**53, 2**62, 2**63 + 12345):
    e = ClockSkewEstimator(min_samples=50, window_size=300)
    feed(e, 300, tsf0)
    f = e.estimate()
    print(f"tsf0={tsf0:>20}: skew_ppm={f.skew_ppm:10.3f} resid_std_us={f.residual_stddev_us:9.3f}")

# 2) one corrupted / injected beacon with a lower TSF, followed by genuine ones
e = ClockSkewEstimator(min_samples=50, window_size=300)
feed(e, 100, 10**12)
e.add(T0 + 100 * 0.1024, 10**12 - 5_000_000)   # e.g. bit error (bad FCS accepted) or forged beacon
feed(e, 80, 10**12, start=101)
f = e.estimate()
print(f"after 1 low-TSF outlier: resets={e.resets} samples={len(e)} skew_ppm={f.skew_ppm:.1f} (true 12.0) r2={f.r_squared:.4f}")

# 3) twin with a lower TSF transmitting once every 40 genuine beacons: estimate never available
e = ClockSkewEstimator(min_samples=50, window_size=300)
for k in range(20):
    feed(e, 40, 10**12, start=k * 41)
    e.add(T0 + (k * 41 + 40) * 0.1024, 5 * 10**9 + k)  # twin's clock, far behind
print(f"interleaved low-TSF twin: resets={e.resets} samples={len(e)} estimate={e.estimate()}")

# 4) local clock stepped back by NTP (packet.time is CLOCK_REALTIME) by 0.5 s mid-window
e = ClockSkewEstimator(min_samples=50, window_size=300)
for i in range(300):
    t = T0 + i * 0.1024
    tsf = int(10**12 + (t - T0) * 1e6 * (1 + 12e-6))
    e.add(t - (0.5 if i >= 150 else 0.0), tsf)
f = e.estimate()
print(f"NTP step of -0.5 s mid-window: resets={e.resets} skew_ppm={f.skew_ppm:.1f} (true 12.0)")
