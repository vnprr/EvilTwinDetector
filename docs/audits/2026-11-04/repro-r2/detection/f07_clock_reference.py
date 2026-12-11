"""Clock skew is measured against packet.time (host system clock), not against
the adapter's radiotap TSFT. (a) a host clock step (NTP/chrony step, resume
from suspend) of 50 ms inside the window turns every trusted AP's skew into
'changed'. (b) host-timestamp jitter: false clock_skew_changed rate for a
trusted AP whose true skew never changed, fixed channel, 50..300 samples."""
import sys, os, random; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
from wiguard.features import ClockSkewEstimator
from wiguard.detection import IdentityVerifier
APS = [(f"00:11:22:aa:00:0{n}", sk) for n, sk in ((1, -7.5), (2, 3.0), (3, 12.0))]
e = pipeline()
for n, (b, sk) in enumerate(APS):
    for i in range(300):
        e.add_frame(bf(START - 600 + i * 0.1024 + n * 0.003, b, "HomeNet", skew=sk, seq=i, tsf0=10**9 * (n + 1)))
profiles = enroll(e.evaluate().access_points, min_frames=50)
print("enrolled skews:", [round(p.clock_skew_ppm, 3) for p in profiles])
p = pipeline(profiles)
for n, (b, sk) in enumerate(APS):
    for i in range(300):
        true_t = START + i * 0.1024 + n * 0.003
        host_t = true_t + (0.050 if i >= 150 else 0.0)   # host clock stepped +50 ms halfway
        tsf = int(10**9 * (n + 1) + (true_t - START + 600) * 1e6 * (1 + sk / 1e6))  # AP clock untouched
        p.add_frame(bf(host_t, b, "HomeNet", tsf=tsf, seq=300 + i))
show(p.evaluate(), "(a) all three trusted APs after a +50 ms host clock step")
for ev in p.evaluate().events:
    print("  ", ev.bssid, [dict(s.details) for s in ev.signals])

print("(b) false clock_skew_changed rate, single unchanged AP, gaussian host-timestamp jitter")
random.seed(1)
for sigma_us in (100, 300, 1000):
    for n in (50, 100, 300):
        fails = 0; trials = 200
        for _ in range(trials):
            est = ClockSkewEstimator(min_samples=n, window_size=n)
            for i in range(n):
                t = i * 0.1024
                est.add(t + random.gauss(0, sigma_us) / 1e6, int(5e9 + t * 1e6 * (1 - 7.5e-6)))
            fit = est.estimate()
            if abs(fit.skew_ppm - (-7.5)) >= 5.0:
                fails += 1
        print(f"  jitter sigma={sigma_us:5d}us samples={n:3d} (span {n*0.1024:5.1f}s): |delta|>=5ppm in {100*fails/trials:5.1f}% of windows")
