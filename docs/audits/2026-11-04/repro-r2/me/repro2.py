"""Second-round reproductions (no radio, no hardware). Run with PYTHONPATH=src:tests."""
import time, dataclasses
from builders import START, beacon, deauth, ie
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.detection import enroll
from wiguard.features import DisruptionFrame, APTracker

cfg = WiGuardConfig()
A, B, T = "00:11:22:00:00:0a", "00:11:22:00:00:0b", "02:66:66:00:00:01"

def feed(p, frames):
    for f in sorted(frames, key=lambda f: f.timestamp):
        p.add_frame(f)

def show(tag, res, bssids=None):
    for a in res.alerts:
        if bssids is None or a.bssid in bssids:
            print(f"  {tag}: {a.bssid} {a.classification.value} {a.score} {list(a.signal_names)}")
    if not res.alerts:
        print(f"  {tag}: no alerts")

def baseline(n=600, skew_b=-4.0):
    fr = [beacon(i, bssid=A, ssid="Corp", skew_ppm=3.0) for i in range(n)]
    fr += [beacon(i, bssid=B, ssid="Corp", skew_ppm=skew_b, at=START + i * 0.1024 + 0.03) for i in range(n)]
    return fr

# enrollment on a known-good period
base = DetectionPipeline(cfg); feed(base, baseline())
profiles = enroll(base.evaluate().access_points, min_frames=50, enrolled_at=START)
print("N1 linked storm amplifies noise on a LEGIT AP")
p = DetectionPipeline(cfg, profiles)
t0 = START + 1000
# B (legit) now measured with +6 ppm error (measured host-clock noise, W06); no twin at all
fr = [beacon(i, bssid=A, ssid="Corp", skew_ppm=3.0, at=t0 + i * 0.1024) for i in range(600)]
fr += [beacon(i, bssid=B, ssid="Corp", skew_ppm=2.0, at=t0 + i * 0.1024 + 0.03, sequence_number=(i + 7) % 4096) for i in range(600)]
fr += [deauth(t0 + 20 + k * 0.02, bssid=A) for k in range(1500)]  # storm forged on A
feed(p, fr)
show("noise+storm", p.evaluate(), {B})

print("N2 storm and new BSSID linked without temporal overlap")
for gap, window in ((900, None), (230, 300.0)):
    p = DetectionPipeline(cfg, profiles)
    fr = [beacon(i, bssid=A, ssid="Corp", skew_ppm=3.0, at=START + 5000 + i * 0.1024) for i in range(3000)]
    fr += [deauth(START + 5000 + k * 0.02, bssid=A) for k in range(1500)]  # storm 0..30 s
    t1 = START + 5000 + 30 + gap
    fr += [beacon(i, bssid=T, ssid="Corp", at=t1 + i * 0.1024, fingerprint=ie("twin")) for i in range(100)]
    feed(p, fr)
    r = p.evaluate(now=t1 + 10.24, evidence_window=window)
    a = next(a for a in r.alerts if a.bssid == T)
    print(f"  twin appears {gap}s after storm ended, window={window}: {a.classification.value} {a.score}\n    '{a.explanation}'")

print("N3 deauth/disassoc split evades per-kind thresholds")
for label, kinds in (("deauth only 9.8/s", ["deauthentication"] * 2), ("deauth 4.9/s + disassoc 4.9/s", ["deauthentication", "disassociation"])):
    p = DetectionPipeline(cfg)
    fr = [beacon(i, bssid=A, ssid="Corp", at=START + i * 0.1024) for i in range(600)]
    for k in range(588):
        kind = kinds[k % 2]
        fr.append(dataclasses.replace(deauth(START + k * 0.102, bssid=A), kind=kind))
    feed(p, fr)
    ev = [e for e in p.evaluate().events if e.module.value == "deauth_storm"]
    print(f"  {label}: deauth events={len(ev)} {[e.signal_names for e in ev]}")

print("N7 host clock step (NTP) inside the clock window")
for step in (0.0, 0.02, 0.2):
    t = APTracker(window_size=300, clock_min_samples=50)
    for i in range(300):
        f = beacon(i, bssid=A, skew_ppm=3.0)
        if i >= 150:
            f = dataclasses.replace(f, timestamp=f.timestamp + step)
        t.add(f)
    s = t.summaries()[0]
    print(f"  step {step*1000:.0f} ms -> skew {s.clock_skew_ppm:.1f} ppm (true 3.0), R2={s.clock.r_squared:.6f}")

print("N9 cloned BSSID: clock split + IE split + RSSI split, still one module")
p = DetectionPipeline(cfg, profiles)
fr = [beacon(i, bssid=A, ssid="Corp", skew_ppm=3.0, at=t0 + i * 0.1024) for i in range(400)]
fr += [beacon(i, bssid=A, ssid="Corp", skew_ppm=40.0, tsf_offset_us=5e6, rssi_dbm=-25, at=t0 + i * 0.1024 + 0.05, fingerprint=ie("clone"), sequence_number=(2000 + i) % 4096) for i in range(400)]
feed(p, fr)
show("clone", p.evaluate(), {A})

print("N13 random-source deauth flood: cost per frame grows with distinct sources")
p = DetectionPipeline(cfg)
n = 0
for batch in range(6):
    t_start = time.perf_counter()
    for k in range(5000):
        n += 1
        f = DisruptionFrame(timestamp=START + n * 0.001, kind="deauthentication", bssid=A,
                            source=f"02:00:{n >> 16 & 255:02x}:{n >> 8 & 255:02x}:{n & 255:02x}:01",
                            destination="ff:ff:ff:ff:ff:ff", channel=6, reason=7)
        p.add_frame(f)
    dt = time.perf_counter() - t_start
    print(f"  after {n:6d} distinct sources: {dt / 5000 * 1e6:7.1f} us/frame")
