"""SequenceStats.backward_jumps is a lifetime counter (never windowed): one legitimate AP reboot
in a long-running sensor makes identity's sequence check fire for as long as the AP is heard."""
import sys; sys.path.insert(0, "tests")
from builders import beacon, START
from wiguard.features import APTracker
from wiguard.detection import IdentityVerifier, TrustedProfile
t = APTracker(clock_min_samples=10)
for i in range(600): t.add(beacon(i))
prof = TrustedProfile.from_summary(t.summaries()[0], enrolled_at=START)
print("enrolled backward_jumps:", prof.sequence_backward_jumps)
live = APTracker(clock_min_samples=10)
for i in range(600): live.add(beacon(i, sequence_number=(1000 + i) % 4096))
for i in range(600, 30000): live.add(beacon(i, sequence_number=(i - 600) % 4096, tsf_offset_us=0.0 - 600 * 102400))  # AP rebooted at i=600
s = live.summaries()[0]
v = IdentityVerifier([prof])
print(f"{(30000 - 600) * 0.1024 / 3600:.1f} h after the reboot:", s.sequence, [x.name for e in v.evaluate([s]) for x in e.signals])
