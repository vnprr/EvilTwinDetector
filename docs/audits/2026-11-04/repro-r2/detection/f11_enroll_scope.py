"""enroll() trusts every AP seen with >=50 frames, including neighbours and
multi-operator SSIDs, and IdentityVerifier flags ANY other BSSID with that SSID
after only 10 frames. (a) public/roaming SSIDs (eduroam, Telekom_FON...).
(b) own mesh node heard 30 times during enrollment (not enrolled, below 50)
but 10+ times later -> 'unknown BSSID'."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
e = pipeline()
for i in range(80):
    e.add_frame(bf(START - 900 + i * 0.1024, "00:11:22:aa:00:01", "HomeNet", seq=i))
    e.add_frame(bf(START - 900 + i * 0.1024 + 0.01, "10:00:00:00:00:01", "eduroam", seq=i, tsf0=3 * 10**9))
for i in range(30):   # far mesh node, weak, heard 30 times during enrollment
    e.add_frame(bf(START - 900 + i * 0.5, "00:11:22:aa:00:02", "HomeNet", seq=i, tsf0=4 * 10**9, rssi=-85))
profiles = enroll(e.evaluate().access_points, min_frames=WiGuardConfig().detection.identity.enrollment_min_frames)
print("enrolled:", [(pr.bssid, pr.ssid) for pr in profiles])
p = pipeline(profiles)
for i in range(60):
    p.add_frame(bf(START + i * 0.1024, "00:11:22:aa:00:01", "HomeNet", seq=i))
    p.add_frame(bf(START + i * 0.1024 + 0.02, "10:00:00:00:00:99", "eduroam", seq=i, tsf0=6 * 10**9))  # another campus AP
    p.add_frame(bf(START + i * 0.1024 + 0.03, "00:11:22:aa:00:02", "HomeNet", seq=i, tsf0=4 * 10**9, rssi=-85))
show(p.evaluate(), "after enrollment, all APs legitimate")
