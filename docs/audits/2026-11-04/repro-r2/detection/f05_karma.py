"""Karma/MANA: a rogue BSSID beacons its own name and answers directed probes
for the trusted SSID. APProfile.ssid keeps only the most frequent SSID per
BSSID, so the impersonation of the trusted SSID is invisible to identity,
environment and SSID-based deauth linking."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
HOME, ROGUE = "00:11:22:aa:00:01", "02:de:ad:be:ef:01"
e = pipeline()
for i in range(80):
    e.add_frame(bf(START - 600 + i * 0.1024, HOME, "HomeNet", seq=i))
profiles = enroll(e.evaluate().access_points, min_frames=50)

def scenario(beacon_ssid, n_beacons, probe_ssids, n_probe_each):
    p = pipeline(profiles)
    for i in range(100):
        p.add_frame(bf(START + i * 0.1024, HOME, "HomeNet", seq=i))
    seq = 0
    for i in range(n_beacons):
        p.add_frame(bf(START + 0.05 + i * 0.1024, ROGUE, beacon_ssid, ch=11, tsf0=1_000_000, skew=21, seq=seq, fp=ie5())); seq += 1
    t = START + 0.3
    for k in range(n_probe_each):
        for s in probe_ssids:
            p.add_frame(bf(t, ROGUE, s, ch=11, tsf0=1_000_000, skew=21, seq=seq, kind="probe_response", fp=ie5()))
            seq += 1; t += 0.01
    r = p.evaluate()
    rog = [a for a in r.access_points if a.bssid == ROGUE][0]
    show(r, f"rogue beacons {beacon_ssid!r} x{n_beacons}, probe responses for {probe_ssids} x{n_probe_each} each -> profile ssid={rog.ssid!r}")

scenario("FreeWifi", 100, ["HomeNet"], 40)                  # beacons own name + karma probe responses
scenario("", 100, ["HomeNet", "eduroam", "Starbucks", "Airport"] , 15)  # MANA: hidden beacons, answers many SSIDs
scenario("", 100, ["Airport", "HomeNet"], 20)              # tie: 20 vs 20, lexicographic tie-break picks 'HomeNet'?
