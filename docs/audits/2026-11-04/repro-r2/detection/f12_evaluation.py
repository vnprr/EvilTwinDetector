"""Evaluation harness checks: regenerate synthetic fixtures, run the manifest,
then list alerts the scoring ignores (non-target BSSIDs), and measure how
far the synthetic data is from the detectors' thresholds (no noise at all)."""
import sys, os, json; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
from wiguard.evaluation import write_synthetic_fixtures, evaluate_manifest, load_manifest
from wiguard.analysis import analyze_pcap
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures_out")
m = write_synthetic_fixtures(out)
cfg = WiGuardConfig()
rep = evaluate_manifest(m, cfg)
print("passed", rep["passed"], "/", rep["scenarios"])
for sc in load_manifest(m):
    profiles = []
    if sc.enrollment_pcap:
        b = analyze_pcap(sc.enrollment_pcap, cfg, trusted_profiles=[])
        profiles = enroll(b.access_points, min_frames=50)
    r = analyze_pcap(sc.pcap, cfg, trusted_profiles=profiles)
    ignored = [(a.bssid, a.classification.value, a.score) for a in r.alerts if sc.target_bssid and a.bssid != sc.target_bssid]
    rs = [(ap.bssid[-5:], ap.rssi_stddev, ap.clock.residual_stddev_us if ap.clock else None) for ap in r.access_points]
    print(f"{sc.name:28s} expected={sc.expected_classification:10s} ignored_non_target_alerts={ignored} (rssi_std,resid_us)={rs}")
