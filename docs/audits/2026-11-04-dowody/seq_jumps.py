# Sonda audytowa z 2026-11-04. Uruchamiać z katalogu repozytorium:
#   uv run python docs/audits/2026-11-04-dowody/seq_jumps.py PLIK.pcap
"""Where do backward sequence jumps of a benign AP come from? Prints anonymised AP ids only."""
import sys, hashlib
from collections import defaultdict
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[3] / "src"))
from scapy.utils import PcapReader
from wiguard.features import parse_frame
from wiguard.features.sequence import forward_distance
anon = lambda m: "AP-" + hashlib.sha256(m.encode()).hexdigest()[:6]
rows = defaultdict(list)
for p in PcapReader(sys.argv[1]):
    f = parse_frame(p)
    if f is not None and f.__class__.__name__ == "BeaconFrame" and f.sequence_number is not None:
        rows[f.bssid].append((f.timestamp, f.sequence_number, f.ap_tsf_us, f.kind))
for bssid, r in rows.items():
    jumps = []
    for (t0, s0, tsf0, k0), (t1, s1, tsf1, k1) in zip(r, r[1:]):
        d = forward_distance(s0, s1)
        if d > 2048:
            jumps.append((round(t1 - t0, 2), s0, s1, d - 4096, tsf1 > tsf0, k0, k1))
    if len(r) >= 20:
        rate = (r[-1][1] - r[0][1]) % 4096
        print(f"{anon(bssid)} beacons={len(r)} backward_jumps={len(jumps)}")
        for j in jumps[:4]:
            print(f"   gap {j[0]} s: seq {j[1]} -> {j[2]} (step {j[3]}), TSF increasing={j[4]}, kinds={j[5]}/{j[6]}")
        steps = [forward_distance(a[1], b[1]) / max(b[0] - a[0], 1e-3) for a, b in zip(r, r[1:]) if 0.05 < b[0] - a[0] < 1]
        if steps:
            steps.sort(); print(f"   sequence advance within a dwell: median {steps[len(steps)//2]:.0f} per s")
