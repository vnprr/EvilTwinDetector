#!/usr/bin/env python3
"""Feature stability between sessions (thesis, section 5.8, hypothesis H1).

Every pcap is one recording session of the legitimate AP (and, if available,
of a second AP of another model). For each session and BSSID the script prints
one CSV row with the features WiGuard compares with a trusted profile:

* the dominant IE fingerprint (and how many different ones were seen),
* clock skew in ppm, the number of TSF samples behind it and the residual,
* mean and standard deviation of RSSI.

The table answers: does the fingerprint stay the same across sessions, how far
does the skew move within one device compared with the difference between two
devices, and how stable is RSSI with a fixed sensor. Each pcap is analysed with
the same code as `wiguard analyze`, without trusted profiles.

    cd backend && PYTHONPATH=. .venv/bin/python ../experiments/feature_stability.py \
        --bssid 00:11:22:aa:00:01 ../sessions/*.pcap > ../results/stability.csv
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from wiguard.analysis import analyze_pcap
from wiguard.config import load_config

COLUMNS = [
    "session", "bssid", "ssid", "frames", "ie_fingerprint", "ie_fingerprints_seen",
    "clock_skew_ppm", "clock_samples", "clock_residual_us", "avg_rssi_dbm", "rssi_stddev",
]  # fmt: skip


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("pcaps", nargs="+", type=Path, help="One pcap per session.")
    parser.add_argument("--bssid", action="append", help="Only these BSSIDs (repeatable).")
    args = parser.parse_args()

    config = load_config(None)
    writer = csv.DictWriter(sys.stdout, fieldnames=COLUMNS)
    writer.writeheader()
    for pcap in args.pcaps:
        result = analyze_pcap(pcap, config, trusted_profiles=[])
        for ap in result.access_points:
            if args.bssid and ap.bssid not in args.bssid:
                continue
            writer.writerow(
                {
                    "session": pcap.stem,
                    "bssid": ap.bssid,
                    "ssid": ap.ssid,
                    "frames": ap.frames,
                    "ie_fingerprint": (ap.dominant_ie_fingerprint or "")[:16],
                    "ie_fingerprints_seen": len(ap.ie_fingerprints),
                    "clock_skew_ppm": _round(ap.clock_skew_ppm, 3),
                    "clock_samples": ap.clock.samples if ap.clock else "",
                    "clock_residual_us": _round(ap.clock.residual_stddev_us, 1) if ap.clock else "",
                    "avg_rssi_dbm": ap.avg_rssi_dbm if ap.avg_rssi_dbm is not None else "",
                    "rssi_stddev": ap.rssi_stddev if ap.rssi_stddev is not None else "",
                }
            )


def _round(value: float | None, digits: int) -> float | str:
    return "" if value is None else round(value, digits)


if __name__ == "__main__":
    main()
