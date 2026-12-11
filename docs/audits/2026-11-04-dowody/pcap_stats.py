# Sonda audytowa z 2026-11-04. Uruchamiać z katalogu repozytorium:
#   uv run python docs/audits/2026-11-04-dowody/pcap_stats.py PLIK.pcap
# Nie modyfikuje kodu aplikacji; monkeypatching tylko w obrębie procesu sondy.
"""Describe a real monitor-mode capture without printing neighbours' SSIDs or full MACs.

Usage: venv/bin/python -I pcap_stats.py CAPTURE.pcap
"""

from __future__ import annotations

import hashlib
import statistics
import sys
from collections import Counter, defaultdict

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[3] / "src"))

from scapy.layers.dot11 import Dot11, RadioTap  # noqa: E402
from scapy.utils import PcapReader  # noqa: E402

from wiguard.features import fit_line, parse_frame  # noqa: E402


def anon(mac: str) -> str:
    return "AP-" + hashlib.sha256(mac.encode()).hexdigest()[:6]


def main(path: str) -> None:
    kinds = Counter()
    fields = Counter()
    per_ap = defaultdict(list)
    seq_by_kind = defaultdict(lambda: defaultdict(list))
    total = 0
    for packet in PcapReader(path):
        total += 1
        if packet.haslayer(RadioTap):
            rt = packet[RadioTap]
            for name in ("mac_timestamp", "ChannelFrequency", "dBm_AntSignal"):
                if getattr(rt, name, None) is not None:
                    fields[name] += 1
            if rt.Flags is not None and "FCS" in str(rt.Flags):
                fields["fcs_flag"] += 1
        if packet.haslayer(Dot11):
            d = packet[Dot11]
            kinds[(d.type, d.subtype)] += 1
        frame = parse_frame(packet)
        if frame is not None and frame.__class__.__name__ == "BeaconFrame":
            mac_ts = getattr(packet[RadioTap], "mac_timestamp", None) if packet.haslayer(
                RadioTap) else None
            per_ap[frame.bssid].append((frame.timestamp, frame.ap_tsf_us, mac_ts, frame.rssi_dbm,
                                        frame.channel, frame.ie.hash, frame.ssid))
            if frame.sequence_number is not None:
                seq_by_kind[frame.bssid][frame.kind].append(frame.sequence_number)
    print(f"packets={total}")
    names = {(0, 8): "beacon", (0, 5): "probe_resp", (0, 4): "probe_req", (0, 12): "deauth",
             (0, 10): "disassoc", (1, None): "control", (2, None): "data"}
    summary = Counter()
    for (t, s), n in kinds.items():
        summary[names.get((t, s)) or names.get((t, None)) or f"mgmt/{s}"] += n
    print("frame types:", dict(summary))
    print("radiotap fields present:", dict(fields))
    print(f"APs with beacons/probe responses: {len(per_ap)}")
    for bssid, rows in sorted(per_ap.items(), key=lambda kv: -len(kv[1])):
        if len(rows) < 10:
            continue
        ts = [r[0] for r in rows]
        tsf = [r[1] for r in rows if r[1] is not None]
        rssi = [r[3] for r in rows if r[3] is not None]
        line = (f"  {anon(bssid)} n={len(rows):4d} ch={sorted({r[4] for r in rows})} "
                f"ie_hashes={len({r[5] for r in rows})} rssi={statistics.mean(rssi):.1f}"
                f"±{statistics.pstdev(rssi):.1f}")
        if len(tsf) >= 10:
            x0, y0 = ts[0] * 1e6, rows[0][1]
            fit = fit_line([t * 1e6 - x0 for t in ts], [r[1] - y0 for r in rows])
            line += f" skew(host)={fit.skew_ppm:+.2f}ppm resid={fit.residual_stddev_us:.0f}us"
            macs = [r[2] for r in rows if r[2] is not None]
            if len(macs) == len(rows):
                fit2 = fit_line([m - macs[0] for m in macs], [r[1] - y0 for r in rows])
                line += (f" | skew(radiotap TSFT)={fit2.skew_ppm:+.2f}ppm "
                         f"resid={fit2.residual_stddev_us:.0f}us")
        kinds_seq = seq_by_kind[bssid]
        if "probe_response" in kinds_seq:
            line += f" probe_resp={len(kinds_seq['probe_response'])}"
        print(line)
    # dwell coverage
    if per_ap:
        span = max(r[0] for rows in per_ap.values() for r in rows) - min(
            r[0] for rows in per_ap.values() for r in rows)
        print(f"time span of beacons: {span:.1f} s")


if __name__ == "__main__":
    main(sys.argv[1])
