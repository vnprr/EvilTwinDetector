# Sonda audytowa z 2026-11-04. Uruchamiać z katalogu repozytorium:
#   uv run python docs/audits/2026-11-04-dowody/detection_probes.py
# Nie modyfikuje kodu aplikacji; monkeypatching tylko w obrębie procesu sondy.
"""Audit probes for detection logic. Read-only use of the wiguard package; nothing is modified.

Run: venv/bin/python -I probes/detection_probes.py  (from the repo root so `tests` helpers resolve)
"""

from __future__ import annotations

import sys
import tempfile
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[3]))

from tests.builders import beacon, ie  # noqa: E402
from wiguard.config import CHANNELS_2GHZ, CHANNELS_5GHZ, WiGuardConfig  # noqa: E402
from wiguard.detection import TrustedProfile, enroll  # noqa: E402
from wiguard.evaluation.synthetic import HOME, START, SimulatedAP  # noqa: E402
from wiguard.features import parse_frame  # noqa: E402
from wiguard.pipeline import DetectionPipeline  # noqa: E402
from wiguard.runtime import StateWriter  # noqa: E402

CFG = WiGuardConfig()
BEACON_S = 100 * 1024e-6


def header(title: str) -> None:
    print(f"\n=== {title}")


def hop_filter(packets, channel_of, schedule, settle=0.05, dwell=0.5):
    slot = settle + dwell
    kept = []
    for p in packets:
        elapsed = float(p.time) - START
        index = int(elapsed // slot)
        if schedule[index % len(schedule)] == channel_of(p) and elapsed - index * slot >= settle:
            kept.append(p)
    return kept


# P4 -------------------------------------------------------------------------------------
def p4_enrollment_under_hopping() -> None:
    header("P4 enrollment of a trusted AP with `enroll --duration 120` and default hopping")
    schedule = CHANNELS_2GHZ + CHANNELS_5GHZ
    for seconds in (120, 300, 600):
        packets = HOME.beacons(start=START, count=int(seconds / BEACON_S))
        heard = hop_filter(packets, lambda p: HOME.channel, schedule)
        pipeline = DetectionPipeline(CFG)
        for p in heard:
            pipeline.process(p)
        summaries = pipeline.evaluate().access_points
        profiles = enroll(summaries, min_frames=CFG.detection.identity.enrollment_min_frames)
        ap = summaries[0] if summaries else None
        print(
            f"  {seconds:4d} s: heard {len(heard):4d} beacons; enrolled={len(profiles)}; "
            f"clock_skew_ppm={'n/a' if not ap else ap.clock_skew_ppm}"
        )
    print("  (lower bound: ignores iw retune time, USB resets, frame loss)")


# P1 -------------------------------------------------------------------------------------
def p1_event_dedup_two_identity_detectors() -> None:
    header("P1 writer dedup when trusted_profile and duplicate_bssid both report Module.IDENTITY")
    # Enrolled HOME, then a same-BSSID twin with another clock and IE interleaved on the channel.
    enroll_pipe = DetectionPipeline(CFG)
    for p in HOME.beacons(start=START - 600, count=80):
        enroll_pipe.process(p)
    profiles = enroll(enroll_pipe.evaluate().access_points, min_frames=50)
    twin = SimulatedAP(HOME.bssid, HOME.ssid, skew_ppm=21.0, tsf_offset_us=1_000_000,
                       vendor_oui=b"\xaa\xbb\xcc")
    half = BEACON_S / 2
    packets = sorted(
        HOME.beacons(start=START, count=200) + twin.beacons(start=START + half, count=200,
                                                            first_sequence=2000),
        key=lambda p: p.time,
    )
    pipeline = DetectionPipeline(CFG, profiles)
    for p in packets:
        pipeline.process(p)
    with tempfile.TemporaryDirectory() as tmp:
        with StateWriter.open(Path(tmp) / "s.db") as store:
            at = pipeline.last_timestamp
            for i in range(5):
                result = pipeline.evaluate(now=at + i * 5, evidence_window=300)
                detectors = sorted(str(e.context.get("detector")) for e in result.events)
                summary = store.record(result, observed_at=at + i * 5, resolve_after=300)
                print(f"  flush {i}: detectors={detectors} events_logged={summary.events_logged}")
            rows = store._scalar("SELECT count(*) FROM detection_events")
            timeline = store._scalar("SELECT count(*) FROM timeline WHERE kind='detection'")
            print(f"  detection_events rows={rows}, timeline 'detection' rows={timeline} "
                  "(expected 2 and 2 if dedup worked)")


# P2 -------------------------------------------------------------------------------------
def p2_dominant_ie_is_lifetime() -> None:
    header("P2 lifetime-dominant IE: a same-BSSID replacement after a long clean period")
    profile = TrustedProfile(bssid="00:11:22:33:44:55", ssid="HomeNet", frames=100,
                             ie_fingerprint="ie-a", avg_rssi_dbm=-45, rssi_stddev=1,
                             clock_skew_ppm=None, sequence_backward_jumps=0, enrolled_at=0)
    for clean_minutes in (1, 10, 60):
        pipeline = DetectionPipeline(CFG, [profile])
        n_clean = int(clean_minutes * 60 / BEACON_S)
        for i in range(n_clean):
            pipeline.add_frame(beacon(i, fingerprint=ie("a"), sequence_number=i % 4096))
        # The real AP goes silent; a copy with another IE fingerprint keeps the BSSID.
        fired_after = None
        for j in range(1, int(4 * 3600 / BEACON_S)):
            pipeline.add_frame(beacon(n_clean + j, fingerprint=ie("b"),
                                      sequence_number=(n_clean + j) % 4096))
            if j % 600 == 0:
                names = {n for e in pipeline.evaluate().events for n in e.signal_names}
                if "ie_fingerprint_changed" in names:
                    fired_after = j * BEACON_S
                    break
        print(f"  after {clean_minutes:3d} min of the real AP: ie_fingerprint_changed fires after "
              f"{'never (4 h)' if fired_after is None else f'{fired_after / 60:.1f} min'} "
              "of the copy")


# P3 -------------------------------------------------------------------------------------
def p3_dual_band_environment() -> None:
    header("P3 environment detector on one dual-band network (3x 5 GHz + 2x 2.4 GHz radios)")
    rates_5 = b"\x8c\x12\x98\x24\xb0\x48\x60\x6c"
    rates_24 = b"\x82\x84\x8b\x96\x0c\x12\x18\x24"
    aps = [SimulatedAP(f"00:11:22:dd:00:0{n}", "CampusNet", channel=ch, rates=rates_5)
           for n, ch in ((1, 36), (2, 44), (3, 149))]
    aps += [SimulatedAP(f"00:11:22:dd:01:0{n}", "CampusNet", channel=ch, rates=rates_24)
            for n, ch in ((1, 1), (2, 6))]
    pipeline = DetectionPipeline(CFG)
    for ap in aps:
        for p in ap.beacons(start=START, count=60):
            pipeline.process(p)
    for alert in pipeline.evaluate().alerts:
        print(f"  {alert.bssid} ch={pipeline.aps._profiles[alert.bssid].summary().channels} "
              f"{alert.classification.value} {alert.score} {alert.signal_names}")
    print("  (all five radios belong to one legitimate network)")


# P5 -------------------------------------------------------------------------------------
def p5_channel_back_and_forth() -> None:
    header("P5 one AP that moves 6 -> 11 -> 6 (auto channel) inside the 300-sample window")
    pipeline = DetectionPipeline(CFG)
    i = 0
    for channel, count in ((6, 100), (11, 100), (6, 100)):
        for _ in range(count):
            pipeline.add_frame(beacon(i, channel=channel, sequence_number=i % 4096))
            i += 1
    for alert in pipeline.evaluate().alerts:
        print(f"  {alert.bssid} {alert.classification.value} {alert.score} {alert.signal_names}")


# P6 -------------------------------------------------------------------------------------
def p6_restart_is_remembered_forever() -> None:
    header("P6 one reboot of a trusted AP during a long run (sequence restart)")
    profile = TrustedProfile(bssid="00:11:22:33:44:55", ssid="HomeNet", frames=100,
                             ie_fingerprint="ie-a", avg_rssi_dbm=-45, rssi_stddev=1,
                             clock_skew_ppm=None, sequence_backward_jumps=0, enrolled_at=0)
    pipeline = DetectionPipeline(CFG, [profile])
    for i in range(1000):
        pipeline.add_frame(beacon(i, fingerprint=ie("a"), sequence_number=1000 + i))
    # reboot: TSF and sequence restart, everything else identical
    for k, i in enumerate(range(1000, 1000 + int(3600 / BEACON_S))):
        pipeline.add_frame(beacon(i, fingerprint=ie("a"), sequence_number=k % 4096,
                                  tsf_offset_us=0))
    result = pipeline.evaluate(now=pipeline.last_timestamp, evidence_window=300)
    for alert in result.alerts:
        print(f"  1 h after the reboot: {alert.classification.value} {alert.score} "
              f"{alert.signal_names}")


# P10 ------------------------------------------------------------------------------------
def p10_explanation_vs_classification() -> None:
    header("P10 open alert keeps the peak verdict but takes the current explanation")
    from wiguard.correlation import CorrelationEngine
    from wiguard.detection import DetectionEvent, Module, Severity, Signal
    engine = CorrelationEngine()
    hi = Signal("x", Severity.HIGH, "x")
    med = Signal("y", Severity.MEDIUM, "y")
    e1 = [DetectionEvent(Module.IDENTITY, "aa", "Net", (hi,), START),
          DetectionEvent(Module.DEAUTH, "aa", "Net", (hi,), START)]
    e2 = [DetectionEvent(Module.IDENTITY, "aa", "Net", (med,), START + 400)]
    with tempfile.TemporaryDirectory() as tmp, StateWriter.open(Path(tmp) / "s.db") as store:
        from wiguard.pipeline import FrameCounts, PipelineResult
        for at, events in ((START, e1), (START + 400, e2)):
            alerts = engine.correlate(events, ssid_of={})
            store.record(PipelineResult(at, FrameCounts(), [], [], events, alerts),
                         observed_at=at, resolve_after=300)
        row = store.alerts()[0]
        print(f"  stored: classification={row['classification']} score={row['score']}")
        print(f"  explanation: {row['explanation']}")


# P12 ------------------------------------------------------------------------------------
def p12_frame_counts_and_ssid_linking() -> None:
    header("P12 hidden twin: SSID linking needs a named SSID")
    pipeline = DetectionPipeline(CFG)
    for i in range(100):
        pipeline.add_frame(beacon(i, ssid=""))
    print(f"  APs={len(pipeline.aps)} ssid='{pipeline.aps.summaries()[0].ssid}'")


def parse_sanity() -> None:
    header("parser: radiotap-less frame and 6 GHz frequency")
    from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, RadioTap
    pkt = RadioTap(present="Channel", ChannelFrequency=5955) / Dot11(
        addr2="aa:bb:cc:00:00:01", addr3="aa:bb:cc:00:00:01") / Dot11Beacon() / Dot11Elt(
        ID=0, info=b"six")
    pkt = RadioTap(bytes(pkt))
    pkt.time = START
    frame = parse_frame(pkt)
    print(f"  6 GHz (5955 MHz) frame -> channel {frame.channel if frame else None}")


if __name__ == "__main__":
    for probe in (p4_enrollment_under_hopping, p1_event_dedup_two_identity_detectors,
                  p2_dominant_ie_is_lifetime, p3_dual_band_environment, p5_channel_back_and_forth,
                  p6_restart_is_remembered_forever, p10_explanation_vs_classification,
                  p12_frame_counts_and_ssid_linking, parse_sanity):
        probe()
