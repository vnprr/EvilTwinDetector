"""Shared helpers for the bug-hunt scripts (do not modify code root)."""
import sys
ROOT = "/tmp/claude-0/-home-jakub-Documents-Programowanie-EvilTwinDetector/ac96f1b3-9180-452a-a047-7e1b5dee45cf/scratchpad/src"
sys.path.insert(0, ROOT + "/src")
sys.path.insert(0, ROOT + "/tests")

from wiguard.config import WiGuardConfig  # noqa: E402
from wiguard.pipeline import DetectionPipeline  # noqa: E402
from wiguard.features import BeaconFrame, DisruptionFrame, InformationElement, build_ie_fingerprint  # noqa: E402
from wiguard.detection import enroll  # noqa: E402

START = 1_767_225_600.0
TU = 1024e-6

def bf(t, bssid, ssid, *, tsf0=5_000_000_000, skew=0.0, ch=6, rssi=-50, seq=0, fp=None,
       kind="beacon", interval=100, tsf=None):
    if tsf is None:
        tsf = int(tsf0 + (t - START) * 1e6 * (1 + skew / 1e6))
    return BeaconFrame(timestamp=t, kind=kind, bssid=bssid, ssid=ssid, channel=ch, rssi_dbm=rssi,
                       ap_tsf_us=tsf, sequence_number=seq % 4096, beacon_interval_tu=interval,
                       ie=fp or ie24())

def elts(*pairs):
    return tuple(InformationElement(i, bytes(b)) for i, b in pairs)

RSN = bytes.fromhex("0100000fac040100000fac040100000fac020c00")
VEND = bytes.fromhex("0050f2020101000003a4000027a4000042435e0062322f00")  # WMM
def ie24():
    return build_ie_fingerprint(elts((0, b"Home"), (1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24"),
        (3, b"\x06"), (42, b"\x00"), (48, RSN), (50, b"\x30\x48\x60\x6c"), (45, b"\xef\x19" + bytes(24)),
        (61, b"\x06" + bytes(21)), (127, b"\x04\x00\x08"), (221, VEND)))
def ie5():
    return build_ie_fingerprint(elts((0, b"Home"), (1, b"\x8c\x12\x98\x24\xb0\x48\x60\x6c"),
        (48, RSN), (45, b"\xef\x09" + bytes(24)), (61, b"\x24" + bytes(21)), (127, b"\x04\x00\x08\x00\x00\x00\x00\x40"),
        (191, b"\xb2\x01\x80\x33" + bytes(8)), (192, b"\x01\x2a\x00\x00\x00"), (221, VEND)))

def pipeline(profiles=(), **over):
    cfg = WiGuardConfig()
    if over:
        cfg = cfg.with_overrides(over)
    return DetectionPipeline(cfg, profiles)

def show(result, label=""):
    print(f"--- {label}")
    for e in result.events:
        print(f"  event {e.module.value:22s} {e.bssid} ssid={e.ssid!r} signals={list(e.signal_names)}")
    for a in result.alerts:
        print(f"  ALERT {a.bssid} ssid={a.ssid!r} score={a.score} class={a.classification.value} modules={[m.value for m in a.modules]}")
    if not result.alerts:
        print("  (no alerts)")
