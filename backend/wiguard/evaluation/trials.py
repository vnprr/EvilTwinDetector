"""Evaluation of recorded lab trials against their ground truth.

Every trial is a folder with a capture and a ``ground_truth.json``::

    {"trial_id": "A1-01", "scenario": "A1", "pcap": "capture.pcap",
     "legit_bssid": "...", "rogue_bssid": "...",
     "attack_start": 1765400000.0, "attack_end": 1765400120.0}

Benign trials (scenarios ``N*``) have no rogue BSSID and no attack times.

Each capture is replayed on the live sensor's schedule (one evaluation every
``flush_interval_seconds`` of capture time), so the results are what the
sensor would have reported live. Two methods are compared on the same frames:

* ``wiguard`` - the full detector; an AP is *detected* when its verdict is
  ``suspicious`` or ``evil_twin``;
* ``b0`` - the baseline: an alarm when an enrolled SSID is advertised by a
  BSSID that is not in the trusted profiles.

Counting rules (thesis, chapter 5):

* detection: the first detection of ``rogue_bssid`` inside the attack window;
* TTD: detection time minus the first frame of ``rogue_bssid`` in the attack
  window; when the rogue copies the legitimate BSSID, minus ``attack_start``;
* false positive: a detection of any AP outside the attack window, of an AP
  other than the rogue one, or of ``legit_bssid`` in scenarios A1 and A4.
  Repeated detections of the same AP in one trial count as one event;
* FP/h: out-of-window false positives per hour of attack-free capture;
* FN cause: whether the capture contains any frame of ``rogue_bssid`` in the
  attack window at all;
* confusion matrix on trials: an attack trial is TP when detected and FN
  otherwise; a benign trial is FP when it has any false positive and TN
  otherwise. Recall and precision are empty when their denominator is zero.
"""

from __future__ import annotations

import csv
import statistics
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict
from scapy.utils import PcapReader

from wiguard.config import WiGuardConfig
from wiguard.correlation import Classification, Role
from wiguard.detection import TrustedProfile
from wiguard.features import BeaconFrame
from wiguard.pipeline import DetectionPipeline
from wiguard.runmeta import recorded_hop_plan

METHODS = ("wiguard", "b0")
LEGIT_IS_FP_SCENARIOS = ("A1", "A4")


class Trial(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    trial_id: str
    scenario: str
    pcap: str
    legit_bssid: str | None = None
    rogue_bssid: str | None = None
    attack_start: float | None = None
    attack_end: float | None = None

    @property
    def is_attack(self) -> bool:
        return self.rogue_bssid is not None


@dataclass(frozen=True)
class Detection:
    method: str
    bssid: str
    at: float


@dataclass(frozen=True)
class Replay:
    """What one pass over a capture produced, for both methods."""

    detections: list[Detection]
    rogue_first_frame: float | None  # first frame of rogue_bssid inside the attack window
    start: float
    end: float


@dataclass(frozen=True)
class TrialResult:
    trial_id: str
    scenario: str
    method: str
    detected: bool
    ttd_seconds: float | None
    false_positives: int
    false_positive_bssids: str
    quiet_false_positives: int  # outside the attack window
    quiet_hours: float
    fn_cause: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def load_trials(directory: Path) -> list[tuple[Path, Trial]]:
    """Every ``ground_truth.json`` below ``directory``, with the pcap path resolved."""
    trials = []
    for path in sorted(directory.rglob("ground_truth.json")):
        trial = Trial.model_validate_json(path.read_bytes())
        trials.append((path.parent / trial.pcap, trial))
    if not trials:
        raise FileNotFoundError(f"no ground_truth.json found below {directory}")
    return trials


def replay_trial(
    pcap: Path, trial: Trial, config: WiGuardConfig, profiles: Iterable[TrustedProfile]
) -> Replay:
    profiles = list(profiles)
    trusted_ssids = {profile.ssid for profile in profiles}
    trusted_bssids = {profile.bssid for profile in profiles}
    pipeline = DetectionPipeline(config, profiles, hop_plan=recorded_hop_plan(pcap))
    runtime = config.runtime
    detections: list[Detection] = []
    alerting: dict[str, set[str]] = {method: set() for method in METHODS}
    rogue_first_frame: float | None = None
    start: float | None = None

    def evaluate(at: float) -> None:
        result = pipeline.evaluate(now=at, evidence_window=runtime.evidence_window_seconds)
        now_alerting = {
            "wiguard": {
                alert.bssid
                for alert in result.alerts
                if alert.classification is not Classification.INFO and alert.role is Role.SUSPECT
            },
            "b0": {
                ap.bssid
                for ap in result.access_points
                if ap.ssid in trusted_ssids and ap.bssid not in trusted_bssids
            },
        }
        for method in METHODS:
            # A detection is the moment an AP starts alerting; staying alerted is the same event.
            for bssid in sorted(now_alerting[method] - alerting[method]):
                detections.append(Detection(method, bssid, at))
            alerting[method] = now_alerting[method]

    next_evaluation: float | None = None
    with PcapReader(str(pcap)) as reader:
        for packet in reader:
            frame = pipeline.process(packet)
            now = pipeline.last_timestamp
            if start is None and now > 0:
                start = now
            if (
                rogue_first_frame is None
                and isinstance(frame, BeaconFrame)
                and frame.bssid == trial.rogue_bssid
                and _in_window(frame.timestamp, trial, end=float("inf"))
            ):
                rogue_first_frame = frame.timestamp
            if next_evaluation is None:
                next_evaluation = now + runtime.flush_interval_seconds
            elif now >= next_evaluation:
                evaluate(now)
                next_evaluation = now + runtime.flush_interval_seconds
    evaluate(pipeline.last_timestamp)
    return Replay(detections, rogue_first_frame, start or 0.0, pipeline.last_timestamp)


def score_trial(trial: Trial, replay: Replay, method: str) -> TrialResult:
    end = replay.end if trial.attack_end is None else trial.attack_end
    detected_at: float | None = None
    false_positive_bssids: set[str] = set()
    out_of_window_fp: set[str] = set()
    for detection in replay.detections:
        if detection.method != method:
            continue
        in_window = trial.is_attack and _in_window(detection.at, trial, end=end)
        if in_window and detection.bssid == trial.rogue_bssid:
            if detected_at is None:
                detected_at = detection.at
            continue
        if (
            in_window
            and detection.bssid == trial.legit_bssid
            and trial.scenario not in LEGIT_IS_FP_SCENARIOS
        ):
            continue  # the victim of an attack, not counted by the thesis rules
        false_positive_bssids.add(detection.bssid)
        if not in_window:
            out_of_window_fp.add(detection.bssid)

    ttd = None
    if detected_at is not None:
        cloned = trial.rogue_bssid == trial.legit_bssid
        reference = trial.attack_start if cloned else replay.rogue_first_frame
        if reference is not None:
            ttd = round(detected_at - reference, 1)

    fn_cause = ""
    if trial.is_attack and detected_at is None:
        fn_cause = (
            "no frames of rogue_bssid in the attack window"
            if replay.rogue_first_frame is None
            else "frames present, no alert"
        )

    return TrialResult(
        trial_id=trial.trial_id,
        scenario=trial.scenario,
        method=method,
        detected=detected_at is not None,
        ttd_seconds=ttd,
        false_positives=len(false_positive_bssids),
        false_positive_bssids=" ".join(sorted(false_positive_bssids)),
        quiet_false_positives=len(out_of_window_fp),
        quiet_hours=round(_quiet_seconds(trial, replay, end) / 3600, 4),
        fn_cause=fn_cause,
    )


def summarize(results: Iterable[TrialResult]) -> list[dict[str, object]]:
    """One row per scenario and method: detection rate, TTD, false positives."""
    groups: defaultdict[tuple[str, str], list[TrialResult]] = defaultdict(list)
    for result in results:
        groups[(result.scenario, result.method)].append(result)
    rows = []
    for (scenario, method), group in sorted(groups.items()):
        ttds = [r.ttd_seconds for r in group if r.ttd_seconds is not None]
        quiet = sum(r.quiet_hours for r in group)
        quiet_fps = sum(r.quiet_false_positives for r in group)
        rows.append(
            {
                "scenario": scenario,
                "method": method,
                "trials": len(group),
                "detected": sum(r.detected for r in group) if scenario.startswith("A") else None,
                "ttd_min_s": min(ttds) if ttds else None,
                "ttd_median_s": round(statistics.median(ttds), 1) if ttds else None,
                "ttd_max_s": max(ttds) if ttds else None,
                "false_positives": sum(r.false_positives for r in group),
                "quiet_hours": round(quiet, 3),
                "fp_per_hour": round(quiet_fps / quiet, 2) if quiet > 0 else None,
            }
        )
    return rows


def confusion(results: Iterable[TrialResult]) -> list[dict[str, object]]:
    """Trial-level confusion matrix and recall/precision, one row per method."""
    counts: defaultdict[str, dict[str, int]] = defaultdict(
        lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    )
    for result in results:
        row = counts[result.method]
        if result.scenario.startswith("A"):
            row["tp" if result.detected else "fn"] += 1
        else:
            row["fp" if result.false_positives else "tn"] += 1
    return [
        {
            "method": method,
            **row,
            "recall": _ratio(row["tp"], row["tp"] + row["fn"]),
            "precision": _ratio(row["tp"], row["tp"] + row["fp"]),
        }
        for method, row in sorted(counts.items())
    ]


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 3) if denominator else None


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _in_window(at: float, trial: Trial, *, end: float) -> bool:
    start = trial.attack_start if trial.attack_start is not None else float("-inf")
    return start <= at <= end


def _quiet_seconds(trial: Trial, replay: Replay, end: float) -> float:
    total = max(0.0, replay.end - replay.start)
    if not trial.is_attack or trial.attack_start is None:
        return total
    attack = max(0.0, min(end, replay.end) - max(trial.attack_start, replay.start))
    return total - attack
