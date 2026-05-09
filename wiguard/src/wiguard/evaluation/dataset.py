"""Dataset-level evaluation for product calibration and validation."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import median

from wiguard.analysis import PcapAnalysisConfig, analyze_pcap

from .fixtures import EXPECTED_CLASSIFICATIONS
from .runner import _observed_classification, _observed_modules, _observed_signals, _raw_alert_count


PROFILE_CONFIGS: dict[str, PcapAnalysisConfig] = {
    "conservative": PcapAnalysisConfig(
        min_clock_samples=50,
        identity_min_baseline_frames=50,
        identity_clock_skew_delta_ppm=7.5,
        identity_rssi_shift_db=15.0,
        duplicate_min_samples=40,
        duplicate_min_cluster_samples=10,
        duplicate_residual_gap_us=15_000.0,
    ),
    "balanced": PcapAnalysisConfig(),
    "sensitive": PcapAnalysisConfig(
        min_clock_samples=5,
        identity_min_baseline_frames=20,
        identity_clock_skew_delta_ppm=3.0,
        identity_rssi_shift_db=8.0,
        duplicate_min_samples=20,
        duplicate_min_cluster_samples=6,
        duplicate_residual_gap_us=7_000.0,
    ),
}


@dataclass(frozen=True)
class DatasetCapture:
    name: str
    pcap: Path
    expected_classification: str
    scenario_type: str
    environment: str
    attack_present: bool
    duration_seconds: float | None
    channels: tuple[int, ...]
    expected_modules: tuple[str, ...]
    expected_signals: tuple[str, ...]
    attack_start_seconds: float | None
    source: str
    limitations: str
    notes: str

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["pcap"] = str(self.pcap)
        payload["channels"] = list(self.channels)
        payload["expected_modules"] = list(self.expected_modules)
        payload["expected_signals"] = list(self.expected_signals)
        return payload


@dataclass(frozen=True)
class DatasetManifest:
    schema_version: int
    path: Path
    name: str
    description: str
    captures: tuple[DatasetCapture, ...]


@dataclass(frozen=True)
class CaptureEvaluation:
    name: str
    pcap: str
    scenario_type: str
    environment: str
    attack_present: bool
    duration_seconds: float | None
    channels: tuple[int, ...]
    expected_classification: str
    observed_classification: str
    passed: bool
    false_positive: bool
    evil_twin_false_positive: bool
    missed_evil_twin: bool
    expected_modules: tuple[str, ...]
    observed_modules: tuple[str, ...]
    missing_modules: tuple[str, ...]
    expected_signals: tuple[str, ...]
    observed_signals: tuple[str, ...]
    missing_signals: tuple[str, ...]
    packets: int
    access_points: int
    raw_alerts: int
    correlated_alerts: int
    first_alert_latency_seconds: float | None
    latency_note: str
    source: str
    limitations: str

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        for key in (
            "channels",
            "expected_modules",
            "observed_modules",
            "missing_modules",
            "expected_signals",
            "observed_signals",
            "missing_signals",
        ):
            payload[key] = list(payload[key])
        return payload


def load_dataset_manifest(path: Path | str) -> DatasetManifest:
    manifest_path = Path(path)
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    context = str(manifest_path)
    schema_version = _required_int(payload, "schema_version", context=context)
    if schema_version != 1:
        raise ValueError(f"{manifest_path}: unsupported schema_version {schema_version}")
    raw_captures = payload.get("captures")
    if not isinstance(raw_captures, list) or not raw_captures:
        raise ValueError(f"{manifest_path}: captures must be a non-empty list")
    captures = tuple(
        _parse_capture(item, manifest_path=manifest_path, index=index)
        for index, item in enumerate(raw_captures)
    )
    return DatasetManifest(
        schema_version=schema_version,
        path=manifest_path,
        name=_required_str(payload, "name", context=context),
        description=str(payload.get("description", "")),
        captures=captures,
    )


def evaluate_dataset(
    manifest_path: Path | str,
    *,
    profile: str = "conservative",
    analysis_config: PcapAnalysisConfig | None = None,
) -> dict[str, object]:
    manifest = load_dataset_manifest(manifest_path)
    config = analysis_config or _profile_config(profile)
    results = [
        _evaluate_capture(capture, analysis_config=config)
        for capture in manifest.captures
    ]
    summary = _summary(results)
    return {
        "manifest": str(manifest.path),
        "schema_version": manifest.schema_version,
        "dataset": {
            "name": manifest.name,
            "description": manifest.description,
        },
        "profile": profile,
        "captures": len(results),
        "success": all(result.passed for result in results),
        "summary": summary,
        "calibration": _calibration(results, config=config, profile=profile),
        "results": [result.to_dict() for result in results],
    }


def _evaluate_capture(
    capture: DatasetCapture,
    *,
    analysis_config: PcapAnalysisConfig,
) -> CaptureEvaluation:
    if not capture.pcap.exists():
        raise FileNotFoundError(f"{capture.name}: pcap does not exist: {capture.pcap}")
    payload = analyze_pcap(capture.pcap, config=analysis_config)
    observed_modules = _observed_modules(payload)
    observed_signals = _observed_signals(payload)
    observed_classification = _observed_classification(payload)
    missing_modules = tuple(
        module for module in capture.expected_modules if module not in observed_modules
    )
    missing_signals = tuple(
        signal for signal in capture.expected_signals if signal not in observed_signals
    )
    passed = (
        observed_classification == capture.expected_classification
        and not missing_modules
        and not missing_signals
    )
    false_positive = (
        capture.expected_classification == "clean"
        and observed_classification != "clean"
    )
    evil_twin_false_positive = (
        capture.expected_classification == "clean"
        and observed_classification == "evil_twin"
    )
    missed_evil_twin = (
        capture.expected_classification == "evil_twin"
        and observed_classification != "evil_twin"
    )
    return CaptureEvaluation(
        name=capture.name,
        pcap=str(capture.pcap),
        scenario_type=capture.scenario_type,
        environment=capture.environment,
        attack_present=capture.attack_present,
        duration_seconds=capture.duration_seconds,
        channels=capture.channels,
        expected_classification=capture.expected_classification,
        observed_classification=observed_classification,
        passed=passed,
        false_positive=false_positive,
        evil_twin_false_positive=evil_twin_false_positive,
        missed_evil_twin=missed_evil_twin,
        expected_modules=capture.expected_modules,
        observed_modules=observed_modules,
        missing_modules=missing_modules,
        expected_signals=capture.expected_signals,
        observed_signals=observed_signals,
        missing_signals=missing_signals,
        packets=int(payload.get("packets", 0) or 0),
        access_points=len(_list(payload.get("access_points"))),
        raw_alerts=_raw_alert_count(payload),
        correlated_alerts=len(_list(payload.get("correlated_alerts"))),
        first_alert_latency_seconds=None,
        latency_note=_latency_note(capture, payload),
        source=capture.source,
        limitations=capture.limitations,
    )


def _summary(results: list[CaptureEvaluation]) -> dict[str, object]:
    expected_counts = Counter(result.expected_classification for result in results)
    observed_counts = Counter(result.observed_classification for result in results)
    confusion = {
        expected: {
            observed: sum(
                1
                for result in results
                if result.expected_classification == expected
                and result.observed_classification == observed
            )
            for observed in sorted(EXPECTED_CLASSIFICATIONS)
        }
        for expected in sorted(EXPECTED_CLASSIFICATIONS)
    }
    clean_total = expected_counts["clean"]
    clean_false_positive = sum(1 for result in results if result.false_positive)
    evil_total = expected_counts["evil_twin"]
    evil_detected = sum(
        1
        for result in results
        if result.expected_classification == "evil_twin"
        and result.observed_classification == "evil_twin"
    )
    module_counts = Counter(module for result in results for module in result.observed_modules)
    signal_counts = Counter(signal for result in results for signal in result.observed_signals)
    return {
        "expected_counts": dict(sorted(expected_counts.items())),
        "observed_counts": dict(sorted(observed_counts.items())),
        "confusion_matrix": confusion,
        "clean": {
            "captures": clean_total,
            "false_positive_captures": clean_false_positive,
            "evil_twin_false_positive_captures": sum(
                1 for result in results if result.evil_twin_false_positive
            ),
            "false_positive_rate": _rate(clean_false_positive, clean_total),
        },
        "evil_twin": {
            "captures": evil_total,
            "detected": evil_detected,
            "missed": sum(1 for result in results if result.missed_evil_twin),
            "detection_rate": _rate(evil_detected, evil_total),
        },
        "module_counts": dict(sorted(module_counts.items())),
        "signal_counts": dict(sorted(signal_counts.items())),
        "top_noisy_modules": _top_counts(module_counts),
        "top_noisy_signals": _top_counts(signal_counts),
        "false_positive_candidates": [
            result.to_dict()
            for result in results
            if result.false_positive
        ],
    }


def _calibration(
    results: list[CaptureEvaluation],
    *,
    config: PcapAnalysisConfig,
    profile: str,
) -> dict[str, object]:
    signal_counts = Counter(signal for result in results for signal in result.observed_signals)
    clock_estimates = []
    aps_without_clock = 0
    for result in results:
        payload = analyze_pcap(result.pcap, config=config)
        for ap in _list(payload.get("access_points")):
            clock = _dict(ap).get("clock_estimate")
            if isinstance(clock, dict):
                clock_estimates.append(clock)
            else:
                aps_without_clock += 1
    residuals = [
        float(clock["residual_stddev_us"])
        for clock in clock_estimates
        if clock.get("residual_stddev_us") is not None
    ]
    r_squared_values = [
        float(clock["r_squared"])
        for clock in clock_estimates
        if clock.get("r_squared") is not None
    ]
    return {
        "profile": profile,
        "thresholds": _config_thresholds(config),
        "threshold_signal_counts": _threshold_signal_counts(signal_counts),
        "clock_quality": {
            "aps_with_clock_estimate": len(clock_estimates),
            "aps_without_clock_estimate": aps_without_clock,
            "min_clock_samples": config.min_clock_samples,
            "median_residual_stddev_us": round(median(residuals), 3) if residuals else None,
            "max_residual_stddev_us": round(max(residuals), 3) if residuals else None,
            "low_r_squared_count": sum(1 for value in r_squared_values if value < 0.999),
        },
        "recommended_profiles": {
            name: _config_thresholds(profile_config)
            for name, profile_config in PROFILE_CONFIGS.items()
        },
    }


def _parse_capture(
    payload: object,
    *,
    manifest_path: Path,
    index: int,
) -> DatasetCapture:
    context = f"{manifest_path}: captures[{index}]"
    if not isinstance(payload, dict):
        raise ValueError(f"{context}: capture must be an object")
    expected_classification = _required_str(payload, "expected_classification", context=context)
    if expected_classification not in EXPECTED_CLASSIFICATIONS:
        raise ValueError(
            f"{context}: expected_classification must be one of "
            f"{sorted(EXPECTED_CLASSIFICATIONS)}"
        )
    pcap_raw = _required_str(payload, "pcap", context=context)
    return DatasetCapture(
        name=_required_str(payload, "name", context=context),
        pcap=(manifest_path.parent / pcap_raw).resolve(),
        expected_classification=expected_classification,
        scenario_type=_required_str(payload, "scenario_type", context=context),
        environment=_required_str(payload, "environment", context=context),
        attack_present=_required_bool(payload, "attack_present", context=context),
        duration_seconds=_optional_float(payload.get("duration_seconds")),
        channels=_optional_int_tuple(payload, "channels", context=context),
        expected_modules=_optional_str_tuple(payload, "expected_modules", context=context),
        expected_signals=_optional_str_tuple(payload, "expected_signals", context=context),
        attack_start_seconds=_optional_float(payload.get("attack_start_seconds")),
        source=str(payload.get("source", "")),
        limitations=str(payload.get("limitations", "")),
        notes=str(payload.get("notes", "")),
    )


def _latency_note(capture: DatasetCapture, payload: dict[str, object]) -> str:
    if not capture.attack_present:
        return "not_applicable_clean_capture"
    if not _list(payload.get("correlated_alerts")) and _raw_alert_count(payload) == 0:
        return "no_alert_observed"
    return "offline_v1_reports_detection_presence; precise latency requires timestamped detector events"


def _config_thresholds(config: PcapAnalysisConfig) -> dict[str, object]:
    return {
        "min_clock_samples": config.min_clock_samples,
        "identity_min_baseline_frames": config.identity_min_baseline_frames,
        "identity_clock_skew_delta_ppm": config.identity_clock_skew_delta_ppm,
        "identity_rssi_shift_db": config.identity_rssi_shift_db,
        "duplicate_min_samples": config.duplicate_min_samples,
        "duplicate_min_cluster_samples": config.duplicate_min_cluster_samples,
        "duplicate_residual_gap_us": config.duplicate_residual_gap_us,
    }


def _threshold_signal_counts(signal_counts: Counter[str]) -> dict[str, int]:
    mapping = {
        "clock_skew_changed": "identity_clock_skew_delta_ppm",
        "rssi_shifted": "identity_rssi_shift_db",
        "duplicate_bssid_residual_clusters": "duplicate_residual_gap_us",
        "duplicate_bssid_clock_profile_split": "duplicate_clock_profile_split",
        "duplicate_bssid_rssi_split": "duplicate_rssi_delta_db",
        "management_frame_rate_high": "deauth_rate_threshold",
        "broadcast_flood": "broadcast_rate_threshold",
        "targeted_unicast_burst": "unicast_rate_threshold",
        "same_ssid_ie_fingerprint_outlier": "environment_same_ssid_ie_fingerprint",
        "same_ssid_vendor_oui_outlier": "environment_vendor_oui_distance",
        "same_ssid_ie_shape_outlier": "environment_ie_shape_distance",
        "same_ssid_beacon_interval_outlier": "environment_beacon_interval_delta_tu",
    }
    output: Counter[str] = Counter()
    for signal, count in signal_counts.items():
        output[mapping.get(signal, f"signal:{signal}")] += count
    return dict(sorted(output.items()))


def _profile_config(profile: str) -> PcapAnalysisConfig:
    try:
        return PROFILE_CONFIGS[profile]
    except KeyError as exc:
        raise ValueError(f"unknown evaluation profile: {profile}") from exc


def _top_counts(counter: Counter[str], *, limit: int = 5) -> list[dict[str, object]]:
    return [
        {"name": name, "count": count}
        for name, count in counter.most_common(limit)
    ]


def _required_str(payload: dict[str, object], key: str, *, context: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{context}: missing required string field {key!r}")
    return value


def _required_int(payload: dict[str, object], key: str, *, context: str) -> int:
    value = payload.get(key)
    if not isinstance(value, int):
        raise ValueError(f"{context}: missing required integer field {key!r}")
    return value


def _required_bool(payload: dict[str, object], key: str, *, context: str) -> bool:
    value = payload.get(key)
    if not isinstance(value, bool):
        raise ValueError(f"{context}: missing required boolean field {key!r}")
    return value


def _optional_str_tuple(
    payload: dict[str, object],
    key: str,
    *,
    context: str,
) -> tuple[str, ...]:
    value = payload.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{context}: {key!r} must be a list of strings")
    return tuple(value)


def _optional_int_tuple(
    payload: dict[str, object],
    key: str,
    *,
    context: str,
) -> tuple[int, ...]:
    value = payload.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, int) for item in value):
        raise ValueError(f"{context}: {key!r} must be a list of integers")
    return tuple(value)


def _optional_float(value: object) -> float | None:
    return None if value is None else float(value)


def _rate(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 4)


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate WiGuard real/local datasets")
    parser.add_argument("manifest", type=Path, help="dataset manifest JSON")
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILE_CONFIGS),
        default="conservative",
        help="calibration profile used for offline detector thresholds",
    )
    parser.add_argument("--output", type=Path, help="optional report output path")
    args = parser.parse_args(argv)
    payload = evaluate_dataset(args.manifest, profile=args.profile)
    raw = json.dumps(payload, indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(raw + "\n", encoding="utf-8")
    print(raw)
    return 0 if payload["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
