"""Long-running passive WiGuard sensor runtime."""

from __future__ import annotations

import argparse
import json
import logging
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wiguard.capture import CaptureConfig, WiGuardCaptureEngine
from wiguard.capture.models import DEFAULT_ALFA_INTERFACE, DEFAULT_INTERNAL_INTERFACE, default_channels
from wiguard.config import apply_config_defaults, channels_from_config, load_config
from wiguard.logging_setup import configure_logging
from wiguard.correlation import CorrelationEngine, events_from_alerts
from wiguard.detection import (
    APIdentityVerifier,
    DeauthStormDetector,
    DuplicateBSSIDDetector,
    EnvironmentAnomalyDetector,
    IdentityBaselineStore,
)
from wiguard.features import APFeatureStateManager, FeatureExtractor, ManagementFrameCounter
from wiguard.runtime.store import DEFAULT_STATE_PATH, RuntimeStore
from wiguard.state import APStateManager

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SensorRuntimeConfig:
    """Configuration for a passive sensor run."""

    capture: CaptureConfig
    state_path: Path = DEFAULT_STATE_PATH
    duration_seconds: float | None = None
    flush_interval_seconds: float = 5.0
    alert_cooldown_seconds: float = 300.0
    runtime_window_seconds: float = 300.0
    retention_days: float | None = None
    window_size: int = 300
    min_clock_samples: int = 50
    identity_baseline: Path | None = None
    identity_learn: bool = False
    identity_min_baseline_frames: int = 50
    identity_clock_skew_delta_ppm: float = 5.0
    identity_rssi_shift_db: float = 12.0
    duplicate_min_samples: int = 30
    duplicate_min_cluster_samples: int = 8
    duplicate_residual_gap_us: float = 10_000.0
    json_events: bool = False
    quiet: bool = False


class WiGuardSensor:
    """Run capture, detection, correlation, and persistence as one passive sensor."""

    def __init__(self, config: SensorRuntimeConfig) -> None:
        self.config = config
        self.ap_state = APStateManager(window_size=config.window_size)
        self.engine = WiGuardCaptureEngine(config.capture, state_manager=self.ap_state)
        self.feature_extractor = FeatureExtractor()
        self.feature_state = APFeatureStateManager(
            window_size=config.window_size,
            min_clock_samples=config.min_clock_samples,
        )
        self.management_counter = ManagementFrameCounter()
        self.deauth_detector = DeauthStormDetector()
        self.environment_detector = EnvironmentAnomalyDetector()
        self.correlation_engine = CorrelationEngine()
        self.duplicate_detector = DuplicateBSSIDDetector(
            window_size=config.window_size,
            min_samples=config.duplicate_min_samples,
            min_cluster_samples=config.duplicate_min_cluster_samples,
            residual_gap_threshold_us=config.duplicate_residual_gap_us,
            clock_skew_delta_ppm=config.identity_clock_skew_delta_ppm,
            rssi_delta_db=config.identity_rssi_shift_db,
        )
        self.identity_store = (
            IdentityBaselineStore(config.identity_baseline)
            if config.identity_baseline is not None
            else None
        )
        identity_baselines = self.identity_store.load() if self.identity_store is not None else ()
        self.identity_verifier = (
            APIdentityVerifier(
                min_baseline_frames=config.identity_min_baseline_frames,
                clock_skew_delta_ppm=config.identity_clock_skew_delta_ppm,
                rssi_shift_db=config.identity_rssi_shift_db,
                baselines=identity_baselines,
                auto_baseline=False,
            )
            if self.identity_store is not None
            else None
        )
        self.deauth_alerts = deque(maxlen=200)
        self.last_flush_monotonic = 0.0

    def run(self) -> dict[str, object]:
        with RuntimeStore(self.config.state_path) as store:
            self.last_flush_monotonic = time.monotonic()
            logger.info(
                "sensor starting: iface=%s state=%s duration=%s",
                self.config.capture.interface,
                self.config.state_path,
                self.config.duration_seconds,
            )

            def on_channel(channel: int, ok: bool, error: str | None) -> None:
                if ok:
                    logger.debug("channel %s: sensor listening", channel)
                else:
                    logger.warning("channel %s skipped: %s", channel, error)

            def on_packet(packet: Any) -> None:
                self._process_packet(packet)
                if self._flush_due():
                    self.flush(store)

            try:
                self.engine.run(
                    duration_seconds=self.config.duration_seconds,
                    on_channel=on_channel,
                    on_packet=on_packet,
                )
            except KeyboardInterrupt:
                logger.warning("interrupted; interface restore attempted")
            finally:
                self.flush(store)

            payload = self._final_payload(store)
            logger.info(
                "sensor stopped: %s APs, %s correlated alerts, state=%s",
                payload["ap_snapshots"],
                payload["correlated_alerts"],
                self.config.state_path,
            )
            return payload

    def flush(self, store: RuntimeStore) -> dict[str, object]:
        observed_at = time.time()
        feature_summaries = self.feature_state.summaries()
        for summary in feature_summaries:
            store.upsert_ap_snapshot(summary, observed_at=observed_at)

        duplicate_alerts = self.duplicate_detector.alerts()
        environment_alerts = self.environment_detector.analyze(feature_summaries)
        identity_alerts = self._identity_alerts(feature_summaries)
        ssid_by_bssid = {summary.bssid: summary.ssid for summary in feature_summaries}
        events = events_from_alerts(
            identity_alerts=identity_alerts + duplicate_alerts,
            deauth_alerts=self._recent_deauth_alerts(),
            environment_alerts=environment_alerts,
            ssid_by_bssid=ssid_by_bssid,
        )
        event_ids = [
            store.insert_detection_event(event, observed_at=observed_at)
            for event in events
        ]
        correlated_alerts = self.correlation_engine.correlate(events)
        records = [
            store.upsert_correlated_alert(
                alert,
                observed_at=observed_at,
                cooldown_seconds=self.config.alert_cooldown_seconds,
            )
            for alert in correlated_alerts
        ]
        if self.config.identity_learn and self.identity_store is not None:
            self.identity_store.save(self.identity_verifier.baselines())
        if self.config.retention_days:
            pruned = store.prune(retention_seconds=self.config.retention_days * 86400.0)
            if pruned["detection_events"] or pruned["timeline_events"]:
                logger.debug(
                    "pruned %s detection events, %s timeline events beyond retention",
                    pruned["detection_events"],
                    pruned["timeline_events"],
                )
        self.last_flush_monotonic = time.monotonic()
        payload = {
            "event": "sensor_flush",
            "observed_at": observed_at,
            "ap_snapshots": len(feature_summaries),
            "raw_detection_events": len(event_ids),
            "correlated_alerts": [record.to_dict() for record in records],
        }
        if self.config.json_events:
            print(json.dumps(payload, sort_keys=True), flush=True)
        return payload

    def _process_packet(self, packet: Any) -> None:
        vector = self.feature_extractor.extract(packet)
        if vector is not None:
            self.feature_state.update(vector)
            self.duplicate_detector.update(vector)
        stats = self.management_counter.update(packet)
        if stats is not None:
            alert = self.deauth_detector.update(stats)
            if alert.triggered:
                self.deauth_alerts.append((time.monotonic(), alert))

    def _identity_alerts(self, feature_summaries) -> list[object]:
        if self.identity_verifier is None:
            return []
        if self.config.identity_learn:
            for summary in feature_summaries:
                if summary.frames >= self.config.identity_min_baseline_frames:
                    self.identity_verifier.force_baseline(summary)
            return []
        return [
            alert
            for alert in (self.identity_verifier.update(summary) for summary in feature_summaries)
            if alert.triggered
        ]

    def _flush_due(self) -> bool:
        return (
            time.monotonic() - self.last_flush_monotonic
            >= self.config.flush_interval_seconds
        )

    def _recent_deauth_alerts(self) -> list[object]:
        now = time.monotonic()
        while (
            self.deauth_alerts
            and now - self.deauth_alerts[0][0] > self.config.runtime_window_seconds
        ):
            self.deauth_alerts.popleft()
        return [alert for _observed, alert in self.deauth_alerts]

    def _final_payload(self, store: RuntimeStore) -> dict[str, object]:
        return {
            "capture": self.engine.stats.to_dict(),
            "state_path": str(self.config.state_path),
            "ap_snapshots": len(store.ap_snapshots()),
            "raw_detection_events": len(store.detection_events()),
            "correlated_alerts": len(store.correlated_alerts()),
            "timeline_events": len(store.timeline_events()),
        }


def _preparse_config_path(argv: list[str] | None) -> Path | None:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", type=Path, default=None)
    args, _ = pre.parse_known_args(argv)
    return args.config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the long-running passive WiGuard sensor")
    parser.add_argument("--config", type=Path, default=None, help="path to config.yaml (defaults to ./config.yaml if present)")
    parser.add_argument("--log-level", default="INFO", help="logging level (DEBUG, INFO, WARNING, ERROR)")
    parser.add_argument("--log-file", type=Path, default=None, help="optional log file path")
    parser.add_argument("--retention-days", type=float, default=None, help="delete detection/timeline events older than N days each flush")
    parser.add_argument("--iface", default=DEFAULT_ALFA_INTERFACE, help="external Alfa capture interface")
    parser.add_argument("--internal-iface", default=DEFAULT_INTERNAL_INTERFACE, help="internal Wi-Fi interface that must stay connected")
    parser.add_argument("--duration", type=float, default=None, help="sensor duration in seconds; omit for continuous mode")
    parser.add_argument("--dwell", type=float, default=0.5, help="seconds to dwell on each channel")
    parser.add_argument("--channels", default=None, help="comma-separated channel list; default scans 2.4 GHz and 5 GHz")
    parser.add_argument("--state-path", type=Path, default=DEFAULT_STATE_PATH, help="SQLite runtime state path")
    parser.add_argument("--flush-interval", type=float, default=5.0, help="seconds between state flushes")
    parser.add_argument("--alert-cooldown", type=float, default=300.0, help="seconds to deduplicate repeated correlated alerts")
    parser.add_argument("--runtime-window", type=float, default=300.0, help="seconds of recent management-frame evidence to correlate")
    parser.add_argument("--window-size", type=int, default=300, help="rolling feature window size")
    parser.add_argument("--min-clock-samples", type=int, default=50, help="minimum TSF samples for clock-skew estimate")
    parser.add_argument("--identity-baseline", type=Path, default=None, help="trusted AP identity baseline JSON path")
    parser.add_argument("--identity-learn", action="store_true", help="learn or refresh trusted identity baselines during this run")
    parser.add_argument("--identity-min-baseline-frames", type=int, default=50, help="minimum frames required to learn an identity baseline")
    parser.add_argument("--identity-clock-skew-delta-ppm", type=float, default=5.0, help="clock-skew delta threshold for identity alerts")
    parser.add_argument("--identity-rssi-shift-db", type=float, default=12.0, help="RSSI shift threshold for identity alerts")
    parser.add_argument("--duplicate-min-samples", type=int, default=30, help="minimum same-BSSID TSF samples for duplicate detection")
    parser.add_argument("--duplicate-min-cluster-samples", type=int, default=8, help="minimum samples in each residual cluster")
    parser.add_argument("--duplicate-residual-gap-us", type=float, default=10_000.0, help="minimum TSF residual gap for duplicate-BSSID detection")
    parser.add_argument("--json-events", action="store_true", help="emit one JSON line per sensor flush")
    parser.add_argument("--quiet", action="store_true", help="suppress status output")
    file_config = load_config(_preparse_config_path(argv))
    apply_config_defaults(parser, file_config)
    args = parser.parse_args(argv)
    configure_logging(args.log_level, args.log_file)
    if args.identity_learn and args.identity_baseline is None:
        parser.error("--identity-learn requires --identity-baseline")
    if args.flush_interval <= 0:
        parser.error("--flush-interval must be positive")
    if args.runtime_window <= 0:
        parser.error("--runtime-window must be positive")

    if args.channels:
        channels = _parse_channels(args.channels)
    else:
        channels = channels_from_config(file_config) or default_channels()
    capture = CaptureConfig(
        interface=args.iface,
        internal_interface=args.internal_iface,
        channels=channels,
        dwell_seconds=args.dwell,
    )
    sensor = WiGuardSensor(
        SensorRuntimeConfig(
            capture=capture,
            state_path=args.state_path,
            duration_seconds=args.duration,
            flush_interval_seconds=args.flush_interval,
            alert_cooldown_seconds=args.alert_cooldown,
            runtime_window_seconds=args.runtime_window,
            retention_days=args.retention_days,
            window_size=args.window_size,
            min_clock_samples=args.min_clock_samples,
            identity_baseline=args.identity_baseline,
            identity_learn=args.identity_learn,
            identity_min_baseline_frames=args.identity_min_baseline_frames,
            identity_clock_skew_delta_ppm=args.identity_clock_skew_delta_ppm,
            identity_rssi_shift_db=args.identity_rssi_shift_db,
            duplicate_min_samples=args.duplicate_min_samples,
            duplicate_min_cluster_samples=args.duplicate_min_cluster_samples,
            duplicate_residual_gap_us=args.duplicate_residual_gap_us,
            json_events=args.json_events,
            quiet=args.quiet,
        )
    )
    payload = sensor.run()
    if args.json_events:
        print(json.dumps({"event": "sensor_stopped", **payload}, sort_keys=True))
    elif args.quiet:
        print(json.dumps(payload, indent=2))
    return 0


def _parse_channels(raw: str) -> tuple[int, ...]:
    channels = tuple(int(item.strip()) for item in raw.split(",") if item.strip())
    if not channels:
        raise argparse.ArgumentTypeError("at least one channel is required")
    return channels


if __name__ == "__main__":
    raise SystemExit(main())
