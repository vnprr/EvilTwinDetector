"""Load WiGuard configuration from ``config.yaml`` with CLI override support.

Precedence (lowest to highest):

1. Hard-coded argparse defaults in each command.
2. Values from ``config.yaml`` (or a path passed with ``--config``).
3. Flags the user passes explicitly on the command line.

This keeps ``config.yaml`` authoritative for deployment-wide tuning while letting
operators override any single value per run. Without this module ``config.yaml``
would be decorative, which is misleading for a product.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
from typing import Any

try:  # PyYAML is a declared dependency; degrade gracefully if missing.
    import yaml
except ModuleNotFoundError:  # pragma: no cover - exercised only without PyYAML
    yaml = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = Path("config.yaml")

# Map argparse ``dest`` names to dotted paths inside config.yaml. The map is a
# superset across commands; each command only applies the keys it actually
# defines. ``identity_baseline`` is intentionally excluded so identity
# verification stays an explicit, opt-in choice rather than being silently
# enabled by a path present in the config file.
CONFIG_KEY_MAP: dict[str, str] = {
    "iface": "capture.interface",
    "internal_iface": "capture.internal_interface",
    "dwell": "capture.dwell_seconds",
    "monitor_settle": "capture.monitor_settle_seconds",
    "channel_settle": "capture.channel_settle_seconds",
    "min_clock_samples": "features.clock_skew_min_samples",
    "window_size": "state.rolling_window_size",
    "state_path": "runtime.state_path",
    "flush_interval": "runtime.flush_interval_seconds",
    "alert_cooldown": "runtime.alert_cooldown_seconds",
    "runtime_window": "runtime.window_seconds",
    "retention_days": "runtime.retention_days",
    "identity_min_baseline_frames": "detection.identity.min_baseline_frames",
    "identity_clock_skew_delta_ppm": "detection.identity.clock_skew_delta_ppm",
    "identity_rssi_shift_db": "detection.identity.rssi_shift_db",
    "duplicate_min_samples": "detection.identity.duplicate_bssid.min_samples",
    "duplicate_min_cluster_samples": "detection.identity.duplicate_bssid.min_cluster_samples",
    "duplicate_residual_gap_us": "detection.identity.duplicate_bssid.residual_gap_threshold_us",
    "host": "api.host",
    "port": "api.port",
    "evaluation_report": "api.evaluation_report_path",
    "log_level": "logging.level",
    "log_file": "logging.file",
}


def load_config(path: Path | str | None = None) -> dict[str, Any]:
    """Return the parsed config mapping, or ``{}`` when no usable file exists."""

    cfg_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    if not cfg_path.exists():
        if path is not None:
            logger.warning("config file %s not found; using defaults", cfg_path)
        return {}
    if yaml is None:  # pragma: no cover - exercised only without PyYAML
        logger.warning("PyYAML is not installed; ignoring %s", cfg_path)
        return {}
    with cfg_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{cfg_path}: top-level configuration must be a mapping")
    logger.debug("loaded configuration from %s", cfg_path)
    return data


def get(config: dict[str, Any], dotted_key: str, default: Any = None) -> Any:
    """Read a value by dotted path (e.g. ``detection.identity.rssi_shift_db``)."""

    node: Any = config
    for part in dotted_key.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def channels_from_config(config: dict[str, Any]) -> tuple[int, ...] | None:
    """Build a channel tuple from ``capture.channels_2ghz`` + ``channels_5ghz``."""

    capture = config.get("capture", {}) if isinstance(config, dict) else {}
    channels: list[int] = []
    for key in ("channels_2ghz", "channels_5ghz"):
        value = capture.get(key)
        if isinstance(value, list):
            channels.extend(int(item) for item in value)
    return tuple(channels) or None


def apply_config_defaults(
    parser: argparse.ArgumentParser, config: dict[str, Any]
) -> None:
    """Override a parser's defaults with config values for keys it defines.

    Call this after all arguments are added but before ``parse_args`` so that
    explicit command-line flags still take precedence.
    """

    valid_dests = {action.dest for action in parser._actions}
    overrides: dict[str, Any] = {}
    for dest, dotted_key in CONFIG_KEY_MAP.items():
        if dest not in valid_dests:
            continue
        value = get(config, dotted_key)
        if value is not None:
            overrides[dest] = value
    if overrides:
        parser.set_defaults(**overrides)
