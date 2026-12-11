"""Structured logging configuration for WiGuard commands.

A long-running passive sensor needs an audit trail: when capture started/stopped,
which channels failed to tune, whether the internal Wi-Fi stayed connected, how
many flushes ran, and any recoverable errors. Data output (JSON snapshots) stays
on stdout; diagnostics go through this logger to stderr and an optional file.
"""

from __future__ import annotations

import logging
from pathlib import Path

_LOGGER_NAME = "wiguard"
_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def configure_logging(level: str = "INFO", log_file: str | Path | None = None) -> logging.Logger:
    """Configure the ``wiguard`` logger hierarchy and return its root logger.

    Safe to call once per command. Module loggers obtained with
    ``logging.getLogger(__name__)`` propagate here because they live under the
    ``wiguard.*`` namespace.
    """

    logger = logging.getLogger(_LOGGER_NAME)
    logger.setLevel(_normalize_level(level))
    logger.handlers.clear()
    logger.propagate = False

    formatter = logging.Formatter(_FORMAT)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(str(path), encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def _normalize_level(level: str) -> int:
    resolved = logging.getLevelName(str(level).upper())
    return resolved if isinstance(resolved, int) else logging.INFO
