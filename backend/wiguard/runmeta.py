"""Metadata written next to every saved capture and evaluation result.

A number in the thesis must be traceable to the exact code, configuration,
trusted profiles and hardware that produced it. ``describe_run`` collects
those facts; ``write_run_metadata`` stores them as ``<file>.meta.json``.
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import time
from pathlib import Path
from typing import Any

from wiguard.config import WiGuardConfig
from wiguard.features import HopPlan

REPO = Path(__file__).resolve().parents[2]


def describe_run(config: WiGuardConfig, **extra: Any) -> dict[str, Any]:
    interface = config.capture.interface
    profiles = Path(config.detection.identity.trusted_profiles_path)
    return {
        "created_at": time.time(),
        "git_commit": _git("rev-parse", "HEAD"),
        "git_dirty": bool(_git("status", "--porcelain")),
        "config_file": config.source_path,
        "config_sha256": _sha256(Path(config.source_path)) if config.source_path else None,
        "config": config.model_dump(mode="json"),
        "profiles_file": str(profiles),
        "profiles_sha256": _sha256(profiles),
        "kernel": platform.release(),
        "interface": interface,
        "driver": _driver(interface),
        "channels": list(config.capture.channels),
        "python": platform.python_version(),
        **extra,
    }


def metadata_path(path: Path) -> Path:
    return path.with_name(path.name + ".meta.json")


def recorded_hop_plan(pcap: Path | str) -> HopPlan:
    """The channel plan a saved capture was recorded with, from its ``.meta.json``.

    Without metadata (synthetic scenarios, captures from other tools) the
    capture is treated as recorded on one channel without hopping, which can
    only make deauthentication rates look lower, never higher.
    """
    meta = metadata_path(Path(pcap))
    if not meta.is_file():
        return HopPlan()
    capture = json.loads(meta.read_text(encoding="utf-8"))["config"]["capture"]
    return HopPlan(
        channels=len(capture["channels"]),
        slot_seconds=capture["dwell_seconds"] + capture["channel_settle_seconds"],
    )


def write_run_metadata(path: Path, config: WiGuardConfig, **extra: Any) -> Path:
    target = metadata_path(path)
    target.write_text(json.dumps(describe_run(config, **extra), indent=2) + "\n", encoding="utf-8")
    return target


def _git(*args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(REPO), *args], capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip()


def _sha256(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def _driver(interface: str) -> str | None:
    link = Path("/sys/class/net") / interface / "device" / "driver"
    return link.resolve().name if link.exists() else None
