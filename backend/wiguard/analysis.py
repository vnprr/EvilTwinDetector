"""Offline analysis: run the detection pipeline over a saved capture."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from scapy.utils import PcapReader

from wiguard.config import WiGuardConfig
from wiguard.detection import TrustedProfile
from wiguard.pipeline import DetectionPipeline, PipelineResult
from wiguard.runmeta import recorded_hop_plan


def analyze_pcap(
    pcap: Path | str,
    config: WiGuardConfig | None = None,
    *,
    trusted_profiles: Iterable[TrustedProfile] | None = None,
) -> PipelineResult:
    """Analyse ``pcap`` exactly as the live sensor would have seen it.

    Packets are streamed, so captures larger than memory work too. Trusted
    profiles default to the ones at the configured path. The channel plan is
    the one the capture was recorded with.
    """

    config = config or WiGuardConfig()
    plan = recorded_hop_plan(pcap)
    if trusted_profiles is None:
        pipeline = DetectionPipeline.from_config(config, hop_plan=plan)
    else:
        pipeline = DetectionPipeline(config, trusted_profiles, hop_plan=plan)
    with PcapReader(str(pcap)) as reader:
        for packet in reader:
            pipeline.process(packet)
    return pipeline.evaluate()
