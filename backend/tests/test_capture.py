"""The capture loop, with the adapter and ``sniff`` replaced by stand-ins (no radio needed)."""

from __future__ import annotations

from typing import Any

import pytest
from scapy.utils import rdpcap

from builders import FIXTURES
from wiguard.analysis import analyze_pcap
from wiguard.capture import AdapterError, ChannelHoppingCapture, engine
from wiguard.config import CaptureSettings, WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.runtime import Sensor, StateReader


class FakeSocket:
    def close(self) -> None:
        pass


class FakeAdapter:
    monitor = True  # what in_monitor_mode() reports; tests change it

    def __init__(self, interface: str, internal_interface: str) -> None:
        self.calls: list[str] = []

    def preflight(self, *, require_internal_connected: bool = True) -> None:
        self.calls.append("preflight")

    def enter_monitor(self) -> None:
        self.calls.append("monitor")

    def restore_managed(self) -> None:
        self.calls.append("managed")

    def set_channel(self, channel: int) -> str | None:
        return None

    def in_monitor_mode(self) -> bool:
        return self.monitor

    def internal_connected(self) -> bool:
        return True


@pytest.fixture
def capture(monkeypatch: pytest.MonkeyPatch) -> ChannelHoppingCapture:
    """A capture whose first dwell delivers a synthetic Evil Twin scenario."""
    packets = list(rdpcap(str(FIXTURES / "classic_evil_twin.pcap")))

    def fake_sniff(*, prn: Any, **_: Any) -> None:
        while packets:
            prn(packets.pop(0))

    monkeypatch.setattr(engine, "MonitorAdapter", FakeAdapter)
    monkeypatch.setattr(engine, "sniff", fake_sniff)
    monkeypatch.setattr(engine, "open_socket", lambda interface: FakeSocket())
    monkeypatch.setattr(engine, "RECOVERY_PAUSE_SECONDS", 0)
    monkeypatch.setattr(FakeAdapter, "monitor", True)
    settings = CaptureSettings(channels=(6, 11), monitor_settle_seconds=0, channel_settle_seconds=0)
    return ChannelHoppingCapture(settings)


def test_saved_capture_replays_to_the_same_verdicts(capture, tmp_path) -> None:
    config = WiGuardConfig()
    live = DetectionPipeline.from_config(config)
    saved = tmp_path / "run.pcap"

    stats = capture.run(live.process, duration_seconds=0.05, save_to=saved)

    assert stats.packets == len(rdpcap(str(saved))) == 310
    replayed = analyze_pcap(saved, config, trusted_profiles=[])
    verdicts = {(a.bssid, a.classification, a.score) for a in live.evaluate().alerts}
    assert verdicts  # the deauthentication storm alone raises an alert
    assert verdicts == {(a.bssid, a.classification, a.score) for a in replayed.alerts}
    assert capture.adapter.calls == ["preflight", "monitor", "managed"]  # type: ignore[attr-defined]


def test_nothing_is_written_without_save_to(capture, tmp_path) -> None:
    capture.run(lambda packet: None, duration_seconds=0.05)
    assert list(tmp_path.iterdir()) == []


def test_a_run_without_packets_is_an_error(capture, monkeypatch) -> None:
    monkeypatch.setattr(engine, "sniff", lambda **_: None)
    with pytest.raises(AdapterError, match="no packets captured"):
        capture.run(lambda packet: None, duration_seconds=0.2)


def test_adapter_that_left_monitor_mode_stops_the_capture(capture, monkeypatch) -> None:
    """A USB reset brings the card back in managed mode; re-entering fails -> loud error."""
    monkeypatch.setattr(FakeAdapter, "monitor", False)
    with pytest.raises(AdapterError, match="could not be put back into monitor mode"):
        capture.run(lambda packet: None, duration_seconds=5)
    assert capture.adapter.calls[-1] == "managed"  # the adapter is still restored


def test_adapter_is_recovered_when_it_comes_back(capture, monkeypatch) -> None:
    states = iter([False, True])  # first check: managed; after re-entering: monitor
    monkeypatch.setattr(FakeAdapter, "in_monitor_mode", lambda self: next(states, True))
    stats = capture.run(lambda packet: None, duration_seconds=0.3)
    assert stats.recoveries == 1
    assert stats.packets > 0


def test_read_error_triggers_recovery(capture, monkeypatch) -> None:
    calls = {"n": 0}
    packets = list(rdpcap(str(FIXTURES / "classic_evil_twin.pcap")))[:20]

    def flaky_sniff(*, prn: Any, **_: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(100, "Network is down")
        for packet in packets:
            prn(packet)

    monkeypatch.setattr(engine, "sniff", flaky_sniff)
    stats = capture.run(lambda packet: None, duration_seconds=0.3)
    assert stats.recoveries == 1
    assert stats.packets > 0


def test_sensor_records_a_capture_failure(capture, monkeypatch, tmp_path) -> None:
    """The card never returns to monitor mode: exit with an error and say so in the database."""
    monkeypatch.setattr(FakeAdapter, "monitor", False)
    sensor = Sensor(WiGuardConfig(), state_path=tmp_path / "state.db")
    sensor.capture = capture
    with pytest.raises(AdapterError):
        sensor.run(duration_seconds=5)
    with StateReader.open(tmp_path / "state.db") as db:
        status = db.status()
    assert status is not None
    assert status["mode"] == "failed"
    assert "monitor mode" in status["error"]
