"""Passive channel-hopping capture on the monitor-mode adapter."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from scapy.config import conf
from scapy.sendrecv import sniff
from scapy.utils import PcapWriter

from wiguard.config import CaptureSettings

from .adapter import AdapterError, MonitorAdapter

log = logging.getLogger(__name__)

PacketCallback = Callable[[Any], object]
HopCallback = Callable[[int, str | None], None]
"""Called after every channel change with the channel and an error (or ``None``)."""

MAX_RECOVERY_ATTEMPTS = 3
RECOVERY_PAUSE_SECONDS = 2.0
LINKTYPE_RADIOTAP = 127


@dataclass
class CaptureStats:
    hops: int = 0
    failed_hops: int = 0
    packets: int = 0
    recoveries: int = 0
    interrupted: bool = False
    channel_errors: dict[int, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class ChannelHoppingCapture:
    """Cycle through the configured channels and hand every packet to a callback.

    The adapter is put into monitor mode on start and restored on exit, and the
    host's own Wi-Fi connection is checked before and after the run. Ctrl+C
    ends the capture early; whatever was captured so far is kept.

    Failures are loud: before every pass over the channels the adapter is
    checked. If it disappeared or fell back to managed mode (the RTL8812AU
    sometimes resets on USB), it is put back into monitor mode a few times and
    then the capture stops with ``AdapterError``. A run that captured no
    packets at all is also an error, never an empty result.

    With ``save_to``, every captured packet is also written to a pcap file, so
    the same run can later be replayed with another configuration.
    """

    def __init__(self, settings: CaptureSettings) -> None:
        self.settings = settings
        self.adapter = MonitorAdapter(settings.interface, settings.internal_interface)
        self.stats = CaptureStats()

    def run(
        self,
        on_packet: PacketCallback,
        *,
        duration_seconds: float | None = None,
        on_hop: HopCallback | None = None,
        save_to: Path | None = None,
    ) -> CaptureStats:
        settings = self.settings
        self.adapter.preflight(require_internal_connected=settings.require_internal_connected)
        deadline = None if duration_seconds is None else time.monotonic() + duration_seconds
        writer = None
        socket = None

        def handle(packet: Any) -> None:
            self.stats.packets += 1
            if writer is not None:
                writer.write(packet)
            on_packet(packet)

        try:
            if save_to is not None:
                writer = PcapWriter(str(save_to), linktype=LINKTYPE_RADIOTAP, sync=False)
            self.adapter.enter_monitor()
            time.sleep(settings.monitor_settle_seconds)
            socket = open_socket(settings.interface)
            while not _expired(deadline):
                if not self.adapter.in_monitor_mode():
                    socket = self._recover(socket)
                tuned = 0
                for channel in settings.channels:
                    if _expired(deadline):
                        break
                    if self._tune(channel, on_hop):
                        tuned += 1
                        time.sleep(settings.channel_settle_seconds)
                        try:
                            sniff(
                                opened_socket=socket,
                                timeout=_dwell(settings.dwell_seconds, deadline),
                                store=False,
                                prn=handle,
                                chainCC=True,  # Ctrl+C stops the whole capture, not one dwell
                            )
                        except OSError as error:  # e.g. ENETDOWN when the adapter resets
                            log.warning("Reading from %s failed: %s", settings.interface, error)
                            socket = self._recover(socket)
                if tuned == 0 and not _expired(deadline):
                    socket = self._recover(socket)
        except KeyboardInterrupt:
            self.stats.interrupted = True
            log.info("Capture interrupted; keeping what was captured.")
        finally:
            if socket is not None:
                socket.close()
            if writer is not None:
                writer.close()
            if settings.restore_managed_on_exit:
                self.adapter.restore_managed()
            if settings.require_internal_connected and not self.adapter.internal_connected():
                raise AdapterError(
                    f"internal Wi-Fi {settings.internal_interface} is no longer connected"
                )
        if self.stats.packets == 0 and not self.stats.interrupted:
            raise AdapterError(
                f"no packets captured on {settings.interface}; "
                "check that the adapter is in monitor mode and the channels are allowed"
            )
        return self.stats

    def _tune(self, channel: int, on_hop: HopCallback | None) -> bool:
        error = self.adapter.set_channel(channel)
        self.stats.hops += 1
        if error is not None:
            self.stats.failed_hops += 1
            if channel not in self.stats.channel_errors:
                log.warning("Cannot tune to channel %d: %s", channel, error)
            self.stats.channel_errors[channel] = error
        if on_hop is not None:
            on_hop(channel, error)
        return error is None

    def _recover(self, socket: Any) -> Any:
        """Put the adapter back into monitor mode, or raise ``AdapterError``."""
        log.warning("Adapter %s left monitor mode; re-entering it.", self.settings.interface)
        if socket is not None:
            socket.close()
        for attempt in range(1, MAX_RECOVERY_ATTEMPTS + 1):
            time.sleep(RECOVERY_PAUSE_SECONDS * attempt)
            try:
                self.adapter.enter_monitor()
            except AdapterError as error:
                log.warning("Attempt %d failed: %s", attempt, error)
                continue
            if self.adapter.in_monitor_mode():
                self.stats.recoveries += 1
                return open_socket(self.settings.interface)
        raise AdapterError(
            f"adapter {self.settings.interface} could not be put back into monitor mode "
            f"after {MAX_RECOVERY_ATTEMPTS} attempts"
        )


def open_socket(interface: str) -> Any:
    """One listening socket for the whole run (``sniff(iface=...)`` would reopen it per dwell)."""
    return conf.L2listen(iface=interface)


def _expired(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _dwell(dwell_seconds: float, deadline: float | None) -> float:
    if deadline is None:
        return dwell_seconds
    return max(0.05, min(dwell_seconds, deadline - time.monotonic()))
