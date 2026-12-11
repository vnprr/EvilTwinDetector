from __future__ import annotations

import time
import unittest

from wiguard.correlation import DetectionEvent
from wiguard.runtime.store import RuntimeStore


def _event() -> DetectionEvent:
    return DetectionEvent(
        module="deauth_storm",
        bssid="aa:bb:cc:dd:ee:ff",
        ssid="TestNet",
        score=0.5,
        signal_names=("broadcast_flood",),
        evidence={},
    )


class RuntimeRetentionTest(unittest.TestCase):
    def test_prune_removes_events_older_than_retention(self) -> None:
        store = RuntimeStore(":memory:")
        try:
            now = time.time()
            store.insert_detection_event(_event(), observed_at=now - 10 * 86400)
            store.insert_detection_event(_event(), observed_at=now)

            pruned = store.prune(retention_seconds=5 * 86400)

            self.assertEqual(pruned["detection_events"], 1)
            self.assertEqual(len(store.detection_events()), 1)
        finally:
            store.close()

    def test_prune_disabled_is_a_noop(self) -> None:
        store = RuntimeStore(":memory:")
        try:
            store.insert_detection_event(_event(), observed_at=time.time())
            self.assertEqual(
                store.prune(retention_seconds=0),
                {"detection_events": 0, "timeline_events": 0},
            )
            self.assertEqual(len(store.detection_events()), 1)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
