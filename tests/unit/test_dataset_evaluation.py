from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wiguard.evaluation.dataset import evaluate_dataset, load_dataset_manifest


FIXTURE_DIR = Path("tests/pcap_fixtures/synthetic").resolve()


class DatasetEvaluationTest(unittest.TestCase):
    def test_loads_dataset_manifest_with_real_world_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "dataset.json"
            manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "local-clean-smoke",
                        "description": "local clean validation",
                        "captures": [
                            {
                                "name": "home-clean",
                                "pcap": str(FIXTURE_DIR / "clean_single_ap.pcap"),
                                "expected_classification": "clean",
                                "scenario_type": "clean_long_capture",
                                "environment": "home",
                                "attack_present": False,
                                "duration_seconds": 60,
                                "channels": [1],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            loaded = load_dataset_manifest(manifest)

        self.assertEqual(loaded.name, "local-clean-smoke")
        self.assertEqual(len(loaded.captures), 1)
        self.assertEqual(loaded.captures[0].environment, "home")
        self.assertFalse(loaded.captures[0].attack_present)

    def test_missing_required_metadata_raises_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "dataset.json"
            manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "broken",
                        "captures": [
                            {
                                "name": "missing-environment",
                                "pcap": str(FIXTURE_DIR / "clean_single_ap.pcap"),
                                "expected_classification": "clean",
                                "scenario_type": "clean_long_capture",
                                "attack_present": False,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "environment"):
                load_dataset_manifest(manifest)

    def test_clean_dataset_reports_zero_false_positives(self) -> None:
        report = evaluate_dataset(
            _write_manifest(
                [
                    {
                        "name": "clean-single-ap",
                        "pcap": str(FIXTURE_DIR / "clean_single_ap.pcap"),
                        "expected_classification": "clean",
                        "scenario_type": "clean_synthetic",
                        "environment": "synthetic",
                        "attack_present": False,
                        "channels": [1],
                    }
                ]
            )
        )

        self.assertTrue(report["success"])
        self.assertEqual(report["summary"]["clean"]["false_positive_captures"], 0)
        self.assertEqual(report["summary"]["clean"]["false_positive_rate"], 0.0)
        self.assertEqual(report["summary"]["false_positive_candidates"], [])

    def test_evil_twin_dataset_reports_detection_rate_and_modules(self) -> None:
        report = evaluate_dataset(
            _write_manifest(
                [
                    {
                        "name": "correlated-duplicate-deauth",
                        "pcap": str(FIXTURE_DIR / "correlated_duplicate_deauth.pcap"),
                        "expected_classification": "evil_twin",
                        "scenario_type": "correlated_duplicate_deauth",
                        "environment": "synthetic",
                        "attack_present": True,
                        "channels": [1],
                        "expected_modules": ["identity_verification", "deauth_storm"],
                        "expected_signals": [
                            "duplicate_bssid_residual_clusters",
                            "broadcast_flood",
                        ],
                        "attack_start_seconds": 0.0,
                    }
                ]
            )
        )

        self.assertTrue(report["success"])
        self.assertEqual(report["summary"]["evil_twin"]["detection_rate"], 1.0)
        self.assertEqual(report["summary"]["evil_twin"]["missed"], 0)
        self.assertIn("identity_verification", report["summary"]["module_counts"])
        self.assertIn("duplicate_residual_gap_us", report["calibration"]["threshold_signal_counts"])
        self.assertIsNone(report["results"][0]["first_alert_latency_seconds"])


def _write_manifest(captures: list[dict[str, object]]) -> Path:
    directory = tempfile.mkdtemp()
    manifest = Path(directory) / "dataset.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "name": "unit-dataset",
                "description": "unit test dataset",
                "captures": captures,
            }
        ),
        encoding="utf-8",
    )
    return manifest


if __name__ == "__main__":
    unittest.main()
