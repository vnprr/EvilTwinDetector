from __future__ import annotations

import argparse
import tempfile
import unittest
from pathlib import Path

from wiguard.config import (
    apply_config_defaults,
    channels_from_config,
    get,
    load_config,
)


class ConfigTest(unittest.TestCase):
    def test_missing_explicit_path_returns_empty(self) -> None:
        self.assertEqual(load_config(Path("/nonexistent/wiguard-xyz.yaml")), {})

    def test_get_reads_dotted_path_with_default(self) -> None:
        config = {"detection": {"identity": {"rssi_shift_db": 15.0}}}
        self.assertEqual(get(config, "detection.identity.rssi_shift_db"), 15.0)
        self.assertIsNone(get(config, "detection.identity.missing"))
        self.assertEqual(get(config, "missing.path", 7), 7)

    def test_channels_from_config_merges_bands(self) -> None:
        config = {"capture": {"channels_2ghz": [1, 6], "channels_5ghz": [36]}}
        self.assertEqual(channels_from_config(config), (1, 6, 36))
        self.assertIsNone(channels_from_config({}))

    def test_config_sets_defaults_but_cli_overrides(self) -> None:
        parser = argparse.ArgumentParser()
        parser.add_argument("--dwell", type=float, default=0.5)
        parser.add_argument("--identity-rssi-shift-db", type=float, default=12.0)
        config = {
            "capture": {"dwell_seconds": 2.0},
            "detection": {"identity": {"rssi_shift_db": 20.0}},
        }
        apply_config_defaults(parser, config)

        from_config = parser.parse_args([])
        self.assertEqual(from_config.dwell, 2.0)
        self.assertEqual(from_config.identity_rssi_shift_db, 20.0)

        cli_override = parser.parse_args(["--dwell", "9.0"])
        self.assertEqual(cli_override.dwell, 9.0)
        self.assertEqual(cli_override.identity_rssi_shift_db, 20.0)

    def test_load_yaml_file(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
            handle.write("capture:\n  dwell_seconds: 1.5\n")
            path = Path(handle.name)
        try:
            config = load_config(path)
            self.assertEqual(get(config, "capture.dwell_seconds"), 1.5)
        finally:
            path.unlink()


if __name__ == "__main__":
    unittest.main()
