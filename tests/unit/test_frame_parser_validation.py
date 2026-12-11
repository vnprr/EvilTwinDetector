from __future__ import annotations

import unittest

from wiguard.capture.frame_parser import _decode_ssid


class SSIDValidationTest(unittest.TestCase):
    def test_empty_ssid_is_hidden(self) -> None:
        self.assertEqual(_decode_ssid(b""), "<hidden>")
        self.assertEqual(_decode_ssid(None), "<hidden>")

    def test_nul_bytes_are_stripped(self) -> None:
        self.assertEqual(_decode_ssid(b"\x00\x00"), "<hidden>")
        self.assertEqual(_decode_ssid(b"Net\x00work"), "Network")

    def test_ssid_is_capped_at_32_bytes(self) -> None:
        self.assertEqual(_decode_ssid(b"A" * 40), "A" * 32)


if __name__ == "__main__":
    unittest.main()
