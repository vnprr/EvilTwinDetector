from __future__ import annotations

import unittest
from pathlib import Path

from wiguard.evaluation.dataset import load_dataset_manifest


LAB_DIR = Path("docs/lab")
PLAYBOOKS = tuple(sorted(LAB_DIR.glob("[0-9][0-9]-*.md")))
REQUIRED_SECTIONS = (
    "## Cel",
    "## Sprzęt",
    "## Topologia",
    "## Przygotowanie",
    "## Wykonanie",
    "## Zbierane dane",
    "## Ewaluacja",
    "## Zakończenie",
    "## Ryzyka",
)


class LabDocumentationTest(unittest.TestCase):
    def test_all_lab_playbooks_exist(self) -> None:
        self.assertEqual(len(PLAYBOOKS), 10)

    def test_each_playbook_has_required_operator_sections(self) -> None:
        for path in PLAYBOOKS:
            with self.subTest(path=path):
                text = path.read_text(encoding="utf-8")
                for section in REQUIRED_SECTIONS:
                    self.assertIn(section, text)

    def test_lab_readme_indexes_playbooks_and_manifests(self) -> None:
        text = (LAB_DIR / "README.md").read_text(encoding="utf-8")
        for path in PLAYBOOKS:
            self.assertIn(path.name, text)
        for name in (
            "clean-baseline.example.json",
            "evil-twin-lab.example.json",
            "deauth-lab.example.json",
        ):
            self.assertIn(name, text)

    def test_example_manifests_match_dataset_schema(self) -> None:
        for path in sorted((LAB_DIR / "manifests").glob("*.json")):
            with self.subTest(path=path):
                manifest = load_dataset_manifest(path)
                self.assertGreaterEqual(len(manifest.captures), 1)
                for capture in manifest.captures:
                    self.assertTrue(str(capture.pcap).startswith(("/tmp/", "data/raw/")))


if __name__ == "__main__":
    unittest.main()
