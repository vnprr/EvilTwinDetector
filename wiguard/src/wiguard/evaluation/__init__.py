"""Evaluation harness for WiGuard detection fixtures."""

from .dataset import DatasetCapture, DatasetManifest, evaluate_dataset, load_dataset_manifest
from .fixtures import FixtureManifest, FixtureScenario, load_manifest

__all__ = [
    "DatasetCapture",
    "DatasetManifest",
    "FixtureManifest",
    "FixtureScenario",
    "evaluate_dataset",
    "evaluate_manifest",
    "load_dataset_manifest",
    "load_manifest",
]


def evaluate_manifest(*args, **kwargs):
    from .runner import evaluate_manifest as _evaluate_manifest

    return _evaluate_manifest(*args, **kwargs)
