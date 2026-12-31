"""Lab-trial evaluation (ground_truth.json + pcap), on the synthetic scenarios."""

from __future__ import annotations

import csv
import json
import shutil

from builders import FIXTURES
from test_cli import run
from wiguard.analysis import analyze_pcap
from wiguard.config import WiGuardConfig
from wiguard.detection import TrustedProfileStore, enroll
from wiguard.evaluation.synthetic import HOME, START

TWIN = "02:de:ad:be:ef:01"


def make_trial(directory, trial_id, scenario, pcap, **truth) -> None:
    folder = directory / trial_id
    folder.mkdir(parents=True)
    shutil.copy(FIXTURES / pcap, folder / "capture.pcap")
    ground_truth = {"trial_id": trial_id, "scenario": scenario, "pcap": "capture.pcap", **truth}
    (folder / "ground_truth.json").write_text(json.dumps(ground_truth))


def test_evaluate_scores_attacks_and_benign_trials(tmp_path, capsys) -> None:
    profiles = tmp_path / "profiles.json"
    baseline = analyze_pcap(FIXTURES / "enroll_home.pcap", WiGuardConfig(), trusted_profiles=[])
    TrustedProfileStore(profiles).save(enroll(baseline.access_points, min_frames=50))

    trials = tmp_path / "trials"
    make_trial(trials, "A1-01", "A1", "classic_evil_twin.pcap", legit_bssid=HOME.bssid,
               rogue_bssid=TWIN, attack_start=START, attack_end=START + 600)  # fmt: skip
    make_trial(trials, "N1-01", "N1", "clean_single_ap.pcap", legit_bssid=HOME.bssid)

    out = tmp_path / "results"
    code, text = run(capsys, "evaluate", str(trials), "--profiles", str(profiles),
                     "--output", str(out))  # fmt: skip
    assert code == 0, text
    rows = {(r["trial_id"], r["method"]): r for r in csv.DictReader((out / "trials.csv").open())}

    attack = rows[("A1-01", "wiguard")]
    assert attack["detected"] == "True"
    assert 0 <= float(attack["ttd_seconds"]) <= 30
    # The legitimate AP is the deauth victim: an alert on it would be a false positive in A1.
    assert attack["false_positive_bssids"] == ""  # the victim is a target, not a suspect

    assert rows[("A1-01", "b0")]["detected"] == "True"  # a new BSSID for a known SSID
    for method in ("wiguard", "b0"):
        assert rows[("N1-01", method)]["false_positives"] == "0"
    assert (out / "summary.csv.meta.json").is_file()

    matrix = {r["method"]: r for r in csv.DictReader((out / "confusion.csv").open())}
    assert (matrix["wiguard"]["tp"], matrix["wiguard"]["tn"]) == ("1", "1")
    assert matrix["wiguard"]["recall"] == matrix["wiguard"]["precision"] == "1.0"


def test_ablation_without_identity_misses_the_new_bssid(tmp_path, capsys) -> None:
    """`--without identity_verification`: a new-BSSID clone then has no evidence left."""
    profiles = tmp_path / "profiles.json"
    baseline = analyze_pcap(FIXTURES / "enroll_home.pcap", WiGuardConfig(), trusted_profiles=[])
    TrustedProfileStore(profiles).save(enroll(baseline.access_points, min_frames=50))
    trials = tmp_path / "trials"
    make_trial(trials, "A1-01", "A1", "ssid_clone_new_bssid.pcap", legit_bssid=HOME.bssid,
               rogue_bssid=TWIN, attack_start=START, attack_end=START + 600)  # fmt: skip

    out = tmp_path / "results"
    code, text = run(capsys, "evaluate", str(trials), "--profiles", str(profiles),
                     "--output", str(out), "--without", "identity_verification")  # fmt: skip
    assert code == 0, text
    rows = {r["method"]: r for r in csv.DictReader((out / "trials.csv").open())}
    assert rows["wiguard"]["detected"] == "False"
    assert rows["b0"]["detected"] == "True"  # the baseline does not use the weights
    meta = json.loads((out / "summary.csv.meta.json").read_text())
    assert meta["without"] == ["identity_verification"]


def test_missed_attack_reports_why(tmp_path) -> None:
    """A rogue that never transmitted in the window is a FN with that cause."""
    from wiguard.evaluation.trials import Trial, replay_trial, score_trial

    trial = Trial(
        trial_id="A1-02",
        scenario="A1",
        pcap="x",
        legit_bssid=HOME.bssid,
        rogue_bssid="02:00:00:00:00:99",
        attack_start=START,
        attack_end=START + 60,
    )
    replayed = replay_trial(FIXTURES / "clean_single_ap.pcap", trial, WiGuardConfig(), [])
    result = score_trial(trial, replayed, "wiguard")
    assert not result.detected
    assert result.fn_cause == "no frames of rogue_bssid in the attack window"
