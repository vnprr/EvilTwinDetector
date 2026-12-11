"""Record one lab trial: capture, start/stop the rogue AP, write ground_truth.json.

ONLY in the isolated lab described in the thesis (own APs, own clients, no
third-party networks in range of the rogue AP). The rogue AP is a hostapd
instance on a *second* adapter; the WiGuard sensor listens on the monitor
adapter from config.yaml and never transmits.

Timeline of a trial::

    |-- before --|------ attack (hostapd running) ------|-- after --|
    capture starts                                                  capture ends

Benign trials (N1-N6) skip hostapd: pass no --hostapd-conf. The default
durations (5 + 5 + 5 min) follow the thesis, section 5.3.

The channel plan (--channels) is a factor of the experiment fixed in the
protocol, never chosen from the rogue AP's channel: "protection" = the lab
network's channels only, "inventory" = all channels of config.yaml (pass
--channels all). The plan is recorded in capture.pcap.meta.json and used by
`wiguard evaluate` to measure deauthentication rates per second of listening.

Run from the backend folder, as root (monitor mode and hostapd need it):

    cd backend && sudo PYTHONPATH=. .venv/bin/python ../experiments/lab_trial.py \
        --trial-id A1-01 --scenario A1 --hostapd-conf /path/to/rogue-hostapd.conf \
        --legit-bssid 00:11:22:aa:00:01 --rogue-bssid 02:de:ad:be:ef:01 \
        --channels 6 --output ../trials

Deauthentication (A4, A5) is not started by this script: run it by hand in
the attack window and note what was used in the lab log.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

from wiguard.config import load_config


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--trial-id", required=True)
    parser.add_argument("--scenario", required=True, help="A1-A5 or N1-N6")
    parser.add_argument("--hostapd-conf", type=Path, help="Rogue AP configuration (A* only).")
    parser.add_argument("--legit-bssid")
    parser.add_argument("--rogue-bssid")
    parser.add_argument(
        "--channels", required=True, help="Channel plan: e.g. 6 (protection) or all (inventory)"
    )
    parser.add_argument("--profiles", type=Path, help="Trusted profiles (default: config).")
    parser.add_argument("--before", type=float, default=300.0, help="Seconds before the attack.")
    parser.add_argument("--attack", type=float, default=300.0, help="Seconds of attack.")
    parser.add_argument("--after", type=float, default=300.0, help="Seconds after the attack.")
    parser.add_argument("--output", type=Path, default=Path("trials"))
    args = parser.parse_args()

    attack = args.hostapd_conf is not None
    if attack and not args.rogue_bssid:
        parser.error("--rogue-bssid is required with --hostapd-conf")
    if attack:
        check_rogue_interface(args.hostapd_conf)

    folder = args.output / args.trial_id
    if folder.exists():
        parser.error(f"{folder} already exists; every trial gets its own folder")
    folder.mkdir(parents=True)
    if attack:
        shutil.copy(args.hostapd_conf, folder / "hostapd.conf")  # kept with the trial

    total = args.before + (args.attack + args.after if attack else 0.0)
    sensor = [sys.executable, "-m", "wiguard", "sensor", "--duration", str(total),
              "--state-path", str(folder / "state.db"),
              "--save-pcap", str(folder / "capture.pcap")]  # fmt: skip
    if args.channels != "all":
        sensor += ["--channels", args.channels]
    if args.profiles:
        sensor += ["--profiles", str(args.profiles)]
    capture = subprocess.Popen(sensor)

    attack_start = attack_end = None
    try:
        time.sleep(args.before)
        if attack:
            rogue = subprocess.Popen(["hostapd", str(args.hostapd_conf)])
            attack_start = time.time()
            print(f"Rogue AP started at {attack_start:.3f}", flush=True)
            try:
                time.sleep(args.attack)
            finally:
                rogue.terminate()
                rogue.wait(timeout=10)
                attack_end = time.time()
                print(f"Rogue AP stopped at {attack_end:.3f}", flush=True)
    finally:
        code = capture.wait()

    truth = {
        "trial_id": args.trial_id,
        "scenario": args.scenario,
        "pcap": "capture.pcap",
        "legit_bssid": args.legit_bssid,
        "rogue_bssid": args.rogue_bssid if attack else None,
        "attack_start": attack_start,
        "attack_end": attack_end,
    }
    (folder / "ground_truth.json").write_text(json.dumps(truth, indent=2) + "\n")
    print(f"Wrote {folder / 'ground_truth.json'}; sensor exit code {code}.")
    if code != 0:
        sys.exit(f"The sensor failed (exit code {code}); this trial is not usable.")


def check_rogue_interface(conf: Path) -> None:
    """The rogue AP must not use the capture adapter or the host's own Wi-Fi."""
    lines = [line.strip() for line in conf.read_text().splitlines()]
    settings = dict(line.split("=", 1) for line in lines if "=" in line and line[0] != "#")
    interface = settings.get("interface", "").strip()
    capture = load_config(None).capture
    if interface in ("", capture.interface, capture.internal_interface):
        sys.exit(
            f"hostapd interface {interface!r} must be a separate lab adapter "
            f"(not {capture.interface} or {capture.internal_interface})"
        )


if __name__ == "__main__":
    main()
