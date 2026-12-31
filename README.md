# WiGuard

WiGuard is a **passive, explainable Evil Twin detector** for Wi-Fi. A monitor-mode
adapter listens to beacons and deauthentication frames; four detectors look for
evidence that an access point is impersonating another one; a correlation step
combines that evidence into one verdict per AP (`info`, `suspicious`,
`evil_twin`) with a plain-language explanation. A read-only API and a small
Svelte panel show the results.

WiGuard never transmits. It does not associate, inject or deauthenticate, and it
never touches the host's own Wi-Fi interface.

## How detection works

| Detector | What it looks at | Needs enrollment |
|---|---|---|
| **Identity verification** | An enrolled AP whose IE fingerprint, clock skew, RSSI or sequence counter no longer matches its trusted profile; an *unknown* BSSID advertising an enrolled SSID. | yes |
| **Duplicate BSSID** (part of identity) | Two interleaved TSF clocks, or the same BSSID beaconing on two channels at once: two radios behind one MAC address. | no |
| **Environment anomaly** | An AP that differs from the majority of APs sharing its SSID (IE fingerprint, vendor OUIs, IE layout, beacon interval). | no |
| **Deauth storm** | Bursts of deauthentication/disassociation frames, tracked as episodes. | no |

Each signal has a severity (strength 1.0 / 0.6 / 0.3). A module contributes the
strength of its strongest signal times its weight, and the module contributions
are combined with a noisy-OR:

```
score = 1 − Π (1 − weight_m × strength_m)
```

With the default weights one module alone can reach `suspicious` but never
`evil_twin`; two independent modules at full strength reach `evil_twin`. The
score is a heuristic ranking, **not** a calibrated probability. A deauth storm
against the real AP is linked to a twin advertising the same SSID, which is the
classic attack: push clients off the real network, catch them on the copy.

Every alert also has a **role**. `suspect`: the AP looks like an impostor.
`target`: the only evidence is a deauthentication storm forged with this AP's
BSSID, so the AP is being attacked rather than attacking.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Folders

| Folder | What is in it |
|---|---|
| `backend/` | the Python program (`wiguard/`), its tests, `config.yaml`, `requirements.txt` |
| `frontend/` | the read-only panel: Svelte 5, Tailwind, shadcn-svelte components |
| `experiments/` | scripts for experiments: hopping simulation, lab trial controller, card check |
| `docs/` | architecture, thesis plan, audits, measurements, hardware notes |

## Install

Python 3.12+ and Node 20+.

```bash
make install   # backend/.venv from backend/requirements.txt, then npm ci in frontend/
```

Every Python dependency is pinned in `backend/requirements.txt` and every
frontend dependency in `frontend/package-lock.json`. All `wiguard` commands
are run from the `backend` folder as `python -m wiguard`.

## Try it without hardware

Synthetic scenarios (correctly formed 802.11 frames in pcap files) are in
`backend/tests/pcap_fixtures/synthetic`:

```bash
cd backend
.venv/bin/python -m wiguard fixtures evaluate tests/pcap_fixtures/synthetic/manifest.json
```

```bash
make demo                      # replay the classic Evil Twin scenario and serve the API
cd frontend && npm run dev     # http://127.0.0.1:5173
```

## Live use

Hardware: Alfa RTL8812AU (`rtw_8812au` driver) switched directly to monitor
mode; see [docs/hardware/alfa-rtl8812au.md](docs/hardware/alfa-rtl8812au.md).
Set `capture.interface` and `capture.internal_interface` in `backend/config.yaml`.
Listen on the channels of the protected network only (see *Limitations*).

```bash
cd backend
# 1. Record trusted profiles of your own network while it is known-good.
#    Every radio of the named SSID is enrolled; running it again for another
#    SSID adds to the file instead of replacing it.
sudo .venv/bin/python -m wiguard enroll --duration 120 --ssid MyNetwork --channels 6,36

# 2a. A short scan with a printed report ...
sudo .venv/bin/python -m wiguard scan --duration 60 --channels 6,36

# 2b. ... or the long-running sensor feeding the panel.
sudo .venv/bin/python -m wiguard sensor --channels 6,36
.venv/bin/python -m wiguard api
```

Capture failures are errors, never empty results: if the card leaves monitor
mode (the RTL8812AU sometimes resets on USB), WiGuard puts it back three times
and then stops with exit code 1; a run without a single packet also fails.

`scan`, `sensor` and a live `enroll` accept `--save-pcap FILE`. Next to the
pcap WiGuard writes `FILE.meta.json` with the git commit, configuration, hash
of the trusted profiles, kernel, driver and channels, so the run can be
replayed and traced later.

## Lab trials (thesis experiments)

Only in an isolated lab with your own APs.

```bash
cd backend
# one trial: sensor + rogue AP (hostapd on a second adapter) + ground_truth.json
sudo PYTHONPATH=. .venv/bin/python ../experiments/lab_trial.py --trial-id A1-01 \
    --scenario A1 --hostapd-conf /path/to/rogue-hostapd.conf --legit-bssid ... --rogue-bssid ... \
    --channels 6 --output ../trials

# score every trial for WiGuard and the baseline B0 (unknown BSSID for a known SSID)
.venv/bin/python -m wiguard evaluate ../trials --profiles profiles.json --output ../results
```

`evaluate` writes `trials.csv` (one row per trial and method: detected, TTD,
false positives, cause of a miss), `summary.csv` (per scenario and method:
detections, min/median/max TTD, FP/h) and `confusion.csv` (TP/FN/FP/TN on
trials, recall, precision). `--without MODULE` (repeatable) sets a module's
weight to 0 for ablation. The counting rules are in
`backend/wiguard/evaluation/trials.py`.

The channel plan is a factor of the experiment, fixed in the protocol and
never derived from the rogue AP's channel: `--channels 6` (protection: the lab
network's channels) or `--channels all` (inventory: every channel of
`config.yaml`). Default durations are 5 + 5 + 5 min.

Feature stability between sessions (H1): `experiments/feature_stability.py
session1.pcap session2.pcap ...` prints fingerprint, clock skew and RSSI per
session and BSSID as CSV.

## Commands

| Command | Purpose |
|---|---|
| `scan` | short live scan, prints APs and alerts |
| `sensor` | continuous capture into the SQLite state database |
| `enroll` | trusted profiles from a live capture (`--duration`) or a pcap (`--pcap`) |
| `analyze PCAP` | offline analysis of a capture |
| `replay PCAP` | offline analysis into a state database, on the sensor's schedule |
| `evaluate DIR` | score recorded lab trials (WiGuard and baseline B0) |
| `api` | read-only HTTP API (OpenAPI docs at `/docs`) |
| `fixtures generate DIR` / `fixtures evaluate MANIFEST` | synthetic scenarios and their scoring |

`backend/config.yaml` is validated on load (unknown keys and out-of-range
values are errors). Precedence: command-line option, then `config.yaml`, then
the built-in default.

## Development

```bash
make check     # ruff, mypy --strict, pytest; svelte-check and vitest
make openapi   # after changing the API: refresh frontend/openapi.json
```

## Limitations

- **Channel hopping.** Deauthentication rates are frames per second of
  *listening*: with N channels the sensor hears each one ~1/N of the time, so
  the count is divided by that time, over a window of at least one pass over
  the channels. With all 38 channels a rate rests on one 0.55 s visit, so a
  rate needs at least 10 frames in the window. This is simulated
  (`experiments/hopping_simulation.py`), not yet checked on the card. The
  channel plan of a saved capture comes from its `.meta.json`; a capture
  without one is treated as recorded on one channel.
- Synthetic scenarios validate detector logic, not radio reality.
- The score is a heuristic ranking, not a calibrated probability.
- First real-hardware check: [docs/measurements/2026-12-11-nasluch-domowy-15min.md](docs/measurements/2026-12-11-nasluch-domowy-15min.md)
  (one 15 min run at home, not an FP/h estimate).

## Project documents

- [Architecture and detection logic](docs/ARCHITECTURE.md)
- [Implementation status and roadmap](docs/PROJECT-ROADMAP.md)
- [Thesis plan and experimental method](docs/THESIS-PLAN.md)
- [Audit 04.11.2026: code, architecture, plan P0-P2](docs/audits/2026-11-04-05-plan-zmian-p0-p2.md)
- [Code review and rebuild, 30.10.2026](docs/audits/2026-10-30-przebudowa.md)
- Historical: [May 2026 development log](docs/history/wiguard-dev-log.md), [original concept v2](docs/history/wiguard-plan-v2.md) (not a list of shipped features)
