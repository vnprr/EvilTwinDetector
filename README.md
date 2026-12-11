# WiGuard

WiGuard is a passive Evil Twin access point detector prototype. The current milestone is the capture foundation: use the external Alfa RTL8812AU adapter in monitor mode, preserve the laptop's internal Wi-Fi connection, parse 802.11 management frames, and expose AP observations with RadioTap, RSSI, channel, and TSF data.

## Current Hardware Decision

- Capture adapter: `wlx00c0cab6d8f3` / Alfa RTL8812AU
- Driver: kernel `rtw88_8812au`
- Internal Wi-Fi: `wlo1`, left connected and untouched
- Working mode: direct monitor mode on `wlx00c0cab6d8f3`
- Avoid: `airmon-ng check kill`

The hardware validation report lives in `docs/hardware/alfa-rtl8812au.md`.

## Run A Passive Scan

```bash
source .venv/bin/activate
sudo .venv/bin/wiguard-scan --duration 20 --dwell 0.5
```

For machine-readable output:

```bash
sudo .venv/bin/wiguard-scan --duration 20 --json
```

For feature-level summaries during live capture:

```bash
sudo .venv/bin/wiguard-scan --duration 20 --features --json
```

To learn a trusted identity baseline from a known-good passive scan:

```bash
sudo .venv/bin/wiguard-scan --duration 60 --features --identity-baseline .wiguard/identity-baselines.json --identity-learn --json
```

To monitor later scans against that trusted baseline:

```bash
sudo .venv/bin/wiguard-scan --duration 20 --features --identity-baseline .wiguard/identity-baselines.json --json
```

The JSON output contains capture metrics plus the aggregated AP state:

```json
{
  "capture": {
    "channels_attempted": 3,
    "channels_tuned": 3,
    "channel_errors": [],
    "packets_seen": 175,
    "observations_seen": 166
  },
  "access_points": [
    {
      "ssid": "ExampleNet",
      "bssid": "aa:bb:cc:dd:ee:ff",
      "channels": [1],
      "frames": 42,
      "last_rssi_dbm": -45,
      "clock_samples": 42
    }
  ]
}
```

The scan is passive. It does not associate, deauthenticate, inject frames, or touch the internal Wi-Fi adapter.

## Run The Sensor Runtime

`wiguard-sensor` is the first long-running runtime mode. It uses the same passive capture and detection pipeline as `wiguard-scan`, then persists AP snapshots, raw detection events, correlated alerts, and timeline events to SQLite.

```bash
sudo .venv/bin/wiguard-sensor --duration 300 --state-path .wiguard/wiguard.db
```

For machine-readable operational output, emit one JSON line per flush:

```bash
sudo .venv/bin/wiguard-sensor --duration 300 --json-events --quiet
```

Important runtime defaults:

- state database: `.wiguard/wiguard.db`
- flush interval: `5` seconds
- correlated alert cooldown: `300` seconds
- runtime correlation window: `300` seconds
- runtime state remains local and ignored by Git

The sensor is still passive. It uses the Alfa adapter for monitor-mode capture, restores it on exit, and keeps `wlo1` as the protected internet interface.

## Run The Runtime API

`wiguard-api` exposes a local read-only FastAPI backend over the SQLite runtime state produced by `wiguard-sensor`.

```bash
.venv/bin/wiguard-api --state-path .wiguard/wiguard.db --host 127.0.0.1 --port 8765
```

Useful endpoints:

- `GET /api/health`
- `GET /api/aps`
- `GET /api/aps/{bssid}`
- `GET /api/aps/{bssid}/timeline`
- `GET /api/alerts`
- `GET /api/alerts/{alert_key}`
- `GET /api/events`
- `GET /api/timeline`
- `GET /api/quality`
- `GET /api/evaluation-summary`
- `GET /api/stats`
- `WS /ws/live`

The API does not start active verification, change thresholds, or touch Wi-Fi interfaces. It only reads persisted runtime state and initializes an empty schema if the database does not exist yet.

## Run The Operator Dashboard

The dashboard is a read-only React operator console backed by `wiguard-api`.

```bash
cd dashboard
npm install
npm run dev -- --host 127.0.0.1
```

The frontend reads `VITE_WIGUARD_API_BASE`, defaulting to `http://127.0.0.1:8765`. For a local demo with synthetic data:

```bash
.venv/bin/python experiments/create_dashboard_demo_db.py --output /tmp/wiguard_dashboard_demo.db
.venv/bin/wiguard-api --state-path /tmp/wiguard_dashboard_demo.db --host 127.0.0.1 --port 8765
```

Then open the Vite URL from `npm run dev`. The first screen is the operator dashboard: AP overview, alert inspection, AP detail, and live activity timeline.

## Analyze A PCAP

Use the offline analyzer for repeatable feature extraction on saved captures:

```bash
.venv/bin/wiguard-analyze-pcap /tmp/wiguard_alfa_beacons.pcap --min-clock-samples 3
```

It extracts:

- IE sequence signatures and stable SHA-256 IE fingerprint hashes
- Vendor OUIs from vendor-specific IE `221`
- RSSI statistics, beacon timing jitter, and sequence-number continuity
- Clock-skew regression when enough TSF samples exist
- Deauthentication and disassociation counters
- Same-SSID environment anomaly signals from peer comparison

## Evaluate Fixtures

Generate safe synthetic fixtures and run the repeatable detector benchmark:

```bash
wiguard-generate-fixtures tests/pcap_fixtures/synthetic
wiguard-evaluate-fixtures tests/pcap_fixtures/synthetic/manifest.json
```

The evaluation report checks expected classifications, modules, and signal names for clean and Evil-Twin-like scenarios. Synthetic fixtures are safe Scapy-generated management frames; raw real-world pcaps should stay outside Git unless they are explicitly sanitized.

Evaluate a local real-world dataset without committing private pcaps:

```bash
.venv/bin/wiguard-evaluate-dataset docs/evaluation/local-dataset.example.json --profile conservative --output /tmp/wiguard_dataset_report.json
.venv/bin/wiguard-api --state-path .wiguard/wiguard.db --evaluation-report /tmp/wiguard_dataset_report.json
```

The dataset report includes false-positive rate, evil-twin detection rate, a confusion matrix, module/signal counts, threshold calibration hints, and clock-quality summaries.

## Run Laboratory Studies

Operational lab playbooks live under `docs/lab/`. Start with the safety/topology guide, then run clean baseline, clock-skew, rogue AP, cloned BSSID, deauth detection, ablation, calibration, dashboard/API validation, and data-sanitization workflows.

```bash
ls docs/lab
cp docs/lab/manifests/clean-baseline.example.json /tmp/wiguard-clean-baseline.json
$EDITOR /tmp/wiguard-clean-baseline.json
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-clean-baseline.json --profile conservative
```

The example manifests intentionally point at `/tmp/...` paths. Replace them with local private PCAPs before running, and keep real captures in `/tmp`, `data/raw/`, or `data/evaluations/` rather than Git.

## Detection Foundation

The first detection module is `APIdentityVerifier`. It compares a stable per-BSSID baseline against later AP feature summaries and emits explainable signals for:

- IE fingerprint changes
- clock-skew changes beyond a ppm threshold
- strong RSSI profile shifts
- sequence-number resets/backward jumps
- simultaneous duplicate-BSSID residual clusters

Trusted baselines are explicit. Use `--identity-learn` only during a known-good capture; monitor mode does not auto-learn unknown BSSIDs. This avoids silently trusting a suspicious AP seen during an attack window.

`DuplicateBSSIDDetector` is part of identity verification. It uses rolling AP TSF samples to find two residual clusters for one BSSID and requires confirmation from clock profile, sequence interleaving, RSSI split, or IE fingerprint split before alerting.

The second detection module is `DeauthStormDetector`. It consumes management-frame counters and emits explainable signals for:

- high deauthentication/disassociation frame rates
- broadcast deauth floods
- targeted unicast bursts

The third detection module is `EnvironmentAnomalyDetector`. It compares APs that advertise the same SSID and emits conservative peer-comparison signals for:

- IE fingerprint minority profiles
- vendor OUI outliers
- IE element shape outliers
- beacon interval outliers

`CorrelationEngine` combines raw module alerts per BSSID and emits deduplicated `correlated_alerts` with:

- final score from weighted module evidence
- classification: `info`, `suspicious`, or `evil_twin`
- contributing modules
- a short human-readable explanation

Live feature scans and pcap analysis include `deauth_alerts`, `identity_alerts`, `duplicate_bssid_alerts`, `environment_alerts`, and `correlated_alerts` in JSON output.

## Configuration And Logging

All commands read `config.yaml` (or a file given with `--config PATH`). Precedence is:
built-in defaults < `config.yaml` < explicit command-line flags. Deployment-wide tuning
(interface, channels, detection thresholds, retention) lives in one versioned file, while
any single run can still override a value.

```bash
sudo .venv/bin/wiguard-sensor --config config.yaml --duration 3600 \
  --log-level INFO --log-file .wiguard/sensor.log --retention-days 7
```

- `--log-level` / `--log-file`: diagnostics go to the logger (stderr + optional file); JSON
  data output stays on stdout.
- `--retention-days` (sensor): deletes detection/timeline events older than N days on each
  flush so long-running deployments stay bounded.

## Development

```bash
source .venv/bin/activate
pip install -e .
python -m unittest discover -s tests
```
