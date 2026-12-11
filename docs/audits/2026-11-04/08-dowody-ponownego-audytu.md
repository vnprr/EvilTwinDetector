# 08 — Dowody ponownego audytu (runda 2)

Skrypty leżą w [`repro-r2/`](repro-r2/): `me/` — moje, `features/`, `detection/`, `runtime/`, `dashboard/` — recenzentów. Wszystkie działają na kodzie `4cdcbb8` wypakowanym przez `git archive`. Nie dotykają interfejsów sieciowych (karta jest zastąpiona atrapą) i niczego nie nadają. Część skryptów recenzentów ma wpisane ścieżki do katalogu tymczasowego z tej sesji — przy ponownym uruchomieniu trzeba je podmienić.

## Środowisko

| Element | Wartość |
|---|---|
| Kod | `refactor` = `4cdcbb8` (dawniej `claude/thesis-review-implementation-td8t12`) |
| Python / pakiety | 3.12, środowisko z `uv.lock` gałęzi (Scapy 2.8, FastAPI, pytest, Hypothesis) |
| System | Linux 7.2.6, Pop!_OS, chrony (`makestep 1 3`), Alfa RTL8812AU na `rtw_8812au` (rtw88 DKMS), firmware 52.14.0 |
| Bramki | `pytest`: 125 PASS / 1 SKIP; pokrycie 91% (bez zmian względem 01) |

## Uruchamianie

```bash
git worktree add /tmp/wg-refactor refactor        # albo: git archive refactor | tar -x -C /tmp/wg-refactor
cd /tmp/wg-refactor && uv sync
PYTHONPATH=src:tests .venv/bin/python <ścieżka>/repro-r2/me/repro2.py
.venv/bin/python -I <ścieżka>/repro-r2/detection/f05_karma.py      # skrypty recenzentów: z katalogu głównego kodu
```

## Ustalenie → skrypt → kluczowy wynik

| ID | Skrypt | Kluczowe wyjście (dosłownie) |
|---|---|---|
| N01 | `me/repro2.py` (N1) | `00:11:22:00:00:0b evil_twin 0.865 ['broadcast_flood', 'clock_skew_changed', 'management_frame_rate_high']` |
| N02 | `me/repro2.py` (N2), `detection/f06_linked_storm_time.py` | `twin appears 900s after storm ended, window=None: evil_twin 0.865` · `… window=300.0: evil_twin 0.865` |
| N03 | `me/capture_mock.py` (N5) + pomiar `iw` | `1 s run: set_channel calls=2463310, sniff calls=0, … returned normally` · `200 failing iw calls: 0.81s -> 245 calls/s; … No such device (-19)` |
| W20 | `journalctl -k -b` | `disconnects since boot: 210` (11-03 18:00 … 11-04 03:00, każda godzina 12–38), `intervals<=60s: 146 median 11.0` |
| N04 | `me/capture_mock.py` (N6, N6b) | `packets delivered to pipeline=1, but run() raised AdapterError: internal Wi-Fi wlo1 is no longer connected` · `__context__=OSError: [Errno 100] Network is down` |
| N05 | `me/repro2.py` (N7), `features/f05_clock.py` | `step 20 ms -> skew -972.9 ppm (true 3.0), R2=1.000000` · `step 200 ms -> skew -9699.2 ppm` |
| N06 | `me/modes.py` | `analyze / fixtures evaluate : twin -> evil_twin 0.865` · `sensor / replay (window 300 s): twin -> suspicious 0.7` |
| N07 | `me/repro2.py` (N9) | `clone: 00:11:22:00:00:0a suspicious 0.7 ['duplicate_bssid_clock_split', 'duplicate_bssid_ie_split', 'duplicate_bssid_rssi_split', 'duplicate_bssid_sequence_conflict', 'sequence_backward_jump']` |
| N08 | CLI (`fixtures generate` + 2× `enroll`) | `after HomeNet: ['HomeNet']` · `after CorpNet: ['CorpNet', 'CorpNet', 'CorpNet']` · `HomeNet twin with CorpNet-only profiles -> no alerts` |
| N09 | `me/repro2.py` (N13), `features/f07_flood_cost.py` | `after 5000 distinct sources: 57.5 us/frame` … `after 30000 …: 643.7 us/frame` · `32000 frames (1000/s for 32 s): 82.60 s total` |
| N10 | `me/flap.py` | `detection_events rows: 1000 timeline rows: 1000 db bytes: 626688` |
| N11 | `detection/f09_mixed_kinds.py` | `mixed=True: per-stream broadcast rates [('deauthentication', 4.6), ('disassociation', 4.6)]` → `(no alerts)` |
| N17 | `detection/f04_seq_cumulative.py` | `same AP, unheard for 250s … score=0.42 class=info` · `+6 h later … score=0.42 class=info` |
| N18 | `runtime/sniff_swallow.py`, `features/f10_sniff_prn_exception.py` | `WARNING: Socket <…PcapReader…> failed with 'database is locked'. It was closed.` · `sniff returned normally after 3 packets` |
| N19 | `runtime/lock_sensor.py` | `[reader] holding SHARED lock for 7 s` · `[sensor] died after 8.1s: sqlite3.OperationalError: database is locked` |
| N20 | `runtime/hotjournal.py` | `journal left behind: True` · `/api/health 500` · `/api/alerts 500` |
| N21 | `runtime/mix_live_replay.py` | `after replay: [(1, 'open', 8, 'last_seen 307 days before first_seen')]` · `next live flush …: resolved 1 alerts` |
| N22 | `runtime/ws_misc.py` | `Host: attacker.example -> 200` |
| N25, N26 | `runtime/ws_misc.py`, `runtime/api_probe.py` | `health for missing DB: 200 {'status': 'ok', …}` · `WS after_id=1e20: OverflowError` |
| N29 | `features/f05_clock.py` | `after 1 low-TSF outlier: resets=1 samples=81 skew_ppm=134455.8 (true 12.0)` · `interleaved low-TSF twin: resets=20 samples=1 estimate=None` |
| N30 | `features/f12_ie_and_ssid.py`, `detection/f10_env_unique_ie.py` | `WPS idle vs PBC pressed : 6ba1e13228ae74ba 3f0c56d683ffeb13` · `per-device WPS UUID=True; + OPEN … twin` → `(no alerts)` |
| N31, N32 | `features/f12_ie_and_ssid.py` | `HE(caps,op) vs EHT caps+MU-EDCA …: same hash? True` · `SSID b'Caf\xe9' -> 'Caf�'`, `SSID b'Caf\xe8' -> 'Caf�'` |
| N34 | `features/f16_stale_rate.py` | `evaluated 1 h after the storm ended: rate_per_s=50.0 …; events=0` |
| N35 | `features/f13_config_cross.py` | `accepted: window_size=20 < duplicate_bssid.min_samples=30; channels=(6, 15, 34, 196, 6)` |
| N36 | wywołanie w linii (08 §A) | `DisruptionFrame(… reason=0)` dla ramki z `FCfield=0x80` i `reason=7` |
| N39 | `detection/f05_karma.py` | `probe responses for ['HomeNet'] x40 each -> profile ssid='FreeWifi'` → `(no alerts)` |
| N40 | `detection/f08_retries.py` | `logical deauth frames sent: 12; frames counted: 96` → `targeted_unicast_burst … info` |
| N41 | `detection/f15_new_node_evil_twin.py` | `ALERT 00:11:22:cc:00:04 ssid='CorpNet' score=0.88 class=evil_twin modules=['environment_anomaly', 'identity_verification']` |
| N42 | `detection/f12_evaluation.py` | `classic_evil_twin expected=evil_twin ignored_non_target_alerts=[('00:11:22:aa:00:01', 'suspicious', 0.55)]`; RSSI std `0.0`, reszty `≈0.296 µs` |
| N45 | kod `AccessPointView.tsx:56-59` + `dashboard/views.test.tsx` | `ENROLL CMD: wiguard enroll --duration 120 --ssid "$(touch /tmp/pwned)"` |
| N53 | `dashboard/mutate.py`, wynik `dashboard/mutants.txt` | 23 × `SURVIVED`, 5 × `KILLED` (lista w pliku) |

## A. Wywołanie w linii (N36)

```python
from scapy.layers.dot11 import RadioTap, Dot11
from wiguard.features.frames import parse_frame
p = RadioTap()/Dot11(type=0, subtype=12, FCfield=0x80, addr1="ff:ff:ff:ff:ff:ff",
                     addr2="00:11:22:33:44:55", addr3="00:11:22:33:44:55")/(b"\x00"*4 + b"\x07\x00")
print(parse_frame(RadioTap(bytes(p))))   # -> DisruptionFrame(..., reason=0)
```

## B. Sprawdzenia na prawdziwych nagraniach (`me/realdata.py`)

Nagrania z pierwszej rundy (kanał 36, 150 s i hopping 38 kanałów, 120 s) pozostały poza repozytorium. Wynik (BSSID pseudonimizowane):

```
== ch36.pcap: packets=23345 FCS-flag=23345 badFCS=0 badFCS-beacons=0
  AP-2be741 1 fingerprint (1446 beacons)
  AP-2021d8 1 fingerprint (1456 beacons)
  beacon-only seq: max gap between beacons of one BSSID=0.2s; backward jumps={}
== hop.pcap: packets=1753 FCS-flag=1753 badFCS=0 badFCS-beacons=0
  7 BSSID, każdy: 1 fingerprint
  beacon-only seq: max gap between beacons of one BSSID=21.7s; backward jumps={}
```

TSFT (RadioTap `mac_timestamp`): min 710 201 µs w obu sesjach, max 149 959 374 µs (`max/2^32 = 0.035`). Licznik zaczyna się od zera przy wejściu w tryb monitor, więc szerokość licznika (W33) pozostaje nierozstrzygnięta.

## C. Czas systemowy

```
chronyc tracking: System time 0.000113593 s fast; Frequency 10.028 ppm slow; Skew 0.173 ppm
chrony.conf: makestep 1 3 · rtcsync · maxupdateskew 100.0
```
