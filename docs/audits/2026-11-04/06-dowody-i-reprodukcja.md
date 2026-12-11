# 06 — Dowody i reprodukcja

Wszystko poniżej wykonano 4.11.2026 (01:15–02:55 CET) na hoście autora. **Nie zmieniano kodu aplikacji, nie wykonywano merge, reset, stash ani commitów; nie nadawano żadnych ramek radiowych.** Karta Alfa była przełączana wyłącznie przez sam program (i raz ręcznie przywrócona po teście `SIGTERM`); `wlo1` pozostawał połączony przez cały czas. Wyniki identyfikujące sieci są pseudonimizowane (`AP-xxxxxx` = pierwsze 6 znaków SHA-256 BSSID; `AP-H` = router w mieszkaniu autora). Surowe nagrania nie trafiły do repozytorium.

## 1. Środowisko

| Element | Wartość |
|---|---|
| Kod | `git archive 4cdcbb8` (gałąź `origin/claude/thesis-review-implementation-td8t12`), `uv sync --frozen`, `npm ci` |
| Python / Node | 3.12.3 / 22.23.4; uv 0.13.7 |
| System | Pop!_OS (Ubuntu 24.04), kernel 7.2.6-76070206-generic, chrony (stratum 3, offset ~2 ms) |
| Karta | Alfa, USB `0bda:8812` RTL8812AU, sterownik `rtw_8812au` (DKMS, `/lib/modules/…/updates/dkms/`), firmware 52.14.0, USB 3 (5000M), `rtw_usb.switch_usb_mode=Y`, autosuspend wyłączony (`power/control=on`) |
| Regulacje | `country PL: DFS-ETSI` |
| Łącze hosta | `wlo1` (phy0), kanał 36 — inny PHY niż Alfa |

```bash
git archive 4cdcbb8 | tar -x -C "$SRC"
cd "$SRC" && uv sync --frozen && (cd dashboard && npm ci)
```

## 2. Bramki

```text
$ uv run pytest                       → 124 passed, 1 skipped in 15.41s
  (wcześniejszy przebieg z -q: 1 failed — tests/test_cli.py:41, AssertionError:
   '... 4 APs, 1\nopen alert(s).' — tekst Rich zawinięty przez długą ścieżkę)
$ uv run --with coverage coverage run --branch -m pytest && coverage report --include='src/*'
  TOTAL 2201 stmts, 158 miss, 402 branches, 51 partial → 91%
  capture/adapter.py 20%, runtime/sensor.py 31%, cli/commands.py 70%, capture/engine.py 80%
$ uv run ruff check src tests         → All checks passed!
$ uv run ruff format --check src tests → 54 files already formatted
$ uv run mypy                         → Success: no issues found in 40 source files
$ npm run lint / npm test / npm run build → OK / 5 passed / built (charts 365.5 kB, index 370.5 kB)
$ npm audit --omit=dev → 0 vulnerabilities;  npm audit → 3 moderate (dev)
```

## 3. Pomiary na żywo (wyłącznie odbiór)

### 3.1 Stały kanał 36, 150 s

```bash
wiguard scan --channels 36 --dwell 150 --duration 150 --save-pcap ch36.pcap --json > ch36.json
```

```text
frames: packets 23345, beacons 2902, probe_responses 29, disruption 0; hops 1, failed 0
2 BSSID (AP-H, dwa SSID jednego routera): 1471 i 1460 ramek, clock_skew −6.241 / −6.456 ppm,
residual 30.8 / 34.0 µs, 1 fingerprint IE każdy, backward_jumps 7 / 9; alerts: []
```

`inspect_pcap.py ch36.pcap` (skrypt w §12):

```text
== AP-2be741 frames=1460 beacons=1446 probe_resp=14
  backward jumps all-frames: 9  beacons-only: 0
  jump transitions (prev->cur kind): {('beacon', 'probe_response'): 9}
  distinct IE hashes beacon: 1  probe_resp: 1  probe==beacon: False
  host-clock fit: skew=-6.379 ppm resid_sd=39.9 us n=1460
  radiotap-TSFT fit: skew=-7.831 ppm resid_sd=4.8 us  TSFT wraps=0 max=149908173
  host clock vs adapter TSFT: -1.452 ppm resid_sd=39.2 us
  300-sample windows host clock: n=24 min=-8.11 max=-5.46 sd=0.71 ppm
== AP-2021d8 frames=1471 beacons=1456 probe_resp=15
  backward jumps all-frames: 7  beacons-only: 0
  jump transitions (prev->cur kind): {('beacon', 'probe_response'): 7}
  host-clock fit: skew=-6.394 ppm resid_sd=41.0 us n=1471
  radiotap-TSFT fit: skew=-7.832 ppm resid_sd=4.8 us  TSFT wraps=0 max=149959374
  host clock vs adapter TSFT: -1.438 ppm resid_sd=40.4 us
```

`clock_windows.py ch36.pcap` (dla obu BSSID praktycznie identycznie):

```text
okno 50 próbek:  host sd=4.046 range=24.941 ppm   | TSFT sd=0.474 range=2.827 ppm
okno 300 próbek: host sd=0.734 range=2.884 ppm    | TSFT sd=0.261 range=0.924 ppm
```

`enroll_split.py ch36.pcap work/` — enrollment z pierwszych 60 s, analiza całości:

```text
full capture vs 60 s enrollment: [('AP-H/1', 'info', 0.42, ('sequence_backward_jump',)),
                                  ('AP-H/2', 'info', 0.42, ('sequence_backward_jump',))]
AP-H/1 50-sample windows with |delta| >= 5 ppm: 362 / 1421
AP-H/2 50-sample windows with |delta| >= 5 ppm: 331 / 1410
```

### 3.2 Domyślny hopping (38 kanałów), 120 s

```bash
/usr/bin/time -v wiguard scan --duration 120 --save-pcap hop.pcap --json > hop.json
```

```text
Elapsed 2:00.75, CPU 6%, max RSS 65.5 MB, nowe rozłączenia USB: 0
frames: packets 1753, beacons 282, probe_responses 4; hops 206, failed_hops 0 (także kanały DFS)
7 APs, 4 z estymatą zegara; alerts: []
AP-31f820 [44]  29 ramek  −86 dBm  BI 100
AP-14e7f3 [6]   58 ramek  −33 dBm  BI 250  skew −6.432   (AP-H, 2,4 GHz)
AP-2021d8 [36]  62 ramek  −68 dBm  BI 100  skew −6.436   (AP-H, 5 GHz)
AP-601a2b [1]    1 ramka  −42 dBm  BI 100
AP-92163d [60]  23 ramek  −91 dBm  BI 100
AP-4dee1b [6]   59 ramek  −34 dBm  BI 250  skew −6.147   (AP-H, 2,4 GHz)
AP-2be741 [36]  54 ramek  −67 dBm  BI 100  skew −6.505   (AP-H, 5 GHz)
```

`inspect_pcap.py hop.pcap`: reszty host 36,6–111,7 µs vs TSFT 3,8–4,8 µs; skew TSFT −7,898 (2,4 GHz) vs −7,827/−7,831 (5 GHz); TSFT bez spadków przez cały przebieg (2,5 s → 120 s), maksymalna różnica kroku host−TSFT 4,7 ms; wszystkie skoki sekwencji ponownie przy przejściach beacon↔probe response.

`dual_band.py hop.pcap <PREFIKS_SSID>` — dwa BSSID sieci AP-H (2,4 i 5 GHz) + kopia podsumowania 5 GHz jako drugi legalny AP tej sieci:

```text
[((6,), 250, 'e5ff917d', (0, 1, 3, 7, 42, 45, 48, 50, 61, 74, 127, 191, 192, 221)),
 ((36,), 100, '2c3e58d3', (0, 1, 3, 7, 45, 48, 61, 127, 191, 192, 195, 221))]
AP-H 2,4 GHz: [('same_ssid_ie_fingerprint_outlier', 'high'), ('same_ssid_beacon_interval_outlier', 'medium')]
→ suspicious 0.6
```

### 3.3 Sensor → SQLite → API (5 kanałów, 40 s)

```text
/api/health 200 (56 ms) · /api/sensor 200 · /api/stats 200 · /api/aps 200 (2114 B) · /api/alerts 200 · /api/timeline 200
/api/sensor w trakcie: state=online, age 4.46 s, hops 17;   8 zapisów flush; 6 AP; 0 alertów
log API: brak "database is locked"/błędów; po zakończeniu: Alfa type managed, wlo1 connected
```

## 4. Symulacja hoppingu z repozytorium

```text
$ uv run python experiments/hopping_simulation.py
Twin from 60 s, deauth storm from 120 s; hop slot = 0.05 s settle + 0.5 s dwell.
no hopping (every frame): heard 5859 home beacons, 5273 twin beacons, 3000 deauth frames
     65.2 s  alert_opened     02:de:ad:be:ef:01  … not an enrolled AP … Worth checking.
    125.4 s  alert_escalated  02:de:ad:be:ef:01  … Independent signals agree: this is likely an Evil Twin.
    125.4 s  alert_opened     00:11:22:aa:00:01  … has its clients disconnected by a deauthentication storm. Worth checking.
3 channels (1, 6, 11): heard 1777 home beacons, 1596 twin beacons, 900 deauth frames
     67.0 s  alert_opened / 127.9 s alert_escalated (evil twin) / 127.9 s alert_opened (ofiara)
38 channels (default): heard 142 home beacons, 126 twin beacons, 75 deauth frames
    107.3 s  alert_opened     02:de:ad:be:ef:01  … Worth checking.        ← brak burzy, brak eskalacji
```

## 5. Reprodukcje logiczne (`repro.py`, z katalogu checkoutu)

```text
R1 double counting: trusted AP of a 3-AP SSID changes only its IE fingerprint
    [('01', 'evil_twin', 0.88, ('ie_fingerprint_changed', 'same_ssid_ie_fingerprint_outlier'))]
R2 legitimate channel change 6 -> 11 -> 6 inside one window
    [('suspicious', 0.7, ('duplicate_bssid_channel_conflict',))]
R3 enrollment without --ssid also trusts neighbours; new BSSID of a neighbour's SSID
    [('suspicious', 0.7, ('unknown_bssid_for_trusted_ssid',))]
R4 sequence counter is cumulative
    right after restart: [('info', ('sequence_backward_jump',))]
    an hour later, still: [('info', ('sequence_backward_jump',))]
R5 dominant IE over the whole process lifetime: 400 mixed frames (200 twin) → no alert
R7 evaluate() cost: 50 APs 23 ms · 200 APs 95 ms · 500 APs 237 ms
```

`incident_peak.py`:

```text
current verdict: [('suspicious', 0.7)]
stored: evil_twin 0.865 ['deauth_storm', 'identity_verification'] ['identity_verification'] … Worth checking.
```

Pamięć stanu potoku (tracemalloc): 200 AP × 300 ramek → 19,1 MB ≈ **95 kB/AP**.

## 6. Weryfikacja ustaleń poprzedniego audytu

Skrypt: `verify_prev.py`.

```text
F05 (wariant: 2 nieobecne + 1 świeży AP)   → [('03', ('same_ssid_ie_fingerprint_outlier',))] suspicious 0.6
    (wariant 2 nieobecne + 2 świeże → brak większości, brak zdarzeń)
F10 beacony t=0 i t=20, step 5             → flush times: [20.0, 20.0]
F12 dwa źródła identity, 3 identyczne zapisy → detection_events: 6
F14 odbiór ch6, DS=11                       → 11
F15 jeden znacznik +10 ms w 50 próbkach     → skew=-230.57 ppm r2=0.9999992
F16 YAML 'false' jako korzeń                → accepted -> WiGuardConfig
F17 plik nie-SQLite jako baza               → /api/stats -> 500
F18 WS z Origin https://evil.example        → foreign origin got 2 timeline entries
F19 SSID =HYPERLINK(...)                    → 00:11:22:33:44:55,"=HYPERLINK(""http://x"")",6,20,…
F22 enroll, potem enroll --ssid Typo        → profiles in file: 1 → 0
F24 README "Node 20+"; react-router engines ">=22.22.0"; vitest "^22.12.0 || ^24 || >=26"; npm audit: 3 moderate
F26 git check-ignore (4cdcbb8): data/evaluations/run.db NOT-ignored, report.json NOT-ignored, data/raw/a.pcap ignored
WS + SIGTERM: "Waiting for background tasks to complete" — API żyje 6 s po SIGTERM przy bezczynnym kliencie WS
```

## 7. Karta i sensor

```text
# nieudany start
$ wiguard sensor --iface doesnotexist0 --state-path fail.db --duration 5
wiguard: network interface 'doesnotexist0' does not exist            (exit=1)
_sensor_status(...) → online {'hops': 0, 'failed_hops': 0, 'packets': 0, ...}

# SIGTERM w trakcie scan (Alfa)
during: type monitor
exit=143
after SIGTERM: type monitor          ← brak przywrócenia
restored manually: type managed;  wlo1: connected

# monitor_fail_mock.py
raised: iw failed
commands issued: ['ip link set wlxTEST down', 'iw dev wlxTEST set type monitor']   ← brak restore
```

## 8. Współbieżność SQLite (`sqlite_stress.py`)

```text
flushes=252 median=39ms max=132ms; reads=1473 p50=24.2ms p99=81.0ms max=150ms errors=0
(powtórzenie: flushes=232 median=41ms max=145ms reads=1565 p50=23.5ms p99=77.3ms errors=0)
```

## 9. Dashboard w przeglądarce

```bash
wiguard enroll --pcap tests/pcap_fixtures/synthetic/enroll_home.pcap --output demo/profiles.json
wiguard replay tests/pcap_fixtures/synthetic/classic_evil_twin.pcap --profiles demo/profiles.json --state-path demo/state.db --step 1
wiguard api --profiles demo/profiles.json --state-path demo/state.db &       # :8765
(cd dashboard && npx vite preview --port 5173 --strictPort) &
google-chrome --headless=new --no-sandbox --virtual-time-budget=6000 --dump-dom http://localhost:5173/{,alerts,aps,system,activity}
google-chrome --headless=new --no-sandbox --virtual-time-budget=6000 --window-size=1400,900 --screenshot=alerts.png http://localhost:5173/alerts/1
```

Wszystkie 5 widoków: DOM 8–13 kB, obecny werdykt „Evil Twin”, brak komunikatu „Cannot read the WiGuard API”. Dane syntetyczne (fixture `HomeNet`).

![Widok alertów](img/dashboard-alerts.png)

Zaufany AP `00:11:22:aa:00:01` (ofiara burzy) ma status „Suspicious” (W09); wynik pokazany jako „87/100” (W29).

![390 px](img/dashboard-mobile-390px.png)

Na 390 px nawigacja i tabela przewijają się poziomo (W30).

## 10. Stabilność USB karty

```text
$ dmesg | grep -c 'usb 4-4: USB disconnect'                         → 198 linii (od startu systemu 3.11 16:42)
$ dmesg | grep rtw_8812au | sort | uniq -c
    171  Firmware version 52.14.0, H2C version 0        ← 171 inicjalizacji karty
    116  entered promiscuous mode                       ← sesje sniff (głównie poprzedni audyt)
      6  failed to download firmware / failed to validate firmware / failed to leave ips state
$ dmesg -T | grep 'USB disconnect'   (okno bez żadnego przechwytywania)
    02:06:32, 02:06:43, 02:06:54, 02:09:08, 02:09:26 (+ failed to validate firmware), 02:09:36,
    02:11:51, 02:12:32, 02:12:34, 02:12:45, 02:12:56, 02:13:39
$ cat /sys/module/rtw_usb/parameters/switch_usb_mode → Y;  /sys/bus/usb/devices/4-4/speed → 5000
```

Podczas moich trzech sesji przechwytywania (łącznie ~5 min): 0 nowych rozłączeń.

## 11. Wstrzyknięcie znaczników przez SSID

```text
$ python rich_markup.py m.pcap && wiguard analyze m.pcap
…
MarkupError: closing tag '[/]' at position 0 has nothing to close          (exit=1)
```

## 12. Skrypty

Uruchamiać z katalogu checkoutu `4cdcbb8` interpreterem z `.venv` (np. `.venv/bin/python skrypt.py …`); skrypty z `sys.path.insert(0, "tests")` korzystają z `tests/builders.py`.

### `inspect_pcap.py`

```python
"""Audit helper: per-BSSID analysis of a real capture (sequence, TSF clocks, IE)."""
import hashlib, sys, statistics as st
from collections import defaultdict
from scapy.utils import PcapReader
from scapy.layers.dot11 import RadioTap
from wiguard.features import parse_frame, fit_line, is_backward_jump

def anon(b): return "AP-" + hashlib.sha256(b.encode()).hexdigest()[:6]
rows = defaultdict(list)
for p in PcapReader(sys.argv[1]):
    f = parse_frame(p)
    if f is None or f.kind not in ("beacon", "probe_response"): continue
    tsft = getattr(p[RadioTap], "mac_timestamp", None) if p.haslayer(RadioTap) else None
    rows[f.bssid].append((f.timestamp, f.kind, f.sequence_number, f.ap_tsf_us, tsft, f.ie.hash))
for bssid, r in rows.items():
    if len(r) < 50: continue
    print(f"== {anon(bssid)} frames={len(r)} beacons={sum(k=='beacon' for _,k,*_ in r)} probe_resp={sum(k=='probe_response' for _,k,*_ in r)}")
    # backward jumps: all frames vs beacons only
    def jumps(seq):
        return sum(is_backward_jump(a, b) for a, b in zip(seq, seq[1:]))
    allseq = [s for _, _, s, *_ in r]
    bseq = [s for _, k, s, *_ in r if k == "beacon"]
    print("  backward jumps all-frames:", jumps(allseq), " beacons-only:", jumps(bseq))
    trans = [(r[i][1], r[i+1][1]) for i in range(len(r)-1) if is_backward_jump(r[i][2], r[i+1][2])]
    print("  jump transitions (prev->cur kind):", {t: trans.count(t) for t in set(trans)})
    print("  distinct IE hashes beacon:", len({h for _, k, *_, h in r if k=='beacon'}), " probe_resp:", len({h for _, k, *_, h in r if k=='probe_response'}),
          " probe==beacon:", {h for _, k, *_, h in r if k=='probe_response'} <= {h for _, k, *_, h in r if k=='beacon'})
    b = [(t, tsf, rt) for t, k, s, tsf, rt, h in r if tsf is not None]
    x0, y0 = b[0][0]*1e6, b[0][1]
    fit = fit_line([t*1e6-x0 for t,_,_ in b], [tsf-y0 for _,tsf,_ in b])
    print(f"  host-clock fit: skew={fit.skew_ppm:+.3f} ppm resid_sd={fit.residual_stddev_us:.1f} us n={fit.samples}")
    if all(rt is not None for *_, rt in b):
        rts = [rt for *_, rt in b]
        wraps = sum(1 for a, c in zip(rts, rts[1:]) if c < a)
        fit2 = fit_line([rt-rts[0] for rt in rts], [tsf-y0 for _,tsf,_ in b])
        print(f"  radiotap-TSFT fit: skew={fit2.skew_ppm:+.3f} ppm resid_sd={fit2.residual_stddev_us:.1f} us  TSFT wraps={wraps} max={max(rts)}")
        # host clock vs adapter TSFT: relative drift of host clock to adapter
        fit3 = fit_line([rt-rts[0] for rt in rts], [t*1e6-x0 for t,_,_ in b])
        print(f"  host clock vs adapter TSFT: {fit3.skew_ppm:+.3f} ppm resid_sd={fit3.residual_stddev_us:.1f} us")
    # windowed estimator like ClockSkewEstimator (300 samples) host clock
    W = 300; est = []
    for i in range(0, len(b)-W, 50):
        w = b[i:i+W]; xx0, yy0 = w[0][0]*1e6, w[0][1]
        est.append(fit_line([t*1e6-xx0 for t,_,_ in w],[tsf-yy0 for _,tsf,_ in w]).skew_ppm)
    if est: print(f"  300-sample windows host clock: n={len(est)} min={min(est):+.2f} max={max(est):+.2f} sd={st.pstdev(est):.2f} ppm")
```

### `clock_windows.py`

```python
"""Skew stability in sliding windows: host clock vs RadioTap TSFT. Usage: clock_windows.py capture.pcap"""
import sys, statistics as st
from collections import defaultdict
from scapy.utils import PcapReader
from scapy.layers.dot11 import RadioTap
from wiguard.features import parse_frame, fit_line
r = defaultdict(list)
for p in PcapReader(sys.argv[1]):
    f = parse_frame(p)
    if f and f.kind == "beacon":
        r[f.bssid].append((f.timestamp * 1e6, p[RadioTap].mac_timestamp, f.ap_tsf_us))
for bssid, v in r.items():
    for W in (50, 300):
        for name, idx in (("host", 0), ("tsft", 1)):
            e = [fit_line([s[idx] - w[0][idx] for s in w], [s[2] - w[0][2] for s in w]).skew_ppm
                 for w in (v[i:i + W] for i in range(0, len(v) - W, 25))]
            print(bssid[-2:], W, name, f"sd={st.pstdev(e):.3f} range={max(e) - min(e):.3f} ppm n={len(e)}")
```

### `enroll_split.py`

```python
"""Enroll on the first 60 s of a real capture, analyse the whole capture; count 50-sample clock windows over 5 ppm.
Usage: enroll_split.py capture.pcap workdir"""
import sys
from pathlib import Path
from collections import defaultdict
from scapy.utils import PcapReader, PcapWriter
from wiguard.config import WiGuardConfig
from wiguard.analysis import analyze_pcap
from wiguard.detection import enroll
from wiguard.features import parse_frame, fit_line
src, work = sys.argv[1], Path(sys.argv[2]); a = work / "enroll60.pcap"
w = PcapWriter(str(a)); t0 = None
for p in PcapReader(src):
    t0 = t0 or float(p.time)
    if float(p.time) - t0 < 60: w.write(p)
w.close()
cfg = WiGuardConfig()
prof = enroll(analyze_pcap(a, cfg, trusted_profiles=[]).access_points, min_frames=50)
r = analyze_pcap(src, cfg, trusted_profiles=prof)
print("full capture vs 60 s enrollment:", [(x.bssid[-2:], x.classification.value, x.score, x.signal_names) for x in r.alerts])
v = defaultdict(list)
for p in PcapReader(src):
    f = parse_frame(p)
    if f and f.ap_tsf_us: v[f.bssid].append((f.timestamp * 1e6, f.ap_tsf_us))
for pr in prof:
    s = v[pr.bssid]; bad = tot = 0
    for i in range(len(s) - 50):
        win = s[i:i + 50]
        k = fit_line([x - win[0][0] for x, _ in win], [y - win[0][1] for _, y in win]).skew_ppm
        tot += 1; bad += abs(k - pr.clock_skew_ppm) >= 5
    print(pr.bssid[-2:], "50-sample windows with |delta| >= 5 ppm:", bad, "/", tot)
```

### `dual_band.py`

```python
"""Environment detector on a real dual-band network plus one more 5 GHz BSSID of the same model.
Usage: dual_band.py hopping-capture.pcap SSID_PREFIX"""
import sys
from dataclasses import replace
from wiguard.config import WiGuardConfig
from wiguard.analysis import analyze_pcap
from wiguard.detection import EnvironmentAnomalyDetector
from wiguard.correlation import CorrelationEngine
r = analyze_pcap(sys.argv[1], WiGuardConfig(), trusted_profiles=[])
aps = [a for a in r.access_points if a.ssid.startswith(sys.argv[2])]
print([(a.channels, a.timing.beacon_interval_tu, a.dominant_ie_fingerprint[:8], a.ie_ids) for a in aps])
five = next(a for a in aps if a.channels[0] > 14)
events = EnvironmentAnomalyDetector().evaluate(aps + [replace(five, bssid="02:00:00:00:00:01")])
for e in events: print(e.bssid[-5:], [(s.name, s.severity.value) for s in e.signals])
print([(a.bssid[-5:], a.classification.value, a.score) for a in CorrelationEngine().correlate(events, ssid_of={})])
```

### `repro.py`

```python
"""Audit reproductions. Run from the checkout root: python repro.py"""
import sys, time, tempfile
from pathlib import Path
from dataclasses import replace
sys.path.insert(0, "tests")
from builders import beacon, ie, deauth, START
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.detection import enroll, IdentityVerifier, DuplicateBSSIDDetector
from wiguard.features import APTracker
from wiguard.correlation import CorrelationEngine, Classification

cfg = WiGuardConfig()
def run(frames, profiles=()):
    p = DetectionPipeline(cfg, profiles)
    for f in frames: p.add_frame(f)
    return p.evaluate()

def corp(i, n, fp, start=0):
    return beacon(start + i, bssid=f"00:11:22:cc:00:0{n}", ssid="CorpNet", fingerprint=fp, skew_ppm=n)

print("R1 double counting: trusted AP of a 3-AP SSID changes only its IE fingerprint (e.g. firmware update)")
base = [corp(i, n, ie("a")) for i in range(80) for n in (1, 2, 3)]
prof = enroll(run(base).access_points, min_frames=50)
after = [corp(i, n, ie("b") if n == 1 else ie("a"), start=1000) for i in range(80) for n in (1, 2, 3)]
r = run(after, prof)
print("   ", [(a.bssid[-2:], a.classification.value, a.score, a.signal_names) for a in r.alerts])

print("R2 legitimate channel change 6 -> 11 -> 6 inside one window (e.g. DFS/ACS)")
frames = [beacon(i, channel=6) for i in range(40)] + [beacon(i, channel=11) for i in range(40, 80)] + [beacon(i, channel=6) for i in range(80, 120)]
r = run(frames)
print("   ", [(a.classification.value, a.score, a.signal_names) for a in r.alerts])

print("R3 enrollment without --ssid also trusts neighbours; a new BSSID of a neighbour's SSID (e.g. ISP hotspot)")
neigh = [beacon(i, bssid="aa:00:00:00:00:01", ssid="ISP-Hotspot") for i in range(80)]
prof = enroll(run(neigh).access_points, min_frames=50)
r = run([beacon(i, bssid="aa:00:00:00:00:02", ssid="ISP-Hotspot") for i in range(80)], prof)
print("   ", [(a.classification.value, a.score, a.signal_names) for a in r.alerts])

print("R4 sequence counter is cumulative: enrollment 60 frames w/o restart, then one AP reboot during 24 h")
prof = enroll(run([beacon(i) for i in range(60)]).access_points, min_frames=50)
p = DetectionPipeline(cfg, prof)
for i in range(60): p.add_frame(beacon(i))
for i in range(60): p.add_frame(beacon(100 + i, sequence_number=i))  # restart: seq from 0
ev_now = p.evaluate()
for i in range(36000, 36060): p.add_frame(beacon(i, sequence_number=(i + 2000) % 4096))  # one hour later? keep going forward
late = p.evaluate(now=START + 36060 * 0.1024, evidence_window=300)
print("    right after restart:", [(a.classification.value, a.signal_names) for a in ev_now.alerts])
print("    an hour later, still:", [(a.classification.value, a.signal_names) for a in late.alerts])

print("R5 dominant IE is computed over the whole process lifetime: twin on same BSSID with new IE")
p = DetectionPipeline(cfg, enroll(run([beacon(i) for i in range(80)]).access_points, min_frames=50))
for i in range(3000): p.add_frame(beacon(i))  # 5 min of legit history
t0 = 3000
for k in range(400):  # twin alternates with original, different IE, same TSF (no clock split)
    p.add_frame(beacon(t0 + k, fingerprint=ie("twin") if k % 2 else ie()))
r = p.evaluate()
print("    after 400 mixed frames (200 twin):", [(a.classification.value, a.signal_names) for a in r.alerts] or "no alert")

print("R6 incident record: classification only escalates, explanation/evidence are overwritten")
from wiguard.runtime import StateWriter
with tempfile.TemporaryDirectory() as d:
    w = StateWriter.open(Path(d) / "s.db")
    twin = [beacon(i) for i in range(60)] + [beacon(i, bssid="02:de:ad:be:ef:01", channel=11) for i in range(60)]
    prof = enroll(run([beacon(i) for i in range(60)]).access_points, min_frames=50)
    p = DetectionPipeline(cfg, prof)
    for f in twin: p.add_frame(f)
    for i in range(200): p.add_frame(deauth(START + 7 + i * 0.02))
    w.record(p.evaluate(), observed_at=START + 20, resolve_after=300)
    w.record(p.evaluate(now=START + 400, evidence_window=300), observed_at=START + 400, resolve_after=300)
    for a in w.alerts():
        print("   ", a["bssid"][-2:], a["classification"], a["score"], "|", a["explanation"][-60:])

print("R7 evaluate() cost (pure-Python fits), 300-sample windows")
for n_ap in (50, 200, 500):
    p = DetectionPipeline(cfg)
    for n in range(n_ap):
        b = f"10:00:00:00:{n // 256:02x}:{n % 256:02x}"
        for i in range(300): p.add_frame(beacon(i, bssid=b, ssid=f"N{n}"))
    t = time.perf_counter(); p.evaluate(); dt = time.perf_counter() - t
    print(f"    {n_ap} APs: evaluate {dt*1000:.0f} ms")
```

### `incident_peak.py`

```python
"""Stored incident keeps the peak verdict but replaces evidence/explanation (run from checkout root)."""
import sys, tempfile
from pathlib import Path
sys.path.insert(0, "tests")
from builders import beacon, deauth, START
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.detection import enroll
from wiguard.runtime import StateWriter
cfg = WiGuardConfig(); base = DetectionPipeline(cfg)
for i in range(60): base.add_frame(beacon(i))
p = DetectionPipeline(cfg, enroll(base.evaluate().access_points, min_frames=50)); TWIN = "02:de:ad:be:ef:01"
with tempfile.TemporaryDirectory() as d:
    w = StateWriter.open(Path(d) / "s.db")
    for i in range(100): p.add_frame(beacon(i)); p.add_frame(beacon(i, bssid=TWIN, channel=11))
    for i in range(200): p.add_frame(deauth(START + 3 + i * 0.02))
    w.record(p.evaluate(now=START + 12, evidence_window=300), observed_at=START + 12, resolve_after=300)
    for i in range(100, 6000): p.add_frame(beacon(i, bssid=TWIN, channel=11))
    now = START + 6000 * 0.1024; r = p.evaluate(now=now, evidence_window=300)
    print("current verdict:", [(a.classification.value, a.score) for a in r.alerts if a.bssid == TWIN])
    w.record(r, observed_at=now, resolve_after=300)
    a = next(x for x in w.alerts() if x["bssid"] == TWIN)
    print("stored:", a["classification"], a["score"], a["modules"], sorted({e["module"] for e in a["evidence"]}), a["explanation"][-40:])
```

### `verify_prev.py`

```python
import sys, tempfile, json, sqlite3
from pathlib import Path
sys.path.insert(0, "tests")
from builders import beacon, ie, deauth, START
from wiguard.config import WiGuardConfig, load_config, ConfigError
from wiguard.pipeline import DetectionPipeline
from wiguard.detection import enroll
from wiguard.runtime import StateWriter, replay_pcap
from wiguard.features import parse_frame
cfg = WiGuardConfig()
tmp = Path(tempfile.mkdtemp())

print("F05 absent peers decide the majority")
p = DetectionPipeline(cfg)
for i in range(60):
    for n in (1, 2): p.add_frame(beacon(i, bssid=f"00:11:22:cc:00:0{n}", ssid="Corp", fingerprint=ie("a")))
for i in range(36000, 36060):
    p.add_frame(beacon(i, bssid="00:11:22:cc:00:03", ssid="Corp", fingerprint=ie("new")))
    p.add_frame(beacon(i, bssid="00:11:22:cc:00:04", ssid="Corp", fingerprint=ie("new")))
r = p.evaluate(now=START + 36060 * 0.1024, evidence_window=300)
print("   ", [(e.bssid[-2:], e.signal_names) for e in r.events] or "no events",
      "(2 legit APs gone for an hour vs 2 fresh legit APs)")

print("F10 replay schedule: beacons at t=0 and t=20, step 5")
from scapy.utils import wrpcap
from wiguard.evaluation.synthetic import HOME
pk = [HOME.beacon(START, sequence=0), HOME.beacon(START + 20, sequence=1)]
wrpcap(str(tmp / "gap.pcap"), pk)
with StateWriter.open(tmp / "gap.db") as w:
    import wiguard.runtime.replay as rp
    seen = []
    orig = w.record
    w.record = lambda result, observed_at, resolve_after: (seen.append(observed_at - START), orig(result, observed_at=observed_at, resolve_after=resolve_after))[1]
    replay_pcap(tmp / "gap.pcap", cfg, w, step_seconds=5)
print("    flush times:", seen)

print("F12 event dedupe by module+BSSID: two identity sources on one BSSID")
prof = enroll([s for s in (lambda q: (q.evaluate().access_points))((lambda q: ([q.add_frame(beacon(i)) for i in range(60)], q)[1])(DetectionPipeline(cfg)))], min_frames=50)
p = DetectionPipeline(cfg, prof)
for i in range(60): p.add_frame(beacon(i, fingerprint=ie("b")))       # profile drift (IE changed)
for i in range(60, 120): p.add_frame(beacon(i, fingerprint=ie("b"), channel=6 if i % 2 else 1))  # + channel conflict
with StateWriter.open(tmp / "dd.db") as w:
    for k in range(3): w.record(p.evaluate(), observed_at=START + 20 + k * 5, resolve_after=300)
    print("    detection_events rows after 3 identical flushes:", w._scalar("SELECT count(*) FROM detection_events"))

print("F14 advertised channel overrides the receive channel")
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt
pkt = RadioTap(present="Channel", ChannelFrequency=2437, ChannelFlags="2GHz+CCK") / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=HOME.bssid, addr3=HOME.bssid) / Dot11Beacon() / Dot11Elt(ID=0, info=b"x") / Dot11Elt(ID=3, info=bytes([11]))
pkt = RadioTap(bytes(pkt)); pkt.time = START
print("    received on ch6, DS says 11 ->", parse_frame(pkt).channel)

print("F15 one late host timestamp (10 ms) in 50 samples")
from wiguard.features import ClockSkewEstimator
c = ClockSkewEstimator(min_samples=50)
for i in range(50): c.add(START + i * 0.1024 + (0.010 if i == 49 else 0), int(1e9 + i * 102400))
f = c.estimate(); print(f"    skew={f.skew_ppm:.2f} ppm r2={f.r_squared:.7f}")

print("F16 YAML 'false' as root")
(tmp / "c.yaml").write_text("false\n")
try: print("    accepted ->", type(load_config(tmp / "c.yaml")).__name__)
except ConfigError as e: print("    rejected", e)

print("F17 a non-SQLite file as state DB")
(tmp / "junk.db").write_bytes(b"not a database" * 100)
from fastapi.testclient import TestClient
from wiguard.api import create_app
cl = TestClient(create_app(cfg, state_path=tmp / "junk.db"), raise_server_exceptions=False)
print("    /api/stats ->", cl.get("/api/stats").status_code)

print("F18 WebSocket accepts a foreign Origin")
with StateWriter.open(tmp / "ws.db") as w:
    q = DetectionPipeline(cfg)
    for i in range(200): q.add_frame(deauth(START + i * 0.02))
    w.record(q.evaluate(), observed_at=START + 5, resolve_after=300)
cl = TestClient(create_app(cfg, state_path=tmp / "ws.db"))
with cl.websocket_connect("/api/live?after_id=0", headers={"Origin": "https://evil.example"}) as ws:
    print("    foreign origin got", len(ws.receive_json()), "timeline entries")

print("F19 CSV formula from an SSID")
with StateWriter.open(tmp / "csv.db") as w:
    q = DetectionPipeline(cfg)
    for i in range(20): q.add_frame(beacon(i, ssid="=HYPERLINK(\"http://x\")"))
    w.record(q.evaluate(), observed_at=START, resolve_after=300)
print("   ", TestClient(create_app(cfg, state_path=tmp / "csv.db")).get("/api/export/aps.csv").text.splitlines()[1][:60])

print("F22 enrollment that matches nothing overwrites the file with an empty list")
from wiguard.cli import main
pfile = tmp / "prof.json"
for args in (["enroll", "--pcap", "tests/pcap_fixtures/synthetic/enroll_home.pcap", "--output", str(pfile)],
             ["enroll", "--pcap", "tests/pcap_fixtures/synthetic/enroll_home.pcap", "--output", str(pfile), "--ssid", "Typo"]):
    try: main(args)
    except SystemExit: pass
    print("    profiles in file:", len(json.loads(pfile.read_text())["profiles"]))
```

### `monitor_fail_mock.py`

```python
"""Simulated failure of `iw ... set type monitor`: which commands run, is the adapter restored?"""
import subprocess
from wiguard.capture import adapter, ChannelHoppingCapture, AdapterError
from wiguard.config import CaptureSettings
calls = []
def fake_run(*argv, check=True):
    calls.append(" ".join(argv))
    rc = 1 if argv[:2] == ("iw", "dev") and "monitor" in argv else 0
    if check and rc: raise AdapterError("iw failed")
    return subprocess.CompletedProcess(argv, rc, "", "")
adapter._run = fake_run
cap = ChannelHoppingCapture(CaptureSettings(interface="wlxTEST", internal_interface="wlo1"))
cap.adapter.preflight = lambda **_: None
try: cap.run(lambda p: None, duration_seconds=1)
except AdapterError as e: print("raised:", e)
print("commands issued:", calls)
```

### `sqlite_stress.py`

```python
"""1 writer (200 APs per flush) + 4 read-only readers for 10 s. Usage: sqlite_stress.py db_path (run from checkout root)"""
import sys, threading, time
from pathlib import Path
sys.path.insert(0, "tests")
from builders import beacon
from wiguard.config import WiGuardConfig
from wiguard.pipeline import DetectionPipeline
from wiguard.runtime import StateWriter, StateReader
p = DetectionPipeline(WiGuardConfig())
for n in range(200):
    for i in range(60): p.add_frame(beacon(i, bssid=f"10:00:00:00:00:{n:02x}", ssid=f"N{n}"))
res = p.evaluate(); db = Path(sys.argv[1]); db.unlink(missing_ok=True)
w = StateWriter.open(db); stop = False; lat, errs, wt = [], [], []
def writer():
    t = 1.0
    while not stop:
        a = time.perf_counter(); w.record(res, observed_at=t, resolve_after=300); wt.append(time.perf_counter() - a); t += 1
def reader():
    while not stop:
        a = time.perf_counter()
        try:
            with StateReader.open(db) as r: r.access_points(); r.stats()
        except Exception as e: errs.append(repr(e))
        lat.append(time.perf_counter() - a)
ts = [threading.Thread(target=writer)] + [threading.Thread(target=reader) for _ in range(4)]
[t.start() for t in ts]; time.sleep(10); stop = True; [t.join() for t in ts]; lat.sort(); wt.sort()
print(f"flushes={len(wt)} median={wt[len(wt)//2]*1e3:.0f}ms max={wt[-1]*1e3:.0f}ms reads={len(lat)} "
      f"p50={lat[len(lat)//2]*1e3:.1f}ms p99={lat[int(len(lat)*.99)]*1e3:.1f}ms errors={len(errs)}")
```

### `rich_markup.py`

```python
"""Write a pcap whose SSIDs contain Rich markup. Usage: rich_markup.py out.pcap ; then: wiguard analyze out.pcap"""
import sys
from dataclasses import replace
from scapy.utils import wrpcap
from wiguard.evaluation.synthetic import HOME, START
a = replace(HOME, ssid="[/]Free WiFi")
b = replace(HOME, bssid="00:11:22:aa:00:02", ssid="[bold red blink]PAY HERE[/]")
wrpcap(sys.argv[1], a.beacons(start=START, count=20) + b.beacons(start=START, count=20))
```
