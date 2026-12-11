# Rekomendowana architektura docelowa — 04.11.2026

> Część 4 z 5 niezależnego audytu z 04.11.2026. Pozostałe części:
> [1. kod i testy](2026-11-04-01-audyt-kodu-i-testow.md) ·
> [2. architektura i zależności](2026-11-04-02-architektura-i-zaleznosci.md) ·
> [3. porównanie z poprzednim audytem](2026-11-04-03-porownanie-z-poprzednim-audytem.md) ·
> [5. plan zmian P0/P1/P2](2026-11-04-05-plan-zmian-p0-p2.md).

Priorytety, w tej kolejności:

1. poprawność i wiarygodność wyników,
2. prostota,
3. testowalność,
4. utrzymanie,
5. rozszerzalność,
6. wydajność.

Projekt **ewoluuje z obecnego kodu**: nie jest to przepisanie od zera. Obecny szkielet jest dobry (część 2, §1); zmieniają się semantyka cech, jednostka korelacji, model alertu, przechwytywanie i zapis przebiegów. Każdą decyzję opisuję tak, żeby dało się ją obronić: problem, wybór, odrzucone alternatywy, dowód.

## 1. Zasady

1. **Pasywność bez wyjątków w Blue.** Sensor nigdy nie nadaje. Funkcje laboratoryjne (Red) żyją w osobnym poleceniu i osobnym magazynie danych, a Blue nigdy ich nie czyta (brak przecieku etykiet).
2. **Każde porównanie z profilem dotyczy bieżącego okna czasu.** Historia służy do opisu, a nie do decyzji.
3. **Jednostką korelacji jest niezależne źródło dowodu** (rodzina cech), a nie plik z detektorem.
4. **Alert mówi, kim jest AP w zdarzeniu**: podejrzanym (suspect) albo celem ataku (target).
5. **Każdy wynik należy do przebiegu (run)** z zapisaną konfiguracją, kodem, profilami i sprzętem.
6. **Awaria musi być głośna.** Brak danych to stan `failed`, a nie „0 AP”.

## 2. Przepływ danych

```
                 ┌──────────────── CaptureSupervisor (live) ────────────────┐
 karta monitor ─►│ 1 gniazdo + BPF(mgmt) ─► kolejka ◄── wątek hoppera        │
                 │                          dziennik nasłuchu (kanał, t0, t1) │
                 │ watchdog: ENODEV / ifindex / N błędów → ponowne wejście    │
                 │           w tryb monitor (backoff) albo stan `failed`      │
                 └────────────┬──────────────────────────────────────────────┘
 plik pcap ─► PcapSource ─────┤  (oba źródła dają te same rekordy)
                              ▼
          parse_frame ─► BeaconFrame{tuned_channel, hw_tsf_us, …} / DisruptionFrame
                              ▼
          FeatureStore: profil AP liczony w OKNACH CZASU (IE, kanały, RSSI, sekwencje, zegar)
                              ▼
          detektory (funkcje czyste) ─► Signal{family, severity, …}
                              ▼
          Correlator: noisy-OR po rodzinach; rola AP: suspect / target
                              ▼
          StateWriter ─► SQLite (WAL): runs, listening, aps, events, incidents, timeline
                              ▼                                   ▲
          API tylko do odczytu ─► dashboard Blue (+ widok przebiegów)   │
                                                                   │
  Red-min: `wiguard lab` ─► ground_truth.json ─► Evaluator (offline: replay + metryki)
```

## 3. Decyzje projektowe

### 3.1. Nadzorca przechwytywania (CaptureSupervisor)

- **Problem:**
  - `sniff()` wywoływany osobno dla każdego okna nasłuchu (dwell) przełącza tryb promiscuous co 0,56 s i między oknami gubi ramki.
  - Pętla nie zauważa, że karta zniknęła z USB albo wróciła w trybie managed.
  - Na sprzęcie dało to 0 pakietów, 64 498 nieudanych przełączeń i kod wyjścia 0 (część 1, F-12).
  - Scapy dekoduje ok. 2 000 ramek/s, a 76–85% ramek w nagraniach z karty to ruch, którego WiGuard nie używa.
- **Wybór:**
  - (1) Jedno gniazdo przez cały przebieg (Scapy `L2ListenSocket`/`AsyncSniffer`) z filtrem BPF `type mgt subtype beacon or subtype probe-resp or subtype deauth or subtype disassoc`.
  - (2) Osobny wątek hoppera wywołuje `iw … set channel` i zapisuje *dziennik nasłuchu* (`channel`, `start`, `end`). Każda ramka dostaje `tuned_channel` z bieżącego wpisu dziennika i, niezależnie, kanał z RadioTap.
  - (3) Watchdog: `ENODEV`/`ENETDOWN` z gniazda, zmiana `ifindex` w `/sys/class/net/<if>/ifindex`, typ interfejsu ≠ monitor albo N kolejnych błędów strojenia powodują ponowne `enter_monitor` z wycofaniem 1 → 2 → 4 … 30 s. Po K próbach przebieg kończy się stanem `failed` i kodem ≠ 0.
  - (4) Preflight sprawdza, czy NetworkManager nie zarządza kartą (`nmcli -t -f DEVICE,STATE device`). Jeśli zarządza, WiGuard pokazuje instrukcję `nmcli device set <if> managed no` (nie wykonuje jej sam: to zmiana systemu).
  - (5) `PcapWriter(linktype=127, sync=False)`; istniejący plik nie jest nadpisywany bez `--force`.
- **Odrzucone:**
  - `airodump-ng`/`tshark` jako proces zewnętrzny: nowa zależność systemowa, trudniejsze testy, brak kontroli nad harmonogramem.
  - `pyroute2`/nl80211 zamiast `iw`: kolejna zależność dla operacji wykonywanej co 0,5 s, a `iw` działa.
- **Test:** podmiana adaptera w testach na atrapę zwracającą ENODEV, a potem „powrót” w trybie managed. Oczekiwane: ponowne wejście w tryb monitor albo stan `failed`; nigdy pętla bez pauzy.

### 3.2. Podstawa czasu

- **Problem:** estymacja skew używa `packet.time`, czyli zegara hosta znakowanego w jądrze po przejściu przez USB.
- **Pomiar na karcie:**
  - rezyduum dopasowania prostej: w oknie 2 min 17–46 µs dla `packet.time` i 1–5 µs dla RadioTap TSFT; w oknie 15 min 119–149 µs i 35–38 µs (dłuższe okno ujawnia też nieliniowość zegarów, ale przewaga TSFT zostaje ~3,5–4×);
  - TSFT obecne w 100% ramek;
  - wynik ciągły przez 207 przeskoków.
- **Wybór:**
  - Znacznik zdarzenia (okna, alerty, TTD) to `packet.time`, tak jak dziś.
  - Oś X regresji skew to **TSFT karty**, jeśli rośnie monotonicznie w obrębie sesji adaptera. Spadek TSFT (reset karty) otwiera nowy segment. W przeciwnym razie oś X to `packet.time`.
  - Profil zapisuje `time_source` ∈ {`tsft`, `host`} oraz `sensor_id` (MAC karty + host). Skew jest mierzony **względem zegara sensora**: zmierzona różnica host − TSFT wynosiła ok. 0,9 ppm. Profile nie przenoszą się więc między sensorami bez ponownego enrollmentu.
- **Konsekwencja dla pracy:** rozdział 2/5 musi stwierdzić, że skew jest względny wobec oscylatora odbiornika. To ograniczenie, ale też źródło stabilności: NTP nie przestawia zegara karty.
- **Odrzucone:** korekta NTP po stronie hosta (`adjtimex`) — złożona i nie usuwa jittera USB.

### 3.3. Cechy w oknach czasu

- **Problem:**
  - Dominujący fingerprint IE, zbiór kanałów, SSID i skoki sekwencji są liczone od początku życia sensora.
  - Opóźnienie wykrycia podmiany IE rośnie liniowo z czasem pracy (60 min → 60,4 min).
  - Jeden restart AP zostaje na zawsze (część 1, F-01, F-04).
- **Wybór:** jedna mała klasa `TimeWindow` (deque par `(t, wartość)`, odcinanie po czasie, ~40 linii). Używa jej każda cecha porównywana z profilem lub z większością:

| Cecha | Okno decyzyjne | Uwagi |
|---|---|---|
| dominujący fingerprint IE | ostatnie `feature_window_s` (domyślnie 300 s), tylko beacony | historia fingerprintów tylko do opisu |
| kanały | ostatnie `feature_window_s` | dla konfliktu kanałów (§3.8) |
| RSSI | mediana i MAD z ramek, w których **kanał strojenia = kanał rozgłaszany** | na RF: odbiór z 4 sąsiednich kanałów i rozkład dwumodalny (−25 i −50 dBm) |
| skoki sekwencji wstecz | liczba w oknie, **osobno dla beaconów**; odpowiedzi na sondowanie wyłączone | restart = jeden skok, który wygasa; na RF beacony i odpowiedzi na sondowanie mają osobne liczniki (13/13 fałszywych skoków) |
| skew | próbki TSF z ostatnich `clock_window_s` (np. 1800 s), min. N próbek | okno czasowe zamiast „300 ramek” |

- **Pamięć:** AP niesłyszany dłużej niż `retention_s` jest usuwany z pamięci (zostaje w bazie).

### 3.4. Rodziny sygnałów jako jednostka korelacji

- **Problem:**
  - Noisy-OR zakłada niezależność składników, a moduł jej nie gwarantuje.
  - Ta sama cecha IE liczy się w identity i environment; dwie różne cechy fizyczne w duplikacie liczą się raz.
  - Plan pracy wymaga ablacji klas sygnałów.
- **Wybór:** `Signal.family` jest jedną z wartości:

| Rodzina | Sygnały |
|---|---|
| `namespace` | `unknown_bssid_for_trusted_ssid` |
| `ie` | `ie_fingerprint_changed`, `same_ssid_ie_fingerprint_outlier`, `same_ssid_vendor_oui_outlier`, `same_ssid_ie_shape_outlier`, `duplicate_bssid_ie_split` |
| `clock` | `clock_skew_changed`, `duplicate_bssid_clock_split` |
| `sequence` | `sequence_backward_jump`, `duplicate_bssid_sequence_conflict` |
| `channel` | `duplicate_bssid_channel_conflict` |
| `rf` | `rssi_shifted`, `duplicate_bssid_rssi_split` |
| `config` | `same_ssid_beacon_interval_outlier` |
| `disruption` | `management_frame_rate_high`, `broadcast_flood`, `targeted_unicast_burst` |

  Wynik: `score = 1 − Π_f (1 − w_f · s_f)`, gdzie `s_f` to najsilniejszy sygnał rodziny. Wagi rodzin są w `config.yaml`. Moduł zostaje jako etykieta prezentacji w UI.
- **Reguły projektowe:** te same co dziś, tylko w języku rodzin: jedna rodzina HIGH daje `suspicious`, dwie rodziny HIGH dają `evil_twin`. Konsekwencja zamierzona: duplikat z rozdzielonym zegarem **i** różnym IE to dwa fizyczne ślady dwóch nadajników, czyli `evil_twin`.
- **Ryzyko:** więcej wyników `evil_twin` przy błędach cech. Dlatego §3.3, §3.6 i §3.7 muszą wejść **przed** tą zmianą. Wagi i progi stroi się na zbiorze kalibracyjnym (§5).
- **Odrzucone:**
  - Sieć bayesowska i regresja logistyczna: wymagają danych treningowych, których nie ma, i trudno je obronić bez nich.
  - Pozostawienie modułów: blokuje ablację klas sygnałów, której wymaga [THESIS-PLAN.md](../THESIS-PLAN.md).

### 3.5. Rola AP w alercie: podejrzany (suspect) i cel (target)

- **Problem:** burza deauth daje ofierze (prawdziwemu AP) werdykt w skali „Evil Twin” (F-09).
- **Wybór:**
  - Incydent ma pole `role`.
  - Rodzina `disruption` na BSSID X tworzy incydent `target` dla X („klienci X są rozłączani”), z własną skalą: `attack_suspected`.
  - Ta sama rodzina jest dowodem linkowanym dla incydentów `suspect` w tej samej sieci (SSID, a gdy znane — także pasmo).
  - Werdykt `suspicious`/`evil_twin` dotyczy wyłącznie roli `suspect`.
  - Ewaluator liczy `suspect` na legalnym AP jako FP.
- **UI:** odznaka „pod atakiem” obok AP zamiast czerwonego „Suspicious”.

### 3.6. Enrollment kompletny i scalany

- **Problem:**
  - Próg „≥ 50 ramek” pomija słabsze radia tej samej sieci; na RF dotyczyło to radia 5 GHz routera `wlo1`.
  - `--ssid` nadpisuje plik, a pusty wynik po cichu wyłącza identity (F-02, F-03).
- **Wybór:**
  - `wiguard enroll --ssid NAZWA` (SSID wymagany przy live) zbiera **wszystkie** BSSID z tym SSID.
  - Każdy BSSID przechodzi bramkę jakości: ≥ N beaconów **na kanale własnym**, ≥ M próbek zegara, czas ≥ T.
  - Raport mówi wprost, którym radiom zabrakło danych, i podpowiada `--channels` (kanały odczytane z IE tych radiów).
  - Zapis **scala** z istniejącym plikiem (zastąpienie po BSSID), a pusty wynik kończy się błędem.
  - Profil zapisuje `sensor_id`, `time_source`, czas trwania, liczbę próbek i rezyduum skew.
  - Domyślny tryb: najpierw krótki skan wykrywający kanały sieci, potem nasłuch **tylko na nich** (np. 6 i 36) przez 300 s.
- **Odrzucone:** heurystyka „sąsiedni MAC = rodzeństwo”. Atakujący wybiera BSSID dowolnie, więc obniżałaby wykrywalność właśnie tam, gdzie jest potrzebna.

### 3.7. Detektor środowiska świadomy pasma i sieci współdzielonych

- Grupowanie po `(SSID, pasmo)`. Sonda P3 dała 2 fałszywe `suspicious` przy 3 radiach 5 GHz i 2 radiach 2,4 GHz jednej sieci.
- `environment.shared_ssids` (np. `eduroam`, sieci operatorów) wyłącza porównanie dla SSID, które z definicji należą do wielu organizacji.

### 3.8. Konflikt kanałów z wymogiem przeplatania

Tak samo jak dla zegara: etykiety kanałów w kolejności czasu muszą zmienić się co najmniej `min_transitions` razy. AP przechodzący 6 → 11 → 6 to 2 przejścia, więc brak sygnału. Bliźniak na kanale 11 przy prawdziwym AP na 6 daje przejście co każdy cykl hoppera.

### 3.9. Tempo deauth względem czasu nasłuchu

- **Problem:** przy 38 kanałach sensor słucha danego kanału przez 0,5 s z każdych 22 s. Tempo „ramki / 10 s czasu zegarowego” jest ~44× zaniżone, więc burza nigdy nie przekracza progu ([dowód](2026-11-04-dowody/hopping.txt)).
- **Wybór:** częstość = ramki z kanału *c* w oknie / czas nasłuchu kanału *c* w tym oknie (z dziennika nasłuchu). Minimalny czas nasłuchu (np. 1 s) chroni przed ekstrapolacją z jednej ramki.
- **Plan kanałów** staje się jawnym parametrem eksperymentu: `--channels` sieci chronionych; konfiguracja „wszystkie 38 kanałów” to tryb inwentaryzacji, a nie ochrony.

### 3.10. Trwałość: przebiegi, deduplikacja, incydenty

- Tabela `runs`:
  - `id`, `mode` (live/replay), `started_at`, `ended_at`, `status` (`starting`, `capturing`, `failed`, `stopped`, `completed`);
  - `git_sha`, `config_json`, `config_sha256`, `profiles_sha256`, `sensor_id`;
  - `interface`, `driver`, `firmware`, `kernel` (z `ethtool -i` i `uname -r`), `channels`, `dwell_s`, `source_pcap`, `source_sha256`.
- Kolumna `run_id` we wszystkich tabelach; API i dashboard filtrują po przebiegu.
- Klucz deduplikacji zdarzeń: `(run_id, module, detector, bssid)`.
- Incydent przechowuje osobno `peak_*` i `current_*`: klasyfikację, wynik i wyjaśnienie (F-18).
- WAL (`PRAGMA journal_mode=WAL`), więc czytelnik nie blokuje zapisu ani zapis czytelnika.
- Zapis tylko AP zmienionych od ostatniego zapisu.
- `StateWriter.open` odmawia pliku bez tabeli `metadata`, który zawiera inne tabele (F-25).
- Status sensora zapisuje nadzorca, a nie blok `finally`; nieudany start = `failed` (F-22).
- **Odrzucone:** ORM (SQLAlchemy/SQLModel). 7 tabel i jawny SQL łatwiej pokazać i obronić.

### 3.11. API i bezpieczeństwo

- WebSocket akceptuje tylko `Origin` z listy `api.cors_origins`. `TrustedHostMiddleware` dopuszcza tylko `localhost`, `127.0.0.1` i nazwę hosta z konfiguracji (ochrona przed DNS rebinding).
- CSV: komórki zaczynające się od `= + - @ \t \r` poprzedzone apostrofem.
- WebSocket: odczyty przez `asyncio.to_thread`, równoległe `receive()` do wykrycia rozłączenia, parametr `run_id`.
- Domyślne nasłuchiwanie tylko na `127.0.0.1`, jak dziś. Jeśli `host ≠ 127.0.0.1`, CLI ostrzega, że API nie ma uwierzytelnienia.

### 3.12. Dashboard

- Selektor przebiegu i odznaki ról (suspect/target).
- Podpowiedź enrollmentu bez wstawiania SSID do komendy powłoki albo z cytowaniem w apostrofach i ucieczką `'` → `'\''` (F-28).
- Wiersze tabeli jako linki (dostępność z klawiatury).
- Wykresy jako mały komponent SVG zamiast Recharts.
- Widok **„Eksperymenty”** tylko do odczytu: przebiegi, próby z ground truth, metryki z ewaluatora (§5). Bez sterowania nadajnikami.

## 4. Model danych (szkic)

```sql
CREATE TABLE runs (id INTEGER PRIMARY KEY, mode TEXT, status TEXT, started_at REAL, ended_at REAL,
                   git_sha TEXT, config_json TEXT, config_sha256 TEXT, profiles_sha256 TEXT,
                   sensor_id TEXT, interface TEXT, driver TEXT, firmware TEXT, kernel TEXT,
                   channels TEXT, dwell_s REAL, source_pcap TEXT, source_sha256 TEXT);
CREATE TABLE listening (run_id INTEGER, channel INTEGER, start REAL, end REAL);       -- dziennik nasłuchu
CREATE TABLE access_points (run_id INTEGER, bssid TEXT, …, PRIMARY KEY (run_id, bssid));
CREATE TABLE detection_events (id INTEGER PRIMARY KEY, run_id INTEGER, module TEXT, detector TEXT,
                               family_set TEXT, bssid TEXT, …);
CREATE TABLE incidents (id INTEGER PRIMARY KEY, run_id INTEGER, bssid TEXT, role TEXT,
                        status TEXT, peak_classification TEXT, peak_score REAL,
                        current_classification TEXT, current_score REAL, current_explanation TEXT,
                        first_seen REAL, last_seen REAL, resolved_at REAL, evidence TEXT);
CREATE TABLE timeline (id INTEGER PRIMARY KEY, run_id INTEGER, …);
```

Dziennik nasłuchu można agregować do wpisów co 1 s, żeby nie zapisywać 2 wierszy na sekundę na kanał.

## 5. Ewaluator RF z ground truth

To element, którego dziś najbardziej brakuje, żeby odpowiedzieć na pytania P2–P4 pracy.

- **Wejście:**
  - przebiegi (pcap z `--save-pcap` albo baza z sensora);
  - plik `ground_truth.json` z rejestratora prób (§6):
    ```json
    {"schema_version": 1, "session": "2026-11-20-lab-A", "sensor_id": "...",
     "trials": [{"id": "S3-r2", "scenario": "ssid_clone_new_bssid", "start": 1795000000.0,
                 "end": 1795000600.0, "roles": {"legit": ["…"], "twin": ["…"], "victim": []},
                 "expected": "suspicious_or_worse", "notes": "hostapd, ch 6"}],
     "benign_windows": [{"start": …, "end": …, "notes": "noc, bez prób"}]}
    ```
- **Metryki:**
  - na próbę: wykrycie, czyli incydent `suspect` ≥ `suspicious` na `twin` w `[start, end + grace]`;
  - **TTD** = `first_seen` incydentu − `start` (mediana, IQR, maksimum);
  - **FN**;
  - **błędne przypisanie**: `suspect` na `legit` lub `victim`;
  - w oknach łagodnych: **FP/h** = liczba incydentów `suspect` ≥ `suspicious` / godzina nasłuchu (z dziennika nasłuchu);
  - macierz pomyłek **na próbach**, a nie na ramkach.
- **Ablacja:** ten sam pcap powtórzony z wyłączoną rodziną (`weights.<rodzina> = 0`). **Baseline z pytania P3** to tylko rodzina `namespace` (czysta kontrola SSID/BSSID).
- **Kalibracja kontra test:** podział po sesjach (`session`); progi stroi się wyłącznie na sesjach kalibracyjnych. Raport zapisuje, które sesje były testowe.
- **Wyjście:** JSON + CSV z kompletem metadanych przebiegu (§3.10). Gotowe do tabel i wykresów w pracy.
- **Implementacja:** ~250 linii nad istniejącym `replay` (pomysł manifestu z `attack_start_seconds` jest już na lokalnej gałęzi `main` w Etapie 5A; warto przenieść ideę, ale nie kod, który odwołuje się do starego API).

## 6. Red w minimalnej, bezpiecznej postaci

| Etap | Co | Dlaczego tyle |
|---|---|---|
| Red-0 (wystarcza do pracy) | `wiguard lab start --scenario … --twin … --legit …` / `wiguard lab stop` zapisuje próby do `ground_truth.json` (czas z zegara hosta, ten sam co `packet.time`). Zmiana konfiguracji własnego AP (hostapd/OpenWrt) odbywa się ręcznie według playbooków. | Ground truth bez przecieku do Blue (osobny plik, którego pipeline nie czyta); zero transmisji z WiGuard. |
| Red-1 (opcjonalnie) | Adapter OpenWrt `ubus`/hostapd dla **własnego** AP z białą listą komend: włącz/wyłącz, SSID, BSSID, kanał. Domyślnie tryb próbny (dry-run); allowlista MAC urządzeń laboratoryjnych. | Przyspiesza powtórzenia, gdy prób jest dużo. |
| Poza zakresem | Generowanie deauth, „rozłącz wszystkich”, skan cudzych sieci. Jeśli scenariusz z deauth jest konieczny, wykonuje go odrębne, autoryzowane narzędzie w izolowanym laboratorium, a WiGuard tylko rejestruje. | Zgodnie z ROADMAP i zasadą pasywności. |

Playbooki laboratoryjne z niezmergowanego Etapu 5B (`git show 5d7b343:docs/lab/…`) to dobry materiał wyjściowy. Wymagają aktualizacji, bo odwołują się do endpointów `/api/quality` i `/api/evaluation-summary`, których już nie ma.

## 7. Struktura pakietów (zmiany minimalne)

```
src/wiguard/
  capture/    adapter.py, supervisor.py (nowy: hopper, watchdog, dziennik nasłuchu), source.py (live | pcap)
  features/   frames.py, ie.py, clock.py, sequence.py, window.py (nowy), profile.py, disruption.py
  detection/  signals.py (Signal, Family, Severity, DetectionEvent), identity.py, duplicate.py,
              environment.py, deauth.py, profiles.py
  correlation.py, pipeline.py (jedna pętla run(source, pipeline, sink))
  runtime/    schema.sql, reader.py, writer.py, sensor.py
  evaluation/ synthetic.py, ground_truth.py (nowy), metrics.py (nowy)
  lab/        recorder.py (nowy, Red-0)
  api/, cli/
```

Znika `analysis.py` (pętla w `pipeline`), stary skrypt Alfa (zastępuje go `wiguard doctor`) i duplikaty modeli API.

## 8. Pytania komisji i odpowiedzi, które ta architektura umożliwia

| Pytanie | Odpowiedź |
|---|---|
| Dlaczego heurystyki, a nie ML? | Brak zbioru treningowego z ground truth; reguły są wyjaśnialne i testowalne; ML jest jawnie poza zakresem ([THESIS-PLAN.md §6](../THESIS-PLAN.md)). |
| Skąd niezależność w noisy-OR? | Z przybliżenia „rodzina = jedna przyczyna fizyczna”; ablacja rodzin mierzy, ile każda wnosi. |
| Czy wynik jest prawdopodobieństwem? | Nie; to ranking siły dowodów. Kalibracja byłaby osobnym krokiem na danych. |
| Jaka jest jednostka oceny? | Próba (trial) z oknem czasu z rejestratora, a nie ramka ani scenariusz. |
| Jak skakanie po kanałach wpływa na TTD? | Mierzone: dziennik nasłuchu + replay; plan kanałów jest parametrem eksperymentu. |
| Czy profil zegara przenosi się na inny sensor? | Nie: skew jest względny wobec oscylatora odbiornika (zmierzone ~0,9 ppm różnicy host vs karta). |
| Czy Red może podpowiedzieć Blue? | Nie: ground truth jest w osobnym pliku, czytanym tylko przez ewaluator po przebiegu. |
| Czy sensor może działać „bez danych”? | Nie: nadzorca kończy przebieg stanem `failed`; test atrapą adaptera. |
