# 01 — Niezależny audyt kodu i testów

**Badany kod:** `origin/claude/thesis-review-implementation-td8t12` @ `4cdcbb8` (30.10.2026), wypakowany przez `git archive` do katalogu tymczasowego. Ścieżki `src/...`, `tests/...`, `dashboard/...` dotyczą tego SHA ([zamrożona wersja](https://github.com/vnprr/EvilTwinDetector/tree/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0)). Lokalny `main` (`5d7b343` + WIP) opisano w [02](02-audyt-architektury-i-zaleznosci.md#6-rozbieżność-gałęzi).

**Metoda:** przeczytanie całego kodu Pythona (4683 linie, 40 plików) i dashboardu (≈950 niepustych linii autorskich TS/TSX), uruchomienie bramek, testy integracyjne na prawdziwej karcie Alfa (wyłącznie odbiór), reprodukcje skryptami. Raport poprzedniego agenta przeczytałem **dopiero po** sformułowaniu ustaleń W01–W32; porównanie jest w [03](03-porownanie-z-audytem-2026-11-03.md).

**Statusy:** `POTWIERDZONE-RF` — wynik zmierzony na prawdziwych ramkach z eteru; `POTWIERDZONE` — reprodukcja programem; `POTWIERDZONE-KOD` — wynika jednoznacznie z kodu, bez osobnej reprodukcji; `RYZYKO` — mechanizm istnieje, skala nieznana; `BLOCKED` — nie dało się sprawdzić (powód podany). Priorytet: **P0** — blokuje wiarygodne badania lub bezpieczną obsługę radia; **P1** — istotne przed oddaniem pracy; **P2** — jakość/utrzymanie.

Polecenia i pełne wyniki: [06 — dowody](06-dowody-i-reprodukcja.md).

---

## 1. Bramki jakości

| Bramka | Wynik | Uwagi |
|---|---|---|
| `pytest` (backend) | **124 PASS, 1 SKIP** | SKIP = `test_real_capture` bez pliku PCAP. W jednym z przebiegów **123 PASS + 1 FAIL** — test niestabilny (W27). |
| Pokrycie (`coverage --branch`, tylko `src`) | **91%** (2201 instrukcji, 402 gałęzie) | `capture/adapter.py` 20%, `runtime/sensor.py` 31%, `cli/commands.py` 70%, `capture/engine.py` 80%. `correlation.py` 100%, mimo potwierdzonych błędów logiki (W03). |
| `ruff check`, `ruff format --check`, `mypy --strict` | PASS | — |
| Dashboard: `biome`, `vitest` (5 testów), `tsc`, `vite build` | PASS | 2 pliki testów: `Evidence.test.tsx`, `format.test.ts`. |
| `npm audit` | 0 (`--omit=dev`), 3 moderate (pełne) | Łańcuch dev `openapi-typescript → … → minimatch`; runtime czysty. |
| Headless Chrome (5 widoków na bazie z `wiguard replay`) | PASS renderu | Brak banerów błędów API; zrzuty w [06](06-dowody-i-reprodukcja.md#9-dashboard-w-przeglądarce). Na 390 px poziome przewijanie (W30). |
| `experiments/hopping_simulation.py` | wykonany | **Przy domyślnych 38 kanałach burza deauth nie zostaje wykryta** (W01). |
| Na żywo, Alfa RTL8812AU (`rtw_8812au` DKMS, kernel 7.2.6) | PASS odbioru | Kanał 36 przez 150 s (23 345 pakietów), hopping 38 kanałów przez 120 s (206 przeskoków, 0 błędów, w tym kanały DFS), sensor→SQLite→API przez 40 s. `wlo1` cały czas połączony, karta przywrócona do `managed`. |

## 2. Co działa i warto zachować (zweryfikowane)

- **Jeden potok** (`src/wiguard/pipeline.py`) dla `scan`, `sensor`, `analyze`, `replay` i ewaluacji — brak rozjazdu logiki między trybami.
- **Parser IE z surowych TLV** (`features/frames.py:132-150`) jest odporny na uszkodzone elementy; potwierdzają to testy własnościowe Hypothesis.
- **Duplikat BSSID — kontrola negatywna na prawdziwych danych:** 2 900 beaconów z jednego routera bez fałszywego `clock_split`.
- **API naprawdę tylko do odczytu** (SQLite `mode=ro`); test współbieżności: 252 zapisy stanu z 200 AP i 1 473 odczyty w 4 wątkach przez 10 s — **0 błędów**, p99 odczytu 81 ms. WAL nie jest potrzebny przy tej skali.
- **Kontrakt OpenAPI → TypeScript** sprawdzany w CI; dashboard renderuje się poprawnie.
- **Sprzęt dostarcza wszystkie potrzebne pola:** RSSI, kanał, TSF AP oraz **RadioTap TSFT** (sprzętowy znacznik czasu odbiornika) w 100% ramek; TSFT jest ciągły przy przeskokach kanałów.
- Narzędzia (uv + lock, ruff, mypy strict, Biome, CI) są nowoczesne i adekwatne do skali.

---

## 3. Ustalenia

### A. Wiarygodność detekcji (najważniejsze dla pracy)

#### W01 — Szybkość ramek deauth nie jest liczona względem czasu nasłuchu na kanale · **P0 · POTWIERDZONE**

- **Gdzie:** `src/wiguard/features/disruption.py:108-110` dzieli liczbę ramek w oknie przez `window_seconds` (czas zegarowy). `capture/engine.py:76-98` przez większość tego czasu słucha innych kanałów.
- **Dowód:** zmierzony cykl hoppingu to 206 przeskoków w 120,75 s, czyli **≈0,59 s na kanał i ≈22 s na pełny cykl 38 kanałów** — sensor słucha danego kanału ok. **2,2%** czasu. Symulacja z repozytorium (`experiments/hopping_simulation.py`): burza 50 ramek/s przez 60 s (3 000 ramek) → przy 38 kanałach usłyszano **75 ramek**, **brak sygnału deauth i brak eskalacji do `evil_twin`**. Bez hoppingu ten sam scenariusz eskaluje po 125 s. Rachunek: przy progach domyślnych (`deauth_rate_threshold=10/s`, `broadcast=5/s`, okno 10 s) wykrycie przy domyślnym hoppingu wymaga burzy ≥100–200 ramek/s.
- **Skutek:** domyślna konfiguracja nie wykrywa głównego scenariusza pracy (klon SSID + deauth). Progi są niespójne z konfiguracją kanałów; wynik zależy od liczby kanałów, a nie od zjawiska.
- **Kierunek:** liczyć szybkość jako *ramki / sekundy faktycznie spędzone na kanale w oknie*. Silnik przechwytywania zna przedziały nasłuchu (`on_hop`) — wystarczy przekazać je do licznika (W16). Alternatywa minimalna: wykrywać burzę w obrębie jednego dwell (rate = ramki / długość dwell).
- **Korzyść:** progi mają znaczenie fizyczne niezależne od listy kanałów; bez tego wyniki TTD/FNR są artefaktem konfiguracji.

#### W02 — Odpowiedzi na sondy (probe response) generują fałszywe „skoki sekwencji” legalnego AP · **P0 · POTWIERDZONE-RF**

- **Gdzie:** `features/profile.py:100-101` dodaje numer sekwencji każdej ramki `BeaconFrame`, także `probe_response`; `detection/identity.py:126-135` porównuje skumulowaną liczbę skoków z liczbą z enrollmentu.
- **Dowód (prawdziwy router, kanał 36, 150 s):** 7 i 9 „cofnięć” sekwencji w dwóch BSSID — **100% z nich to przejścia beacon → probe response**; w samych beaconach: **0**. Beacony i probe response mają osobne liczniki (beacony numerowane sprzętowo). Enrollment z pierwszych 60 s, analiza całego nagrania → **oba legalne BSSID dostają alert `info` (0,42) z sygnałem `sequence_backward_jump`**.
- **Skutek:** każdy zaufany AP, który odpowiada na sondy, po czasie dłuższym niż enrollment ma trwały sygnał MEDIUM. Jest to szum, który dokłada się do każdego innego dowodu modułu identity.
- **Kierunek:** sekwencję analizować wyłącznie dla beaconów (albo osobne liczniki per typ ramki) i liczyć skoki w oknie czasowym z czasem zdarzenia (zob. W07).
- **Korzyść:** usuwa najczęstsze, zmierzone źródło fałszywych sygnałów identity.

#### W03 — Ten sam fakt (zmiana fingerprintu IE) liczony jako dwa niezależne dowody · **P0 · POTWIERDZONE**

- **Gdzie:** `detection/identity.py:77-86` (`ie_fingerprint_changed`, HIGH) i `detection/environment.py:104-117` (`same_ssid_ie_fingerprint_outlier`, HIGH); `correlation.py:125-133` deduplikuje po module, nie po źródle cechy.
- **Dowód:** trzy zaufane AP jednej sieci, jeden zmienia tylko fingerprint (np. aktualizacja firmware) → **`evil_twin`, 0,88** (`1 − 0,3·0,4`), bez drugiego nadajnika i bez deauth.
- **Kierunek:** sygnały otagować „rodziną cechy” (IE, zegar, kanał, sekwencja, RSSI, zabezpieczenia, zakłócenia) i w noisy-OR brać maksimum per rodzina zamiast per moduł. Szczegóły w [04](04-architektura-docelowa.md#5-dowody-i-korelacja-po-rodzinach-cech).

#### W04 — Powrót na kanał (A→B→A) wygląda jak dwa radia · **P0 · POTWIERDZONE**

- **Gdzie:** `detection/duplicate.py:109-135` porównuje zakres min–max czasów na każdym kanale.
- **Dowód:** jeden AP, jeden zegar, kanały 6→11→6 → **`suspicious` 0,7** (`duplicate_bssid_channel_conflict`). Istniejący test sprawdza tylko A→B.
- **Kierunek:** wymagać przeplatania (≥ N zmian kanału w krótkim czasie, analogicznie do `min_transitions` w podziale zegarów) albo równoczesności w obrębie jednego cyklu hoppingu.

#### W05 — Porównanie z większością miesza pasma 2,4 i 5 GHz · **P0 · POTWIERDZONE-RF**

- **Gdzie:** `detection/environment.py:51-69` grupuje wyłącznie po SSID.
- **Dowód (prawdziwy router):** ta sama sieć ma na 2,4 GHz **interwał beaconów 250 TU**, a na 5 GHz **100 TU**, i różne zestawy IE (2,4 GHz: DS/ERP; 5 GHz: m.in. IE 195). Grupa: dwa BSSID 5 GHz + jeden 2,4 GHz tej samej sieci → BSSID 2,4 GHz dostaje `same_ssid_ie_fingerprint_outlier` (HIGH) + `same_ssid_beacon_interval_outlier` → **`suspicious` 0,6**.
- **Skutek:** każde wdrożenie dwupasmowe (domowy mesh, sieć firmowa), w którym z jednego pasma słychać mniej AP, daje fałszywy alarm. To typowa sytuacja przy hoppingu i zasięgu 2,4 vs 5 GHz.
- **Kierunek:** grupować po (SSID, pasmo); między pasmami porównywać tylko cechy niezależne od pasma (RSN/AKM, OUI dostawcy).

#### W06 — Zegar: znacznik hosta zamiast sprzętowego TSFT, próg liczony w próbkach zamiast w czasie · **P1 · POTWIERDZONE-RF**

- **Gdzie:** `features/frames.py:76` (`packet.time` jako oś X), `features/clock.py:80-104` (`min_samples=50`), `detection/identity.py:88-104` (stały próg 5 ppm).
- **Dowód (kanał 36, 150 s):**

  | Oś czasu | szum resztowy | skew (ppm) | rozrzut estymat z 50 próbek | rozrzut z 300 próbek |
  |---|---:|---:|---:|---:|
  | zegar hosta (`packet.time`) | 40–41 µs | −6,38 / −6,39 | **25–28 ppm** (σ≈4,1) | 2,7–2,9 ppm |
  | RadioTap TSFT (karta) | **4,8 µs** | −7,83 / −7,83 | 2,8 ppm (σ≈0,47) | 0,9 ppm |

  Przy hoppingu: host 37–112 µs, TSFT 3,8–4,8 µs. **23–25% okien po 50 próbek** różni się od wartości z enrollmentu o ≥5 ppm (próg sygnału HIGH `clock_skew_changed`). Pojedynczy spóźniony znacznik o 10 ms w 50 próbkach daje −230 ppm przy R² = 0,9999992.
- **Ważna obserwacja:** różnica „skew wg hosta − skew wg TSFT” to dokładnie dryf zegara hosta względem karty (−1,45 ppm, mierzony z tysięcy ramek): −7,831 − (−1,452) = **−6,379**. Można więc mieć **niski szum TSFT i odniesienie do zegara synchronizowanego NTP** jednocześnie — patrz [04](04-architektura-docelowa.md#3-zegar-tsft--korekta-do-zegara-hosta).
- **Uwaga do tezy pracy:** dwa BSSID tego samego routera (2,4 i 5 GHz, prawdopodobnie wspólny kwarc lub nie) różniły się o 0,07 ppm. Nie wolno zakładać, że skew jest unikalny — to hipoteza badawcza.
- **Kierunek:** TSFT jako oś X (z odwijaniem przepełnienia; szerokość licznika do zweryfikowania, W33), minimalny **czas** obserwacji (np. ≥60 s) zamiast liczby próbek, porównanie `|Δ| > k·σ_slope + tolerancja`.

#### W07 — Profil AP trzyma historię całego procesu · **P1 · POTWIERDZONE**

- **Gdzie:** `features/profile.py:78-84` (`Counter`/`set` bez okna), `features/sequence.py:47-70` (liczniki kumulatywne).
- **Dowód:** (a) 3 000 beaconów historii, potem 400 ramek naprzemiennie z obcym fingerprintem → **brak alertu** (dominujący fingerprint liczony od startu procesu); (b) jeden restart AP → sygnał `sequence_backward_jump` utrzymuje się godzinę później; (c) peer nieobecny od godziny nadal współtworzy „większość” (1 nowy legalny AP vs 2 dawno niesłyszane → `suspicious` 0,6).
- **Kierunek:** okna czasowe dla wszystkich cech porównywanych z profilem; zdarzenia z czasem wystąpienia; aktywność AP (TTL) przed liczeniem większości.

#### W08 — Enrollment domyślnie ufa wszystkim sieciom w zasięgu · **P1 · POTWIERDZONE**

- **Gdzie:** `src/wiguard/cli/commands.py:190-195` — `--ssid` jest opcjonalne; `detection/identity.py:29` buduje `trusted_ssids` ze wszystkich profili.
- **Dowód:** enrollment bez `--ssid` obejmuje sieć sąsiada; nowy BSSID tej sieci (np. hotspot operatora, nowy AP sąsiada) → **`suspicious` 0,7**.
- **Kierunek:** wymagać `--ssid` (lub jawnego `--all`), wypisać listę i liczbę pominiętych.

#### W09 — Ofiara ataku dostaje etykietę „Suspicious” · **P1 · POTWIERDZONE**

- **Gdzie:** `correlation.py:157-173` tworzy alert dla każdego BSSID z dowodami; sama burza deauth (`DEAUTH`, 0,55) daje `suspicious`.
- **Dowód:** zrzut dashboardu po replay `classic_evil_twin`: zaufany AP `00:11:22:aa:00:01` (ofiara) ma status **Suspicious** obok faktycznego bliźniaka.
- **Skutek:** myląca semantyka dla operatora i dla metryk (czy to FP?). Trzeba to rozstrzygnąć w metodyce.
- **Kierunek:** burza deauth jako zdarzenie sieci („atak na sieć X”), a nie werdykt „podejrzany AP”; werdykt AP tylko z dowodów podszywania.

#### W10 — Brak najprostszego sygnału: obniżenie zabezpieczeń · **P1 · luka projektowa**

Najczęstszy realny Evil Twin to **otwarta sieć (captive portal) z nazwą chronionej sieci**. Kod nie ma reguły „ten sam SSID, a brak RSN / inne AKM niż pozostałe BSSID”. Taka reguła działa **bez enrollmentu i już przy 1 legalnym AP + 1 bliźniaku** (gdzie environment wymaga ≥3 AP), jest tania (RSN jest już parsowany) i łatwa do obrony. Rozszerzenia P2: SSID łudząco podobne (homoglify, spacje), jeden BSSID ogłaszający wiele SSID (Karma/MANA).

### B. Przechwytywanie, sprzęt, runtime

| ID | Prio · status | Gdzie | Dowód | Kierunek |
|---|---|---|---|---|
| **W11** | **P0 · POTWIERDZONE (na Alfie)** | `capture/engine.py:75-110`, brak obsługi sygnałów | `SIGTERM` w trakcie `wiguard scan` → **karta została w trybie `monitor`**, brak końcowego zapisu. (Przywróciłem ją ręcznie.) To typowe zatrzymanie przez systemd/`kill`. | Handler `SIGTERM`/`SIGHUP` → to samo co Ctrl+C; jednostka systemd z `ExecStopPost` przywracającym tryb. |
| **W12** | **P0 · POTWIERDZONE** | `capture/engine.py:63-67` przed `try` | Symulowany błąd `iw set type monitor` → wykonano tylko `ip link down` + `iw…monitor`, **interfejs zostaje `down`**, `PcapWriter` niezamknięty. | Objąć wejście w tryb i settle tym samym `try/finally`. |
| **W13** | P1 · POTWIERDZONE-KOD | `capture/adapter.py:27-39` | Ochrona `wlo1` porównuje nazwy interfejsów, nie PHY. `internal_connected()` zwraca `True`, gdy brak `nmcli` (`:58-60`). | Porównać `/sys/class/net/*/phy80211/name`; stan nieznany zgłaszać jawnie. |
| **W14** | P1 · POTWIERDZONE (na żywo) | `runtime/sensor.py:58-84`, `api/routes.py:233-256` | `wiguard sensor --iface doesnotexist0` → exit 1, a `/api/sensor` = **`online`** przez 15 s. | Stan cyklu życia: `starting/running/stopped/error` + powód. |
| **W15** | P1 · POTWIERDZONE-KOD | `runtime/sensor.py:50-56` | Zapis tylko z callbacków pakietu/przeskoku; przy długim `dwell` na cichym kanale brak heartbeat. | Krótkie odcinki `sniff` i tick niezależny od danych. |
| **W16** | P1 · POTWIERDZONE-KOD | `capture/engine.py:65-73` | `--save-pcap` zapisuje pakiety, ale **nie harmonogram przeskoków**; replay nie może odtworzyć czasu nasłuchu (W01) ani ciszy. | Plik boczny `*.hops.jsonl` (kanał, start, koniec, błąd). |
| **W17** | P1 · POTWIERDZONE | `features/profile.py:143-161`, `detection/duplicate.py:70-72`, `runtime/writer.py:57-59` | ≈**95 kB stanu na AP** (200 AP × 300 ramek = 19 MB); brak usuwania nieaktywnych AP; każdy zapis przepisuje wszystkie AP kiedykolwiek widziane; `evaluate()` 23/95/237 ms dla 50/200/500 AP. Losowe BSSID hotspotów telefonów w mieście → wzrost bez końca. | TTL aktywnych AP (np. 15 min) + osobna historia w SQLite. |
| **W20** | P1 · POTWIERDZONE (system) | środowisko, nie kod | Od startu systemu (9,7 h): **171 enumeracji USB karty**, 6× „failed to download firmware”, seria rozłączeń co ~10 s w okresie **bez żadnego przechwytywania** (02:06–02:13). Parametr `rtw_usb.switch_usb_mode=Y` (tryb USB 3). Podczas moich 3 sesji: 0 rozłączeń. | Przed pomiarami: test na porcie USB 2 lub z `switch_usb_mode=N`, ew. zasilany hub; sensor powinien wykrywać zniknięcie interfejsu i zapisywać zdarzenia `dmesg` w metadanych runu. |
| **W21** | P1 · POTWIERDZONE | `runtime/writer.py:219-239` | Po eskalacji i ustaniu burzy: zapis **`evil_twin`, 0,865**, a dowody tylko identity i wyjaśnienie „Worth checking.” | Przechowywać osobno bieżący werdykt i spójny „szczyt” z jego dowodami. |
| W22 | P2 · POTWIERDZONE | `runtime/writer.py:141-155` | Dwa źródła identity na jednym BSSID → 6 wierszy po 3 identycznych zapisach. | Klucz deduplikacji: moduł + detektor. |
| W23 | P2 · POTWIERDZONE | `runtime/replay.py:38-48` | Beacony w t=0 i t=20, krok 5 s → zapisy `[20, 20]`. Pakiety pomijane przez parser nie przesuwają czasu. Przy gęstym ruchu (10 beaconów/s) wpływ na TTD jest rzędu milisekund; ważne dla ciszy i wygaszania alertów. | Wspólne `advance(t)` dla live i replay. |

### C. Bezpieczeństwo

| ID | Prio · status | Gdzie | Dowód | Kierunek |
|---|---|---|---|---|
| **W18** | **P1 · POTWIERDZONE** | `cli/report.py:47-55, 67-75, 84` | SSID pochodzi z eteru (kontroluje go atakujący), a Rich interpretuje go jako znaczniki. Beacon z SSID `[/]Free WiFi` → **`wiguard analyze` kończy się `MarkupError`** (traceback); w `scan` wyniki przechwytywania tracone na etapie raportu. SSID `[bold red blink]…` zmienia wygląd raportu (podszycie UI). | `rich.markup.escape()` / obiekty `Text` dla danych z eteru; test regresyjny. |
| W19 | P2 · POTWIERDZONE-KOD | `capture/adapter.py:36` | Cały proces (w tym parsowanie Scapy ramek od atakującego) działa jako root; preflight wręcz wymaga `euid==0`. | `CAP_NET_RAW`+`CAP_NET_ADMIN` (systemd `AmbientCapabilities`) zamiast roota. |
| W24 | P1 · POTWIERDZONE | `api/routes.py:169-183` | WebSocket przyjmuje obcy `Origin` (otrzymał wpisy osi czasu); przy bezczynnym kliencie `SIGTERM` nie kończy API („Waiting for background tasks…”). | Usunąć WebSocket (polling REST już istnieje). |
| W25 | P2 · POTWIERDZONE | `api/routes.py:259-275` | SSID `=HYPERLINK(...)` trafia do CSV bez neutralizacji. | Prefiks `'` dla `= + - @` w eksporcie CSV. |

### D. Konfiguracja, CLI, dashboard

| ID | Prio · status | Dowód | Kierunek |
|---|---|---|---|
| W26 | P2 · POTWIERDZONE-KOD | Domyślne `capture.interface = "wlx00c0cab6d8f3"` i `internal_interface = "wlo1"` (`config.py:48-50`) — nazwy z jednego laptopa. | Brak domyślnej wartości + czytelny błąd. |
| W26a | P2 · POTWIERDZONE | YAML `false` jako korzeń przyjmowany jako „domyślne” (`config.py:211`); nieczytelny plik SQLite → HTTP 500; `enroll --ssid Literówka` **nadpisuje plik profili pustą listą**; README „Node 20+”, a lock wymaga Node ≥22.22; `data/evaluations/` nie jest w `.gitignore`. | Drobne poprawki walidacji i dokumentacji. |
| W28 | P2 · POTWIERDZONE-KOD | Jitter i „missed beacons” (`features/timing.py`), `wraps/large_gaps/max_forward_gap` (`features/sequence.py`) są liczone, ale **żaden detektor ich nie używa** (environment czyta tylko interwał). | Usunąć albo jawnie oznaczyć jako telemetrię badawczą. |
| W29 | P2 · POTWIERDZONE | Dashboard pokazuje wynik jako „87/100”, co sugeruje prawdopodobieństwo, choć dokumentacja słusznie temu zaprzecza. | Pokazywać poziom (Info/Suspicious/Evil Twin) i surową wartość bez „/100”. |
| W30 | P2 · POTWIERDZONE | Na 390 px poziome przewijanie nawigacji i tabeli; `<tr onClick>` bez obsługi klawiatury (`OverviewView.tsx:33`); szczegóły sygnałów (`details`: wartości, progi) nie są wyświetlane. | Link w komórce, responsywna nawigacja, renderowanie `details`. |

### E. Testy i ewaluacja

| ID | Prio · status | Ustalenie |
|---|---|---|
| **W27** | P2 · POTWIERDZONE | `tests/test_cli.py:41` (`test_replay_writes_a_replay_database`) sprawdza `"1 open alert"` w tekście zawijanym przez Rich na 80 kolumnach; wynik zależy od długości ścieżki tymczasowej → **niestabilny** (zaobserwowany FAIL). Sprawdzać kod wyjścia i bazę, nie tekst. |
| **W32** | P1 · POTWIERDZONE-KOD | Scenariusze syntetyczne (`evaluation/synthetic.py`) są na **jednym kanale, z idealnym zegarem, bez hoppingu i jittera**, generowane z tego samego modelu, który zakłada detektor — to test regresji, nie walidacja. Ewaluator (`evaluation/runner.py`) ocenia tylko końcowy werdykt na plik: brak prób z czasem startu/końca, TTD, FP/h, niepewności i ablacji. |
| W31 | P1 · proces | Rozbieżność gałęzi i typ pracy — patrz [02 §6](02-audyt-architektury-i-zaleznosci.md#6-rozbieżność-gałęzi). |
| W33 | P1 · NIEZWERYFIKOWANE | Szerokość licznika TSFT w `rtw_8812au` (32 vs 64 bity → przepełnienie co ~71,6 min) — najdłuższe nagranie trwało 150 s. Wymaga nagrania >72 min przed użyciem TSFT w długim sensorze. |

### Brakujące testy (najwartościowsze)

1. Probe response przeplatane z beaconami (W02) — na zanonimizowanym, prawdziwym nagraniu.
2. Wejście z próbkowaniem hoppingu: ten sam scenariusz bez hoppingu i z 3/38 kanałami; asercja, że werdykt nie zależy od liczby kanałów (W01).
3. Grupa SSID 2,4 + 5 GHz (W05); aktualizacja IE zaufanego AP w grupie ≥3 (W03); A→B→A (W04).
4. Długi przebieg: enrollment krótszy niż analiza (W02/W07); wyparcie starej historii; nieaktywni peerzy.
5. Awaria każdego kroku przejścia w monitor; `SIGTERM`; nieudany start → status `error` (W11/W12/W14).
6. SSID ze znacznikami Rich i znakami sterującymi terminala (W18).
7. Spadek dowodów po eskalacji (W21); dwa źródła identity (W22).
8. Zegar: jeden spóźniony znacznik, skok NTP, okno krótkie vs długie (W06).

## 4. Ograniczenia i BLOCKED

- **BLOCKED — scenariusze ataku na prawdziwym RF.** Zgodnie z poleceniem nie nadawałem żadnych ramek; dowody dla W01/W03/W04/W09 są z reprodukcji programowych. Pomiary RF dotyczą wyłącznie ruchu legalnego (kontrole negatywne).
- **Środowisko RF:** jedno mieszkanie, jeden router (dwa pasma, dwa SSID), 7 BSSID w zasięgu. Wyniki W02/W05/W06 są przykładami istnienia zjawiska, nie oszacowaniem częstości.
- **Długie sesje:** najdłuższe nagranie 150 s; stabilność wielogodzinna, dryf temperaturowy, wpływ korekt NTP i przepełnienie TSFT (W33) — niezmierzone.
- **Drugi chipset / inny AP:** niedostępny.
- **Prywatność:** surowe nagrania pozostały poza repozytorium; w raportach BSSID/SSID są pseudonimizowane (`AP-xxxxxx`).
