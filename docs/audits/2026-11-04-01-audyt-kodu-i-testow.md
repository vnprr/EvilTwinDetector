# Niezależny audyt kodu i testów — 04.11.2026

> Część 1 z 5 niezależnego audytu z 04.11.2026:
> **1. kod i testy** ·
> [2. architektura i zależności](2026-11-04-02-architektura-i-zaleznosci.md) ·
> [3. porównanie z poprzednim audytem](2026-11-04-03-porownanie-z-poprzednim-audytem.md) ·
> [4. architektura docelowa](2026-11-04-04-architektura-docelowa.md) ·
> [5. plan zmian P0/P1/P2](2026-11-04-05-plan-zmian-p0-p2.md).
>
> Skrypty i surowe wyniki: [2026-11-04-dowody/](2026-11-04-dowody/). Kod aplikacji **nie** był modyfikowany.

## 0. Najważniejsze wnioski

1. **Bramki jakości są zielone, ale nie łapią najważniejszych błędów.** Wyniki: pytest 124/1 pominięty, ruff, mypy `--strict`, Biome, tsc, Vitest, build, OpenAPI zgodne. Błędy leżą w kodzie o najniższym pokryciu (`capture/adapter.py` 20%, `runtime/sensor.py` 31%) i w semantyce, której testy nie sprawdzają.
2. **Na prawdziwej karcie pierwsza próba skanu dała 0 pakietów w 120 s, 64 498 nieudanych przełączeń kanału, 102% CPU i kod wyjścia 0** (F-12). Karta zresetowała się na USB w chwili wejścia w tryb monitor i wróciła w trybie managed, a pętla tego nie zauważyła.
3. **Instrukcja enrollmentu z README daje fałszywe alarmy na własnej sieci.** Oba radia 5 GHz routera, przez który host ma internet (`wlo1`), dostały `suspicious` 0,70 (F-02).
4. **W 15-minutowym łagodnym przebiegu sensora (bez żadnego ataku) wszystkie 4 alerty były fałszywe** (§5.4):
   - 2× `suspicious` na radiach 5 GHz własnego routera;
   - 2× `info` na zaufanych radiach — z powodu mieszania liczników sekwencji beaconów i odpowiedzi na sondowanie (13/13 skoków wstecz).
5. **Cechy liczone są od początku życia sensora.** Opóźnienie wykrycia podmiany IE przy tym samym BSSID rośnie liniowo z czasem pracy (60 min → 60,4 min), a jeden restart AP zostaje na zawsze (F-01, F-04).
6. **Prawdziwy AP będący ofiarą burzy deauth dostaje werdykt „Suspicious”** w skali Evil Twin, a ewaluator tego nie widzi (F-09).
7. **Przy domyślnych 38 kanałach detektor deauth praktycznie nie może zadziałać** (75 z 3000 ramek słyszanych; tempo liczone względem czasu zegarowego, a nie nasłuchu) (F-08).
8. **RadioTap TSFT karty daje 3,5–35× mniej zaszumioną estymację clock skew niż zegar hosta**. Rezyduum: 1–5 µs wobec 17–46 µs w oknie 2 min; 35–38 µs wobec 119–149 µs w oknie 15 min. To zmierzona, prosta poprawa (F-05).
9. Bezpieczeństwo: SSID rozgłaszany przez atakującego trafia bez ucieczki do CSV (iniekcja formuł) i do podpowiadanej komendy `sudo` (iniekcja powłoki). WebSocket przyjmuje połączenia z dowolnej strony WWW (F-20, F-27, F-28).
10. Wynik: **NO-GO dla eksperymentów B–D** z planu pracy do czasu zamknięcia P0 ([część 5](2026-11-04-05-plan-zmian-p0-p2.md)).

## 1. Zakres, metoda, środowisko

**Metoda:**

- przeczytanie całego kodu Pythona (40 plików) i dashboardu (22 pliki);
- uruchomienie wszystkich bramek;
- pomiar pokrycia;
- skrypty-sondy odtwarzające podejrzane zachowania (bez zmian w kodzie aplikacji; podmiany obiektów tylko w procesie sondy);
- pasywne testy na karcie Alfa;
- porównanie z poprzednim audytem dopiero na końcu ([część 3](2026-11-04-03-porownanie-z-poprzednim-audytem.md)).

| | |
|---|---|
| Repozytorium | gałąź `refactor` = `origin/claude/thesis-review-implementation-td8t12`, HEAD `4cdcbb8` (30.10.2026), drzewo czyste |
| Inne gałęzie | lokalny `main` (`5d7b343`) ma 2 commity **niezmergowane i niewypchnięte**: Etap 5A (ewaluacja datasetów, 1202 linie) i 5B (playbooki laboratoryjne, 1280 linii); `origin/main` = `5c6f91b`. Dodatkowy worktree `/tmp/wiguard-audit-current` na tym samym HEAD. |
| System | Pop!_OS 24.04, kernel `7.2.6-76070206-generic` (raport sprzętowy z maja: `6.18.7`) |
| Narzędzia | Python 3.12.3, uv 0.13.7 (zainstalowany w katalogu tymczasowym, poza repo), Node 22.23.4, npm 10.9.9 |
| Zależności (lock) | fastapi 0.162.0, pydantic 2.14.2, scapy 2.8.0, typer 0.27.3, rich 15.0.0, starlette 1.10.0, uvicorn 0.54.0; react 19.2, vite 7.3.7 |
| Karta | Alfa `0bda:8812` RTL8812AU, `wlx00c0cab6d8f3`, sterownik **`rtw_8812au`** (w raporcie z maja `rtw88_8812au`), firmware 52.14.0, domena regulacyjna PL |
| Wi-Fi hosta | `wlo1` połączony (kanał 36). Nie był zmieniany; przez cały audyt pozostał połączony. |

**Ograniczenia (BLOCKED / NIEZWERYFIKOWANE):**

- brak laboratorium z drugim AP, więc **żadnych** scenariuszy ataku na RF;
- środowisko radiowe rzadkie (7 BSSID, z czego 4 to jeden router), więc pomiar FP nie jest reprezentatywny dla biura czy uczelni;
- brak drugiego chipsetu;
- uruchomienia CI na GitHubie nie widziałem;
- przyczyny resetów USB karty nie ustaliłem (F-11).

## 2. Bramki jakości (uruchomione 04.11.2026)

| Bramka | Polecenie | Wynik |
|---|---|---|
| testy Pythona | `uv run pytest` | **124 zaliczone, 1 pominięty** (`test_real_capture.py`: brak nagrania), 14,7 s |
| lint | `uv run ruff check src tests` | bez uwag |
| format | `uv run ruff format --check src tests` | 54 pliki zgodne |
| typy | `uv run mypy` (strict) | 0 błędów, 40 plików |
| scenariusze syntetyczne | test `test_fixtures_evaluate` + `test_committed_fixtures_match_the_generator` | 10/10, fixtures zgodne z generatorem |
| dashboard lint | `npm run lint` (Biome) | bez uwag |
| dashboard typy | `npm run typecheck` | 0 błędów |
| dashboard testy | `npm test` (Vitest) | **5/5** (2 pliki) |
| dashboard build | `npm run build` | OK; chunki 370 kB + 366 kB (Recharts) |
| zgodność API | `wiguard api --print-openapi` vs `dashboard/openapi.json`; `npm run api:types` + `git diff` | zgodne |
| podatności | `pip-audit`; `npm audit` | Python: brak; npm: 3 *moderate* tylko w narzędziu deweloperskim (`openapi-typescript` → `minimatch`) |
| eksperyment | `python experiments/hopping_simulation.py` | wynik zgodny z README ([hopping.txt](2026-11-04-dowody/hopping.txt)) |

**Pokrycie** (`coverage run --branch -m pytest`): **91%** łącznie. Najsłabsze miejsca:

| Plik | Pokrycie |
|---|---:|
| `capture/adapter.py` | 20% |
| `runtime/sensor.py` | 31% |
| `cli/commands.py` | 70% |
| `capture/engine.py` | 80% |

Pozostałe pliki: 89–100%.

## 3. Mapa implementacji

| Obszar | Stan | Dowód |
|---|---|---|
| Parser (beacon, probe response, deauth, disassoc; IE z TLV; FCS) | **IMPLEMENTED** | testy + sprawdzone ramki z flagą FCS (`Dot11FCS` dekodowany, FCS nie trafia do IE) |
| Fingerprint IE | **IMPLEMENTED** | na RF: 1 fingerprint beaconów na AP przez 15 min (7/7 AP); odpowiedzi na sondowanie mają własny, inny fingerprint, więc liczenie IE tylko z beaconów jest słuszne |
| Clock skew | **IMPLEMENTED, jakość do poprawy** | na RF: stabilny w sesji (±0,4 ppm wobec progu 5 ppm); oś czasu hosta 3,5–35× bardziej zaszumiona niż TSFT (F-05) |
| Sekwencje | **PARTIAL** | arytmetyka poprawna; semantyka skumulowana (F-04) |
| RSSI | **PARTIAL** | rozkład dwumodalny i odbiór z sąsiednich kanałów zanieczyszczają statystykę (F-06) |
| Zaufane profile i enrollment | **BROKEN w trybie live** | F-02, F-03 |
| Duplikat BSSID — zegar | **IMPLEMENTED** | testy; sonda P1 wykrywa |
| Duplikat BSSID — kanały | **PARTIAL** | brak przeplatania (F-10) |
| Burza deauth | **IMPLEMENTED offline / BROKEN przy domyślnym hoppingu** | F-08 |
| Środowisko (ten sam SSID) | **PARTIAL** | FP w sieciach dwupasmowych (F-07) |
| Korelacja noisy-OR | **IMPLEMENTED**; jednostka do zmiany | część 2, §4.2 |
| Przechwytywanie live | **BROKEN przy resecie karty** | F-12 |
| Sensor + SQLite | **PARTIAL** | F-15, F-21, F-22 |
| Replay | **IMPLEMENTED, deterministyczny** | 2 replaye → identyczne alerty i znaczniki czasu |
| API tylko do odczytu | **IMPLEMENTED**; bezpieczeństwo częściowe | F-20, F-27 |
| Dashboard Blue | **IMPLEMENTED** | §6 |
| Dashboard Red, kontroler laboratorium, ground truth | **MISSING** | — |
| Ewaluator RF (TTD, FP/h, ablacja) | **MISSING** | F-31 |

## 4. Ustalenia

Format: **ID — tytuł (priorytet)**, potem dowód, miejsce w kodzie, skutek i naprawa. Priorytety i plan znajdują się w [części 5](2026-11-04-05-plan-zmian-p0-p2.md).

### 4.1. Przechwytywanie i sprzęt

**F-12 — Cicha awaria przechwytywania po resecie karty (P0).**

- **Dowód (sprzęt, 04.11 09:56):**
  - `wiguard scan --duration 120 --channels 1,6,11` zakończył się kodem 0;
  - `packets=0`, `hops=64498`, `failed_hops=64498`, CPU 102%;
  - błędy `No such device (-19)`, a potem `Device or resource busy (-16)`.
- **Przyczyna:** dmesg pokazuje `usb 4-4: USB disconnect` dokładnie w chwili wywołania `enter_monitor`. Karta wróciła jako nowe urządzenie w trybie managed, a NetworkManager ją przejął.
- **Miejsce w kodzie:**
  - [engine.py:76–98](../../src/wiguard/capture/engine.py#L76): błąd strojenia → `continue` bez pauzy;
  - brak wykrycia utraty interfejsu;
  - brak ponownego `enter_monitor`.
- Sonda z atrapą adaptera: 3,4 mln iteracji w 1 s, bez błędu ([runtime_probes.txt](2026-11-04-dowody/runtime_probes.txt)).
- **Skutek:** sensor „działa” bez danych, a dashboard pokazuje „online”. `/api/sensor` ocenia stan wyłącznie po wieku ostatniego zapisu. Widok „System” nie pokazuje `failed_hops` ani `channel_errors`, choć są w statusie ([SystemView.tsx](../../dashboard/src/views/SystemView.tsx)).
- **Ta sama pętla bez sprawnej awarii karty:** wystarczy kanał dopuszczony przez walidację (1–196), ale nieistniejący albo zablokowany w domenie regulacyjnej (np. 14 w PL: `2484 MHz [14] (disabled)`).
- **Naprawa:** nadzorca przechwytywania z watchdogiem (część 4, §3.1).
- **Test:** atrapa ENODEV i powrót w trybie managed.

**F-13 — Przygotowanie karty poza `try/finally` (P1).**

- **Miejsce:** [engine.py:65–67](../../src/wiguard/capture/engine.py#L65).
- **Skutek:** błąd `iw set type monitor` (po `ip link set down`) albo Ctrl+C w pauzie zostawia kartę wyłączoną lub w trybie monitor, a plik pcap otwarty.
- **Naprawa:** przenieść do `try`.

**F-14 — `sniff()` na każde okno nasłuchu (dwell), brak filtra BPF, przepustowość Scapy (P1).**

- **Miejsce:** [engine.py:92](../../src/wiguard/capture/engine.py#L92).
- **Dowody:**
  - dmesg: pary „entered/left promiscuous mode” co 0,56 s;
  - Scapy dekoduje **~2 000 ramek/s**, a cały potok ~2 500 beaconów/s ([runtime_probes.txt](2026-11-04-dowody/runtime_probes.txt));
  - w nagraniu z enrollmentu 76% ramek (735 kontrolnych, 30 danych z 1006) nie jest używanych.
- **Skutek:** przerwy w nasłuchu przy każdym przełączeniu; ryzyko gubienia ramek w zatłoczonym eterze; częste przełączanie filtra RX w sterowniku (wpływ na stabilność niezweryfikowany).
- **Naprawa:** jedno gniazdo z BPF (część 4, §3.1).

**F-16 — NetworkManager zarządza kartą przechwytującą (P1).**

- `nmcli` pokazuje `wlx00c0cab6d8f3: disconnected` (zarządzana).
- Po resecie USB NM przejmuje interfejs; preflight tego nie sprawdza ([adapter.py:33](../../src/wiguard/capture/adapter.py#L33)).
- **Naprawa:** ostrzeżenie + instrukcja `nmcli device set … managed no`.

**F-17 — `PcapWriter(sync=True)`, nadpisywanie pliku, zły nagłówek (P2).**

- [engine.py:65](../../src/wiguard/capture/engine.py#L65): synchronizacja na dysk po każdym pakiecie.
- Istniejący plik jest nadpisywany bez ostrzeżenia.
- Pusty przebieg zapisuje nagłówek Ethernet zamiast RadioTap (`WARNING: PcapWriter: unknown LL type for NoneType`, zaobserwowane).

**F-11 — Niestabilność karty na USB (P0, operacyjne).**

- W buforze jądra **315 resetów USB w ~14 h** (03.11 19:54 → 04.11 09:56), mediana odstępu 22 s.
- Wcześniej: `failed to validate firmware`, `failed to leave idle state`.
- Większość resetów nie była poprzedzona aktywnością przechwytywania (314/315 bez przełączania trybu promiscuous w poprzedzających 3 s).
- Przyczyna (zasilanie, kabel, port, regresja `rtw_8812au` w kernelu 7.2): **NIEZWERYFIKOWANA**.
- W trakcie moich testów po 09:56 nie wystąpił już żaden reset.

### 4.2. Cechy

**F-01 — Stan „od początku życia sensora” zamiast okna czasu (P0).**

- **Miejsce:** [profile.py:105](../../src/wiguard/features/profile.py#L105), [profile.py:125](../../src/wiguard/features/profile.py#L125) (dominanta IE z całej historii), [profile.py:96](../../src/wiguard/features/profile.py#L96) (kanały), [profile.py:101](../../src/wiguard/features/profile.py#L101) (sekwencje).
- **Dowód (sonda P2):** prawdziwy AP słyszany 1/10/60 min, potem kopia z innym IE i tym samym BSSID. `ie_fingerprint_changed` pojawia się po 1,0/10,2/60,4 min.
- **Skutek:** opóźnienie sygnału `ie_fingerprint_changed` zależy od czasu pracy sensora, a nie od ataku. Częściowo łagodzą to inne sygnały: kopia z innym licznikiem sekwencji daje od razu `sequence_backward_jump` (MEDIUM, tylko `info`), a inny zegar — `clock_skew_changed`, jeśli profil ma skew (weryfikacja niezależna: teza „częściowo”).
- **Naprawa:** okna czasu (część 4, §3.3).

**F-04 — Skoki sekwencji skumulowane, mieszane typy ramek (P0, potwierdzone na RF).**

- **Miejsce:** [identity.py:128](../../src/wiguard/detection/identity.py#L128) porównuje skumulowaną liczbę skoków z całej sesji z liczbą z krótkiego enrollmentu. [profile.py:101](../../src/wiguard/features/profile.py#L101) dodaje do jednego licznika beacony i odpowiedzi na sondowanie.
- **Dowód (sonda P6):** jeden restart → `info` 0,42 aktywne godzinę później.
- **Na RF:** sygnał pojawił się na obu zaufanych radiach w łagodnym przebiegu bez restartu. 13/13 skoków wypadło na przejściu beacon ↔ probe response (osobne liczniki w AP, §5.4).
- **Dodatkowo (weryfikacja niezależna):** analizator ignoruje czas między próbkami. Jeśli AP nie był słyszany tak długo, że licznik przesunął się o > 2048 (~205 s przy 10 beaconach/s — łatwe przy hoppingu albo nieudanych przełączeniach), krok liczy się jako skok wstecz ([sequence.py](../../src/wiguard/features/sequence.py)). Odpowiedzi na sondowanie trafiają też do sygnału `duplicate_bssid_sequence_conflict`.
- **Naprawa:** liczba skoków w oknie, tylko beacony, z pominięciem kroków po przerwie dłuższej niż próg czasu. Z tego powodu zmiana wchodzi do P0-3.

**F-05 — Oś czasu estymacji skew: zegar hosta zamiast TSFT karty (P1).**

- **Miejsce:** [clock.py:93](../../src/wiguard/features/clock.py#L93) używa `packet.time`.
- **Pomiar na karcie** (ten sam AP, te same ramki):

| Nagranie | Rezyduum `packet.time` | Rezyduum RadioTap TSFT |
|---|---:|---:|
| 3 kanały, 120 s | 33–35 µs | 1 µs |
| 38 kanałów, 120 s | 17–46 µs | 3–5 µs |
| 38 kanałów, 900 s (sensor) | 119–149 µs | 35–38 µs |

  TSFT obecne w 1006/1006 ramek. Wynik ciągły przez 207 przeskoków. Różnica skew host − karta ≈ 0,9 ppm (zegar odniesienia ma własny błąd).
- **Naprawa:** TSFT, gdy monotoniczne; `time_source` i `sensor_id` w profilu.

**F-06 — Statystyka RSSI zanieczyszczona (P1).**

- **Dowód RF:**
  - AP z kanału 6 słyszany przy strojeniu na 4, 5, 6, 7, 8 (po ~12 ramek na kanał);
  - AP z kanału 36 słyszany przy strojeniu na 100 z RSSI −89,6 dBm wobec −51,4 dBm na kanale własnym;
  - na kanale własnym RSSI jest **dwumodalny** (~−25 i ~−50 dBm; RadioTap ma kilka przestrzeni nazw anten, a [frames.py:179](../../src/wiguard/features/frames.py#L179) czyta pierwszą).
- **Skutek:**
  - odchylenie 12–18 dB, więc tolerancja `rssi_shifted` = max(12, 4σ) sięga 50–72 dB, czyli sygnał jest praktycznie wyłączony;
  - średnia zależy od proporcji modów.
- **Naprawa:** mediana z ramek, w których kanał strojenia = kanał rozgłaszany ([skrypt](2026-11-04-dowody/rssi_by_tuned.py)).
- **Uwaga:** wybór kanału z IE zamiast z RadioTap ([frames.py:108](../../src/wiguard/features/frames.py#L108)) jest **słuszny**. Kanał z RadioTap generowałby fałszywe konflikty kanałów.

**F-39 — 6 GHz nieobsługiwane (P2).** `frequency_to_channel(5955)` → `None`. Ograniczenie do udokumentowania.

### 4.3. Detekcja i enrollment

**F-02 — Enrollment niekompletny, więc fałszywe alarmy na własnej sieci (P0).**

- **Dowód RF:**
  - `wiguard enroll --duration 120` (README), domyślne 38 kanałów: zapisane 2 profile (57 i 59 ramek, radia 2,4 GHz routera);
  - radia 5 GHz tej samej sieci (40 i 35 ramek < `enrollment_min_frames` 50, [config.py:82](../../src/wiguard/config.py#L82)) nie zostały zapisane;
  - `analyze` tego samego nagrania: **oba radia 5 GHz → `suspicious` 0,70, `unknown_bssid_for_trusted_ssid`**;
  - jednym z nich jest AP, do którego podłączony jest `wlo1`.
- **Symulacja (sonda P4)** dla słabszego AP: 120 s → 30 beaconów → 0 profili; 300 s → 74 beacony → 1 profil ze skew.
- **Miejsce:** [identity.py:42](../../src/wiguard/detection/identity.py#L42) (HIGH dla każdego nieznanego BSSID z zaufanym SSID).
- Dotyczy też SSID współdzielonych przez wiele organizacji (np. `eduroam`).
- **Naprawa:** część 4, §3.6.

**F-03 — Enrollment nadpisuje plik; pusty wynik po cichu wyłącza identity (P0).**

- **Miejsce:** [commands.py:193–195](../../src/wiguard/cli/commands.py#L193).
- **Dowód:** `enroll home` + `enroll --ssid CorpNet` → zostaje tylko CorpNet; `--ssid TypoNet` → plik z 0 profili, kod 0.
- Podpowiedź w dashboardzie zachęca dokładnie do tej komendy.

**F-07 — Detektor środowiska nie rozróżnia pasm (P1).**

- **Miejsce:** [environment.py:55](../../src/wiguard/detection/environment.py#L55) (grupowanie po samym SSID).
- **Dowód (sonda P3):** 3 radia 5 GHz + 2 radia 2,4 GHz jednej sieci (różne IE „rates”) → **oba radia 2,4 GHz `suspicious` 0,60**.
- **Eskalacja (arytmetyka z kodu, weryfikacja niezależna):** dowolna burza deauth na innym AP tej sieci jest linkowana do AP z dowodem environment ([correlation.py:142](../../src/wiguard/correlation.py#L142)): 1 − 0,4 · 0,45 = **0,82, czyli `evil_twin` dla legalnego radia**.

**F-08 — Tempo deauth liczone względem czasu zegarowego (P0 dla metodyki).**

- **Miejsce:** [disruption.py:108](../../src/wiguard/features/disruption.py#L108) (`len(recent) / window_seconds`).
- **Dowód:** [hopping.txt](2026-11-04-dowody/hopping.txt): przy 38 kanałach słyszane 75 z 3000 ramek burzy, brak alertu deauth i brak eskalacji do `evil_twin`; przy 3 kanałach TTD 7,9 s.
- **Skutek:** domyślna konfiguracja nie wykrywa deauth, więc FN detektora deauth w eksperymencie byłby artefaktem planu kanałów.
- **Naprawa:** część 4, §3.9.

**F-10 — Konflikt kanałów bez przeplatania (P1).**

- **Miejsce:** [duplicate.py:122](../../src/wiguard/detection/duplicate.py#L122).
- **Dowód (sonda P5):** 6 → 11 → 6 → `suspicious` 0,70 `duplicate_bssid_channel_conflict`.

### 4.4. Korelacja i alerty

**F-09 — Ofiara burzy deauth dostaje werdykt Evil Twin (P0).**

- **Dowód:** `wiguard analyze classic_evil_twin.pcap`:
  - twin `evil_twin` 0,865;
  - **prawdziwy, zaufany AP `suspicious` 0,55** (sam `deauth_storm`).
- Także w `hopping_simulation` („alert_opened 00:11:22:aa:00:01”).
- [runner.py](../../src/wiguard/evaluation/runner.py) patrzy tylko na `target_bssid`, więc tego FP nie liczy.
- **Naprawa:** role `suspect`/`target` (część 4, §3.5).

**F-18 — Alert: werdykt maksymalny, wyjaśnienie bieżące (P1).**

- **Miejsce:** [writer.py:223–224](../../src/wiguard/runtime/writer.py#L223).
- **Dowód (sonda P10):** zapisane `evil_twin` 0,865 i „…Weak evidence on its own.”.

**F-35/F-36/F-37 — drobne (P2):**

- `disruption.summaries()` bez `now` ([pipeline.py:176](../../src/wiguard/pipeline.py#L176)) — dotyczy tylko JSON-u wyniku;
- podwójne uzupełnianie SSID ([pipeline.py:157](../../src/wiguard/pipeline.py#L157), [correlation.py:111](../../src/wiguard/correlation.py#L111));
- martwe `APTracker.ssid_of`, nieużywane `Severity.LOW`.

### 4.5. Runtime i baza

**F-15 — Deduplikacja zdarzeń po (moduł, BSSID) przy dwóch detektorach identity (P1).**

- **Miejsce:** [writer.py:143](../../src/wiguard/runtime/writer.py#L143).
- **Dowód (sonda P1):** 5 zapisów → 10 wierszy `detection_events` i 10 wpisów osi czasu (oczekiwane 2 i 2).
- **Skutek:** zalewanie osi czasu i WebSocketu; zawyżone liczniki zdarzeń w analizie.

**F-21 — Brak pojęcia przebiegu (P0 dla pracy).**

- Baza nie zapisuje SHA kodu, konfiguracji, profili ani sprzętu.
- Ponowny replay do tej samej bazy aktualizuje otwarte alerty poprzedniego przebiegu (oś czasu 6 → 8, te same `id` alertów).

**F-22 — Status `live` po nieudanym starcie; wyjątek z `finally` może przykryć przyczynę (P1).**

- **Miejsce:** [sensor.py:62](../../src/wiguard/runtime/sensor.py#L62), [sensor.py:73](../../src/wiguard/runtime/sensor.py#L73).
- **Dowód:** preflight `AdapterError`, a w bazie `mode=live` z bieżącym czasem, więc API przez ~15 s raportuje „online”.

**F-23 — Ocena i zapis w wywołaniu zwrotnym pakietu (P2).**

- **Miejsce:** [sensor.py:54](../../src/wiguard/runtime/sensor.py#L54).
- **Koszt zmierzony:** 500 AP → `evaluate` 0,31 s + zapis 0,02–0,03 s, w tym czasie bez odbioru.

**F-24 — Nieograniczony stan w pamięci; zapis wszystkich AP co 5 s (P2).** Koszt umiarkowany (jw.), rośnie z liczbą AP kiedykolwiek słyszanych. To też wektor DoS: zalew beaconami z losowymi BSSID (np. `mdk4`) zwiększa pamięć i liczbę zapisów do bazy bez ograniczenia (weryfikacja niezależna: 20 tys. fałszywych AP → `evaluate` 0,24 s; koszt bazy niezmierzony). Naprawa w P0-3 (usuwanie z pamięci) i P2-6.

**F-25 — `StateWriter.open` wstrzykuje schemat do obcej bazy SQLite (P2).** Dowód: tabele WiGuard dopisane obok `invoices`, kod 0.

**F-26 — Brak WAL (P2).** Czytelnik i zapis się blokują (domyślny dziennik rollback); przy sensorze działającym jako root dochodzą uprawnienia plików `-wal`/`-shm`, które trzeba uwzględnić.

**F-38 — Start harmonogramu replay (P2).** [replay.py:43–44](../../src/wiguard/runtime/replay.py#L43): przed pierwszą ramką zarządzającą `last_timestamp = 0`. Na prawdziwym nagraniu nie wystąpił (pierwszy zapis po 5,77 s).

### 4.6. API, dashboard, bezpieczeństwo

**F-20 — WebSocket bez kontroli `Origin`, API bez kontroli `Host` (P1).**

- **Miejsce:** [routes.py:169](../../src/wiguard/api/routes.py#L169), [app.py](../../src/wiguard/api/app.py).
- **Dowód:** połączenie z `Origin: https://evil.example` przyjęte; `GET /api/aps` z `Host: attacker.example` → 200.
- **Skutek:** dowolna strona otwarta w przeglądarce operatora może czytać oś czasu (CSWSH); DNS rebinding daje odczyt całego API.

**F-27 — Iniekcja formuł do CSV (P1).**

- **Miejsce:** [routes.py:272](../../src/wiguard/api/routes.py#L272).
- **Dowód:** SSID `=HYPERLINK(…)` po zdekodowaniu CSV zaczyna się od `=`.
- SSID nadaje każdy w zasięgu radiowym.

**F-28 — Iniekcja powłoki w podpowiedzi enrollmentu (P1).**

- **Miejsce:** [AccessPointView.tsx:58](../../dashboard/src/views/AccessPointView.tsx#L58): `--ssid "{ap.ssid}"`.
- SSID `$(reboot)` (9 bajtów) wykona się po wklejeniu; komenda wymaga `sudo`.

**F-29 — WebSocket: blokujący SQLite w pętli zdarzeń, rozłączenie wykrywane dopiero przy wysyłce (P2).** [routes.py:176](../../src/wiguard/api/routes.py#L176) (kod; skutek nie mierzony).

**F-30 — Dashboard (P2):**

- wiersze tabeli klikalne tylko myszą (`<tr onClick>`);
- Recharts dla 2 wykresów;
- brak rozróżnienia ofiary i podejrzanego (wynika z F-09);
- WebSocket nie łączy się ponownie (stan „polling” zostaje na stałe; działa, ale bez push).

### 4.7. Ewaluacja, eksperymenty, dokumentacja

**F-31 — Brak ewaluatora RF z ground truth (P0 dla pracy).**

- Ewaluator ocenia scenariusz, a nie próbę: brak TTD, FP/h, ablacji klas sygnałów i baseline SSID/BSSID.
- Scenariusze syntetyczne są idealne:
  - ciągły nasłuch, zero jittera;
  - bliźniak z innym producentem i innymi „rates”;
  - trwają 6–8 s.
- To dobra regresja logiki, ale nie przybliżenie RF ([THESIS-PLAN.md §5](../THESIS-PLAN.md) mówi to samo).

**F-32 — Niezmergowane prace na lokalnym `main` (P1).** Etap 5A (`29402e7`: ewaluacja datasetów, profile kalibracyjne) i 5B (`5d7b343`: 10 playbooków laboratoryjnych, sanityzacja danych) istnieją tylko lokalnie. Kod 5A jest pod stare API; playbooki są wartościowe po aktualizacji.

**F-33 — Nieaktualny skrypt.** [run_alfa_monitor_tsf_check.sh](../../experiments/run_alfa_monitor_tsf_check.sh) odwołuje się do `requirements.txt` i `.venv`, których nie ma (P2).

**F-40 — Luki w pokryciu modelu zagrożeń (P2, rozszerzenie).**

- **Ataki typu KARMA/MANA** (hostapd-mana, WiFi Pineapple): jeden BSSID odpowiada na sondowania wieloma różnymi SSID. WiGuard zapamiętuje tylko najczęstszy SSID ([profile.py `ssid`](../../src/wiguard/features/profile.py)) i nie ma sygnału „wiele SSID z jednego BSSID”, choć jest on pasywny i tani.
- **Obniżenie zabezpieczeń** (np. WPA2 → otwarta albo PMF wymagane → brak PMF) jest widoczne tylko pośrednio, jako zmiana fingerprintu IE (RSN to element kluczowy). Osobny sygnał „downgrade” byłby czytelniejszy w wyjaśnieniu.
- Obie luki warto wymienić w rozdziale o ograniczeniach albo dodać jako sygnały rodziny `namespace`/`ie`.

**F-41 — Błędy wejścia CLI kończą się tracebackiem (P2).** `--channels 1,x` → `ValueError`; `analyze` pliku, który nie jest pcap → `Scapy_Exception` (zamiast jednolinijkowego błędu jak przy `ConfigError`).

**F-34 — Rozjazd dokumentacji (P1/P2):**

- liczba testów: 112 (ROADMAP), 122 (ARCHITECTURE), faktycznie 124;
- „P0 zamknięte” — nieprawda (część 3, §3);
- README zaleca enrollment z F-02;
- ARCHITECTURE: „zdarzenia zapisywane tylko przy zmianie” — nieprawda (F-15);
- cel audytu mówi o pracy „licencjackiej”, a [THESIS-PLAN.md](../THESIS-PLAN.md) — o „inżynierskiej”, z zastrzeżeniem, żeby typu nie zmieniać. Do wyjaśnienia z promotorem.

## 5. Testy na karcie Alfa (pasywne, 04.11.2026)

Wszystkie nagrania są pasywne: brak nadawania, `wlo1` nietknięty i połączony przed i po każdym przebiegu. Pliki pcap zawierają identyfikatory sąsiednich sieci, dlatego **nie są w repozytorium**. W raporcie AP są zanonimizowane (`AP-xxxxxx` = skrót SHA-256 BSSID).

### 5.1. Przebiegi

| # | Polecenie | Wynik |
|---|---|---|
| R1 | `scan --duration 120 --channels 1,6,11 --save-pcap …` | **0 pakietów**, 64 498/64 498 nieudanych przełączeń, CPU 102%, kod 0. Reset USB w chwili `enter_monitor` (F-12). |
| R2 | to samo, ponownie | 271 pakietów (270 beaconów), 207 przełączeń bez błędu, CPU 4%, 3 AP |
| R3 | `enroll --duration 120` (README, 38 kanałów, `--save-pcap`) | 1006 pakietów (239 beaconów, 735 kontrolnych, 30 danych, 2 probe request); 6 AP; **zapisane 2 profile** (57 i 59 ramek), cykl przeskoku zmierzony: **22,0 s** |
| R4 | `analyze` nagrania R3 z profilami z R3 | **2× `suspicious` 0,70** na radiach 5 GHz własnego routera (F-02) |
| R5 | `sensor --duration 900` (38 kanałów, profile z R3, `--save-pcap`) | §5.4 |

### 5.2. Pola RadioTap (rtw_8812au, kernel 7.2.6)

- TSFT, kanał, `dBm_AntSignal` i flaga FCS są obecne w 100% ramek.
- RadioTap ma rozszerzenia `Ext` i `RadiotapNS` (wiele przestrzeni nazw anten).
- Ramki z FCS są poprawnie dekodowane przez parser WiGuard.

### 5.3. Cechy na prawdziwym RF

| AP (anonim.) | Rola | Ramki/120 s (38 kan.) | Kanały strojenia, na których słyszany | RSSI | Skew host / TSFT |
|---|---|---:|---|---|---|
| AP-4dee1b | router, 2,4 GHz, SSID A | 59 | 4, 5, 6, 7, 8 | −27,0 ± 9,0 | −6,54 / −7,57 ppm |
| AP-14e7f3 | router, 2,4 GHz, SSID B | 57 | 4–8 | −24,9 ± 6,2 | −6,65 / −7,57 |
| AP-2be741 | router, 5 GHz, SSID A | 40 | 36, **100** | −61,0 ± 16,6 | −6,86 / −7,55 |
| AP-2021d8 | router, 5 GHz, SSID B (**`wlo1` podłączony**) | 35 | 36, **100** | −59,0 ± 15,4 | −6,57 / −7,55 |
| AP-31f820 | sąsiad, 5 GHz | 26 | 44 | −87,8 ± 0,6 | −6,02 / −6,80 |
| AP-92163d | sąsiad, 5 GHz | 22 | 60 | −90,8 ± 1,0 | +0,01 / −0,89 |

Obserwacje:

- **(a)** 4 BSSID jednego routera mają ten sam skew (wspólny oscylator radiów 2,4 i 5 GHz), a sąsiad różni się o ~7 ppm, więc skew rozróżnia urządzenia.
- **(b)** Skew tego samego AP między R3 a R5 zmienił się o ≤ 0,4 ppm (próg 5 ppm).
- **(c)** Odbiór z sąsiednich kanałów jest regułą dla silnych AP.
- **(d)** Słaby AP (−90 dBm) daje 22 ramki w 120 s, więc progi minimalnej liczby próbek trzeba dobierać do planu kanałów.

### 5.4. Łagodny przebieg sensora (15 min, bez ataku)

`wiguard sensor --duration 900` na domyślnych 38 kanałach, z profilami z R3, z `--save-pcap`:

- **Przechwytywanie:** 1551 przełączeń kanału (0 błędów), 11 387 pakietów, w tym 1665 beaconów (15%) i 17 odpowiedzi na sondowanie. 85% pakietów to ramki, których WiGuard nie używa (F-14).
- **Zasoby:** CPU 5%, maks. RSS 68 MB.
- **Stabilność:** brak resetów USB w trakcie przebiegu; karta przywrócona do trybu managed, `wlo1` połączony.
- **Wynik:** 7 AP, **4 otwarte alerty, wszystkie fałszywe** (w otoczeniu nie było ataku):

| AP | Werdykt | Sygnał | Przyczyna (ustalona) |
|---|---|---|---|
| AP-2021d8 (router, 5 GHz, `wlo1` podłączony) | `suspicious` 0,70 | `unknown_bssid_for_trusted_ssid` | niekompletny enrollment (F-02) |
| AP-2be741 (router, 5 GHz) | `suspicious` 0,70 | jw. | jw. |
| AP-14e7f3 (router, 2,4 GHz, **zaufany**) | `info` 0,42 | `sequence_backward_jump` | patrz niżej |
| AP-4dee1b (router, 2,4 GHz, **zaufany**) | `info` 0,42 | jw. | jw. |

**Przyczyna skoków sekwencji (sprawdzona na nagraniu, [seq_jumps.py](2026-11-04-dowody/seq_jumps.py)):**

- **13 z 13** skoków wstecz u 6 AP wystąpiło dokładnie na przejściu *beacon ↔ probe response*, przy rosnącym TSF.
- Przykład: beacon `seq 3382`, 0,49 s później odpowiedź na sondowanie `seq 2178`.
- AP numerują beacony i odpowiedzi na sondowanie osobnymi licznikami, a WiGuard wrzuca oba typy ramek do jednego licznika ([profile.py:101](../../src/wiguard/features/profile.py#L101)).
- To potwierdza F-04 na prawdziwym RF: zaufany AP dostaje sygnał „restart lub drugi nadajnik” bez restartu.

**Pozostałe obserwacje:**

- Skew zaufanych radiów w R5 różni się od enrollmentu (R3) o 0,10–0,42 ppm, czyli jest stabilny.
- RSSI radiów 5 GHz: ±17 dB (F-06).
- 4 detekcje → 4 wpisy osi czasu: deduplikacja działa, gdy na AP jest tylko jeden detektor modułu identity (F-15 dotyczy przypadku z dwoma).

## 6. Dashboard w przeglądarce

Przebieg testu:

- API uruchomione na bazie z R5 (`wiguard api --state-path …`), dashboard przez `vite preview` na porcie 5173.
- Zrzuty ekranu w headless Chrome (`--headless=new`, 1400×1000) widoków `/`, `/alerts/{id}` i `/aps/{bssid}`.
- Zrzuty zawierają nazwy sąsiednich sieci, więc nie są w repozytorium.

**Wynik:**

- Wszystkie endpointy GET zwracają 200 w 2–5 ms (`health`, `stats`, `sensor`, `aps`, `alerts`, `events`, `timeline`, `trusted-profiles`, `config`, `export/alerts.csv`).
- `/api/sensor` poprawnie raportuje `stale` po zatrzymaniu sensora, a baner w UI to pokazuje.
- Widoki renderują się bez pustych stanów: lista AP z werdyktami, karty dowodów per detektor z ważnością sygnałów, oś czasu AP, wykresy RSSI i skew.

**Obserwacje UX:**

- **(a)** Router użytkownika ma czerwonawą etykietę „Suspicious”, a podpowiedź zaleca `wiguard enroll --duration 120 --ssid "<SSID>"`. Wykonanie jej **nadpisze** plik profili, usuwając drugi zapisany profil (F-03), i znów zapisze tylko radia z ≥ 50 ramkami (F-02). Podpowiedź utrwala błąd.
- **(b)** Zaufane radia mają status „Info” przez artefakt sekwencji (§5.4).
- **(c)** Etykieta „live updates” ma niski kontrast (biały tekst na jasnozielonym tle).

**Uwaga:** nie testowałem klawiatury, czytnika ekranu ani wąskich ekranów (NIEZWERYFIKOWANE).

## 7. Niezależna weryfikacja

Osobny agent, bez dostępu do moich wniosków poza listą tez, próbował obalić 13 kluczowych twierdzeń, czytając kod i uruchamiając własne skrypty (bez sprzętu, bez zmian w repo). Wynik:

- **12 tez potwierdzonych**: deduplikacja, ofiara deauth, pasma w environment, konflikt kanałów, pętla przechwytywania, status `live` po awarii, tempo deauth, mieszanie liczników sekwencji, nadpisywanie profili, `Origin`/`Host`/CSV, iniekcja powłoki, domyślna konfiguracja.
- **1 teza częściowo (F-01)**: doprecyzowana powyżej.
- **Nowe ustalenia** dopisane do F-04, F-07 i F-24.

## 8. Brakujące testy i niezweryfikowane zachowania

| Obszar | Brak |
|---|---|
| Przechwytywanie | utrata interfejsu, powrót w trybie managed, 100% błędów strojenia, Ctrl+C w każdej fazie, błąd `set type monitor` |
| Sensor | status po nieudanym starcie, wyjątek w końcowym zapisie, długi przebieg (pamięć) |
| Enrollment | scalanie, pusty wynik, niekompletne radia |
| Cechy | długi przebieg (okna), RSSI dwumodalny i z sąsiednich kanałów, beacony i odpowiedzi na sondowanie w jednym liczniku sekwencji |
| Środowisko | sieć dwupasmowa, SSID współdzielony |
| Korelacja | ofiara burzy deauth, spójność werdyktu i wyjaśnienia |
| Zapis | deduplikacja przy dwóch detektorach jednego modułu, dwa przebiegi w jednej bazie, obca baza |
| API | `Origin` WebSocket, `Host`, iniekcja CSV |
| Ewaluacja | scenariusze z harmonogramem hoppera (dziś tylko w `experiments/`, poza testami), FP na AP innych niż `target` |
| Sprzęt (NIEZWERYFIKOWANE) | zachowanie przy dużym ruchu (> 2 000 ramek/s), DFS/CSA, AP z WPA3/PMF, drugi chipset, długotrwała stabilność karty |
