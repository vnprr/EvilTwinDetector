# Audyt architektury i zależności — 04.11.2026

> Część 2 z 5 niezależnego audytu z 04.11.2026. Pozostałe części:
> [1. kod i testy](2026-11-04-01-audyt-kodu-i-testow.md) ·
> [3. porównanie z poprzednim audytem](2026-11-04-03-porownanie-z-poprzednim-audytem.md) ·
> [4. architektura docelowa](2026-11-04-04-architektura-docelowa.md) ·
> [5. plan zmian P0/P1/P2](2026-11-04-05-plan-zmian-p0-p2.md).
>
> Stan: gałąź `refactor`, HEAD `4cdcbb8`. Kod nie był zmieniany; wszystkie pomiary
> można powtórzyć skryptami z [2026-11-04-dowody/](2026-11-04-dowody/).

## 1. Wniosek w skrócie

Szkielet jest dobry i warto go zachować:

- jeden potok dla wszystkich trybów,
- jeden parser,
- konfiguracja walidowana przez pydantic,
- API tylko do odczytu,
- typy dashboardu generowane z OpenAPI.

Problemy nie wynikają z nadmiaru warstw. Są **semantyczne**:

- **(a)** cechy liczone są z całego życia sensora, a nie z okna czasu;
- **(b)** jednostką korelacji jest *detektor*, a nie *niezależne źródło dowodu*;
- **(c)** alert nie odróżnia AP podejrzanego od AP atakowanego;
- **(d)** baza nie zna pojęcia *przebiegu* (run), więc nie da się rzetelnie powiązać wyniku z konfiguracją i kodem;
- **(e)** warstwa przechwytywania nie ma nadzoru i potrafi „działać” bez danych.

Redukcja kodu jest możliwa, ale umiarkowana. Prawdziwy zysk to mniej miejsc, w których można się pomylić. Nowy kod jest potrzebny głównie w ewaluatorze z ground truth.

## 2. Mapa modułów (stan faktyczny)

| Pakiet | Pliki | Linie | Odpowiedzialność | Ocena |
|---|---:|---:|---|---|
| `features/` | 8 | 843 | parser ramek, IE, zegar, sekwencje, interwał, deauth, profil AP | **zachować, przebudować semantykę okien** (§4.1) |
| `detection/` | 7 | 941 | 4 detektory, zaufane profile, model `Signal`/`DetectionEvent` | zachować podział; `duplicate.py` (271 l.) jest najbardziej złożony, ale uzasadniony |
| `correlation.py` | 1 | 225 | noisy-OR, linkowanie po SSID, wyjaśnienie | zachować wzór; zmienić jednostkę korelacji i rolę AP (§4.2–4.3) |
| `pipeline.py` | 1 | 181 | spina warstwy | zachować; usunąć zdublowane uzupełnianie SSID |
| `config.py` | 1 | 227 | model konfiguracji | zachować (dobry) |
| `capture/` | 3 | 206 | tryb monitor, skakanie po kanałach | **przebudować**: nadzór, jedno gniazdo, filtr BPF (§4.4) |
| `runtime/` | 6 + `schema.sql` | 700 + 81 | SQLite, sensor, replay | zachować `sqlite3`; dodać `runs`, WAL i klucz deduplikacji |
| `api/` | 4 | 477 | FastAPI, modele odpowiedzi | zachować; usunąć duplikaty modeli (§3) |
| `cli/` | 3 | 421 | Typer + Rich | zachować |
| `evaluation/` | 4 | 424 | fixtures syntetyczne, macierz pomyłek | zachować jako regresję; **brakuje ewaluatora RF z ground truth** |
| `analysis.py` | 1 | 35 | `analyze_pcap` | scalić z `replay` (ta sama pętla) |
| `experiments/` | 4 | 535 | symulacja hoppingu, stary skrypt sprawdzania Alfa | symulację zachować; skrypt Alfa zastąpić poleceniem `wiguard doctor` |
| `dashboard/src` | 22 | 1717 (+1459 wygenerowanych) | widoki Blue | zachować; drobne poprawki |

Razem: Python `src` 4683 linie (40 plików), testy 1315 linii (124 testy), dashboard 1717 linii.

## 3. Duplikacje, boilerplate, martwy kod

| # | Miejsce | Problem | Propozycja | Szac. zysk |
|---|---|---|---|---|
| D1 | 14 metod `to_dict()`<sup>1</sup> | Ręczna serializacja dataclass do JSON. Te same struktury są drugi raz opisane jako modele pydantic w [api/schemas.py](../../src/wiguard/api/schemas.py) (`Signal`, `Evidence`), a trzeci raz w TS (generowane). Każda zmiana pola wymaga edycji w 2 miejscach Pythona. | Rekordy wyjściowe (`Signal`, `DetectionEvent`, `APSummary`, `CorrelatedAlert`) serializować przez `pydantic.TypeAdapter` albo zamienić na `BaseModel(frozen=True)`. API zwraca te same modele. Rekordy z gorącej ścieżki (`BeaconFrame`) zostają dataclassami. | −120…−180 linii; jedno źródło prawdy |
| D2 | [pipeline.py:157](../../src/wiguard/pipeline.py#L157) i [correlation.py:111](../../src/wiguard/correlation.py#L111) | SSID dla zdarzeń deauth uzupełniany dwa razy. | Zostawić w potoku i usunąć parametr `ssid_of` z `correlate`. | −10 linii, prostszy interfejs |
| D3 | [analysis.py](../../src/wiguard/analysis.py) i [runtime/replay.py](../../src/wiguard/runtime/replay.py) | Dwie pętle po pcap. | Jedna funkcja `run_capture(pcap, pipeline, on_flush=None)`; `analyze` = replay bez zapisu. | −30 linii |
| D4 | [experiments/alfa_rtl8812au_monitor_tsf_check.py](../../experiments/alfa_rtl8812au_monitor_tsf_check.py) (392 l.) + [run_alfa_monitor_tsf_check.sh](../../experiments/run_alfa_monitor_tsf_check.sh) | Druga implementacja sterowania kartą. Skrypt `.sh` odwołuje się do nieistniejącego `requirements.txt` i `.venv`. | `wiguard doctor`: preflight + 30 s nasłuchu + raport pól RadioTap (TSFT, kanał, RSSI, FCS, liczba przestrzeni nazw), z wykorzystaniem `capture/`. | −~330 linii, jedna ścieżka sterowania kartą |
| D5 | [features/profile.py:169](../../src/wiguard/features/profile.py#L169) `APTracker.ssid_of` | Martwe (0 wywołań). | Usunąć. | −3 linie |
| D6 | `Severity.LOW` ([events.py:35](../../src/wiguard/detection/events.py#L35)) | Żaden sygnał nie ma ważności LOW; `min_score` = 0,20 filtruje coś, co nie istnieje. | Usunąć LOW albo nadać mu realne użycie (np. „ostatni restart AP”). | upraszcza tabelę reguł |
| D7 | `BeaconTimingStats.jitter_*`, `missed_beacons` | Liczone przy każdej ramce, wyświetlane tylko w JSON-ie podsumowania; żaden detektor ich nie używa. | Zostawić tylko interwał albo jawnie oznaczyć jako cechę opisową do rozdziału P2 pracy. | mniej obliczeń na ramkę |
| D8 | `features/__init__.py`, `detection/__init__.py`, `evaluation/__init__.py` (95 linii `__all__`) | Reeksporty bez wartości dla aplikacji, która nie jest biblioteką. | Importy z modułów bezpośrednio. Opcjonalne, kosmetyczne. | −~60 linii |
| D9 | Recharts (365 kB w bundlu po minifikacji, osobny chunk) | Rysuje 2 wykresy liniowe. | Komponent SVG polyline (~60 linii) albo uPlot (~45 kB). | −1 zależność, −~110 kB gzip |

<sup>1</sup> `grep -rn "def to_dict" src | wc -l` → 14.

**Nie** proponuję usuwania abstrakcji, które wyglądają na nadmiarowe, ale zarabiają na siebie:

- **`StateReader` / `StateWriter`**: gwarancja „API nie pisze” jest weryfikowalna typami i przez `mode=ro`.
- **`DetectionPipeline`**: jedyna droga dla wszystkich trybów.
- **Model `Signal` → `DetectionEvent` → `CorrelatedAlert`**: daje wyjaśnialność.
- **Generowanie typów TS z OpenAPI**: CI sprawdza zgodność.

## 4. Problemy architektoniczne (przyczyny, nie objawy)

### 4.1. Stan „od początku życia sensora” zamiast okien czasu

[`APProfile`](../../src/wiguard/features/profile.py) trzyma następujące dane bez ograniczenia czasu:

- licznik fingerprintów IE ([profile.py:105](../../src/wiguard/features/profile.py#L105), dominanta z całej historii: [profile.py:125](../../src/wiguard/features/profile.py#L125));
- zbiór kanałów ([profile.py:96](../../src/wiguard/features/profile.py#L96));
- licznik SSID;
- statystyki sekwencji ([profile.py:101](../../src/wiguard/features/profile.py#L101), skumulowane skoki wstecz).

Okna mają tylko RSSI i zegar, i to okna liczone w liczbie ramek (300), a nie w czasie. Skutki zmierzone (szczegóły w części 1, ustalenia F-01, F-04):

- **Opóźnienie wykrycia podmiany IE przy tym samym BSSID równa się czasowi, przez jaki sensor wcześniej słyszał prawdziwy AP.** Po 1 min jest to 1 min, po 60 min — 60,4 min ([dowód](2026-11-04-dowody/detection_probes.txt), sonda P2).
- **Jeden restart zaufanego AP zostawia sygnał `sequence_backward_jump` na zawsze** (sonda P6: nadal aktywny godzinę po restarcie).

Przyczyna jest jedna: brak pojęcia „bieżącego stanu” AP. Tego nie naprawi pięć osobnych łatek. Potrzebna jest jedna zasada: **każda cecha porównywana z profilem jest liczona w oknie czasu** (np. ostatnie `evidence_window_seconds`), a historia pełni tylko rolę opisową.

### 4.2. Jednostka korelacji = detektor, a nie niezależne źródło dowodu

Noisy-OR zakłada niezależność składników. Grupowanie po *module* jest przybliżeniem tej niezależności, ale niedokładnym:

- `clock_skew_changed` (profil zaufany) i `duplicate_bssid_clock_split` (duplikat) pochodzą z **tej samej** cechy, czyli TSF. Dziś trafiają do jednego modułu, co jest dobre.
- `ie_fingerprint_changed` i `same_ssid_ie_fingerprint_outlier` to **ta sama** cecha (IE) w dwóch modułach, więc liczą się dwa razy.
- `duplicate_bssid_ie_split` i `duplicate_bssid_clock_split` to **różne** cechy fizyczne w jednym module, więc liczą się raz.

Plan pracy ([THESIS-PLAN.md §5.4](../THESIS-PLAN.md)) wymaga ablacji *klas sygnałów*. Obecny model pozwala wyłączyć tylko cały moduł (waga 0). Proponowana zmiana jest mała: każdy `Signal` dostaje pole `family` ∈ {`namespace`, `ie`, `clock`, `sequence`, `channel`, `rf`, `disruption`}, a korelacja liczy noisy-OR po rodzinach, z maksimum wewnątrz rodziny. Moduł zostaje etykietą w UI. Szczegóły i ryzyka opisuje [część 4, §3.4](2026-11-04-04-architektura-docelowa.md).

### 4.3. Alert nie zna roli AP

Burza deauth jest przypisywana do BSSID z nagłówka ramki, czyli do **ofiary** (prawdziwego AP). Skala werdyktów ma jedno znaczenie: „ten AP to Evil Twin”. W scenariuszu `classic_evil_twin` prawdziwy, zaufany AP dostaje więc `suspicious` 0,55 (sprawdzone `wiguard analyze`, część 1, F-09). Ewaluator tego nie widzi, bo patrzy tylko na `target_bssid`. To błąd modelu danych, a nie progu.

### 4.4. Przechwytywanie bez nadzoru

[`ChannelHoppingCapture.run`](../../src/wiguard/capture/engine.py) wywołuje `sniff()` osobno dla każdego okna nasłuchu (dwell; [engine.py:92](../../src/wiguard/capture/engine.py#L92)). Każde wywołanie otwiera nowe gniazdo, włącza tryb promiscuous i wyłącza go po 0,5 s; dmesg pokazuje to jako pary „entered/left promiscuous mode” co 0,56 s. Pętla nie wykrywa, że interfejs zniknął albo wrócił w trybie managed. Na prawdziwym sprzęcie skończyło się to tak:

- 0 pakietów w 120 s,
- 64 498 nieudanych przełączeń,
- 102% CPU,
- kod wyjścia 0 (część 1, F-12).

Brakujący element to **nadzorca przechwytywania**, który:

- (1) ma jedno długotrwałe gniazdo z filtrem BPF;
- (2) przełącza kanały w osobnym wątku i zapisuje *dziennik nasłuchu* (kanał, początek, koniec);
- (3) wykrywa utratę interfejsu (ENODEV, zmiana `ifindex`, N kolejnych błędów) i albo ponownie wchodzi w tryb monitor z wycofaniem (backoff), albo kończy działanie z błędem.

Dziennik nasłuchu przy okazji rozwiązuje problem tempa deauth: częstość = ramki / czas faktycznego nasłuchu na kanale (F-08).

### 4.5. Brak pojęcia przebiegu (run)

Baza ([schema.sql](../../src/wiguard/runtime/schema.sql)) nie zapisuje SHA kodu, konfiguracji, profili, adaptera ani sterownika. Dwa replaye do tej samej bazy **scalają się z otwartymi alertami poprzedniego przebiegu** (sprawdzone: oś czasu 6 → 8 wpisów, te same alerty zaktualizowane drugim przebiegiem). Plan pracy wymaga zapisu SHA, wersji sterownika i konfiguracji przy każdym wyniku ([PROJECT-ROADMAP.md P3](../PROJECT-ROADMAP.md)). Dziś trzeba to robić ręcznie, co jest kruche.

## 5. Zależności

### 5.1. Python (wersje z `uv.lock`, `uv tree --outdated`: wszystkie bezpośrednie aktualne; `pip-audit`: brak znanych podatności)

| Pakiet | Wersja | Rola | Werdykt | Rozważone alternatywy |
|---|---|---|---|---|
| scapy | 2.8.0 | dekodowanie RadioTap/802.11, odczyt i zapis pcap, generowanie fixtures | **zachować**, ale ograniczyć jego obciążenie | `dpkt` (szybszy, ale bez RadioTap ext/namespaces i bez generatora); własny parser RadioTap (~150 linii, ryzyko błędów wyrównania pól); `tshark -T ek` jako proces (szybki, ale nowa zależność systemowa i trudniejsze testy). **Pomiar:** Scapy dekoduje ~2 000 ramek/s, a cały potok ~2 500 beaconów/s. W nagraniach z karty 76–85% ramek to ramki, których WiGuard nie używa. Filtr BPF (`type mgt subtype beacon or subtype probe-resp or subtype deauth or subtype disassoc`) usuwa je w jądrze. To najtańszy i największy zysk. |
| fastapi | 0.162 | API + OpenAPI + WebSocket | zachować | Litestar (podobne możliwości, mniejsza społeczność), Flask (brak OpenAPI z typów). |
| pydantic | 2.14 | konfiguracja, profile, manifesty, modele API | zachować; **rozszerzyć użycie** na rekordy wyjściowe (D1) | `msgspec` (szybszy, ale druga biblioteka modeli). |
| typer + rich | 0.27 / 15.0 | CLI | zachować | `argparse` (więcej kodu, było ~300 linii). |
| uvicorn[standard] | 0.54 | serwer ASGI | zachować; `[standard]` ciągnie uvloop, httptools i watchfiles. Wystarczy `uvicorn` + `websockets`. | — |
| pyyaml | 6.0.3 | `config.yaml` | zachować | `tomllib` (stdlib, tylko odczyt TOML). Zamiana na TOML usunęłaby zależność, ale zmienia format pliku konfiguracji: korzyść mała. |
| sqlite3 (stdlib) | — | baza stanu | **zachować** | SQLAlchemy/SQLModel: niepotrzebne przy 6 tabelach i jawnym SQL; jawny schemat łatwiej obronić. |
| dev: pytest, hypothesis, mypy, ruff, httpx, types-pyyaml | aktualne | jakość | zachować; dodać `coverage` do `make check` (dziś 91% instrukcji i gałęzi, ale `capture/adapter.py` 20%, `runtime/sensor.py` 31%) | — |

Nie proponuję NumPy ani pandas w rdzeniu. Dopasowanie prostej dla 300 punktów kosztuje ułamek milisekundy (500 AP: `evaluate` 0,31 s). Pandas może się pojawić w skryptach analizy wyników eksperymentów, poza pakietem `wiguard`.

### 5.2. Dashboard (`npm outdated`, `npm audit`)

| Pakiet | Wersja | Werdykt |
|---|---|---|
| react / react-dom | 19.2 | zachować |
| @tanstack/react-query | 5.105 | zachować (zastąpił własny polling) |
| react-router | 8.5 | zachować (URL per widok) |
| openapi-fetch + openapi-typescript | 0.17 / 7.13 | zachować; `npm audit`: 3 podatności *moderate* wyłącznie w narzędziu deweloperskim (`openapi-typescript` → `@redocly/openapi-core` → `minimatch`, DoS przy globach), bez wpływu na runtime |
| recharts | 3.8 | **zastąpić** małym komponentem SVG (D9) |
| lucide-react | 0.561 (najnowsza 1.68) | zachować; podbić przy okazji |
| vite / vitest / typescript / biome | 7.3 / 5.0 / 5.9 / 2.6 | zachować; vite 8 i TS 7 to aktualizacje majorowe bez pilnej potrzeby |

### 5.3. Zależności systemowe (nieopisane w README)

`iw`, `ip`, opcjonalnie `nmcli` (sprawdzanie `wlo1`), libpcap/tcpdump (potrzebne Scapy do kompilacji filtra BPF). Zalecenie: `wiguard doctor` sprawdza je jawnie (D4).

## 6. Szacunek możliwej redukcji (bez sztucznych procentów)

| Obszar | Ubywa | Przybywa | Bilans jakościowy |
|---|---|---|---|
| Serializacja (D1) | ~150 linii, 1 warstwa duplikatów | — | jedno źródło modelu |
| `analysis` + `replay` (D3) | 1 moduł, ~30 linii | — | jedna pętla po pcap |
| Skrypt Alfa (D4) | 2 pliki, ~400 linii | `doctor` ~60 linii | jedna ścieżka sterowania kartą |
| Martwy kod (D2, D5–D8) | ~80 linii | — | — |
| Recharts (D9) | 1 zależność | ~60 linii TSX | mniejszy bundle |
| Nadzór przechwytywania (§4.4) | `sniff()` per dwell | ~120 linii (wątek hoppera, watchdog, dziennik nasłuchu) | dane zamiast cichej awarii |
| Okna czasu (§4.1) | liczniki „od zawsze” | pomocnicza klasa okna czasowego (~40 linii), używana w 4 miejscach | jednolita semantyka |
| Rodziny sygnałów (§4.2) | — | pole `family` + ~10 linii w korelacji | ablacja klas sygnałów |
| Przebiegi (§4.5) | — | tabela `runs` + ~60 linii | powtarzalność wyników |
| Ewaluator RF (część 4, §5) | — | ~250 linii | wymagany przez pracę |

Liczba linii `src` po zmianach będzie mniej więcej taka sama jak dziś. Spadnie liczba miejsc, które trzeba zmieniać razem: jedna serializacja, jedna pętla po pcap, jedna ścieżka sterowania kartą, jedna definicja okna. Ubędzie jedna zależność frontendu, a przybędzie ewaluator, którego praca i tak wymaga. Celowe dążenie do mniejszej liczby linii kosztem ewaluatora albo nadzoru przechwytywania byłoby błędem.
