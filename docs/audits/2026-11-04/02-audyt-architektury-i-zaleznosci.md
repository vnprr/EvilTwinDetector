# 02 — Audyt architektury i zależności

**Kod:** `4cdcbb8`. Liczby linii to linie niepuste (z komentarzami), bez testów i plików generowanych.

## 1. Obecna architektura w jednym zdaniu

Pakiet `wiguard` (≈3 900 linii niepustych) to liniowy potok: **radio → parser → profile AP → 4 detektory → korelacja noisy-OR → SQLite → API tylko do odczytu → React**. Nie ma DI, rejestrów pluginów, kolejek ani mikroserwisów. Przebudowa z 30.10.2026 usunęła już największe duplikacje (dwa parsery, trzy kopie potoku, trzy modele alertów). **Kolejny rewrite nie ma uzasadnienia** — problemy leżą w semantyce pomiaru (czas nasłuchu, okna, źródła dowodów), nie w liczbie warstw.

```
capture/ 166 ─► features/ 694 ─► detection/ 817 ─► correlation 192 ─► runtime/ 603 ─► api/ 362 ─► dashboard 945 (TS)
              (frames, ie, clock,   (identity, duplicate,                (SQLite, sensor,
               sequence, timing,     environment, deauth,                 replay)
               disruption, profile)  profiles, events)
pipeline 160 · config 177 · cli/ 354 · evaluation/ 370 · analysis 27
```

## 2. Ocena każdego elementu: zachować / połączyć / usunąć / uprościć

| Element | Linie | Werdykt | Uzasadnienie |
|---|---:|---|---|
| `capture/adapter.py` | ~65 | **Zachować, poprawić** | Wąskie, jawne polecenia `ip`/`iw` są czytelniejsze od `pyroute2`/nl80211 i łatwe do obrony. Dodać kontrolę PHY (W13). |
| `capture/engine.py` | ~95 | **Przeprojektować pętlę** | Nabywanie zasobów poza `try` (W12), brak sygnałów (W11), heartbeat zależny od danych (W15), brak zapisu przedziałów nasłuchu (W16). Nie potrzeba async — wystarczy krótki `sniff` w pętli i lista przedziałów. |
| `features/frames.py` | ~150 | Zachować | Jedno miejsce parsowania; własny TLV uzasadniony testami. Dodać `receiver_tsf_us` (TSFT) i kanał odbioru obok deklarowanego. |
| `features/ie.py` | ~60 | Zachować | Prosty, deterministyczny. Do zbadania w eksperymencie A: czy WMM/WPS (IE 221) nie zmieniają się dynamicznie. |
| `features/clock.py` | ~85 | Zachować, rozszerzyć | Własne OLS (~25 linii) jest uzasadnione — NumPy nic tu nie upraszcza. Dodać błąd standardowy nachylenia i minimalny czas okna (W06). |
| `features/timing.py` | ~50 | **Usunąć** (lub przenieść do telemetrii) | Jitter i „missed beacons” nie są używane przez żaden detektor (W28). Interwał jest już w każdej ramce. |
| `features/sequence.py` | ~65 | Uprościć | Zostawić wykrywanie skoków w oknie dla beaconów; `wraps/large_gaps/max_forward_gap` nieużywane. |
| `features/disruption.py` | ~95 | **Zmienić semantykę** | Szybkość względem czasu nasłuchu (W01). |
| `features/profile.py` | ~150 | **Przeprojektować okna** | Liczniki bez okna (W07), sekwencja z probe response (W02), brak TTL (W17). |
| `detection/identity.py` | ~115 | Zachować | Czytelne reguły. Poprawić źródła cech (W02, W06). |
| `detection/duplicate.py` | ~225 | Zachować algorytm zegarów, poprawić kanały | Podział residuów po największej luce + wymóg przeplatania jest prosty i dobrze wyjaśnialny. Kanały: W04. sklearn/HDBSCAN nie przyniosą korzyści przy dwóch pasmach. |
| `detection/environment.py` | ~150 | Zachować, dodać pasmo | W05; tu dodać regułę obniżenia zabezpieczeń (W10). |
| `detection/deauth.py` | ~120 | Zachować epizody | Logika epizodów dobra; zmienia się tylko wejście (W01). |
| `detection/events.py` | ~70 | Zachować, dodać `family` | Jedno pole w `Signal` rozwiązuje W03. |
| `correlation.py` | ~190 | Zachować noisy-OR | Agregacja per rodzina cech zamiast per moduł; wyjaśnienia bez zmian. |
| `pipeline.py` | ~160 | Zachować | Jedyny punkt składania detektorów. Dodać przekazanie przedziałów nasłuchu i TTL. |
| `config.py` | ~180 | Zachować | Pydantic działa dobrze. Usunąć domyślne nazwy interfejsów (W26). Kierunek zależności `config → correlation/detection` (import wag i enum) jest odwrócony — wagi domyślne mogą żyć w `config.py`. |
| `runtime/database+reader+writer` | ~400 | Zachować | stdlib `sqlite3` + jeden plik SQL — ORM/Alembic byłby przerostem formy. Poprawić incydent (W21), deduplikację (W22), dodać tabelę `runs` (metadane próby). |
| `runtime/sensor.py`, `replay.py` | ~120 | Połączyć harmonogram | Wspólne `advance(t)` (W23). |
| `api/` | ~360 | **Usunąć WebSocket** | Polling REST już istnieje; WS sam odpytuje SQLite co 2 s, wnosi W24. −~20 linii backend, −~60 frontend, −5 pakietów. |
| `cli/` | ~350 | Zachować | Typer + Rich są wygodne; wymagane escapowanie (W18). |
| `evaluation/synthetic.py` + `wiguard fixtures` | ~300 | **Przenieść do `tests/`** | Generator scenariuszy to narzędzie testowe, nie funkcja produktu. Pakiet produkcyjny maleje o ~300 linii bez utraty funkcji. |
| `evaluation/runner.py` | ~80 | **Zastąpić** | Potrzebny ewaluator prób z ground truth (TTD, FP/h) — [04 §6](04-architektura-docelowa.md#6-ewaluacja-red-jako-dziennik-prób-nie-panel). |
| 14 metod `to_dict` | ~120 | Zostawić | Zaokrąglenia i pola wyliczane; zamiana na `asdict`/pydantic nie skraca kodu istotnie. |
| `__init__.py` z re-eksportami | ~70 | Zostawić | Wygodne publiczne API pakietów, zero logiki. |
| `StateWriter(StateReader)` | — | Zostawić | Pragmatyczne dziedziczenie odczytu; granicą bezpieczeństwa jest `mode=ro`, nie klasa. |

**Nadmierne abstrakcje:** nie znalazłem. Kod raczej balansuje na granicy „za mało struktury” w dwóch miejscach: (1) czas i nasłuch są ukryte w callbackach, (2) moduł jest jednostką niezależności dowodu, choć niezależność wynika z cechy fizycznej.

**Martwy kod:** `features/timing.py` (poza interwałem), część `SequenceStats`, `PipelineResult.notes` używane tylko do jednego komunikatu (OK), `CaptureStats.channel_errors` (używane w statusie — OK).

## 3. Zależności — ocena i alternatywy

### Python (runtime: 7 bezpośrednich, 28 pakietów w domknięciu)

| Zależność | Rola | Alternatywy rozważone | Decyzja |
|---|---|---|---|
| **Scapy 2.8** | sniff + dysekcja RadioTap/802.11 | `dpkt` (szybszy, lżejszy, ale słabsze RadioTap i brak sniffera), `pyshark`/tshark (zależność systemowa, wolny), surowy `AF_PACKET` + własny RadioTap (≈150 linii, nowy kod do testowania) | **Zostawić.** Wydajność jest wystarczająca (6% CPU przy hoppingu); Scapy jest standardem w literaturze, co ułatwia obronę. |
| **FastAPI** + Starlette | API + OpenAPI | Starlette sam, Flask, `http.server` | **Zostawić.** OpenAPI → generowane typy TS to realna wartość (CI pilnuje kontraktu). |
| **uvicorn[standard]** | serwer ASGI | `uvicorn` bez extra | **Zmienić na `uvicorn`** po usunięciu WS: odpada `websockets`, `uvloop`, `httptools`, `watchfiles`, `python-dotenv` (28 → 23 pakiety). |
| **Pydantic 2** | config, profile, API | dataclasses + ręczna walidacja | Zostawić (i tak wymagany przez FastAPI). |
| **PyYAML** | `config.yaml` | stdlib `tomllib` (Python ≥3.11, tylko odczyt) | **Opcjonalnie P2:** TOML usuwa zależność i dziwactwa YAML (W26a: `false` jako korzeń). Koszt: zmiana formatu i dokumentacji. Nie jest konieczne. |
| **Typer** + **Rich** | CLI i raporty | `argparse` + `print` | Zostawić — Rich i tak jest zależnością Typera; poprawić escapowanie (W18). |

Dev: `pytest`, `hypothesis`, `mypy`, `ruff`, `httpx` — aktualne i adekwatne. Brak `coverage`/`pytest-cov` w grupie dev — warto dodać, skoro pokrycie jest raportowane.

### Dashboard (7 zależności runtime, ≈150 katalogów w `node_modules`, 395 MB)

| Zależność | Ocena |
|---|---|
| React 19, React Router 8, TanStack Query 5, openapi-fetch | Uzasadnione: routing per widok, cache/polling bez własnego kodu, typy z OpenAPI. |
| **Recharts 3** | Ciężka (chunk 366 kB / 109 kB gzip) dla **dwóch** wykresów liniowych. Alternatywa: własny komponent SVG (~40 linii) lub uPlot (~50 kB). **P2, opcjonalnie.** |
| lucide-react | Lekka, tree-shaking — OK. |

**Alternatywa radykalna, rozważona i odrzucona na teraz:** panel renderowany po stronie serwera (FastAPI + Jinja2/htmx) usunąłby cały łańcuch Node (npm, Vite, Biome, Vitest, openapi-typescript, ~2,5 tys. linii TS z typami generowanymi). To byłoby prostsze w instalacji dla komisji, ale obecny panel **działa, jest otypowany i przetestowany**; przepisanie nie poprawia wiarygodności wyników, a to jest priorytet. Tańszy krok o podobnym efekcie dla użytkownika: **serwować zbudowany `dashboard/dist` z FastAPI** (`StaticFiles`, ~10 linii) — jeden proces, brak CORS, brak potrzeby Node u osoby uruchamiającej gotowe wydanie.

## 4. Złożoność i realna możliwość redukcji

| Zmiana | Linie | Moduły | Zależności |
|---|---:|---:|---:|
| Usunięcie WebSocket (backend + `live.ts` + stan w `Layout`) | −80 | −1 (`live.ts`) | −5 Python |
| Usunięcie `features/timing.py` i nieużywanych statystyk sekwencji | −60 | −1 | — |
| Przeniesienie generatora syntetycznego i `wiguard fixtures` do `tests/` | −300 z pakietu (przeniesione, nie usunięte) | −1 z pakietu | — |
| Opcjonalnie: Recharts → SVG | −1 zależność, −110 kB gzip | — | −1 npm |
| Opcjonalnie: YAML → TOML | ~0 | — | −1 Python |
| **Dodane przez poprawki P0/P1** (czas nasłuchu, TSFT, rodziny cech, TTL, sygnały, stan runu, ewaluator prób, reguła zabezpieczeń, kontrola PHY) | **+400…+500** | +1 (`evaluation/trials.py`) | 0 |

**Wniosek:** kod produkcyjny po modernizacji będzie **nieco większy** (szacunkowo +5…+10%), a nie mniejszy — i to jest właściwy kierunek, bo dodawany kod usuwa ukryte błędy pomiaru. Realne uproszczenie dotyczy liczby mechanizmów (jeden transport do UI, jeden harmonogram czasu, jedna jednostka niezależności dowodu) i liczby zależności (−5…−7), nie liczby linii. Nie wyznaczam celu procentowego.

## 5. Kierunki zależności i spójność

- `config.py` importuje `correlation` i `detection` (wagi domyślne, enum `Module`) — konfiguracja powinna być liściem grafu. Proste przeniesienie stałej.
- `cli/report.py` importuje `evaluation.fixtures.VERDICTS` — po przeniesieniu generatora do testów trzeba przenieść listę werdyktów do `correlation.Classification`.
- `api/schemas.py` duplikuje kształt wierszy SQLite — akceptowalne, bo to granica kontraktu OpenAPI.

## 6. Rozbieżność gałęzi

| Gałąź / stan | Zawartość | Relacja |
|---|---|---|
| `origin/claude/thesis-review-implementation-td8t12` @ `4cdcbb8` | przebudowany kod, CI, panel | **najnowsza linia rozwojowa** (16 commitów od `609b01e`) |
| lokalny `main` @ `5d7b343` | Etap 5A (ewaluator datasetu, 513 linii) i 5B (10 instrukcji laboratoryjnych + manifesty) | **nie jest przodkiem** gałęzi docelowej (2 commity rozbieżne) |
| lokalny WIP (czerwiec 2026, niezacommitowany) | `config.py`, `logging_setup.py`, 3 testy, zmiany w 23 plikach | dotyczy starego układu `wiguard/src/…`; po przebudowie w większości nieaktualny |

**Wartość do przeniesienia świadomie (bez merge kodu):** instrukcje laboratoryjne 00–09 (po aktualizacji poleceń CLI), manifesty przykładowe, reguła `.gitignore` dla `data/evaluations/`, idea manifestu datasetu (ale z czasami prób — stary ewaluator też nie liczył TTD). Plan zachowania WIP: [05 §3, krok 0](05-plan-zmian-i-migracji.md#3-plan-migracji).

**Do potwierdzenia przez autora:** dokumenty w repozytorium (`docs/THESIS-PLAN.md`) mówią o **pracy inżynierskiej** (z zastrzeżeniem „nie zmieniać typu dyplomu”), a polecenie audytu — o **licencjackiej**. Wpływa to na oczekiwany zakres części implementacyjnej; nie rozstrzygam tego.
