# Inwentarz i granice pokrycia przeglądem

> **Aktualizacja zakresu:** później wykonano pasywny scan/hopping, sensor→DB→API i real-PCAP integration; pełny pytest125 PASS/0 SKIP. Historyczne BLOCKED radia poniżej zostały częściowo odblokowane. Obecnie niepotwierdzone: długotrwała stabilność, przyczyna H02, badania ataków i browser UI; [09](09-live-hardware-followup.md).

## Zakres główny

Przejrzano istotny kod produkcyjny najnowszej gałęzi **4cdcbb8**: 40 plików Python (w tym inicjalizatory), schemat SQL, autorski frontend i konfigurację build/CI. Cały dostępny zestaw testów backendu i frontendu uruchomiono. Poniższa lista opisuje rodzaj dowodu; **odczyt pliku nie oznacza przetestowania każdej ścieżki i warunku sprzętowego**.

Wersja LOCAL była dodatkowym przedmiotem porównania: diff wszystkich lokalnych zmian produkcyjnych, nowe config/logging/testy, lab docs i oba lokalne commity. Uruchomiono jej testy i dashboard build. Nie deklaruję drugiego, pełnego audytu linia-po-linii całej starszej implementacji ani odtworzenia każdego historycznego commitu. Głównym celem jest aktualna gałąź, zgodnie ze zleceniem.

## Backend — źródła

Odnośniki prowadzą do zamrożonego SHA, nie do plików o innych nazwach w lokalnym main.

| Plik | Linie | Przegląd i dowód |
|---|---:|---|
| [src/wiguard/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/__init__.py) | 3 | Wersja0.3.0; import/metadata zgodne z buildem i wheel. |
| [src/wiguard/analysis.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/analysis.py) | 35 | Przepływ PcapReader→pipeline; końcowa ocena bez harmonogramu; F10/F25. Testy analyze/CLI/fixtures. |
| [src/wiguard/api/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/api/__init__.py) | 5 | Inicjalizacja/eksporty publiczne; importy, brak dodatkowej implementacji; wykonane przez testy. |
| [src/wiguard/api/app.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/api/app.py) | 42 | Loopback/CORS/error boundary; read-only app; F17/F18; HTTP smoke. |
| [src/wiguard/api/routes.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/api/routes.py) | 275 | Wszystkie trasy GET/WS/CSV i helpery; F09/F17–F21; 17×HTTP200, WS/Origin, corrupt DB. |
| [src/wiguard/api/schemas.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/api/schemas.py) | 155 | Modele odpowiedzi i pola dowodów; OpenAPI porównane z aktualnym API i wygenerowanym TS. |
| [src/wiguard/capture/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/capture/__init__.py) | 6 | Inicjalizacja/eksporty publiczne; importy, brak dodatkowej implementacji; wykonane przez testy. |
| [src/wiguard/capture/adapter.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/capture/adapter.py) | 79 | Każde polecenie/preflight/restore; F06/F07. Static+mock; realne operacje BLOCKED H01. |
| [src/wiguard/capture/engine.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/capture/engine.py) | 121 | Nabywanie zasobów, deadline, hopping, save PCAP, wyjątki; F06/F08. Testy capture + A06/B05. |
| [src/wiguard/cli/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/cli/__init__.py) | 5 | Inicjalizacja/eksporty publiczne; importy, brak dodatkowej implementacji; wykonane przez testy. |
| [src/wiguard/cli/commands.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/cli/commands.py) | 302 | Wszystkie subkomendy, override, wejścia plików/option, exit codes; F16/F22. Testy CLI + real demo/API. |
| [src/wiguard/cli/report.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/cli/report.py) | 114 | Tabele/JSON oddzielone od logging; własności werdyktów i pochodzenie danych. Testy CLI; pełny terminal UX niebadany. |
| [src/wiguard/config.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/config.py) | 227 | Modele, walidacja YAML, override; F16/F21; testy błędnych pól/progów i faktycznego wpływu progu. |
| [src/wiguard/correlation.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/correlation.py) | 225 | Noisy-OR, max/module, SSID linking, explain; F01; B02 i testy właściwości. |
| [src/wiguard/detection/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/detection/__init__.py) | 23 | Inicjalizacja/eksporty publiczne; importy, brak dodatkowej implementacji; wykonane przez testy. |
| [src/wiguard/detection/deauth.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/detection/deauth.py) | 142 | Progi rates, agregacja epizodu, gap60, peak signals; źródłowy BSSID nie dowodzi tożsamości nadajnika; testy burst/trickle/gap. |
| [src/wiguard/detection/duplicate.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/detection/duplicate.py) | 271 | Kanały, fit/split, separation, transitions, IE/RSSI/sequence confirmation; F02/F14; A03 i wire B01. |
| [src/wiguard/detection/environment.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/detection/environment.py) | 186 | Grupowanie/większość, Jaccard, fingerprint/interval; F01/F05; stale peers A04 i legalny update B02. |
| [src/wiguard/detection/events.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/detection/events.py) | 90 | Wspólny model Signal/DetectionEvent, strength=max, serializacja; testy korelacji/properties. |
| [src/wiguard/detection/identity.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/detection/identity.py) | 135 | Każdy warunek drift/unknown BSSID; F01/F03/F04/F15; A01/A02/B02. |
| [src/wiguard/detection/profiles.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/detection/profiles.py) | 94 | Schema, jawne enroll, atomic save, błędy load; F22. Roundtrip, schema rejection, B08. |
| [src/wiguard/evaluation/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/evaluation/__init__.py) | 14 | Inicjalizacja/eksporty publiczne; importy, brak dodatkowej implementacji; wykonane przez testy. |
| [src/wiguard/evaluation/fixtures.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/evaluation/fixtures.py) | 49 | Pydantic manifest, wersja i rozwiązywanie ścieżek; pola expected pozostają po stronie evaluatora. |
| [src/wiguard/evaluation/runner.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/evaluation/runner.py) | 87 | Wybór target/strongest, expected modules/signals, confusion matrix; F25; 10/10 i test manifestu. |
| [src/wiguard/evaluation/synthetic.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/evaluation/synthetic.py) | 274 | Generator ramek/RadioTap/RSN, scenariusze i enrollment, brak transmisji; byte-for-byte determinism w testach. |
| [src/wiguard/features/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/__init__.py) | 33 | Inicjalizacja/eksporty publiczne; importy, brak dodatkowej implementacji; wykonane przez testy. |
| [src/wiguard/features/clock.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/clock.py) | 107 | Rebase/OLS/residual/R²/reset/min samples; F15; właściwości i B06 outlier. |
| [src/wiguard/features/disruption.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/disruption.py) | 113 | Okno rate i kumulacja sources/channels; summaries bez now używa last frame; A09/F13. |
| [src/wiguard/features/frames.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/frames.py) | 193 | Cały parser, TSF/RadioTap/IE/channel/MAC/SSID, deauth/disassoc; F14/F19. Wire+malformed+Hypothesis. |
| [src/wiguard/features/ie.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/ie.py) | 74 | Kanonizacja, dynamic/key IDs, vendor OUI; kopiowalny hash cechy, nie uwierzytelnienie; testy dynamic/key content. |
| [src/wiguard/features/profile.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/profile.py) | 181 | Wszystkie agregaty, probe vs beacon, RSSI/clock/timing; F03/F05/F13. A01/A04/B07. |
| [src/wiguard/features/sequence.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/sequence.py) | 80 | Modulo4096, half-range, lifetime liczniki; F04; testy właściwości, A02. |
| [src/wiguard/features/timing.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/features/timing.py) | 62 | TU, delta, missed beacons i jitter; reset nie usuwa lifetime missed; testy syntetyczne, RF BLOCKED. |
| [src/wiguard/pipeline.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/pipeline.py) | 181 | Wszystkie połączenia konfiguracji/detektorów; świeżość i czas F04/F05/F10; próby A/B. |
| [src/wiguard/runtime/__init__.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/runtime/__init__.py) | 9 | Inicjalizacja/eksporty publiczne; importy, brak dodatkowej implementacji; wykonane przez testy. |
| [src/wiguard/runtime/database.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/runtime/database.py) | 96 | Połączenia, wersja schematu, JSON columns, transakcje; F17/F23. Read-only i corrupt/lock test. |
| [src/wiguard/runtime/reader.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/runtime/reader.py) | 134 | Każde zapytanie, filtrowanie/paginacja events/timeline, pełne APS/alerts; F13/F17/F23. |
| [src/wiguard/runtime/replay.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/runtime/replay.py) | 59 | Cały harmonogram/EOF/status; F10; B03/A08, demo CLI i istniejący test runtime. |
| [src/wiguard/runtime/schema.sql](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/runtime/schema.sql) | 81 | Wszystkie tabele/indeksy, brak TTL/ogólnej retencji, schema3; F13. Spakowanie w wheel potwierdzone. |
| [src/wiguard/runtime/sensor.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/runtime/sensor.py) | 96 | Callbacki, flush/finally, status/config source; F08/F09/F21; A07/B04, RF BLOCKED. |
| [src/wiguard/runtime/writer.py](https://github.com/vnprr/EvilTwinDetector/blob/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0/src/wiguard/runtime/writer.py) | 306 | Cały upsert, metryki, dedup, incident lifecycle, timeline; F11/F12/F13. A05/A13 i regresje runtime. |

## Frontend

| Źródło | Przegląd / ograniczenie |
|---|---|
| `src/main.tsx`, `router.tsx` | Provider/query defaults/StrictMode i wszystkie URL; router testy browser BLOCKED |
| `api/client.ts`, `queries.ts`, `types.ts` | typed fetch/unwrap, query keys, polling/error semantics, URL exportów |
| `api/live.ts` | Pełna pętla WS/fallback/cursor/cleanup; F18/F20; brak browser recovery test |
| `api/schema.d.ts`, `openapi.json` | Artefakty generowane: backend test equality oraz generacja TS do /tmp + cmp PASS; nie ręczny audyt każdej powtarzalnej deklaracji |
| `components/Layout.tsx` | Resource status/stale/replay, error banner, nawigacja, metryki |
| `Evidence.tsx`, `Timeline.tsx` | Dowody, provenance i kolejność; numeric details nie są wyświetlane; test Evidence PASS |
| `TrendChart.tsx` | Filtrowanie null/min points/format, wykresy; wizualny rendering BLOCKED |
| `ui.tsx`, `lib/format.ts` | Shared UI, status/notice/json, formatowanie;4 testy format PASS |
| Wszystkie4 `views/*` | Overview, Alerts, AccessPoint, System: routing/API mapping, błędy, filtry, enrollment hints, F20/F21 |
| `styles.css` | Układ, scroll i media queries980/640; obecność CSS nie jest potwierdzeniem responsywności w przeglądarce |
| `vite-env.d.ts`, index.html, .env.example | Zmienna API, entry point, środowisko; tylko syntetyczne demo lokalne |
| `vite.config.ts`, oba tsconfig, biome.json | Build/typecheck/test/chunking/lint config; wszystkie bramki PASS |
| package.json i package-lock.json | Skrypty, zależności i engines, npm ci/audit; F24 |

## Testy i fixture

| Plik / zbiór | Co sprawdzono |
|---|---|
| `tests/builders.py`, `conftest.py` | Założenia czasu/TSF/IE w builderach; domyślny config testów jest modelem, osobny test czyta repo YAML |
| `test_api.py` | Trasy, filters/404/422, read-only schema503, CSV, WS, sensor states i snapshot OpenAPI; dodatkowo prawdziwy HTTP smoke |
| `test_capture.py` | FakeAdapter/sniff i zapis PCAP, w obu przypadkach pozytywny start; brak testu faktycznych komend/PHY, F06/F07 |
| `test_cli.py` | Enroll/analyze/JSON/replay/evaluate, błędy parametrów/config; nie live RF |
| `test_config.py` | Nieznane klucze, zakresy, overrides, missing files, repo config; pominięte cross-section/falsey, F16 |
| `test_correlation.py` | Formuła/thresholds, duplikaty/module, SSID linkage, explanation; brak wspólnej przyczyny między modułami, F01 |
| `test_detectors.py` | Wszystkie detektory, zapis profili, restart, A→B, flood/trickle/gap, peers; brak A→B→A i legalnego update, F01/F02 |
| `test_features.py` | Wire parser, malformed RSN, fingerprint, zegar/reset, sequence, timing, AP state, rates; brak full-window replacement/outlier quality |
| `test_pipeline.py` |10 scenariuszy, generator byte equality, notes, SSID na deauth, stale event drop i wpływ progu; stale peers nadal niebadane |
| `test_properties.py` | Fuzz IE area, well-formed TLV, serial arithmetic, exact-line fit, bounded/order/monotone score, rate decomposition; nie wszystkie dowolne ramki/RadioTap |
| `test_real_capture.py` |1 SKIP: brak real PCAP. Asercje fingerprint/RSSI/channels, brak dowodu jakości TSF/skew w tym teście |
| `test_runtime.py` | Lifecycle open/update/resolve/escalation, metrics sampling, timeline, read-only, cross-thread, schema, replay; brak osłabienia evidence/dwóch identity sources/quiet tick |
|2 frontend `.test.*` |5 PASS: format4 i Evidence1, brak pełnego flow UI |
|12 synthetic PCAP + manifest |10 scenariuszy i2 enrollment captures; zgodność bajtów z generatorem potwierdzona testem; nie prawdziwe dane RF |
| Skrypty audytu A/B |17+9 prób offline oraz B10 rzeczywisty WS Origin, zapisane w07; nie dopisano ich do kodu aplikacji |

## Dokumenty, eksperymenty i narzędzia

| Obszar | Co porównano |
|---|---|
| README, ARCHITECTURE, PROJECT-ROADMAP, THESIS-PLAN | Faktyczne CLI/API/cechy, metryki, Red/Blue, milestones i ograniczenia |
| CLAUDE-REPO-AUDIT, audit2026-10-30 | Historyczne diagnozy i metody; nie przyjęto historycznych PASS jako bieżących wyników |
| history/plan-v2 i dev-log | Wizja/moduły/metryki vs obecny kod i istotne commity. Opisy historyczne nie były dowodem obecnego działania |
| docs/hardware/alfa-rtl8812au.md | Raport6.18.7 porównany z dzisiejszym7.2.6; bieżący firmware/probe obalają aktualność historycznego PASS |
| LOCAL docs/lab00–09, concepts, manifests, example dataset | Schematy, procedury, proponowane urządzenia, progi/CLI i metodyka. Żadnego aktywnego polecenia nie uruchomiono |
| LOCAL config/logging/retention/parser WIP | Różnice funkcjonalne względem nowego config i persistence, testy71, brak automatycznego przeniesienia |
| alfa monitor test .py i .sh | Pełny flow preflight/preferred/direct fallback/cleanup; wykonano wyłącznie preflight-only; wrapper ma przestarzałą instrukcję requirements |
| install_alfa_tools.sh | Odczyt listy instalowanych narzędzi; skrypt nie był wykonywany |
| hopping_simulation.py | Kod i rzeczywiste wykonanie; model syntetyczny, nie empiryczny RF |
| Makefile / pyproject / uv.lock | Dependency groups, package discovery/SQL data, command entry, quality gates i lock install |
| .github/workflows/ci.yml | Backend lint/types/tests; frontend install/types generation/lint/test/build. Lokalnie uruchomiono równoważne bramki, nie zdalny Actions run |
| .gitignore | Ochrona raw PCAP/state i rozbieżność data/evaluations F26 |
| Git metadata | Fetch, wszystkie dostępne branch tips, reflog/stash/worktree/fsck; brak merge/GC/reset |

## Obszary BLOCKED

| Obszar | Przyczyna / czego nie deklarujemy |
|---|---|
| Live RF i tryby Alfy na obecnym systemie | H01 firmware validation/probe -22, brak interfejsu/PHY. Nie potwierdzono monitor/hopping/TSF/restore/stability |
| Drugi chipset, urządzenia Red i własne AP | Nie potwierdzono dostępnego inventory i izolowanego stanowiska; nie uruchomiono active RF |
| Real capture integration | Brak `/tmp/wiguard_alfa_beacons.pcap` i wskazanego WIGUARD_REAL_PCAP |
| Wyniki naukowe detection/FPR/TTD/ablation | Brak zbioru RF/ground truth, dodatkowo potwierdzone F01/F02/F08/F10; syntetyki to regresja |
| Prawdziwa przeglądarka | Host browser access unavailable. Nie potwierdzono wyglądu, console, keyboard/recovery/responsywności |
| Test stabilności wielogodzinnej/capture loss | Niedziałające radio; statyczne ryzyka nie zamienione w wymyślone liczby |
| Dokładna przyczyna H01 i repair | Nie wykonywano reboot/rebind/modprobe ani zmian firmware/kernel; hash pliku zgadza się z upstream |
| Zewnętrzne kopie/stary utracony kod | Sprawdzono to repo i jego Git metadata, nie cały dysk użytkownika |
| Rękopis dyplomu / oficjalne wymagania uczelni / konkurencja | Nie dostarczono rękopisu i nie uruchamiano konkurencyjnych narzędzi. Oceniono plan w repo, bez weryfikacji obcych wyników i limitów stron |

## Integralność po audycie

Kontrola końcowa porównuje hashe istniejących plików LOCAL z zapisem sprzed tworzenia raportów, a status worktree z czystym SHA. Dopuszczalna różnica w głównym katalogu: tylko nowe `docs/audits/2026-11-03/*.md`. Wynik tej kontroli zapisano na końcu07. Nie wykonano commitu.
