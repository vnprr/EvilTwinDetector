# Porównanie z poprzednim audytem, punkt po punkcie — 04.11.2026

> Część 3 z 5 niezależnego audytu z 04.11.2026. Pozostałe części:
> [1. kod i testy](2026-11-04-01-audyt-kodu-i-testow.md) ·
> [2. architektura i zależności](2026-11-04-02-architektura-i-zaleznosci.md) ·
> [4. architektura docelowa](2026-11-04-04-architektura-docelowa.md) ·
> [5. plan zmian P0/P1/P2](2026-11-04-05-plan-zmian-p0-p2.md).

Porównanie powstało **po** własnej analizie (części 1 i 2). Analizowane źródła:

- **Raport A** — [2026-10-30-przebudowa.md](2026-10-30-przebudowa.md) (poprzedni agent, 30.10.2026) wraz z twierdzeniami o stanie projektu w [PROJECT-ROADMAP.md](../PROJECT-ROADMAP.md), [ARCHITECTURE.md](../ARCHITECTURE.md) i [README.md](../../README.md).
- **Przeglądy B i C** — dwie listy wyników `/code-review` uruchomione w sesji 04.11.2026 przed tym audytem. Nie zostały zapisane w `.md`, ale to najnowsze ustalenia poprzedniego agenta, więc też je weryfikuję (aneks).

Oznaczenia:

- **POTWIERDZONE** — teza zgodna z kodem i z moim testem.
- **ODRZUCONE** — teza niezgodna z dowodem.
- **CZĘŚCIOWO TRAFNE** — diagnoza trafna, ale rozwiązanie niepełne albo skutek inny niż opisany.
- **NIEZWERYFIKOWANE** — nie dało się sprawdzić w tym środowisku.

Stary kod sprawdzałem wyrywkowo w commicie `50bc3c0` (ostatni przed przebudową).

## 1. Raport A — 15 błędów logiki

| # | Teza raportu A | Werdykt | Dowód i komentarz |
|---|---|---|---|
| 1 | Identity porównywała tylko znane BSSID; dodano `unknown_bssid_for_trusted_ssid`. | **CZĘŚCIOWO TRAFNE** | Diagnoza trafna. Sygnał działa ([identity.py:42](../../src/wiguard/detection/identity.py#L42)), ale ma wartość HIGH bez żadnego mechanizmu na radia-rodzeństwo. Na prawdziwym sprzęcie, po `enroll --duration 120` z README, oba radia 5 GHz **routera, do którego podłączony jest `wlo1`**, dostały `suspicious` 0,70 (część 1, F-02). Potrzebne są: kontrola kompletności enrollmentu i obsługa wielu BSSID jednej sieci (część 4, §3.6). |
| 2 | Korelacja wyłącznie po BSSID; dodano linkowanie burzy deauth po SSID. | **CZĘŚCIOWO TRAFNE** | Linkowanie działa (`classic_evil_twin` → `evil_twin` 0,865). Skutek uboczny: sama burza daje **ofierze** (prawdziwemu AP) werdykt `suspicious` 0,55 w skali „Evil Twin”, a ewaluator tego nie widzi (F-09). Linkowanie opiera się tylko na SSID, więc dwie niezależne sieci o popularnym SSID też się połączą. |
| 3 | Suma wag i tabela premii zastąpione noisy-OR, w module liczy się najsilniejszy sygnał. | **CZĘŚCIOWO TRAFNE** | Wyraźna poprawa: wynik jest ograniczony, monotoniczny i pilnowany testami. Jednak jednostka „moduł” ≠ niezależne źródło: ta sama cecha IE liczy się w dwóch modułach, a dwie różne cechy fizyczne w module duplikatu liczą się raz (część 2, §4.2). Proponuję trzecią drogę: **rodziny sygnałów**. |
| 4 | Duplikat BSSID: separacja pasm + przeplatanie; nowy sygnał konfliktu kanałów. | **CZĘŚCIOWO TRAFNE** | Część zegarowa jest poprawna (test „restart is not a twin” przechodzi). Konflikt kanałów **nie ma wymogu przeplatania** ([duplicate.py:122](../../src/wiguard/detection/duplicate.py#L122)). AP przechodzący z kanału 6 na 11 i z powrotem na 6 dostaje `suspicious` 0,70 (sonda P5). |
| 5 | Epizody burz; zdarzenia zapisywane tylko przy zmianie. | **CZĘŚCIOWO TRAFNE** | Epizody: potwierdzone. „Tylko przy zmianie”: **odrzucone** dla modułu identity. Dwa detektory piszą jako `Module.IDENTITY`, a deduplikacja szuka po (moduł, BSSID) ([writer.py:143](../../src/wiguard/runtime/writer.py#L143)). Wynik: 5 zapisów → 10 wierszy zdarzeń i 10 wpisów osi czasu zamiast 2 (sonda P1). |
| 6 | Cykl życia alertu i okno dowodów. | **CZĘŚCIOWO TRAFNE** | Cykl otwarcie → eskalacja → zamknięcie istnieje. Okno dowodów realnie „starzeje” tylko burze deauth. Dowody identity i environment mają `last_seen` = ostatnia ramka AP, a liczone są ze stanu „od początku życia sensora”, więc trwają, dopóki AP jest słyszany (sondy P2, P6). Alert nie obniża werdyktu, a wyjaśnienie się zmienia: zapisane jest `evil_twin` 0,865 z tekstem „Weak evidence on its own.” (sonda P10). |
| 7 | API przy każdym żądaniu wykonywało `CREATE`/`INSERT`; teraz `mode=ro`. | **POTWIERDZONE** | Stary kod: `RuntimeStore.__init__` → `initialize_schema()` z `CREATE TABLE IF NOT EXISTS`. Nowy: [reader.py:24](../../src/wiguard/runtime/reader.py#L24), test `test_the_reader_cannot_write`. Uwaga: „tylko do odczytu” ≠ „bezpieczne”. WebSocket nie sprawdza `Origin`, a API nie sprawdza `Host` (F-20). |
| 8 | Własne parsowanie TLV; nowy generator scenariuszy. | **POTWIERDZONE** | Parser odporny (hypothesis, test zniekształconych IE). Sprawdziłem też ramki z flagą FCS: dekodowane poprawnie, FCS nie trafia do IE. Generator daje jednak scenariusze idealne: ciągły nasłuch, zero jittera, twin z innym producentem. To regresja logiki, a nie przybliżenie RF. |
| 9 | Ewaluator zamieniał `info` na `suspicious`; teraz werdykt AP docelowego, macierz 4×4. | **CZĘŚCIOWO TRAFNE** | Stary kod: `return "suspicious"` w runnerze, czyli diagnoza trafna. Nowy ewaluator patrzy **tylko** na `target_bssid` ([runner.py](../../src/wiguard/evaluation/runner.py)), więc fałszywe alerty na innych AP (np. na ofierze) są niewidoczne. Jednostka oceny to scenariusz, a nie próba w czasie, więc nie ma TTD ani FP/h. |
| 10 | Różne zegary live/offline; teraz wszędzie `packet.time`. | **CZĘŚCIOWO TRAFNE** | Spójność trybów: potwierdzona (replay deterministyczny, sprawdzone 2×). Istnieje jednak lepsza trzecia droga, zmierzona na karcie: **RadioTap TSFT** (znacznik sprzętowy karty). Rezyduum dopasowania 1–5 µs wobec 17–46 µs dla `packet.time` w oknie 2 min, 35–38 µs wobec 119–149 µs w oknie 15 min; TSFT obecne w 100% ramek (F-05). |
| 11 | Estymator skew mieszał próbki sprzed i po restarcie; teraz reset przy spadku TSF. | **POTWIERDZONE** | [clock.py](../../src/wiguard/features/clock.py), test `test_clock_estimator_starts_over_when_tsf_goes_backwards`. Skutek uboczny (akceptowalny): przy przeplatanym bliźniaku z niższym TSF estymator resetuje się ciągle, więc `clock_skew_changed` milczy. Ten przypadek pokrywa detektor duplikatu. |
| 12 | Sekwencje: heurystyka zastąpiona RFC 1982. | **CZĘŚCIOWO TRAFNE** | Stary kod: `previous >= 3500 and current <= 600`. Nowy: poprawna arytmetyka. Ale **na RF** beacony i odpowiedzi na sondowanie mają osobne liczniki, a oba typy trafiają do jednego analizatora ([profile.py:101](../../src/wiguard/features/profile.py#L101)). W 15-minutowym łagodnym przebiegu 13/13 skoków wstecz wypadło na przejściu beacon ↔ probe response, a oba zaufane radia dostały `sequence_backward_jump` (część 1, §5.4). |
| 13 | Oś czasu zwracała najstarsze wpisy. | **POTWIERDZONE** (naprawa) / **NIEZWERYFIKOWANE** (stan przed) | Test `test_timeline_returns_the_latest_entries_or_those_after_an_id`; starego zapytania nie odnalazłem. |
| 14 | `sniff` połykał Ctrl+C; teraz `chainCC=True`. | **POTWIERDZONE** (kod) | Stary `sniff(` bez `chainCC`. Na żywo nie testowałem przerwania. |
| 15 | Połączenie SQLite między wątkami. | **POTWIERDZONE** | `check_same_thread=False` ([database.py:35](../../src/wiguard/runtime/database.py#L35)), test regresyjny. |

## 2. Raport A — struktura, narzędzia i weryfikacja

| Teza | Werdykt | Komentarz |
|---|---|---|
| Jeden parser i jeden profil AP; jeden `DetectionPipeline`; jedno polecenie `wiguard`. | **POTWIERDZONE** | Najważniejsza zaleta przebudowy. |
| Ręczny walidator (~600 linii) → pydantic (~230). | **POTWIERDZONE** | [config.py](../../src/wiguard/config.py), 227 linii; `extra="forbid"`. |
| „`config.yaml` jest jedynym źródłem wartości” (ROADMAP P0). | **CZĘŚCIOWO TRAFNE** | Test „próg z konfiguracji zmienia werdykt” przechodzi. W kodzie zostały jednak stałe wpływające na wyniki: `EPISODE_GAP_SECONDS = 60`, `METRIC_SAMPLES_PER_AP = 2000`, `large_gap_threshold = 32`, próg „stale” 15 s, okres odpytywania WS 2 s. |
| Linie: przed 6143, po 4457. | **POTWIERDZONE** | Przed: zmierzone 6143. Teraz 4683 (późniejsze commity `--save-pcap` itp.). |
| Testy: 112 (raport), 122 (runda 2, ARCHITECTURE). | **CZĘŚCIOWO TRAFNE** | Dziś 124 zaliczone + 1 pominięty. Liczby w dokumentach się rozjechały. |
| Bramki: pytest, ruff, fixtures 10/10, build. | **POTWIERDZONE** | Powtórzone 04.11 (część 1, §2). |
| Test w Chromium (Playwright), 0 błędów konsoli. | **CZĘŚCIOWO TRAFNE** | Playwright nie jest częścią repo ani CI, więc tego nie da się powtórzyć jedną komendą. Mój test w headless Chrome na bazie z prawdziwego przebiegu opisuje część 1, §6. |
| Runda 2: Typer + Rich, logging, pydantic dla profili/manifestu, `StateReader`/`StateWriter`, APIRouter, openapi-typescript/fetch, TanStack Query, React Router, mypy `--strict`, hypothesis, Biome, Vitest, uv, Makefile, CI. | **POTWIERDZONE** (obecne i działają) | Dobre wybory. Dwa zastrzeżenia: (1) „typowane modele dowodów” w API duplikują dataclassy domeny (część 2, D1); (2) zasadę „biblioteka tylko gdy usuwa kod” łamie Recharts (365 kB na 2 wykresy). Uruchomienia CI na GitHubie nie widziałem: **NIEZWERYFIKOWANE**. |
| Wymagany ponowny enrollment i nowa baza (schemat 3). | **POTWIERDZONE** | — |

## 3. Twierdzenia o stanie projektu (ROADMAP, ARCHITECTURE, README)

| Twierdzenie | Werdykt | Dowód |
|---|---|---|
| ROADMAP: **„P0 — ZAMKNIĘTE 30.10.2026”** | **ODRZUCONE** | Na prawdziwym sprzęcie: (1) przechwytywanie po resecie USB karty działa „bez danych” z kodem 0 (F-12); (2) enrollment z README daje fałszywe alarmy na własnym routerze (F-02); (3) w 15-minutowym łagodnym przebiegu 4/4 alerty były fałszywe (F-02, F-04). Poza RF: (4) cechy z całego życia sensora (F-01); (5) ofiara deauth z werdyktem „Suspicious” (F-09). To problemy integralności wyników, czyli kategoria P0. Deduplikacja zdarzeń (F-15) jest dodatkowym, mniejszym błędem. |
| ROADMAP: „Restart AP daje `info`, a nie alarm”. | **CZĘŚCIOWO TRAFNE** | `info` tak, ale na zawsze (sonda P6). Razem z dowolnym innym sygnałem MEDIUM daje `suspicious`. |
| ROADMAP: „README zgodne ze stanem faktycznym”. | **ODRZUCONE** | Zalecana komenda `sudo … enroll --duration 120 --ssid MyNetwork` zapisuje tylko radia o ≥ 50 ramkach. Słabsze radia tej samej sieci zostają „nieznanymi BSSID” (F-02). Przy słabszym AP (≈ 30 ramek/120 s w symulacji) nie zapisuje nic (sonda P4). |
| ROADMAP: „Adapter monitor mode … ZAIMPLEMENTOWANE, test sprzętowy z maja 2026”. | **CZĘŚCIOWO TRAFNE** | 04.11: pierwsza próba nieudana po cichu (reset USB w chwili wejścia w tryb monitor), kolejne działały. Przywracanie trybu managed: działa, gdy karta nie zniknęła. |
| ARCHITECTURE §6: „Zdarzenia surowe zapisywane przy pojawieniu się lub zmianie”. | **ODRZUCONE** | Sonda P1. |
| ARCHITECTURE §6: „API … zapis niemożliwy na dwóch poziomach”. | **POTWIERDZONE** | — |
| ARCHITECTURE §7: „Skew wymaga 50 próbek (kilka minut przy 38 kanałach)”. | **POTWIERDZONE** | Na RF: silny AP ma 57 ramek w 120 s dzięki odbiorowi z sąsiednich kanałów, słaby (−90 dBm) 22 ramki. Zmierzony cykl przeskoku: 22,0 s. |
| README: „Przy 38 kanałach burza deauth nigdy nie osiąga progów”. | **POTWIERDZONE** | Powtórzony [eksperyment](2026-11-04-dowody/hopping.txt): przy 38 kanałach słyszanych jest 75 z 3000 ramek deauth i nie ma eskalacji. To jednak oznacza, że **domyślna konfiguracja nie wykrywa deauth**. Dokument opisuje to jako cechę, a nie jako błąd domyślnej konfiguracji (F-08). |
| README: „Jeden moduł nigdy nie da `evil_twin`, dwa niezależne dadzą”. | **POTWIERDZONE** (reguły) / **CZĘŚCIOWO TRAFNE** (niezależność) | Testy reguł przechodzą; „niezależność” modułów jest przybliżona (§1, pkt 3). |

## 4. Rekomendacje raportu A i ROADMAP — ocena

| Rekomendacja | Werdykt | Wybrane rozwiązanie |
|---|---|---|
| Kolejność: dane i Blue P1 → minimalny Red P2 → badania P3; bez ML. | **POTWIERDZONE** | Zgadzam się z jedną poprawką: przed P2/P3 trzeba zamknąć **prawdziwe** P0 z tego audytu (część 5). Bez tego wyniki eksperymentów byłyby artefaktem błędów. |
| Red jako osobny kontroler laboratoryjny przez oficjalne API własnego AP (MikroTik/OpenWrt). | **CZĘŚCIOWO TRAFNE** | Kierunek dobry, ale za duży na minimum pracy. Trzecia droga (część 4, §6): najpierw **rejestrator prób** (`wiguard lab start/stop` zapisujący ground truth z czasem i rolami BSSID) i ręczna zmiana konfiguracji AP. Sterowanie routerem przez API dopiero, gdy przyspiesza powtórzenia. |
| Red dashboard (urządzenia, scenariusze, autoryzacja…). | **ODRZUCONE na teraz** | Niezbędnym minimum jest widok **przebiegów i wyników ewaluacji** tylko do odczytu (część 4, §7). Panel sterowania nadajnikami zwiększa ryzyko i zakres bez wpływu na odpowiedzi P1–P4. |
| Wersjonowanie/blokada pliku profili (opcjonalne). | **CZĘŚCIOWO TRAFNE** | Ważniejsze jest **scalanie zamiast nadpisywania** i odmowa zapisu pustego wyniku (F-03). Skrót (hash) pliku profili zapisany w `runs` daje wersjonowanie bez nowego mechanizmu. |

## 5. Rozbieżności, które wymagały ponownego zbadania

1. **Kanał z IE czy z RadioTap?** Raport A wybrał kanał rozgłaszany przez AP; przegląd B postulował wykrywanie konfliktów kanałów. Ponowne badanie na RF wykazało, że silny AP z kanału 6 jest słyszany przy strojeniu na 4–8, a AP z kanału 36 nawet przy 100. **Wybór raportu A jest poprawny**: kanał z RadioTap generowałby fałszywe konflikty. Kanał strojenia warto jednak **zapisywać obok** i używać do filtrowania statystyk RSSI. To trzecia, łączna opcja.
2. **Zegar lokalny: `packet.time` czy TSFT?** Rozstrzygnął pomiar: TSFT jest dokładniejsze ~3,5–35× (zależnie od długości okna), ale dotyczy zegara karty, a nie hosta. Profil skew jest więc **zależny od sensora**, co trzeba zapisać w profilu i w `runs`. Wybór: TSFT, gdy jest monotoniczne; w przeciwnym razie `packet.time` (część 4, §3.2).
3. **Czy usunąć `unknown_bssid_for_trusted_ssid`, skoro daje FP?** Nie. To jedyny sygnał dla klasycznego bliźniaka z jednym legalnym AP. Rozwiązaniem jest kompletny enrollment (wszystkie BSSID z danym SSID, wymagana jakość zamiast samej liczby ramek) i ostrzeżenie o niezapisanych radiach (część 4, §3.6).

## Aneks. Przeglądy B i C (`/code-review`, 04.11.2026)

| Ustalenie | Werdykt | Dowód |
|---|---|---|
| B1/C1 Deduplikacja zdarzeń po (moduł, BSSID) przy dwóch detektorach identity. | **POTWIERDZONE** | sonda P1: 10 wierszy zamiast 2 |
| B2 Pętla bez pauzy, gdy żaden kanał się nie stroi. | **POTWIERDZONE na sprzęcie** | 64 498 prób w 120 s, 102% CPU, kod 0 (F-12) |
| B3/C5 `enroll --ssid` nadpisuje plik; pusty wynik czyści profile. | **POTWIERDZONE** | po `enroll --ssid CorpNet` zniknął HomeNet; `--ssid TypoNet` → 0 profili |
| B4/C2 `PcapWriter`, `enter_monitor` i pauza poza `try/finally`. | **POTWIERDZONE** (kod) | [engine.py:65–66](../../src/wiguard/capture/engine.py#L65); na żywo nie odtwarzano |
| B5/C6 Skumulowane skoki sekwencji. | **POTWIERDZONE** | sonda P6 |
| B6 WebSocket: rozłączenie wykrywane dopiero przy wysyłce, blokujący SQLite w pętli zdarzeń. | **POTWIERDZONE** (kod) / skutek **NIEZWERYFIKOWANY** | [routes.py:169–183](../../src/wiguard/api/routes.py#L169) |
| B7 Konflikt kanałów bez przeplatania. | **POTWIERDZONE** | sonda P5 |
| B8/C… Alert: werdykt maksymalny, wyjaśnienie bieżące. | **POTWIERDZONE** | sonda P10 |
| B9 Harmonogram replay startuje od 0, jeśli pierwsza ramka nie jest zarządzająca. | **CZĘŚCIOWO TRAFNE** | błąd istnieje w kodzie ([replay.py:43–44](../../src/wiguard/runtime/replay.py#L43)), ale na prawdziwym nagraniu nie wystąpił (pierwszy zapis po 5,77 s) |
| B10 Podwójne uzupełnianie SSID. | **POTWIERDZONE** | część 2, D2 |
| C3 Iniekcja formuł do CSV przez SSID. | **POTWIERDZONE** | sonda API: zdekodowana komórka zaczyna się od `=` |
| C4 Komenda powłoki z SSID w podpowiedzi dashboardu. | **POTWIERDZONE** (kod) | [AccessPointView.tsx:58](../../dashboard/src/views/AccessPointView.tsx#L58); także `$(…)` wewnątrz cudzysłowu podwójnego się wykona |
| C7 `disruption.summaries()` bez `now`. | **CZĘŚCIOWO TRAFNE** | prawdziwe, ale dotyczy tylko raportowanych częstości w JSON, nie detekcji |
| C8 Status `live` zapisywany po nieudanym starcie. | **POTWIERDZONE** | sonda: `AdapterError`, a w bazie `mode=live` z bieżącym czasem |
| C9 Nieograniczony stan w pamięci. | **CZĘŚCIOWO TRAFNE** | prawdziwe; koszt zmierzony umiarkowany (500 AP: `evaluate` 0,31 s, zapis 0,02–0,03 s) |
| C10 `PcapWriter(sync=True)`, nadpisanie istniejącego pliku. | **CZĘŚCIOWO TRAFNE** | nadpisanie: prawdziwe; wpływ `sync` na wydajność niezmierzony (w moich nagraniach ≤ 9 pakietów/s). Nowy pokrewny problem: pusty zapis dostaje nagłówek Ethernet zamiast RadioTap. |
| Pominięte: `StateWriter.open` tworzy schemat w obcej bazie SQLite. | **POTWIERDZONE** | `replay … --state-path foreign.db` dopisał tabele WiGuard obok `invoices`, kod 0 |
| Pominięte: `APTracker.ssid_of` martwe. | **POTWIERDZONE** | 0 wywołań |
