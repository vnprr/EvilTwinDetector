# 05 — Lista zmian P0/P1/P2 i plan migracji

To **plan**, nie wdrożenie — w ramach audytu nie zmieniono kodu aplikacji. Koszty to orientacyjne dni skupionej pracy jednej osoby, łącznie z testem regresyjnym; nie sumować ich mechanicznie (część zmian dzieli kod). Każda zmiana zaczyna się od **testu, który dziś nie przechodzi** (skrypty z [06](06-dowody-i-reprodukcja.md) są gotowymi szkicami tych testów).

## 1. Lista zmian

### P0 — wiarygodność pomiaru i bezpieczeństwo radia (przed jakimkolwiek eksperymentem)

| # | Zmiana | Pliki | Kryterium akceptacji (test) | Korzyść | Ryzyko zmiany | Koszt |
|---|---|---|---|---|---|---:|
| P0-1 | Cykl życia karty w jednym `try/finally`; `SIGTERM/SIGHUP` → zakończenie jak Ctrl+C (W11, W12) | `capture/engine.py`, `cli/commands.py` | mock błędu każdego kroku wejścia → zawsze `restore`; test sygnału w podprocesie; na Alfie `kill -TERM` → `managed` | Karta nie zostaje w monitor/`down` | niskie | 0,5 d |
| P0-2 | Przedziały nasłuchu: `ListenInterval` z pętli, plik `*.hops.jsonl` przy `--save-pcap`, replay je czyta; wspólne `advance(t)` (W16, W23, F10) | `capture/engine.py`, `runtime/sensor.py`, `runtime/replay.py`, `pipeline.py` | replay nagrania z hoppingiem daje tę samą sekwencję zapisów co live (±1 tick); cisza 20 s przy kroku 5 s → 4 zapisy | Powtarzalny eksperyment; podstawa P0-3 | średnie (dotyka pętli) | 1,5 d |
| P0-3 | Szybkość deauth względem czasu nasłuchu (W01) | `features/disruption.py`, `pipeline.py` | `hopping_simulation.py`: 38 kanałów → burza wykryta, werdykt `evil_twin` dla bliźniaka; test: ten sam scenariusz bez hoppingu i z 3/38 kanałami daje tę samą *szybkość* (±20%) | Domyślna konfiguracja wykrywa główny scenariusz pracy | niskie | 1 d |
| P0-4 | Sekwencja tylko z beaconów, skoki jako zdarzenia z czasem w oknie (W02, F04) | `features/profile.py`, `features/sequence.py`, `detection/identity.py`, `detection/profiles.py` (schemat profilu v3) | zanonimizowane nagranie kanału 36 + enrollment z 60 s → **0 alertów**; restart sprzed godziny nie daje sygnału | Usuwa zmierzone, trwałe FP | niskie | 0,5 d |
| P0-5 | `Signal.family` i noisy-OR po rodzinach; burza deauth jako zdarzenie sieci, nie werdykt ofiary (W03, W09, F01) | `detection/events.py`, wszystkie detektory (tag), `correlation.py`, dashboard (etykieta) | aktualizacja IE zaufanego AP w grupie 3 AP → najwyżej `suspicious`; `classic_evil_twin` nadal `evil_twin`; ofiara bez statusu „Suspicious” | Wynik nie liczy jednego faktu dwa razy | średnie (zmienia wyniki scenariuszy — zaktualizować manifest świadomie) | 1 d |
| P0-6 | Konflikt kanałów wymaga przeplatania (W04, F02) | `detection/duplicate.py` | A→B→A i A→B → brak sygnału; dwa radia naprzemiennie → sygnał | Brak FP przy DFS/ACS | niskie | 0,5 d |
| P0-7 | Environment per (SSID, pasmo), aktywni peerzy (W05, F05) | `detection/environment.py`, `pipeline.py` | grupa 2×5 GHz + 1×2,4 GHz (z prawdziwych podsumowań) → brak sygnału; nieobecni od godziny peerzy nie tworzą większości | Brak FP dla sieci dwupasmowych | niskie | 0,5 d |

### P1 — przed zbieraniem danych do pracy

| # | Zmiana | Kryterium akceptacji | Korzyść | Koszt |
|---|---|---|---|---:|
| P1-1 | Zegar: TSFT + `drift_rx`, bramka czasu i σ nachylenia (W06, F15); najpierw nagranie >72 min do ustalenia szerokości licznika (W33) | na nagraniu kanału 36: rozrzut estymat ≤1 ppm; jeden spóźniony o 10 ms znacznik nie zmienia wyniku o >0,5 ppm | Rząd wielkości mniej szumu; porównania między sesjami | 1,5 d + nagranie |
| P1-2 | Okna czasowe profilu i TTL AP; historia pozostaje w SQLite (W07, W17, F03, F13) | 1 000 jednorazowych AP → pamięć wraca po TTL; podmiana IE wykryta po `profile_window_s` | Ograniczony stan, szybka reakcja | 1 d |
| P1-3 | Reguła `security_downgrade` (W10) | otwarty klon chronionego SSID → sygnał HIGH bez enrollmentu, przy 2 AP | Wykrywa najczęstszy realny Evil Twin | 0,5 d |
| P1-4 | Enrollment: wymagane `--ssid`/`--all`, odrzucenie pustego wyniku, lista zmian (W08, F22) | test CLI | Brak zaufania do sąsiadów i przypadkowej utraty profili | 0,5 d |
| P1-5 | Stan sensora `starting/running/stopped/error`, heartbeat z ticku (W14, W15, F08, F09) | nieudany start → `error` z powodem | Uczciwy status w panelu | 0,5 d |
| P1-6 | Tabela `runs` + snapshot konfiguracji, SHA, sterownik, `drift_rx`, zdarzenia USB (F21, W20) | API `/api/sensor` pokazuje konfigurację runu | Odtwarzalność i opis stanowiska w pracy | 0,5 d |
| P1-7 | Incydent: bieżący + spójny szczyt; deduplikacja (moduł, detektor) (W21, W22, F11, F12) | test spadku dowodów po eskalacji; 2 źródła → 2 wiersze | Spójne dowody alertu | 0,5 d |
| P1-8 | Usunąć WebSocket, `uvicorn` bez `[standard]`, FastAPI serwuje `dashboard/dist` (W24, F18, F20) | testy API; panel działa w trybie polling | −5 zależności, −1 mechanizm, jeden proces | 0,5 d |
| P1-9 | Escapowanie danych z eteru w CLI (W18) | SSID `[/]x` i znaki sterujące → poprawny raport | Brak zdalnie wywoływanej awarii | 0,25 d |
| P1-10 | Kontrola PHY i jawny stan „nieznany” połączenia (W13, F07) | dwa interfejsy na jednym PHY → odmowa | Ochrona łącza hosta | 0,25 d |
| P1-11 | `evaluation/trials.py` + `wiguard trial start/stop` (W32, F25) | syntetyczne próby o znanych TP/FP/FN i czasach → poprawne metryki, w tym cenzurowane TTD | Narzędzie do rozdziałów 5–6 | 2 d |
| P1-12 | Stabilność USB karty: test na porcie USB 2 lub `rtw_usb.switch_usb_mode=N`, ew. zasilany hub; zapis wyniku w `docs/hardware` (W20) | 2 h bez enumeracji w bezczynności i w hoppingu | Długie sesje bez utraty danych | 0,5 d + czas |

### P2 — jakość i utrzymanie

| # | Zmiana | Uzasadnienie |
|---|---|---|
| P2-1 | Usunąć `features/timing.py` i nieużywane statystyki sekwencji (W28) | martwy kod |
| P2-2 | Przenieść generator syntetyczny i `wiguard fixtures` do `tests/` | narzędzie testowe, nie funkcja produktu |
| P2-3 | Stabilny test CLI (asercja na bazie, nie tekście Rich) (W27) | niestabilny test podważa CI |
| P2-4 | `CAP_NET_RAW/ADMIN` zamiast roota + przykładowa jednostka systemd (W19) | najmniejsze uprawnienia |
| P2-5 | Bez domyślnych nazw interfejsów; walidacja korzenia YAML; 503 dla błędów SQLite; CSV bez formuł; README Node ≥22.22; `data/evaluations/` w `.gitignore` (W26, W26a, W25, F16, F17, F19, F24, F26) | drobne poprawki |
| P2-6 | Panel: renderowanie `signal.details`, wynik bez „/100”, link w wierszu tabeli, responsywna nawigacja (W29, W30) | czytelność dowodów |
| P2-7 | Opcjonalnie: Recharts → SVG; YAML → TOML; `coverage` w zależnościach dev | mniej zależności |
| P2-8 | `pyproject.toml` wycisza ostrzeżenie Starlette o `httpx` w `TestClient` — zaplanować przejście, zanim przyszła wersja usunie wsparcie; dodać plik `LICENSE` (repozytorium jest publiczne na GitHubie); zaktualizować `experiments/run_alfa_monitor_tsf_check.sh` (odwołuje się do usuniętego `requirements.txt`) | uniknięcie nagłego pęknięcia CI; jasny status prawny kodu pracy |

## 2. Testy do dopisania (minimalny zestaw)

Każdy punkt P0 ma test w kryterium akceptacji. Dodatkowo do repozytorium: **jedno krótkie, zanonimizowane nagranie prawdziwego AP** (BSSID/SSID podmienione, ~1 MB, z `*.hops.jsonl`) jako fixture kontroli negatywnej — dziś jedyny test RF (`test_real_capture.py`) jest pomijany, gdy pliku brak, i sprawdza tylko kompletność pól.

## 3. Plan migracji

Kroki są sekwencyjne; każdy kończy się zielonym `make check` i krótką notatką w `docs/`.

| Krok | Działanie | Bramka wyjścia |
|---|---|---|
| **0. Baza** | Zachować lokalną pracę: `git switch -c archive/local-main-2026-05` na obecnym `main` i zacommitować WIP na tej gałęzi (decyzja autora). Nową pracę zacząć od `origin/claude/thesis-review-implementation-td8t12` na nowej gałęzi, np. `modernizacja`. Przenieść świadomie: `docs/lab/*` (z aktualizacją poleceń), regułę `.gitignore` `data/evaluations/`, oba raporty audytów. | czysty checkout `4cdcbb8` + przeniesione dokumenty; `make check` PASS |
| **1. Testy-czerwone** | Dodać testy z kryteriów P0 (oczekiwane FAIL), oznaczone `xfail(strict=True)` z odnośnikiem do ID. | lista znanych błędów jest wykonywalna |
| **2. Radio** | P0-1, P1-10, P1-12 | `SIGTERM`/awaria wejścia → `managed`; 2 h stabilnego USB |
| **3. Czas** | P0-2, P0-3 (razem — ten sam kod pętli) | `hopping_simulation.py` wykrywa burzę przy 38 kanałach; replay = live |
| **4. Dowody** | P0-4, P0-5, P0-6, P0-7 | wszystkie `xfail` z kroku 1 przechodzą; manifest syntetyczny zaktualizowany z uzasadnieniem każdej zmiany werdyktu |
| **5. Cechy** | P1-1, P1-2, P1-3, P1-4 | nagranie >72 min (TSFT); test 1 000 AP; reguła zabezpieczeń |
| **6. Runtime/UI** | P1-5…P1-9 | panel pokazuje stan runu i spójny incydent; brak WS |
| **7. Ewaluator** | P1-11 | metryki na syntetycznych próbach zgodne z ręcznym rachunkiem |
| **8. Zamrożenie** | Tag wersji użytej w badaniach; metodyka (rozdział 5) spisana **przed** zbieraniem danych testowych | tag + dokument metodyki |
| **9. Badania** | patrz §4 | dane, skrypty i wersje powiązane z `run_id` |
| **10. P2** | w wolnym czasie, nie przed badaniami | — |

Łącznie kroki 0–7 to orientacyjnie **12–16 dni pracy** (bez czasu nagrań). Największe niepewności: stabilność USB karty (W20) i dostęp do drugiego AP/chipsetu.

## 4. Minimalny program badań po modernizacji

1. **Stabilność cech (benign):** ≥3 sesje po ≥1 h, stały kanał i hopping; rozkład skew (TSFT i host), liczba fingerprintów IE na AP, FP/h. Pytanie P2 pracy.
2. **Kalibracja:** progi i wagi rodzin wyznaczone na sesjach kalibracyjnych; zbiór testowy nietykany.
3. **Scenariusze (tylko własny, izolowany sprzęt):** klon SSID otwarty / WPA2, klon BSSID ten sam / inny kanał, restart AP, zmiana kanału, drugi legalny AP tej samej sieci; ≥5 powtórzeń każdego; ground truth z `wiguard trial`.
4. **Ablacja i baseline** na identycznych nagraniach (replay).
5. **Raport:** confusion matrix per próba, TTD (z cenzurowaniem), FP/h, przedziały ufności, analiza błędów, ograniczenia (jeden adapter, jedno środowisko).
