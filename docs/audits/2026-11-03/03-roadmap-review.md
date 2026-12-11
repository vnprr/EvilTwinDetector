# Weryfikacja planów i dokumentacji

> **Kontynuacja sprzętowa:** krótkie testy radia i real-PCAP integration zostały wykonane później; szczegóły, H02 i obecne ograniczenia w [09](09-live-hardware-followup.md). Poniższe odwołania do H01/BLOCKED dotyczą pierwotnej oceny gotowości; F01/F02/F08/F10 i brak programu ground truth nadal blokują badania.

## Który plan jest aktualny

W **4cdcbb8** dokumentami operacyjnymi są `docs/PROJECT-ROADMAP.md`, `docs/THESIS-PLAN.md` i `docs/ARCHITECTURE.md`. `docs/history/wiguard-plan-v2.md` jest jawnie oznaczony jako archiwum. To właściwe rozróżnienie. W katalogu LOCAL nadal występują stare ścieżki `wiguard-plan-v2.md`, `wiguard-dev-log.md` i lab playbooki z lokalnych commitów 5A/5B. Nie wolno łączyć ich opisów ani liczby testów w jeden „bieżący stan”.

Historia pokazuje sensowny kierunek: `574ce6b`–`5c6f91b` rozdzieliły funkcje wdrożone i ambicje; `4b7726b` uruchomił config; `51efa84`/`76831b5` rozbudowały system status; `8c06260`/`7a514ba` dodały replay i trendy; `fa9fa82` zastąpił stary rdzeń; `3c1f1e3` wprowadził narzędzia/kontrakty, `9b564ad` zapis PCAP. Najnowsze zmiany to nie wyłącznie kosmetyka dokumentacji.

## Rozbieżności obecnej roadmapy

| Twierdzenie planu | Weryfikacja | Konieczna korekta |
|---|---|---|
| P0 „zamknięte 30.10” | Historyczna bramka rzeczywiście zielona, ale nowy audyt potwierdził F01–F10 | Ponownie otworzyć konkretne zadania integralności, nie ogłaszać potrzeby kolejnego całkowitego rewrite |
| „Korelacja bez podwójnego liczenia” | Prawda dla sygnałów wewnątrz jednego modułu; fałsz dla wspólnego fingerprintu między identity/environment | Wymaganie o pochodzeniu evidence i test legalnego update, F01 |
| Obsługa zmian kanału poprawiona | Test obejmuje A→B, pomija A→B→A | Dodać powrót/CSA i rozróżnienie observed/advertised, F02/F14 |
| Rolling profile i okno evidence | Część cech lifetime; event dostaje aktualny czas AP mimo starej przyczyny | Wymaganie czasu próbki, czasu dowodu i aktywnego zbioru peerów, F03–F05 |
| Runtime/API: zapis jednej transakcji, read-only | `record` jest transakcyjny, API `mode=ro` potwierdzone. Status zapisuje się jednak osobną transakcją, a startup failure daje `online` | Doprecyzować granicę atomowości i health, F09/F21 |
| Replay „ten sam harmonogram”, podstawa TTD | Obalone B03/A08; pakiety nieistotne i cisza źle obsługiwane | Zablokować naukowe TTD do testu wspólnego schedulera i ground truth, F08/F10 |
| „Retencja metryk” | Limit 2000/AP działa; pozostała historia/stany bez globalnych limitów | Nie przedstawiać jako pełnej retencji, F13 |
| P1 Blue/evaluator „w większości zamknięte” | Blue istnieje; brak automatycznej oceny TTD/FP-h/ablacji i pełnego wyświetlenia szczegółów dowodów | Rozdzielić ukończenie panelu od gotowości narzędzia badawczego |
| Red Dashboard przed programem badań | Kontroler, panel, role, wiele integracji AP to znaczny dodatkowy projekt | Najpierw ręczny, powtarzalny protokół + mały log ground truth; panel jako opcja |
| README Node20+, wrapper używa requirements.txt | Aktualny lock potrzebuje Node≥22.22; requirements.txt usunięto, a stary wrapper nadal go poleca | Uzgodnić instrukcję instalacji i pin Node, F24 |
| Liczby testów 112/122 | To historyczne wyniki; bieżący wynik to 124 PASS/1 SKIP | Zachować daty, nie traktować różnicy jako błędu samych testów |

`docs/CLAUDE-REPO-AUDIT.md` ma dobre wymagania dowodowe, ale przykłady nie wszystkie są aktualne: `pip install -e ".[dev]"` nie odpowiada dependency-group dev z uv; WS `/ws/live` to stara trasa, obecna `/api/live`. Sekcja o jedynej gałęzi main dotyczy 26.10, nie dzisiejszego repo. Własny audyt dostosował polecenia do rzeczywistego kodu.

## Starszy plan v2: zachować pytania, usunąć obietnice

Wizja „multi-layer fingerprinting” ma sens jako hipoteza badawcza. Nie ma podstaw, by opisywać clock skew jako niekopiowalną tożsamość ani fingerprint IE jako dowód producenta/firmware. Skew zależy także od zegara odbiornika, warunków i estymacji; dwa urządzenia mogą mieć zbliżony dryft. IE są kopiowalne, a legalny update/rotacja vendor IE może je zmienić. Detektor wskazuje anomalie i dowody, nie wykonuje kryptograficznego uwierzytelniania AP.

Do archiwum pozostawić: CUSUM, testy istotności klastrów, automatyczny firmware classifier, HDBSCAN, Active DHCP/DNS/TCP, „zero-config”, rozbudowane integracje enterprise. Część była koncepcją i nigdy nie została wdrożona. Nie należy „uzupełniać” obecnej architektury do wszystkich pól starego diagramu. Wagi i reguły obecnego korelatora także wymagają danych; zmiana nazwy formuły nie waliduje skuteczności.

ML i aktywna weryfikacja pozostają poza ścieżką krytyczną pracy. API/router control Red może być osobnym, wąskim adapterem dopiero po ustaleniu rzeczywistego sprzętu i konieczności automatyzacji. Nie proponuję instalowania bibliotek ani zakupu urządzeń na podstawie starej listy chipsetów.

## Lokalne playbooki 00–09

Lokalne dokumenty są użytecznym materiałem metodologicznym, ale **nie są instrukcjami dla 4cdcbb8**. W aktualnej gałęzi w ogóle ich nie ma. Nie wykonano merge ani portu; lokalne zmiany użytkownika zachowano.

| Playbook | Co warto zachować / co skorygować przy przenoszeniu |
|---|---|
| 00 safety/topology | Role radia, chroniona karta, logowanie topologii. Zaktualizować CLI, config, format wyników i fizyczne PHY checks. |
| 01 clean baseline | Długie benign sesje i różne środowiska są potrzebne. „0 FP” to obserwacja w N godzinach, nie gwarancja zerowego FPR; podać niepewność i jednostkę. |
| 02 clock stability | Międzysesyjne próby i residual są cenne. Wymaganie `R²≥0.999` jest niewystarczające — B06 ma R²>0.999999 i błąd 160 ppm. „Unikalność” powinna być pytaniem, nie kryterium założonego sukcesu. |
| 03 same SSID | Testować także heterogeniczne, legalne multi-AP; minimalna większość jest ograniczeniem, nie „słabszym” dowodem przy jednym AP. Jawny enrollment w nowej wersji pokrywa inny wariant. |
| 04 cloned BSSID | Nowe nazwy sygnałów i reguły są inne; same IE/RSSI wewnątrz identity nie tworzą drugiego niezależnego modułu. Usunąć założenie oczekiwanej skuteczności „blisko 100%”. |
| 05 deauth / PMF | Rozdzielenie generatora od Blue prawidłowe. Obserwacja ramek nie dowodzi, że klient został rozłączony. Nieskuteczne, niechronione próby deauth przy PMF mogą być widoczne, chronione ramki i zdarzenia od klienta wymagają osobnej interpretacji; obecny parser nie jest walidatorem skuteczności PMF. Nie wykonano aktywnych poleceń z playbooka. |
| 06 correlation/ablation | Porównanie innych scenariuszy nie jest ablacją tych samych danych. Potrzeba identycznego capture i kontrolowanej konfiguracji detektorów/scoringu. |
| 07 calibration | Oddzielić calibration od final test. Profile conservative/balanced/sensitive i dawny evaluator nie istnieją w nowym CLI; nie przypisywać im działania. |
| 08 dashboard/API | Stare endpointy `/quality`, `/evaluation-summary`, wrappery poleceń i demo script nie istnieją w nowej wersji. Zastąpić native replay + obecnymi zasobami API. |
| 09 sanitization | Zachować metadane i pseudonimy, usunąć zbędne dane klienta. Nowa `.gitignore` **nie ignoruje `data/evaluations/`** (F26), mimo że LOCAL robi to poprawnie. |

Przykłady `--dwell 600/1200` ujawniają F08: cisza na stałym kanale może zatrzymać heartbeat na długo. Sam fakt obecności `--flush-interval` w starej komendzie nie stanowi testu harmonogramu. Testy `test_lab_documentation.py` sprawdzają nagłówki i schemat manifestu, nie wykonalność procedury ani trafność metodologii.

Z lokalnego01 usunąć także sugestię „pokaż, że dopiero sensitive generuje FP”: badanie ma dopuścić każdy wynik, a nie wytwarzać z góry przewidzianą zależność. To samo dotyczy rozdzielonych rozkładów skew i założonej detekcji blisko100%. Niepowodzenie hipotezy jest wynikiem, nie błędem badacza.

## Minimalna nowa kolejność rozwoju

1. **Ustalić bazę kodu i odzyskać działające radio.** Zamrożone SHA, locki, znany kernel/firmware, preflight i cleanup. Dokumenty labowe przenosić świadomie, bez scalenia całego starego kodu.
2. **Naprawić pomiar.** Wspólny czas live/replay, świeżość/okna, kanały, jakość skew i pochodzenie evidence. Zamknąć P0 dowodami z kontrprzykładów, nie samą liczbą PASS.
3. **Zamrozić protokół prób i evaluator.** Jedna sesja ma run ID, kod SHA, efektywny config/hash, profile/hash, adapter/kernel/driver/AP versions, czas start/stop, moment włączenia scenariusza, etykietę i pliki. Ground truth przechowywać osobno od wejścia Blue.
4. **Pilotaż benign + jeden scenariusz imitacji, ręcznie.** Najpierw stały kanał. Porównać offline/live na tym samym zapisanym capture. Później hopping i drugi chipset, gdy sprzęt dostępny.
5. **Pełna ewaluacja i pisanie wyników.** Powtórzenia, negatywne kontrole, kalibracja poza testem, ablacja identycznych danych. Minimalny Red automation dopiero jeśli oszczędza powtarzalną pracę. Panel Red nie jest warunkiem zebrania pierwszych wiarygodnych danych.

## Minimalny evaluator i definicje metryk

Jednostką główną powinna być **próba/scenariusz** z jawnym przedziałem czasu, celem i etykietą. Osobno monitorowanie benign liczy FP/h. Określić próg alarmu (suspicious czy evil_twin), target BSSID/network i okno dopuszczalnego TTD. `info` o restarcie nie musi być fałszywym alarmem operacyjnym; definicję zapisać przed wynikami.

Potrzebne raporty: TP/FP/TN/FN, precision/recall/FPR/FNR przy jawnych mianownikach, FP/h, rozkład TTD, liczba niewykrytych/cenzurowanych prób, powtórzenia i niepewność. Nie wymuszać wartości przy zerowym mianowniku i nie usuwać niewykrytych ataków ze średniego TTD. Zachować także 4×4 macierz werdyktów jako diagnostykę, ale nie mylić jej z binarną jakością wykrywania ataków.

Istniejące config weights=0 pozwalają ręcznie wyzerować wkład modułu w **score**. To użyteczna ablacja scoringu już dziś, ale nie wyłącza ekstrakcji, kontekstu/wyjaśnień i linkage. Aby badać usunięcie detektora lub koszt wydajności, trzeba jawnie odciąć jego eventy/obliczenia i kontrolować wspólne cechy. Nie trzeba od razu budować nowego frameworka pluginów.

## Gotowość pytań pracy

| Badanie | Co jest gotowe | Czego brakuje / status |
|---|---|---|
| A — stabilność IE/skew | Parser, zapis PCAP, podsumowania | **BLOCKED RF:** H01; F03/F15; wiele sesji, czas/temperatura, real residual/uncertainty |
| B — detection/TTD | Detektory, replay, timeline | **BLOCKED wiarygodne TTD:** F01/F02/F08/F10; brak niezależnego ground truth; radio H01 |
| C — benign FP | Statusy, CSV, historia | F04/F05/F11/F13; brak godzin realnych danych i uzgodnionej definicji alarmu |
| D — ablacja | Jeden potok, konfigurowalne wagi, zapis PCAP | Runner identycznych danych i metryk; baseline SSID/BSSID; nie tylko porównanie innych scenariuszy |
| Przenośność | Historyczny dowód RTL8812AU | **BLOCKED:** obecne radio nie działa, drugiego chipsetu/AP inventory nie potwierdzono |
| Porównanie konkurencji | Tematy przewidziane w planie | **BLOCKED pomiar porównawczy:** brak uruchomień konkurencyjnych systemów na tych samych danych; dopuszczalne tylko jakościowe porównanie po osobnym research |

Plan pracy dyplomowej jest logiczny i realistyczny po ograniczeniu zakresu. Nie ma dowodów na konieczność Red Dashboard, ML ani Active Verification przed eksperymentami. Największą wartość dadzą wiarygodny zegar, kontrola false positives, powtarzalne dane i uczciwy opis ograniczeń.
