# Uporządkowana lista zmian

> **Aktualizacja:** punkt2 został częściowo odblokowany — karta odbiera na nowym zastanym DKMS. H02/reconnect i ponowny błąd firmware wymagają kontroli stabilności; [09](09-live-hardware-followup.md). Nie wykonano implementacji pozostałych punktów.

To **propozycja kolejnych prac**, nie wdrożenie ani zgoda na zmianę kodu w tym audycie. P0 oznacza warunek wiarygodnych badań lub bezpiecznej obsługi radia; nie oznacza automatycznie krytycznej podatności zdalnej. Koszty to orientacyjne osobodni skupionej pracy jednej osoby, z celowanymi regresjami; nie obietnica terminu. Eksperymenty RF wymagają działającego i autoryzowanego stanowiska.

| Kolejność / priorytet | Zakres i uzasadnienie | Oczekiwana korzyść | Koszt | Kryterium akceptacji / zależności |
|---|---|---|---:|---|
| **1 / P0 — baza wersji** | Zachować LOCAL, utrwalić SHA i świadomie wybrać kod `4cdcbb8`; osobno porównać dwa lokalne commity i WIP | Koniec wdrażania poprawek na nieaktualnej architekturze | 0.5–1 d | Odtwarzalny czysty checkout wybranej wersji, lista świadomie przenoszonych dokumentów/zmian, bez utraty WIP; integracji nie wykonano w audycie |
| **2 / P0 — H01 radio** | Zdiagnozować błąd walidacji firmware na kernelu 7.2.6; porównać historyczną działającą parę kernel/firmware, bez losowych instalacji DKMS | Odblokowanie realnych pomiarów | 0.5–2 d + możliwe zależności systemowe | Alfa ma własny PHY/interfejs, potwierdzone monitor/RadioTap/TSF, chroniony link pozostaje; zapisać wersje i wyniki. Dokładny koszt naprawy **BLOCKED** bez ustalenia przyczyny |
| **3 / P0 — F06/F07 safety capture** | Cleanup obejmuje wejście/settle, raport restore, identyfikacja różnych PHY, jawny unknown connection state | Brak pozostawionego częściowego trybu i przypadkowej ingerencji w radio hosta | 1–2 d | Mocks awarii każdego kroku, wspólny PHY odrzucony; po H01 pasywny start/stop i błędy na adapterze labowym |
| **4 / P0 — F08/F09/F10 czas i health** | Krótki tick niezależny od pakietów, jawne stany procesu, wspólna deterministyczna sekwencja ticków replay/live | Wiarygodne stale/resolve i przyszły TTD | 2–4 d | B03/B04/A07/A08 przechodzą; brak danych nie zatrzymuje heartbeat; błąd startu nigdy nie daje running; EOF i nieistotne pakiety mają określony kontrakt |
| **5 / P0 — F01/F02 trafność dowodów** | Rozdzielić wspólną przyczynę IE, zastąpić naiwne min/max overlap kanałów | Mniej fałszywych Evil Twin i duplikatów | 1.5–3 d | B02 legalny update nie dostaje niezależnego podbicia; A→B→A nie jest duplikatem; dwa nadajniki z odrębnymi cechami nadal wykrywane |
| **6 / P1 — F03/F04/F05/F14/F15 cechy** | Ograniczone okna, timestamps dowodów, aktywni peerzy, osobne observed/advertised channel, quality gate skew | Reakcja na podmianę, wygaszanie starych sygnałów, uczciwa dostępność cech | 2–4 d + kalibracja RF | A01/A02/A04/A10, jitter i clock reset/gap; min_samples oraz długość obserwacji jawne; żaden test nie wymaga z góry unikalnego skew |
| **7 / P1 — F11/F12 incydenty** | Jeden kontrakt bieżący/peak; klucz detektora/epizodu, nie samo module+BSSID | Dowody spójne z werdyktem i mniejszy event log | 1–2 d | A05/A13; eskalacja, osłabienie, brak evidence, ponowne pojawienie po ciszy i restart procesu |
| **8 / P1 — F13/F26 limity i dane** | TTL/kardynalność stanu, retencja historii, prywatny katalog runów w gitignore | Bounded runtime i mniejsze ryzyko publikacji danych RF | 1–2 d | Wiele jednorazowych AP znika z aktywnego stanu; historia zachowana wg polityki; metryki nie rosną globalnie bez limitu; prywatne pliki ignorowane |
| **9 / P1 — F18/F20 uprościć transport** | Usunąć WS i custom fallback na rzecz TanStack polling; albo minimalnie walidować Origin, jeśli WS musi zostać | Jeden transport mniej, znika osobna ścieżka recovery i dostęp obcego Origin | 0.5–1.5 d | Test odłączenia/powrotu API, pustej/podmienionej bazy i aktualizacji timeline; jeśli WS zostaje, obcy Origin odrzucony |
| **10 / P1 — F21 provenance runu** | Utrwalić efektywny config/profiles/code SHA i identyfikator sesji | Odtwarzalna kalibracja i rzetelny System view | 0.5–1 d | Sensor uruchomiony z innym config/CLI niż API jest poprawnie opisany; wartości dotyczą konkretnej próby |
| **11 / P1 badawczy — F25 evaluator** | Log ground truth, metryki per próba/FP-h/TTD, identyczne PCAP dla baseline/ablation | Materiał do odpowiedzi na pytania pracy, a nie tylko demo | 2–4 d | Syntetyczne próby z znanymi TP/FP/FN/czasami, poprawne mianowniki i brak label leakage; TTD po naprawie punktu 4 |
| **12 / P2 — F16/F17/F19/F22 granice** | Walidacja cross-config/CLI, błędy DB, CSV, puste enrollment | Czytelne awarie i mniej przypadkowych zmian stanu | 1–2 d łącznie | A14/A15/A16/A11/B08 + odpowiednie testy zgodnych danych; zachować świadome replace profili |
| **13 / P2 — F23 obciążenie** | Zmierzyć flush, lock/response latency i rozmiary danych; ocenić WAL/paginację, dopiero potem optymalizować | Unikanie strat ramek i zatorów bez przedwczesnej infrastruktury | 1–2 d | Lokalny benchmark zapisu/odczytu na docelowym rozmiarze; brak unbounded export w normalnym UI; WAL tylko z testem perms/read-only |
| **14 / P2 — F20/F24 dokumentacja i UI** | Node engines/instrukcje, naprawa dev advisory, błędy/loading/keyboard, numeric evidence | Instalacja i panel nadają się do ręcznej kontroli wyników | 1–2 d | Build/testy/typy, świadoma aktualizacja locka, browser smoke gdy host dostępny, signal.details widoczne przy alercie |
| **15 / badania** | Benign pilot, stabilność cech, clone scenarios, hopping, ablation i drugi chipset | Faktyczne wyniki do pracy | Wiele sesji, orientacyjnie 5–10 d pracy + czas obserwacji i sprzęt | Metodyka zamrożona przed final test, powtórzenia/negatywne kontrole/niepewności, wszystkie dane i wersje powiązane z run ID |
| **16 / P3 opcjonalny** | Minimalny kontroler własnego AP, ewentualnie mały Red panel | Skrócenie powtarzalnych działań operatora | 2–5 d zależnie od konkretnego API urządzenia | Dopiero po ręcznym powtarzalnym scenariuszu; jawny zakres, dry-run, stop/recovery, brak dostępu z Blue |

Punkty częściowo dzielą implementację/testy, więc nie należy mechanicznie sumować widełek jako harmonogramu. Przed rozpoczęciem każdej porcji sprawdzić świeży diff i ograniczyć zmianę do konkretnego kontraktu. Największe niepewności kosztu to systemowe uruchomienie radia i dostępność sprzętu/danych.

## Co usunąć, połączyć, odłożyć

| Decyzja | Zakres |
|---|---|
| Usunąć zbędną ścieżkę | WS + custom fallback, jeżeli nie ma wymagania push poniżej interwału odświeżania |
| Połączyć semantykę | Czas/advance live i replay; reguła aktywności AP; identyfikacja źródła evidence; spójny snapshot alertu |
| Zachować | Małe moduły domenowe, SQL reader/writer, jawny enrollment, standardowe biblioteki, kontrakt OpenAPI |
| Przeprojektować | Min/max konflikt kanałów, lifetime cechy traktowane jako current, podwójne podbijanie IE, peak/current |
| Odłożyć | Rozbudowany Red Dashboard, ML, active verification, containment, rozproszone sensory, plugin framework, ORM/server DB |
| Przenieść świadomie | Wartość lokalnych lab docs i ignorowanie `data/evaluations`, bez automatycznego przenoszenia starszych progów/modeli/store |

## Najbliższy mały krok

Najpierw uzgodnić bazę implementacyjną i odtworzyć interfejs Alfy; równolegle na zamrożonym SHA można dopisać regresje B01/B02/B03/A06, a potem małymi zmianami naprawić safety, czas i niezależność dowodów. W tym audycie żadnej z tych zmian nie wdrożono.
