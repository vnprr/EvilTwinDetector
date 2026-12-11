# Audyt WiGuard / Evil Twin Detector — 4 listopada 2026

> **Aktualizacja (runda 2, ten sam dzień):** ponowny audyt gałęzi `refactor` (ten sam commit `4cdcbb8`) z polemiką wobec raportów 01–06 jest w [07](07-ponowny-audyt-refactor.md), dowody w [08](08-dowody-ponownego-audytu.md), skrypty w [`repro-r2/`](repro-r2/). Doszło **56 nowych ustaleń (N01–N56)**, w tym **3 nowe P0**: burza deauth zamienia szum legalnego AP w `evil_twin` (N01); po odłączeniu karty od USB sensor przestaje widzieć, a raportuje, że działa (N03; 210 odłączeń w 11 h); ewaluator liczy werdykty w innej semantyce niż sensor i nie ocenia alarmów na innych AP (N06/N42). Własne tezy: 1 obniżona (W15 → P2), 1 wycofana (01 §2 „WAL nie jest potrzebny” — N19), 1 skorygowana naprawa (W01: potrzebny też minimalny licznik ramek). Szacunek rośnie do **ok. 16–21 dni**. Werdykt GO/NO-GO poniżej pozostaje w mocy. Zmiana nazwy gałęzi na `origin/refactor`: **BLOCKED** (brak poświadczeń GitHub; polecenia w [07 §0](07-ponowny-audyt-refactor.md#0-zmiana-nazwy-gałęzi--blocked-poświadczenia)).

**Werdykt:** architektura jest dobra i **nie wymaga przepisywania**; implementacja ma jednak **siedem błędów P0, które fałszują wyniki badań** lub mogą zostawić kartę w złym stanie. W obecnym stanie: **GO** dla pasywnych prób i demonstracji, **NO-GO** dla pomiaru skuteczności (TTD, FPR, ablacja) do pracy. Szacowany koszt doprowadzenia do stanu badawczego: **12–16 dni pracy** według planu w [05](05-plan-zmian-i-migracji.md).

**Badany kod:** `origin/claude/thesis-review-implementation-td8t12` (docelowo `origin/refactor`) @ `4cdcbb8` — najnowsza linia rozwojowa. Lokalny `main` jest rozbieżny (2 commity + niezacommitowany WIP z czerwca) i **nie został zmieniony**. Nie modyfikowano kodu aplikacji, nie wykonywano merge ani operacji destrukcyjnych Git, nie nadawano ramek radiowych.

## Dokumenty

| # | Dokument | Zawartość |
|---|---|---|
| 01 | [Audyt kodu i testów](01-audyt-kodu-i-testow.md) | Bramki, co działa, ustalenia W01–W33 z plikami/liniami, brakujące testy, BLOCKED |
| 02 | [Audyt architektury i zależności](02-audyt-architektury-i-zaleznosci.md) | Ocena każdego modułu (zachować/usunąć/uprościć), alternatywy bibliotek, realna redukcja, rozbieżność gałęzi |
| 03 | [Porównanie z audytem 2026-11-03](03-porownanie-z-audytem-2026-11-03.md) | F01–F26 i rekomendacje: POTWIERDZONE / CZĘŚCIOWO TRAFNE / ODRZUCONE / NIEZWERYFIKOWANE; czego poprzedni audyt nie wykrył |
| 04 | [Architektura docelowa](04-architektura-docelowa.md) | Przepływ, kontrakty czasu i zegara, korelacja po rodzinach cech, ewaluacja prób, obrona decyzji |
| 05 | [Plan zmian i migracji](05-plan-zmian-i-migracji.md) | P0/P1/P2 z kryteriami akceptacji, plan migracji krok po kroku, minimalny program badań |
| 06 | [Dowody i reprodukcja](06-dowody-i-reprodukcja.md) | Polecenia, wyniki (zanonimizowane), pełne skrypty |
| 07 | [Ponowny audyt i polemika](07-ponowny-audyt-refactor.md) | Weryfikacja W01–W33 (podtrzymane / skorygowane / wycofane), nowe N01–N56, uzupełnienia do 04 i 05 |
| 08 | [Dowody rundy 2](08-dowody-ponownego-audytu.md) | Ustalenie → skrypt → dosłowny wynik; skrypty w [`repro-r2/`](repro-r2/) |

## Najważniejsze ustalenia

| ID | Problem | Dowód |
|---|---|---|
| **W01** | Szybkość deauth liczona względem czasu zegarowego, a sensor słucha kanału ~2% czasu → **domyślna konfiguracja nie wykrywa burzy deauth ani klasycznego Evil Twin** | symulacja z repo: 3 000 ramek → 75 usłyszanych, brak eskalacji |
| **W02** | Probe response mają osobny licznik sekwencji → **legalny AP dostaje trwały alert `info`** | prawdziwy router: 7 i 9 „skoków” w 150 s, 100% przy przejściu beacon→probe response |
| **W03** | Zmiana fingerprintu IE liczona dwa razy (identity + environment) → aktualizacja firmware = **`evil_twin` 0,88** | reprodukcja |
| **W04** | Kanał A→B→A uznany za dwa radia → `suspicious` 0,7 | reprodukcja |
| **W05** | Porównanie z większością miesza pasma → **sieć dwupasmowa daje `suspicious` 0,6** | prawdziwy router: 250 TU (2,4 GHz) vs 100 TU (5 GHz) |
| **W06** | Zegar hosta zamiast sprzętowego TSFT: szum 40–110 µs zamiast 4–5 µs; **23–25% krótkich okien przekracza próg 5 ppm** | prawdziwe ramki; metoda korekty do NTP w [04 §3](04-architektura-docelowa.md#3-zegar-tsft--korekta-do-zegara-hosta) |
| **W11/W12** | `SIGTERM` i błąd wejścia w monitor zostawiają kartę w monitor / `down` | sprawdzone na Alfie / mock |
| **W18** | SSID z eteru interpretowany jako znaczniki Rich → **zdalnie wywoływalna awaria `wiguard analyze/scan`** | beacon z SSID `[/]…` |
| **W20** | Karta niestabilna na USB: 171 inicjalizacji w 9,7 h; w rundzie 2: **210 odłączeń w 11 h**, mediana odstępu 11 s, także bez przechwytywania | `dmesg` / `journalctl -k` |
| W10 | Brak reguły „obniżenie zabezpieczeń” — najtańszego sygnału dla typowego Evil Twin (otwarty klon) | luka projektowa |

**Zweryfikowane pozytywnie:** jeden potok dla wszystkich trybów; odporny parser IE; API naprawdę tylko do odczytu; SQLite bez blokad przy krótkich zapytaniach (0 błędów, p99 81 ms — ale czytelnik trzymający bazę > 5 s zabija sensor, N19); kontrakt OpenAPI→TS w CI; dashboard renderuje się w Chrome; Alfa dostarcza RSSI, kanał, TSF i TSFT w 100% ramek, hopping po 38 kanałach (w tym DFS) bez błędów; brak fałszywego duplikatu BSSID na 2 900 prawdziwych beaconach; `wlo1` nienaruszony.

**Poprzedni audyt (2026-11-03):** rzetelny — wszystkie diagnozy F01–F26 odtworzone; 8 z nich wymaga korekty priorytetu lub kierunku naprawy; pominął W01, W02, W05, W06 (TSFT) i kilka mniejszych. Szczegóły: [03](03-porownanie-z-audytem-2026-11-03.md).

## Ograniczenia i BLOCKED

- **BLOCKED:** scenariusze ataków na prawdziwym RF (zgodnie z poleceniem nie nadawano); drugi chipset i inny AP (brak sprzętu); sesje >150 s, w tym przepełnienie licznika TSFT (W33) i wpływ korekt NTP.
- Pomiary RF pochodzą z jednego środowiska (7 BSSID, jeden router) — dowodzą istnienia zjawisk, nie ich częstości.
- `pip-audit` dla zależności Python nie był uruchamiany.
- **Do decyzji autora:** repozytorium opisuje **pracę inżynierską**, polecenie audytu — **licencjacką**; sposób zachowania lokalnego WIP ([05, krok 0](05-plan-zmian-i-migracji.md#3-plan-migracji)).

## Konwencje

Odwołania `src/…:linia` dotyczą `4cdcbb8` ([kod](https://github.com/vnprr/EvilTwinDetector/tree/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0)). Identyfikatory **W** — ten audyt; **F** — audyt 2026-11-03. Statusy: POTWIERDZONE-RF (prawdziwe ramki), POTWIERDZONE (reprodukcja), POTWIERDZONE-KOD (z kodu), RYZYKO, NIEZWERYFIKOWANE, BLOCKED. BSSID/SSID prawdziwych sieci są pseudonimizowane.
