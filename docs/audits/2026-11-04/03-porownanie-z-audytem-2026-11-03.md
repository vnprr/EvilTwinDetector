# 03 — Konfrontacja z poprzednim audytem (2026-11-03)

**Porównywany raport:** `docs/audits/2026-11-03/` (lokalny, nieśledzony w Git), ten sam SHA `4cdcbb8`. Raport przeczytałem **po** zakończeniu własnej analizy ([01](01-audyt-kodu-i-testow.md)). Każdą diagnozę, której sam wcześniej nie sprawdziłem, odtworzyłem niezależnym skryptem ([06 §6](06-dowody-i-reprodukcja.md#6-weryfikacja-ustaleń-poprzedniego-audytu)).

**Oznaczenia:** **POTWIERDZONE** — niezależnie odtworzone lub wynikające jednoznacznie z kodu, zgadzam się z diagnozą i priorytetem; **CZĘŚCIOWO TRAFNE** — diagnoza prawdziwa, ale priorytet, zakres lub kierunek naprawy wymaga korekty; **ODRZUCONE** — teza się nie potwierdza; **NIEZWERYFIKOWANE** — nie sprawdzałem (powód podany).

## 1. Ocena ogólna

Poprzedni raport jest **rzetelny i w większości trafny**: diagnozy logiczne F01–F26 odtworzyłem w całości, rekomendacja „nie przepisywać, poprawić kontrakty, usunąć WebSocket” zgadza się z moją. Główne słabości: (1) **pominął trzy problemy, które najmocniej wpływają na wyniki pracy** — szybkość deauth przy hoppingu (W01), fałszywe skoki sekwencji z probe response (W02) i mieszanie pasm w detektorze środowiskowym (W05); (2) nie zauważył, że **jego własne dane z kanału 36 dowodzą szumu estymacji zegara** (W06); (3) kilka priorytetów P0 dotyczy obserwowalności, a nie poprawności pomiaru.

## 2. Punkt po punkcie: F01–F26

| ID | Teza poprzedniego audytu | Status | Moja weryfikacja i komentarz |
|---|---|---|---|
| F01 | Fingerprint IE liczony podwójnie (identity + environment) → `evil_twin` 0,88 | **POTWIERDZONE** | Odtworzone (W03). Kierunek „grupować po rodzinie przyczyny” — ten sam co mój. |
| F02 | Kanały A→B→A = konflikt kanałów | **CZĘŚCIOWO TRAFNE** | Diagnoza potwierdzona (W04, `suspicious` 0,7). Kierunek naprawy wymaga korekty: rekomendacja oparcia się na kanale *odbioru* zamiast deklarowanego jest ryzykowna — na 2,4 GHz beacon z kanału 6 słychać na 5 i 7, więc kanał odbioru tworzyłby nowe fałszywe konflikty. Właściwa naprawa: zostać przy kanale deklarowanym i wymagać przeplatania/równoczesności. |
| F03 | Profil trzyma historię całego procesu | **POTWIERDZONE** | Odtworzone innym scenariuszem (W07: 400 ramek bliźniaka bez alertu). |
| F04 | Skok sekwencji podtrzymywany przez cały proces | **CZĘŚCIOWO TRAFNE** | Mechanizm potwierdzony, ale raport opisuje go jako problem *restartu AP*. Na prawdziwym routerze **wszystkie** skoki (7 i 9 w 150 s) pochodziły z przeplotu beacon/probe response (W02). To najczęstsze źródło, nie rzadki restart — priorytet powinien być P0, a naprawa obejmuje filtrowanie typów ramek, nie tylko okno. |
| F05 | Nieobecni peerzy tworzą większość | **POTWIERDZONE** | 1 świeży legalny AP vs 2 niesłyszane od godziny → `suspicious` 0,6. |
| F06 | Brak sprzątania przy błędzie wejścia w monitor | **POTWIERDZONE** | Mock: interfejs zostaje `down` (W12). Dodatkowo **SIGTERM** zostawia kartę w monitor — sprawdzone na Alfie (W11), czego raport nie obejmował. |
| F07 | Ochrona sprawdza nazwy, nie PHY | **CZĘŚCIOWO TRAFNE** | Kod potwierdza (W13). Priorytet P0 → **P1**: na tym hoście PHY są różne, a po zakończeniu działa kontrola połączenia `wlo1`; ryzyko dotyczy błędnej konfiguracji. Poprawka jest tania — warto ją zrobić wcześnie, ale nie blokuje badań. |
| F08 | Heartbeat zależy od napływu ramek | **CZĘŚCIOWO TRAFNE** | Kod potwierdza (W15). P0 → **P1**: przy domyślnym `dwell=0,5 s` opóźnienie jest pomijalne; problem dotyczy długich dwell z instrukcji labowych. |
| F09 | Po nieudanym starcie API pokazuje `online` | **CZĘŚCIOWO TRAFNE** | Odtworzone na żywo (W14). P0 → **P1**: błąd obserwowalności, nie pomiaru. |
| F10 | Replay nie odtwarza harmonogramu sensora | **CZĘŚCIOWO TRAFNE** | Odtworzone (`[20, 20]`). Wpływ na TTD przeszacowany: przy realnym ruchu pakiety przychodzą co milisekundy, więc opóźnienie ticku jest pomijalne wobec kroku 5 s. **Ważniejszym brakiem dla TTD jest brak zapisu przedziałów nasłuchu** (W16) i niespójność szybkości deauth (W01), których raport nie wskazał. P0 → P1. |
| F11 | Szczyt klasyfikacji z bieżącymi dowodami | **POTWIERDZONE** | Odtworzone (W21): `evil_twin` 0,865 z samymi dowodami identity. |
| F12 | Deduplikacja po module+BSSID | **POTWIERDZONE** | 6 wierszy po 3 identycznych zapisach. |
| F13 | Brak limitów stanu | **POTWIERDZONE** | Dodatkowo zmierzyłem ≈95 kB/AP i czas `evaluate()` 237 ms dla 500 AP (W17). |
| F14 | Kanał deklarowany nadpisuje kanał odbioru | **CZĘŚCIOWO TRAFNE** | Mechanizm potwierdzony (odbiór ch6, DS=11 → 11). Ale preferowanie kanału deklarowanego jest **celowe i poprawne** dla detektora konfliktów (sąsiednie kanały 2,4 GHz). Przechowywać oba — tak; zmieniać źródło dla konfliktu — nie. Rozbieżność deklarowany≠odebrany ma sens jako osobny sygnał tylko na 5 GHz lub przy różnicy >4 kanałów na 2,4 GHz. |
| F15 | Brak jakości estymacji skew | **POTWIERDZONE, rozszerzone** | Odtworzone (−230 ppm z jednego spóźnionego znacznika przy R²=0,9999992). Raport nie zaproponował **TSFT**; ja zmierzyłem 8–30× mniejszy szum i sposób zachowania odniesienia NTP (W06). Ponadto tabela w jego dokumencie 09 (dwa BSSID na kanale 36: **−15,3 vs −7,98 ppm**) to najprawdopodobniej te same dwa BSSID jednego routera, które w moim 150-sekundowym nagraniu mają identyczny skew (−6,379/−6,394; TSFT −7,831/−7,832). Ten sam oscylator dał w jego krótkim pomiarze różnicę **7,3 ppm > próg 5 ppm** — to bezpośredni dowód szumu, a nie tylko „dostępności danych”, jak zinterpretowano. |
| F16 | Luki walidacji config/CLI | **POTWIERDZONE** | YAML `false` przyjęty jako domyślne. |
| F17 | Błędy SQLite → HTTP 500 | **POTWIERDZONE** | Plik nie-SQLite → 500. |
| F18 | WebSocket przyjmuje obcy Origin | **POTWIERDZONE** | Odtworzone; potwierdzone także zawieszenie zamykania API przy bezczynnym kliencie WS. |
| F19 | Formuły w CSV | **POTWIERDZONE** | `=HYPERLINK(...)` w eksporcie. |
| F20 | Redundantny transport i braki UI | **POTWIERDZONE** | Kod potwierdza. Część oznaczona jako BLOCKED (przeglądarka) — **odblokowana**: headless Chrome renderuje 5 widoków poprawnie; znalazłem poziome przewijanie na 390 px i mylącą etykietę ofiary (W09, W30). |
| F21 | Config API ≠ config sensora | **POTWIERDZONE** (z kodu) | Nie uruchamiałem osobnych konfiguracji; wynika wprost z `api/routes.py:71-73` i `runtime/sensor.py:71-84`. |
| F22 | Pusty enrollment kasuje profile | **POTWIERDZONE** | `--ssid Literówka` → plik z 0 profilami. |
| F23 | Blokady SQLite przy `journal_mode=delete` | **CZĘŚCIOWO TRAFNE** | Mechanizm istnieje, ale próba B09 użyła sztucznego timeoutu writera 50 ms. Przy domyślnym 5 s mój test (4 czytelników, 252 zapisy z 200 AP) dał **0 błędów**, p99 81 ms. WAL niepotrzebny przy tej skali; raport słusznie zalecał najpierw pomiar. |
| F24 | Wersja Node i audyt npm | **POTWIERDZONE** | README „Node 20+”, lock wymaga ≥22.22; 3 moderate tylko w zależnościach dev. |
| F25 | Brak ewaluatora prób/TTD/FP-h | **POTWIERDZONE** | Zgadzam się (W32); dodaję, że syntetyczne scenariusze są cyrkularne (ten sam model co detektor, jeden kanał, idealny zegar). |
| F26 | `data/evaluations/` nie jest ignorowane | **POTWIERDZONE** | Uwaga łagodząca: `*.pcap` jest ignorowany globalnie, więc surowe nagrania są chronione; ryzyko dotyczy baz i raportów JSON. |

## 3. Ustalenia sprzętowe i środowiskowe

| Teza | Status | Komentarz |
|---|---|---|
| H01 — błąd probe `rtw88_8812au` (-22), brak interfejsu | **NIEZWERYFIKOWANE** (nieaktualne) | Obecnie działa DKMS `rtw_8812au`; nie odtwarzałem stanu sprzed zmiany sterownika. W `dmesg` od startu systemu jest jednak 6× „failed to download firmware”, więc problem inicjalizacji **występuje sporadycznie nadal**. |
| H02 — reconnect USB przy przerwaniu | **POTWIERDZONE i rozszerzone** | 171 enumeracji w 9,7 h, rozłączenia także bez żadnego przechwytywania (W20). To ryzyko dla długich sesji pomiarowych. |
| Brak znanych podatności w zależnościach Python | **NIEZWERYFIKOWANE** | Nie uruchamiałem `pip-audit`. |
| Chrome/Browser BLOCKED | **ODRZUCONE** (jako blokada) | Na tym hoście jest `google-chrome`; test headless wykonany ([06 §9](06-dowody-i-reprodukcja.md#9-dashboard-w-przeglądarce)). |

## 4. Rekomendacje architektoniczne poprzedniego audytu

| Rekomendacja | Status | Komentarz |
|---|---|---|
| Nie przepisywać, zachować rdzeń | **POTWIERDZONE** | Identyczny wniosek. |
| Usunąć WebSocket, zostawić polling | **POTWIERDZONE** | Dodaję: zmiana `uvicorn[standard]` → `uvicorn` usuwa 5 pakietów. |
| Wspólne `advance(now)` dla live/replay | **CZĘŚCIOWO TRAFNE** | Słuszne, ale niewystarczające: kontrakt czasu musi obejmować **przedziały nasłuchu** (W01/W16). Bez nich replay nagrania z hoppingu nie odtworzy ani szybkości burz, ani ciszy. |
| Ograniczone okna, TTL, aktywni peerzy | **POTWIERDZONE** | — |
| Bieżący werdykt + spójny szczyt | **POTWIERDZONE** | — |
| Snapshot konfiguracji runu | **POTWIERDZONE** | Dodaję: wersja kernela/sterownika, zdarzenia USB z `dmesg`, dryf zegara hosta wobec TSFT. |
| Red jako protokół + log, panel opcjonalny | **POTWIERDZONE** | Konkretyzuję jako `wiguard trial start/stop` z osobnym plikiem ground truth ([04 §6](04-architektura-docelowa.md#6-ewaluacja-red-jako-dziennik-prób-nie-panel)). |
| Nie dodawać NumPy/sklearn/ORM | **POTWIERDZONE** | — |
| Kolejność: radio → czas/health → F01/F02 → cechy | **CZĘŚCIOWO TRAFNE** | Radio już działa. Moja kolejność: bezpieczeństwo radia → **trafność pomiaru (W01, W02, W03, W04, W05)** → czas/health. Obserwowalność (F08/F09) nie powinna wyprzedzać błędów, które fałszują wyniki. |
| Werdykt „NO-GO dla oceny detection/FPR/TTD” | **POTWIERDZONE** | Dodatkowe blokery: W01, W02, W05. |

## 5. Czego poprzedni audyt nie wykrył

| Moje ID | Problem | Dlaczego istotne |
|---|---|---|
| **W01** | Szybkość deauth liczona względem czasu zegarowego, nie nasłuchu | Domyślna konfiguracja nie wykrywa głównego scenariusza pracy. Raport przytoczył wynik symulacji (01, tabela: „brak wykrytej burzy deauth”), ale **nie zdiagnozował przyczyny i nie nadał priorytetu**. |
| **W02** | Probe response → fałszywe skoki sekwencji | Zmierzone na prawdziwym AP; trwały szum identity. |
| **W05** | Mieszanie pasm w environment | Zmierzone na prawdziwym AP (250 vs 100 TU); FP dla wdrożeń dwupasmowych. |
| **W06** | TSFT zamiast zegara hosta | 8–30× mniejszy szum; możliwe zachowanie odniesienia NTP. |
| W08 | Enrollment ufa sąsiadom | `suspicious` na nowe BSSID cudzych sieci. |
| W09 | Ofiara oznaczona „Suspicious” | Semantyka metryk i UI. |
| W10 | Brak reguły obniżenia zabezpieczeń | Najtańszy, najmocniejszy sygnał dla typowego Evil Twin. |
| W11 | SIGTERM zostawia kartę w monitor | Sprawdzone na Alfie. |
| W16 | Brak zapisu harmonogramu przeskoków | Bez tego replay nie jest powtarzalnym eksperymentem. |
| W18 | Wstrzyknięcie znaczników Rich przez SSID | Zdalnie wywoływalna awaria CLI (raport wspominał tylko niesprawdzone „znaki kontrolne”). |
| W19 | Parsowanie ramek atakującego jako root | Najmniejsze uprawnienia. |
| W27 | Niestabilny test CLI | Zaobserwowany FAIL. |
| W28 | Nieużywane cechy (jitter, missed) | Martwy kod. |
| W33 | Szerokość licznika TSFT | Warunek użycia TSFT w długich sesjach. |
| — | Typ pracy: inżynierska (repo) vs licencjacka (polecenie) | Do potwierdzenia. |

## 6. Rozstrzygnięcia rozbieżności

1. **Priorytety P0.** Wybieram kryterium „czy fałszuje wynik badania lub może uszkodzić stan radia hosta”. Stąd W01/W02/W03/W04/W05 oraz W11/W12 są P0, a F07/F08/F09/F10 — P1. Alternatywa poprzedniego audytu (obserwowalność jako P0) jest uzasadniona dla systemu produkcyjnego, ale dla pracy dyplomowej wiarygodność wyniku jest ważniejsza.
2. **Kanał konfliktu (F02/F14).** Testowałem tezę, że kanał odbioru byłby lepszy: na 2,4 GHz kanały się nakładają, więc nie. Zostaje kanał deklarowany + wymóg przeplatania (trzecia opcja względem „min/max” obecnego kodu i „kanału odbioru” poprzedniego audytu).
3. **Zegar (F15).** Poprzedni audyt: bramka jakości dla OLS. Ja: bramka jakości **i** zmiana osi czasu na TSFT z korektą do zegara hosta. Wybieram połączenie, bo bramka bez zmiany źródła odrzuci większość krótkich okien (25% przekroczeń przy 50 próbkach), a samo TSFT bez bramki nadal nie chroni przed krótkimi oknami po resecie.
4. **Kolejność prac nad czasem (F08/F10 vs W01/W16).** Wspólne `advance(t)` i przedziały nasłuchu to jedna zmiana w tym samym miejscu (`capture/engine.py` + `runtime/replay.py`); proponuję je wykonać razem.
