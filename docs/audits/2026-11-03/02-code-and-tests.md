# Audyt architektury, kodu i testów

Kod: **4cdcbb8**, nie starszy katalog otwarty w IDE. Próby `Axx` i `Bxx` oraz pełne skrypty: [dowody](07-reproduction-and-evidence.md). Priorytety oznaczają kolejność doprowadzenia projektu do badań, nie punktację CVSS.

## Ocena architektury

Obecna architektura jest mała i w większości uzasadniona: jeden parser, jeden profil AP, jeden `DetectionPipeline`, trzy niezależnie ważone moduły (duplicate jest częścią identity), SQLite, FastAPI i panel odczytowy. Nie znaleziono rozbudowanego DI, systemu pluginów, brokera, warstwy usług dla każdej funkcji ani potrzeby mikroserwisów. Najwięcej problemów wynika z **niejednolitego znaczenia czasu, świeżości i tożsamości dowodu**, a nie z liczby katalogów.

Separacja czystych funkcji i I/O jest dobra: `features` i detektory nie zmieniają interfejsów; `capture` zarządza radiem; `pipeline` składa detekcję; `runtime` zapisuje; API dostaje reader. Importy `__init__` są wygodnymi eksportami, nie dodatkowymi runtime usługami. `StateWriter(StateReader)` jest pragmatycznym współdzieleniem odczytu, choć dziedziczenie nie oznacza twardej granicy bezpieczeństwa w Pythonie. Faktyczną ochroną API jest SQLite `mode=ro`, potwierdzone próbą zapisu w testach.

## F01 — dwa moduły liczą ten sam fingerprint jako niezależny dowód

**CONFIRMED, P0 przed oceną skuteczności.** `detection/identity.py:76` i `detection/environment.py:104` emitują HIGH na podstawie tej samej zmiany fingerprintu. `correlation.py:125` deduplikuje po module, nie po pochodzeniu cechy, więc I=0.70 i E=0.60 dają `1−0.3×0.4=0.88`, `evil_twin`. Wyjaśnienie z `correlation.py:177` mówi o niezależnych sygnałach.

**Reprodukcja:** B02: wszystkie trzy legalne AP tego samego SSID są enrolled. Tylko jeden dostaje nowy fingerprint (model aktualizacji firmware). Wynik dla niego: `ie_fingerprint_changed` + `same_ssid_ie_fingerprint_outlier`, `evil_twin`, 0.88. Nie ma drugiego nadajnika ani deauth. A12 dało to samo, lecz B02 dodatkowo usunęło możliwy kontrargument niepełnej listy zaufanych AP.

**Najprostszy kierunek:** grupować evidence według rodziny przyczyny (np. fingerprint, clock/duplicate, disruption), albo konserwatywnie ograniczyć wspólny wkład identity/environment, gdy dotyczą tylko IE. Zachować wyjaśnienia obu detektorów. Nie dokładać skomplikowanego modelu probabilistycznego. Test regresyjny musi odróżniać wspólną zmianę IE od faktycznie odrębnych dowodów. Zmiana wag bez tego rozróżnienia tylko ukrywa problem. Zgodność noisy-OR z testami arytmetycznymi nie potwierdza założenia niezależności.

## F02 — kanały A→B→A wyglądają jak dwa równoczesne radia

**CONFIRMED, P0 przed badaniami.** `detection/duplicate.py:109` bierze pierwszy i ostatni timestamp na każdym kanale. Przedziały min/max nakładają się także wtedy, gdy jedno radio kolejno zmienia kanał i wraca. Są to przedziały historii obserwacji, nie dowód równoczesnej transmisji.

**Reprodukcja:** A03 i niezależne B01 na ramkach po serializacji Scapy: 20 beaconów kanał 6, 20 kanał 11, 20 znów 6, jeden zegar i ciągła sekwencja. Wynik HIGH `duplicate_bssid_channel_conflict`, deklarowany overlap 1.946 s. Istniejący `test_channel_switch_is_not_a_conflict` sprawdza tylko A→B.

**Naprawa:** oddzielić deklarowany kanał od kanału odbioru (F14), badać lokalne sekwencje przejść/krótkie segmenty i wymagać niezależnego potwierdzenia. Przy jednej karcie hopping nie daje jednoczesnego pomiaru dwóch kanałów: bez mocniejszego dowodu nazwać wynik podejrzeniem konfliktu. Testy A→B, A→B→A, CSA, hopping, dwa nadajniki i brak danych kanału.

## F03 — lifetime fingerprint zamiast bieżącego profilu

**CONFIRMED, P1.** `features/profile.py:78`/`:81`/`:105` trzyma bezterminowe Counter/set dla SSID, fingerprintów, IE/OUI i kanałów. Tylko RSSI, clock i jitter mają ograniczone bufory. Nazwa „rolling statistics” jest przez to niepełna.

**Reprodukcja A01:** 600 beaconów fingerprintu A, potem 301 beaconów B; domyślne okno 300. Wynik nadal A, brak `ie_fingerprint_changed`. W ostatnich 300 beaconach występuje wyłącznie B. Długi baseline w jednym procesie może dowolnie wydłużać wykrycie podmiany. Dawne OUI i SSID także pozostają w profilu.

**Naprawa:** jeden jawnie ograniczony zbiór bieżących obserwacji lub odejmowanie wychodzącej próbki od liczników. Lifetime sumy zachować tylko jako telemetrię. Nie zmieniać przez to automatycznie zaufanych profili. Weryfikować wynik po pełnym wypchnięciu starych próbek i po zmianie SSID.

## F04 — skok sekwencji podtrzymuje dowód przez cały proces

**CONFIRMED, P1.** `features/sequence.py:54` kumuluje `backward_jumps`, a `detection/identity.py:126` porównuje licznik całego procesu z licznikiem enrollmentu. Event dostaje bieżące `ap.last_seen`, nie czas skoku. Filtr wieku w `pipeline.py:164` nie może go wygasić, dopóki legalny AP nadaje.

**A02:** jeden reset, potem 939 normalnych ramek — sygnał nadal obecny, mimo upływu ponad 300 s. Sam sygnał MEDIUM daje zwykle `info`, więc **nie twierdzę, że pojedynczy restart zawsze daje Evil Twin**. Problemem jest trwały szum i wzmacnianie innych dowodów. Potrzebne okno przyrostów i timestamp konkretnego zdarzenia; lifetime count może zostać informacyjnie.

## F05 — nieobecni peerzy decydują o obecnej większości

**CONFIRMED, P1.** `pipeline.py:153` przekazuje wszystkie podsumowania do environment, a filtruje dopiero wynikowe eventy. `detection/environment.py:51` nie zna wieku AP.

**A04:** dwa legalne AP znikają na godzinę; nowy legalny AP nadaje z innym fingerprintem. Dostaje HIGH outlier względem dwóch nieobecnych peerów, ponieważ jego własny `last_seen` jest świeży. Najprostsza naprawa: filtrować peerów według jawnego czasu aktywności **przed** liczeniem większości. Osobno rozstrzygnąć tryb analizy całego pliku i stan w danym momencie.

## F06 — niepełne przywracanie po nieudanym starcie monitor mode

**CONFIRMED, P0.** `capture/engine.py:65` otwiera PCAP, `:66` wykonuje `enter_monitor`, `:67` czeka; `try/finally` zaczyna się dopiero w `:75`. Błąd po wyłączeniu linku lub po zmianie typu pozostawia częściowy stan i omija zamknięcie writer. `capture/adapter.py:42` wykonuje kilka poleceń, więc taka częściowa awaria jest realnym stanem kodu.

**A06:** mock błędu wejścia → wywołania `[preflight, enter]`, brak `restore`. **B05, kontrola negatywna:** błąd już wewnątrz sniff → `[monitor, restore]`. Zakres błędu to inicjalizacja, nie każdy wyjątek.

Najprościej objąć nabywanie zasobów i settle tym samym cleanup, zapamiętać poprzedni stan, osobno raportować błąd przywrócenia. `restore_managed` ignoruje kody powrotu, więc obecne „attempted restore” nie oznacza sukcesu. Dodać test każdego kroku wejścia, Ctrl+C podczas settle i błędu restore; radio pozostaje BLOCKED.

## F07 — ochrona interfejsu sprawdza nazwy, nie fizyczne radio

**CONFIRMED brak zabezpieczenia / RISK skutku RF, P0.** `capture/adapter.py:27` sprawdza istnienie interfejsów i nierówność nazw. Dwie nazwy mogą należeć do tego samego `phy80211`. A17 potwierdza przejście walidacji dla różnych nazw; kod nie odczytuje PHY ani tożsamości USB. Nie wykonano takiej operacji na prawdziwym `wlo1`.

Najprościej porównać ścieżki PHY i zidentyfikować docelowy adapter po urządzeniu; sprawdzić także inne interfejsy korzystające z chronionego PHY. Brak `nmcli` obecnie zwraca `True` w `internal_connected`, mimo braku pomiaru. Jeśli ochrona jest wymagana, stan nieznany powinien być jawny/fail-closed lub sprawdzany innym narzędziem. Ustawienie `require_internal_connected=false` jest świadomą opcją, nie powodem do dodania frameworka uprawnień.

## F08 — heartbeat zależy od napływu ramek i końca hopu

**CONFIRMED, P0 dla pomiarów/stale status.** `runtime/sensor.py:50` wywołuje tick tylko z callbacku pakietu lub hopu. `capture/engine.py:92` blokuje w `sniff` na całe dwell. Na cichym kanale z dwell 600 s stan może nie zostać zapisany przez 600 s, choć flush wynosi 5 s. Ograniczenie dotyczy też wygaszania alertów.

**B04:** model cichego capture trwającego 20 s → tylko końcowy flush w 20 s. Przy domyślnym krótkim dwell opóźnienie jest małe, więc nie jest to dowód, że wszystkie uruchomienia mają problem. Długie dwell są jednak jawnie zalecane w lokalnych playbookach labowych.

Najprościej dzielić nasłuch na krótkie odcinki i wywoływać tick niezależnie od danych, zachowując osobny harmonogram zmiany kanału. Użyć zegara monotonicznego do deadline/heartbeat i wyraźnego czasu zdarzeń do danych. Nie potrzeba do tego async frameworka ani nowego procesu.

## F09 — po awarii startu API chwilowo pokazuje działający sensor

**CONFIRMED, P0.** `runtime/sensor.py:63` robi flush w `finally`, a `:73` zapisuje `mode=live` bez informacji o błędzie/zakończeniu. `api/routes.py:233` wnioskuje o `online` tylko z wieku zapisu.

**A07:** nieudane `enter_monitor`, zero pakietów/hopów → `/api/sensor` odpowiada `online`, „The sensor is running.” przez co najmniej próg stale (domyślnie 15 s). To błąd obserwowalności, nie działający nasłuch. Zapisywać `starting/running/stopped/error`, powód i ostatni udany odbiór; odróżnić heartbeat procesu od capture health.

## F10 — replay nie ma deklarowanej równoważności czasu

**CONFIRMED, P0 przed TTD.** `runtime/replay.py:38` najpierw przetwarza nowy pakiet, potem zapisuje w jego czasie, przesuwając `next_flush=now+step`. Nie wykonuje brakujących ticków. `pipeline.py:129` przesuwa `last_timestamp` tylko dla rozpoznanych ramek.

Dowody:

- **B03:** beacony t=0 i t=20, step 5 → flush `[20,20]`, zamiast 5/10/15/20. Brak rozdzielenia ostatniego flush tworzy też podwójną aktualizację przy EOF.
- **A08:** atak, następnie zwykły pakiet danych 1000 s później → koniec replay pozostaje na końcu ataku, dwa alerty wciąż otwarte. PCAP ma inny czas końca.
- `analyze_pcap` ocenia tylko raz na końcu, bez okna; działa jako agregat całego pliku, nie pełna symulacja runtime. Wspólny potok oznacza wspólną logikę cech, nie identyczny harmonogram.

Najprościej wspólna funkcja `advance(now)` dla live i replay: rozdzielić czas każdego pakietu od czasu ostatniej istotnej obserwacji, wykonać zaległe ticki **przed** wprowadzeniem przyszłej ramki, ustalić zachowanie ciszy/EOF i pakietów poza kolejnością. Przy EOF nie wymyślać dodatkowego czasu ciszy bez podanego końca próby.

`alert.first_seen` to pierwsza klasyfikacja (często `suspicious`), a nie czas późniejszego osiągnięcia `evil_twin`. TTD trzeba definiować dla konkretnego progu i odczytywać z właściwego otwarcia/eskalacji względem niezależnego startu ataku.

## Pozostałe ustalenia

| ID / status | Dowód i konsekwencja | Najprostsza zmiana i regresja |
|---|---|---|
| **F11 CONFIRMED, P1 — peak/current alert** | `runtime/writer.py:219`: max score i najwyższy werdykt/union modules zostają, ale evidence i explanation są zastępowane bieżącymi. A05: `evil_twin/0.865`, moduły identity+deauth, lecz wyłącznie identity w evidence i „Worth checking.” | Wybrać jeden kontrakt: bieżący werdykt + historyczna eskalacja w timeline, albo osobno bieżące i peak wraz z odpowiadającymi dowodami. Test spadku evidence po eskalacji. Peak sam w sobie może być celowym wymaganiem. |
| **F12 CONFIRMED, P1 — deduplikacja nie rozróżnia detektorów** | `writer.py:141` szuka ostatniego eventu tylko po module+BSSID. Identity trusted-profile i duplicate to ten sam moduł. A13: dwa niezmienne eventy → `[2,2,2]` nowych wpisów w trzech flush, razem 6. | Klucz evidence obejmujący źródłowy detektor/epizod lub agregacja źródeł do jednego eventu modułu. Test dwóch aktywnych źródeł, nie tylko powtórzenia jednego. |
| **F13 CONFIRMED brak limitów / RISK skali, P1** | `APTracker._profiles`, duplicate `_samples`, disruption `_streams`, epizody — bez TTL/limitu BSSID; IE/OUI/source sets też rosną. B07: 1000 jednorazowych AP pozostaje. SQLite ogranicza tylko metryki do 2000/AP (`writer.py:26`), nie inventory, eventy, alerts, timeline. | TTL aktywnego stanu, jawny limit kardynalności i retencja/archiwizacja historii. Nie utożsamiać 2000/AP z limitem całej bazy. Test wielu jednorazowych BSSID i ponownego pojawienia AP. Brak zmierzonego czasu do wyczerpania zasobów. |
| **F14 CONFIRMED, P1 — kanał deklarowany nadpisuje pomiar** | `features/frames.py:108` preferuje DS/HT IE nad RadioTap. A10: odbiór ch6, IE deklaruje ch11 → jeden `channel=11`. Duplicate traktuje to jak fizyczny kanał. | Przechować osobno observed/advertised; konflikt IE to osobny fakt, nie dowód drugiego radia. Uwzględnić odbiór sąsiednich kanałów. Test rozbieżności. |
| **F15 CONFIRMED czułość / RISK RF, P1 — brak jakości skew** | `features/clock.py:46`, `identity.py:88`: OLS i min_samples, brak minimalnego czasu obserwacji/niepewności/quality gate. B06: jeden opóźniony timestamp o 10 ms, prawdziwy skew 0 → −160.58 ppm, przy R²=0.9999995. Sam wysoki R² nie wystarcza. | Test rzeczywistych opóźnień i korekt czasu, czas trwania okna, residual/uncertainty, jawna niedostępność cechy. Nie twierdzić, że dwa urządzenia nigdy nie mają podobnego skew. Nie wymieniać OLS na ML bez danych. |
| **F16 CONFIRMED, P2 — luki config/CLI** | `config.py:211`: YAML `false`, `0` lub `[]` staje się `{}`; A14 potwierdza `false`. Brak walidacji między `features.window_size` i duplicate.min_samples; A15 akceptuje 50/100 i wyłącza możliwość dopasowania zegarów. `replay --step`, `--duration`, `enroll --min-frames` bez dodatnich granic; `min_frames or default` ukrywa zero. | Rozróżnić `None` od falsey, walidować spójność okien i dodatnie opcje. Test złego typu korzenia, niemożliwych konfiguracji i błędów parsowania kanałów. Pydantic już wystarcza. |
| **F17 CONFIRMED, P2 — SQLite błędy nie są normalizowane** | Handler w `api/app.py:35` obsługuje StoreError, nie `sqlite3.DatabaseError/OperationalError`. A16: plik nienależący do SQLite → HTTP 500, zamiast obiecanego czytelnego błędu dostępności. `StateReader.open` nie domyka połączenia po wyjątku `_check_version`. | Zawęzić i opakować błędy I/O/schematu/lock w StoreError, zapewnić close na failure; nie maskować błędów programisty. Test corrupt DB, brak permissions i lock. |
| **F18 CONFIRMED server / RISK browser, P1 — obcy Origin na WS** | `api/routes.py:170` robi accept bez walidacji Origin/auth. Rzeczywisty klient WS z `Origin: https://untrusted.example` otrzymał 6 wpisów. HTTP CORS nie chroni tej trasy. | Usunąć WS w wariancie polling albo walidować Origin i zamykać odrzucone sesje. Test obcy/dozwolony Origin. Nie deklaruję potwierdzonego browser exploit: browser smoke BLOCKED, dodatkowe zabezpieczenia konkretnej przeglądarki niebadane. |
| **F19 CONFIRMED output / RISK konsumenta, P2 — CSV formula** | `api/routes.py:272` oddaje SSID bez osłony. A11: komórka `=1+1` trafia bez zmian do CSV. `csv.writer` cytuje składnię CSV, nie neutralizuje formuł arkusza. | Zdefiniować bezpieczny eksport dla arkuszy dla `= + - @`/kontrolnych znaków, zachować surowy JSON. Test wartości wejściowych. Nie otwierano pliku w Excelu i nie wykonano formuły. |
| **F20 CONFIRMED source / BLOCKED UX, P2 — redundantny live i braki stanów UI** | `dashboard/src/api/live.ts:34` tworzy socket raz; onclose przełącza polling, nie reconnect. Błędy polling są ignorowane; cursor nie resetuje się po podmianie bazy. `AccessPointView` ignoruje metrics.error, System nie pokazuje błędów config/profiles, Overview `:33` ma klikalny `tr` bez linku/klawiatury. | Jeden TanStack polling, jawne loading/error/stale; link do AP w tabeli; test offline, recovery, pustej/podmienionej bazy, klawiatury. Obecny fallback REST jest realny — brak reconnect nie oznacza całkowitego zaniku danych. |
| **F21 CONFIRMED, P1 — config API nie jest configiem sensora** | `api/routes.py:72` zwraca config procesu API, sensor zapisuje tylko config_source + kilka pól (`sensor.py:73`). UI System `:85` nazywa je wartościami używanymi przez detektory. Inny plik, CWD lub override sensora daje rozbieżność, bez testu zgodności. | Przy starcie runu zapisać efektywny config/hash i profile hash obok SHA/version; API pokazywać konfigurację konkretnego runu. Bieżący plik API podpisać jako konfigurację API. |
| **F22 CONFIRMED behavior / RISK utraty profili, P2** | `cli/commands.py:191`/`:195`: enrollment zapisuje wyłącznie aktualnie odfiltrowaną listę, nawet pustą. B08: zapis istniejących profili i następnie pustej listy usuwa wszystkie profile z pliku. Atomowe replace nie chroni sensu danych. | Jawny kontrakt replace/merge, odrzucić pusty rezultat bez wyraźnej opcji, raportować usuwane profile/backup. Filtrowanie po jednym SSID może celowo oznaczać replace, więc nie narzucać niejawnego merge. |
| **F23 CONFIRMED mechanizm / RISK obciążenia, P2** | SQLite domyślnie `journal_mode=delete`; B09 blokuje commit writera przy trzymanym read transaction. API `/aps`, `/alerts`, CSV pobiera całość; `/stats` liczy historie; WS robi synchroniczne I/O w event loop. Capture parsuje i flushuje synchronicznie. | Najpierw ograniczyć retencję/rozmiar odpowiedzi i zmierzyć opóźnienia. Rozważyć WAL z testem read-only permissions. Nie wdrażać kolejki/ORM na podstawie samego ryzyka. Brak długiego stress RF i potwierdzenia strat ramek. |
| **F24 CONFIRMED, P2 — zależności i instrukcja środowiska** | README „Node 20+” nie wystarcza: lock React Router 8.5.1 wymaga Node ≥22.22, Vitest 5 wymaga ≥22.12 w linii 22. `npm audit`: 3 moderate wpisy w łańcuchu openapi-typescript→@redocly/openapi-core→minimatch, jedna źródłowa podatność. | Podać wersję Node zgodną z lockiem/CI i engines. Naprawić zależność świadomie, nie `audit fix --force` (proponuje downgrade openapi-typescript 6.7.6); ponownie wygenerować/porównać typy. To narzędzia dev, nie trzy potwierdzone podatności runtime dashboardu. |
| **F25 CONFIRMED brak funkcji, P1 badawczy** | `evaluation/runner.py:32` ocenia tylko najsilniejszy końcowy alert docelowego BSSID; raportuje 4×4 verdict matrix. Nie ma niezależnej osi ground truth, TTD, FP/h, przedziałów niepewności ani runnera ablation. Stary dataset evaluator nie znajduje się na tej gałęzi. | Minimalny evaluator prób/czasu opisany w raporcie planu. Nie wracać mechanicznie do starego kodu i jego progów. Testy na fixture nie potwierdzają ukończenia P1/P2. |
| **F26 CONFIRMED regresja osłony danych, P1 przed zbiorem danych** | Nowa `.gitignore` nie obejmuje `data/evaluations/run.db` ani `report.json`; `git check-ignore` potwierdza to w 4cdcbb8. LOCAL poprawnie ignoruje oba. Playbooki polecają ten katalog na wyniki z identyfikatorami RF. | Ustalić jeden prywatny katalog runów i objąć go ignorowaniem, zachowując jawne przykłady/syntetyki. Test `git check-ignore` i przegląd plików przed commitem. Nie stwierdzono, że prywatne dane zostały już opublikowane. |

## Testy: co rzeczywiście pokrywają

`pytest` zebrał 125 przypadków, 124 zaliczył, jeden pominął z powodu brakującego prawdziwego PCAP. To obejmuje parametryzacje i właściwości Hypothesis; liczba przypadków nie oznacza 124 niezależnych eksperymentów ani 124 różnych ataków. Dwa pliki Vitest zawierają jedną próbę Evidence i cztery próby formatowania. Brak testu routingu, recovery API, polling, metryk, konfiguracji, keyboard navigation i całego panelu.

Panel `components/Evidence.tsx` pokazuje nazwy/ważność/komunikat, ale nie renderuje `signal.details` z konkretnymi wartościami trusted/current/threshold. API przechowuje te wartości. Bieżący `Full feature summary` AP nie zastępuje historycznych danych dowodu alertu. Pełny evidence drill-down z roadmapy pozostaje częściowy (F20), mimo że podstawowa prezentacja dowodów działa.

**Dodatkowe potwierdzenie runtime dla F20, znalezione przy zamykaniu smoke API:** po zakończeniu klientów WS i wysłaniu SIGTERM Uvicorn pozostał w `Waiting for background tasks to complete`. `api/routes.py:170` nie odbiera disconnect, a gdy timeline nie ma nowych wierszy, nie wysyła też danych — pętla może bez końca wykonywać sleep. Wyjątek `WebSocketDisconnect` nie zostanie wtedy wywołany przez żadne I/O. Wymuszone zakończenie wymagało kolejnego SIGINT. To kolejny argument za usunięciem drugiego transportu; jeśli zostaje, testować idle disconnect i shutdown, dodać jawne zakończenie sesji/cancellation zamiast polegać tylko na send.

Pomiar coverage z gałęziami: 2201 statements, 158 nieodwiedzonych, 402 branches, 51 częściowych, **91%**. `correlation`, `replay` i evaluator osiągają 100%, mimo potwierdzonych kontrprzykładów F01/F10. Coverage mierzy wykonanie linii/gałęzi, nie poprawność założeń. Adapter **20%**, sensor **31%**, engine **80%**, CLI **70%**. Mocks capture zastępują cały adapter; nie testują rzeczywistych poleceń/PHY/restore.

Najbardziej wartościowe brakujące regresje to: legalny update IE we enrolled multi-AP, A→B→A, wypchnięcie całego okna, świeży AP z nieobecnymi peerami, reset sekwencji sprzed godziny, awaria każdego kroku monitor mode, cichy nasłuch, EOF/gap w PCAP, spadek evidence po eskalacji, dwie przyczyny identity w jednej iteracji, uszkodzona/zablokowana baza, inny config sensora/API, obcy WS Origin, CSV i puste enrollment. Skrypty audytu nie zostały dopisane do testów aplikacji — zmiany kodu są poza zleceniem.

## Bezpieczeństwo i uproszczenia: czego nie stwierdzono

- Nie znaleziono `shell=True`, `eval`, dowolnego shell endpointu ani użycia parametru BSSID jako ścieżki pliku. Parametry SQL pochodzące z requestów są bindowane. Dynamiczne nazwy kolumn w `_where` są wewnętrzne, nie tekstem od klienta; brak potwierdzonego SQL injection.
- React renderuje dane jako tekst, bez `dangerouslySetInnerHTML`; nie ma potwierdzonego XSS. To nie rozwiązuje formuł CSV, kontrolnych znaków w terminalu czy prywatności danych w otwartym WS.
- Domyślne API na loopback i brak endpointów zapisu są trafne dla lokalnego narzędzia. Nie zalecam rozbudowanego auth/RBAC bez nowego wymagania dostępu zdalnego. Ograniczenie Origin dotyczy istniejącej lokalnej granicy.
- System nie implementuje aktywnej transmisji Wi-Fi w `src`. Generator Scapy zapisuje pliki; nie jest modułem Red. Eksperymentalne skrypty zmieniają tryb interfejsu tylko przy jawnym uruchomieniu.
- Własna pętla TLV ma uzasadnienie w niepełnej interpretacji malformed/vendor IE przez Scapy. Własna krótka regresja OLS ma uzasadnienie, jeśli pozostanie przetestowana; dodanie NumPy/SciPy wyłącznie dla współczynnika prostej nie rozwiązuje F15.

Znana podatność zależności: [GitHub Advisory GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249), poprawiona upstream w minimatch 11.0.1. Zastosowanie konkretnego fixu do tego drzewa wymaga kontroli kompatybilności. Opcjonalny WAL i jego koszty opisuje [dokumentacja SQLite](https://www.sqlite.org/wal.html); poprawia współbieżność czytania/zapisu, ale wymaga uwzględnienia plików pomocniczych i lokalnego filesystemu.
