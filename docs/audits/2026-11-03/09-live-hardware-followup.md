# Kontynuacja — działająca Alfa i ponowna próba Chrome

**Aktualizacja 2026-11-03, testy około 19:48–19:56, dodatkowa kontrola około 20:59 Europe/Warsaw.** Ten dokument zastępuje wcześniejszy status BLOCKED krótkich testów Alfy. Zachowujemy wcześniejsze wyniki jako historię innego stanu środowiska. Badany kod nadal **4cdcbb8**, bez zmian aplikacji.

**Wynik:** pasywny odbiór na stałym kanale, hopping 38 kanałów i sensor→SQLite→API działają w krótkich próbach. Pełny pytest z nowym prawdziwym PCAP: **125 PASS, 0 SKIP**. W trakcie kontroli przerwania wystąpił jednak chwilowy zanik interfejsu i ponowna enumeracja USB. Późniejsze logi wykazały także kolejny błąd inicjalizacji firmware nowego sterownika poza naszymi próbami. **Nie potwierdzono stabilności długotrwałej ani skuteczności detekcji ataków.** Dostęp automatyzacji Chrome/Browser nadal BLOCKED.

## Zmiana środowiska między przebiegami

| Element | Wcześniej | Teraz |
|---|---|---|
| Kernel | 7.2.6-76070206-generic | Ten sam |
| Sterownik urządzenia | Próba `rtw88_8812au`, błąd probe −22, Driver none | **`rtw_8812au`**, podpięty do urządzenia |
| Źródło modułu | Kernel in-tree | `/lib/modules/7.2.6-76070206-generic/updates/dkms/rtw_8812au.ko.zst` |
| DKMS | Brak RTL8812AU | **`rtw88-alfa/0.6.20261103`**, installed dla bieżącego kernela |
| USB | 3-2, 480M | **4-4, 5000M/SuperSpeed** |
| PHY | Brak PHY Alfy | Własny PHY, oddzielny od `wlo1/phy0`; numer zmieniał się przy enumeracji (35→…→39) |
| Firmware w logu | 52.14.0, H2C0, błąd inicjalizacji | 52.14.0, H2C0, inicjalizacja skuteczna |
| Plik firmware | SHA-256 `abdcca4e…b71a` | **Ten sam pełny SHA-256** co w01 |

Nie instalowano ani nie zmieniano sterownika, firmware, parametrów modułów ani konfiguracji NetworkManager podczas tej kontynuacji. Zastano już zmienione środowisko. Jednocześnie zmieniły się sterownik i topologia/szybkość USB; te próby nie izolują ich indywidualnego wpływu. **Nie można na ich podstawie przypisać wcześniejszego problemu wyłącznie uszkodzonemu firmware lub jednej poprawce.**

Odczyt `/etc/modprobe.d/alfa-rtw88.conf` wskazuje blacklist `rtw88_8812au`, `options rtw_core disable_lps_deep=y` oraz komentarz o reset-sequence fix, issue429/patch2. To lokalna informacja o pochodzeniu, nie niezależna weryfikacja upstream patcha. Źródła DKMS są w `/usr/src/rtw88-alfa-0.6.20261103`; brak dostępnego SHA Git tego katalogu. Zachowano identyfikację plików:

```text
moduł rtw_8812au.ko.zst SHA-256:
1de097eb59e64319331d100ec436f915c39916a0ecbc1851ef961ba71cabdb4a
srcversion: 4C8F24EA5F2716B8DA729A2
vermagic: 7.2.6-76070206-generic SMP preempt mod_unload modversions
mac.c SHA-256:
ff5ac0725e1bec62b89a70f3819357145e0108c8b8c020c5242a0104194fb8a9
usb.c SHA-256:
cc51c71d4a16a3c01acc9958df6d6ded7c15b40d322ab385d8964ff38f77c988
```

`iw phy … info` deklaruje **managed, monitor, AP/AP-VLAN, IBSS i P2P**, pasma 2.4/5GHz, HT/VHT, kanały 1–13 i zestaw 5GHz z configu. Kanał14 jest disabled, kanały DFS oznaczone jako radar detection. **Praktycznie przetestowano monitor i powrót managed. AP, asocjacja i injection nie były uruchamiane.** Deklaracja capabilities nie jest dowodem działania każdego trybu.

## Zakres i zachowanie prywatności

Wykonywano wyłącznie pasywny nasłuch zewnętrznej Alfy. Nie uruchamiano deauth, injection, testów aireplay, AP/hostapd ani asocjacji. Przed zmianą trybu sprawdzono różne fizyczne PHY i aktywne połączenie `wlo1`. Nie zmieniano `wlo1` ani nie zatrzymywano NetworkManager.

PCAP, SQLite, config i surowy JSON z rzeczywistymi identyfikatorami pozostały w **`/tmp/wiguard-audit-followup/`**, katalog z uprawnieniami0700, poza repozytorium. Raport zawiera tylko agregaty i pseudonimy. `--save-pcap` zapisuje wszystkie odebrane pakiety, także niewykorzystywane przez detektory; plików nie kopiowano do synthetic fixtures ani do dokumentacji.

Dla tej próby jawnie wskazano nieistniejący plik profiles w katalogu prywatnym: **nie wykonano enrollmentu otoczenia**. Zero alertów nie jest dowodem benign ground truth, zerowego FPR ani skutecznej detekcji ataku.

## Próby na prawdziwej karcie

| Próba | Rzeczywisty wynik | Zakres potwierdzenia |
|---|---|---|
| Stały kanał36, duration15s | Exit0, czas15.80s, 26 operacji strojenia tego samego kanału, **0 failed**, **1360 pakietów, 244 beacony, 2 profile BSSID, 0 alertów** | Krótki nasłuch5GHz, parser i finalne podsumowanie |
| Hopping po wszystkich38 kanałach configu, duration30s | Exit0, czas30.73s, **51 hops, 0 failed**, 722 pakiety, 67 beaconów, 8 probe responses, 6 profili BSSID, 0 alertów | Cała lista kanałów wykonana w co najmniej jednym obiegu; brak błędu strojenia nie dowodzi równomiernego pokrycia RF |
| Sensor kanał36, duration20s, flush1s | Exit0, czas20.81s, **20 flush**, 35 hops/0 failed, 1318 pakietów,337 beaconów/8 probe responses, 2 profile BSSID | Capture→pipeline→SQLite; po20 próbek metryk na każdy BSSID |
| API na rzeczywistej bazie sensora | `/health`, `/stats`, `/sensor`, `/aps`, `/events`, `/timeline`: **6×200** przez FastAPI TestClient | Zgodne modele/odczyt zapisanej bazy, nie browser render i nie nowy test HTTP po sieci |
| SIGINT po około3s scan | JSON poprawny, `interrupted=true`,317 pakietów/37 beaconów,4 hops/0 failed. Natychmiastowe `iw … info` zwróciło **No such device (−19)**; później managed | Przerwanie capture działa; **stabilność przywracania nie jest pełnym PASS**, patrz H02 |

Po obu zwykłych scanach odczyt aplikacyjnego restore pokazał managed; zewnętrzny fallback restore nie był potrzebny. Po sensorze również managed. `wlo1` pozostało connected przed/po próbach i w końcowej kontroli.

Odstępy między19 kolejnymi flush sensora: **0.884–1.077s**. Krótszy ostatni odstęp wynika z końcowego flush. To pozytywny test przy ruchu i krótkim dwell; **nie obala F08** dotyczącego ciszy i długiego blokującego nasłuchu.

## RadioTap, TSF i referencja czasu

Stały kanał36:

```text
packets:1360
RadioTap present:1360
beacons:244
AP TSF present/nonzero:244/244
RSSI present:244/244
channel present:244/244
receiver RadioTap TSFT present/nonzero:244/244
distinct receiver TSFT:244
RadioTap receive frequency:5180MHz dla244 beaconów
```

Dla hoppingu wszystkie67 beaconów miały AP TSF, RSSI, kanał i TSFT. Odebrane beacony deklarowały kanały6(40),36(22),44(4),60(1); nie oznacza to odbioru na każdym strojonych38 kanałach. Nadal istnieje F14: parser nie rozdziela deklarowanego i obserwowanego kanału w modelu.

Oba profile stałego kanału osiągnęły122 próbki zegara. Wyniki po pseudonimizacji:

| Profil logiczny | skew ppm | residual stddev µs | R² eksportowane |
|---|---:|---:|---:|
| AP_1 | −15.322 |155.895 |1.0 |
| AP_2 | −7.978 |177.045 |1.0 |

To potwierdza **dostępność danych i wykonanie estymatora**, nie stabilność dryftu między sesjami ani dwa odrębne fizyczne oscylatory. BSSID nie jest równoważne urządzeniu. R² jest zaokrąglone w eksporcie; ograniczenia F15 pozostają aktualne.

Analiza zapisanego `fixed36.pcap` tym samym configiem i bez profiles dała zgodność z finalnym wynikiem live dla:

```text
frame counts: equal
AP core (BSSID, SSID, frames, channels, fingerprint): equal
correlated alerts: equal (obie listy puste)
AP profiles with a clock estimate:2
```

To wartościowa kontrola wejścia/parsing/końcowego wyniku. **Nie potwierdza harmonogramu ocen live/replay ani TTD** z F10, bo oba porównywane wyniki są końcowymi agregatami bez niezależnego ataku.

## Testy z realnym PCAP

```bash
cd /tmp/wiguard-audit-current
WIGUARD_REAL_PCAP=/tmp/wiguard-audit-followup/fixed36.pcap .venv/bin/python -m pytest
```

```text
........................................................................ [ 57%]
.....................................................                    [100%]
125 passed in 15.11s
```

Poprzednie124 PASS/1 SKIP pozostają wynikiem wcześniejszego przebiegu. Nowy wynik obejmuje ten sam zestaw plus odblokowany real-capture integration test. Nie uruchamiano ponownie bez potrzeby lint/build/dependency audit; źródła i locki nie zmieniły się.

## H02 — USB reconnect podczas kontroli przerwania

**CONFIRMED obserwacja, przyczyna nieustalona.** W końcowej kontroli SIGINT helper próbował odczytać interfejs natychmiast po wyjściu aplikacji i dostał −19. Kernel zapisał:

```text
19:54:11 USB disconnect, device number31
19:54:12 new SuperSpeed USB device number32
19:54:12 Firmware version52.14.0 … renamed from wlan0
19:54:17 USB disconnect, device number32
19:54:18 new SuperSpeed USB device number33
19:54:18 Firmware version52.14.0 … renamed from wlan0
```

Później karta była znowu managed, z nowym ifindex/PHY, a `wlo1` stale connected. Nie wykonywano rebind/modprobe/reboot ani fizycznego odłączania urządzenia w tym audycie. Nie ustalono, czy restart wynikał z drivera/USB-mode switching, zasilania, zarządzania urządzeniem albo równoległego działania poza tym procesem. Dlatego **nie przypisujemy automatycznie błędu aplikacji ani winy sterownikowi**. Potwierdzony problem aplikacji F06 — ignorowanie błędów restore/brak kontroli stanu — zwiększa znaczenie takiej obserwacji.

Następna kontrola: powtarzalne cykle monitor→managed z timestampami poleceń i kernel events, obserwacja bez równoległych zmian środowiska i dłuższy capture; odróżnić zamierzony reconnect od awarii. Nie wydawać jeszcze werdyktu o stabilności produkcyjnej. Nie wymaga to modyfikacji aplikacji, ale ma sens po zamrożeniu konfiguracji sterownika.

### Kontrola uzupełniająca około 20:59

Bez uruchamiania capture/WiGuard przez15.02s monitorowano wyłącznie sysfs. Interfejs pozostawał obecny z niezmienionym ifindex53/phy57. To krótka kontrola bez zmian, nie długotrwały test stabilności. Hash modułu nadal identyczny jak powyżej.

W logach pomiędzy sesjami, gdy procesy tego audytu nie przechwytywały ramek, były kolejne enumeracje USB i zdarzenie:

```text
20:39:52 usb 4-4: USB disconnect, device number 48
20:39:52 rtw_8812au 4-4:1.0: failed to validate firmware
20:40:10 usb 4-4: new SuperSpeed USB device number 51
```

Nie kontrolowano wszystkich działań użytkownika/pozostałych procesów w tej przerwie, więc nie przypisujemy temu zdarzeniu potwierdzonej przyczyny. Oznacza jednak, że **nie należy uznawać problemu inicjalizacji za trwale rozwiązany samym nowym DKMS**. Źródło `usb.c:1190` zawiera zamierzoną ścieżkę USB2→USB3 z odłączeniem, a `usb.c:1472` reset urządzenia przy określonym disconnect; nie dowiedziono, że to właśnie te ścieżki wywołały zarejestrowane zdarzenia. Nie zmieniano parametru `switch_usb_mode` ani nie przeładowywano modułów.

## Chrome i Browser — status po nowych tagach

Ponowiono discovery, zresetowano runtime i spróbowano osobno:

```text
cua.getState(): apps[], browsers[], The browser access host is unavailable
cua.createBrowserTab("chrome", "about:blank", …): The browser access host is unavailable
po tagach @Chrome i @Browser — discovery: ten sam błąd
cua.createBrowserTab("iab", "about:blank", {visible:true}): ten sam błąd
```

Sprawdzono też katalog pluginów przez skill `plugin-management`; nie uzyskano dodatkowego narzędzia sterującego lokalnym Chrome. Nie instalowano chmurowej przeglądarki i nie zmieniano uprawnień. **Same tagi nie odblokowały hosta dostępu w tej sesji.** To nie jest stwierdzenie, że lokalny program Chrome jest uszkodzony lub wyłączony.

**BLOCKED:** rzeczywisty render, klikanie widoków, offline/reconnect UI, klawiatura, responsive layout i konsola przeglądarki. Nie zastąpiono ich deklaracją PASS z builda lub TestClient. Po przywróceniu hosta można wykonać ten brakujący etap na bazie syntetycznej z07, bez pokazywania prywatnych danych RF.

## Pliki dowodowe poza repo

| Prywatny plik | Bajty | SHA-256 |
|---|---:|---|
| fixed36.pcap |179674 |`6f43002d382e3b8dc4493891b9406c044fd50b600ba54c2dd3305d7fd428c85d` |
| hopping38.pcap |77095 |`ebeead43c071eb6837050de9fc6537de3209beb04c88a858a7e52caad2570aa1` |
| sensor.pcap |211160 |`edbb6d7c02d13d2218da26d47c18ca5a7153eb7fb2cf20c60f892a7a499b8dc9` |

Pozostałe logi w tym katalogu: `fixed36-result.json`, `hopping38-result.json`, `*-fields.json`, `timestamp-quality.json`, `sensor.jsonl`, `sensor-summary-private.json`, `interrupt-summary.json`, `interrupt-kernel.log`, `full-tests-real.log`. Nie usuwać ich bez świadomej decyzji, jeśli potrzebne będą do ponownej weryfikacji; `/tmp` nie gwarantuje trwałości po restarcie.

## Uaktualniony werdykt

**GO dla krótkich pasywnych prób i dalszej diagnostyki na obecnym DKMS. Odbiór został odblokowany, ale H01/H02 nie są trwale zamknięte. NO-GO dla naukowych wniosków o detection/FPR/TTD bez napraw F01/F02/F08/F10 i programu danych/ground truth.** Długotrwała stabilność i powtarzalna inicjalizacja wymagają osobnej kontroli. Browser smoke pozostaje BLOCKED na poziomie narzędzia dostępu. Wszystkie wcześniejsze diagnozy kodu pozostają aktualne; nowe pozytywne testy nie są ich automatycznym unieważnieniem.

## Końcowa kontrola integralności kontynuacji

Porównanie SHA-256 istniejących plików LOCAL spoza dokumentacji audytu: **0 zmian**. Status worktree 4cdcbb8: **czysty**. Dziesięć raportów Markdown ma poprawne odnośniki względne i domknięte bloki kodu. Nie wykonano merge ani commitu. Końcowy odczyt Alfy: managed, wlo1 connected; brak uruchomionego przez ten audyt procesu capture/API.
