# Słownik pojęć i narzędzi (czytaj przed eksperymentami)

Ten dokument tłumaczy raz wszystkie pojęcia techniczne, biblioteki i narzędzia używane
w eksperymentach WiGuard. Pozostałe playbooki odwołują się tutaj zamiast powtarzać
definicje. Jeśli czytasz po raz pierwszy — przeczytaj ten plik w całości.

## Wi-Fi i ramki

- **AP (Access Point)** — punkt dostępowy, czyli router/radio rozgłaszające sieć Wi-Fi.
- **SSID** — nazwa sieci widoczna dla użytkownika (np. `WG-LAB-REAL`).
- **BSSID** — adres MAC radia AP (np. `aa:bb:cc:dd:ee:ff`). Identyfikuje konkretne radio.
  Sprzętowo unikalny, ale **programowo można go podrobić** (sklonować) — na tym polega
  trudniejszy evil twin.
- **Beacon** — ramka rozgłoszeniowa, którą AP wysyła ~10 razy na sekundę (co 102,4 ms).
  Zawiera SSID, możliwości sieci, zegar TSF i listę IE. To główne źródło danych sensora.
- **Probe response** — odpowiedź AP na zapytanie klienta „kto tu nadaje SSID X". Też
  zawiera IE i bywa analizowana jak beacon.
- **Ramki zarządzania (management frames)** — beacony, probe, ale też **deauth** i
  **disassoc** (patrz niżej). Nie przenoszą danych użytkownika, tylko sterują siecią.
- **Monitor mode** — tryb karty Wi-Fi, w którym odbiera *wszystkie* ramki w zasięgu, nie
  łącząc się z żadną siecią. Tak działa nasz sensor (karta Alfa). Przeciwieństwo to
  *managed mode* (normalne łączenie się z siecią).
- **Kanał (channel)** — częstotliwość, na której nadaje AP (2,4 GHz: 1–13; 5 GHz: 36–165).
  Karta w monitor mode słyszy tylko jeden kanał naraz.
- **Channel hopping** — przeskakiwanie sensora między kanałami, by „widzieć" całe pasmo.
  **Kompromis:** szersze pokrycie, ale mniej próbek z każdego AP. Do badań zegara (Exp 02)
  trzeba **przypiąć jeden kanał**, bo clock skew potrzebuje ciągłego strumienia beaconów.
- **Dwell** — czas, jaki sensor spędza na jednym kanale, zanim przeskoczy dalej.

## Sygnał i czas

- **RSSI** — siła odbieranego sygnału w dBm. Im bliżej 0, tym mocniej: −45 dBm = bardzo
  mocny (blisko), −80 dBm = słaby (daleko). WiGuard odrzuca wartości spoza −120..0 dBm.
- **TSF (Timing Synchronization Function)** — 64-bitowy zegar AP liczony w mikrosekundach,
  wysyłany w każdym beaconie. Służy do synchronizacji klientów; my używamy go jako
  „tykania" zegara konkretnego radia.
- **Clock skew (dryf zegara)** — każdy kryształ kwarcowy w urządzeniu tyka odrobinę
  inaczej niż wzorcowy. Porównując TSF danego AP z naszym lokalnym zegarem w czasie,
  dostajemy stałe nachylenie = indywidualny dryf tego radia. **Klon nie podrobi cudzego
  kryształu**, więc clock skew to fizyczny „odcisk palca" urządzenia. To rdzeń detekcji
  evil twina z tym samym BSSID.
- **ppm (parts per million)** — jednostka dryfu. 1 ppm = 1 mikrosekunda różnicy na każdą
  sekundę. Różne urządzenia różnią się typowo o 1–20 ppm; ten sam egzemplarz jest stabilny
  w granicach ułamka ppm.
- **CLOCK_MONOTONIC_RAW** — systemowy zegar lokalny odporny na korekty NTP; WiGuard używa
  go jako stabilnego punktu odniesienia do pomiaru TSF.

## Statystyka pomiaru zegara

- **Regresja liniowa (least squares)** — dopasowanie prostej do chmury punktów
  (oś X: czas lokalny, oś Y: TSF). Nachylenie tej prostej to clock skew.
- **slope / nachylenie** — wartość bliska 1,0; odchylenie od 1,0 przeliczamy na ppm.
- **r² (współczynnik determinacji)** — jak dobrze punkty leżą na prostej. 1,0 = idealnie
  liniowo (zegar „zdrowy", pomiar wiarygodny). Spadek r² oznacza szum/jitter lub mieszanie
  dwóch zegarów (sygnał diagnostyczny!).
- **residual (reszta)** — odchyłka pojedynczego punktu od dopasowanej prostej.
- **residual stddev** — odchylenie standardowe reszt = poziom szumu pomiaru (liczone z
  poprawką n−2 na dwa parametry regresji).
- **rozkład bimodalny reszt** — gdy z jednego BSSID nadają dwa radia, reszty układają się
  w dwie grupy. WiGuard wykrywa to jako duplikat BSSID (evil twin).

## Identyfikacja firmware

- **IE (Information Element)** — tagowane pola w beaconie (jest ich ~80 typów). Zestaw,
  kolejność i wartości IE różnią się między producentami i firmware — to jak „user-agent"
  AP. **IE fingerprint** = skrót SHA-256 ustabilizowanej struktury IE.
- **Vendor OUI** — pierwsze 3 bajty MAC / pole vendor-specific IE (221) identyfikujące
  producenta chipsetu.
- **PMF / 802.11w (Protected Management Frames)** — ochrona ramek zarządzania. Gdy włączona
  (zwłaszcza WPA3), klasyczny deauth flood jest blokowany. WiGuard czyta tę zdolność z IE
  RSN i odpowiednio waży moduł deauth.

## Ataki

- **Evil Twin** — fałszywy AP podszywający się pod prawdziwy (ten sam SSID, często ten sam
  BSSID), by przechwycić ruch/ofiary.
- **Rogue AP** — szerzej: nieautoryzowany AP w sieci (niekoniecznie podszywający się).
- **Deauth / disassoc flood** — zalew ramek odłączających klientów od AP. Typowy prekursor
  evil twina: atakujący wyrzuca ofiary z prawdziwej sieci, by przeszły na fałszywą.
  Broadcast (do `ff:ff:ff:ff:ff:ff`) = atak masowy; unicast = celowany w jednego klienta.

## Metryki ewaluacji

- **Detection rate** — odsetek przypadków, w których system wykrył atak (im wyżej, tym
  lepiej).
- **False-positive rate (FP)** — odsetek fałszywych alarmów w ruchu bez ataku (im niżej,
  tym lepiej). Kluczowa dla zaufania w środowisku biznesowym.
- **Confusion matrix (macierz pomyłek)** — tabela: co system sklasyfikował vs. co było
  naprawdę (`clean` / `suspicious` / `evil_twin`).
- **Time-to-detect** — czas od startu ataku do alertu. (Uwaga: w obecnej wersji offline
  mierzony zgrubnie; precyzyjny pomiar wymaga znaczników czasu eventów — pozycja roadmapy.)
- **Profile kalibracji** — `conservative` (mniej FP, mniej czuły), `balanced` (domyślny),
  `sensitive` (więcej alertów, do szybkiej wczesnej detekcji). Przełączane flagą
  `--profile` w `wiguard-evaluate-dataset`.

## Oprogramowanie i biblioteki

- **WiGuard** — nasz system. Komendy: `wiguard-scan` (krótki pasywny skan + cechy),
  `wiguard-sensor` (długotrwały sensor → baza SQLite), `wiguard-api` (read-only API),
  `wiguard-analyze-pcap` (analiza zapisanego pcapu), `wiguard-evaluate-dataset`
  (ocena zbioru captureów wg manifestu), `wiguard-evaluate-fixtures` (benchmark syntetyczny).
- **Scapy** — biblioteka Pythona do parsowania ramek 802.11; WiGuard używa jej pod spodem
  do czytania beaconów (RadioTap + Dot11).
- **RadioTap** — nagłówek dokładany przez sterownik karty do każdej ramki w monitor mode;
  niesie RSSI, częstotliwość, czasem TSFT. WiGuard go parsuje.
- **iw / ip** — narzędzia Linuksa do ustawiania trybu karty (monitor/managed) i kanału.
- **tcpdump** — zapis surowych ramek do pliku `.pcap` (do analizy offline / powtarzalności).
- **hostapd** — demon zamieniający kartę Wi-Fi w AP; w labie stawia *fałszywy* AP (twin).
- **dnsmasq** — lekki serwer DHCP/DNS; opcjonalnie za fałszywym AP, by wyglądał realnie.
- **aircrack-ng / aireplay-ng** — pakiet narzędzi; `aireplay-ng --deauth` generuje
  kontrolowany deauth flood jako *bodziec* do badania Modułu 2 (WiGuard sam nie wysyła deauth).
- **macchanger** — zmiana adresu MAC karty (do klonowania BSSID prawdziwego AP).
- **SQLite** — plikowa baza, w której sensor trzyma snapshoty AP, eventy i alerty.
- **FastAPI / uvicorn** — backend API tylko do odczytu nad bazą sensora.
- **React + Vite + Recharts** — dashboard operatora (tabele AP, alerty, oś czasu).

## Konfiguracja i logi (nowość)

- **config.yaml** — centralny plik konfiguracji (interfejs, kanały, progi detekcji,
  retencja, logi). Wartości z pliku nadpisują domyślne, a flagi CLI nadpisują plik.
  Wskaż inny plik flagą `--config PATH`.
- **--log-level / --log-file** — sterowanie logowaniem (`DEBUG/INFO/WARNING/ERROR`,
  opcjonalny zapis do pliku). Dane (JSON) idą na stdout, diagnostyka do logów.
- **--retention-days** (sensor) — automatyczne kasowanie starych eventów/timeline, by baza
  długodziałającego sensora nie rosła bez końca.
