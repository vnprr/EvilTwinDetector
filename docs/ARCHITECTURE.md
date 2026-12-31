# WiGuard — architektura i logika detekcji (stan: 11.12.2026)

Dokument opisuje **to, co jest zaimplementowane i przetestowane** w `backend/wiguard`.
Może służyć jako materiał do rozdziałów 3–4 pracy. Liczby progów to wartości
domyślne z `config.yaml`.

## 1. Zasada działania

WiGuard jest pasywnym sensorem. Karta w trybie monitor przeskakuje po kanałach i
odbiera ramki zarządzające 802.11. Z ramek budowany jest profil każdego AP. Cztery
niezależne detektory szukają w profilach śladów podszywania się. Korelacja łączy
ich wyniki w jeden werdykt na AP i jedno zdanie wyjaśnienia.

System **niczego nie nadaje** i nie dotyka wewnętrznej karty Wi-Fi hosta. API jest
tylko do odczytu, a zaufane profile są zapisywane wyłącznie jawnym poleceniem
`wiguard enroll`.

## 2. Przepływ danych

```
pakiet ─► parse_frame ─► BeaconFrame ─┬─► APTracker (profil AP) ─┬─► IdentityVerifier ───────┐
                                      │                          └─► EnvironmentAnomaly ─────┤
                                      └─► DuplicateBSSIDDetector ─────────────────────────────┤─► CorrelationEngine ─► alerty
          ─► DisruptionFrame ─► DisruptionCounter ─► DeauthStormDetector ──────────────────────┘
```

| Warstwa | Pliki | Odpowiedzialność |
|---|---|---|
| Przechwytywanie | `capture/adapter.py`, `capture/engine.py` | tryb monitor, skakanie po kanałach, przywrócenie karty, kontrola, że Wi-Fi hosta nadal działa |
| Cechy | `features/*` | jeden parser ramek, fingerprint IE, zegar (TSF), sekwencje, interwał beaconów, liczniki deauth |
| Detekcja | `detection/*` | sygnały z poziomem ważności, zgrupowane w `DetectionEvent`; zaufane profile (`profiles.py`) |
| Korelacja | `correlation.py` | wynik, werdykt, wyjaśnienie |
| Potok | `pipeline.py` | spina wszystko; ten sam kod dla `scan`, `sensor`, `analyze`, `replay` i ewaluacji |
| Runtime | `runtime/schema.sql`, `reader.py`, `writer.py`, `sensor.py`, `replay.py` | schemat bazy; odczyt (`StateReader`) oddzielony od zapisu (`StateWriter`); sensor ciągły, odtwarzanie pcap |
| Interfejs | `cli/*`, `api/*`, `frontend/` | polecenie `wiguard` (Typer + Rich), API tylko do odczytu (FastAPI), panel operatora (Svelte) |

**Model czasu.** Każda ramka niesie znacznik czasu przechwycenia z jądra/libpcap
(`packet.time`). Ten sam znacznik jest zapisany w pliku pcap, więc analiza nagrania
daje dokładnie ten sam wynik co analiza na żywo. `wiguard replay` dodatkowo
wywołuje ocenę co `flush_interval_seconds` czasu nagrania, tak jak sensor robi to w
czasie rzeczywistym: znaczniki alertów w powtórce odpowiadają chwilom, w których
sensor by je zgłosił (podstawa pomiaru TTD). Opcja `--save-pcap` poleceń `scan`,
`sensor` i `enroll` zapisuje odebrane pakiety do pliku, więc jeden przebieg na żywo
można później odtworzyć z inną konfiguracją (metoda odniesienia, ablacja).

## 3. Cechy

| Cecha | Jak liczona | Po co |
|---|---|---|
| Fingerprint IE | SHA-256 z kolejności stabilnych elementów IE i treści kluczowych (rates, HT/VHT, RSN, extended caps, vendor); bez elementów zmiennych (TIM, BSS Load, CSA, Quiet). IE są parsowane z surowych bajtów TLV. | sprzęt i konfiguracja AP |
| Clock skew | regresja liniowa TSF AP względem lokalnego czasu; nachylenie − 1 w ppm. Spadek TSF (restart AP lub drugi nadajnik) zeruje okno estymatora. | oscylator konkretnego urządzenia |
| Numery sekwencyjne | arytmetyka numerów seryjnych (RFC 1982): krok w przód < 2048 to postęp, w przeciwnym razie skok wstecz | restart lub drugi nadajnik |
| Interwał i jitter beaconów | różnice TSF kolejnych beaconów zaokrąglone do wielokrotności interwału | konfiguracja AP |
| RSSI | średnia i odchylenie w oknie | położenie nadajnika |
| Deauth/disassoc | ramki na sekundę **nasłuchu** w oknie przesuwnym (≥ 10 s i ≥ jeden obieg kanałów), osobno broadcast i unicast | wypychanie klientów |

Statystyki IE i interwału liczone są tylko z beaconów (odpowiedzi na sondowanie
mają inny zestaw elementów i nie trzymają się harmonogramu).

## 4. Detektory i sygnały

Siła sygnału: **HIGH = 1,0**, **MEDIUM = 0,6**, **LOW = 0,3**.

| Moduł | Sygnał | Waga | Warunek |
|---|---|---|---|
| identity (profil zaufany) | `unknown_bssid_for_trusted_ssid` | HIGH | BSSID spoza profili rozgłasza SSID zaufanej sieci (≥ 10 ramek) |
| | `ie_fingerprint_changed` | HIGH | dominujący fingerprint ≠ zapisany |
| | `clock_skew_changed` | HIGH | \|Δskew\| ≥ 5 ppm |
| | `rssi_shifted` | MEDIUM | \|ΔRSSI\| ≥ max(12 dB, 4σ z enrollmentu) |
| | `sequence_backward_jump` | MEDIUM | więcej skoków wstecz niż podczas enrollmentu |
| identity (duplikat BSSID) | `duplicate_bssid_clock_split` | HIGH | dwa pasma rezyduów TSF: przerwa ≥ 10 ms i ≥ 4× szerokość pasma, pasma przeplatają się w czasie (≥ 4 przejścia) |
| | `duplicate_bssid_channel_conflict` | HIGH | ten sam BSSID nadaje na dwóch kanałach naprzemiennie (≥ 4 przejścia między kanałami) |
| | `duplicate_bssid_ie_split` | HIGH | pasma mają różne fingerprinty IE |
| | `duplicate_bssid_sequence_conflict` | MEDIUM | przy przełączeniu pasma numer sekwencyjny cofa się |
| | `duplicate_bssid_rssi_split` | MEDIUM | pasma różnią się RSSI o ≥ 10 dB |
| environment | `same_ssid_ie_fingerprint_outlier` | HIGH | fingerprint inny niż u większości AP z tym SSID w tym samym paśmie (≥ 3 AP, większość ≥ 60% i ≥ 2 AP) |
| | `same_ssid_vendor_oui_outlier` | HIGH | odległość Jaccarda OUI ≥ 0,75 |
| | `same_ssid_ie_shape_outlier` | MEDIUM | odległość Jaccarda zbioru IE ≥ 0,45 |
| | `same_ssid_beacon_interval_outlier` | MEDIUM | różnica interwału ≥ 20 TU |
| deauth storm | `management_frame_rate_high` | HIGH | ≥ 10 deauth/s lub ≥ 5 disassoc/s (każdy sygnał burzy wymaga ≥ 10 ramek w oknie) |
| | `broadcast_flood` | HIGH | ≥ 5 ramek broadcast/s |
| | `targeted_unicast_burst` | MEDIUM | ≥ 5 ramek unicast/s |

Dlaczego dwa pasma muszą się **przeplatać**: restart AP również daje dwie proste
TSF (przed i po), ale jedna po drugiej. Bliźniak nadaje równocześnie z oryginałem,
więc obserwacje skaczą między pasmami.

Dlaczego **pasmo**: radia 2,4 i 5 GHz jednego routera legalnie mają inny zestaw
elementów (np. VHT tylko w 5 GHz). Porównywane razem dawały fałszywe `suspicious`
na radiu z mniejszości (audyt 04.11, P1-2). Dlaczego **przeplatanie kanałów**:
legalna zmiana kanału, także tam i z powrotem, daje jedno lub dwa przejścia, a dwa
równoczesne radia — przejście przy każdym obiegu sensora (P1-3).

**Tempo ramek rozłączenia przy przełączaniu kanałów** (audyt 04.11, P0-6). Sensor
przełączający się po N kanałach słyszy dany kanał przez ok. 1/N czasu. Tempo liczone
na sekundę zegara byłoby N razy zaniżone (przy 38 kanałach burza 50 ramek/s
wyglądała na ok. 1 ramkę/s). Dlatego tempo = ramki w oknie / czas nasłuchu kanału w
oknie, gdzie okno to większa z wartości `disruption_window_seconds` i jednego obiegu
(N × (postój + czas ustalenia)), a czas nasłuchu = okno / N. Przy 38 kanałach okno
ma 20,9 s, a czas nasłuchu 0,55 s, więc tempo opiera się na jednym postoju i jest
ekstrapolacją. Żeby kilka zwykłych rozłączeń nie dało „burzy”, sygnał wymaga co
najmniej `min_window_frames` (10) ramek w oknie. Plan kanałów nagrania jest zapisany
w `*.meta.json`; `analyze`, `replay` i `evaluate` używają planu nagrania, a nagranie
bez metadanych traktują jak nasłuch jednego kanału (tempo może być wtedy tylko
zaniżone). Wynik `experiments/hopping_simulation.py` (burza wykryta po ok. 29 s przy
38 kanałach) jest symulacją bez strat ramek, nie pomiarem.

Burza deauth jest śledzona jako **epizod** na BSSID (od pierwszej do ostatniej ramki
powyżej progu, nowy epizod po 60 s ciszy). Tysiąc ramek to jeden dowód, nie tysiąc.

## 5. Korelacja

**Wynik.** Moduł `m` z dowodem wnosi `e_m = w_m · s_m`, gdzie `s_m` to siła jego
najsilniejszego sygnału. Wkłady łączone są wzorem noisy-OR:

```
score = 1 − Π_m (1 − w_m · s_m)
```

* W obrębie modułu liczy się **tylko najsilniejszy sygnał**: sygnały jednego
  detektora zwykle mają wspólną przyczynę (np. `broadcast_flood` podnosi też ogólne
  tempo ramek), a sumowanie liczyłoby tę samą przyczynę kilka razy.
* Między modułami wynik rośnie z każdym niezależnym potwierdzeniem i nigdy nie
  przekracza 1. Nie ma ręcznej tabeli premii.
* Wynik jest **heurystyczną miarą siły dowodów, a nie skalibrowanym
  prawdopodobieństwem**. Panel pokazuje go jako `87/100`, nigdy jako procent.

**Wagi i progi** (`config.yaml`): identity 0,70, environment 0,60, deauth 0,55;
`suspicious` od 0,45, `evil_twin` od 0,80. Wagi wynikają z reguł projektowych, a
test `tests/test_correlation.py` pilnuje, żeby każda zmiana konfiguracji domyślnej
ich nie złamała:

| Reguła projektowa | Wyniki przy wagach domyślnych | Werdykt |
|---|---|---|
| jeden moduł, sygnał HIGH | 0,70 / 0,60 / 0,55 | suspicious (nigdy evil_twin) |
| dwa moduły, sygnały HIGH | I+E 0,88 · I+D 0,865 · E+D 0,82 | evil_twin |
| jeden moduł, tylko MEDIUM | 0,42 / 0,36 / 0,33 | info |
| dwa moduły, tylko MEDIUM | I+E 0,629 · I+D 0,611 · E+D 0,571 | suspicious |

**Powiązanie po SSID.** W klasycznym ataku bliźniak ma *własny* BSSID, a ramki
deauth są fałszowane z BSSID *prawdziwego* AP, żeby wypchnąć jego klientów.
Grupowanie wyłącznie po BSSID nigdy by tych faktów nie połączyło. Dlatego, jeśli AP
ma już dowód z identity lub environment, burza deauth na *innym* AP z tym samym
SSID trafia do jego dowodów jako zdarzenie powiązane (`linked_from`).

## 6. Stan, alerty i API

* **Alert = incydent na AP.** Jeden otwarty alert na BSSID: aktualizowany, dopóki
  napływają dowody; eskalowany, gdy werdykt się pogarsza (wpis na osi czasu);
  zamykany (`resolved`) po `alert_resolve_seconds` (300 s) bez dowodów.
* **Okno dowodów.** Na żywo dowód, którego ostatnia ramka jest starsza niż
  `evidence_window_seconds` (300 s), przestaje się liczyć — AP, który zniknął, nie
  podtrzymuje alertu w nieskończoność.
* **Zdarzenia surowe** zapisywane są przy pojawieniu się lub zmianie zestawu
  sygnałów, a nie przy każdym zapisie (co 5 s).
* **Historia metryk** (RSSI, skew) — próbka na AP przy każdym zapisie, w którym AP
  był słyszany; maksymalnie 2000 próbek na AP.
* **Awaria sensora** (np. karta nie wraca do trybu monitor) kończy program kodem
  ≠ 0, a przed zakończeniem zapisuje w bazie stan `failed` z treścią błędu; API i
  panel pokazują wtedy „failed”, a nie zwykły brak aktualizacji.
* **Eksport CSV** poprzedza apostrofem komórki zaczynające się od `=`, `+`, `-`, `@`:
  SSID wybiera napastnik, a arkusz nie może go wykonać jako formuły.
* **API** dostaje wyłącznie `StateReader` — klasę bez metod zapisu — a ta otwiera
  bazę SQLite w trybie `mode=ro`. Zapis jest więc niemożliwy na dwóch poziomach:
  typów (sprawdza mypy) i samej bazy. Brak bazy = pusty stan, baza ze złym schematem = 503 z
  komunikatem.

## 7. Znane ograniczenia (do rozdziału o ograniczeniach)

* **Bez enrollmentu** przypadek „jeden legalny AP + bliźniak z nowym BSSID” jest
  niejednoznaczny: dwa AP z tym samym SSID to za mało na większość, a nie wiadomo,
  który jest prawdziwy. WiGuard zgłasza wtedy tylko burzę deauth (jeśli wystąpi) i
  w raporcie przypomina o enrollmencie.
* **Restart zaufanego AP** daje sygnał `sequence_backward_jump` (MEDIUM →
  `info`). To zamierzone: zdarzenie jest widoczne, ale nie jest alarmem.
* **Moduł environment** wymaga co najmniej trzech AP z tym samym SSID w jednym paśmie.
* **Przełączanie kanałów**: tempo deauth to ekstrapolacja z krótkiego nasłuchu;
  plan zakłada równy postój na każdym kanale (kanały, których karta nie może
  ustawić, skracają obieg). Nie sprawdzono tego jeszcze na prawdziwej karcie.
* **Profil zaufany** przechowuje jeden dominujący fingerprint i jedną wartość skew
  (bez niepewności); legalny AP z kilkoma wariantami fingerprintu dałby
  `ie_fingerprint_changed`.
* **Czas lokalny** to zegar systemowy hosta; korekty NTP w trakcie pomiaru wpływają
  na estymację skew. Skew wymaga 50 próbek TSF na AP (przy skakaniu po 38 kanałach
  to kilka minut).
* **Progi** są wartościami projektowymi. Ich strojenie i ocena skuteczności należą
  do eksperymentów na prawdziwym RF (oddzielnie zbiór strojenia i testowy).

## 8. Weryfikacja

`pytest` (145 testów, w tym testy własnościowe hypothesis; 144 zaliczone, 1 pominięty bez nagrania z karty) obejmuje parser na rzeczywiście serializowanych ramkach,
każdą cechę, każdy detektor (także przypadki, które **nie** mogą alarmować: jeden
zegar, restart, zmiana kanału, jednorodna sieć firmowa), reguły projektowe
korelacji, konfigurację, cykl życia alertów, tryb tylko do odczytu, API i CLI.

Scenariusze syntetyczne (`tests/pcap_fixtures/synthetic`, generowane przez
`wiguard fixtures generate`):

| Scenariusz | Oczekiwany werdykt |
|---|---|
| `clean_single_ap`, `clean_enterprise_same_ssid` | clean (kontrole negatywne) |
| `ap_restart` | info |
| `ssid_clone_new_bssid`, `bssid_clone_same_channel`, `bssid_clone_other_channel`, `enterprise_outlier`, `deauth_storm_only` | suspicious |
| `classic_evil_twin`, `bssid_clone_with_deauth` | evil_twin |

To testy regresyjne logiki, a nie dowód skuteczności w eterze.

## 9. Struktura kodu i narzędzia

```
backend/
  wiguard/
    features/     ramki → profil AP (parser, IE, zegar, sekwencje, interwał, deauth)
    detection/    cztery detektory + zaufane profile; wspólny format DetectionEvent
    correlation.py  noisy-OR, werdykt, rola AP (suspect/target), wyjaśnienie
    pipeline.py   jeden potok dla wszystkich trybów
    config.py     konfiguracja (pydantic) z walidacją config.yaml
    capture/      karta w trybie monitor, skakanie po kanałach, kontrola stanu karty
    runtime/      baza stanu (schema.sql, reader, writer), sensor, replay
    api/          FastAPI: trasy, modele odpowiedzi → OpenAPI
    cli/          polecenie `wiguard` (Typer) i raporty (Rich)
    evaluation/   scenariusze syntetyczne; ocena prób laboratoryjnych (trials.py)
    runmeta.py    metadane przebiegu (commit, konfiguracja, sterownik, kanały)
  tests/        pytest + nagrania syntetyczne
frontend/src/
  lib/api.ts    zapytania do API i typy odpowiedzi
  lib/components/ui/  komponenty shadcn-svelte (karta, tabela, zakładki, etykieta)
  views/        zakładki panelu: alerty, AP, system
```

| Warstwa | Narzędzia | Dlaczego |
|---|---|---|
| Konfiguracja i modele danych | pydantic | walidacja zamiast ręcznego parsowania; te same modele opisują API |
| CLI | Typer, Rich | komendy jako typowane funkcje, czytelne tabele i werdykty w terminalu |
| API | FastAPI | dokumentacja OpenAPI z modeli odpowiedzi; `frontend/openapi.json` sprawdzany testem |
| Panel | Svelte 5, Tailwind CSS, shadcn-svelte | mało kodu, gotowe proste komponenty; odpytywanie API co 5 s |
| Jakość | ruff, mypy `--strict`, pytest, hypothesis, svelte-check, Vitest | lint, typy i testy po obu stronach |
| Środowisko | venv + `backend/requirements.txt` (wersje przypięte), npm (`package-lock.json`), GitHub Actions | odtwarzalne środowisko i te same bramki lokalnie (`make check`) i w CI |
