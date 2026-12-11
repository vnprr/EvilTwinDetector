# 04 — Rekomendowana architektura docelowa

**Priorytety (w tej kolejności):** poprawność i wiarygodność wyników → prostota → testowalność → utrzymanie → rozszerzalność → wydajność.

**Teza:** obecna struktura pakietów jest dobra. Architektura docelowa to **ta sama struktura z czterema poprawionymi kontraktami**: (1) czas i nasłuch są jawnymi danymi, (2) zegar AP mierzony sprzętowo, (3) niezależność dowodu wynika z cechy fizycznej, nie z modułu, (4) ocena skuteczności opiera się na próbach z ground truth. Wszystko inne to drobne poprawki.

## 1. Przepływ danych

```mermaid
flowchart LR
  subgraph Capture["capture/ (jedyny kod z uprawnieniami radia)"]
    Radio[Alfa monitor] --> Loop[pętla: set_channel → krótkie sniff → tick]
  end
  Loop -- "Packet(czas hosta, TSFT, kanał odbioru)" --> Pipe
  Loop -- "ListenInterval(kanał, start, koniec)" --> Pipe
  Loop -. "--save-pcap: *.pcap + *.hops.jsonl" .-> Files[(nagranie)]
  Files -- replay: to samo strumieniowo --> Pipe
  Pipe[DetectionPipeline.advance / add] --> Feat[features: okna czasowe per AP, TTL]
  Feat --> Det[4 detektory + reguła zabezpieczeń]
  Profiles[(zaufane profile)] --> Det
  Det -- "Signal(family, severity, details, observed_at)" --> Corr[korelacja: noisy-OR po rodzinach]
  Corr --> DB[(SQLite: runs, access_points, events, alerts, timeline)]
  DB --> API[FastAPI tylko-odczyt + statyczny dashboard]
  Trial[wiguard trial start/stop] --> GT[(ground_truth.jsonl — nigdy nie czytany przez sensor)]
  GT --> Eval[evaluation/trials.py]
  DB --> Eval
```

Granice odpowiedzialności: **radio** (`capture`), **pomiar** (`features`), **dowód** (`detection`), **decyzja** (`correlation`), **zapis** (`runtime`), **prezentacja** (`api`, `dashboard`), **ocena** (`evaluation`). Ground truth nigdy nie trafia do detektora.

## 2. Czas i nasłuch jako dane

```python
@dataclass(frozen=True, slots=True)
class ListenInterval:          # emitowany przez capture po każdym dwell
    channel: int
    start: float               # czas hosta (ten sam co packet.time)
    end: float
    error: str | None = None   # nieudane strojenie → przedział zerowy
```

- **Live:** `ChannelHoppingCapture` dzieli dwell na odcinki ≤1 s (`sniff(timeout=…)`), po każdym woła `on_tick(now)` — heartbeat i zapis nie zależą od ruchu (W15). Cały cykl życia karty (down → monitor → up → … → managed) w jednym `try/finally`; `SIGTERM/SIGHUP` zamieniane na to samo zakończenie co Ctrl+C (W11, W12).
- **Nagranie:** `--save-pcap run.pcap` zapisuje też `run.hops.jsonl` (jeden `ListenInterval` na linię).
- **Replay:** czyta oba pliki, przekazuje przedziały i pakiety w kolejności czasu, wykonuje zaległe ticki przed pakietem (wspólne `advance(t)`, W23).
- **Szybkość deauth (W01):** dla strumienia (BSSID, kanał):

  ```
  rate = ramki_w_oknie / Σ |ListenInterval ∩ okno| na tym kanale       (gdy Σ ≥ min_listen_s)
  ```

  Bez przedziałów (stare nagrania, testy) — fallback: szybkość w obrębie pojedynczego dwell. Progi zachowują sens fizyczny „ramki/s nadawane w eterze”, niezależnie od liczby kanałów.

## 3. Zegar: TSFT + korekta do zegara hosta

Każda ramka niesie trzy zegary: TSF AP (`t_ap`), TSFT karty (`t_rx`, sprzętowy, µs) i czas hosta (`t_h`, NTP). Pomiar z [01, W06](01-audyt-kodu-i-testow.md): reszty TSFT 4–5 µs, hosta 40–110 µs.

1. Skew AP względem karty: OLS `t_ap ~ t_rx` → `skew_rx` (niski szum).
2. Dryf karty względem hosta: OLS `t_h ~ t_rx` ze **wszystkich** ramek wszystkich AP → `drift_rx` (tysiące próbek, bardzo precyzyjny).
3. Skew w odniesieniu do zegara NTP: `skew_ref = skew_rx − drift_rx`. Zmierzone: −7,831 − (−1,452) = −6,379 ppm = wynik liczony wprost względem hosta.

Dzięki temu profile z różnych sesji (inna temperatura karty) są porównywane w jednym odniesieniu, a szum spada o rząd wielkości. **Bramka jakości:** estymata istnieje dopiero przy rozpiętości czasu ≥ `clock_min_span_s` (np. 60 s) i jest porównywana jako `|Δ| > max(tolerancja, k·σ_slope)`. TSFT resetuje się przy starcie monitora — nie szkodzi, bo każda sesja liczy własne dopasowanie. Warunek: weryfikacja przepełnienia licznika (W33); bez TSFT — fallback na zegar hosta.

## 4. Okna i stan AP

| Cecha | Obecnie | Docelowo |
|---|---|---|
| dominujący fingerprint IE, OUI, IE IDs, kanały | od startu procesu | z okna czasowego `profile_window_s` (np. 600 s) |
| skoki sekwencji | skumulowane, beacon + probe response | **tylko beacony**, zdarzenia z czasem w oknie |
| RSSI, zegar | ostatnie 300 próbek | okno czasowe + minimalna rozpiętość |
| aktywność AP | brak | `ap_ttl_s` (np. 900 s): AP nieaktywny znika z pamięci i z „większości” peerów (historia zostaje w SQLite) |

Okna czasowe, nie liczba próbek — bo liczba próbek na sekundę zależy od hoppingu (5 beaconów/22 s przy 38 kanałach vs 10/s na stałym kanale).

## 5. Dowody i korelacja po rodzinach cech

Każdy `Signal` dostaje pole `family` — fizyczne źródło informacji:

| Rodzina | Sygnały |
|---|---|
| `ie` | `ie_fingerprint_changed`, `same_ssid_ie_fingerprint_outlier`, `same_ssid_ie_shape_outlier`, `same_ssid_vendor_oui_outlier`, `duplicate_bssid_ie_split` |
| `clock` | `clock_skew_changed`, `duplicate_bssid_clock_split` |
| `channel` | `duplicate_bssid_channel_conflict` |
| `sequence` | `sequence_backward_jump`, `duplicate_bssid_sequence_conflict` |
| `rssi` | `rssi_shifted`, `duplicate_bssid_rssi_split` |
| `security` | **nowy** `security_downgrade` (W10) |
| `identity` | `unknown_bssid_for_trusted_ssid` |
| `disruption` | burze deauth/disassoc (zdarzenie sieci) |

```
score = 1 − Π_f (1 − w_f · s_f),   s_f = najsilniejszy sygnał rodziny f
```

To jedna zmiana w `correlation.score()` (`strongest[event.module]` → `strongest[signal.family]`) i jedno pole w `Signal`. Zmiana fingerprintu, widziana przez dwa detektory, liczy się raz (W03); zegar i kanał to naprawdę różne fizyczne fakty i wzmacniają się poprawnie. Wagi per rodzina są parametrem do kalibracji na zbiorze strojenia (nie na zbiorze testowym).

**Werdykty:** alert AP dotyczy tylko podszywania (rodziny poza `disruption`). Burza deauth jest **zdarzeniem sieci** („atak na sieć X”), dołączanym jako dowód do podejrzanych AP tej sieci (obecne `linked_from`) — ofiara nie dostaje etykiety „Suspicious” (W09).

### Detektory — zmiany punktowe

- **identity:** sekwencja tylko z beaconów; zegar wg §3; enrollment wymaga `--ssid` lub `--all` i odrzuca pusty wynik (W08, F22).
- **duplicate:** podział zegarów bez zmian (prosty, wyjaśnialny); konflikt kanałów wymaga ≥ N przeplotów lub obu kanałów w obrębie jednego cyklu hoppingu (W04); kanał deklarowany jako podstawa, kanał odbioru jako kontekst.
- **environment:** grupy (SSID, pasmo); między pasmami tylko RSN/AKM i OUI (W05); peerzy tylko aktywni (TTL).
- **nowa reguła `security_downgrade`:** ten sam SSID, a BSSID bez RSN (lub inny zestaw AKM) przy co najmniej jednym chronionym BSSID — działa bez enrollmentu, przy 2 AP. Dane już są parsowane (IE 48).
- **deauth:** wejście — szybkość wg §2; logika epizodów bez zmian.

## 6. Ewaluacja: „Red” jako dziennik prób, nie panel

Pełny panel Red (sterowanie routerami, role, harmonogramy) to osobny projekt, nie warunek wiarygodnych wyników. Minimalny i wystarczający Red:

```bash
wiguard trial start --id T07 --scenario ssid_clone_open --target-ssid LabNet --notes "hostapd na RPi, kanał 6"
#   … operator ręcznie uruchamia scenariusz na izolowanym sprzęcie laboratoryjnym …
wiguard trial stop --id T07
```

Każde polecenie dopisuje linię JSON (czas hosta, id, scenariusz, cel, SHA kodu, hash konfiguracji) do `ground_truth.jsonl`, **którego sensor nie czyta**. `evaluation/trials.py` łączy go z osią czasu z bazy (z live albo z replay tego samego nagrania):

| Metryka | Definicja (do zapisania w rozdziale metodyki przed eksperymentami) |
|---|---|
| Wykrycie próby | alert ≥ próg (`suspicious` lub `evil_twin` — oba raportowane) dla celu w [start, stop + tolerancja] |
| TTD | czas pierwszego otwarcia/eskalacji do progu − `start`; niewykryte próby raportowane jako cenzurowane, nie pomijane |
| FP/h | alerty ≥ próg poza przedziałami prób, na godzinę monitoringu benign |
| precision/recall/FPR | z jawnymi mianownikami; dla małych N z przedziałami ufności (Wilson) |
| ablacja | to samo nagranie, replay z wagą rodziny = 0 lub wyłączonym detektorem |
| baseline | reguła „nowy BSSID dla zaufanego SSID” (dokładnie to, co robi prosty WIDS) |

Generator syntetyczny zostaje jako test regresji w `tests/`, nie jako dowód skuteczności.

## 7. Runtime, API, panel, bezpieczeństwo

- **Tabela `runs`:** id, start/stop, SHA kodu, efektywna konfiguracja (JSON + hash), hash profili, interfejs, sterownik/firmware/kernel, `drift_rx`, liczba zdarzeń USB z `dmesg`. API pokazuje konfigurację runu, nie własną (F21).
- **Stan sensora:** `starting → running → stopped | error(powód)`; heartbeat z ticku (W14).
- **Incydent:** `classification`/`score` bieżące + `peak_classification`/`peak_score`/`peak_evidence` zapisywane razem (W21); deduplikacja po (moduł, detektor) (W22).
- **API:** bez WebSocket; panel używa pollingu TanStack Query (już istnieje); FastAPI serwuje `dashboard/dist` (jeden proces, bez CORS). Błędy SQLite → 503 (F17); CSV z neutralizacją formuł (F19).
- **CLI:** wszystkie dane z eteru renderowane przez `rich.markup.escape`/`Text` (W18).
- **Uprawnienia:** sensor jako dedykowany użytkownik z `CAP_NET_RAW` + `CAP_NET_ADMIN` (systemd `AmbientCapabilities`), `ExecStopPost` przywraca `managed` (W11, W19). Preflight sprawdza zdolności, nie `euid==0`; porównuje PHY (W13).
- **Konfiguracja:** brak domyślnych nazw interfejsów (W26); walidacja korzenia YAML; wartości czasowe w sekundach (`profile_window_s`, `ap_ttl_s`, `clock_min_span_s`, `min_listen_s`).

## 8. Struktura modułów (docelowa)

```
src/wiguard/
  capture/      adapter.py (ip/iw, PHY check), engine.py (pętla, ListenInterval, sygnały)
  features/     frames.py (+TSFT, kanał odbioru), ie.py, clock.py (+σ, span, drift_rx),
                sequence.py (beacony, okno), disruption.py (czas nasłuchu), profile.py (okna, TTL)
  detection/    events.py (+family), identity.py, duplicate.py, environment.py (+pasmo,
                +security_downgrade), deauth.py, profiles.py
  correlation.py  pipeline.py  config.py  analysis.py
  runtime/      database.py, reader.py, writer.py (+runs, peak), sensor.py, replay.py (+hops), schema.sql
  api/          app.py (+StaticFiles), routes.py (bez WS), schemas.py
  cli/          commands.py (+trial), report.py (escape)
  evaluation/   trials.py (ground truth, metryki, ablacja)
tests/          … + synthetic.py (generator przeniesiony z pakietu) + zanonimizowane nagrania RF
```

Usunięte: `features/timing.py`, `api` WebSocket, `dashboard/src/api/live.ts`, `evaluation/runner.py` i `fixtures.py` (zastąpione przez `trials.py` + testy).

## 9. Obrona decyzji przed komisją — krótkie uzasadnienia

| Pytanie komisji | Odpowiedź oparta na tym projekcie |
|---|---|
| Dlaczego nie ML? | Brak zbioru z ground truth; reguły są wyjaśnialne i testowalne; ML byłoby kolejną warstwą bez danych do walidacji. ML jako dalszy rozwój po zebraniu danych. |
| Dlaczego noisy-OR, a nie suma/wagi? | Ograniczony do [0,1], monotoniczny, każdy czynnik interpretowalny; niezależność zapewniona przez rodziny cech, nie założona. To heurystyczny wynik, **nie** prawdopodobieństwo — kalibracja wag na osobnym zbiorze. |
| Dlaczego TSFT? | Zmierzony 8–30× mniejszy szum; korekta `drift_rx` zachowuje odniesienie NTP. Odcisk zegara z TSF to podejście znane z literatury (Jana i Kasera, MobiCom 2008); znacznik sprzętowy odbiornika usuwa opóźnienia USB i jądra z pomiaru. |
| Czy clock skew jest unikalny? | Nie zakładamy tego — dwa BSSID w pomiarze różniły się o 0,07 ppm, a Arackaparambil i in. (WiSec 2010) pokazali, że skew można podrobić. Skew jest jednym z dowodów; bliźniak wstrzykujący ramki z dowolnym TSF jest opisany w modelu zagrożeń jako ograniczenie. |
| Dlaczego SQLite, a nie serwerowa baza? | Jeden sensor, jeden zapisujący, odczyt `mode=ro`; zmierzone p99 81 ms przy 4 czytelnikach. |
| Dlaczego jeden adapter skacze po kanałach? | Koszt i dostępność sprzętu; ograniczenie kompensowane czasem nasłuchu w metrykach; konfiguracja kanałów chronionej sieci skraca TTD (symulacja: 3 kanały vs 38). |
| Czy wyniki są powtarzalne? | Nagranie + harmonogram przeskoków + snapshot konfiguracji i SHA → replay daje ten sam wynik; ablacja na identycznych danych. |
| Jakie ataki nie są wykrywane? | Bliźniak z identycznym IE, TSF i kanałem w miejscu nieobecnego AP; wstrzykiwanie ramek ze sfałszowanym TSF; ataki na klienta bez beaconów (Karma — rozszerzenie). Wymienione jawnie w rozdziale ograniczeń. |

## 10. Czego świadomie nie robić

ML, aktywna weryfikacja DHCP/DNS, automatyczne przeciwdziałanie (containment), wiele sensorów i broker, ORM/serwerowa baza, system pluginów, pełny panel Red ze sterowaniem urządzeniami, przepisywanie panelu na inną technologię. Każde z nich zwiększa zakres bez poprawy wiarygodności odpowiedzi na pytania pracy.
