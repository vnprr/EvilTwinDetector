# 02 — Badanie unikalności i stabilności clock skew

> Najpierw przeczytaj [concepts.md](concepts.md): TSF, clock skew, ppm, regresja liniowa,
> r², residual, monitor mode, channel hopping, dwell.

## Cel

**Sprawdzić, czy dryf zegara (clock skew) jednoznacznie i trwale identyfikuje fizyczny
AP.** Hipoteza dwuczęściowa: (1) **unikalność** — różne AP mają wyraźnie różny skew (różne
kryształy kwarcowe); (2) **stabilność** — ten sam AP ma niemal stały skew w czasie.

Dlaczego to najważniejszy eksperyment: clock skew to jedyna cecha, której atakujący **nie
podrobi**, nawet klonując SSID i BSSID. Potwierdzenie hipotezy daje fizyczny „odcisk palca"
radia — naukowy fundament produktu i przewaga nad narzędziami patrzącymi tylko na
SSID/BSSID. W pracy to centralny wynik.

## Sprzęt

- **1 laptop „sensor"** z WiGuard (Linux, Python 3.12, sudo) + **karta Alfa RTL8812AU** w
  monitor mode. Nic więcej od strony WiGuard.
- **3–10 fizycznie różnych AP** (różne modele/producenci wzmacniają wynik): router domowy,
  drugi router, hotspot z telefonu, tani AP/repeater. Dwa identyczne modele to celowo
  trudny przypadek brzegowy (patrz Ryzyka).
- Oprogramowanie: tylko WiGuard + `iw`/`ip`/`tcpdump`. Bez hostapd/atakującego — badanie
  czysto pomiarowe.

Role urządzeń:

| Urządzenie | Rola |
|---|---|
| Laptop + Alfa | pasywny pomiar TSF na **jednym, stałym kanale** |
| AP testowe (3–10) | po prostu nadają beacony; nic nie konfigurujemy |

## Topologia

```text
WiGuard + Alfa (monitor, stały kanał) ))) pasywny nasłuch ))) AP testowy A / B / C ...
```

Najpierw mierz jeden AP na jednym kanale (bez hoppingu). Hopping testuj dopiero później.

## Przygotowanie

1. Ustal listę AP (model, SSID, BSSID, kanał, firmware) i zaplanuj 3 sesje na AP:
   **T0** (teraz), **T1** (+1 h), **T2** (+24 h), po 20–30 min każda.
2. Ustal kanał każdego AP i nie zmieniaj go w trakcie sesji.

### Faza 0 — Sanity check zegara (15 min, make/break)

Zanim zainwestujesz godziny — sprawdź, czy karta+sterownik dają stabilny, liniowy TSF:
```bash
sudo .venv/bin/wiguard-scan --channels 6 --dwell 300 --duration 300 \
  --features --min-clock-samples 50 --json > /tmp/exp0.json
```
W `feature_access_points` wybierz AP z największą liczbą ramek i odczytaj `clock_estimate`.
**Próg:** `r_squared ≥ 0,999` i mały `residual_stddev_us`. Jeśli `clock_estimate` jest
`null` — wydłuż czas / zejdź z `--min-clock-samples`. Jeśli r² trwale niskie — zanotuj jako
ograniczenie sprzętu i oprzyj identyfikację na IE/sequence (to też wynik do pracy).

## Wykonanie

Dla każdego AP × 3 sesje (T0/T1/T2), 20–30 min na stałym kanale.

**Wariant A — szybki (na żywo):**
```bash
RUN=clock-ap01-t0-$(date +%Y%m%d-%H%M)
sudo .venv/bin/wiguard-scan --channels 6 --dwell 1800 --duration 1800 \
  --features --min-clock-samples 50 --json > data/evaluations/${RUN}.json
```

**Wariant B — powtarzalny (pcap → offline, ZALECANY):** jeden zapis analizujesz wiele razy.
```bash
IFACE=wlx00c0cab6d8f3
sudo ip link set $IFACE down && sudo iw dev $IFACE set type monitor
sudo ip link set $IFACE up && sudo iw dev $IFACE set channel 6
RUN=clock-ap01-t0-$(date +%Y%m%d-%H%M)
sudo tcpdump -i $IFACE -w data/raw/${RUN}.pcap type mgt    # Ctrl-C po ~25 min
sudo ip link set $IFACE down && sudo iw dev $IFACE set type managed
sudo ip link set $IFACE up && nmcli device status
.venv/bin/wiguard-analyze-pcap data/raw/${RUN}.pcap --min-clock-samples 50 \
  > data/evaluations/${RUN}.json
```

## Zbierane dane

Z każdego pomiaru: `skew_ppm`, `r_squared`, `residual_stddev_us`, `sample_count`, model AP,
kanał, przybliżona odległość sensor–AP, czy sensor stał nieruchomo, godzina sesji.

## Ewaluacja

Dla każdego AP porównaj medianę `skew_ppm` między sesjami oraz różnice `skew_ppm` między
różnymi AP; sprawdź residual stddev i liczbę próbek do stabilizacji.

### Kryteria sukcesu (co osiągnąć)
- **Unikalność:** `|skew_A − skew_B|` rzędu jednostek–kilkunastu ppm między AP.
- **Stabilność:** rozrzut skew tego samego AP (T0/T1/T2) ≪ różnice międzyurządzeniowe
  (cel: ±0,5 ppm lub lepiej).
- **Jakość:** `r_squared ≥ 0,999` w większości sesji.
- Wniosek: „ten sam AP w czasie" ≪ „różne AP" → skew jest użytecznym fingerprintem.

### Deliverable do pracy
1. Wykres rozkładu różnic skew: „ten sam AP" vs „różne AP" (dwie rozdzielone chmury).
2. Tabela: AP × sesja → skew_ppm, r², residual_stddev_us, sample_count.
3. Akapit o czasie konwergencji i przypadkach brzegowych (identyczne modele, słaby TSF).

## Na co uważać

- **Stały kanał, zero hoppingu** — najczęstszy błąd; hopping rozrzedza próbki.
- **Sensor nieruchomo** — ruch podnosi szum (residual stddev).
- **Min. ~50 próbek** — mniej = niestabilny skew.
- **Sterownik gubiący TSF** — objawia się niskim r²; wtedy porównuj r²/residuals.

## Zakończenie

1. Przywróć Alfa do managed (komendy z Wariantu B).
2. `nmcli device status` — potwierdź `wlo1`.
3. Oznacz dane jako prywatne, jeśli zawierają realne SSID/BSSID
   ([09-data-handling-and-sanitization.md](09-data-handling-and-sanitization.md)).

## Ryzyka

- Channel hopping zaniża liczbę próbek i psuje regresję.
- Ruch/zmiana pozycji sensora zwiększa jitter odbioru.
- Dwa identyczne modele AP mogą mieć zbliżony skew — opisz jako granicę metody.
- Temperatura lekko wpływa na dryf kryształu (stąd sesja T2 po 24 h).
