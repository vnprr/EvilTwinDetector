# 02 Clock Skew Stability Study

## Cel

Zmierzyc stabilnosc i unikatowosc clock skew AP. Hipoteza: ten sam fizyczny AP ma stabilny `skew_ppm`, a inne AP maja rozne profile zegara. Wynik jest kluczowy dla biznesowego uzasadnienia identity verification.

## Sprzęt

- Laptop z WiGuard.
- Alfa RTL8812AU jako sensor.
- 3-10 realnych AP testowych, najlepiej roznych modeli.
- Opcjonalnie statyw lub stale miejsce dla laptopa.

## Topologia

```text
WiGuard + Alfa ))) kanal staly ))) AP testowy A/B/C
```

Najpierw mierz jeden AP na jednym kanale bez hoppingu. Dopiero pozniej testuj hopping.

## Przygotowanie

1. Ustal liste AP:

```text
AP01: model, SSID, BSSID, channel, firmware
AP02: model, SSID, BSSID, channel, firmware
```

2. Dla kazdego AP zaplanuj minimum trzy sesje:

- T0: teraz, 20-30 minut.
- T1: po 1 godzinie.
- T2: po 24 godzinach lub nastepnego dnia.

3. Ustal kanal AP i nie zmieniaj go podczas sesji.

## Wykonanie

Capture na jednym kanale:

```bash
RUN_ID=clock-ap01-t0-$(date +%Y%m%d-%H%M)
sudo .venv/bin/wiguard-scan --duration 1800 --dwell 1800 --channels 6 --features --min-clock-samples 50 --json > data/evaluations/${RUN_ID}.json
```

Offline PCAP, jesli zbierasz osobno:

```bash
sudo tcpdump -i wlx00c0cab6d8f3 -I -w data/raw/${RUN_ID}.pcap
.venv/bin/wiguard-analyze-pcap data/raw/${RUN_ID}.pcap --min-clock-samples 50 > data/evaluations/${RUN_ID}-analysis.json
```

## Zbierane dane

- `clock_estimate.skew_ppm`
- `clock_estimate.r_squared`
- `clock_estimate.residual_stddev_us`
- `clock_estimate.sample_count`
- liczba ramek dla AP,
- kanal,
- odleglosc sensora od AP,
- czy sensor byl nieruchomy.

## Ewaluacja

Dla kazdego AP porownaj:

- mediane `skew_ppm` miedzy sesjami,
- roznice `skew_ppm` pomiedzy AP,
- residual standard deviation,
- liczbe probek potrzebnych do stabilnego wyniku.

Dataset manifest powinien miec:

- `scenario_type`: `clock_skew_stability`
- `expected_classification`: `clean`
- `attack_present`: `false`
- `limitations`: opis odleglosci, kanalu, czasu trwania.

Profil `conservative` wymaga wiecej probek i lepiej nadaje sie do raportu biznesowego. Profil `sensitive` moze sluzyc do sprawdzenia, jak szybko pojawia sie wstepny estimate.

## Zakończenie

1. Zapisz notatki sprzetowe AP.
2. Zamknij capture.
3. Potwierdz `wlo1`:

```bash
nmcli device status
```

4. Oznacz dane jako prywatne, jesli zawieraja realne SSID/BSSID.

## Ryzyka

- Channel hopping zmniejsza liczbe probek na AP.
- Ruch i zmiana pozycji sensora moga zwiekszyc jitter odbioru.
- Niektore sterowniki moga dawac niestabilne timestampy; wtedy porownuj `r_squared` i residuals.
