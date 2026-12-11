# 07 Parameter Calibration Guide

> Najpierw przeczytaj [concepts.md](concepts.md): profile kalibracji, false-positive rate,
> detection rate, progi detekcji, config.yaml.

## Cel

Ustalic, kiedy uzywac profili `conservative`, `balanced` i `sensitive`, oraz jak podejmowac decyzje o zmianie progow. Hipoteza: produkt biznesowy powinien domyslnie startowac konserwatywnie, a strojenie powinno wynikac z raportow datasetowych, nie z intuicji.

## Sprzęt

- Dane z badan 01-06.
- Laptop z WiGuard.
- Dashboard/API do oceny operatora.

## Topologia

Kalibracja jest offline. Nie wymaga aktywnej topologii RF, poza etapem zbierania danych.

## Przygotowanie

Zbierz minimum:

- 3 czyste capture,
- 1 same SSID rogue,
- 1 cloned BSSID,
- 1 deauth lab,
- 1 correlated duplicate+deauth, jesli lab na to pozwala.

Przygotuj jeden manifest dataset:

```bash
cp docs/lab/manifests/evil-twin-lab.example.json /tmp/wiguard-calibration.json
```

Podmien sciezki PCAP i metadane.

## Wykonanie

Uruchom trzy profile:

```bash
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-calibration.json --profile conservative --output data/evaluations/calibration-conservative.json
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-calibration.json --profile balanced --output data/evaluations/calibration-balanced.json
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-calibration.json --profile sensitive --output data/evaluations/calibration-sensitive.json
```

Opcjonalnie podepnij raport do dashboardu:

```bash
.venv/bin/wiguard-api --state-path .wiguard/wiguard.db --evaluation-report data/evaluations/calibration-conservative.json
```

## Zbierane dane

Dla kazdego profilu:

- clean false-positive rate,
- evil-twin detection rate,
- missed evil twin,
- false-positive candidates,
- threshold_signal_counts,
- clock_quality,
- top noisy modules/signals.

## Ewaluacja

Reguly decyzyjne:

- Profil `conservative` jest domyslny, jesli detection rate jest akceptowalny.
- Profil `balanced` jest kandydatem, jesli `conservative` zbyt czesto nie wykrywa labowych evil twin.
- Profil `sensitive` sluzy do badan i wczesnego ostrzegania, nie jako domysl biznesowy.
- Jezeli `same_ssid_ie_fingerprint_outlier` dominuje w clean capture, zwieksz wymagania peer comparison albo zostan przy `conservative`.
- Jezeli `duplicate_bssid_residual_clusters` nie wystepuje w cloned BSSID, wydluz capture, ogranicz hopping lub obniz profil do `balanced`.
- Jezeli `clock_quality.aps_with_clock_estimate` jest niskie, nie stroisz progow clock skew; najpierw poprawiasz zbieranie danych.

## Zakończenie

1. Wybierz rekomendowany profil.
2. Zapisz decyzje w dev-log i raporcie produktowym.
3. **Nie zmieniaj progów w kodzie bez dataset evidence.** Po wybraniu wartości wpisz je do
   `config.yaml` (sekcje `detection.*`) — od teraz plik realnie nadpisuje domyślne progi, a
   pojedynczy run możesz nadpisać flagą CLI. Dzięki temu kalibracja jest wersjonowalna.
4. Zachowaj stare raporty do porownan regresyjnych.

## Ryzyka

- Overfitting do jednego labu.
- Za agresywne strojenie moze obnizyc zaufanie operatora.
- Brak timestamped alert latency ogranicza ocene czasu wykrycia w offline v1.
