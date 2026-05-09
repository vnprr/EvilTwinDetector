# 06 Correlation And Ablation Study

## Cel

Pokazac, ile wnosi kazdy modul WiGuard i jak korelacja zmienia klasyfikacje. Hipoteza: pojedyncze moduly daja uzyteczne sygnaly, ale polaczenie `identity_verification + deauth_storm` lub `identity_verification + environment_anomaly` daje mocniejszy i bardziej biznesowo wiarygodny alert.

## Sprzęt

- Laptop z WiGuard.
- Alfa RTL8812AU jako sensor.
- Realny AP labowy.
- Rogue AP do scenariuszy same SSID i cloned BSSID.
- Opcjonalny autoryzowany generator deauth w labie.

## Topologia

Uzyj tych samych topologii co w przewodnikach 03, 04 i 05. Kluczowa zasada: kazdy scenariusz ma byc powtarzalny i miec osobny manifest.

## Przygotowanie

Przygotuj zestaw capture:

```text
S0 clean baseline
S1 same SSID rogue AP
S2 cloned BSSID
S3 deauth storm
S4 cloned BSSID + deauth storm
```

Kazdy capture opisuj w manifeście:

- `scenario_type`
- `expected_classification`
- `expected_modules`
- `expected_signals`
- `source`
- `limitations`

## Wykonanie

Uruchom dataset evaluation dla calego zestawu:

```bash
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-lab-ablation.json --profile conservative --output data/evaluations/ablation-conservative.json
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-lab-ablation.json --profile balanced --output data/evaluations/ablation-balanced.json
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-lab-ablation.json --profile sensitive --output data/evaluations/ablation-sensitive.json
```

W obecnej wersji WiGuard nie ma przełączników CLI do wyłączania pojedynczych detektorow w dataset evaluatorze. Ablation v1 robimy przez scenariusze: porownujemy capture, w ktorych wystepuje tylko jeden typ sygnalu, z capture, w ktorych sygnaly sa skorelowane.

## Zbierane dane

- `summary.confusion_matrix`
- `summary.module_counts`
- `summary.signal_counts`
- `summary.clean.false_positive_rate`
- `summary.evil_twin.detection_rate`
- `results[].observed_modules`
- `results[].correlated_alerts`
- dashboard `/api/evaluation-summary`

## Ewaluacja

Porownaj:

- clean vs same SSID rogue,
- duplicate BSSID bez deauth vs duplicate BSSID z deauth,
- deauth-only vs correlated duplicate+deauth,
- conservative vs balanced vs sensitive.

Produktowy wynik:

- jezeli deauth-only czesto jest tylko `suspicious`, to jest OK,
- jezeli duplicate+deauth daje `evil_twin`, korelacja dziala,
- jezeli clean ma false positives, trzeba stroic progi.

## Zakończenie

1. Zapisz raporty trzech profili.
2. Wpisz w dev-log, ktory modul generowal najwiecej sygnalow.
3. Zapisz rekomendowany profil dla kolejnych testow.

## Ryzyka

- Bez realnych powtorzen ablation moze byc anegdotyczne.
- Jeden capture per scenariusz nie wystarczy do decyzji biznesowej.
- Brak modulowych przełączników w evaluatorze ogranicza precyzje ablation v1.
