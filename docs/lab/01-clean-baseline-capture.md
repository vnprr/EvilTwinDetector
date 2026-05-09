# 01 Clean Baseline Capture

## Cel

Zebrac dlugie czyste sesje bez ataku, aby zmierzyc false-positive rate WiGuard. Hipoteza: profil `conservative` powinien utrzymac `evil_twin` false-positive rate na poziomie `0` w czystym labie, a wszystkie alerty `suspicious/info` powinny miec wyjasnialne przyczyny.

## Sprzęt

- Laptop z WiGuard.
- Alfa RTL8812AU jako sensor.
- Wewnetrzne `wlo1` tylko do internetu.
- Realny AP labowy lub domowy.
- Opcjonalny klient testowy utrzymujacy normalne polaczenie z AP.

## Topologia

```text
WiGuard + Alfa monitor mode ))) pasywny nasluch ))) realny AP + normalny klient
```

Nie wlaczaj rogue AP, deauth, spoofingu ani aktywnych generatorow ruchu.

## Przygotowanie

1. Wybierz kanaly. Dla pierwszej sesji uzyj tylko kanalu realnego AP, potem pelnego hoppingu.
2. Zanotuj SSID/BSSID, kanal, model AP, godzine startu.
3. Przygotuj nazwy plikow:

```bash
RUN_ID=clean-home-$(date +%Y%m%d-%H%M)
DB=data/evaluations/${RUN_ID}.db
REPORT=data/evaluations/${RUN_ID}-report.json
```

## Wykonanie

Sesja minimalna 30 minut:

```bash
sudo .venv/bin/wiguard-sensor --duration 1800 --dwell 1 --channels 1,6,11 --state-path "$DB" --flush-interval 5 --quiet
```

Sesja produktowa 2-24 godziny:

```bash
sudo .venv/bin/wiguard-sensor --duration 7200 --dwell 1 --channels 1,6,11,36,40,44,48 --state-path "$DB" --flush-interval 5 --quiet
```

Opcjonalnie API/dashboard:

```bash
.venv/bin/wiguard-api --state-path "$DB" --host 127.0.0.1 --port 8765
cd dashboard && npm run dev -- --host 127.0.0.1
```

## Zbierane dane

- Runtime DB: `data/evaluations/<run>.db`.
- Snapshot `/api/quality`.
- Liczba AP, kanaly, raw events, correlated alerts.
- Informacja, czy w czasie badania ktos restartowal AP lub zmienial konfiguracje.
- Jesli robisz PCAP offline, zapisz go w `/tmp` albo `data/raw/`, nie w repo.

## Ewaluacja

Przygotuj manifest na podstawie `docs/lab/manifests/clean-baseline.example.json`. Dla kazdego czystego capture ustaw:

- `expected_classification`: `clean`
- `attack_present`: `false`
- `scenario_type`: `clean_long_capture`
- `environment`: `home`, `lab` albo `office`

Uruchom profile:

```bash
.venv/bin/wiguard-evaluate-dataset /tmp/clean-baseline.json --profile conservative --output data/evaluations/${RUN_ID}-conservative.json
.venv/bin/wiguard-evaluate-dataset /tmp/clean-baseline.json --profile balanced --output data/evaluations/${RUN_ID}-balanced.json
.venv/bin/wiguard-evaluate-dataset /tmp/clean-baseline.json --profile sensitive --output data/evaluations/${RUN_ID}-sensitive.json
```

Interpretacja:

- `clean.false_positive_rate == 0.0` jest celem dla profilu `conservative`.
- `false_positive_candidates` wskazuja AP do recznej analizy.
- `top_noisy_modules` pokazuje, ktory modul wymaga strojenia.
- `clock_quality.aps_without_clock_estimate` mowi, czy sesja byla za krotka albo hopping za szybki.

## Zakończenie

1. Zatrzymaj sensor/API/dashboard.
2. Sprawdz:

```bash
nmcli device status
```

3. Zapisz manifest, raporty i notatki.
4. Nie commituj realnych PCAP ani DB z prywatnego RF.

## Ryzyka

- Naturalne restarty AP moga wygladac jak zmiana sekwencji.
- Zatloczone srodowisko moze generowac management frame noise.
- Przy zbyt krotkim capture clock skew nie zdazy sie ustabilizowac.
