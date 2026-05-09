# 08 Dashboard And API Validation

## Cel

Zweryfikowac, czy dane z sensora, runtime store, dataset evaluation i dashboardu sa spojne. Hipoteza: operator powinien zobaczyc ten sam stan w API i UI bez uruchamiania detektorow w przegladarce.

## Sprzęt

- Laptop z WiGuard.
- Dowolny runtime DB z badania.
- Raport `wiguard-evaluate-dataset`.
- Przegladarka na tym samym laptopie.

## Topologia

```text
Runtime DB + evaluation report -> wiguard-api -> React dashboard
```

Nie potrzeba aktywnego RF, jesli DB i raport juz istnieja.

## Przygotowanie

1. Utworz demo DB, jezeli nie masz labowego DB:

```bash
.venv/bin/python experiments/create_dashboard_demo_db.py --output /tmp/wiguard_dashboard_demo.db
```

2. Utworz evaluation report:

```bash
.venv/bin/wiguard-evaluate-dataset tests/pcap_fixtures/synthetic/dataset-manifest.json --profile conservative --output /tmp/wiguard_dataset_report.json
```

## Wykonanie

1. Uruchom API:

```bash
.venv/bin/wiguard-api --state-path /tmp/wiguard_dashboard_demo.db --evaluation-report /tmp/wiguard_dataset_report.json --host 127.0.0.1 --port 8765
```

2. Uruchom dashboard:

```bash
cd dashboard
npm run dev -- --host 127.0.0.1
```

3. Sprawdz API:

```bash
curl -fsS http://127.0.0.1:8765/api/health
curl -fsS http://127.0.0.1:8765/api/quality
curl -fsS http://127.0.0.1:8765/api/evaluation-summary
curl -fsS http://127.0.0.1:8765/api/alerts
```

## Zbierane dane

- `api/health`: liczby AP, raw events, alertow.
- `api/quality`: runtime quality, noisy modules, FP candidates.
- `api/evaluation-summary`: dataset quality i calibration.
- Screenshot Overview, Alerts, AP Detail, Activity po sanitizacji.

## Ewaluacja

Akceptacja:

- Overview pokazuje runtime quality i evaluation summary.
- Alerts pokazuje correlated alerts.
- AP Detail pokazuje fingerprint payload.
- Activity pokazuje timeline.
- `/api/quality.alert_quality.alert_count` zgadza sie z `/api/alerts.count`.
- Dashboard jest read-only; nie ma przyciskow aktywnej weryfikacji ani deauth.

## Zakończenie

1. Zatrzymaj Vite i API.
2. Zachowaj tylko raporty i zanonimizowane screenshoty.
3. Usun tymczasowe DB, jezeli zawiera prywatne dane:

```bash
rm -f /tmp/wiguard_dashboard_demo.db
```

## Ryzyka

- Dashboard moze ujawnic realne SSID/BSSID na screenshotach.
- API bez auth jest lokalne; nie wystawiaj go na publiczny interfejs.
- Stary evaluation report moze mylic operatora, jesli nie opiszesz daty i datasetu.
