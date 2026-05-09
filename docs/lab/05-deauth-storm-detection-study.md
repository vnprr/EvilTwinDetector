# 05 Deauth Storm Detection Study

## Cel

Zweryfikowac, czy WiGuard pasywnie wykrywa autoryzowany, kontrolowany deauth/disassociation storm w izolowanym labie. Hipoteza: Moduł `deauth_storm` powinien emitowac `management_frame_rate_high` i `broadcast_flood`, a dashboard powinien pokazac raw events, noisy module `deauth_storm` i odpowiedni correlated alert.

## Sprzęt

- Laptop z WiGuard i Alfa RTL8812AU jako pasywny sensor.
- Wlasny AP labowy, bez klientow produkcyjnych.
- Klient testowy nalezacy do operatora.
- Osobne urzadzenie testowe/generator labowy, jezeli badanie obejmuje realne ramki deauth.
- Izolowane srodowisko RF.

## Topologia

```text
WiGuard + Alfa ))) pasywny nasluch ))) AP labowy + klient testowy
Generator labowy ))) kontrolowany ruch deauth tylko do AP labowego
```

WiGuard nie wysyla ramek deauth. Jego rola to obserwacja, detekcja, zapis i raport.

## Przygotowanie

1. Potwierdz autoryzacje i izolacje.
2. Ustaw AP labowy na jednoznaczny SSID, np. `WG-LAB-DEAUTH`.
3. Polacz klienta testowego z AP.
4. Zbierz 5 minut baseline bez deauth:

```bash
sudo .venv/bin/wiguard-sensor --duration 300 --dwell 300 --channels 6 --state-path data/evaluations/deauth-baseline.db --quiet
```

5. Zapisz parametry generatora w notatkach:

```text
tool: <LAB_DEAUTH_TOOL>
target_bssid: <LAB_AP_BSSID>
target_client: broadcast albo <LAB_CLIENT_MAC>
rate: low
duration_seconds: 10
authorization: lab-owned AP only
```

## Wykonanie

1. Uruchom WiGuard na stalym kanale:

```bash
sudo .venv/bin/wiguard-sensor --duration 600 --dwell 600 --channels 6 --state-path data/evaluations/deauth-study.db --flush-interval 1 --quiet
```

2. Po 120 sekundach baseline uruchom autoryzowany generator labowy z parametrami zapisanymi powyzej. Uzyj narzedzia zatwierdzonego dla Twojego labu; w dokumentacji WiGuard nie zapisujemy gotowej procedury do zaklocania cudzych sieci.
3. Ogranicz test do 5-10 sekund i niskiego rate.
4. Kontynuuj obserwacje 2-5 minut po zakonczeniu generatora.

## Zbierane dane

- BSSID AP i kanal.
- Parametry testu: czas startu, duration, rate, broadcast/targeted.
- `deauth_alerts`, `management_frames`, `raw_event_count`.
- `top_noisy_modules` z `/api/quality`.
- Czy klient testowy stracil polaczenie i kiedy wrocil.
- Czy AP ma PMF enabled/required, jesli znasz konfiguracje.

## Ewaluacja

Manifest:

- `scenario_type`: `deauth_storm_lab`
- `expected_classification`: `suspicious`
- `attack_present`: `true`
- `expected_modules`: `["deauth_storm"]`
- `expected_signals`: `["management_frame_rate_high", "broadcast_flood"]` dla broadcast testu.

Komenda:

```bash
.venv/bin/wiguard-evaluate-dataset /tmp/deauth-lab.json --profile conservative --output data/evaluations/deauth-lab-report.json
```

Dashboard/API:

```bash
.venv/bin/wiguard-api --state-path data/evaluations/deauth-study.db --evaluation-report data/evaluations/deauth-lab-report.json
curl -fsS http://127.0.0.1:8765/api/quality
```

Expected signals:

- `top_noisy_modules[0].name == "deauth_storm"`
- `broadcast_flood` albo `management_frame_rate_high` w noisy signals
- correlated alert `suspicious`, chyba ze dodatkowo wystapil duplicate/identity signal.

## Zakończenie

1. Natychmiast zatrzymaj generator labowy.
2. Potwierdz, ze klient testowy wrocil do AP.
3. Zatrzymaj WiGuard.
4. Zapisz parametry testu i raport.
5. Nie powtarzaj testu w poblizu cudzych sieci.

## Ryzyka

- Deauth poza wlasnym labem moze byc nielegalny i szkodliwy.
- PMF moze sprawic, ze klient nie rozlaczy sie, ale WiGuard nadal powinien widziec ramki.
- Zbyt duzy rate moze zaklocic test bardziej niz potrzeba.
- Jedna karta sensorowa na zlym kanale nie zobaczy stormu.
