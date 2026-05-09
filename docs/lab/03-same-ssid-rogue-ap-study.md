# 03 Same SSID Rogue AP Study

## Cel

Sprawdzic wykrywanie rogue AP, ktory rozglasza ten sam SSID co realny AP, ale ma inny BSSID i inny fingerprint IE/vendor. Hipoteza: Moduly `environment_anomaly` i korelacja powinny oznaczyc obcy profil jako `suspicious`, szczegolnie gdy w otoczeniu istnieja legalne AP tego samego SSID.

## Sprzęt

- Laptop z WiGuard i Alfa RTL8812AU.
- Realny AP labowy z SSID `WG-LAB`.
- Rogue AP na Raspberry Pi lub drugim laptopie z `hostapd`.
- Klient testowy opcjonalny.

## Topologia

```text
Realny AP: SSID WG-LAB, BSSID A
Rogue AP:  SSID WG-LAB, BSSID B, inny sprzet/hostapd
WiGuard:   pasywny nasluch na kanale realnego i rogue AP
```

## Przygotowanie

Na realnym AP ustaw:

- SSID: `WG-LAB`
- kanal: np. `6`
- WPA2/WPA3 zgodnie z planem badania

Na rogue AP przygotuj `hostapd` w izolowanym labie. Przykladowy plik konfiguracyjny:

```ini
interface=wlan0
driver=nl80211
ssid=WG-LAB
hw_mode=g
channel=6
auth_algs=1
wmm_enabled=1
ignore_broadcast_ssid=0
```

Uruchomienie rogue AP wykonuj tylko na wlasnym sprzecie i w izolowanym RF:

```bash
sudo hostapd /tmp/wg-lab-hostapd.conf
```

## Wykonanie

1. Start clean baseline 5 minut:

```bash
sudo .venv/bin/wiguard-sensor --duration 300 --dwell 1 --channels 6 --state-path data/evaluations/same-ssid-baseline.db --quiet
```

2. Wlacz rogue AP.

3. Start scenariusza:

```bash
sudo .venv/bin/wiguard-sensor --duration 900 --dwell 1 --channels 6 --state-path data/evaluations/same-ssid-rogue.db --flush-interval 2 --quiet
```

4. Opcjonalnie uruchom dashboard:

```bash
.venv/bin/wiguard-api --state-path data/evaluations/same-ssid-rogue.db --host 127.0.0.1 --port 8765
cd dashboard && npm run dev -- --host 127.0.0.1
```

## Zbierane dane

- BSSID realnego i rogue AP.
- IE fingerprint obu AP.
- Vendor OUIs.
- RSSI obu AP.
- `environment_alerts`.
- `correlated_alerts`.
- `/api/quality` i screenshot dashboardu po sanitizacji.

## Ewaluacja

Manifest:

- `scenario_type`: `same_ssid_rogue_ap`
- `expected_classification`: `suspicious`
- `attack_present`: `true`
- `expected_modules`: `["environment_anomaly"]`
- `expected_signals`: przynajmniej `same_ssid_ie_fingerprint_outlier`, jesli masz kilka legalnych peerow.

Komenda:

```bash
.venv/bin/wiguard-evaluate-dataset /tmp/same-ssid-rogue.json --profile balanced --output data/evaluations/same-ssid-rogue-report.json
```

Interpretacja:

- Brak alertu moze oznaczac za malo same-SSID peerow.
- W srodowisku z jednym realnym AP Module 3 moze byc slabszy; wtedy raport powinien uczciwie opisac ograniczenie.

## Zakończenie

1. Zatrzymaj `hostapd`.
2. Wylacz rogue AP.
3. Zatrzymaj WiGuard.
4. Potwierdz, ze `wlo1` jest connected.
5. Zapisz konfiguracje `hostapd` razem z raportem, ale bez prywatnych hasel.

## Ryzyka

- Same SSID w poblizu cudzych sieci moze wprowadzac zamieszanie; uzywaj jednoznacznego SSID labowego.
- Jezeli rogue AP jest zbyt blisko sensora, RSSI moze dominowac i zmienic interpretacje.
- Zbyt malo legalnych peerow ogranicza skutecznosc environment anomaly.
