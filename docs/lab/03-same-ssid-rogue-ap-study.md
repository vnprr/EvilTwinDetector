# 03 — Rogue AP z tym samym SSID (inny BSSID)

> Najpierw przeczytaj [concepts.md](concepts.md): rogue AP, SSID/BSSID, IE fingerprint,
> vendor OUI, environment anomaly, hostapd, detection rate.

## Cel

**Wykryć prostszego rogue AP:** rozgłasza ten sam SSID co prawdziwy, ale ma **inny BSSID**
i inny fingerprint (IE/vendor). Hipoteza: `EnvironmentAnomalyDetector` (Moduł 3) oznaczy
obcy profil jako mniejszościowy względem peerów o tym samym SSID i podniesie klasyfikację
do `suspicious` — zwłaszcza gdy istnieje kilka legalnych AP tego SSID (sieć firmowa/mesh).

Wartość: to najczęstszy „amatorski" evil twin (np. z `wifiphisher`/`airgeddon`), gdzie
atakujący nie klonuje BSSID. WiGuard wykrywa go porównaniem do otoczenia, bez whitelisty.

## Sprzęt

**Sensor:** laptop + Alfa RTL8812AU z WiGuard.
**Prawdziwy AP:** router labowy, SSID `WG-LAB`. Najlepiej **kilka** legalnych AP tego
samego SSID (mesh/dwa routery) — Moduł 3 działa tym mocniej, im więcej zgodnych peerów.
**Rogue AP:** osobne urządzenie (Raspberry Pi / drugi laptop) z kartą obsługującą **tryb
AP/master** w `hostapd` (chipsety: AR9271, MT7612U, RTL8812AU). Inny firmware niż prawdziwy
AP jest zaletą — daje wyraźny `same_ssid_ie_fingerprint_outlier`.
**Środowisko:** izolacja RF; używaj jednoznacznego SSID labowego.

Role urządzeń:

| Urządzenie | Rola |
|---|---|
| Laptop + Alfa | pasywny sensor |
| Prawdziwe AP (1–3) | legalne tło tego samego SSID |
| Rogue AP (hostapd) | obcy profil IE/vendor, inny BSSID |

## Topologia

```text
Realny AP: SSID WG-LAB, BSSID A (+ ewentualne A2, A3 tego samego SSID)
Rogue AP:  SSID WG-LAB, BSSID B, inny sprzęt/hostapd
WiGuard:   pasywny nasłuch na kanale realnego i rogue AP
```

## Przygotowanie

1. Prawdziwy AP: SSID `WG-LAB`, kanał np. 6, WPA2/WPA3 wg planu.
2. Rogue AP (`hostapd`, własny sprzęt, izolacja). Przykład `/tmp/wg-lab-hostapd.conf`:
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
   ```bash
   sudo hostapd /tmp/wg-lab-hostapd.conf
   ```

## Wykonanie

1. Baseline 5 min (bez rogue):
   ```bash
   sudo .venv/bin/wiguard-sensor --channels 6 --dwell 1 --duration 300 \
     --state-path data/evaluations/same-ssid-baseline.db --quiet
   ```
2. Włącz rogue AP, potem zbieraj scenariusz ~15 min:
   ```bash
   sudo .venv/bin/wiguard-sensor --channels 6 --dwell 1 --duration 900 \
     --state-path data/evaluations/same-ssid-rogue.db --flush-interval 2 \
     --log-file data/evaluations/same-ssid-rogue.log --quiet
   ```

## Zbierane dane

BSSID prawdziwego i rogue AP; IE fingerprint obu; vendor OUIs; RSSI obu; `environment_alerts`;
`correlated_alerts`; `/api/quality`; (po sanityzacji) screenshot dashboardu.

## Ewaluacja

Manifest wg [manifests/evil-twin-lab.example.json](manifests/evil-twin-lab.example.json):
`scenario_type: same_ssid_rogue_ap`, `attack_present: true`,
`expected_modules: ["environment_anomaly"]`,
`expected_signals: ["same_ssid_ie_fingerprint_outlier"]`.
```bash
.venv/bin/wiguard-evaluate-dataset /tmp/same-ssid-rogue.json --profile balanced --output data/evaluations/same-ssid-rogue-report.json
```

### Kryteria sukcesu (co osiągnąć)
- `same_ssid_ie_fingerprint_outlier` (lub vendor/IE-shape) na BSSID rogue AP.
- Klasyfikacja `suspicious` przy ≥3 zgodnych peerach SSID.
- FP w fazie baseline ~0.

### Deliverable do pracy
- Tabela: liczba legalnych peerów → czy rogue wykryty → siła sygnału.
- Wniosek o zależności Modułu 3 od kontekstu (silny w sieci firmowej, słabszy przy 1 AP).

## Na co uważać

- **Za mało peerów** (1 realny AP) → Moduł 3 jest słaby; opisz to uczciwie jako ograniczenie.
- **Rogue zbyt blisko sensora** → RSSI dominuje i może zmienić interpretację.
- **Identyczny firmware** rogue i prawdziwego AP → brak `ie_fingerprint_outlier`; użyj innego
  firmware (hostapd vs router).

## Zakończenie

1. Zatrzymaj `hostapd`; wyłącz rogue AP.
2. Zatrzymaj sensor; `nmcli device status` (potwierdź `wlo1`).
3. Zapisz konfigurację `hostapd` z raportem (bez prywatnych haseł).

## Ryzyka

- Ten sam SSID blisko cudzych sieci wprowadza zamieszanie — używaj SSID labowego.
- Rogue zbyt blisko sensora zaburza RSSI.
- Zbyt mało legalnych peerów ogranicza skuteczność environment anomaly.
