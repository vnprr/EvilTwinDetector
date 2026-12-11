# 04 — Evil Twin ze sklonowanym BSSID

> Najpierw przeczytaj [concepts.md](concepts.md): evil twin, BSSID, clock skew, rozkład
> bimodalny reszt, IE fingerprint, hostapd, macchanger, detection rate.

## Cel

**Wykryć najtrudniejszy wariant evil twina:** fałszywy AP rozgłasza **ten sam SSID i ten
sam BSSID** co prawdziwy, równolegle, na tym samym kanale. Tu zawodzą narzędzia oparte na
białej liście (BSSID się zgadza!). WiGuard ma wykryć, że za jednym BSSID kryją się **dwa
różne radia** — po dwóch profilach clock skew / reszt / sekwencji.

Hipoteza: `DuplicateBSSIDDetector` znajdzie dwa rozdzielone klastry reszt TSF dla jednego
BSSID, a po dołożeniu drugiego sygnału (RSSI/IE/sequence) korelacja podniesie klasyfikację
do `suspicious`/`evil_twin`. Flagowy scenariusz produktu i mocny wynik do pracy.

## Sprzęt

To badanie wymaga **drugiego radia (atakujący)** oprócz sensora. **Przeczytaj przed startem.**

**Urządzenie atakujące (fałszywy AP):**
- Komputer: dowolny Linux — drugi laptop, mini-PC albo **Raspberry Pi 4 (2 GB+ RAM)**.
- Karta Wi-Fi — wymagane cechy: obsługa **trybu AP/master** w `hostapd`; możliwość
  ustawienia **dowolnego BSSID/MAC** (`macchanger` / `bssid=` w hostapd); ten sam kanał co
  cel. Sprawdzone chipsety: **AR9271** (2,4 GHz), **MT7612U** (2,4/5 GHz), **RTL8812AU**
  (ustawienie BSSID bywa zależne od sterownika — przetestuj wcześniej).
- Oprogramowanie: `hostapd`, opcjonalnie `dnsmasq` (DHCP/DNS), `macchanger`, `iw`/`ip`.

**Prawdziwy AP:** twój router labowy na stałym kanale (np. 6).
**Sensor:** laptop + Alfa RTL8812AU z WiGuard.
**Środowisko:** izolacja RF (niska moc TX, osobne pomieszczenie/tłumik) — dwa AP o tym
samym BSSID poza labem zakłócają cudze sieci.

Role urządzeń:

| Urządzenie | Rola |
|---|---|
| Laptop + Alfa | pasywny sensor na stałym kanale prawdziwego AP |
| Router labowy | prawdziwy AP (SSID `WG-LAB-CLONE`, BSSID X) |
| Pi/laptop atakujący | fałszywy AP: ten sam SSID + sklonowany BSSID X |
| (opcjonalnie) telefon | klient „ofiara" — pokazuje realne przełączenie |

## Topologia

```text
Realny AP:  SSID WG-LAB-CLONE, BSSID X, kanał 6
Rogue AP:   SSID WG-LAB-CLONE, BSSID X, kanał 6   (osobne radio)
WiGuard:    pasywny nasłuch na kanale 6
```

## Przygotowanie

1. Ustaw prawdziwy AP na stały kanał. Naucz zaufanego profilu (gdy twina jeszcze nie ma):
   ```bash
   sudo .venv/bin/wiguard-scan --channels 6 --dwell 900 --duration 900 \
     --features --identity-baseline data/evaluations/clone-baseline.json \
     --identity-learn --identity-min-baseline-frames 50 --json \
     > data/evaluations/clone-baseline-scan.json
   ```
2. Na atakującym przygotuj `hostapd` z tym samym SSID i sklonowanym BSSID (minimalny
   `wg-lab-clone.conf`: `interface=wlan1`, `ssid=WG-LAB-CLONE`, `channel=6`, `hw_mode=g`,
   `bssid=<BSSID_prawdziwego_AP>`).

## Wykonanie

1. Włącz prawdziwy AP i sensor; po ~5 min uruchom fałszywy AP:
   ```bash
   # atakujący:
   sudo ip link set wlan1 down
   sudo macchanger -m <BSSID_prawdziwego_AP> wlan1
   sudo ip link set wlan1 up
   sudo hostapd /etc/hostapd/wg-lab-clone.conf
   ```
2. Zbieraj ≥ 20 min na stałym kanale:
   ```bash
   sudo .venv/bin/wiguard-sensor --channels 6 --dwell 1200 --duration 1200 \
     --state-path data/evaluations/cloned-bssid.db --flush-interval 2 \
     --log-file data/evaluations/cloned-bssid.log --quiet
   ```
3. Wariant powtarzalny: nagraj pcap (jak w [02](02-clock-skew-stability-study.md) Wariant B),
   potem `wiguard-analyze-pcap data/raw/cloned-bssid.pcap --min-clock-samples 50`.

## Zbierane dane

Czy pojawiły się `duplicate_bssid_alerts`; sygnały (`*_residual_clusters`,
`*_clock_profile_split`, `*_sequence_interleaving`, `*_rssi_split`, `*_ie_split`); liczba
próbek w obu klastrach; RSSI prawdziwego vs twina; (zgrubny) czas od włączenia twina do
pierwszego alertu.

## Ewaluacja

Manifest wg [manifests/evil-twin-lab.example.json](manifests/evil-twin-lab.example.json):
`scenario_type: cloned_bssid_evil_twin`, `expected_modules: ["identity_verification"]`,
`expected_signals: ["duplicate_bssid_residual_clusters"]`, `attack_present: true`,
`attack_start_seconds: <ok. 300>`.
```bash
.venv/bin/wiguard-evaluate-dataset /tmp/cloned-bssid.json --profile conservative --output data/evaluations/cloned-bssid-conservative.json
.venv/bin/wiguard-evaluate-dataset /tmp/cloned-bssid.json --profile balanced
```

### Kryteria sukcesu (co osiągnąć)
- `duplicate_bssid_residual_clusters` + ≥1 sygnał potwierdzający.
- Klasyfikacja co najmniej `suspicious` (a `evil_twin` po dołożeniu deauth — S4 w
  [06](06-correlation-and-ablation-study.md)).
- Detection rate (np. 5 prób) blisko 100% przy poprawnej topologii; FP w tle ~0.

### Deliverable do pracy
- Tabela prób: numer → wykryto? → sygnały → klasyfikacja → profil.
- Porównanie clock skew dwóch klastrów (dowód „dwa radia, jeden BSSID").
- Uwaga: precyzyjny time-to-detect wymaga znaczników czasu eventów (roadmap).

## Na co uważać

- **Oba radia muszą nadawać jednocześnie na jednym kanale** — bez tego nie ma dwóch klastrów.
- **Dość próbek na klaster** — domyślnie ≥30 łącznie, ≥8 na klaster; krótkie okno = brak alertu.
- **Mała moc TX** — by nie zakłócać sąsiadów i nie destabilizować klientów.
- **Sterownik atakującego** — nie każdy pozwala wymusić `bssid=`; stąd dobór AR9271/MT7612U.
- **Różne firmware** (hostapd vs router) uruchomi też `*_ie_split`.

## Zakończenie

1. **Najpierw** zatrzymaj `hostapd` i przywróć MAC karty atakującej.
2. Zatrzymaj sensor; przywróć Alfa do managed; `nmcli device status`.
3. Przywróć prawdziwy AP do normalnego BSSID/SSID, jeśli był zmieniany.

## Ryzyka

- Klonowanie BSSID poza izolacją zakłóca cudzą sieć i bywa nielegalne poza labem.
- Dwa AP o tym samym BSSID/kanale destabilizują klientów — trzymaj test krótko.
- Nie każdy adapter/driver pozwala ustawić BSSID w hostapd.
