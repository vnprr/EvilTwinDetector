# 04 Cloned BSSID Evil Twin Study

## Cel

Sprawdzic scenariusz mocniejszego evil twin: rogue AP rozglasza ten sam SSID i ten sam BSSID co realny AP w izolowanym labie. Hipoteza: `DuplicateBSSIDDetector` powinien wykryc dwa profile residuals/clock/sequence dla jednego BSSID, a korelacja powinna podniesc klasyfikacje do `suspicious` lub `evil_twin` po dodaniu drugiego sygnalu.

## Sprzęt

- Laptop z WiGuard i Alfa RTL8812AU.
- Realny AP labowy.
- Rogue AP na osobnym urzadzeniu z mozliwoscia ustawienia BSSID.
- Klient testowy opcjonalny.
- Izolowane srodowisko RF.

## Topologia

```text
Realny AP: SSID WG-LAB-CLONE, BSSID X, kanal 6
Rogue AP:  SSID WG-LAB-CLONE, BSSID X, kanal 6
WiGuard:   pasywny nasluch na kanale 6
```

## Przygotowanie

1. Ustaw realny AP na staly kanal.
2. Zbierz baseline realnego AP:

```bash
sudo .venv/bin/wiguard-scan --duration 900 --dwell 900 --channels 6 --features --identity-baseline data/evaluations/clone-baseline.json --identity-learn --identity-min-baseline-frames 50 --json > data/evaluations/clone-baseline-scan.json
```

3. Przygotuj rogue AP z tym samym SSID/BSSID tylko w labie. Jezeli uzywasz `hostapd`, ustaw `bssid=<LAB_BSSID>` w konfiguracji testowej, jesli sprzet/driver to obsluguje.

## Wykonanie

1. Uruchom realny AP i WiGuard.
2. Po 5 minutach wlacz rogue AP z tym samym BSSID.
3. Zbieraj minimum 20 minut na stalym kanale:

```bash
sudo .venv/bin/wiguard-sensor --duration 1200 --dwell 1200 --channels 6 --state-path data/evaluations/cloned-bssid.db --flush-interval 2 --quiet
```

4. Jezeli robisz offline PCAP:

```bash
.venv/bin/wiguard-analyze-pcap data/raw/cloned-bssid.pcap --min-clock-samples 50 > data/evaluations/cloned-bssid-analysis.json
```

## Zbierane dane

- Czy `duplicate_bssid_alerts` wystapily.
- Sygnały: `duplicate_bssid_residual_clusters`, `duplicate_bssid_clock_profile_split`, `duplicate_bssid_sequence_interleaving`, `duplicate_bssid_ie_split`, `duplicate_bssid_rssi_split`.
- Liczba probek w obu klastrach.
- RSSI realnego i rogue AP.
- Czas od wlaczenia rogue AP do pierwszego alertu, jesli obserwowany recznie.

## Ewaluacja

Manifest:

- `scenario_type`: `cloned_bssid_evil_twin`
- `expected_classification`: `suspicious` albo `evil_twin`, jesli dodano deauth lub drugi silny modul.
- `expected_modules`: `["identity_verification"]`
- `expected_signals`: `["duplicate_bssid_residual_clusters"]`

Komendy:

```bash
.venv/bin/wiguard-evaluate-dataset /tmp/cloned-bssid.json --profile conservative --output data/evaluations/cloned-bssid-conservative.json
.venv/bin/wiguard-evaluate-dataset /tmp/cloned-bssid.json --profile balanced --output data/evaluations/cloned-bssid-balanced.json
```

Interpretacja:

- `conservative` powinien miec mniej FP, ale moze potrzebowac dluzszej sesji.
- `balanced` jest lepszy do wczesnej detekcji w labie.
- Brak TSF/clock quality oznacza, ze trzeba wydluzyc capture lub zmienic dwell.

## Zakończenie

1. Najpierw zatrzymaj rogue AP.
2. Potem zatrzymaj WiGuard.
3. Przywroc realny AP do normalnego BSSID/SSID, jesli byl zmieniany.
4. Zweryfikuj, ze nie zostal aktywny zaden labowy rogue AP.

## Ryzyka

- Klonowanie BSSID poza izolowanym labem moze zaklocic cudza siec.
- Dwa AP na tym samym kanale i BSSID moga powodowac niestabilne zachowanie klientow.
- Nie kazdy adapter/driver pozwala ustawic BSSID w `hostapd`.
