# 00 Lab Safety And Topology

> Najpierw przeczytaj [concepts.md](concepts.md) — słownik pojęć, narzędzi i bibliotek
> używanych we wszystkich badaniach (monitor mode, TSF, clock skew, hostapd, aireplay-ng,
> PMF, profile kalibracji, config.yaml, logowanie).

## Cel

Ustalic bezpieczna, powtarzalna topologie laboratorium WiGuard. Hipoteza: jezeli kazde badanie ma te same role urzadzen, izolacje RF, nazewnictwo plikow i procedure cleanup, to wyniki detekcji mozna porownywac miedzy scenariuszami bez chaosu operacyjnego.

## Sprzęt

- Laptop/operator z repo WiGuard, Python venv i dashboardem.
- Alfa RTL8812AU jako pasywny sensor Wi-Fi.
- Wewnetrzne Wi-Fi laptopa `wlo1` tylko do internetu; nie uzywac go do monitor mode.
- Realny AP testowy, najlepiej osobny router labowy.
- Urzadzenie rogue AP: Raspberry Pi, drugi laptop albo mini PC z karta Wi-Fi i `hostapd`.
- Klient testowy: telefon lub laptop laczacy sie tylko z labowym SSID.
- Opcjonalna druga karta Wi-Fi do badan aktywnych lub zewnetrznych generatorow ruchu.
- Opcjonalny tlumik/ekranowanie albo odlegle pomieszczenie, jesli scenariusz moze zaklocac otoczenie.

## Topologia

Minimalna topologia:

```text
Internet opcjonalny
      |
  wlo1 laptopa operatora
      |
Laptop WiGuard -- USB -- Alfa RTL8812AU monitor mode
      |
  pasywny nasluch RF
      |
Realny AP labowy ---- klient testowy
      |
Rogue AP labowy, tylko w izolowanym scenariuszu
```

Zasady:

- WiGuard nie laczy sie z testowanymi AP.
- Alfa jest jedyna karta sensorowa.
- `wlo1` ma pozostac connected przez caly test.
- Ataki i zaklocenia wolno wykonywac tylko na wlasnym izolowanym AP.
- SSID labowe powinny byc jednoznaczne, np. `WG-LAB-REAL`, `WG-LAB-ROGUE`, `WG-LAB-CLONE`.

## Przygotowanie

1. Uruchom srodowisko:

```bash
cd /home/jakub/Documents/Programowanie/EvilTwinDetector
source .venv/bin/activate
```

2. Sprawdz interfejsy:

```bash
nmcli device status
iw dev
```

3. Sprawdz narzedzia:

```bash
.venv/bin/wiguard-scan --help
.venv/bin/wiguard-sensor --help
.venv/bin/wiguard-evaluate-dataset --help
```

4. Przygotuj katalogi lokalne:

```bash
mkdir -p data/raw data/evaluations .wiguard
```

5. (Nowość) Konfiguracja i logi. `config.yaml` realnie steruje teraz interfejsem, kanałami
   i progami detekcji — wartości z pliku nadpisują domyślne, a flagi CLI nadpisują plik.
   Wskaż własny plik flagą `--config PATH`. Diagnostykę zapisuj przez `--log-level` /
   `--log-file`; długie runy sensora ograniczaj flagą `--retention-days`.

## Wykonanie

Przed kazdym badaniem zapisz:

- date i godzine,
- lokalizacje labu,
- modele urzadzen,
- kanaly,
- SSID/BSSID realnego AP,
- czy rogue AP/deauth byl wlaczony,
- profil detekcji: `conservative`, `balanced`, `sensitive`.

Uruchom sensor:

```bash
sudo .venv/bin/wiguard-sensor --duration 600 --dwell 1 --channels 1,6,11 --state-path data/evaluations/lab-run.db --flush-interval 2 --quiet
```

W razie potrzeby rownolegle uruchom API i dashboard:

```bash
.venv/bin/wiguard-api --state-path data/evaluations/lab-run.db --host 127.0.0.1 --port 8765
cd dashboard && npm run dev -- --host 127.0.0.1
```

## Zbierane dane

- SQLite runtime DB z sensora.
- PCAP z pasywnego capture, jesli badanie wymaga offline replay.
- Dataset manifest JSON.
- Raport `wiguard-evaluate-dataset`.
- Screenshoty dashboardu tylko po sanitizacji SSID/BSSID.
- Notatki operatora: co wlaczono, kiedy, na jakim kanale.

## Ewaluacja

Po badaniu uruchom:

```bash
.venv/bin/wiguard-evaluate-dataset docs/lab/manifests/clean-baseline.example.json --profile conservative --output data/evaluations/lab-report.json
```

API quality:

```bash
curl -fsS http://127.0.0.1:8765/api/quality
curl -fsS http://127.0.0.1:8765/api/evaluation-summary
```

## Zakończenie

1. Zatrzymaj rogue AP i klientow testowych.
2. Zatrzymaj `wiguard-sensor`.
3. Przywroc Alfa do managed/disconnected, jesli sensor nie zrobil tego automatycznie:

```bash
sudo ip link set wlx00c0cab6d8f3 down
sudo iw dev wlx00c0cab6d8f3 set type managed
sudo ip link set wlx00c0cab6d8f3 up
nmcli device status
```

4. Potwierdz, ze `wlo1` nadal jest connected.
5. Przenies dane do `data/raw/` lub `/tmp`, nie commituj realnych PCAP.

## Ryzyka

- Nieautoryzowane testy RF moga byc nielegalne.
- Jedna karta z channel hoppingiem moze gubic beacony.
- Deauth lub rogue AP w zlym miejscu moze zaklocic cudze sieci.
- Publiczne SSID/BSSID w raportach moga byc danymi wrazliwymi.
