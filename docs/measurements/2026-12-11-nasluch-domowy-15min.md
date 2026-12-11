# Pasywny nasłuch w domu, 15 min — 11.12.2026

Cel: sprawdzić, czy po poprawkach przechwytywania i enrollmentu sensor działa na
prawdziwej karcie i nie zgłasza alarmów na własnej sieci (audyt 04.11: 4 fałszywe
alerty w 15 min, w tym 2× `suspicious` na radiach własnego routera).

To jest **sprawdzian działania**, a nie pomiar FP/h do pracy: jedno środowisko
(dom, 8 BSSID w zasięgu), jeden przebieg, 15 min, bez ataku.

## Środowisko

| | |
|---|---|
| Karta | Alfa RTL8812AU `0bda:8812`, `wlx00c0cab6d8f3`, sterownik `rtw_8812au`, firmware 52.14.0 |
| System | Pop!_OS 24.04, jądro `7.2.6-76070206-generic` |
| Wi-Fi hosta | `wlo1`, połączone przez cały czas (nie było zmieniane) |
| Sieć chroniona | `UPC257567143`, dwa radia: `d4:72:26:c2:de:66` (kanał 11), `d4:72:26:c4:de:66` (kanał 36) |

## Przebieg

```bash
cd backend
# 1. Enrollment (kod: commit dbc5909), 120 s na kanałach sieci
sudo .venv/bin/python -m wiguard enroll --duration 120 --ssid UPC257567143 \
    --channels 11,36 --output profiles.json --save-pcap enroll.pcap
# 2. Sensor (kod: commit dbc5909), 900 s
sudo .venv/bin/python -m wiguard sensor --duration 900 --channels 11,36 \
    --profiles profiles.json --state-path benign15.db --save-pcap benign15.pcap
# 3. Te same ramki ponownie, kodem z poprawką sekwencji (commit 77b9005 i nowszy)
.venv/bin/python -m wiguard replay benign15.pcap --profiles profiles.json \
    --state-path benign15-newcode.db
```

Nagrań nie ma w repozytorium: zawierają nazwy i adresy MAC sieci sąsiadów.

## Wyniki

| | Wartość |
|---|---|
| Enrollment | oba radia sieci zapisane: 226 i 578 ramek, skew −8,5 i −8,9 ppm |
| Przechwytywanie | 126 782 pakiety, 12 544 beacony, 137 odpowiedzi na sondowanie, 1588 przełączeń kanału, 0 nieudanych, 0 ponownych wejść w tryb monitor, kod wyjścia 0 |
| Resety USB karty (`dmesg`) | 0 |
| Alerty, kod z commitu dbc5909 | 2× `info` 0,42 (`sequence_backward_jump`) na obu radiach `UPC257567143`; 0× `suspicious` |
| Alerty po ponownym odtworzeniu tym samym nagraniem, kod z poprawką sekwencji | 0 |

Dwa alerty `info` pochodziły z mieszania liczników sekwencji beaconów i odpowiedzi
na sondowanie (audyt 04.11, P0-3). Od commitu 77b9005 skoki sekwencji liczone są
tylko z beaconów; to samo nagranie nie daje już żadnego alertu.

## Ograniczenia

- Jeden 15-minutowy przebieg w jednym, rzadkim środowisku radiowym nie pozwala
  szacować FP/h. Do pracy potrzebne są sesje N1–N6 z rozdziału 5.
- Poprawkę sekwencji sprawdzono na tym samym nagraniu, na którym zauważono
  problem. Potrzebny jest sprawdzian na nowym, niezależnym nagraniu.
- Karta nie zresetowała się w tym przebiegu, ale audyt z 04.11 zanotował 315
  resetów w 14 h. Obsługę resetu (ponowne wejście w tryb monitor albo błąd)
  sprawdzono tylko testami z atrapą adaptera.
