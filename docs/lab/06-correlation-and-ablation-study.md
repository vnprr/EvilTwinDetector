# 06 — Korelacja i badanie ablacyjne (ablation)

> Najpierw przeczytaj [concepts.md](concepts.md): korelacja modułów, detection rate,
> false-positive rate, confusion matrix, profile kalibracji.

## Cel

**Pokazać, ile wnosi każdy moduł i jak korelacja zmienia klasyfikację.** Ablacja
(ablation study) to standard w pracach naukowych: po kolei „odejmujemy" elementy systemu i
patrzymy, jak spada skuteczność — to dowód, że każdy komponent ma uzasadnienie. Hipoteza:
pojedyncze moduły dają użyteczne sygnały, ale kombinacje (`identity + deauth` lub
`identity + environment`) dają mocniejszy, biznesowo wiarygodny alert (`evil_twin`).

Jeśli okaże się, że jeden moduł wystarcza — to też cenny wynik (brzytwa Ockhama).

## Sprzęt

- Laptop z WiGuard (analiza offline — nie wymaga aktywnej topologii poza zebraniem danych).
- Komplet captureów/pcapów z badań 01, 03, 04, 05 (sensor + atakujący jak tam opisano).

Role: tu nie stawiamy nowej topologii — używamy danych z poprzednich eksperymentów.

## Topologia

Te same topologie co w [03](03-same-ssid-rogue-ap-study.md),
[04](04-cloned-bssid-evil-twin-study.md) i [05](05-deauth-storm-detection-study.md).
Zasada: każdy scenariusz powtarzalny, z osobnym manifestem.

## Przygotowanie

Zbierz zestaw scenariuszy (najlepiej po kilka powtórzeń każdego):

```text
S0 clean baseline                  (z 01)
S1 same SSID rogue AP              (z 03)
S2 cloned BSSID                    (z 04)
S3 deauth storm                    (z 05)
S4 cloned BSSID + deauth storm     (04 + 05 jednocześnie)
```

Opisz każdy capture w manifeście (`scenario_type`, `expected_classification`,
`expected_modules`, `expected_signals`, `source`, `limitations`).

## Wykonanie

Uruchom ocenę całego zestawu w trzech profilach:
```bash
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-lab-ablation.json --profile conservative --output data/evaluations/ablation-conservative.json
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-lab-ablation.json --profile balanced   --output data/evaluations/ablation-balanced.json
.venv/bin/wiguard-evaluate-dataset /tmp/wiguard-lab-ablation.json --profile sensitive  --output data/evaluations/ablation-sensitive.json
```

**Jak robimy ablację dziś (v1, uczciwie):** obecna wersja nie ma jeszcze przełącznika
`--disable-module`, więc ablację realizujemy **przez scenariusze i analizę pól raportu**:
- porównujemy scenariusze z jednym typem sygnału (S1, S2, S3) ze scenariuszem skorelowanym
  (S4) — to pokazuje przyrost pewności z korelacji;
- z pól `module_counts` i `signal_counts` widać, które moduły faktycznie zadziałały i jaki
  miały udział w każdym scenariuszu;
- klasyfikacja S4 vs S2/S3 osobno pokazuje efekt reguł korelacji.

> Roadmap: planowana flaga `--disable-module {identity,deauth,environment}` pozwoli na
> „prawdziwą" ablację (te same pcapy z wyłączanymi modułami → tabela konfiguracja×wynik).

## Zbierane dane

`summary.confusion_matrix`, `summary.module_counts`, `summary.signal_counts`,
`summary.clean.false_positive_rate`, `summary.evil_twin.detection_rate`,
`results[].observed_modules`, `results[].correlated_alerts`, `/api/evaluation-summary`.

## Ewaluacja

Porównaj: clean vs same-SSID rogue; duplicate bez deauth vs duplicate + deauth; deauth-only
vs skorelowany duplicate+deauth; conservative vs balanced vs sensitive.

### Kryteria sukcesu (co osiągnąć)
- S4 (duplicate + deauth) klasyfikowane wyżej (`evil_twin`) niż S2/S3 osobno → korelacja działa.
- Deauth-only często tylko `suspicious` → to OK (deauth sam w sobie nie przesądza ataku).
- Clean (S0) bez false positives na profilu produkcyjnym.
- Tabela: scenariusz → moduły, które zadziałały → klasyfikacja → profil.

### Deliverable do pracy
- Tabela ablacyjna (scenariusz × moduły × klasyfikacja × profil) + wniosek o niezbędności
  modułów i wartości korelacji.

## Zakończenie

1. Zapisz raporty trzech profili.
2. Wpisz w dev-log, który moduł generował najwięcej sygnałów i jaki profil rekomendujesz.

## Ryzyka

- Bez powtórzeń ablacja bywa anegdotyczna — rób po kilka prób na scenariusz.
- Jeden capture na scenariusz nie wystarcza do decyzji biznesowej.
- Brak przełączników modułowych ogranicza precyzję ablacji v1 (patrz roadmap wyżej).
