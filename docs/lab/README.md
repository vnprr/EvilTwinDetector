# WiGuard Lab Playbooks

Ten katalog opisuje powtarzalne badania laboratoryjne dla WiGuard. Celem nie jest dodanie kolejnego efektownego modułu, tylko zebranie danych, zestrojenie progów i udowodnienie, ze produkt dziala wiarygodnie w kontrolowanych oraz realnych warunkach.

WiGuard pozostaje pasywnym sensorem. Alfa RTL8812AU pracuje jako karta monitorujaca, a wewnetrzne `wlo1` sluzy tylko do internetu i nie jest przelaczane. Funkcje laboratoryjne takie jak deauth sa traktowane jako zrodlo autoryzowanego ruchu testowego wykonywane poza WiGuard; WiGuard ma je wykryc, zapisac i pokazac w API/dashboardzie.

> **Zacznij od słownika:** [concepts.md](concepts.md) tłumaczy wszystkie pojęcia
> techniczne, narzędzia i biblioteki używane w eksperymentach. Pozostałe playbooki
> odwołują się do niego zamiast powtarzać definicje.

## Kolejnosc badan

1. [00 Lab Safety And Topology](00-lab-safety-and-topology.md)
2. [01 Clean Baseline Capture](01-clean-baseline-capture.md)
3. [02 Clock Skew Stability Study](02-clock-skew-stability-study.md)
4. [03 Same SSID Rogue AP Study](03-same-ssid-rogue-ap-study.md)
5. [04 Cloned BSSID Evil Twin Study](04-cloned-bssid-evil-twin-study.md)
6. [05 Deauth Storm Detection Study](05-deauth-storm-detection-study.md)
7. [06 Correlation And Ablation Study](06-correlation-and-ablation-study.md)
8. [07 Parameter Calibration Guide](07-parameter-calibration-guide.md)
9. [08 Dashboard And API Validation](08-dashboard-and-api-validation.md)
10. [09 Data Handling And Sanitization](09-data-handling-and-sanitization.md)

## Minimalny Zestaw MVP

- Czysty baseline domowy lub biurowy: minimum 2 godziny.
- Clock skew jednego znanego AP: 3 sesje po 20-30 minut.
- Same-SSID rogue AP: 3 proby, bez deauth.
- Dataset evaluation w profilach `conservative`, `balanced`, `sensitive`.
- Dashboard smoke z `/api/quality` i `/api/evaluation-summary`.

## Pelny Zestaw Produktowy

- 24h clean false-positive capture w domu/labie.
- Clean capture w zatloczonym srodowisku, jesli masz autoryzacje do pasywnego nasluchu.
- Clock skew study dla 5-10 AP, w kilku porach dnia.
- Same SSID rogue AP.
- Cloned BSSID w izolowanym labie.
- Autoryzowany deauth storm detection study na wlasnym AP.
- Correlation and ablation study z porownaniem konfiguracji modulow.

## Mapa Produktowa

| Badanie | Moduly WiGuard | Metryki | Wynik biznesowy |
|---|---|---|---|
| Clean baseline | wszystkie pasywne | false-positive rate, noisy modules | zaufanie do cichej pracy |
| Clock skew | identity verification | stabilnosc ppm, residuals, r2 | dowod unikatowosci fizycznej |
| Same SSID rogue | environment anomaly | detection rate, IE/vendor signals | wykrywanie prostych rogue AP |
| Cloned BSSID | duplicate BSSID, identity | residual clusters, sequence split | wykrywanie mocniejszego evil twin |
| Deauth study | deauth storm, correlation | frame rate, broadcast flood | wykrywanie prekursora ataku |
| Ablation | correlation | spadek skutecznosci po modulach | uzasadnienie architektury |
| Dashboard/API | runtime quality | alert count, FP candidates | gotowosc operatorska |

## Manifesty

Przykladowe manifesty:

- [clean-baseline.example.json](manifests/clean-baseline.example.json)
- [evil-twin-lab.example.json](manifests/evil-twin-lab.example.json)
- [deauth-lab.example.json](manifests/deauth-lab.example.json)

Realne PCAP pozostaja w `/tmp`, `data/raw/` albo innym prywatnym katalogu. Do repo trafia dokumentacja, syntetyczne fixture i przyklady manifestow, ale nie surowe dane z cudzymi SSID/BSSID.
