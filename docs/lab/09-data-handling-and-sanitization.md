# 09 Data Handling And Sanitization

## Cel

Chronić prywatność danych RF i utrzymac repo w stanie bezpiecznym do publikacji. Hipoteza: jesli realne PCAP/DB/raporty pozostana lokalne, a do repo trafia tylko syntetyki i zanonimizowane opisy, projekt moze byc rozwijany profesjonalnie bez przypadkowego wycieku SSID/BSSID.

## Sprzęt

- Laptop z WiGuard.
- Lokalny dysk na `data/raw/` i `data/evaluations/`.
- Opcjonalnie szyfrowany katalog na dane realne.

## Topologia

To jest procedura organizacyjna, nie RF. Dotyczy wszystkich badan.

## Przygotowanie

Ustal nazewnictwo:

```text
data/raw/YYYYMMDD-scenario-location-run.pcap
data/evaluations/YYYYMMDD-scenario-profile-report.json
data/evaluations/YYYYMMDD-scenario-runtime.db
```

Przyklady:

```text
data/raw/20260509-clean-home-r1.pcap
data/evaluations/20260509-clean-home-conservative-report.json
```

## Wykonanie

1. Po kazdym badaniu zapisz metadane w manifest.
2. Nie przenos realnych PCAP do `tests/pcap_fixtures/`.
3. Nie commituj DB runtime.
4. Jezeli potrzebujesz udostepnic wynik, udostepnij raport z usunietymi SSID/BSSID albo syntetyczny fixture.
5. Do pracy/raportu uzywaj aliasow:

```text
AP_REAL_01 zamiast prawdziwego BSSID
SSID_LAB_A zamiast prywatnego SSID
```

## Zbierane dane

Zbieraj:

- manifest dataset,
- raport evaluation,
- wersje WiGuard/commita,
- profile progow,
- opis sprzetu,
- zanonimizowane tabele wynikow.

Nie zbieraj bez potrzeby:

- cudzych SSID,
- list klientow,
- adresow MAC klientow,
- screenshotow z prywatnymi nazwami sieci.

## Ewaluacja

Przed commitem uruchom:

```bash
git status --short
git diff --stat
```

Sprawdz, czy nie ma:

- `*.pcap` poza dozwolonymi synthetic fixtures,
- `*.db`,
- prywatnych JSON reportow,
- screenshotow dashboardu z realnymi SSID/BSSID.

## Zakończenie

1. Przenies prywatne dane poza repo albo do ignorowanych katalogow.
2. Zostaw w repo tylko:
   - dokumentacje,
   - example manifesty,
   - synthetic fixtures,
   - testy.
3. W dev-log wpisz, gdzie lokalnie sa dane, ale nie commituj ich.

## Ryzyka

- BSSID i SSID moga identyfikowac lokalizacje.
- PCAP moze zawierac ramki klientow.
- Raport JSON moze zawierac niezanonimizowane payloady.
- Screenshot dashboardu moze byc bardziej wrazliwy niz sam raport.
