# 01 — Baseline fałszywych alarmów (clean / false-positive)

> Najpierw przeczytaj [concepts.md](concepts.md): false-positive rate, confusion matrix,
> profile kalibracji, monitor mode, channel hopping.

## Cel

**Zmierzyć, jak często WiGuard alarmuje, gdy żadnego ataku nie ma.** To miara zaufania:
system bezpieczeństwa, który „krzyczy" bez powodu, zostanie wyłączony i jest bezużyteczny
biznesowo. Hipoteza: na profilu `conservative` liczba alertów `evil_twin` w czystym
środowisku wynosi **0**, a wszelkie `suspicious/info` mają wyjaśnialną przyczynę (restart
AP, roaming klienta).

Wartość: pierwszy „twardy" wynik liczbowy do pracy (FP rate) i podstawa strojenia progów.
Jest tani — wystarczy normalne otoczenie, nie trzeba stawiać ataku.

## Sprzęt

- **1 laptop „sensor"** + **Alfa RTL8812AU**. To wszystko.
- Istniejące AP w otoczeniu (dom/biuro) — **niczego nie stawiasz ani nie atakujesz**.
- Opcjonalnie klient (telefon/laptop) z normalnym ruchem, by środowisko było realne.
- Oprogramowanie: `wiguard-sensor`, `wiguard-api`, `wiguard-evaluate-dataset`.

Role urządzeń:

| Urządzenie | Rola |
|---|---|
| Laptop + Alfa | pasywny sensor zapisujący stan do bazy SQLite |
| AP w otoczeniu | normalne tło (bez ingerencji) |

## Topologia

```text
WiGuard + Alfa (monitor) ))) pasywny nasłuch ))) realne AP w otoczeniu + normalni klienci
```

Nie włączaj rogue AP, deauth, spoofingu ani generatorów ruchu.

## Przygotowanie

1. Nazwy plików i kontekst (lokalizacja, pora, znane AP):
   ```bash
   RUN_ID=clean-home-$(date +%Y%m%d-%H%M)
   DB=data/evaluations/${RUN_ID}.db
   ```
2. Dla pierwszej sesji rozważ pojedynczy kanał, potem pełny hopping (różnica w pokryciu).

## Wykonanie

**Sesja MVP (2 h)** lub **produktowa (do 24 h)** z hoppingiem, logiem i retencją:
```bash
sudo .venv/bin/wiguard-sensor --duration 7200 \
  --channels 1,6,11,36,40,44,48 --dwell 1 \
  --state-path "$DB" --flush-interval 5 \
  --retention-days 7 --log-file data/evaluations/${RUN_ID}.log --quiet
```
- `--retention-days 7` trzyma bazę w ryzach przy długich runach (nowość).
- `--log-file` daje ślad audytowy (start/stop, błędy kanałów); dane JSON idą osobno.

Po zakończeniu policz alerty przez API (read-only):
```bash
.venv/bin/wiguard-api --state-path "$DB" --host 127.0.0.1 --port 8765 &
curl -fsS http://127.0.0.1:8765/api/stats   | python -m json.tool   # classification_counts
curl -fsS http://127.0.0.1:8765/api/quality | python -m json.tool   # noisy modules, FP candidates
```

**Powtórz w drugim, gęstszym środowisku** (więcej AP, roaming), jeśli masz autoryzację do
pasywnego nasłuchu — różnica dom vs. biuro wzmacnia pracę.

## Zbierane dane

- Runtime DB `data/evaluations/<run>.db` i log.
- Snapshot `/api/quality`; liczba AP, kanały, raw events, correlated alerts.
- Informacja, czy ktoś restartował/zmieniał AP w trakcie.
- Ewentualny pcap offline w `/tmp` lub `data/raw/` (nie w repo).

## Ewaluacja

Jeśli masz pcap, opisz go w manifeście wg
[manifests/clean-baseline.example.json](manifests/clean-baseline.example.json)
(`expected_classification: clean`, `attack_present: false`,
`scenario_type: clean_long_capture`) i oceń w 3 profilach:
```bash
.venv/bin/wiguard-evaluate-dataset /tmp/clean-baseline.json --profile conservative --output data/evaluations/${RUN_ID}-conservative.json
.venv/bin/wiguard-evaluate-dataset /tmp/clean-baseline.json --profile balanced  --output data/evaluations/${RUN_ID}-balanced.json
.venv/bin/wiguard-evaluate-dataset /tmp/clean-baseline.json --profile sensitive --output data/evaluations/${RUN_ID}-sensitive.json
```

### Kryteria sukcesu (co osiągnąć)
- `clean.false_positive_rate == 0.0` dla profilu `conservative`.
- Każdy alert `suspicious/info` ma wyjaśnienie (`explanation` / `top_noisy_signals`).
- Jasna różnica liczby alertów między profilami i środowiskami.

### Deliverable do pracy
- Tabela: środowisko × czas × liczba alertów (`info`/`suspicious`/`evil_twin`) → FP rate.
- Lista najgłośniejszych modułów/sygnałów (wejście do
  [07-parameter-calibration-guide.md](07-parameter-calibration-guide.md)).
- Zdanie: „W N h czystego ruchu (środowisko X) system dał K fałszywych alertów evil_twin
  na profilu conservative."

## Na co uważać

- **Czysty dom może dać 0 alertów** — dobrze, ale recenzent powie „trywialne"; zrób też
  środowisko gęste i pokaż, że dopiero `sensitive` generuje FP.
- **Restart AP** wygląda jak reset sekwencji — zanotuj znane restarty i sprawdź klasyfikację.
- **Roaming klienta** między AP o tym samym SSID może wzbudzać moduł środowiskowy.
- **Zbyt krótka sesja** → `clock_quality.aps_without_clock_estimate` sygnalizuje, że trzeba
  wydłużyć czas lub zwolnić hopping.

## Zakończenie

1. Zatrzymaj sensor/API.
2. `nmcli device status` — potwierdź `wlo1`.
3. Zapisz manifest, raporty, logi, notatki. Nie commituj realnych PCAP/DB.

## Ryzyka

- Naturalne restarty AP mogą wyglądać jak zmiana sekwencji.
- Zatłoczone środowisko generuje szum ramek zarządzania.
- Zbyt krótki capture → clock skew się nie ustabilizuje.
