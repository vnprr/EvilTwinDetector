# 05 — Detekcja deauth storm (+ weryfikacja PMF)

> Najpierw przeczytaj [concepts.md](concepts.md): deauth/disassoc flood, broadcast vs
> unicast, PMF/802.11w, aireplay-ng, injection, detection rate.
>
> WiGuard jest **pasywny** — nigdy nie wysyła deauth. Deauth generuje **osobne narzędzie**
> (`aireplay-ng`) jako autoryzowany bodziec laboratoryjny na **własnym AP**.

## Cel

**Sprawdzić, czy Moduł 2 (`deauth_storm`) wykrywa zalew ramek deauth** — typowy prekursor
evil twina. Dodatkowo zbadać zachowanie przy **PMF/802.11w**, gdzie flood jest blokowany po
stronie klienta, ale ramki nadal lecą w eterze i WiGuard powinien je policzyć.

Wartość: wczesne ostrzeżenie „ktoś próbuje rozłączyć klientów" + materiał do scenariusza
korelacji S4 (deauth + twin → `evil_twin`).

## Sprzęt

**Urządzenie generujące deauth (atakujący):**
- Komputer: dowolny Linux (drugi laptop / Raspberry Pi / mini-PC).
- Karta Wi-Fi — wymagana cecha: obsługa **INJECTION** (nie tylko monitor). Chipsety:
  **AR9271** (wzorcowa), **RTL8812AU**, **MT7612U**. Weryfikacja:
  `sudo aireplay-ng --test wlan1mon`.
- Oprogramowanie: pakiet **aircrack-ng** (`aireplay-ng`, `airmon-ng`), `iw`.

**Prawdziwy AP (cel):** twój AP labowy (`WG-LAB-DEAUTH`) na stałym kanale, bez klientów
produkcyjnych. Do testu PMF: drugi profil/AP z **WPA3 lub WPA2 + PMF=Required**.
**Sensor:** laptop + Alfa RTL8812AU, na **tym samym kanale** co cel.
**Klient:** telefon/laptop operatora połączony z AP (by zaobserwować rozłączenie).

Role urządzeń:

| Urządzenie | Rola |
|---|---|
| Laptop + Alfa | pasywny sensor liczący ramki deauth/disassoc |
| AP labowy | cel ataku (własny) |
| Atakujący (injection) | generuje kontrolowany deauth flood |
| Klient | ofiara — pokazuje skutek (rozłączenie / odporność z PMF) |

## Topologia

```text
WiGuard + Alfa ))) pasywny nasłuch ))) AP labowy + klient testowy
Atakujący (injection) ))) kontrolowany deauth ))) tylko do AP labowego
```

## Przygotowanie

1. Potwierdź autoryzację i izolację; ustaw AP labowy na jednoznaczny SSID `WG-LAB-DEAUTH`.
2. Połącz klienta testowego z AP.
3. Zapisz parametry planowanego ataku (cel BSSID, broadcast/unicast, rate, czas).

## Wykonanie

1. **Baseline + okno ataku w jednym runie** sensora (stały kanał):
   ```bash
   sudo .venv/bin/wiguard-sensor --channels 6 --dwell 600 --duration 600 \
     --state-path data/evaluations/deauth-study.db --flush-interval 1 \
     --log-file data/evaluations/deauth-study.log --quiet
   ```
2. **Atakujący** (osobne urządzenie), po ~2 min baseline:
   ```bash
   sudo airmon-ng start wlan1
   sudo iw dev wlan1mon set channel 6
   sudo aireplay-ng --test wlan1mon                       # potwierdź injection
   sudo aireplay-ng --deauth 0 -a <BSSID_AP_labowego> wlan1mon   # broadcast; Ctrl-C po ~30 s
   # wariant celowany: dodaj  -c <MAC_klienta>
   ```
3. **Powtórz na AP z PMF=Required** — klient nie powinien się rozłączyć, ale WiGuard i tak
   policzy ramki (pokazuje wartość PMF i poprawność detekcji niezależnie od skutku).

## Zbierane dane

BSSID i kanał celu; parametry ataku (start, czas, rate, broadcast/unicast);
`deauth_alerts`, `management_frames`, `raw_event_count`; `top_noisy_modules`; czy/kiedy
klient stracił i odzyskał połączenie; status PMF AP.

## Ewaluacja

Manifest wg [manifests/deauth-lab.example.json](manifests/deauth-lab.example.json):
`scenario_type: deauth_storm_lab`, `attack_present: true`,
`expected_modules: ["deauth_storm"]`,
`expected_signals: ["management_frame_rate_high", "broadcast_flood"]`.
```bash
.venv/bin/wiguard-evaluate-dataset /tmp/deauth-lab.json --profile conservative --output data/evaluations/deauth-lab-report.json
.venv/bin/wiguard-api --state-path data/evaluations/deauth-study.db --evaluation-report data/evaluations/deauth-lab-report.json &
curl -fsS http://127.0.0.1:8765/api/quality | python -m json.tool
```

### Kryteria sukcesu (co osiągnąć)
- `management_frame_rate_high` (i `broadcast_flood` dla broadcastu) obecne w czasie ataku.
- `top_noisy_modules[0].name == "deauth_storm"` w oknie ataku; brak w baseline.
- Wyznaczony empirycznie próg deauth/s, powyżej którego moduł alarmuje.

### Deliverable do pracy
- Tabela: faza (baseline/atak) × rate × wykryte sygnały × klasyfikacja.
- Porównanie AP bez PMF vs z PMF (skutek u klienta vs detekcja ramek).
- Wejście do scenariusza S4 (deauth + twin) w [06](06-correlation-and-ablation-study.md).

## Na co uważać

- **Ten sam kanał** sensora i celu — inaczej sensor nie zobaczy stormu.
- **Krótko i nisko** — 5–30 s, niski rate; deauth realnie rozłącza klientów.
- **Tylko własny AP** — atak na cudzą sieć jest nielegalny i szkodliwy.
- **PMF** — przy WPA3 klient się nie rozłączy; to nie brak detekcji (ramki są liczone).
- **Broadcast vs unicast** — sprawdź rozróżnienie (`broadcast_flood` vs `targeted_unicast_burst`).

## Zakończenie

1. Natychmiast zatrzymaj `aireplay-ng`; `sudo airmon-ng stop wlan1mon`.
2. Potwierdź, że klient wrócił do AP.
3. Zatrzymaj sensor; przywróć Alfa do managed; `nmcli device status`.

## Ryzyka

- Deauth poza własnym labem bywa nielegalny i szkodliwy.
- Zbyt duży rate zakłóca test bardziej niż trzeba.
- Jedna karta sensorowa na złym kanale nie zobaczy stormu.
