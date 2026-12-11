# Dowody do audytu z 04.11.2026

Skrypty-sondy i ich surowe wyniki, na które powołują się części 1–5 audytu. Żaden
skrypt nie zmienia kodu aplikacji. Podmiany obiektów (monkeypatching) działają
wyłącznie w procesie sondy. Uruchamiać z katalogu głównego repozytorium.

| Plik | Co sprawdza | Polecenie | Czas |
|---|---|---|---|
| [detection_probes.py](detection_probes.py) → [detection_probes.txt](detection_probes.txt) | P1 deduplikacja zdarzeń, P2 dominanta IE z całego życia, P3 sieć dwupasmowa w detektorze środowiska, P4 enrollment przy skakaniu po kanałach, P5 zmiana kanału tam i z powrotem, P6 restart AP, P10 werdykt a wyjaśnienie, parser 6 GHz | `uv run python docs/audits/2026-11-04-dowody/detection_probes.py` | ~20 s |
| [runtime_probes.py](runtime_probes.py) → [runtime_probes.txt](runtime_probes.txt) | iniekcja CSV, `Origin` WebSocket, nagłówek `Host`, przepustowość Scapy i potoku, koszt zapisu przy 100/500 AP, pętla przy 100% błędów strojenia, status sensora po nieudanym starcie | `uv run python docs/audits/2026-11-04-dowody/runtime_probes.py` | ~6 min |
| [hopping.txt](hopping.txt) | wynik `experiments/hopping_simulation.py` | `uv run python experiments/hopping_simulation.py` | ~45 s |
| [pcap_stats.py](pcap_stats.py) | pola RadioTap, typy ramek, skew względem zegara hosta i względem TSFT karty (AP zanonimizowane) | `uv run python docs/audits/2026-11-04-dowody/pcap_stats.py NAGRANIE.pcap` | — |
| [rssi_by_tuned.py](rssi_by_tuned.py) | RSSI według kanału strojenia i kanału rozgłaszanego (odbiór z sąsiednich kanałów) | `… rssi_by_tuned.py NAGRANIE.pcap` | — |
| [seq_jumps.py](seq_jumps.py) | skąd biorą się skoki sekwencji wstecz (typy ramek po obu stronach skoku) | `… seq_jumps.py NAGRANIE.pcap` | — |

**Nagrania z karty Alfa nie są w repozytorium.** Zawierają identyfikatory sąsiednich sieci (`.gitignore` i tak wyklucza `*.pcap`). Wyniki są opisane w [części 1, §5](../2026-11-04-01-audyt-kodu-i-testow.md); AP występują tam jako `AP-xxxxxx` (pierwsze 6 znaków SHA-256 z BSSID). Żeby powtórzyć pomiary na własnej karcie (wyłącznie pasywnie):

```bash
sudo .venv/bin/wiguard scan   --duration 120 --channels 1,6,11 --save-pcap /tmp/r2.pcap --json
sudo .venv/bin/wiguard enroll --duration 120 --output /tmp/p.json --save-pcap /tmp/r3.pcap
.venv/bin/wiguard analyze /tmp/r3.pcap --profiles /tmp/p.json --json
sudo .venv/bin/wiguard sensor --duration 900 --profiles /tmp/p.json --state-path /tmp/s.db --save-pcap /tmp/r5.pcap --json
```

Przed uruchomieniem warto zapisać `dmesg -w` do pliku. W audycie dopiero log jądra pokazał reset USB karty w chwili przejścia w tryb monitor.
