# Stan projektu i środowiska

Data audytu: **2026-11-03, Europe/Warsaw**. Zakres i identyfikatory wersji: [indeks](README.md).

> **Aktualizacja po kontynuacji:** poniższy H01 i blokady radia opisują pierwszy stan środowiska. Nowy zastany DKMS uruchamia Alfę; krótkie próby live przeszły, backend z real PCAP ma125 PASS/0 SKIP. Wystąpił reconnect USB przy teście przerwania (H02). Aktualne wyniki i nadal niedostępny host Chrome: [09](09-live-hardware-followup.md). Nie przypisywać starego `Driver none` obecnej konfiguracji.

## Git i bezpieczna synchronizacja

Wykonano `git status --short --branch`, `git remote -v`, `git branch -avv`, `git fetch origin`, historię wszystkich referencji, reflog, stash, worktrees i `git fsck --no-reflogs --unreachable`. Zdalne źródło: `https://github.com/vnprr/EvilTwinDetector.git`.

| Wersja | Stan po fetch | Znaczenie |
|---|---|---|
| LOCAL `main` | `5d7b343`, ahead 2 / behind 5 względem `origin/main` | Kod w IDE, 23 zmienione/usunięte śledzone pliki i 6 nowych plików przed audytem |
| `origin/main` | `5c6f91b` | Dokumentacja i roadmapa z 26.10; kod bazuje na starszej implementacji |
| `origin/claude/thesis-review-implementation-td8t12` | `4cdcbb8` | Najnowszy kod, ostatni commit 30.10; przebudowa `fa9fa82`, modernizacja `3c1f1e3`, zapis PCAP `9b564ad`, symulacja hoppingu `4cdcbb8` |

Wspólny przodek lokalnego main i obu gałęzi zdalnych: `609b01e`. Lokalne `29402e7` i `5d7b343` zawierają etap 5A/5B i nie znajdują się w historii nowej gałęzi. Są tam m.in. playbooki `docs/lab`, ewaluator datasetowy i dodatkowe testy. Ich brak w nowym checkout nie oznacza utraty lokalnych danych.

Wybrano najnowszy kod do osobnego checkout:

```bash
git worktree add --detach /tmp/wiguard-audit-current origin/claude/thesis-review-implementation-td8t12
```

**BLOCKED — integracja do głównego katalogu:** historia jest rozbieżna, katalog zawiera niezapisane zmiany, a zlecenie zakazuje merge i nadpisywania. Fetch i izolowany checkout są zakończone; nie wykonano `pull`, stash ani przełączenia brudnego katalogu. Następny etap wymaga świadomego rozstrzygnięcia różnic, nie automatycznego przenoszenia starego planu.

Stash był pusty. `fsck` ujawnił jeden nieosiągalny blob i pięć drzew, **bez nieosiągalnego commitu**. Nie znaleziono osobnej odzyskiwalnej implementacji live deauth. Reflog pokazuje lokalne etapy majowe i bieżący fetch. Nie wykonywano GC. Nie przeszukiwano innych, niepowiązanych katalogów użytkownika: **BLOCKED — kompletność ewentualnych zewnętrznych kopii repo**, poza zakresem dostępnego checkout.

## Linux i uprawnienia

| Element | Odczyt |
|---|---|
| System | Pop!_OS 24.04 LTS, baza Ubuntu noble, x86_64 |
| Kernel | `7.2.6-76070206-generic` |
| Uprawnienia procesu | UID 0; `sudo -n true` PASS |
| Python | 3.12.3 |
| Node / npm | 22.23.4 / 10.9.9 |
| SQLite | 3.45.1 |
| Istniejące środowisko LOCAL | `.venv`, WiGuard 0.1.0 editable, Scapy 2.7.0 |
| Środowisko audytu | osobne `.venv` w worktree, `uv sync --frozen`, WiGuard 0.3.0 |
| uv | 0.13.7, zainstalowany tylko w `/tmp/wiguard-audit-tools` |

Aktualny lock dał m.in.: FastAPI 0.162.0, Pydantic 2.14.2, Starlette 1.10.0, Scapy 2.8.0, Typer 0.27.3, Rich 15.0.0, Uvicorn 0.54.0, pytest 9.2.0, Hypothesis 6.170.14, Ruff 0.17.3, mypy 2.4.1. Nie zmieniano istniejącego `.venv` użytkownika ani systemowych pakietów.

## H01 — historia pierwszego przebiegu: USB działa, inicjalizacja radia nie działa

**CONFIRMED / P0 przed badaniami RF.** `lsusb` widzi `0bda:8812`, Realtek RTL8812AU. `lsusb -t` pokazuje port USB 3-2, szybkość 480M, **Driver=[none]**. `iw dev` i `/sys/class/net` nie zawierają `wlx00c0cab6d8f3`; dostępny PHY należy do wewnętrznej karty, więc jego listy trybów nie wolno przypisać Alfie.

Moduł `rtw88_8812au` jest załadowany, in-tree, podpisany; `modinfo` zawiera alias USB `0BDA:8812` i vermagic zgodny z uruchomionym kernelem. Samo istnienie modułu nie oznacza poprawnego podpięcia urządzenia. Brak zewnętrznego sterownika RTL8812AU w `dkms status`.

Log bieżącego startu systemu:

```text
rtw88_8812au 3-2:1.0: Firmware version 52.14.0, H2C version 0
rtw88_8812au 3-2:1.0: failed to validate firmware
rtw88_8812au 3-2:1.0: failed to download firmware
rtw88_8812au 3-2:1.0: failed to setup chip efuse info
rtw88_8812au 3-2:1.0: failed to setup chip information
rtw88_8812au 3-2:1.0: probe with driver rtw88_8812au failed with error -22
```

Plik `/lib/firmware/rtw88/rtw8812a_fw.bin` istnieje, ma 27030 bajtów, należy do `linux-firmware` w wersji `20260810+system76~1788451070~24.04~1683282`. SHA-256:

```text
abdcca4e8bf76ebfba23d433de310ffefebd0ff9d01990639d4cd9602b32b71a
```

Pobrano wyłącznie do `/tmp` ten sam plik z [oficjalnego repo linux-firmware](https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware/+/refs/heads/main/rtw88/rtw8812a_fw.bin). **Rozmiar i SHA-256 są identyczne.** Nie ma podstaw, aby ogłosić uszkodzenie pliku firmware albo zalecać pobranie przypadkowego binarium. Kernel zgłasza błąd walidacji, ale dokładna przyczyna (wersja sterownika, ścieżka ładowania/initramfs, regresja, stan urządzenia) pozostaje **BLOCKED — wymaga osobnej diagnostyki z restartem/reprobe i porównaniem kerneli**. Obecny audyt nie naprawia systemu.

`rfkill` nie pokazuje blokady radia. `wlo1` pozostaje połączone; nie zmieniano jego trybu ani połączenia. Bezpieczny test `experiments/alfa_rtl8812au_monitor_tsf_check.py --preflight-only` zwrócił kod 2 i `Alfa interface ... is not present`.

**BLOCKED:** monitor/AP/managed capabilities Alfy na obecnym kernelu, nasłuch, RadioTap/RSSI/TSF/TSFT, hopping, restore na prawdziwym urządzeniu i stabilność wielogodzinna. Powód: brak interfejsu po błędzie probe. Injection nie badano i nie jest potrzebne do pasywnego Blue. Nie użyto wewnętrznego radia jako zamiennika.

Raport `docs/hardware/alfa-rtl8812au.md` opisuje udany test na **6.18.7** z 7 maja. Ma wartość historyczną; nie potwierdza działania na **7.2.6**. Najprostszy dalszy eksperyment: porównać znaną działającą parę kernel/firmware z obecną, zachować logi i hash, dopiero później oceniać DKMS. To propozycja, nie wykonana naprawa.

## Rzeczywiste funkcje

| Obszar | Status i dowód |
|---|---|
| Parser, IE, zegar, sekwencje, liczniki | IMPLEMENTED, testy i próby offline; semantyka okna/quality częściowo błędna F03–F05/F15 |
| Jawny enrollment i profile | IMPLEMENTED; roundtrip, CLI, symulacje; F22 — nadpisanie pustym wynikiem |
| Identity / duplicate / environment / deauth | IMPLEMENTED; nie tylko dokumentacja; wykryte błędy F01–F05/F14 |
| Korelacja | IMPLEMENTED; noisy-OR działa arytmetycznie; niezależność dowodów nie jest zagwarantowana |
| Sensor live | PARTIAL/UNVERIFIED RF; testy mockowane, awarie i heartbeat F06–F09 |
| Zapis surowego PCAP | IMPLEMENTED, dwa testy capture; radio BLOCKED; zapisuje wszystkie przechwycone pakiety, także niewykorzystywane przez detektor |
| Analyze / replay | IMPLEMENTED; działający CLI i demo DB; równoważność czasu niepotwierdzona i obalona dla konkretnych wejść F10 |
| SQLite / read-only API / CSV / WS | IMPLEMENTED, HTTP/WS smoke; F11–F13/F17–F19/F23 |
| Blue dashboard | IMPLEMENTED, typy/build/5 testów; przegląd źródeł, browser smoke BLOCKED |
| Ewaluator syntetyczny | IMPLEMENTED 10/10; nie bada rzeczywistej skuteczności RF ani automatycznie TTD |
| Red panel / kontroler AP / ground truth | MISSING w aktualnej gałęzi; brak tras/komponentów/sterownika Red |
| Automatyczny evaluator RF, FP/h, TTD, CI, ablacja danych | PARTIAL/MISSING: dostępny manifest i werdykty, nie cały plan badawczy |
| Active DHCP/DNS/TCP, ML, auto-containment | MISSING, świadomie poza rdzeniem; brak dowodów wdrożenia |

## Świeże bramki

| Polecenie / sprawdzenie | Wynik |
|---|---|
| `uv sync --frozen`, `npm ci` w worktree | PASS; locki bez zmian |
| `make check` | PASS: Ruff lint/format 54 pliki, Biome 25 plików, mypy 40 modułów, TS typecheck, pytest i Vitest |
| Backend pytest | **124 PASS, 1 SKIP** — brak real PCAP |
| Vitest | **5 PASS** w dwóch plikach |
| Coverage z branch tracking | **91%** łącznie; szczegóły w dowodach, nie wskaźnik poprawności algorytmów |
| `npm run build` | PASS; Vite 7.3.7, 2486 modułów; JS około 736 kB przed gzip |
| `uv build --out-dir /tmp/wiguard-audit-dist` | PASS sdist i wheel; nowy venv z wheel importuje schemat SQL i API |
| `wiguard fixtures evaluate ... --json` | **10/10** |
| `experiments/hopping_simulation.py` | PASS wykonania; przy 38 kanałach brak wykrytej burzy deauth, patrz dowody |
| Uvicorn + 17 żądań HTTP do API/OpenAPI/CSV | **17×200** na syntetycznej bazie replay |
| WebSocket `/api/live` | PASS dostarczenia 6 wpisów; obcy Origin także przyjęty (F18) |
| `npm audit` | **FAIL: 3 moderate entries**, jeden łańcuch zależności deweloperskich, F24 |
| `pip-audit` dla zależności z locka w Linux: 27 prod, 42 prod+dev | PASS w obu przebiegach: brak znanych podatności w odpowiedzi bazy; nie audytuje dowolnych przyszłych wersji ani własnej logiki |
| LOCAL `python -m unittest discover -s tests` | **69 PASS, 2 SKIP** (71 zebranych), brak real Alfa PCAP |
| LOCAL dashboard build do `/tmp/...` | PASS |
| Przegląd UI w prawdziwej przeglądarce | **BLOCKED:** `cua.getState()` → `The browser access host is unavailable`, brak dostępnej przeglądarki |

Weryfikacja end-to-end według skilla `vercel:verification`: PCAP→profile→replay→SQLite→HTTP/WS potwierdzone. Granica odpowiedź API→rzeczywisty render/interakcja w przeglądarce pozostaje BLOCKED. Vitest/build nie zastępują tego sprawdzenia. Nie zgłaszam PASS dla wyglądu, responsywności, konsoli przeglądarki ani recovery UI.
