# Polecenia, wyniki i reprodukcje

> **Historia dowodowa pierwszego przebiegu:** poniższe124 PASS/1 SKIP, 9 plików i blokada radia dotyczą tamtego uruchomienia. W kontynuacji powstał dziesiąty raport z real PCAP i125 PASS/0 SKIP: [09](09-live-hardware-followup.md). Starszych logów nie zastępujemy nowymi liczbami.

Kod badany: **4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0** w `/tmp/wiguard-audit-current`.
Wyniki pochodzą z uruchomień 2026-11-03. Są to dane audytu, nie testy radiowe.
Skrypty A/B nie zmieniają źródeł aplikacji, używają danych syntetycznych, mocków i tymczasowych baz.

## Odtworzenie środowiska i bramek

```bash
# Oddzielny checkout, bez operacji na lokalnym WIP:
git fetch origin
git worktree add --detach /tmp/wiguard-audit-current 4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0
cd /tmp/wiguard-audit-current
uv sync --frozen
(cd dashboard && npm ci)
make check
(cd dashboard && npm run build)
uv build --out-dir /tmp/wiguard-audit-dist
uv run wiguard fixtures evaluate tests/pcap_fixtures/synthetic/manifest.json --json
uv run python experiments/hopping_simulation.py
# Generowanie kontraktu do /tmp, bez przepisywania pliku źródłowego:
(cd dashboard && node_modules/.bin/openapi-typescript openapi.json -o /tmp/wiguard-audit-schema.d.ts)
cmp dashboard/src/api/schema.d.ts /tmp/wiguard-audit-schema.d.ts
# Osobny pomiar gałęzi/pokrycia:
uv run --with coverage coverage run --branch --data-file=/tmp/wiguard-audit.coverage --source=src/wiguard -m pytest
uv run --with coverage coverage report --data-file=/tmp/wiguard-audit.coverage -m
```

W istniejącym worktree nie powtarzać `git worktree add`; użyć jego katalogu.
W sesji uv znajdował się w `/tmp/wiguard-audit-tools/bin/uv`, a `make check` dostał ten katalog w PATH.
Fresh wheel zainstalowano do oddzielnego `/tmp/wiguard-audit-wheel-env`; import `wiguard.runtime.database.SCHEMA` i `create_app` zakończył się PASS. SQL ma 2440 znaków. Nie instalowano wheel do środowiska użytkownika.

## Make check — rzeczywisty log

```text
uv run ruff check src tests
All checks passed!
uv run ruff format --check src tests
54 files already formatted
cd dashboard && npm run lint

> wiguard-dashboard@0.3.0 lint
> biome check .

Checked 25 files in 13ms. No fixes applied.
uv run mypy
Success: no issues found in 40 source files
cd dashboard && npm run typecheck

> wiguard-dashboard@0.3.0 typecheck
> tsc --noEmit -p tsconfig.json && tsc --noEmit -p tsconfig.node.json

uv run pytest
........................................................................ [ 57%]
...........................................s.........                    [100%]
124 passed, 1 skipped in 16.28s
cd dashboard && npm test

> wiguard-dashboard@0.3.0 test
> vitest run


 RUN  v5.0.5 /tmp/wiguard-audit-current/dashboard


 Test Files  2 passed (2)
      Tests  5 passed (5)
   Start at  17:31:07
   Duration  731ms (environment 83%, import 8%, transform 5%, tests 3%, worker 1%)
```

## Build dashboardu

```text

> wiguard-dashboard@0.3.0 build
> npm run typecheck && vite build


> wiguard-dashboard@0.3.0 typecheck
> tsc --noEmit -p tsconfig.json && tsc --noEmit -p tsconfig.node.json

vite v7.3.7 building client environment for production...
transforming...
✓ 2486 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   0.47 kB │ gzip:   0.29 kB
dist/assets/index-C3mzuErE.css    7.71 kB │ gzip:   2.28 kB
dist/assets/charts-BLR2AvBM.js  365.53 kB │ gzip: 109.33 kB
dist/assets/index-R7b42MEx.js   370.46 kB │ gzip: 117.75 kB
✓ built in 2.85s
```

## Build pakietu — końcówka logu

```text
adding 'wiguard-0.3.0.dist-info/METADATA'
adding 'wiguard-0.3.0.dist-info/WHEEL'
adding 'wiguard-0.3.0.dist-info/entry_points.txt'
adding 'wiguard-0.3.0.dist-info/top_level.txt'
adding 'wiguard-0.3.0.dist-info/RECORD'
removing build/bdist.linux-x86_64/wheel
Successfully built /tmp/wiguard-audit-dist/wiguard-0.3.0.tar.gz
Successfully built /tmp/wiguard-audit-dist/wiguard-0.3.0-py3-none-any.whl
```

## Pokrycie backendu z gałęziami

```text
Name                                   Stmts   Miss Branch BrPart  Cover   Missing
----------------------------------------------------------------------------------
src/wiguard/__init__.py                    1      0      0      0   100%
src/wiguard/analysis.py                   16      0      4      0   100%
src/wiguard/api/__init__.py                2      0      0      0   100%
src/wiguard/api/app.py                    20      0      0      0   100%
src/wiguard/api/routes.py                138     11     14      1    92%   80-81, 165-166, 178->181, 183, 198-201, 206-208, 217-218
src/wiguard/api/schemas.py               115      0      0      0   100%
src/wiguard/capture/__init__.py            3      0      0      0   100%
src/wiguard/capture/adapter.py            52     37     24      0    20%   24-25, 28-39, 42-44, 47-51, 55-56, 59-66, 70, 74-79
src/wiguard/capture/engine.py             75     12     24      6    80%   35, 83-86, 88, 90, 99-101, 105->107, 108, 120
src/wiguard/cli/__init__.py                2      0      0      0   100%
src/wiguard/cli/commands.py              118     33     16      5    70%   78, 119-124, 140-150, 182-187, 194, 245-254, 260-262, 276, 280, 301-302
src/wiguard/cli/report.py                 66      4     26      3    92%   59, 64-65, 88
src/wiguard/config.py                    146      2     20      0    99%   212-213
src/wiguard/correlation.py               104      0     34      0   100%
src/wiguard/detection/__init__.py          7      0      0      0   100%
src/wiguard/detection/deauth.py           57      1     16      2    96%   68->65, 125
src/wiguard/detection/duplicate.py       122      7     38      8    91%   61, 112->111, 152, 184, 196, 208, 243, 255
src/wiguard/detection/environment.py      76      6     30      6    89%   98, 101, 121, 153, 166, 185
src/wiguard/detection/events.py           41      0      0      0   100%
src/wiguard/detection/identity.py         57      1     22      1    97%   108
src/wiguard/detection/profiles.py         45      0      2      0   100%
src/wiguard/evaluation/__init__.py         4      0      0      0   100%
src/wiguard/evaluation/fixtures.py        27      0      0      0   100%
src/wiguard/evaluation/runner.py          43      0      2      0   100%
src/wiguard/evaluation/synthetic.py       71      0      6      0   100%
src/wiguard/features/__init__.py           8      0      0      0   100%
src/wiguard/features/clock.py             55      3     12      3    91%   51, 82, 84
src/wiguard/features/disruption.py        60      0      6      2    97%   79->81, 81->83
src/wiguard/features/frames.py           107      4     28      4    94%   74, 98, 171, 178
src/wiguard/features/ie.py                31      1      2      0    97%   51
src/wiguard/features/profile.py          102      4     16      5    92%   95->97, 97->100, 100->102, 102->104, 109->exit, 170-171, 174, 177
src/wiguard/features/sequence.py          46      0     10      0   100%
src/wiguard/features/timing.py            38      0      6      1    98%   40->42
src/wiguard/pipeline.py                   74      1     10      3    95%   124->126, 135, 138->exit
src/wiguard/runtime/__init__.py            6      0      0      0   100%
src/wiguard/runtime/database.py           46      0      2      0   100%
src/wiguard/runtime/reader.py             52      0      6      0   100%
src/wiguard/runtime/replay.py             28      0      6      0   100%
src/wiguard/runtime/sensor.py             46     30      6      0    31%   37-42, 47-64, 67-96
src/wiguard/runtime/writer.py             94      1     14      1    98%   37, 47->49
----------------------------------------------------------------------------------
TOTAL                                   2201    158    402     51    91%
```

## Wynik testów LOCAL (starsze źródła, nie ten sam backend)

```text
..ss..........config file /nonexistent/wiguard-xyz.yaml not found; using defaults
.........................................................
----------------------------------------------------------------------
Ran 71 tests in 4.092s

OK (skipped=2)
```

## Build LOCAL — końcówka

```text

(!) outDir /tmp/wiguard-audit-old-dashboard-dist is not inside project root and will not be emptied.
Use --emptyOutDir to override.

rendering chunks...
computing gzip size...
../../../../../../tmp/wiguard-audit-old-dashboard-dist/index.html                   0.41 kB │ gzip:   0.28 kB
../../../../../../tmp/wiguard-audit-old-dashboard-dist/assets/index-DZ4FW80i.css    6.86 kB │ gzip:   2.12 kB
../../../../../../tmp/wiguard-audit-old-dashboard-dist/assets/index-B4YeJ21j.js   571.13 kB │ gzip: 174.39 kB

(!) Some chunks are larger than 500 kB after minification. Consider:
- Using dynamic import() to code-split the application
- Use build.rollupOptions.output.manualChunks to improve chunking: https://rollupjs.org/configuration-options/#output-manualchunks
- Adjust chunk size limit for this warning via build.chunkSizeWarningLimit.
✓ built in 2.26s
```

## Symulacja hoppingu — wyniki syntetyczne, nie pomiar RF

```text
Twin from 60 s, deauth storm from 120 s; hop slot = 0.05 s settle + 0.5 s dwell.

no hopping (every frame): heard 5859 home beacons, 5273 twin beacons, 3000 deauth frames
     65.2 s  alert_opened     02:de:ad:be:ef:01  HomeNet (02:de:ad:be:ef:01) is not an enrolled AP, yet advertises a trusted network name. Worth checking.
    125.4 s  alert_escalated  02:de:ad:be:ef:01  HomeNet (02:de:ad:be:ef:01) is not an enrolled AP, yet advertises a trusted network name and appeared while clients of the same network on 00:11:22:aa:00:01 were being disconnected. Independent signals agree: this is likely an Evil Twin.
    125.4 s  alert_opened     00:11:22:aa:00:01  HomeNet (00:11:22:aa:00:01) has its clients disconnected by a deauthentication storm. Worth checking.

3 channels (1, 6, 11): heard 1777 home beacons, 1596 twin beacons, 900 deauth frames
     67.0 s  alert_opened     02:de:ad:be:ef:01  HomeNet (02:de:ad:be:ef:01) is not an enrolled AP, yet advertises a trusted network name. Worth checking.
    127.9 s  alert_escalated  02:de:ad:be:ef:01  HomeNet (02:de:ad:be:ef:01) is not an enrolled AP, yet advertises a trusted network name and appeared while clients of the same network on 00:11:22:aa:00:01 were being disconnected. Independent signals agree: this is likely an Evil Twin.
    127.9 s  alert_opened     00:11:22:aa:00:01  HomeNet (00:11:22:aa:00:01) has its clients disconnected by a deauthentication storm. Worth checking.

38 channels (default): heard 142 home beacons, 126 twin beacons, 75 deauth frames
    107.3 s  alert_opened     02:de:ad:be:ef:01  HomeNet (02:de:ad:be:ef:01) is not an enrolled AP, yet advertises a trusted network name. Worth checking.
```

Przy 38 kanałach: 142 beacony real AP, 126 twin, 75 deauth i tylko alert suspicious w107.3s (twin od60s).
Przy3 kanałach: 1777/1596/900 i eskalacja127.9s (burza od120s).
Symulacja pomija straty i narzut poleceń iw; to konkretny model, nie gwarantowana granica dla każdego RF.
Nie wolno zamieniać tych liczb w empiryczną skuteczność urządzenia.

## 17 odpowiedzi HTTP po rzeczywistym uruchomieniu Uvicorn

```json
[
  {
    "path": "/api/health",
    "status": 200,
    "bytes": 82,
    "type": "application/json"
  },
  {
    "path": "/api/stats",
    "status": 200,
    "bytes": 200,
    "type": "application/json"
  },
  {
    "path": "/api/sensor",
    "status": 200,
    "bytes": 475,
    "type": "application/json"
  },
  {
    "path": "/api/config",
    "status": 200,
    "bytes": 1568,
    "type": "application/json"
  },
  {
    "path": "/api/trusted-profiles",
    "status": 200,
    "bytes": 354,
    "type": "application/json"
  },
  {
    "path": "/api/aps",
    "status": 200,
    "bytes": 774,
    "type": "application/json"
  },
  {
    "path": "/api/aps/02:de:ad:be:ef:01",
    "status": 200,
    "bytes": 3035,
    "type": "application/json"
  },
  {
    "path": "/api/aps/02:de:ad:be:ef:01/metrics",
    "status": 200,
    "bytes": 944,
    "type": "application/json"
  },
  {
    "path": "/api/aps/02:de:ad:be:ef:01/timeline",
    "status": 200,
    "bytes": 935,
    "type": "application/json"
  },
  {
    "path": "/api/alerts",
    "status": 200,
    "bytes": 2935,
    "type": "application/json"
  },
  {
    "path": "/api/alerts/1",
    "status": 200,
    "bytes": 2751,
    "type": "application/json"
  },
  {
    "path": "/api/events",
    "status": 200,
    "bytes": 2261,
    "type": "application/json"
  },
  {
    "path": "/api/timeline",
    "status": 200,
    "bytes": 1621,
    "type": "application/json"
  },
  {
    "path": "/api/export/alerts.csv",
    "status": 200,
    "bytes": 777,
    "type": "text/csv; charset=utf-8"
  },
  {
    "path": "/api/export/aps.csv",
    "status": 200,
    "bytes": 452,
    "type": "text/csv; charset=utf-8"
  },
  {
    "path": "/api/export/events.csv",
    "status": 200,
    "bytes": 391,
    "type": "text/csv; charset=utf-8"
  },
  {
    "path": "/openapi.json",
    "status": 200,
    "bytes": 26084,
    "type": "application/json"
  }
]
```

## WebSocket z obcym Origin (B10)

```text
B10: Origin https://untrusted.example accepted; timeline entries received: 6
```

API uruchomiono na loopback `127.0.0.1:18765`, bez radia:

```bash
.venv/bin/wiguard enroll --pcap tests/pcap_fixtures/synthetic/enroll_home.pcap --output /tmp/wiguard-audit-demo/profiles.json
.venv/bin/wiguard replay tests/pcap_fixtures/synthetic/classic_evil_twin.pcap --profiles /tmp/wiguard-audit-demo/profiles.json --state-path /tmp/wiguard-audit-demo/state.db --step 1
.venv/bin/wiguard api --profiles /tmp/wiguard-audit-demo/profiles.json --state-path /tmp/wiguard-audit-demo/state.db --port 18765
```

Zwykły WS i WS z obcym Origin odebrały po6 wpisów. Dane są wyłącznie syntetyczne.
Test przeglądarki: `cua.getState()` zwróciło `apps:[]`, `browsers:[]`, błąd `The browser access host is unavailable`.
**BLOCKED**: nie wykonano zastępczego render testu i nie zgłoszono browser PASS.

## Sprzęt — log ograniczony do potrzeb audytu

```text
$ uname -r
7.2.6-76070206-generic


$ lsusb -d 0bda:8812
Bus 003 Device 002: ID 0bda:8812 Realtek Semiconductor Corp. RTL8812AU 802.11a/b/g/n/ac 2T2R DB WLAN Adapter


$ lsusb -t
/:  Bus 001.Port 001: Dev 001, Class=root_hub, Driver=xhci_hcd/1p, 480M
/:  Bus 002.Port 001: Dev 001, Class=root_hub, Driver=xhci_hcd/1p, 20000M/x2
/:  Bus 003.Port 001: Dev 001, Class=root_hub, Driver=xhci_hcd/12p, 480M
    |__ Port 002: Dev 002, If 0, Class=Vendor Specific Class, Driver=[none], 480M
    |__ Port 004: Dev 003, If 0, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 004: Dev 003, If 1, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 006: Dev 004, If 0, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 006: Dev 004, If 1, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 006: Dev 004, If 2, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 006: Dev 004, If 3, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 008: Dev 005, If 0, Class=Video, Driver=uvcvideo, 480M
    |__ Port 008: Dev 005, If 1, Class=Video, Driver=uvcvideo, 480M
    |__ Port 008: Dev 005, If 2, Class=Video, Driver=uvcvideo, 480M
    |__ Port 008: Dev 005, If 3, Class=Video, Driver=uvcvideo, 480M
    |__ Port 008: Dev 005, If 4, Class=Application Specific Interface, Driver=[none], 480M
    |__ Port 009: Dev 006, If 0, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 009: Dev 006, If 1, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 009: Dev 006, If 2, Class=Human Interface Device, Driver=usbhid, 12M
    |__ Port 010: Dev 007, If 0, Class=Wireless, Driver=btusb, 12M
    |__ Port 010: Dev 007, If 1, Class=Wireless, Driver=btusb, 12M
/:  Bus 004.Port 001: Dev 001, Class=root_hub, Driver=xhci_hcd/4p, 10000M


$ modinfo -F vermagic rtw88_8812au
7.2.6-76070206-generic SMP preempt mod_unload modversions 


$ modinfo -F filename rtw88_8812au
/lib/modules/7.2.6-76070206-generic/kernel/drivers/net/wireless/realtek/rtw88/rtw88_8812au.ko.zst


$ lsmod
rtw88_8812au           12288  0
rtw88_8812a            57344  1 rtw88_8812au
rtw88_88xxa            53248  1 rtw88_8812a
rtw88_usb              28672  1 rtw88_8812au
rtw88_core            364544  3 rtw88_88xxa,rtw88_usb,rtw88_8812a
mac80211             1961984  3 iwlmvm,rtw88_core,rtw88_usb
cfg80211             1593344  4 iwlmvm,rtw88_core,iwlwifi,mac80211

$ rfkill list
0: hci0: Bluetooth
	Soft blocked: no
	Hard blocked: no
1: asus-wlan: Wireless LAN
	Soft blocked: no
	Hard blocked: no
2: asus-bluetooth: Bluetooth
	Soft blocked: no
	Hard blocked: no
3: phy0: Wireless LAN
	Soft blocked: no
	Hard blocked: no


$ dpkg-query -W linux-firmware
linux-firmware	20260810+system76~1788451070~24.04~1683282


$ sha256sum /lib/firmware/rtw88/rtw8812a_fw.bin
abdcca4e8bf76ebfba23d433de310ffefebd0ff9d01990639d4cd9602b32b71a  /lib/firmware/rtw88/rtw8812a_fw.bin


$ dmesg --ctime
[Tue Nov  3 16:42:51 2026] rtw88_8812au 3-2:1.0: Firmware version 52.14.0, H2C version 0
[Tue Nov  3 16:42:51 2026] rtw88_8812au 3-2:1.0: failed to validate firmware
[Tue Nov  3 16:42:51 2026] rtw88_8812au 3-2:1.0: failed to download firmware
[Tue Nov  3 16:42:51 2026] rtw88_8812au 3-2:1.0: failed to setup chip efuse info
[Tue Nov  3 16:42:51 2026] rtw88_8812au 3-2:1.0: failed to setup chip information
[Tue Nov  3 16:42:51 2026] rtw88_8812au 3-2:1.0: probe with driver rtw88_8812au failed with error -22
[Tue Nov  3 16:42:51 2026] usbcore: registered new interface driver rtw88_8812au
```

## Bezpieczny preflight-only

```text
{
  "ok": false,
  "phase": "preflight",
  "error": "Alfa interface wlx00c0cab6d8f3 is not present"
}
```

Oryginalny firmware i oficjalny upstream pobrany do /tmp miały identyczne27030 bajtów i SHA-256
`abdcca4e8bf76ebfba23d433de310ffefebd0ff9d01990639d4cd9602b32b71a`.
Nie nadpisywano pliku systemowego, nie przeładowywano sterownika i nie restartowano urządzenia.

## Engine requirements odczytane z zainstalowanych pakietów

```text
vite 7.3.7 {'node': '^20.19.0 || >=22.12.0'}
vitest 5.0.5 {'node': '^22.12.0 || ^24.0.0 || >=26.0.0'}
jsdom 29.1.1 {'node': '^20.19.0 || ^22.13.0 || >=24.0.0'}
react-router 8.5.1 {'node': '>=22.22.0'}
@biomejs/biome 2.6.4 {'node': '>=14.21.3'}
```

## Audyt zależności npm

```json
{
  "auditReportVersion": 2,
  "vulnerabilities": {
    "@redocly/openapi-core": {
      "name": "@redocly/openapi-core",
      "severity": "moderate",
      "isDirect": false,
      "via": [
        "minimatch"
      ],
      "effects": [
        "openapi-typescript"
      ],
      "range": "<=2.6.0",
      "nodes": [
        "node_modules/@redocly/openapi-core"
      ],
      "fixAvailable": {
        "name": "openapi-typescript",
        "version": "6.7.6",
        "isSemVerMajor": true
      }
    },
    "minimatch": {
      "name": "minimatch",
      "severity": "moderate",
      "isDirect": false,
      "via": [
        {
          "source": 1244012,
          "name": "minimatch",
          "dependency": "minimatch",
          "title": "minimatch has potential denial of service via globparts amplification",
          "url": "https://github.com/advisories/GHSA-g3hv-75wg-m249",
          "severity": "moderate",
          "cwe": [
            "CWE-405"
          ],
          "cvss": {
            "score": 0,
            "vectorString": null
          },
          "range": "<11.0.1"
        }
      ],
      "effects": [
        "@redocly/openapi-core"
      ],
      "range": "<11.0.1",
      "nodes": [
        "node_modules/minimatch"
      ],
      "fixAvailable": {
        "name": "openapi-typescript",
        "version": "6.7.6",
        "isSemVerMajor": true
      }
    },
    "openapi-typescript": {
      "name": "openapi-typescript",
      "severity": "moderate",
      "isDirect": true,
      "via": [
        "@redocly/openapi-core"
      ],
      "effects": [],
      "range": ">=7.0.0-next.0",
      "nodes": [
        "node_modules/openapi-typescript"
      ],
      "fixAvailable": {
        "name": "openapi-typescript",
        "version": "6.7.6",
        "isSemVerMajor": true
      }
    }
  },
  "metadata": {
    "vulnerabilities": {
      "info": 0,
      "low": 0,
      "moderate": 3,
      "high": 0,
      "critical": 0,
      "total": 3
    },
    "dependencies": {
      "prod": 54,
      "dev": 216,
      "optional": 62,
      "peer": 11,
      "peerOptional": 0,
      "total": 270
    }
  }
}
```

`npm audit` zwróciło exit1 ze względu na advisory; **build wcześniej przeszedł**.
Trzy affected entries pochodzą z jednej advisory w deweloperskim łańcuchu generowania OpenAPI types.
Nie wykonano `npm audit fix`, aktualizacji ani downgrade locka.

## Python production — pip-audit

```json
{
  "dependencies_checked": 27,
  "vulnerable_dependencies": [],
  "fixes": []
}
```

## Python production + dev — pip-audit

```json
{
  "dependencies_checked": 42,
  "vulnerable_dependencies": [],
  "fixes": []
}
```

Pip-audit otrzymał export z uv.lock (`uv export --frozen --no-emit-project`, dodatkowo `--no-dev` dla produkcyjnych).
Brak znanych advisory nie jest dowodem braku podatności. Sprawdzono bazę znanych podatności dla konkretnych wersji, nie wszystkie zależności systemu Linux.

## Próby A — wyniki

Nazwy prób nie są identyfikatorami testów pytest. Wypisują kontrprzykłady, nie komunikaty PASS aplikacji.

## Wyniki A01–A17

```jsonl
{"case": "A01_nonrolling_IE", "total": 901, "fingerprint": "ie-a", "signals": []}
{"case": "A02_sequence_never_expires", "now": 1767226096.0512, "signals": [["sequence_backward_jump"]]}
{"case": "A03_channel_A_B_A", "events": [{"module": "identity_verification", "bssid": "00:11:22:33:44:55", "ssid": "HomeNet", "strength": 1.0, "signal_names": ["duplicate_bssid_channel_conflict"], "signals": [{"name": "duplicate_bssid_channel_conflict", "severity": "high", "message": "The BSSID beacons on two channels at the same time", "details": {"channels": [6, 11], "overlap_s": 1.946, "samples_per_channel": {"6": 40, "11": 20}}}], "last_seen": 1767225606.0416, "context": {"detector": "duplicate_bssid", "samples": 60}}]}
{"case": "A04_stale_peers", "events": [{"module": "environment_anomaly", "bssid": "00:11:22:33:44:03", "ssid": "HomeNet", "strength": 1.0, "signal_names": ["same_ssid_ie_fingerprint_outlier"], "signals": [{"name": "same_ssid_ie_fingerprint_outlier", "severity": "high", "message": "IE fingerprint differs from the same-SSID majority", "details": {"majority": "ie-a", "current": "ie-other", "majority_support": "2/3"}}], "last_seen": 1767229200.9216, "context": {"same_ssid_aps": 3}}]}
{"case": "A05_peak_vs_current", "classification": "evil_twin", "score": 0.865, "explanation": "HomeNet (00:11:22:33:44:55) no longer matches its trusted profile (ie_fingerprint_changed). Worth checking.", "modules": ["deauth_storm", "identity_verification"], "evidence_modules": ["identity_verification"]}
{"case": "A06_start_failure_cleanup", "calls": ["preflight", "enter"]}
{"case": "A07_failed_sensor_online", "status": {"state": "online", "last_update": 1793724623.7546647, "age_seconds": 0.03288459777832031, "stale_after_seconds": 15.0, "detail": "The sensor is running.", "status": {"mode": "live", "observed_at": 1793724623.7546647, "flush_interval_seconds": 5.0, "interface": "wlx00c0cab6d8f3", "internal_interface": "wlo1", "channels": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165], "capture": {"hops": 0, "failed_hops": 0, "packets": 0, "interrupted": false, "channel_errors": {}}, "frames": {"packets": 0, "beacons": 0, "probe_responses": 0, "disruption": 0}, "trusted_profiles": 1, "config_source": null}}}
{"case": "A08_replay_clock_stops", "pcap_end": 1767226609.0896, "replay_end": 1767225609.0896, "open_alerts": 2}
{"case": "A09_stale_rates", "default_rate": 10.0, "rate_at_plus_1000": 0.0}
{"case": "A10_claimed_channel", "radiotap_channel": 6, "parsed_channel": 11, "ssid": "=1+1"}
{"case": "A11_CSV_formula", "row": "00:11:22:33:44:55,=1+1,6,1,1767225600.0,1767225600.0,-45,-45.0,,,ie-a,00:11:22"}
{"case": "A12_correlated_same_cause", "alerts": [{"bssid": "00:11:22:33:44:55", "ssid": "HomeNet", "score": 0.88, "classification": "evil_twin", "modules": ["environment_anomaly", "identity_verification"], "signal_names": ["ie_fingerprint_changed", "same_ssid_ie_fingerprint_outlier"], "explanation": "HomeNet (00:11:22:33:44:55) no longer matches its trusted profile (ie_fingerprint_changed) and differs from the other APs of this network (same_ssid_ie_fingerprint_outlier). Independent signals agree: this is likely an Evil Twin.", "last_seen": 1767225606.0416, "evidence": [{"module": "environment_anomaly", "bssid": "00:11:22:33:44:55", "ssid": "HomeNet", "strength": 1.0, "signal_names": ["same_ssid_ie_fingerprint_outlier"], "signals": [{"name": "same_ssid_ie_fingerprint_outlier", "severity": "high", "message": "IE fingerprint differs from the same-SSID majority", "details": {"majority": "ie-a", "current": "ie-firmware-update", "majority_support": "2/3"}}], "last_seen": 1767225606.0416, "context": {"same_ssid_aps": 3}}, {"module": "identity_verification", "bssid": "00:11:22:33:44:55", "ssid": "HomeNet", "strength": 1.0, "signal_names": ["ie_fingerprint_changed"], "signals": [{"name": "ie_fingerprint_changed", "severity": "high", "message": "IE fingerprint differs from the trusted profile", "details": {"trusted": "ie-a", "current": "ie-firmware-update"}}], "last_seen": 1767225606.0416, "context": {"detector": "trusted_profile"}}]}, {"bssid": "00:11:22:33:44:01", "ssid": "HomeNet", "score": 0.7, "classification": "suspicious", "modules": ["identity_verification"], "signal_names": ["unknown_bssid_for_trusted_ssid"], "explanation": "HomeNet (00:11:22:33:44:01) is not an enrolled AP, yet advertises a trusted network name. Worth checking.", "last_seen": 1767225606.0416, "evidence": [{"module": "identity_verification", "bssid": "00:11:22:33:44:01", "ssid": "HomeNet", "strength": 1.0, "signal_names": ["unknown_bssid_for_trusted_ssid"], "signals": [{"name": "unknown_bssid_for_trusted_ssid", "severity": "high", "message": "A BSSID that is not enrolled advertises a trusted network name", "details": {"trusted_bssids": ["00:11:22:33:44:55"], "channels": [6]}}], "last_seen": 1767225606.0416, "context": {"detector": "trusted_profile"}}]}, {"bssid": "00:11:22:33:44:02", "ssid": "HomeNet", "score": 0.7, "classification": "suspicious", "modules": ["identity_verification"], "signal_names": ["unknown_bssid_for_trusted_ssid"], "explanation": "HomeNet (00:11:22:33:44:02) is not an enrolled AP, yet advertises a trusted network name. Worth checking.", "last_seen": 1767225606.0416, "evidence": [{"module": "identity_verification", "bssid": "00:11:22:33:44:02", "ssid": "HomeNet", "strength": 1.0, "signal_names": ["unknown_bssid_for_trusted_ssid"], "signals": [{"name": "unknown_bssid_for_trusted_ssid", "severity": "high", "message": "A BSSID that is not enrolled advertises a trusted network name", "details": {"trusted_bssids": ["00:11:22:33:44:55"], "channels": [6]}}], "last_seen": 1767225606.0416, "context": {"detector": "trusted_profile"}}]}]}
{"case": "A13_event_dedup", "events_logged_per_flush": [2, 2, 2], "total": 6}
{"case": "A14_config_false", "accepted_as_defaults": true}
{"case": "A15_impossible_detector_config", "window": 50, "duplicate_min": 100}
{"case": "A16_corrupt_database", "status": 500, "body": "Internal Server Error"}
{"case": "A17_physical_radio_guard", "distinct_names_accepted": true, "phy_checked": false}
```

## Wyniki B01–B09

```jsonl
{"case": "B01_wire_channel_switch", "signals": [["duplicate_bssid_channel_conflict"]]}
{"case": "B02_all_aps_trusted_update", "alerts": [{"bssid": "00:11:22:33:44:03", "classification": "evil_twin", "score": 0.88, "signals": ["ie_fingerprint_changed", "same_ssid_ie_fingerprint_outlier"]}]}
{"case": "B03_replay_gap", "expected_periodic": [5, 10, 15, 20], "observed_flush_offsets": [20.0, 20.0]}
{"case": "B04_quiet_sensor", "flush_offsets": [20.0]}
{"case": "B05_cleanup_control", "calls": ["monitor", "restore"]}
{"case": "B06_timestamp_outlier", "true_skew_ppm": 0, "estimated_skew_ppm": -160.5781553761787, "residual_stddev_us": 1248.1741273519979, "r_squared": 0.999999504607015}
{"case": "B07_cardinality", "retained_aps": 1000}
{"case": "B08_empty_enrollment", "profiles_after_save": 0}
{"case": "B09_SQLite_reader_writer", "journal": "delete", "outcome": "database is locked"}
```

B10 to rzeczywisty WS origin test powyżej. Dodatkowa kontrola F26:

```text
latest data/evaluations/run.db NOT ignored
latest data/evaluations/report.json NOT ignored
LOCAL data/evaluations/run.db ignored
LOCAL data/evaluations/report.json ignored
latest i LOCAL data/raw/run.pcap ignored
latest i LOCAL .wiguard/run.db ignored
```

## Pełny skrypt przebiegu A

Zapisać poniższy blok jako `/tmp/wiguard-audit-probes.py`, następnie uruchomić:

```bash
cd /tmp/wiguard-audit-current
.venv/bin/python /tmp/wiguard-audit-probes.py
```

Ścieżka tests w skrypcie wskazuje zamrożony worktree. Przy innym miejscu checkout zmienić tylko ten prefiks.

```python
"""Offline counterexamples for 4cdcbb8; no radio or application changes."""
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, '/tmp/wiguard-audit-current/tests')
from builders import START, beacon, deauth, ie
from fastapi.testclient import TestClient
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt
from scapy.utils import wrpcap
from wiguard.analysis import analyze_pcap
from wiguard.api import create_app
from wiguard.capture import engine, AdapterError, ChannelHoppingCapture
from wiguard.config import WiGuardConfig, CaptureSettings, load_config
from wiguard.correlation import CorrelationEngine
from wiguard.detection import DuplicateBSSIDDetector, IdentityVerifier, enroll, TrustedProfileStore
from wiguard.features import APTracker, parse_frame, DisruptionCounter
from wiguard.pipeline import DetectionPipeline
from wiguard.runtime import StateWriter, StateReader, Sensor, replay_pcap

def emit(case, **data):
    print(json.dumps({'case': case, **data}, default=str))

with tempfile.TemporaryDirectory(prefix='wiguard-probes-') as tmp:
    root = Path(tmp)
    cfg = WiGuardConfig().with_overrides({'detection.identity.trusted_profiles_path': root/'profiles.json'})
    base = APTracker()
    for i in range(60): base.add(beacon(i))
    profiles = enroll(base.summaries(), min_frames=50)
    TrustedProfileStore(root/'profiles.json').save(profiles)

    p = DetectionPipeline(cfg, profiles)
    for i in range(600): p.add_frame(beacon(i))
    for i in range(600, 901): p.add_frame(beacon(i, fingerprint=ie('changed')))
    emit('A01_nonrolling_IE', total=p.aps.summaries()[0].frames,
         fingerprint=p.aps.summaries()[0].dominant_ie_fingerprint,
         signals=[e.signal_names for e in p.evaluate().events])

    p = DetectionPipeline(cfg, profiles)
    for i in range(60): p.add_frame(beacon(i))
    p.add_frame(beacon(60, sequence_number=0))
    for i in range(61, 1000): p.add_frame(beacon(i, at=START+400+(i-61)*.1024, sequence_number=i-60))
    emit('A02_sequence_never_expires', now=p.last_timestamp,
         signals=[e.signal_names for e in p.evaluate(now=p.last_timestamp,evidence_window=300).events])

    d = DuplicateBSSIDDetector()
    for i in range(60): d.add(beacon(i, channel=6 if i<20 or i>=40 else 11))
    emit('A03_channel_A_B_A', events=[e.to_dict() for e in d.evaluate()])

    p = DetectionPipeline(cfg)
    for n in (1,2):
        for i in range(10): p.add_frame(beacon(i,bssid=f'00:11:22:33:44:0{n}'))
    for i in range(10): p.add_frame(beacon(i,at=START+3600+i*.1024,
        bssid='00:11:22:33:44:03',fingerprint=ie('other')))
    emit('A04_stale_peers', events=[e.to_dict() for e in p.evaluate(now=START+3602,evidence_window=300).events])

    p = DetectionPipeline(cfg, profiles)
    for i in range(60): p.add_frame(beacon(i))
    for i in range(200): p.add_frame(deauth(START+3+i*.02))
    strong = p.evaluate()
    weak = p.evaluate(now=START+400,evidence_window=300)
    # Keep an identity alert after the storm has expired.
    for i in range(60, 660): p.add_frame(beacon(i,at=START+400+(i-60)*.1024,fingerprint=ie('changed')))
    weak = p.evaluate(now=p.last_timestamp,evidence_window=300)
    with StateWriter.open(root/'peak.db') as store:
        # Ensure high initial incident followed by lower current evidence.
        combined = CorrelationEngine().correlate(strong.events + weak.events, ssid_of={profiles[0].bssid:'HomeNet'})
        store.record(replace(strong,alerts=combined),observed_at=START+10,resolve_after=300)
        store.record(weak,observed_at=START+460,resolve_after=300)
        row=store.alerts()[0]
        emit('A05_peak_vs_current',classification=row['classification'],score=row['score'],
            explanation=row['explanation'],modules=row['modules'],evidence_modules=[e['module'] for e in row['evidence']])

    calls=[]
    class FailingAdapter:
        def __init__(self,*a): pass
        def preflight(self,**kw): calls.append('preflight')
        def enter_monitor(self): calls.append('enter'); raise AdapterError('mock up failure')
        def restore_managed(self): calls.append('restore')
    with patch.object(engine,'MonitorAdapter',FailingAdapter):
        try: ChannelHoppingCapture(CaptureSettings()).run(lambda p:None,duration_seconds=.01)
        except AdapterError: pass
    emit('A06_start_failure_cleanup',calls=calls)

    with patch.object(engine,'MonitorAdapter',FailingAdapter):
        runner=Sensor(cfg,state_path=root/'failed.db')
        try: runner.run(duration_seconds=.01)
        except AdapterError: pass
    response=TestClient(create_app(cfg,state_path=root/'failed.db')).get('/api/sensor')
    emit('A07_failed_sensor_online',status=response.json())

    # A late non-management packet does not advance the replay clock.
    real=Path('/tmp/wiguard-audit-current/tests/pcap_fixtures/synthetic/classic_evil_twin.pcap')
    from scapy.utils import rdpcap
    packets=list(rdpcap(str(real)))
    data=RadioTap()/Dot11(type=2,subtype=0,addr1='00:00:00:00:00:01',addr2='00:00:00:00:00:02',addr3='00:00:00:00:00:03')
    data.time=float(packets[-1].time)+1000
    wrpcap(str(root/'late.pcap'),packets+[data])
    with StateWriter.open(root/'replay.db') as store:
        replay_pcap(root/'late.pcap',cfg,store)
        emit('A08_replay_clock_stops',pcap_end=float(data.time),replay_end=store.status()['observed_at'],
             open_alerts=store.stats()['open_alerts'])

    counter=DisruptionCounter()
    for i in range(100): counter.add(deauth(START+i*.02))
    emit('A09_stale_rates',default_rate=counter.summaries()[0].rate_per_s,
         rate_at_plus_1000=counter.summaries(now=START+1000)[0].rate_per_s)

    pkt=(RadioTap(present='Channel',ChannelFrequency=2437,ChannelFlags='2GHz+CCK')/
         Dot11(type=0,subtype=8,addr1='ff:ff:ff:ff:ff:ff',addr2=profiles[0].bssid,addr3=profiles[0].bssid)/
         Dot11Beacon()/Dot11Elt(ID=0,info=b'=1+1')/Dot11Elt(ID=3,info=b'\x0b'))
    pkt.time=START
    frame=parse_frame(RadioTap(bytes(pkt)))
    emit('A10_claimed_channel',radiotap_channel=6,parsed_channel=frame.channel,ssid=frame.ssid)
    poison=DetectionPipeline(cfg)
    poison.add_frame(replace(beacon(),ssid='=1+1'))
    with StateWriter.open(root/'csv.db') as store:
        store.record(poison.evaluate(),observed_at=START,resolve_after=300)
    csv=TestClient(create_app(cfg,state_path=root/'csv.db')).get('/api/export/aps.csv').text
    emit('A11_CSV_formula',row=csv.splitlines()[1])

    # Identity and environment can report exactly the same fingerprint change.
    p = DetectionPipeline(cfg,profiles)
    for n in (1,2):
        for i in range(60): p.add_frame(beacon(i,bssid=f'00:11:22:33:44:0{n}'))
    for i in range(60): p.add_frame(beacon(i,fingerprint=ie('firmware-update')))
    emit('A12_correlated_same_cause',alerts=[a.to_dict() for a in p.evaluate().alerts])

    # Same module/BSSID from two detectors defeats the latest-row de-duplicator.
    d=DuplicateBSSIDDetector()
    for i in range(60): d.add(beacon(i,channel=6 if i%2 else 11))
    event1=IdentityVerifier(profiles).evaluate([replace(base.summaries()[0],dominant_ie_fingerprint='other')])[0]
    event2=d.evaluate()[0]
    result=replace(strong,events=[event1,event2],alerts=[])
    with StateWriter.open(root/'events.db') as store:
        counts=[store.record(result,observed_at=START+n,resolve_after=300).events_logged for n in range(3)]
        emit('A13_event_dedup',events_logged_per_flush=counts,total=store.stats()['detection_events'])

    false=root/'false.yaml'; false.write_text('false\n')
    emit('A14_config_false',accepted_as_defaults=load_config(false).model_dump()==WiGuardConfig().model_dump())
    disabled=cfg.with_overrides({'features.window_size':50,'detection.duplicate_bssid.min_samples':100})
    emit('A15_impossible_detector_config',window=disabled.features.window_size,
         duplicate_min=disabled.detection.duplicate_bssid.min_samples)

    broken=root/'corrupt.db'; broken.write_bytes(b'not a sqlite database')
    response=TestClient(create_app(cfg,state_path=broken),raise_server_exceptions=False).get('/api/health')
    emit('A16_corrupt_database',status=response.status_code,body=response.text)

    from wiguard.capture import adapter
    from subprocess import CompletedProcess
    with patch.object(adapter,'_interface_exists',return_value=True), patch.object(adapter.os,'geteuid',return_value=0), patch.object(adapter.shutil,'which',return_value='/usr/bin/mock'),patch.object(adapter,'_run',return_value=CompletedProcess([],0,'wlo1:connected\n','')):
        # Different names can still refer to the same physical radio.
        alias=adapter.MonitorAdapter('wlo1mon','wlo1')
        alias.preflight()
        emit('A17_physical_radio_guard',distinct_names_accepted=True,phy_checked=False)
```

## Pełny skrypt przebiegu B

Zapisać jako `/tmp/wiguard-audit-second-pass.py` i uruchomić tym samym interpreterem.

```python
"""Second audit, from persistence/time boundaries back to raw inputs. Offline only."""
import sys,json,tempfile,sqlite3,time
from pathlib import Path
from dataclasses import replace
from unittest.mock import patch
sys.path.insert(0,'/tmp/wiguard-audit-current/tests')
from builders import START,beacon,ie
from wiguard.config import WiGuardConfig
from wiguard.features import APTracker,parse_frame
from wiguard.detection import TrustedProfileStore,enroll
from wiguard.pipeline import DetectionPipeline
from wiguard.runtime import StateWriter,Sensor,replay_pcap
from wiguard.capture import engine,ChannelHoppingCapture,AdapterError
from wiguard.evaluation.synthetic import HOME
from scapy.utils import wrpcap

def emit(case,**kw): print(json.dumps({'case':case,**kw},default=str))
with tempfile.TemporaryDirectory(prefix='wiguard-pass2-') as td:
 root=Path(td)
 cfg=WiGuardConfig().with_overrides({'detection.identity.trusted_profiles_path':root/'profiles.json'})
 # Independent raw-wire control: one transmitter moves 6 -> 11 -> 6.
 tracker=APTracker(); pipeline=DetectionPipeline(cfg)
 for i in range(60):
  ap=replace(HOME,channel=6 if i<20 or i>=40 else 11)
  packet=ap.beacon(START+i*.1024,sequence=i)
  from scapy.layers.dot11 import RadioTap
  wire=RadioTap(bytes(packet));wire.time=packet.time
  pipeline.process(wire)
 emit('B01_wire_channel_switch',signals=[e.signal_names for e in pipeline.evaluate().events])
 # Same fingerprint change once, all legal APs enrolled: remove A12's incomplete inventory confounder.
 for n in (1,2,3):
  for i in range(60): tracker.add(beacon(i,bssid=f'00:11:22:33:44:0{n}'))
 profiles=enroll(tracker.summaries(),min_frames=50)
 pipeline=DetectionPipeline(cfg,profiles)
 for n in (1,2,3):
  for i in range(60): pipeline.add_frame(beacon(i,bssid=f'00:11:22:33:44:0{n}',fingerprint=ie('firmware') if n==3 else ie()))
 emit('B02_all_aps_trusted_update',alerts=[{'bssid':a.bssid,'classification':a.classification,'score':a.score,'signals':a.signal_names} for a in pipeline.evaluate().alerts])
 # Frame-time scheduling skips the quiet intervals of a sparse capture.
 packets=[HOME.beacon(START,sequence=0),HOME.beacon(START+20,sequence=1)]
 wrpcap(str(root/'gap.pcap'),packets)
 calls=[]; original=StateWriter.record
 def record(self,result,**kw): calls.append(kw['observed_at']-START); return original(self,result,**kw)
 with patch.object(StateWriter,'record',record),StateWriter.open(root/'gap.db') as db:
  replay_pcap(root/'gap.pcap',cfg,db,step_seconds=5)
 emit('B03_replay_gap',expected_periodic=[5,10,15,20],observed_flush_offsets=calls)
 # Sensor's only heartbeat sources are on_hop and on_packet; quiet single-channel dwell blocks both.
 clock=[START]; calls=[]
 class QuietCapture:
  stats=engine.CaptureStats()
  def run(self,on_packet,**kw): clock[0]+=20
 with patch('wiguard.runtime.sensor.time.time',side_effect=lambda:clock[0]),patch.object(StateWriter,'record',record):
  runner=Sensor(cfg,state_path=root/'quiet.db');runner.capture=QuietCapture();runner.run(duration_seconds=20)
 emit('B04_quiet_sensor',flush_offsets=calls)
 # Disprove an overbroad finding: packets accepted then a callback error DO restore.
 calls=[]
 class Adapter:
  def __init__(self,*a): pass
  def preflight(self,**kw): pass
  def enter_monitor(self): calls.append('monitor')
  def set_channel(self,ch):return None
  def restore_managed(self):calls.append('restore')
  def internal_connected(self):return True
 def crash(**kw): raise RuntimeError('callback error')
 with patch.object(engine,'MonitorAdapter',Adapter),patch.object(engine,'sniff',crash):
  capture=ChannelHoppingCapture(cfg.capture.model_copy(update={'monitor_settle_seconds':0,'channel_settle_seconds':0}))
  try:capture.run(lambda p:None,duration_seconds=1)
  except RuntimeError:pass
 emit('B05_cleanup_control',calls=calls)
 # Quantify clock sensitivity rather than claim that regression itself is broken.
 tracker=APTracker()
 for i in range(60):
  frame=beacon(i)
  if i==59: frame=replace(frame,timestamp=frame.timestamp+.01)
  tracker.add(frame)
 fit=tracker.summaries()[0].clock
 emit('B06_timestamp_outlier',true_skew_ppm=0,estimated_skew_ppm=fit.skew_ppm,residual_stddev_us=fit.residual_stddev_us,r_squared=fit.r_squared)
 # AP state lifetime: samples are bounded per AP, number of APs is not.
 tracker=APTracker()
 for i in range(1000): tracker.add(beacon(bssid=f'02:00:00:{i//65536:02x}:{i//256%256:02x}:{i%256:02x}'))
 emit('B07_cardinality',retained_aps=len(tracker))
 # Empty enrollment overwrites existing profiles; no implicit merge or guard.
 store=TrustedProfileStore(root/'profiles.json');store.save(profiles);store.save([])
 emit('B08_empty_enrollment',profiles_after_save=len(store.load()))
 # Existing SQLite uses default rollback journal, and API read lock can block a writer.
 dbpath=root/'lock.db'
 with StateWriter.open(dbpath) as db: pass
 reader=sqlite3.connect(f'file:{dbpath}?mode=ro',uri=True);writer=sqlite3.connect(dbpath,timeout=.05)
 reader.execute('BEGIN');reader.execute('SELECT * FROM metadata').fetchall()
 try:
  writer.execute("UPDATE metadata SET value=value");writer.commit();outcome='commit succeeded'
 except sqlite3.OperationalError as e:outcome=str(e);writer.rollback()
 emit('B09_SQLite_reader_writer',journal=reader.execute('PRAGMA journal_mode').fetchone()[0],outcome=outcome)
 reader.close();writer.close()
```

## Źródła zewnętrzne sprawdzone podczas audytu

- [linux-firmware: konkretny plik RTL8812A](https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware/+/refs/heads/main/rtw88/rtw8812a_fw.bin) — porównano także pobrane bajty, nie tylko opis.
- [GitHub advisory minimatch](https://github.com/advisories/GHSA-g3hv-75wg-m249) — zakres i wersja naprawiona; ekspozycja aplikacji oceniana osobno.
- [SQLite WAL](https://www.sqlite.org/wal.html) — współbieżność i ograniczenia read-only, nie bezwarunkowe zalecenie zmiany journala.
- [NumPy lstsq](https://numpy.org/doc/stable/reference/generated/numpy.linalg.lstsq.html) — dojrzała alternatywa regresji; brak rekomendacji dokładania jej bez potrzeby.

Nie korzystano z cudzych opisów jako dowodu, że ta aplikacja działa. Wszystkie podstawowe wnioski odnoszą się do lokalnych źródeł i faktycznych uruchomień.

## Końcowa kontrola integralności

```text
Existing LOCAL files changed by audit: []
Broken relative report links: []
Report files: 9
Latest audit worktree git status --porcelain: empty
LOCAL branch: main
LOCAL HEAD: 5d7b343568865d3ba0f4a6ad9488480dd08c8ea6
```

Porównano SHA-256 istniejących śledzonych i nieśledzonych plików LOCAL z zapisem sprzed tworzenia raportów.
Zachowano także wcześniejsze usunięcia plików. Nowe pliki głównego katalogu to wyłącznie9 raportów Markdown.
Locki oraz cały kod najnowszego worktree pozostały identyczne z badanym SHA. Nie wykonano merge ani commitu.

## Shutdown testowego API — dodatkowy wynik F20

Po normalnym zakończeniu trzech klientów WS, przy braku nowych zdarzeń:

```text
SIGTERM do procesu testowego Uvicorn
INFO: Shutting down
INFO: Waiting for background tasks to complete. (CTRL+C to force quit)
Proces nadal obecny w ps po ponownej kontroli.
Dodatkowy SIGINT wymusił zakończenie.
```

Pętla `/api/live` nie wywołuje receive, a przy pustym timeline również send. Samo objęcie jej `except WebSocketDisconnect` nie wykrywa wtedy zakończenia klienta. Test dotyczył wyłącznie procesu uruchomionego przez ten audyt na porcie18765.
