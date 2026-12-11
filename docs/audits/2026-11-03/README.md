# Audyt WiGuard — 3 listopada 2026

**Aktualny werdykt po kontynuacji: GO dla krótkich pasywnych prób; NO-GO dla miarodajnej oceny detection/FPR/TTD w obecnym stanie.** Alfa działa na zastanym nowym DKMS `rtw_8812au`; test odbioru, hoppingu i sensor→SQLite→API przeszedł. Obserwowano też reconnect USB przy przerwaniu, więc stabilność wymaga dalszej kontroli. Testy backendu z nowym real PCAP: **125 PASS, 0 SKIP**. Chrome/Browser nadal BLOCKED przez host dostępu. Szczegóły i ograniczenia w [kontynuacji09](09-live-hardware-followup.md).

Nie zmieniono kodu aplikacji, firmware ani trwałej konfiguracji sieciowej. W kontynuacji czasowo przełączano wyłącznie Alfę do monitor i z powrotem managed; `wlo1` pozostawało connected. Nie wykonano transmisji testowych, merge, reset, stash ani commitu. Wcześniejszy błąd firmware pozostaje udokumentowany jako stan sprzed zmiany środowiska.

## Jak czytać raport

| Dokument | Zawartość |
|---|---|
| [01 — stan i sprzęt](01-state-and-hardware.md) | Wersje Git, lokalne zmiany, Linux, Alfa, działające i brakujące funkcje, bramki oraz BLOCKED |
| [02 — kod i testy](02-code-and-tests.md) | Potwierdzone problemy F01–F26, dowody, kontrargumenty i kierunek napraw |
| [03 — plan rozwoju](03-roadmap-review.md) | Weryfikacja roadmapy, starego planu, instrukcji labowych i Red/Blue |
| [04 — architektura docelowa](04-minimal-architecture.md) | Najprostszy wariant, porównanie z obecnym, biblioteki i realna redukcja złożoności |
| [05 — priorytety](05-prioritized-changes.md) | Kolejność zmian, korzyść, szacowany koszt, zależności i kryteria akceptacji |
| [06 — drugi audyt](06-second-pass-and-challenges.md) | Drugi przebieg, próby obalenia diagnoz, korekty i niewiadome |
| [07 — dowody](07-reproduction-and-evidence.md) | Polecenia, logi testów, wyniki prób A/B i kompletne skrypty do odtworzenia |
| [08 — pokrycie przeglądem](08-review-inventory.md) | Inwentarz modułów, testów i dokumentów, zakres sprawdzenia i ograniczenia |
| [09 — testy na działającej Alfie](09-live-hardware-followup.md) | Nowy DKMS, real PCAP, 125/125 testów, hopping/sensor/API, H02 USB reconnect i ponowna próba Chrome |

## Najważniejsze ustalenia

1. Główny audyt dotyczy **`4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0`**, gałęzi `origin/claude/thesis-review-implementation-td8t12`, pobranej przez `git fetch origin`. To najnowsza dostępna gałąź rozwojowa, zawierająca przebudowę z 30.10.2026. Badano ją w `/tmp/wiguard-audit-current`.
2. Otwarty w IDE katalog pozostaje na `main` / `5d7b343`, z lokalnymi zmianami i historią rozbieżną ze zdalnym main. **Raport nie zakłada, że pracujesz już na przebudowanej wersji.** Dwa lokalne commity 5A/5B nie są przodkami aktualnej gałęzi.
3. Pierwszy przebieg: **124 PASS / 1 SKIP backend, 5 PASS frontend**, lint, typy, build dashboardu, sdist/wheel i smoke z zainstalowanego wheel — PASS. Kontynuacja z real PCAP: **125 PASS / 0 SKIP backend**. Benchmark syntetyczny **10/10**. Pokrycie91% (adapter20%, sensor31%) pochodzi z pierwszego pomiaru; nie przeliczano go po nowych testach radiowych.
4. Jedna legalna zmiana fingerprintu może dać `evil_twin`, **0.88**, ponieważ identity i environment liczą ten sam fakt jako dwa niezależne źródła (F01). Legalna sekwencja kanałów 6→11→6 daje sygnał równoczesnego duplikatu BSSID (F02).
5. Profil częściowo przechowuje historię całego procesu zamiast okna: opóźnia zmianę fingerprintu, nie wygasza skoku sekwencji, używa nieaktywnych peerów (F03–F05).
6. Start monitor mode nie jest objęty cleanup; sprawdzanie różnych nazw interfejsów nie chroni przed wspólnym PHY. Sensor może zgłosić `online` po nieudanym starcie (F06–F09).
7. Replay nie odwzorowuje dokładnie harmonogramu sensora; czas ignorowanych pakietów nie przesuwa zegara. Z tego powodu nie należy jeszcze traktować go jako zweryfikowanej podstawy TTD (F10).
8. Największa redukcja architektury **już nastąpiła** w nowej gałęzi. Kolejny pełny rewrite nie ma uzasadnienia. Najprostsze dalsze uproszczenie: REST polling zamiast dodatkowego kanału WebSocket, a następnie poprawa semantyki czasu i dowodów.

## Konwencje dowodowe

Odwołania `src/...:linia` i `dashboard/...:linia` dotyczą wyłącznie powyższego SHA w worktree. Lokalny starszy kod jest oznaczany jawnie jako `LOCAL` i ma prefiks `wiguard/src/`. Link do [zamrożonej wersji repozytorium](https://github.com/vnprr/EvilTwinDetector/tree/4cdcbb8b6bc1dcb4742790c9bb72e4d9bcbd68a0) pozwala odczytać kod także po usunięciu worktree.

**CONFIRMED** oznacza odczyt kodu i/lub odtworzony wynik; **RISK** — uzasadnione ryzyko bez pomiaru częstości/pełnego skutku; **SUGGESTION** — wybór projektowy; **BLOCKED** — test niewykonany z konkretną przyczyną. Zielone testy syntetyczne nie stanowią dowodu skuteczności RF. Drugi przebieg wykonał ten sam audytor inną metodą; nie jest to niezależna recenzja drugiej osoby.
