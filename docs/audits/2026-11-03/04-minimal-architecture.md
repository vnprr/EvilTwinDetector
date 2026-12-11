# Najprostsza architektura docelowa

**Rekomendacja: zachować rdzeń obecnej gałęzi, poprawić jego kontrakty i usunąć redundantny transport UI.** Nie przepisywać projektu ponownie od fundamentów. Najnowsza przebudowa już usunęła dwukrotne parsowanie, równoległe stany AP, kopie potoku i trzy modele alertów. Nie należy ponownie zalecać tych samych redukcji na podstawie starszego LOCAL.

## Docelowy przepływ

```mermaid
flowchart LR
  Radio[Adapter monitor + krótkie odcinki nasłuchu] --> Packet[Pakiet i czas przechwycenia]
  PCAP[PCAP + czas każdego pakietu] --> Packet
  Packet --> Pipeline[DetectionPipeline]
  Tick[Jawne advance czasu] --> Pipeline
  Pipeline --> Window[Aktywne AP i ograniczone okna obserwacji]
  Window --> Evidence[Detektory: dowód + czas + źródło cechy]
  Profiles[Jawne zaufane profile] --> Evidence
  Evidence --> Correlate[Korelacja z kontrolą wspólnej przyczyny]
  Correlate --> Snapshot[Spójny bieżący wynik]
  Snapshot --> SQLite[SQLite: stan + incydenty + historia]
  SQLite --> API[FastAPI read-only]
  API --> UI[React + TanStack polling]
  GroundTruth[Osobny log prób Red] --> Eval[Evaluator offline]
  SQLite --> Eval
```

Ground truth nie trafia do detektora. Red nie otrzymuje endpointu dowolnych komend w API Blue. Biblioteki, klasy i katalogi są pomocnicze; istotne granice to radio, stan/cechy, dowody, korelacja, zapis i prezentacja.

## Co zachować

- `DetectionPipeline` jako jedyne miejsce składania konfiguracji, cech i detektorów. Unikać wspólnej bazowej klasy detektora i dynamicznego registry, dopóki cztery zwykłe wywołania wystarczają.
- Niewielkie dataclass dla ramek, cech i wyników. Pydantic na granicach config/pliki/API. Nie trzeba zamieniać każdego prywatnego rekordu na BaseModel ani mapować go przez dodatkowy DTO serwis.
- Jeden parser TLV z testami wire/malformed; jeden `fit_line` dla skew i splitów. Własny kod domenowy nie znika dzięki bibliotece klasyfikacyjnej.
- `StateReader`, `StateWriter`, jeden schemat SQL i stdlib sqlite3. To około 632 linii reader/writer/database + 81 SQL, a nie problem wymagający ORM i migracji wszystkich danych do serwera.
- Typer/Rich, FastAPI, Scapy, PyYAML/Pydantic, pytest/Hypothesis/Ruff/mypy, React Router/TanStack Query, openapi-fetch i generowane typy. Każde z tych narzędzi ma wyraźne zastosowanie i obecne testy/locki.
- Cztery widoki Blue z osobnymi URL. Podział około 978 autorskich linii TS/TSX jest czytelniejszy niż ponowne złożenie wszystkiego w App.tsx.

## Co uprościć konkretnie

| Obecnie | Propozycja | Korzyść / koszt |
|---|---|---|
| REST polling większości zasobów + własny WS/poll fallback timeline | Jeden `useQuery` dla timeline, polling 2–5 s; request `after_id` tylko jeśli potrzebny | Usunięcie osobnego stanu transportu, reconnect/cursor bugów i WS Origin boundary. Mała większa liczba REST requestów; obecny WS i tak odpytuje DB co 2 s. |
| `on_hop` i `on_packet` pełnią zarazem heartbeat | Jawny tick krótkiej pętli capture; wspólne `advance(now)` dla replay | Mniej ukrytych zależności czasu, deterministyczne testy bez radia. Kilka funkcji, nie scheduler framework. |
| Lifetime statystyki udające current | Jedno ograniczone okno bieżących ramek + oddzielne sumy lifetime | Mniej niespójnych źródeł prawdy; trzeba mierzyć koszt recompute i zachować dobre bufory dla zegara. |
| Deduplikacja po module+BSSID, timestamp całego AP | Stały klucz źródła dowodu i timestamp ostatniego faktycznie pasującego zdarzenia | Jednoznaczne wygasanie i mniej wpisów; nie potrzeba globalnego event bus. |
| Peak klasyfikacji z aktualnym evidence | Bieżący snapshot; historyczne eskalacje w timeline, ewentualnie jeden jawny peak snapshot | Spójność API i wyjaśnień. Jeśli wymagany peak, jego dane muszą być spójne, a nie rekonstruowane z union pól. |
| API prezentuje własny config jako sensor effective config | Wersjonowany snapshot runu w metadata/małej tabeli | Odtwarzalność bez zewnętrznego config servera. |
| Ogromny plan Red | Protokół operatora + strukturalny log start/stop/wersji; później jeden adapter własnego AP | Możliwość rozpoczęcia badań bez utrzymania drugiej aplikacji i systemu ról. |

## Kontrakt czasu bez nadmiernej abstrakcji

1. Każdy pakiet przesuwa czas strumienia, nawet jeśli parser go ignoruje. Każda cecha/dowód ma czas obserwacji stanowiącej podstawę wyniku.
2. Live używa capture timestamp do cech i monotonic clock do deadline/heartbeat. Wyraźnie odnotowuje korekty i jakość referencji zegara. Replay używa czasu pliku i zadanego harmonogramu oceny.
3. `advance(t)` przeprowadza ticki do t w ustalonej kolejności wobec przyjęcia pakietu; nie podaje przyszłych ramek do wcześniejszej oceny. Nie ma sleep w trybie replay.
4. `evaluate(at, window)` ma jawny model: aktywne AP/peerzy i aktualne dowody. Analiza „czy kiedykolwiek podczas pliku” jest osobnym agregatem wyników czasowych, nie przypadkowym skutkiem braku filtracji.
5. Writer zapisuje snapshot i odpowiadający mu status runu atomowo tam, gdzie odbiorca wymaga zgodności. Cisza, koniec procesu i awaria są zdarzeniami stanu, a nie brakiem nowej ramki.

Nie wprowadzać od razu rozbudowanej hierarchii Clock/ClockFactory/ClockProvider. Zwykły parametr czasu i wstrzyknięta funkcja w testach wystarczą. Timestamps zdarzeń, zapisów i wall-clock należy nazwać osobno.

## Biblioteki: decyzje po weryfikacji

| Alternatywa | Ocena |
|---|---|
| NumPy `lstsq` / SciPy `linregress` zamiast OLS | Dojrzałe rozwiązania istnieją, np. [NumPy](https://numpy.org/doc/stable/reference/generated/numpy.linalg.lstsq.html). W tym repo własna regresja to około 30 linii obliczeń z testami; dochodzą residual/R² i rebasing. Sama wymiana nie rozwiązuje jitter/NTP ani niezależności. **Nie dodawać teraz.** Użyć, jeśli wejdą uzasadnione analizy statystyczne. |
| sklearn/clustering dla dwóch pasm | Dodatkowa zależność i strojenie nie rozwiązują pomyłki kanałów ani restartów. Zachować prosty algorytm jako baseline, walidować na danych; zastąpić dopiero po wykazaniu przewagi. |
| SQLAlchemy/Alembic | Obecne nazwane parametry i mały lokalny schemat są czytelne. Migrowanie nie jest potrzebne do audytu. Przed prawdziwymi danymi zdefiniować backup/schema compatibility; wybrać narzędzie migracji dopiero przy rzeczywistym wymaganiu zachowania wielu schematów. |
| SSE zamiast WebSocket | Nadal drugi transport i recovery. Dla jednego lokalnego panelu polling jest prostszy. SSE dopiero przy wymaganym push i pomiarze obciążenia. |
| Pydantic do usunięcia powielonych modeli | W config/API/plikach już działa. Uprościć tylko konkretne mapowania; nie mnożyć modeli we wszystkich warstwach. Część `to_dict` celowo eksportuje obliczone pola/zaokrąglenia i nie może być zastąpiona ślepo `asdict`. |
| Własny HTTP klient / router / query hook | Cofnięcie do własnego kodu zwiększy utrzymanie. Aktualne standardowe narzędzia mają uzasadnienie. |

## Ile złożoności można naprawdę usunąć

Pomiar własnym skryptem: wszystkie istniejące `.py` w katalogu produkcyjnym, z komentarzami i pustymi liniami, bez testów i locków:

| Zbiór | Pliki | Linie | Niepuste |
|---|---:|---:|---:|
| LOCAL `wiguard/src` wraz z lokalnymi zmianami | 41 | 6082 | 5310 |
| Najnowszy `src` 4cdcbb8 | 40 | 4683 | 3924 |
| Różnica | −1 | **−1399 (23.0%)** | **−1386 (26.1%)** |

To porównanie dwóch faktycznie dostępnych stanów, nie pomiar dokładnego wpływu jednego commitu. Zakres funkcji zmienił się: zniknął starszy evaluator datasetowy, weszły nowe UI/CLI i narzędzia. Nie cała różnica jest „boilerplate usuniętym bez kosztu”. Generated `openapi.json` (2126 linii) i `schema.d.ts` (1459) nie są 3585 liniami ręcznie utrzymywanej logiki; nie należy kasować generatora, by poprawić statystykę LOC.

Konserwatywny szacunek kolejnego uproszczenia: usunięcie 53 linii `api/live.ts`, około 16–18 linii endpointu WS i helpera URL, zastąpione kilkunastoma liniami query — **około 60–80 linii netto** i jeden transport mniej. Drobne eliminacje mapowań mogą dać dodatkowe dziesiątki linii po pomiarze, lecz brak podstaw do obietnicy kolejnego −30% bez utraty funkcji. Naprawy czasu, health, TTL i dowodów mogą zwiększyć liczbę linii. To pożądane, jeśli usuwają ukryte reguły i dają prostszy model działania.

Wstępny AST przegląd wskazuje największe skupienie sterowania w `capture/engine.py:54` (14 węzłów if/for/while/try w obrębie funkcji, uproszczona miara, **nie** formalna złożoność cyklomatyczna). Tam warto wydzielić nabywanie zasobów i krótki tick. Detektory i writer mają stosunkowo krótkie metody — nie wymagają mechanicznego dzielenia na kolejne warstwy.

## Granice zakresu

Nie łączyć Blue z aktywnym kontrolerem Red. Nie dodawać ML, containment, plugin framework, wielosensorowego brokera, zdalnego deploymentu ani serwerowej bazy danych bez danych o potrzebie. Rozwój powinien zatrzymywać się po osiągnięciu mierzalnego kryterium przydatności badawczej, a nie po realizacji wszystkich pól historycznego diagramu.
