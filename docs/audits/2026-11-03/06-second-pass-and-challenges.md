# Drugi przebieg i krytyczna kontrola wniosków

> **Aktualizacja po przebiegach A/B:** późniejsze testy rzeczywistej karty przeszły w ograniczonym zakresie, pełny pytest ma125 PASS. Nie unieważnia to kontrprzykładów kodu ani ograniczeń jakości. Aktualny stan sprzętu/Chrome: [09](09-live-hardware-followup.md).

## Metoda

Przebieg A przebiegał od wejścia pakietu przez cechy, detektory, korelację i zapis. Po uruchomieniu bramek wykonano **osobny przebieg B w odwrotnej kolejności**: kontrakt API/status → zapis/czas → tożsamość dowodu → surowe serializowane ramki. Użyto innych wejść i prób kontrolnych, nie tylko ponownego odpalenia istniejących testów.

Ten sam audytor wykonał oba przebiegi. „Niezależny przebieg” oznacza tu inną ścieżkę weryfikacji i niezależne kontrprzykłady, **nie** recenzję drugiej osoby/niezależnego zespołu. Nie uruchamiano subagentów. Pełne skrypty i wyniki są utrwalone w [07](07-reproduction-and-evidence.md).

## Wyniki przebiegu B

| Próba | Kwestionowane założenie | Wynik / wpływ na diagnozę |
|---|---|---|
| **B01** | A03 mogło wynikać ze sztucznego buildera ramek | Jedno SimulatedAP, poprawna serializacja/reparse RadioTap, kolejne kanały 6→11→6: nadal HIGH channel conflict. F02 potwierdzone inną drogą. |
| **B02** | A12 mogło wynikać z niepełnego enrollmentu peerów | Wszystkie trzy AP enrolled, update IE jednego: tylko ten dostaje evil_twin/0.88. F01 potwierdzone bez tego czynnika zakłócającego. |
| **B03** | Replay ma ten sam harmonogram, bo używa tego samego pipeline | Dwie ramki 20 s od siebie, step5: zapisy [20,20], brak ticków 5/10/15. Wspólny kod domenowy nie oznacza identycznego czasu. |
| **B04** | Sensor flushuje co5 nawet bez ruchu | Cichy capture przez20 s: tylko końcowy flush. Model odpowiada blokującemu sniff bez packet/hop callbacks. Potwierdzenie granicy kodu; real cisza/RF BLOCKED. |
| **B05** | Cleanup jest popsuty przy każdym wyjątku | Wyjątek sniff poprawnie uruchamia restore. **Zawężono F06 do błędów przed try/finally**, nie całej pętli. |
| **B06** | Wysoki R² wystarcza, aby użyć skew | Jedna próbka opóźniona10ms: −160.58ppm przy R²≈0.9999995. F15 dotyczy jakości referencji/niepewności, nie błędnego wzoru OLS. |
| **B07** | maxlen300 zabezpiecza pamięć sensora | 1000 jednorazowych AP daje1000 przechowywanych profili. Limit próbek/AP nie ogranicza liczby AP. Nie wyznaczano czasu do OOM. |
| **B08** | Atomowy zapis profili zapobiega utracie listy zaufania | Atomowo zapisane `[]` zastępuje wcześniejsze profile. Bezpieczny zapis bajtów nie jest walidacją zamiaru operatora. |
| **B09** | Read-only API nie może blokować writera | SQLite journal delete, trzymany read transaction, timeout writera50ms → database is locked. Mechanizm potwierdzony; częstość w realnym ruchu pozostaje RISK. |
| **B10** | CORS ogranicza dostęp do lokalnego feedu WS | Real WS handshake z obcym Origin przyjęty, odebrano6 wpisów syntetycznych. Test serwera, nie dowód przełamania zabezpieczeń konkretnej przeglądarki. |

## Kontrargumenty i odrzucone nadmierne rekomendacje

1. **„Alfa niepodłączona”.** Obalone przez USB. Problem następuje podczas probe sterownika. Firmware na dysku jest identyczny z oficjalnym upstream. Nie ustalono dokładnej przyczyny błędu walidacji i nie zaleca się przypadkowej wymiany firmware/DKMS.
2. **„Testy nie działają”.** Obalone. Backend/frontend/build/typy/lint przechodzą. Wniosek brzmi: istniejące scenariusze nie pokrywają istotnych kontrprzykładów. Nie utożsamiać wysokiego coverage z jakością założeń.
3. **„Każdy restart daje Evil Twin”.** Niepotwierdzone i odrzucone. Sam sequence reset daje medium/info. Potwierdzono nieograniczone podtrzymywanie sygnału, które może później dołożyć się do innych dowodów.
4. **„Peak alertu jest błędem sam w sobie”.** Odrzucone. Zachowanie najwyższej ważności incydentu może być poprawnym wymaganiem operatora. Błąd to mieszanie peak score/modules z innym, aktualnym evidence i explanation bez rozróżnienia.
5. **„Brak WS reconnect oznacza brak aktualizacji”.** Odrzucone. Działa REST fallback. Wniosek jest o zbędnej złożoności, braku resetu cursor i niedostatecznym pokazywaniu awarii.
6. **„Własna regresja/TLV muszą zniknąć”.** Odrzucone. To małe fragmenty kodu domenowego. Dojrzała biblioteka regresji nie naprawi semantyki czasu. Testy malformed IE uzasadniają odczyt TLV zamiast polegania tylko na klasach Scapy.
7. **„Nowa architektura wymaga dalszego wielkiego uproszczenia”.** Odrzucone. Największe duplikacje zostały już usunięte. Realny prosty zysk to jeden transport mniej i ujednolicenie kontraktów. Prace safety/quality mogą zwiększyć LOC.
8. **„Są trzy niezależne exploitable podatności dashboardu”.** Odrzucone. npm zgłasza trzy affected entries w jednym łańcuchu deweloperskim z jedną advisory minimatch. Nie wykazano zdalnego runtime exploit. Python produkcyjne zależności nie miały znanych advisory w świeżym zapytaniu.
9. **„Ablacja nie jest w ogóle możliwa”.** Zawężono: wagi0 pozwalają ręcznie badać wkład scoringu; brak kompletnego runnera i wyłączenia kontekstu/detektora. Badanie różnych scenariuszy nie zastępuje ablation identycznego capture.
10. **„Lokalne lab docs są utracone”.** Obalone. Pozostają w LOCAL i dwóch commitach. Gałąź rozwojowa ma innego przodka, więc ich brak to rozbieżność zakresu, nie operacja kasowania podczas audytu.

## Co pozostaje hipotezą

- Skala realnych false positives z IE update, hoppingiem, firmware/vendor rotations i jitterem. Kontrprzykłady są poprawnymi próbami logiki; nie wyznaczają częstości RF.
- Odporność splitu zegarów na nierówne klastry, różne capture paths, outliers, bardzo zbliżone TSF/skew i prawdziwe restart/CSA. Istnieją podstawowe kontrole syntetyczne; nie pełny dowód separacji urządzeń.
- Straty ramek podczas synchronicznego flush/serializacji i koszt przeliczania wszystkich AP; nie wykonano długiej sesji RF i nie przypisano im wymyślonego procentu utraty.
- Ryzyko błędów przy load, SQLite lockach i bardzo dużych eksportach. Potwierdzono mechanizmy i brak limitów; brak benchmarku docelowego obciążenia.
- Pełny PMF behavior, mobilność/roaming, drugi chipset/AP firmware i aktualna kompatybilność radia po naprawie — **BLOCKED sprzęt/dane**.
- Rzeczywiste UI recovery, focus, klawiatura, konsola, mały ekran i render wykresów — **BLOCKED browser host**. Statyczny przegląd i5 małych testów nie zamykają tego obszaru.

## Kontrola kompletności

Po drugim przebiegu ponownie sprawdzono zależności, ścieżki CLI, schema/API generated contract, prywatne katalogi i starszą lokalną wersję. Dodatkowo wykryto F26: nowy checkout przestał ignorować `data/evaluations`, podczas gdy LOCAL robi to poprawnie. Wszystkie potwierdzone problemy mają źródło i/lub reprodukcję. Żadna diagnoza nie jest opisana jako potwierdzone wykonanie RF ani browser test.

Przy końcowym shutdown smoke API sprawdzono również sprzątanie połączeń WS: SIGTERM zatrzymał przyjmowanie połączeń, ale proces czekał na background tasks bez nowego ruchu timeline. Dodatkowy SIGINT wymusił koniec. Potwierdzono źródło problemu w pętli bez receive/disconnect detection; rozszerzono F20. Nie zgłoszono zakończenia procesu przed kontrolą jego faktycznego stanu.

Audyt zakończono po przeglądzie istotnych modułów i udokumentowaniu ograniczeń; nie dlatego, że wszystkie obszary mają PASS. Blokady sprzętu/przeglądarki są jawnie pozostawione jako BLOCKED, nie rozwiązane przez podstawienie danych syntetycznych.
