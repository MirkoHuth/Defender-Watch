# Defender Watch

Zeigt in Echtzeit, was Windows Defender tut: welche Dateien er prüft, welches Programm das auslöst, wie lange es dauert und wie viel Leistung es kostet, was er gefunden und blockiert hat. Schwester-App von Net Watch, File Watch und Process Watch.

Die App ist auf Englisch. Diese Anleitung nennt die englischen Bezeichnungen, wo es hilft.

## Starten

`DefenderWatch.exe` doppelklicken und die Nachfrage der Benutzerkontensteuerung bestätigen. Eine Installation ist nicht nötig.

- Ohne Administratorrechte fehlen die geprüften Dateien, die Ausnahmen und die genaue Messung.
- Die Datei ist nicht signiert. Windows SmartScreen kann deshalb beim ersten Start warnen.
- Benötigt Windows 10 oder 11 (64 Bit) mit der WebView2-Laufzeit. Unter Windows 11 ist sie vorinstalliert.
- `DefenderWatch.exe --demo` startet mit erfundenen Daten und liest nichts vom PC.
- Beim Schließen läuft Defender Watch neben der Uhr weiter. Beenden: Rechtsklick auf das Symbol.

## Bereiche

| Bereich | Inhalt |
|---|---|
| Live | Links die Programme, die Prüfungen auslösen, rechts die Ordner. Je dicker die Linie, desto länger prüft Defender. Dazu Prozessor, Lesemenge und Speicher von Defender |
| Protection | Zustand aller Schutzfunktionen, Alter der Definitionen, letzte Scans, Ausnahmen mit Risikohinweis |
| Timeline | Das Defender-Protokoll der letzten 30 Tage in verständlicher Sprache, als Zeitleiste und Liste |
| Checked files | Jede kürzlich geprüfte Datei mit Auslöser und Dauer |
| Slowdowns | Programme, Ordner und Dateitypen nach Prüfdauer. „Precise measurement“ misst zur Kontrolle mit dem Werkzeug von Microsoft |
| Alerts | Meldungen mit Erklärung |
| History | Rechenzeit und Prüfungen nach Stunde oder Tag |

## Wovor Defender Watch warnt

Funde, gescheiterte Bereinigung, neue Ausnahmen, ausgeschalteter Schutz, blockierte Angriffe, veraltete Definitionen, dauerhaft hohe Last ohne Scan, Programme, die sich als Defender ausgeben.

Auch was geschah, während Defender Watch geschlossen war, wird beim nächsten Start gemeldet, soweit es im Windows-Protokoll steht. Beim allerersten Start gibt es keine Meldungen zu alten Einträgen, sie stehen aber in der Timeline.

## Grenzen

- Die Echtzeitprüfungen meldet die Defender-Engine selbst, samt Programm und Dauer. Microsoft nutzt diese Quelle für das eigene Messwerkzeug, dokumentiert sie aber nicht. Ein Defender-Update kann sie ändern.
- Dateien, die Defender außerhalb davon öffnet (Scans, Wartung), haben nur einen geschätzten Auslöser („estimated“).
- Prüfungen laufen gleichzeitig. Ihre Dauer zusammen kann länger sein als die verstrichene Zeit.
- Bei einem anderen aktiven Virenscanner hat Defender wenig zu tun, und die Anzeige bleibt fast leer.
- Bei sehr hoher Last kann Windows Ereignisse verwerfen. Defender Watch zeigt dann einen Hinweis.
- Die App zeigt nur an. Einstellungen ändert man in der Windows-Sicherheit (Knopf unten links).
- Microsoft dokumentiert nicht alle Eintragsnummern. Bei unbekannten zeigt die App den Originaltext von Windows („Show routine“).

## Daten

Alles liegt in `%LOCALAPPDATA%\DefenderWatch`. Defender Watch sendet nichts ins Netz.

Gespeichert werden Einstellungen, Meldungen, Summen je Programm und Ordner und die letzte Messung. Die Aufzeichnung der Messung wird nach der Auswertung gelöscht.

Zum Entfernen: Autostart (Start with Windows) abschalten, dann die EXE und den Datenordner löschen.

## Fehlersuche

`DefenderWatch.exe --selbsttest=D:\DEV\Defender_Watch\selbsttest.txt` prüft alle Schnittstellen, legt dafür kurz Dateien mit Zufallsdaten im Temp-Ordner an und schreibt einen Bericht ohne Dateinamen. Das dauert etwa eine Minute.

## Quellcode

Im Ordner `quellcode`, gebaut mit `build.bat` (Go ab 1.26). Alle Bibliotheken liegen bei.

- Oberfläche: `ui/`, Kern: `engine.go`, Erkennung: `detect.go`, Prüfungen der Engine: `engineev.go`, Protokoll in Klartext: `events.go`, Auswertung der Windows-Daten: `parse.go`, Dateizugriffe: `trace.go`, Ordnernamen: `places.go`, Demo: `sim.go`, Windows: `win_*.go`
- Bibliotheken: go-webview2, go-winloader, go-ole, golang.org/x/sys, Lizenzen jeweils in `third_party/`.
