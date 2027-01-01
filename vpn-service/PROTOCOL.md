# gc-vpn-service: Protokoll

Ein Dienst für das VPN, der als System läuft. Die App braucht dann für Verbinden und Trennen keine Administratorrechte. Bisher
gibt es nur das Gerüst: Der Dienst nimmt Aufträge an, prüft sie und antwortet `not_set_up`. Keine App liefert ihn aus.

## Verbindung

Pipe `\\.\pipe\ProtectedPrefix\Administrators\GateControl.Vpn`. Anlegen dürfen sie nur Administratoren, benutzen darf sie jedes
interaktiv angemeldete Konto dieses PCs. Nicht zugelassen sind Anmeldungen aus dem Netz, Gäste und Programme mit niedriger Stufe.

- **Die App** öffnet sie mit `SECURITY_IDENTIFICATION` und prüft vor der ersten Nachricht, dass der Prozess am anderen Ende der
  ist, den die Dienstverwaltung für `GateControlVpn` nennt, und dass dieser Dienst als `LocalSystem` läuft.
- **Der Dienst** stellt bei jedem Auftrag aus dem Token fest, wer fragt. Angaben in der Nachricht zählen dafür nie.
- Lässt sich die Pipe nicht anlegen, läuft der Dienst trotzdem, versucht es alle 5 Sekunden wieder und schreibt es einmal ins
  Ereignisprotokoll.

## Nachrichten

Je Zeile ein JSON-Objekt in UTF-8, höchstens 16 KB. Unbekannte, fehlende oder doppelte Felder und andere Werte werden ohne
Wirkung abgelehnt. Die erste Nachricht nennt die Fassung: `{"hello":1}` → `{"ok":true,"version":1}`. Der Dienst versteht seine
und die vorige; sonst `{"ok":false,"code":"version","versions":[älteste, neueste]}`.

| Auftrag | Antwort |
|---|---|
| `{"order":"status"}` | `{"ok":true,"vpn":{"state","problem"},"rules":{"always_on","kill_switch","admin_only"},"recent":[{"n","at","order","program","you"}]}` |
| `{"order":"connect"}` | `{"ok":true,"n"}` |
| `{"order":"disconnect"}` | `{"ok":true,"n"}`; beendet ein laufendes Verbinden (dort `ended`) |
| `{"order":"killswitch","on":true}` oder `false` | `{"ok":true,"n"}` |

`problem` fehlt, wenn alles stimmt. `folder`: Der geschützte Ordner ließ sich nicht anlegen. `store`: Was darin steht, ist nicht zu
lesen; der Dienst lässt es, wie es ist.

`recent` sind die letzten 20 Schaltvorgänge seit dem Start des Dienstes. `n` zählt sie und steht auch in der Antwort auf den
Auftrag: So erkennt die App, ob sie selbst geschaltet hat. `you` heißt: dasselbe Konto. `program` ist nur ein Hinweis und bei
anderen Konten leer; Zeichen, die man nicht sieht oder die die Schreibrichtung ändern, fehlen darin.

Schaltende Aufträge laufen nacheinander in der Reihenfolge des Eintreffens, `status` wartet nie. Wer gewartet hat, wird vor dem
Schalten noch einmal festgestellt. Hält der Dienst an, hört ein laufendes Verbinden auf, und was wartet, beginnt nicht mehr.

Ablehnung: `{"ok":false,"code"}`, nie mit Texten von Windows, Pfaden oder Adressen.

| `code` | Bedeutung | Verbindung |
|---|---|---|
| `invalid` | kein gültiger Auftrag | bleibt; bei der ersten Nachricht endet sie |
| `too_long`, `version`, `account` | zu lange Zeile; andere Fassung; wer fragt, ist nicht festzustellen oder nicht zugelassen | endet |
| `too_many` | zu viele Nachrichten (30 je Minute und Konto, `status` eigens 240), Schaltvorgänge (10) oder Verbindungen | bleibt nur bei Schaltvorgängen |
| `waiting` | von diesem Konto wartet schon ein Verbinden | bleibt |
| `session` | geschaltet wird nur aus einer Sitzung, die gerade benutzt wird | bleibt |
| `policy` | eine Richtlinie schreibt es vor, auch für Administratoren | bleibt |
| `admin_needed` | „Ausschalten nur mit Administratorrechten“ ist an | bleibt |
| `ended` | ein Trennen kam dazwischen, oder der Dienst hält an | bleibt |
| `not_set_up` | noch kein Zugang eingerichtet | bleibt |

Trennen wird nie wegen einer Zahl abgelehnt. Es zählt für sich; ab dem 31. in einer Minute wartet jedes weitere eine Sekunde.

Je Konto höchstens 4 von 16 Verbindungen. Eine fünfte ist nur zum Trennen: begrüßen, `disconnect`, und nach einer halben Sekunde ohne
Zeile ist Schluss; jeder andere Auftrag endet mit `too_many`. Auch wenn alle Konten zusammen 15 belegen, bleibt so eine frei. Jede
weitere schließt der Dienst sofort. Kommt 2 Sekunden lang keine ganze Zeile, schließt
er auch.

## Ablage

`%ProgramData%\GateControlVpnService`, der Ort kommt von Windows. Der Ordner entsteht in einem Schritt mit seinen Rechten: nur System
und Administratoren, nichts geerbt. Liegt dort schon etwas mit anderem Besitzer, anderen Rechten oder ein Verweis, kommt es daneben
(`….fremd-0`) und wird nie übernommen. Darin steht `state.json`: Server, Zugangsschlüssel, die letzte gültige Konfiguration. Geschrieben
wird erst vollständig daneben, dann umbenannt. Felder, die der Dienst nicht kennt, bleiben erhalten.

Die Konfiguration (`src/conf.rs`) wird streng gelesen: nur bekannte Felder, jedes höchstens einmal, genau eine Gegenstelle, höchstens 16 KB.
Befehle (`PostUp` und ähnliche) gibt es nicht.
