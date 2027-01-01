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
| `{"order":"status"}` | `{"ok":true,"vpn":{"state"},"rules":{"always_on","kill_switch","admin_only"},"recent":[{"at","order","program","you"}]}` |
| `{"order":"connect"}` | `{"ok":true}` |
| `{"order":"disconnect"}` | `{"ok":true}`; beendet ein laufendes Verbinden (dort `ended`) |
| `{"order":"killswitch","on":true}` oder `false` | `{"ok":true}` |

`recent` sind die letzten 20 Schaltvorgänge. `program` ist nur ein Hinweis, `you` heißt: dasselbe Konto. Schaltende Aufträge laufen
nacheinander in der Reihenfolge des Eintreffens, `status` wartet nie.

Ablehnung: `{"ok":false,"code"}`, nie mit Texten von Windows, Pfaden oder Adressen.

| `code` | Bedeutung | Verbindung |
|---|---|---|
| `invalid` | kein gültiger Auftrag | bleibt; bei der ersten Nachricht endet sie |
| `too_long`, `version`, `account` | zu lange Zeile; andere Fassung; wer fragt, ist nicht festzustellen oder nicht zugelassen | endet |
| `too_many` | zu viele Nachrichten (30 je Minute und Konto) oder Schaltvorgänge (10) | endet bei Nachrichten |
| `session` | geschaltet wird nur aus einer Sitzung, die gerade benutzt wird | bleibt |
| `policy` | eine Richtlinie schreibt es vor, auch für Administratoren | bleibt |
| `admin_needed` | „Ausschalten nur mit Administratorrechten“ ist an | bleibt |
| `ended` | ein Trennen kam dazwischen | bleibt |
| `not_set_up` | noch kein Zugang eingerichtet | bleibt |

Je Konto höchstens 4 von 16 Verbindungen; eine fünfte schließt der Dienst sofort. Kommt 2 Sekunden lang keine ganze Zeile, schließt
er auch.
