# gc-vpn-service: Protokoll

Ein Dienst für das VPN, der als System läuft. Die App braucht dann für Verbinden und Trennen keine Administratorrechte. Bisher
gibt es den Zugang (der Dienst holt Konfiguration und Richtlinie selbst), den Tunnel und den Kill-Switch. Keine App liefert ihn aus.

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
| `{"order":"status"}` | `{"ok":true,"vpn":{"state","waits","problem","sent","received","kill_switch","blocked","suspended","block_problem","boot","targets","leads"},"rules":{"always_on","kill_switch","admin_only"},"recent":[{"n","at","order","program","you"}]}` |
| `{"order":"connect"}` | `{"ok":true,"n"}`, sobald der Server geantwortet hat; sonst nach höchstens 20 Sekunden eine Ablehnung, versucht wird es weiter |
| `{"order":"disconnect"}` | `{"ok":true,"n"}`; beendet ein laufendes Verbinden (dort `ended`) |
| `{"order":"killswitch","on":true}` oder `false` | `{"ok":true,"n"}` |
| `{"order":"setup","server","key"}` | `{"ok":true}`: Zugang eingerichtet. Nur mit Administratorrechten |
| `{"order":"renew","key"}` | `{"ok":true}`: neuer Schlüssel für dasselbe Gerät am eingerichteten Server |
| `{"order":"set","boot","admin_only","targets"}` | `{"ok":true}`: Schalter für den ganzen PC, mindestens einer. `boot` und `admin_only`: `true` oder `false`. `targets`: was durch den Tunnel geht, leer heißt alles. Nur mit Administratorrechten |
| `{"order":"hand_back"}` | `{"ok":true,"n"}`: Tunnel und Sperre sind weg, die App führt das VPN wieder selbst. Nur mit Administratorrechten |
| `{"order":"look"}` | `{"ok":true}`: nachgesehen, ob sich am Server etwas geändert hat |

`state` ist `not_set_up`, `off`, `connecting` oder `connected`. `sent` und `received` sind die Bytes seit dem Verbinden. `waits` sagt,
warum es noch nicht steht: `name` (der Name des Servers lässt sich nicht auflösen), `no_answer` (er antwortet nicht), `driver` (wireguard.dll
oder ihr Treiber geht nicht), `windows` (etwas anderes in Windows). `kill_switch`: Die Person will ihn. `blocked`: Die Sperre steht.
`suspended`: Der Notausgang hat sie ausgesetzt. `block_problem`: Windows lehnt die letzte Änderung daran ab, es gilt weiter, was vorher
war. Diese vier fehlen, wenn es nicht so ist. `boot`: `off`, wenn der PC beim Hochfahren nicht von selbst verbinden soll, `required`, wenn
der Server es vorschreibt; sonst fehlt es. `targets`: nur das geht
durch den Tunnel; fehlt es, alles. `leads`: `app`, solange die App das VPN führt. `problem` betrifft den Zugang und fehlt, wenn alles stimmt:

| `problem` | Bedeutung |
|---|---|
| `folder` | Der geschützte Ordner ließ sich nicht anlegen. Jedes Nachsehen und `setup` versuchen es noch einmal |
| `store` | Was darin steht, ist nicht zu lesen. Es bleibt liegen, bis ein Administrator neu einrichtet |
| `moved` | Der Ordner hatte einen anderen Besitzer oder andere Rechte und kam beiseite: Das VPN muss neu eingerichtet werden |
| `network` | Windows gibt keine Verbindungen her |
| sonst | woran der letzte Abruf scheiterte (`unreachable`, `certificate`, `refused`, `forbidden`, `off`, `answer`). Was vorher galt, gilt weiter |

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
| `admin_needed` | `setup`, `set`, `hand_back`, oder „Ausschalten nur mit Administratorrechten“ ist an | bleibt |
| `unreachable`, `certificate` | der Server antwortet nicht brauchbar; sein Zertifikat passt nicht | bleibt |
| `refused`, `forbidden`, `off` | der Server kennt den Schlüssel nicht; lässt das Gerät nicht; hat es ausgeschaltet | bleibt |
| `answer` | der Server hat keine gültige Konfiguration oder Richtlinie geschickt | bleibt |
| `other_device` | `renew`: Der Schlüssel gehört zu einem anderen Gerät, oder es hat neue WireGuard-Schlüssel | bleibt |
| `store` | es lässt sich nichts speichern | bleibt |
| `name`, `no_answer`, `driver`, `windows` | `connect`: noch nicht verbunden, wie `waits`. Der Dienst versucht es weiter, bis jemand trennt | bleibt |
| `ended` | ein Trennen kam dazwischen, oder der Dienst hält an | bleibt |
| `app` | `connect`, `killswitch`: Die App führt das VPN, oder hat es noch nicht losgelassen | bleibt |
| `not_set_up` | noch kein Zugang eingerichtet | bleibt |

`setup`, `set` und `renew` zählen wie Schaltvorgänge. Alle drei Aufträge zum Zugang laufen neben der Reihe: Ein langsamer Server hält das Trennen
nicht auf.

Trennen wird nie wegen einer Zahl abgelehnt. Es zählt für sich; ab dem 31. in einer Minute wartet jedes weitere eine Sekunde.

Je Konto höchstens 4 von 16 Verbindungen. Eine fünfte ist nur zum Trennen: begrüßen, `disconnect`, und nach einer halben Sekunde ohne
Zeile ist Schluss; jeder andere Auftrag endet mit `too_many`. Auch wenn alle Konten zusammen 15 belegen, bleibt so eine frei. Jede
weitere schließt der Dienst sofort. Kommt 2 Sekunden lang keine ganze Zeile, schließt
er auch.

## Ablage

`%ProgramData%\GateControlVpnService`, der Ort kommt von Windows. Der Ordner entsteht in einem Schritt mit seinen Rechten: nur System
und Administratoren, nichts geerbt. Liegt dort schon etwas mit anderem Besitzer, anderen Rechten oder ein Verweis, kommt es daneben
(`….fremd-` und ein zufälliger Name) und wird nie übernommen. Darin steht `state.json`: Server, Zugangsschlüssel, die letzte gültige Konfiguration. Geschrieben
wird erst vollständig daneben, dann umbenannt. Felder, die der Dienst nicht kennt, bleiben erhalten.

Die Konfiguration (`src/conf.rs`) wird streng gelesen: nur bekannte Felder, jedes höchstens einmal, genau eine Gegenstelle, höchstens 16 KB.
Befehle (`PostUp` und ähnliche) gibt es nicht.

## Wer das VPN führt

Die App oder der Dienst, nie beide (`src/system/vpn-lead.js`, `lead` in `src/tunnel.rs`). Im geschützten Ordner steht es in `lead.json`:
`{"leads":"service"}`, sonst die App. Schalten darf nur, wer dort steht **und** `lead.lock` allein geöffnet hält. Windows gibt die Datei
frei, sobald ein Prozess endet, wie auch immer.

- **Übergeben:** Die App hält die Datei, baut Tunnel und Kill-Switch ab, prüft das, trägt den Dienst ein und lässt los. Bricht es
  vorher ab, führt sie weiter. Der Dienst sieht alle 5 Sekunden nach, und sofort, wenn jemand verbinden will.
- **Zurückgeben** (`hand_back`): Der Dienst baut zuerst Tunnel und Sperre ab und trägt dann die App ein. Endet er dazwischen, führt er
  nach dem nächsten Start weiter.
- **Eine ältere App** kennt das nicht. Steht ein Adapter der Art `GateControl`, der nicht der des Dienstes ist, gibt der Dienst von selbst
  zurück, samt Sperre, und bleibt dabei, bis ihm eine App das VPN wieder übergibt.
- Führt die App, hebt der Dienst beim Start eine Sperre auf, die noch von ihm steht. Lässt sich die Datei gerade nicht lesen, ändert er nichts.

## Tunnel

Ein Faden hält ihn so, wie er sein soll (`src/tunnel.rs`), alle anderen sagen nur, was gewünscht ist. Er soll stehen, wenn die Richtlinie
es verlangt, oder wenn jemand verbunden und seitdem nicht getrennt hat. Das steht in `tunnel.json` neben `state.json` und gilt auch
nach einem Neustart; das Ende des Dienstes oder ein Update zählen nicht als Trennen.

Beim Hochfahren des PCs kommen zwei Schalter dazu: Ist `boot` aus, bleibt der Tunnel dann weg, bis jemand verbindet. Schreibt der Server
das Verbinden vor, kommt er, auch wenn zuletzt jemand getrennt hat. Ein Absturz des Dienstes ist kein Hochfahren: Danach steht alles wie
vorher, auch der Kill-Switch. Woran er das Hochfahren erkennt: an einem flüchtigen Schlüssel in der Registry
(`HKLM\SOFTWARE\GateControlVpnService`), den nur Administratoren ändern können. Mit dem „Schnellstart“ von Windows ist Herunterfahren und
Einschalten für den Dienst wie Standby, er läuft danach einfach weiter.

- **Verbunden** heißt: Der letzte Handshake ist höchstens 185 Sekunden her. Nennt die Konfiguration kein Lebenszeichen, gilt eines alle 25 Sekunden.
- **Adresse des Servers:** zuerst, was der Namensserver jetzt nennt, dann die, unter der er zuletzt geantwortet hat, dann die übrigen, je 10
  Sekunden lang. Schweigt der Namensserver 3 Sekunden, kommt die bekannte sofort dran. Gemerkt wird nur eine, unter der er geantwortet hat.
  Dieser PC selbst, `0.0.0.0`, Rundruf und Multicast sind nie ein Server.
- **Nur ausgewählte Ziele** (`targets`), je Zeile ein Netz, eine Adresse oder ein Name. Ist eine Zeile nicht zu lesen, wird alles abgelehnt. Das
  Netz des VPN (/24) und seine Namensserver kommen dazu. Namen löst der Dienst auf, sobald der Tunnel steht, und dann etwa alle 2 Minuten
  wieder; eine Adresse, die ein Name nicht mehr nennt, bleibt bis zum nächsten Verbinden. Unter welcher Adresse es den Server gibt, dorthin
  führt nie ein Ziel, auch wenn es denselben Namen hat. Hat das VPN kein IPv6, sind IPv6-Ziele verbunden nicht zu erreichen, statt still am
  Tunnel vorbeizugehen (umgekehrt ebenso); Programme nehmen dann IPv4. Lässt der Server keine Auswahl zu
  (`splitTunnelModes`), geht alles hindurch.
- **Windows** (`src/win/tunnel.rs`): wireguard.dll neben der exe, Adapter `gatecontrol0`; Adressen, Namensserver, MTU und Routen ohne andere
  Programme. Führt eine Route den Weg zum Server in den Tunnel, bekommt er eine eigene daran vorbei, und sie folgt dem Netz des PCs. Mit dem
  Trennen ist alles weg. Welche Route ihm gehört, steht in `tunnel.json`: Nur diese löscht der Dienst, nach einem Absturz beim nächsten Start.
  Hat jemand anderes eine Route genau zum Server gesetzt, benutzt er sie und lässt sie stehen.

## Kill-Switch

Die Sperre (`src/block.rs`, `src/win/block.rs`) sind eigene Filter in der Filterplattform von Windows. Die Einstellungen und Regeln der
Windows-Firewall bleiben, wie sie sind. Die Filter gelten weiter, wenn der Dienst endet oder abstürzt, und beim Hochfahren schon, bevor
er läuft. Geändert werden sie in einem Schritt, ohne Lücke; scheitert das, bleibt, was war.

| Lage | Sperre |
|---|---|
| eine Richtlinie schreibt sie vor | immer, auch ohne Tunnel |
| die Person will sie, und der Tunnel soll stehen | ja, auch beim Hochfahren und solange noch verbunden wird |
| die Person will sie, hat aber bewusst getrennt | nein, bis wieder verbunden wird |
| der Notausgang hat sie ausgesetzt | nein, bis das Verbinden wieder einmal gelingt |
| die Ablage ist nicht zu lesen oder kam beiseite | unverändert, bis sie gelesen oder neu eingerichtet ist. Der Notausgang öffnet auch dann |

Erlaubt bleiben: dieser PC selbst, alles durch den Tunnel, das Heimnetz (10/8, 172.16/12, 192.168/16), das Netz des PCs (höchstens /24
und /64, dazu fe80::/10), die Adresse vom Router (DHCP, auch mit IPv6) und die Nachbarsuche von IPv6. **Nur für diesen Dienst:** die Gegenstelle des VPN und der Server, je genau
Adresse und Port, und Namensabfragen. Woran Windows ihn erkennt: sein Programm und seine Dienstkennung. Die hat er nur mit
`sidtype unrestricted`; ohne sie setzt er keine Sperre.

Solange sie steht, fragt der Dienst selbst nach Namen (`src/dns.rs`), zuerst nimmt er aber die Adresse, unter der der Server zuletzt
geantwortet hat (`src/reach.rs`). Eine gefälschte Antwort öffnet nichts: Zertifikat und Schlüssel werden trotzdem geprüft.

**Was sie nicht aufhält:** Fragt ein Programm den Router im Heimnetz nach einem Namen, fragt der am Tunnel vorbei weiter. Und Verkehr, den der
PC nur weiterleitet (WSL2, virtuelle PCs, Hotspot), läuft an diesen Filtern vorbei.

**Notausgang** (gc-vpn-unblock.exe, `src/win/rescue.rs`), nur mit Administratorrechten: hält den Dienst an, löscht die eigenen Filter, merkt sich
das Aussetzen und startet ihn wieder. Er braucht dafür weder den Dienst noch etwas, was dieser sich gemerkt hat. Das Aussetzen gilt auch nach
einem Neustart des PCs, bis das VPN wieder einmal steht.

**Ohne den Dienst keine Sperre:** Die Filter gehören für Windows zu `GateControlVpn`. Ist der Dienst entfernt oder startet er nicht von selbst,
setzt Windows sie beim nächsten Hochfahren nicht wieder ein. Wer ihn entfernt, ruft trotzdem vorher den Notausgang auf: Bis zum Neustart gelten sie.

## Einrichten, erneuern, entfernen

`gc-vpn-setup.exe` (`src/setup.rs`, `src/win/setup.rs`), aufgerufen von App und Installer: `install`, `update`, `remove`, `state`. Es nimmt die
Dateien neben sich und läuft nur aus „Programme“. Beide Apps bringen es mit; eingerichtet ist der Dienst einmal für den PC.

- **Ablage:** `C:\Program Files\GateControl VPN\<Nummer>`, je Fassung ein Ordner. Größer heißt neuer, eine ältere ändert nichts. Die Nummer
  steht im Programm und kommt vom Bauen (`GC_VPN_NUMBER`).
- **Erneuern:** ablegen, Prüfsummen vergleichen, den Dienst umstellen, starten. Antwortet er nicht innerhalb von 30 Sekunden, geht es eine
  Fassung zurück, wenn deren Dateien noch die sind, mit denen er sich zuletzt gemeldet hat (`versions.json` im geschützten Ordner). Die Sperre
  bleibt dabei stehen.
- **Geht auch das nicht,** hebt das Programm die Sperre auf und lässt die App führen: Niemand soll wegen eines Updates ohne Internet sein.
- **Der Dienst** startet mit Windows, läuft als `LocalSystem` mit `sidtype unrestricted`, und Windows startet ihn nach einem Absturz neu.
- **Entfernen:** zuerst die Sperre, dann der Dienst, der Notausgang im Startmenü, die Dateien und der geschützte Ordner.

## Abrufen

Nur `GET` mit dem Schlüssel des Dienstes (`gcs_…`), nur über https. Das Zertifikat prüft Windows ohne Ausnahme, Weiterleitungen werden nicht
verfolgt, eine Antwort ist höchstens 256 KB groß und dauert höchstens 30 Sekunden. Gefragt wird beim Start, alle 5 Minuten (mit bis zu einer
Minute Versatz) und auf `look`. Nach einem `look` mit Änderung fragt der Dienst nach 3½ Minuten noch einmal. Lehnt der Server den Schlüssel
ab, wächst der Abstand bis auf eine Stunde.

Ein neuer Schlüssel steht schon in `state.json`, bevor er zum ersten Mal benutzt wird: Mit der ersten Benutzung gilt am Server der alte nicht
mehr. Endet der Dienst dazwischen, macht er damit weiter. Übernommen wird immer alles zusammen oder nichts. Verworfen wird ein neuer
Schlüssel nur, wenn der Server ihn ablehnt oder er zu einem anderen Gerät gehört; sonst wartet er, höchstens vier zugleich, und der
neueste kommt zuerst dran. Ein gescheitertes `renew` oder `setup` verschiebt das nächste Nachsehen nicht.
