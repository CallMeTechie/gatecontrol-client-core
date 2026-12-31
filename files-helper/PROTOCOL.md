# gc-files-helper: Protokoll

Die App läuft mit Administratorrechten. Dateien der angemeldeten Person liest und schreibt er nie selbst, sondern
über dieses Programm, das die Rechte der Person hat. Gegenstelle: `UserFiles`
(`src/services/user-files.js`).

## Start

`gc-files-helper.exe launch` (erhöht, vom Client) startet dieselbe exe als `run` mit dem Token des Explorers dieser Sitzung.
Beide benutzen stdin und stdout, die der Client angelegt hat. Unter Windows sind das benannte Pipes von Node mit zufälligem
Namen; ein Geheimnis geht nicht darüber, und was von dort kommt, prüft die App wie alles von außen. Umgebungsvariablen liest
der Helfer nicht; Node reicht unter Windows einige durch (z. B. PATH, SYSTEMROOT, TEMP). Der
Starter schreibt genau eine Nachricht, dann nur noch der Helfer:

| Nachricht | Bedeutung |
|---|---|
| `{"event":"launched","pid","level","sameUser"}` | Konto und Rechtestufe des Kindes sind geprüft. Danach kommt `ready` mit derselben `pid` |
| `{"event":"error","code","detail"}` | nicht gestartet: `no_shell` (kein Explorer), `elevated_shell` (Explorer erhöht, obwohl es eine niedrigere Stufe gibt), `no_access`, `not_safe` (die Person dürfte die exe oder ihren Ordner ändern), `launch` |

Die Prüfung `not_safe` kommt für den Starter selbst zu spät. Die App startet ihn deshalb nur aus „Programme“ und meldet in der
portablen Fassung gleich `local_unsafe`.

Es gibt keinen Ersatzweg. Startet der Helfer nicht, gibt es kein Hoch- und Herunterladen.

## Rahmen

Länge (u32 LE, ohne sich selbst), ein Byte Art, Inhalt. `J`: JSON. `D`: Daten. Höchstens 4 MiB, Daten höchstens 1 MiB. Alles andere
beendet die Verbindung. Ein Auftrag trägt eine Nummer `r`, die Antwort dieselbe. Der Helfer arbeitet der Reihe nach.

| `op` | Auftrag | Antwort |
|---|---|---|
| `choose` | `paths` (vom Auswahlfenster) | mehrmals `{more:true, items:[{n, name, size, folders, link}]}`, dann `{skipped:{links, denied, other, more}}`; beim Durchgehen der Ordner dazwischen `{alive:true}`, höchstens alle 5 Sekunden und nur, wenn es weitergeht; `n: null` ist ein leerer Ordner, `link` das Ziel einer gewählten Verknüpfung |
| `open` | `n` | `{size}`; `local_changed`, wenn es nicht mehr die gewählte Datei ist |
| `read` | `n, at, len` | Rahmen `D`: `r` (u64 LE), dann genau `len` Bytes |
| `close` | `n` | `{same}`: noch dieselbe Datei mit demselben Stand |
| `forget` | `n` | `{}` |
| `begin` | | `{n, room, nameMax}`: neue Datei in „Downloads“, vorläufiger Name, schon als „aus dem Internet“ gekennzeichnet |
| `write` | `n`, dahinter ein Rahmen `D` ohne `r` | `{}` |
| `finish` | `n, name` | `{marked}` oder `{taken:true}`. Überschrieben wird nie |
| `drop` | `n` | `{kept}`: verworfen. Wartet hinter `finish` schon ein `drop`, bekommt die Datei ihren Namen gar nicht erst (`finish`: `invalid`). Ist sie schon fertig, verschwindet sie nur, wenn sie noch genau die gespeicherte ist (Kennung, Größe, Änderungszeit); sonst bleibt sie, `kept: true` |
| `show` | `n` (fertig gespeichert) | `{shown}` |

Fehler: `{r, error}` mit `invalid`, `local_denied`, `local_changed`, `local_space`, `too_many`, `busy`.

## Was gilt

- Der Helfer erfährt weder Server noch Zugang noch Passwörter. Er hat kein Netz im Code.
- Der Client behandelt ihn als fremd: Ein anderes Programm der Person kann ihn übernehmen, es hat dieselben Rechte. Pfade nennt er nie,
  außer als Text zum Anzeigen (`link`).
- Verknüpfungen in einem gewählten Ordner werden genannt, nicht verfolgt.
