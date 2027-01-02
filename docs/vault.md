# Vault: the password manager for the Windows apps

The core holds the data side of "Vault" (plugin `gatecontrol-vault` ≥ 1.0.0,
contract: `gatecontrol-plugins/plugins/gatecontrol-vault/README.md` "App-API"
and "Kryptoformat"; reference implementation: the Android app's
`vault/VaultRepository.kt`). The apps (Pro, Community) draw the page "Vault".
Everything is end-to-end encrypted: the server only ever sees ciphertext.

| Module | Purpose |
|---|---|
| `vaultCrypto` (`src/utils/vault-crypto.js`) | The crypto format (libsodium): Argon2id master key, user key, X25519 key pair, sealed vault keys, entries bound by AD; fixed test vectors shared with Android |
| `VaultService` (`src/services/vault.js`) | Availability via `GET /api/v1/client/plugins`, account (setup, unlock, recovery, new password, delete), sync with an offline outbox, entries, vaults / members / roles, key changes, emergency access, import, tags (index, rename / remove across vaults), backup codes (paste, files, PDF, ticks, conflicts of ticks merged), auto-lock, "remember unlock", clipboard, pushes |
| `registerBaseHandlers(…, { vault })` | IPC `vault:*` (`src/ipc/vault-handlers.js` lists arguments and answers) and the events `vault:state`, `vault:push` |
| `createBridgeApi()` → `window.gatecontrol.vault` | Renderer API |
| `src/utils/vault-trust.js` | The keys of the vaults this app knows, see "Known keys" |
| `vaultUtil` (`src/utils/vault.js`) | Pure helpers: server JSON, merge of the offline copy, entry JSON v1, TOTP (RFC 6238), password generator / strength, matching by web address, import (Bitwarden JSON; CSV of Chrome / Edge, Bitwarden, 1Password, KeePass, Firefox, Vault's own export), CSV export, API keys (formats, expiry, notes with keys), tags (cleaning, index, suggestions, filter, renaming), backup codes (normalising, reading text and PDF lines, target, merge, CSV line), push context |
| `wifiScan` (`src/services/wifi-scan.js`) | Wi-Fi networks nearby for Wi-Fi entries (Windows Native Wifi API via koffi), see below |
| `totpQr` (`src/services/totp-qr.js`), `totpQrUtil` (`src/utils/totp-qr.js`) | 2FA keys from QR codes (screen, clipboard, image file) for the entry editor, see below |
| `windowsHello` (`src/services/windows-hello.js`), `src/utils/vault-hello.js` | "Mit Windows Hello entsperren": a Windows Hello key (WinRT KeyCredentialManager via koffi) and the user key wrapped under its signature, see below |
| `vaultPdf` (`src/utils/vault-pdf.js`) | The text items of a PDF with backup codes (a port of the plugin's `ui/pdftext.js`), see "Backup codes" |
| i18n `vault.*` | The personal vault's default name, the suffix of conflict copies, the file dialogs of "QR-Code scannen" and of the backup code import |

No new runtime dependency (libsodium-wrappers-sumo is already there for `vaultCrypto`, jsQR — pinned to 1.4.0 — for the QR codes); `qrcode-generator` 1.4.4 (MIT) draws the QR codes of the tests (dev only).

## What stays where

- **Keys** (user key, key pair, vault keys) and **decrypted entries**: main
  process memory only, only while unlocked. `lock()` zeroes the keys.
- **Offline copy**: the server's encrypted records (account, vaults, entries)
  and the outbox of unsent saves in `<dir>/vault-<owner>.json` (owner: a hash of
  server URL + device token), written atomically. Never plaintext, never a key.
  Held by another program (a virus scanner): waited for. Not readable for
  longer: `copy_held`, nothing is begun anew over it; not writable: tried
  again until it works.
  A save leaves the outbox only when the server has it or a copy "(Konflikt)"
  took its place: the entry deleted for good elsewhere → a copy in the same
  vault; writing not allowed any more → one in the personal vault. The notice
  `kept` names both vaults. Its id is made with the user key: one copy, also
  with several devices; it holds only what this person wrote. Everything
  else refused (the vault is full) stays queued, is told once (`notices`) and
  tried again with every sync. `restoreAccount()` / `dropCopy()` while the
  account is there again: `account_back`.
- **Remember unlock**: only when the person turns it on — the user key
  protected by DPAPI (Electron `safeStorage`) in `<dir>/remember-<owner>.bin`.
- **Windows Hello unlock**: only when the person turns it on — the user key
  wrapped by a key only a Windows Hello signature gives, the record
  DPAPI-protected in `<dir>/hello-<owner>.bin` (see below).
- **Known keys**: the vault keys this app knows, wrapped with the user key, in
  `<dir>/known-<hash of the public key>.bin` (see below).
- **Settings** (auto-lock minutes): `<dir>/settings.json`.
- **Renderer**: lists get titles, user names and metadata; secrets only through
  `entry()`, `history()` and `copy()` (main writes the clipboard and clears it
  after 30 s when it still holds the value).

## Wiring an app

```js
const { app, clipboard, safeStorage, powerMonitor, dialog, shell } = require('electron');
const path = require('path');
const { VaultService, windowsHello } = require('@gatecontrol/client-core');

const vault = new VaultService({
  apiClient,                                           // configure() changes it in place
  dir: path.join(app.getPath('userData'), 'vault'),    // offline copy, settings, remembered key
  protect: VaultService.safeStorageProtect(safeStorage), // "remember unlock" (DPAPI)
  clipboard,                                           // copy() + clear after 30 s
  notificationCenter: notifications.notificationCenter, // pushes → sync + vault:push, toast click → page
  pushClient: notifications.pushClient,                // reconnect → ask again, sync
  powerMonitor,                                        // lock on lock-screen / suspend
  dialog, getMainWindow: () => mainWindow,             // „Datei wählen …“ of the backup code import
  trashItem: (p) => shell.trashItem(p),                // „Originaldatei löschen?“ → recycle bin
  hello: windowsHello.createWindowsHello({ log }),     // "Mit Windows Hello entsperren" (Windows; elsewhere unavailable)
  helloName: 'GateControl Pro Vault',                  // the Hello key's name: one per app and login
  log,
});
vault.start();
mainWindow.on('hide', () => vault.windowHidden());     // auto-lock "immediately" (0)
mainWindow.on('minimize', () => vault.windowHidden());

registerBaseHandlers(ipcMain, { /* … */, vault });     // vault:* channels, reset on server:setup
app.on('before-quit', () => { vault.lock('quit'); vault.stop(); });
```

The page exists while `status().state === 'available'`. Route of the page and of
its toasts: `plg-gatecontrol-vault` (NotificationCenter `navigate` carries the
context `{ topic, event, vaultId, emergencyId, page: 'home' | 'emergency' }`).

Argon2id (64 MiB, 3 passes) runs in the main process for setup, unlock, recovery
and a new password and takes about 0.3–1 s; show a busy state.

## API keys and secrets (type `apikey`)

The seventh entry type: an API token, a key pair (AWS, OAuth client), a CI
secret or an SSH key. Same entry JSON v1 as every type (`{ v, type, title, fav,
notes, urls, match, apps, fields, custom }`); the plugin (≥ 1.6.0) and Android
write the same. Fields, all strings, all optional:

| Field | Meaning |
|---|---|
| `service` | provider ("GitHub", "AWS"): the list's second line, searched |
| `secret` | the value — masked, several lines allowed (a private key) |
| `keyId` | Access Key ID / Client-ID / public key — not secret |
| `environment` | `production` \| `staging` \| `test` \| `development` |
| `scopes` | "repo, workflow" — overview only, nothing is checked |
| `envName` | the variable it is used under ("GH_TOKEN") |
| `expires`, `remind` | ISO day; days before it to remind (`"0"` off, missing = 14) |
| `created`, `rotated` | ISO days ("Zuletzt rotiert") |
| `preset` | `generic` \| `github-token` \| `github-actions` \| `aws` \| `oauth` \| `ssh` \| `keystore` — only labels and suggestions |
| `fileName`, `fileSha256` | signing keys from files: the original file name and the SHA-256 (hex) of its bytes |

Deliberately no `password` / `username`: an API key is never offered for a
login form (`matchEntries` leaves it out). `entryValue(d, 'password')` of an API
key is its `secret` (Enter in the quick search), `entryValue(d, 'env')` the
lines `NAME=value` of "Als Umgebungsvariablen kopieren" (`envText`; an AWS key
pair adds `AWS_ACCESS_KEY_ID`). Copies are cleared after 30 s like every copy.

- **Formats recognised on the device only** (`detectSecret`, IPC `vault:detect`):
  GitHub `ghp_` / `github_pat_` / `gho_`, AWS `AKIA` / `ASIA`, Stripe
  `sk_live_` / `sk_test_`, GitLab `glpat-`, Slack `xoxb-` / `xoxp-`, a PEM head,
  an SSH public key → `{ preset, service, kind, environment? }`.
- **Expiry** (`expiryInfo(data, now)`): days until `expires` on the device's
  day, state `expired` / `soon` (within `remind` days) / `ok`. Worked out after
  the unlock only; the server never learns a date (no push).
- **Notes with keys** (`noteSecrets`, IPC `vault:note-secrets` / `vault:convert-note`):
  `NAME=value`, `export NAME="value"`, `Name: value` (name says key / token /
  secret …, value long without blanks) and bare values of a known format; a
  line "läuft ab 31.03.2027" right after one becomes its expiry. The page only
  gets masked values (`maskSecret`); main creates the entries and, on request,
  removes the lines from the note (its earlier version stays in the history).
- **Generator**: `format: 'hex' | 'base64url'` with `bytes` 16–64 — random
  bytes for a secret of one's own.
- **Import / export**: Bitwarden's SSH keys (type 5) become API keys with the
  preset `ssh`. `exportCsv()` writes the portal's columns (`vault, type, title,
  favorite, url, username, password, totp, notes, fields`; an API key's secret
  in `password`, its key id in `username`, the rest as `name: value` lines in
  `fields`), and the import reads that file back with every type and field
  (also cards, Wi-Fi and identities).

### Signing keys from files

„Signing-Keys“ on the import page (and files dropped on the list) bring Java
keystores, PKCS#12, private and public keys into the vault — no new type: API
keys with the preset `ssh` or `keystore`, so the portal and older apps show
them as API keys (unknown presets fall back to „Allgemein“). Read and checked
in main only (`utils/vault-keys.js`, `VaultService.keysAdd … keyExport`), the
page gets rows without any secret. Recognised by content, at most 20 KB a
file:

| File | Entry |
|---|---|
| `.jks` / `.keystore` (JKS), `.p12` / `.pfx` (also a PKCS#12 named `.jks`), a `.pem` with a certificate | preset `keystore`: `secret` = the file as one line of Base64 (a `.pem`: its text), `keyId` = alias (none: the CN), `created` / `expires` = the certificate's validity (ISO day, UTC), `remind` `"30"`, `envName` `KEYSTORE_BASE64` (not for a `.pem`), `fileName`, `fileSha256`; custom „Keystore-Passwort“ (secret), „Key-Passwort“ (secret, only when it differs), „Fingerprint“ (SHA-256 `AA:BB:…`) |
| `.key` (OpenSSH, PEM PKCS#1 / SEC1 / PKCS#8), `.ppk` (PuTTY v2 / v3), `.pub` (OpenSSH, RFC 4716, PEM), a `.pem` with only a key | preset `ssh`: `secret` = the private key as in the file (encrypted stays encrypted, a `.ppk` stays a `.ppk`), `keyId` = the public key as one OpenSSH line, `fileName`, `fileSha256`; custom „Fingerprint“ (`SHA256:…`), „Passphrase“ (secret, only when there is one) |

The custom field names are fixed German words on every platform. A private key
and its `.pub` become one entry — paired by the public key (an OpenSSH or PuTTY
key carries it unencrypted), else by the file name; a `.pub` alone is an entry
with only the public key. Passwords are checked before anything is saved: JKS
by its integrity hash, the key entry by Sun's key protector (decrypted only to
check its digest; the keystore password is tried first), PKCS#12 with
node-forge (MAC), OpenSSH with bcrypt-pbkdf, PEM / PKCS#8 with Node's crypto,
PuTTY by its MAC (v3: Argon2id / Argon2i from libsodium; Argon2d and JCEKS are
not supported). A fingerprint already in an API key of the vault (custom „Fingerprint“ or
„Fingerabdruck“) is a duplicate and left out.
The detail shows the file (name, size, format, holder — read with the stored
password) and warns when `fileSha256` no longer matches; „… speichern“ writes
the original bytes through the Save dialog (a private key with LF line ends),
`entryValue(d, 'fileBase64')` is „Als Base64 kopieren“ and `envText` of a
keystore is always `KEYSTORE_BASE64=<Base64 of the file>`. The test vectors
(`test/fixtures/signing-key-vectors.json`) were made with keytool, openssl,
ssh-keygen and puttygen; their expected values come from those tools.

## Tags (plugin 1.7.0)

`tags` is a top-level array of strings on the entry (not in `fields`), **missing
when there are none** — never `[]`, so an entry without tags stays byte for
byte as before. The server is not changed. The rules are the plugin's (README
"Tags (1.7.0)", portal `ui/logic.js`, Android `VaultTags.kt`);
`test/fixtures/tag-vectors.json` is a copy of the plugin's file, **unchanged**,
and `test/vault-tags.test.js` checks every case of it.

| Rule | |
|---|---|
| Clean one tag (`cleanTag`) | Unicode NFC; U+0000–U+001F, U+007F and `,` → a blank; runs of JavaScript `\s` (the no-break space too) → one blank; trim; leading `#` (and one blank) removed; the first 40 code points, trimmed again |
| Same tag (`tagKey`) | `toLocaleLowerCase('de')` equal — the first spelling stays (`bank` = `Bank`, `Büro` ≠ `Buro`) |
| Per entry (`normalizeTags`) | no doubles, at most 20 (the first 20 distinct ones), sorted by `localeCompare('de', { sensitivity: 'base' })`, equal ones by their UTF-16 code units |
| No hierarchy | `Privat/Familie` is one tag; no colours, no list of its own |
| A later format | `tags` that is not an array of strings is kept exactly as it is (`tagsEditable` false): its strings are shown (`entryTags`), it is not edited |

Older versions (core ≤ 1.9) keep `tags` when they save (unknown keys stay).
List summaries carry `tags` (the strings, ≤ 20); the quick search already finds them.

- **Pure helpers** (`vaultUtil`; the apps' renderer `vault-state.js` follows the same rules and vectors): `tagIndex` (tag → count and
  `vaults: { vaultId: n }`, the spelling most entries use), `topTags` (the 8
  most used of the filter bar), `canonicalTag` ("bank" → "Bank"),
  `tagSuggestions` (the target vault's first, then the other vaults'; "Neuer
  Tag" unless it exists; an empty field: the 6 most used of the target vault),
  `addTag`, `tagMatch` (one tag or `{ untagged: true }`, AND with the rest),
  `retagEntry` / `retagPlan`.
- **"Tags verwalten"**: `tags()` (IPC `vault:tags`) → the tags of the entries
  outside the trash, per vault, with `canChange`. `retag({ from, to | null,
  scope?, dryRun? })` (IPC `vault:retag`) renames (onto an existing name:
  merged; the name is taken as given — pass `canonicalTag`) or removes a tag in
  every vault one may write, or only in `scope`. Entries in the trash change too
  (a restored entry shows no old name); read-only vaults (`kept: { vaultId: n }`)
  and entries of a later format or type (`locked`) are left out and counted.
  The saves go out at once in batches ≤ 48 KB / ≤ 100, each on top of its
  revision; a conflict takes the other version, changes it again and sends it
  once more (no "(Konflikt)" copy); `stale_key` fetches the new key first; an
  entry with an unsent change, and everything after a network failure, go to
  the outbox (`queued`) and leave with the next sync. Each change is a new
  version (the history keeps the last 10). `dryRun` gives the dialog's numbers
  (`count`, `byVault`, `kept`, `locked`, `merge`).
- **Import**: Bitwarden JSON `folders` / `folderId` and `collections` /
  `collectionIds`; Bitwarden CSV `folder` (one tag — never split at a comma) and
  `collections`; KeePass(XC) `Group` without the root group (`Root/Internet/Mail`
  → `Internet/Mail`; entries in `Recycle Bin` / `Papierkorb` are marked and left
  out unless chosen — then with the rest of the path as their tag); 1Password
  `Tags` and the columns `tags`, `tag`, `folder`, `group`, `grouping`
  (LastPass), `category`, `kategorie`, `ordner`, `collections` (split by `,` or
  `;`). `importParse(text, opts)` / `importPreview(opts)` (IPC
  `vault:import:preview`, without the file again) / `importSave(vaultId, opts)`
  take the preview's choices `{ keepTags = true, extraTag = '', takeRecycled =
  false }` and answer `recycled`, `tagsFrom` ('folders' | 'collections' |
  'groups' | 'tags'), `tags: { tags: [{ tag, count }], tagged, untagged }` and the
  tags of each preview row. Duplicates are found without tags and pass none on.
- **Own CSV**: no new column (older versions would fall back to the generic
  CSV and lose types and fields) — the tags are the line `tags: Bank, Finanzen`
  in `fields`, after `url:` / `app:`; older versions read it as the custom field
  "tags", newer ones as tags.
- **API keys from a note** ("Neue anlegen"): the new entries take the note's tags.
- **Emergency view**: the summaries carry the tags (read-only); the page builds
  its tag bar from them.

### Entries of a later version

A type this version does not know is no longer dropped: decrypted entries go
through `normalizeEntry(json, { keepUnknown: true })`, the list marks them
`known: false`, and the page shows them read-only with every field masked.
Saving one is refused (`read_only`; a new entry of an unknown type: `invalid`;
`encryptItem` writes only `ITEM_TYPES`), trash / restore / a key change keep it
unchanged. This holds for every type a later version brings.

## Backup codes (plugin 1.8.0)

The one-time codes a service hands out when 2FA is set up live on the **login or
2FA entry** they belong to, as the top-level key `backup` (not in `fields`):

```jsonc
"backup": {
  "codes": [ { "c": "1047 2291", "used": "2026-12-02" }, { "c": "3385 6102" } ],
  "added": "2026-12-18",   // ISO day, optional
  "source": "file"         // file | pdf | paste | manual | note | import, optional
}
```

**No key without codes** (never `{ codes: [] }`), so an entry without codes stays
byte for byte as before. The server is not changed: the codes, their number and
the service stay inside the encrypted blob. The rules are the plugin's (README
"Backup-Codes", portal `ui/logic.js`, Android `VaultBackupCodes.kt`);
`test/fixtures/backup-code-vectors.json` is a copy of the plugin's file,
**unchanged**, and `test/vault-backup.test.js` checks every section of it (and
fails when the plugin adds one this file does not check).

| Rule | |
|---|---|
| One code (`cleanBackupCode`) | NFC; U+0000–U+001F, U+007F and `,` → a blank; runs of `\s` → one blank; trimmed; 1–64 code points (longer: dropped, never cut); kept as written (to compare with the printout) |
| Same code (`backupKey`) | without blanks and `-`, `toUpperCase()` equal — the first stays, used when either is (the earlier day) |
| Per entry (`normalizeBackup`) | at most 50 codes in file order; `used` an ISO day or missing (another value of a later version is kept and counts as used); other keys of the object and of each code are kept |
| A later shape | `backup` that is not `{ codes: [{ c: string }] }` is kept exactly as it is (`backupEditable` false): never ticked, never replaced |
| Types | login and 2FA show the section (`backupPlace`); other types keep the key unshown |
| Warning (`backupState`) | 2 or more codes: none left `empty` (red), 2 or fewer `low` (yellow, filter „Wenige Backup-Codes“, `backupLowSummaries`); a single recovery code never warns |

Older versions (core ≤ 1.9) keep `backup` when they save (unknown keys stay). The
summaries carry `backupLeft` / `backupTotal` (never a code) and `apps`.

- **Reading codes** (`parseBackupCodes(text, { fileName })`): ≤ 64 KB of text,
  NFKC, columns (3 blanks, tab, `,` / `;`, a list number inside the line), list
  marks and ticks (`[x]`, `✓`, `~~…~~`, `(verbraucht)` …), candidates of 6–32
  letters / digits in up to 8 groups, the most frequent shape with ≥ 3 codes is
  `sure` (the others „sieht anders aus“), one long code a recovery code
  (`single`), the service from a head line or the file name, the account from an
  e-mail address, `Konto:` / `Account:` or `name@host`. `decodeText` reads a
  file's bytes (UTF-8, UTF-16 with BOM, else Windows-1252).
- **PDF** (`src/utils/vault-pdf.js`): a port of the portal's own reader
  (`ui/pdftext.js`, no library) — the same text items, hence the same lines
  (`pdfText`) and codes as the portal and the vectors (`pdfText`, `pdfFiles`).
  It runs in the main process on the bytes in memory (≤ 5 MB, ≤ 50 pages),
  inflates with `DecompressionStream`, writes no file and uses no worker. An
  encrypted PDF answers `encrypted`, a scan without a text layer `no_text` (no
  OCR). unpdf (pdf.js), which Drive uses for its search text, is not used here:
  on the three PDFs of the vectors it gives the same lines, but other items (67
  instead of 24 for the browser print — pdf.js splits runs differently), so a
  PDF the vectors do not cover could come out in other lines or columns than in
  the portal; the port gives the very items the vectors hold, in memory, without
  a worker or a file path.
- **VaultService**: `backupParse({ text } | { bytes, fileName })` → `{ kind,
  fileName, found, target }` (`target`: `backupTarget` over the writable login /
  2FA entries — title, host, app, user name; a pick only for one top score ≥ 3);
  `backupPick()` (the file dialog; needs `opts.dialog`) and `backupFiles(paths)`
  (dropped files — the preload takes the paths from Electron `webUtils` only):
  .txt, .text, .csv, .md, .pdf or no extension, at most 10, each with a `token`
  when `opts.trashItem` is given; `backupTrash(token)` („Originaldatei
  löschen?“) puts that file into the recycle bin (`shell.trashItem`, never
  deleted for good) only while size and time are still those that were read;
  the lock forgets the tokens. `backupSave({ id } | { vaultId, title }, codes,
  source)` replaces an entry's set (the old one stays in its history) or makes
  „Neuer Eintrag“ (a login without a password); `backupMark(id, code, used)`
  ticks one (today) or opens it again — read role and emergency view:
  `read_only`; `backupOffer(id)` / `backupTakeOver(id, { remove })` move a block
  of codes in the note or a custom field „Backup Codes“ into the section.
- **Copying** one code: `copy({ id, field: 'backup:<index>' })` — the clipboard
  is cleared after 30 s like a password; ticking is the page's own question
  („Als verbraucht“), never automatic.
- **Conflicts**: a save that conflicts only in used marks (two people ticked
  codes of a shared entry at the same time) is merged (`backupMerge`: used wins,
  the earlier day; with the base version three-way, the side that changed a mark
  wins) and sent again on top of the server's revision — no copy „(Konflikt)“.
  Every other conflict stays as before.
- **Import**: a file that is no export but backup codes answers
  `import_backup_codes` (the page opens the backup code import with it);
  Bitwarden / KeePass / 1Password entries with codes in a note or a custom field
  are counted (`backup` of the preview) and taken over with `takeBackup` (default
  on, „Backup-Codes übernehmen“). Vault's own CSV: no new column — the line
  `backup: 1047 2291 ✓, 3385 6102` in `fields` (a `✓` is used, its day is not in
  the file: today on re-import).

## Wi-Fi networks nearby (Wi-Fi entries)

The edit form of a Wi-Fi entry offers "WLAN in der Nähe suchen": IPC
`vault:wifi-scan` → `window.gatecontrol.vault.wifiScan()` →
`{ ok, networks: [{ ssid, security, signal, connected }] }`.

- Needs the vault **unlocked** (`locked` otherwise) and counts as activity
  (the person asked for it).
- Windows only, through the Native Wifi API of `wlanapi.dll` (koffi, loaded on
  the first scan; no `netsh`, so it does not depend on the Windows language):
  `WlanOpenHandle` → `WlanEnumInterfaces` → `WlanScan` on every interface →
  about 3.5 s for the drivers → `WlanGetAvailableNetworkList` (+
  `WlanGetNetworkBssList` for the security of each access point) →
  `WlanFreeMemory` / `WlanCloseHandle`. A scan takes about 4 s; calls while one
  runs share it.
- `ssid`: UTF-8 (latin1 when the bytes are not UTF-8); hidden networks are left
  out. One row per SSID (the strongest), connected first, then by signal
  (0–100), at most 100.
- `security` uses the strings of Vault's Wi-Fi entries (the portal derives the
  QR code type from them): `WPA3` (SAE), `WPA2/WPA3` (SAE and PSK, transition
  mode), `WPA2` (RSNA-PSK), `WPA` (WPA-PSK), `WEP`, `Offen` (open, OWE), `''`
  when unknown. Enterprise networks map to `WPA2` / `WPA3` / `WPA` as well.
- Codes: `no_adapter` (not Windows, no WLAN service / adapter), `service_off`
  (WLAN AutoConfig not running), `radio_off` (WLAN switched off),
  `location_denied` (`ERROR_ACCESS_DENIED`: since Windows 11 24H2 scan results
  need "Standortdienste" and "Desktop-Apps Zugriff auf Ihren Standort
  erlauben"), `failed`.
- For `location_denied` the page opens `ms-settings:privacy-location` through
  `shell:open-external`, which allows exactly that settings page besides
  http(s) links (`isAllowedSettingsUri`, `src/utils/external-url.js`).

## 2FA key from a QR code ("QR-Code scannen")

Next to "2FA-Schlüssel" (entries of type login and 2FA code) the edit form offers
"QR-Code scannen" with three sources: IPC `vault:totp-qr` →
`window.gatecontrol.vault.totpQr(source)` →
`{ ok, uris: ['otpauth://totp/…'] }` (at least one), else `{ ok: false, code }`.

- Needs the vault **unlocked** (`locked` otherwise, also when it locked while the
  scan ran) and counts as activity. One scan at a time (a second call waits).
- `source: 'screen'`: every display through Electron's `desktopCapturer`
  (`types: ['screen']`) at its native resolution (`thumbnailSize`: the largest
  display size × scale factor). When nothing is found and the main window is
  visible, the window is made fully transparent (`setOpacity(0)`, ~250 ms for
  the compositor) for one more capture and restored right after: it may cover
  the website's QR code. Windows / macOS only; elsewhere there is one capture.
- `source: 'clipboard'`: `clipboard.readImage()` (e.g. after Windows + Shift + S).
- `source: 'file'`: `dialog.showOpenDialog` (PNG, JPG, GIF, BMP, WebP, ≤ 30 MB).
  PNG / JPG through `nativeImage`; GIF, BMP and WebP through the Windows shell's
  thumbnail (`nativeImage.createThumbnailFromPath`, 2048 px), elsewhere
  `unsupported`.
- Decoding: [jsQR](https://github.com/cozmo/jsQR) 1.4.0 (Apache-2.0, pure
  JavaScript, no native build) in a worker thread
  (`src/services/totp-qr-worker.js`; in the main process when the worker cannot
  start). Bitmaps (BGRA from `toBitmap()`) never reach the renderer. Images
  ≥ 2000 px wide are searched at half size first (normal and light-on-dark
  codes; ~0.4 s for a 4K screen), then at full size (small codes); smaller
  ones at full size. A found code is painted white and the image searched
  again (several codes); when nothing is found, four overlapping tiles are
  searched (jsQR mixes up two codes of the same size).
- Only `otpauth://totp/…` URIs that the vault's own parser accepts
  (`parseTotp`: SHA1 / SHA256 / SHA512, 6–8 digits) are returned, deduplicated.
  `otpauth-migration://offline?data=…` (Google Authenticator's "Konten
  exportieren"; protobuf `MigrationPayload` with `OtpParameters { secret,
  name, issuer, algorithm, digits, type }`) becomes one `otpauth://totp/Issuer:Account?secret=…&issuer=…`
  URI per TOTP account (HOTP and MD5 accounts are left out).
- Codes: `none_found` (no QR code with a 2FA key), `hotp` (only
  `otpauth://hotp` codes: "HOTP wird nicht unterstützt"), `invalid_code`
  (an otpauth code without a usable key), `no_image` (no image in the
  clipboard), `unsupported` (image format, or no screen capture), `cancelled`
  (file dialog closed), `failed`.
- The page puts the chosen URI into the 2FA field (digits, period and algorithm
  stay in it), fills the title from the issuer / account while it is empty and,
  for logins, the user name from the account when it is empty and looks like an
  e-mail address or user name. Several codes: the person picks one.
- Neither images nor URIs are logged (only the source, the number of codes or
  the code).

## Unlock with Windows Hello ("Mit Windows Hello entsperren")

Like the Android app's fingerprint unlock (the user key under a Keystore key
that only a strong biometric releases), the Windows apps can open Vault with
Windows Hello — face, fingerprint or PIN. Hello gates real key material: the
key that unwraps the user key exists only as a signature Windows makes after
the person confirmed. The master password is never stored.

### Approach

- **Windows Hello key** (`Windows.Security.Credentials.KeyCredentialManager`):
  `RequestCreateAsync(name, ReplaceExisting)` makes a per-user RSA 2048 key in
  the Microsoft Passport key storage provider (in the TPM when there is one;
  the private key never leaves Windows). Name: `<helloName> <owner>` — one key
  per app and login.
- **Stable key material**: the key signs a 32-byte random challenge with
  `RequestSignAsync` (one prompt). RSA PKCS#1 v1.5 / SHA-256 signatures are
  deterministic, so the same key signs the same challenge to the same bytes
  every time (the scheme of KeePassXC's Windows Hello quick unlock). Turning Hello on
  checks this: the signature must verify as PKCS#1 v1.5 under the key's public
  key (`check: 'pkcs1'`, verified again before every unwrap); otherwise a second
  signature must be byte-equal (`check: 'repeat'`), else Hello is not turned on.
- **Wrapping**: wrapping key = HKDF-SHA256(ikm = signature, salt = challenge,
  info = `gcv1:hello-wrap-key`); the user key is wrapped with vault-crypto's
  `wrap()` (XChaCha20-Poly1305, AD `gcv1:user-key:hello:<key name>`).
- **On disk**: `hello-<owner>.bin` = DPAPI (`safeStorage`) of the JSON record
  `{ v, keyName, challenge, publicKey, check, wrapped }`. Never the signature,
  the wrapping key or the user key. Local only: not part of the plugin's
  crypto format, nothing goes to the server.
- **Calling WinRT**: directly through koffi (already a dependency, like
  `wifi-scan.js`): `RoGetActivationFactory` → the statics' COM vtables,
  `IAsyncInfo.Status` polled with `setTimeout` (Electron's main thread keeps
  pumping messages while the dialog is open; its STA apartment is kept, plain
  Node gets `RoInitialize(MTA)`), `CryptographicBuffer` for `IBuffer`s. No
  PowerShell, no native addon, nothing unsigned shipped. The Hello dialog
  opens in another process (CredentialUIBroker) and often behind a desktop
  app's window — also with `RequestVerificationForWindowAsync` (the Drive
  vault confirmation, owned by the app window). So before every prompt
  `AllowSetForegroundWindow(ASFW_ANY)`, and while it is open `WinRt.focuser`
  finds its window (`Credential Dialog Xaml Host`) on every poll and brings it
  to the front (`SetForegroundWindow`, `BringWindowToTop` when refused): for a
  few seconds after it appeared, and later whenever the app's own window is
  in front of it — never pushing another app aside. The log shows each step
  (dialog open after … ms, behind the app window → to the front, in front, or
  no dialog after 10 s) and the result; never secrets. A CryptographicBuffer round trip checks the
  vtable layout before Hello is offered. One Hello call at a time.

Rejected alternatives:

- **WebAuthn PRF / hmac-secret in the renderer**: the pages are `file://`
  (opaque origin, no valid RP ID; a custom scheme is not accepted as a
  WebAuthn origin), Electron has no passkey UI of its own, and Windows Hello
  supports PRF only on recent Windows 11 builds — Windows 10 and most current
  Windows 11 machines would get nothing.
- **A PowerShell 5.1 helper with the WinRT projections**: 0.5–1.5 s start per
  call, blocked by Constrained Language Mode / AppLocker in managed
  environments, a separate (background) process that cannot bring the Hello
  dialog to the front, and the signature would cross a process boundary.
- **UserConsentVerifier** (a yes/no prompt in front of a DPAPI key): gates no
  key material — any process of the user could read the DPAPI key without the
  prompt.

### Flows

- **Turn on** (`setHello({ on: true, password })`, vault settings): the vault
  must be unlocked and the master password is entered again (checked with
  Argon2id; the key Hello will guard is the one this password opens). Then
  Windows asks — creating the key and signing may be two prompts. Turning it
  on replaces "remember unlock" (that would open without the person);
  "remember unlock" cannot be turned on while Hello is on (`hello_on`).
  Already on: nothing happens (a new key would void the record).
- **Unlock** (`unlockHello()`): one prompt (a second call shares it), the user
  key is unwrapped and checked against the account (`keysFrom`: the private key
  must open and match the public key). Auto-lock, lock screen and suspend lock
  as always; the keys are only in memory while unlocked.
- **Failed / cancelled**: `hello_cancelled`, `hello_locked` (Windows Hello is
  locked: too many wrong PINs), `hello_failed` count; after `MAX_FAILS` (3) in
  a row `helloBlocked` is true and only the master password (or the recovery
  key) opens — that resets the count. "Use the password instead" in the
  dialog (`UserPrefersPassword`) goes to the password at once.
- **Hello key gone or changed** (Hello reset, PIN removed, the key made again
  elsewhere, a record of another account): `hello_invalid` — record and key
  are removed, the master password opens.
- **Turn off** (`setHello({ on: false })`, also while locked): record and
  Windows Hello key (`DeleteAsync`, no prompt) go.
- **Master password changed, recovery**: the user key stays, so Hello keeps
  working (the record wraps the user key, not a password-derived key).
- **Account deleted** (here or on another device) / another login: the record
  and the key of that login go (`deleteAccount`, account gone); each login has
  its own record and key.
- **Not available** (`status().helloAvailable` false, `helloReason`):
  `unsupported_os` (not Windows, no KeyCredentialManager), `remote_session`
  (Remote Desktop — Hello does not work there), `not_set_up` (no Windows
  Hello / PIN for this user), `no_protect` (DPAPI unavailable), `error`. The
  apps hide the option or disable it with the reason (for `not_set_up` with a
  button to Windows' sign-in options: `shell:open-external` allows exactly
  `ms-settings:signinoptions`); a Hello unlock that is already on keeps its
  record and offers the master password meanwhile.
- Logged: statuses, codes and HRESULTs only — never a signature, key or the
  challenge.

### Threat model

| Attacker | Can | Cannot |
|---|---|---|
| Has the disk / a backup, not the Windows login | — | read `hello-*.bin` (DPAPI needs the user's Windows credentials); even with it, unwrap without the Hello key's signature (TPM-bound private key) |
| Another Windows user on the PC | — | open the user's DPAPI data or use their Hello key |
| Malware running as the user, vault locked | read the DPAPI record; ask Windows for a signature — Windows shows the Hello dialog and the person must confirm | get the signature without the person confirming (unlike "remember unlock", where any process of the user opens the DPAPI key silently) |
| Malware running as the user, vault unlocked / while the person types | read the main process' memory, log keys — as with the master password | — (out of scope for every password manager) |
| Knows the Windows PIN and has the logged-in PC | open the vault with Hello (the PIN is a Hello factor) | — : turning Hello on makes the Windows Hello credentials an alternative to the master password; the settings text says so |
| Admin / SYSTEM, kernel | everything | — (out of scope) |
| The server | — | nothing about Hello reaches it |

Without a TPM, Windows keeps Hello keys in software (protected by the user's
Hello credentials) — weaker against an offline attacker who also breaks DPAPI.
Hello's own anti-hammering (TPM lockout of PIN tries) is the brute-force
limit; the app's `MAX_FAILS` only moves the person to the master password.

### Tests

- `test/vault-hello.test.js`: wrapping (fixed HKDF vector, wrong key / record /
  AD fail, no key material in the record), VaultService's state machine with a
  fake provider, IPC, and end to end through the real WinRT code on fake COM
  objects.
- `test/windows-hello.test.js`: the COM layer against fake COM objects (koffi
  callbacks as vtables): slots, statuses, async errors and timeouts, the dialog
  to the front, every object released, every HSTRING deleted, every CoTaskMem
  copy wiped.
- `test/windows-hello.win.test.js` (CI job "Windows Hello", `windows-latest`):
  the real WinRT without a prompt — availability answers, buffers round trip,
  KeyCredentialManager activation, `IsSupportedAsync`, `OpenAsync` of a missing
  key.
- On a real Windows PC (manual): turn on (both prompts in front of the app),
  unlock, cancel ×3 → master password, Hello reset / PIN removed →
  `hello_invalid`, Remote Desktop → unavailable, quick search (Strg+Alt+P).

## Known keys

The app remembers the keys of the vaults (`utils/vault-trust.js`, local only: no part of the plugin's format).
Everything is readable with whatever key opens it; **written** is only with a known key:

- the key a vault was made with here, or had when it came to this device (for a copy of an earlier version: as the
  copy held it);
- a new key made by a holder of the one before. The sealed key is a `crypto_box_seal` like any other; its one-time key
  pair comes from `HMAC-SHA256(key before, "gcv1:next:<vaultId>:<rev>:" ‖ recipient's public key ‖ new key)`
  (`sealNext`, `follows`; vectors `test/fixtures/vault-next-key-vectors.json`, the same for every app);
- a key a person confirmed (`keyCheck(vaultId)` → `check: 'key'` with its `code`, `confirmKeys(vaultId, { code })`). Until
  then entries stay readable and changes wait in the outbox (`vaults()[].check`). `confirmKeys(vaultId, { code, deny:
  true })`: nobody made it — remembered (`denied`), the page keeps warning.

After a confirmation only that key and those that follow it may be written with; the ones that could be written with before
still open entries, also to encrypt them anew, but no other key follows them. Is the record of known keys not readable for a moment, the app
only reads and tries again; damaged or gone although there was one (`hadKeys` in the copy), nothing is learned: a
person is asked. `before` in the copy keeps the vaults as an earlier version left them until the first unlock.

`addMember(vaultId, userId, role, safetyNumber)` and `emergencyAdd(userId, waitHours, safetyNumber)` need the number
that was shown and compared; another key by now: error `safety`.

The personal vault keeps its key and its kind. A key change (someone left) gives the new key only to members whose
safety number was compared here: added on this device, or confirmed (`check: 'members'`, `confirmKeys(vaultId, {
members })`). A change that was interrupted goes on only with a key made by a holder of the vault's key of now, or one
confirmed.

The vault's key of now makes the ones before it *earlier* keys: they only open. Names the server one of them again (a backup
was put in on the server), a person is asked once (`check: 'key'`, `checkKind` / `kind`: `'earlier'`; a key not seen before:
`'new'`; the personal vault, when the record is gone: `'personal'`, with
`entries: { total, opens, titles, seen }` — every entry here and every waiting change tried with that key alone. None opens:
refused. Only some: the person looks at their titles; what does not open stays, a waiting change like that is not sent.
`confirmKeys` takes `seen`, which stands for exactly that answer). Drive and Notes do the same per vault (`top` in the record of
known keys). A key made for a change whose answer never came is forgotten before the next attempt.

Before anything waiting is sent, the app looks whether the vaults still have the keys known here: the server compares the
generation alone, and after a backup another key can have the same one. Drive and Notes ask for a vault's keys again before a
write when that was more than 30 s ago, and once more after an upload (`sure()`).

Older keys stay known, so a save made before a key change goes out after a lock, and a **backup brought back** reads as
before. Is the server's state older than the copy (`epoch` of the sync changed, or its counter or a key generation went
back), `_catchUp()` takes the server's entries, sends entries it does not have and keeps different ones as a copy
"(Konflikt)" — once, also with several devices. An unsent change of this device goes first, on top of the server's entry
or as a new one. As long as a question about a vault's key is open (or the record is not readable), its entries here
stay as they are and nothing of it is sent (`back` in the copy: the vaults still to be compared).

### The server does not know the account

"No account", or an account with another key, never removes the copy: `status().gone` = `'none'` | `'other'`, the copy
stays readable with its own master password, also after a restart. Is the account there again, all goes on.

- While `gone` is set nothing but `GET` goes out (`account_gone`), and before the account is changed or deleted the app asks
  whether it is still this one.
- `restoreAccount(password)` (`'none'`, unlocked): the record this password opens and personal vault are set up again, so the master password and
  the recovery key stay; the entries follow, shared vaults stay as below. Emergency access has to be set up anew.
- `dropCopy({ confirm: true })`: the copy on this device goes, after the page asked. Only this and `deleteAccount()` remove it.
- `exportEncrypted(password)`: every entry (the trash left out) as a `.gcvault` file, encrypted with the master password
  (Argon2id, XChaCha20-Poly1305, AD `gcv1:export`); `importParse(text, { password })` reads it. The page offers it before the copy goes.
- A record of the same account that replaces the one that last opened here keeps that one beside it (`kept`); it opens the
  copy as long as the server's is not newer. With a newer one the old password never opens the copy: it was probably changed
  on another device (`password_changed`, the page asks for the new one). The copy and the older record stay on disk.

### A vault the server does not list any more

`GET sync` names the vaults that ended for this person (`ended: [{ id, created, at }]`, plugin 1.8.2: deleted, or no member any
more). Those go from the copy; changes never sent stay until the person has seen them (only these, nothing else of the
vault). It counts only for the very vault known here: the same `created`, seen with a key known here (`sure` in
the copy). Another vault under a known id is left out. Limit: a copy that never saw the
time a vault was made (`created`) cannot tell the two apart by it. Waiting changes then go
to the vault listed now. A vault missing **without** that (a backup from before it was made) stays: `lost` in the copy,
`vaults()[].lost` = `{ ended, unsent, taking }`, its entries readable, not writable. Is it listed again, it goes back to
its place and is compared (`back`).

Limit: a plugin before 1.8.2 does not say what ended. There a missing vault stays only when the app sees that a backup was
brought back (the counter or `epoch`); if the counter has passed the old value again by then, the vault goes as before.
Changes never sent stay in any case. A refusal without a code of the plugin (a blocked address, a maintenance page) is a
disturbance: it never counts as "no account", "missing" or "ended".

- `takeLost(vaultId)` → `{ vaultId }`: its entries, unsent changes first, into a new vault of this person. Id and key
  of the new vault come from the person's user key and the old id, the ids of the entries from both, so a second try,
  an interruption or another device of the person ends in the same vault with the same entries. Only a vault with exactly
  that key is written to. An entry leaves the old copy once the server has it in the new vault.
- `removeLost(vaultId)`: the copy goes, after the page asked.

Drive's vault folders and Tresor notebooks (`services/drive-vault.js` "known keys", DPAPI, prints of the keys only) follow
the same rules: a wrap that follows the key before (`wrapNext`, `follows`), `keyCheck` / `confirmKey`, error
`vault_key_check`. `rotate()` gives a new key only to devices approved on this PC or confirmed in the call
(`vault_devices_check` with what to confirm).
