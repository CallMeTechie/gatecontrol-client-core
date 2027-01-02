'use strict';

/**
 * GateControl – Vault (Core service)
 *
 * The data side of the page "Vault" in the Windows apps: the end-to-end
 * encrypted password manager of the plugin `gatecontrol-vault` (contract:
 * the plugin's README "App-API" and "Kryptoformat"; reference: the Android
 * app's vault/VaultRepository.kt), over the device token of the existing
 * ApiClient (MessengerApi transport):
 *
 *   GET  /api/v1/client/plugins                                is the plugin there?
 *   ALL  /api/v1/client/plugins/gatecontrol-vault/api/…        account, people, sync, vaults, items, emergency
 *
 * - Crypto: utils/vault-crypto.js (libsodium). The account keys and the
 *   vault keys live in memory only while unlocked; lock() zeroes them.
 *   Decrypted entries exist only in memory, only while unlocked.
 * - Offline copy: the server's ENCRYPTED records (account, vaults, items) and
 *   the outbox of saves not yet confirmed, as JSON in `<dir>/vault-<owner>.json`
 *   (owner: a hash of server + device token; another login never sees it),
 *   written atomically (tmp + rename). Never plaintext, never a key.
 * - Sync: send the outbox → fetch every page of GET sync since the last
 *   counter → fetch vaults shared since (vault=<id>&since=0) → send what was
 *   saved meanwhile → a manager's app changes keys that need it (rekey in
 *   steps ≤ 48 KB / ≤ 100 entries). A save goes to the outbox first, so it
 *   works offline. A `conflict` keeps both versions (the other as a copy
 *   "… (Konflikt)"); `stale_key` encrypts again with the vault's new key.
 * - Auto-lock: after `autoLockMinutes` without touch() (1, 5, 15, 60); 0 =
 *   when the window is hidden (windowHidden()). Always on lock-screen /
 *   suspend when a powerMonitor is given.
 * - "Remember unlock" (Windows: DPAPI through Electron safeStorage): the
 *   user key protected by `opts.protect` in `<dir>/remember-<owner>.bin` —
 *   only when the person turns it on; turned off, the file goes.
 * - "Mit Windows Hello entsperren" (opts.hello, services/windows-hello.js):
 *   the user key wrapped by a key derived from a Windows Hello signature
 *   (utils/vault-hello.js), the record DPAPI-protected in
 *   `<dir>/hello-<owner>.bin`. Turning it on needs the vault unlocked and the
 *   master password; it replaces "remember unlock". After MAX_FAILS failed or
 *   cancelled Hello unlocks only the master password opens (until it did).
 * - Clipboard: copy() writes a secret and clears it after 30 s when it is
 *   still the same text.
 * - Availability like Schule: the page exists while GET /api/v1/client/plugins
 *   lists `gatecontrol-vault`. Pushes (topics `plugin:gatecontrol-vault:*`)
 *   start a sync and emit 'push'; a toast click opens the page (route
 *   `plg-gatecontrol-vault`, context { topic, event, vaultId, emergencyId, page }).
 *
 * Failures are thrown as MessengerError { code }: the plugin's codes
 * (`conflict`, `forbidden`, `no_account`, `not_found`, `exists`, `limit`,
 * `last_manager`, `rekeying`, `stale_key`, `invalid`), the transport's
 * (`network`, `timeout`, `not_configured`, `http_<status>`), and this
 * service's own: `locked`, `wrong_password`, `recovery_key`, `weak_password`,
 * `read_only`, `too_large`, `no_setup`, `not_remembered`, `remember_failed`,
 * `unsupported`, `empty`, `import_encrypted`, `import_unknown`, `import_backup_codes` (a file of backup codes, no export),
 * `copy_held` (another program holds a file of the vault just now), `user_key_damaged` (the right password, but its package
 * holds no key: repairPassword or the recovery key), `not_damaged`, `recovery_key_damaged`, `access_damaged` (a trusted
 * person's package), `key_mismatch`, `no_recovery_key` (confirmRecoveryKey without one),
 * `invalid_answer`, `hello_on` (remember while Windows
 * Hello is on); Windows Hello: `hello_unavailable`, `hello_off`, `hello_cancelled`, `hello_locked`, `hello_failed`,
 * `hello_invalid` (the Hello key is gone or changed: turned off), `hello_blocked` (too many tries); wifiScan(): `no_adapter`,
 * `service_off`, `radio_off`, `location_denied`, `failed`; totpQr(): `none_found`, `hotp`, `invalid_code`,
 * `no_image`, `unsupported`, `cancelled`, `failed`; backup codes (plugin 1.8.0): `too_large`, `encrypted`, `no_text`,
 * `unreadable`, `format`, `missing`, `changed`, `cancelled`, `not_found`, `read_only`; signing keys from files
 * (keysAdd … keyExport): `no_import`, `cancelled`, `empty`, `failed`, `not_found`, `read_only`.
 *
 * Events: 'state' (status()), 'push' (context of a Vault push message).
 */

const EventEmitter = require('events');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const MessengerApi = require('./messenger-api');
const { PLUGINS_PATH } = require('../utils/messenger');
const vc = require('../utils/vault-crypto');
const vault = require('../utils/vault');
const trust = require('../utils/vault-trust');
const vh = require('../utils/vault-hello');
const vpdf = require('../utils/vault-pdf');
const vkeys = require('../utils/vault-keys');
const { t } = require('../i18n');
const { accountJob, sharedCheck } = require('../utils/account-job');
const Kind = require('../utils/answer-kind');

const { MessengerError } = MessengerApi;

/**
 * Whether record `a` of an account is newer than `b` of the same one. Since plugin 1.8.3 `rev` begins at a multiple of 1024 of the
 * account's own; a record from before counts from 1: then only what was counted is compared.
 */
function newerRev(a, b) {
  const old = Math.min(a.rev, b.rev) < 1024;
  return (old ? a.rev % 1024 : a.rev) > (old ? b.rev % 1024 : b.rev);
}

/** A file that is there, but that another program holds just now. */
const HELD = ['EBUSY', 'EPERM', 'EACCES'];

/**
 * { from, until } (ms): trusted people named in this time may hold an empty package, nobody can tell from here — the person
 * is asked once to seal it anew (emergency(): `check`). null: nobody is asked.
 */
const EMERGENCY_CHECK = { from: Date.parse('2026-10-23T21:09:00Z'), until: Date.parse('2027-04-02T05:49:28Z') };

const DEFAULT_TIMING = {
  recheckMs: 30 * 60 * 1000,    // plugin there / not there: ask again
  retryMinMs: 5000,             // network errors: 5 s …
  retryMaxMs: 5 * 60 * 1000,    // … 5 min
  syncMs: 5 * 60 * 1000,        // background sync while set up
  minuteMs: 60 * 1000,          // auto-lock unit (tests shorten it)
  clipboardMs: 30 * 1000,       // a copied secret leaves the clipboard
  loadRetryMs: [50, 200, 500, 1500], // another program (a virus scanner) holds the copy
  writeRetryMs: [50, 200, 500, 1500],
  writeAgainMs: 15 * 1000,      // … for longer: until it works
};

const MAX_NOTICES = 5;
const WIFI_CODES = ['no_adapter', 'service_off', 'radio_off', 'location_denied'];
const QR_SOURCES = ['screen', 'clipboard', 'file'];
const QR_CODES = ['none_found', 'hotp', 'invalid_code', 'no_image', 'unsupported', 'cancelled'];
// backup codes (plugin 1.8.0): a file of codes is small — text up to 64 KB, a PDF up to 5 MB (vault-pdf.js MAX_BYTES)
const BACKUP_TEXT_EXT = ['txt', 'text', 'csv', 'md', ''];
const BACKUP_FILES_MAX = 10;
const BACKUP_TOKENS_MAX = 20;

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

const fail = (code, status = null) => new MessengerError(code, { code, status });

/** Zeroes a Buffer / Uint8Array in place (key material from Windows Hello). */
function wipeBytes(b) {
  if (b instanceof Uint8Array) b.fill(0);
}

async function atomicWrite(file, data) {
  await fs.promises.mkdir(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  await fs.promises.writeFile(tmp, data, { mode: 0o600 });
  await fs.promises.rename(tmp, file);
}

const SUFFIXES = ['de', 'en'].map((l) => require(`../i18n/locales/${l}.json`).vault.conflictSuffix);
/** The title of a conflict copy without its suffix, in either language. */
const withoutSuffix = (title) => {
  const s = String(title || '');
  const x = SUFFIXES.find((y) => s.endsWith(y));
  return x ? s.slice(0, -x.length).trim() : s;
};

/** An entry id made from `parts`, only with the key: the same on every device that has it. */
const keyedId = (key, ...parts) => vc.b64(crypto.createHmac('sha256', key).update(`gcv1:${JSON.stringify(parts)}`).digest().subarray(0, 16));

class VaultService extends EventEmitter {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClient / ApiClientPro (configure() changes it in place)
   * @param {string} [opts.dir] - folder of the offline copy, settings and the remembered key
   *   (e.g. path.join(app.getPath('userData'), 'vault')); without it nothing is persisted
   * @param {object} [opts.protect] - { available(): boolean, encrypt(Buffer): Buffer, decrypt(Buffer): Buffer }
   *   for "remember unlock" (VaultService.safeStorageProtect(safeStorage))
   * @param {object} [opts.clipboard] - Electron clipboard (writeText, readText, clear)
   * @param {object} [opts.notificationCenter] - NotificationCenter: Vault pushes → sync + 'push', toast click → page
   * @param {object} [opts.pushClient] - PushClient: a reconnect ('hello') asks again and syncs
   * @param {object} [opts.powerMonitor] - Electron powerMonitor: lock on 'lock-screen' / 'suspend'
   * @param {string} [opts.deviceName] - shown in an entry's history (default: the computer's name)
   * @param {object} [opts.kdf] - { m, t } of new accounts / passwords (default Argon2id 64 MiB, 3 passes)
   * @param {object} [opts.log]
   * @param {Function} [opts.wifiScan] - Wi-Fi scan for Wi-Fi entries (default: services/wifi-scan.js scanWifi; tests)
   * @param {Function} [opts.totpQr] - QR code reader for 2FA keys (default: services/totp-qr.js scanTotpQr; tests)
   * @param {object} [opts.dialog] - Electron dialog: „Datei wählen …“ of the backup code and signing key imports
   *   (showOpenDialog), „… speichern“ of a signing key (showSaveDialog)
   * @param {Function} [opts.getMainWindow] - the window the dialog belongs to
   * @param {(p: string) => Promise<void>} [opts.trashItem] - „Originaldatei löschen?“ of the backup code import: into
   *   the recycle bin (Electron shell.trashItem); without it the offer is not made
   * @param {object} [opts.hello] - Windows Hello provider (services/windows-hello.js createWindowsHello(), or a fake):
   *   { available(), create(name, challenge), sign(name, challenge), remove(name) }; without it Hello is off
   * @param {string} [opts.helloName] - prefix of the Windows Hello key's name (one key per app and login)
   * @param {object} [opts.api] - MessengerApi-compatible transport (tests)
   * @param {object} [opts.timing]
   * @param {() => number} [opts.now]
   */
  constructor({
    apiClient, log, dir = null, protect = null, clipboard = null, notificationCenter = null, pushClient = null,
    powerMonitor = null, deviceName = null, kdf = null, api = null, timing = {}, now = Date.now, wifiScan = null,
    totpQr = null, hello = null, emergencyCheck = EMERGENCY_CHECK, helloName = 'GateControl Vault', dialog = null, getMainWindow = null, trashItem = null,
  } = {}) {
    super();
    this.log = log || noopLog();
    this.api = api || new MessengerApi({ apiClient, log: this.log });
    this.dir = dir || null;
    this.protect = protect;
    this.clipboard = clipboard;
    this.notificationCenter = notificationCenter;
    this.pushClient = pushClient;
    this.powerMonitor = powerMonitor;
    this.deviceName = String(deviceName || os.hostname() || 'Windows').slice(0, 80);
    this.kdfOpts = kdf && typeof kdf === 'object' ? { m: kdf.m, t: kdf.t } : {};
    this.timing = { ...DEFAULT_TIMING, ...timing };
    this.now = now;
    this._wifiScan = typeof wifiScan === 'function' ? wifiScan : null;
    this._totpQr = typeof totpQr === 'function' ? totpQr : null;
    this._qrRun = null;
    this.dialog = dialog && (typeof dialog.showOpenDialog === 'function' || typeof dialog.showSaveDialog === 'function') ? dialog : null;
    this.getMainWindow = typeof getMainWindow === 'function' ? getMainWindow : () => null;
    this.trashItem = typeof trashItem === 'function' ? trashItem : null;
    this._backupFiles = new Map(); // token → { path, size, mtimeMs } of a file read for the backup code import
    this.hello = hello && typeof hello.sign === 'function' ? hello : null;
    this.helloName = helloName;
    this._helloOn = false;
    this._helloAvail = { available: false, reason: this.hello ? 'unknown' : 'unsupported_os' };
    this._helloChecking = null;
    this._helloRun = null;
    this._helloFails = 0;

    this._ready = vc.ready();
    this._sodium = false;
    this._ready.then(() => { this._sodium = true; }, () => {});

    this._avail = { state: 'unknown', reason: null, version: null, checkedAt: null };
    this._owner = undefined;      // loaded copy's owner key
    this._loaded = false;
    this._loading = null;
    this._state = vault.emptyState();

    this._keys = null;            // { userKey, publicKey, secretKey } while unlocked
    this._trust = null;           // while unlocked: the keys this app knows (utils/vault-trust.js)
    this._trustMem = new Map();   // file name → its text (without a folder: tests, this run only)
    this._misses = new Map();     // entry id → how often the server did not know it (a save on top of it)
    this._sealed = new Map();     // sealed key → the opened key or null (this unlock)
    this._asks = new Map();       // vault id → members whose key a person has to compare before a key change
    this._decrypted = new Map();  // entry id → { blob, data }
    this._entries = [];           // decrypted, trash included
    this._views = [];             // vaults with their names
    this._unreadable = 0;
    this._dataRev = 0;
    this._recovering = false;
    this._newRecovery = null;     // { key, recoveryKey, password?: { kdf, userKeyPw }, sent } until confirmRecoveryKey()
    this._sentRecovery = null;    // { userKeyRk, seen, userKeyPw (with a new master password), read? }: sent, but no answer came — what the server has settles it
    this._pendingSetup = null;    // createAccount() result until confirmSetup()
    this._made = new Set();
    this._bases = new Map();      // what entry() handed out → { id, vaultId, data }: a save says what it was made from
    this._told = new Set();       // refused saves the person was told about (id|blob)
    this._emergency = new Map();  // emergency id → opened view (decrypted, while unlocked)
    this._importDraft = null;
    this._keysDraft = null;       // signing keys being checked: { files: [read file], secrets: Map rowId → typed passwords }
    this._people = new Map();     // id → { id, name, publicKey } (last GET people)
    this._lastLock = null;

    this._sync = { state: 'idle', code: null, at: null };
    this._syncing = null;
    this._again = false;
    this._notices = [];

    this._mutex = Promise.resolve();
    this._emergencyCheck = emergencyCheck;
    this._shutOf = new WeakMap();    // a waiting change → whether its key opens it (_shut)
    this._damagedPw = null;          // the package a right password opened and found empty
    this._locks = 0;                 // +1 on every lock (_since)
    this._pendingWrites = new Map(); // owner → its state, not on disk yet
    this._inWrite = null;            // { owner, state } being written just now
    this._writing = null;
    this._rememberOn = false;
    this._copied = null;
    this._lockTimer = null;
    this._timer = null;
    this._syncTimer = null;
    this._retry = 0;
    this._checking = null;
    this._started = false;
    this._unsub = [];
    this._lastEmit = '';

    this._settings = this._readSettings();
  }

  // ── Lifecycle ────────────────────────────────────────────

  start() {
    if (this._started) return;
    this._started = true;
    const nc = this.notificationCenter;
    if (nc && typeof nc.on === 'function') {
      const onNew = (entry) => this._onPush(entry);
      nc.on('new', onNew);
      this._unsub.push(() => nc.removeListener('new', onNew));
      if (typeof nc.addClickRoute === 'function') {
        this._unsub.push(nc.addClickRoute(vault.APP_ROUTE, (entry) => this.clickContext(entry)));
      }
    }
    const pc = this.pushClient;
    if (pc && typeof pc.on === 'function') {
      const onHello = () => {
        if (this._avail.state !== 'available') this.check().catch(() => {});
        else if (this._state.account) this.syncSoon();
      };
      pc.on('hello', onHello);
      this._unsub.push(() => pc.removeListener('hello', onHello));
    }
    const pm = this.powerMonitor;
    if (pm && typeof pm.on === 'function') {
      const onSystem = () => this.lock('system');
      for (const ev of ['lock-screen', 'suspend']) {
        pm.on(ev, onSystem);
        this._unsub.push(() => pm.removeListener(ev, onSystem));
      }
    }
    this._syncTimer = setInterval(() => {
      if (this._avail.state === 'available' && this._state.account) this.syncSoon();
    }, this.timing.syncMs);
    if (this._syncTimer.unref) this._syncTimer.unref();
    this.check().then(() => { if (this._state.account) this.syncSoon(); }).catch(() => {});
    if (this.hello) this.checkHello().catch(() => {});
  }

  stop() {
    this._started = false;
    clearTimeout(this._timer);
    clearInterval(this._syncTimer);
    this._timer = null;
    this._syncTimer = null;
    for (const off of this._unsub.splice(0)) { try { off(); } catch { /* gone */ } }
  }

  /** server:setup: lock, the old login's copy stays on disk (its own file), the new one is loaded and asked. */
  async resetForNewServer() {
    this.lock('server');
    this._wipeSetup();
    await this.flush();
    this._owner = undefined;
    this._loaded = false;
    this._state = vault.emptyState();
    this._people.clear();
    this._notices = [];
    this._retry = 0;
    this._sync = { state: 'idle', code: null, at: null };
    this._avail = { state: 'unknown', reason: null, version: null, checkedAt: null };
    this._emit();
    this._checking = null; // (one under way has set what was cleared here already, also with the same access)
    if (this._started) {
      try {
        await this.check();
        if (this._state.account) this.syncSoon();
      } catch { /* status says why */ }
    }
    return this.status();
  }

  /** Pending writes of the offline copy done (tests, shutdown). */
  async flush() {
    this._write();
    while (this._writing) await this._writing;
  }

  // ── Status ───────────────────────────────────────────────

  /**
   * {
   *   state: 'unknown'|'available'|'unavailable'|'error', reason, version, checkedAt,   (the plugin)
   *   account: 'unknown'|'none'|'ready', unlocked, recovering, setupPending,
   *   sync: { state: 'idle'|'running'|'done'|'offline'|'error', code, at }, lastSyncAt,
   *   pending (saves not yet on the server), unreadable (entries that could not be decrypted),
   *   dataRev (changes whenever entries / vaults change: fetch them again),
   *   myUserId, safetyNumber (own, compare with others), autoLockMinutes, remember, rememberAvailable,
   *   hello (Windows Hello unlock on), helloAvailable, helloReason (null | 'unknown' | 'unsupported_os' |
   *   'remote_session' | 'not_set_up' | 'no_protect' | 'error'), helloBlocked (too many tries: master password),
   *   helloBusy (a Hello prompt is open),
   *   lastLock: { reason, at } | null, notices: [{ code: 'conflict'|'limit'|'refused', at }
   *   | { code: 'kept', why: 'deleted'|'read_only', from, into (vault ids: where the change was, where its copy is), at }]
   * }
   */
  status() {
    const s = this._state;
    let account = 'unknown';
    if (this._loaded && s.account) account = 'ready';
    else if (this._loaded && s.known) account = 'none';
    let safetyNumber = null;
    if (s.account && this._sodium) { try { safetyNumber = vc.safetyNumber(s.account.publicKey); } catch { /* damaged */ } }
    return {
      ...this._avail,
      account,
      gone: s.gone || null, // 'none' | 'other': the server does not know this account, the copy here stays
      unlocked: !!this._keys,
      recovering: this._recovering,
      setupPending: !!this._pendingSetup,
      // the right password opened a package without a key here (repairPassword)
      emergencyAsks: !!this._emergencyCheck, // emergency() may have trusted people to ask about
      // a new recovery key was sent and no answer came: 'open' | 'taken' | 'not' (what the server has since said)
      recoverySent: this._recoverySent(),
      recoveryWithPassword: this._recoveryWithPassword(), // (a new master password went with it, and is still the one)
      passwordDamaged: !!(this._damagedPw && s.account && s.account.userKeyPw === this._damagedPw),
      sync: { ...this._sync },
      lastSyncAt: s.lastSyncMs || null,
      pending: s.outbox.length,
      // of those: changes of the own vault that its key does not open — they stay here and are not sent
      stuck: this._keys && s.outbox.length ? s.outbox.filter(this._shutter()).length : 0,
      unreadable: this._unreadable,
      dataRev: this._dataRev,
      myUserId: this._myUserId(),
      safetyNumber,
      autoLockMinutes: this._settings.autoLockMinutes,
      remember: this._rememberOn,
      rememberAvailable: this._protectAvailable(),
      ...this._helloStatus(),
      helloBusy: !!this._helloRun,
      lastLock: this._lastLock ? { ...this._lastLock } : null,
      notices: this._notices.map((n) => ({ ...n })),
    };
  }

  available() {
    return this._avail.state === 'available';
  }

  _emit() {
    const st = this.status();
    const key = JSON.stringify({ ...st, checkedAt: null });
    if (key === this._lastEmit) return;
    this._lastEmit = key;
    this.emit('state', st);
  }

  _notice(code, more = {}) {
    this._notices = [...this._notices, { code, at: this.now(), ...more }].slice(-MAX_NOTICES);
  }

  clearNotices() {
    this._notices = [];
    this._emit();
  }

  // ── Availability ─────────────────────────────────────────

  /** Ask GET /api/v1/client/plugins (and GET account while not known) → status(). */
  check() {
    return sharedCheck(this, () => this._scopeNow(), () => this._check());
  }

  async _check() {
    const scope = this._scopeNow();
    // what was asked for the login before says nothing about this one: it is asked anew (sharedCheck)
    const mine = () => { if (this._scopeNow() !== scope) throw fail('server_changed'); };
    try { await this._ensureLoaded(); } catch (err) {
      // the copy is held by another program: asked again soon
      this._setAvail('error', (err && err.code) || 'failed', this._avail.version);
      if (this._started) {
        clearTimeout(this._timer);
        this._timer = setTimeout(() => this.check().catch(() => {}), this.timing.retryMinMs);
        if (this._timer.unref) this._timer.unref();
      }
      throw err;
    }
    clearTimeout(this._timer);
    this._timer = null;
    let next = this.timing.recheckMs;
    try {
      const data = await this.api._call('GET', PLUGINS_PATH);
      mine();
      const plugins = Array.isArray(data.plugins) ? data.plugins : [];
      const p = plugins.find((x) => x && x.id === vault.PLUGIN_ID);
      this._retry = 0;
      if (!p) this._setAvail('unavailable', 'not_installed', null);
      else this._setAvail('available', null, typeof p.version === 'string' ? p.version.slice(0, 40) : null);
    } catch (err) {
      mine();
      if (err && err.status === 404) {
        this._retry = 0;
        this._setAvail('unavailable', 'unsupported', null);
      } else if (Kind.isRefusal(err)) {
        this._setAvail('unavailable', err.status === 401 ? 'auth' : 'forbidden', null);
      } else if (err && err.code === 'not_configured') {
        this._setAvail('unavailable', 'not_configured', null);
      } else {
        // Network / 5xx: keep "available" (the page stays, the offline copy works).
        const keep = this._avail.state === 'available';
        this._setAvail(keep ? 'available' : 'error', (err && err.code) || 'network', this._avail.version);
        next = Kind.retryMs(this.timing, this._retry, err);
        this._retry = Math.min(this._retry + 1, 10);
      }
    }
    if (this._avail.state === 'available' && !this._state.account) {
      await this.refreshAccount().catch(() => {});
      mine();
    }
    if (this._started) {
      this._timer = setTimeout(() => this.check().catch(() => {}), next);
      if (this._timer.unref) this._timer.unref();
    }
    return this.status();
  }

  _setAvail(state, reason, version) {
    this._avail = { state, reason: reason || null, version: version || null, checkedAt: this.now() };
    this._emit();
  }

  // ── Transport ────────────────────────────────────────────

  _scopeNow() {
    return typeof this.api.scope === 'function' ? this.api.scope() : '';
  }

  _req(method, p, { body, params, restore = false, late = false } = {}) {
    // the server does not know this account (status().gone): nothing of ours goes into another one
    if (this._state.gone && method !== 'GET' && !restore) return Promise.reject(fail('account_gone'));
    const owner = this._owner;
    const scope = this._scopeNow();
    // what is made from this copy goes nowhere with another login, and no answer of this login into another one's copy
    if (method !== 'GET' && owner && vault.ownerKey(scope) !== owner) return Promise.reject(fail('locked'));
    const ours = () => { if (!late && (this._scopeNow() !== scope || (owner && this._owner !== owner))) throw fail('locked'); };
    return this.api._call(method, vault.API_BASE + p, { body, params }).then((r) => { ours(); return r; }, (err) => { ours(); throw err; });
  }

  _seg(id) {
    if (!vault.isId(id)) throw fail('invalid');
    return id;
  }

  // ── Offline copy ─────────────────────────────────────────

  _stateFile(owner) { return path.join(this.dir, `vault-${owner}.json`); }

  _rememberFile(owner) { return path.join(this.dir, `remember-${owner}.bin`); }

  _helloFile(owner) { return path.join(this.dir, `hello-${owner}.bin`); }

  _ensureLoaded() {
    const owner = vault.ownerKey(this._scopeNow());
    if (this._loaded && owner === this._owner) return Promise.resolve();
    if (this._loading && this._loading.owner === owner) return this._loading.p;
    const p = (async () => {
      let st = null;
      if (owner && this.dir) {
        try {
          // one that could not be written yet is newer than the file
          const unwritten = this._pendingWrites.get(owner) || (this._inWrite && this._inWrite.owner === owner && this._inWrite.state);
          const raw = unwritten ? JSON.stringify(vault.stateToJson(unwritten, owner)) : await this._readCopy(this._stateFile(owner));
          st = vault.stateFromJson(JSON.parse(raw), owner);
          if (!st) this.log.warn('Vault: local copy does not belong to this login, ignored');
        } catch (err) {
          // held by another program: it is there, with changes never sent perhaps — not begun anew; the next question tries again
          if (err && err.code === 'copy_held') throw err;
          if (err && err.code !== 'ENOENT') this.log.warn(`Vault: local copy unreadable (${err.code || err.name})`);
        }
      }
      if (this._loading && this._loading.p !== p) return;
      // another login: keys and views of the previous one go
      this.lock('server');
      this._wipeSetup();
      this._owner = owner;
      this._sentRecovery = null;
      this._damagedPw = null;
      this._state = st || vault.emptyState();
      this._loaded = true;
      this._rememberOn = !!(owner && this.dir && fs.existsSync(this._rememberFile(owner)));
      this._helloOn = !!(this.hello && owner && this.dir && fs.existsSync(this._helloFile(owner)));
      this._helloFails = 0;
      this._rebuild();
      this._emit();
    })().finally(() => { if (this._loading && this._loading.p === p) this._loading = null; });
    this._loading = { owner, p };
    return p;
  }

  /** A file of this login (the copy's text; `encoding` null: bytes); one held for a moment is waited for → else an error 'copy_held'. */
  async _readCopy(file, encoding = 'utf8') {
    for (let i = 0; ; i++) {
      try { return await fs.promises.readFile(file, encoding); } catch (err) {
        if (!err || !HELD.includes(err.code)) throw err;
        if (i >= this.timing.loadRetryMs.length) {
          this.log.warn(`Vault: ${path.basename(file).split('-')[0]} file cannot be read just now (${err.code})`);
          throw fail('copy_held');
        }
      }
      await new Promise((r) => { setTimeout(r, this.timing.loadRetryMs[i]); });
    }
  }

  _setState(s) {
    this._state = this._trust ? this._settled(s) : s;
    this._persist();
    this._emit();
  }

  _persist() {
    if (!this._owner || !this.dir) return;
    this._pendingWrites.set(this._owner, this._state);
    this._write();
  }

  _write() {
    clearTimeout(this._writeTimer);
    if (!this._writing && this._pendingWrites.size) this._writing = this._writeLoop().finally(() => { this._writing = null; });
  }

  async _writeLoop() {
    let tries = 0;
    while (this._pendingWrites.size) {
      const [owner, state] = this._pendingWrites.entries().next().value;
      this._pendingWrites.delete(owner);
      this._inWrite = { owner, state };
      try {
        await atomicWrite(this._stateFile(owner), JSON.stringify(vault.stateToJson(state, owner)));
        this._inWrite = null;
      } catch (err) {
        this._inWrite = null;
        this.log.warn(`Vault: local copy not written (${err.code || err.message})`);
        // never given up: a change not sent yet may be in no other place (behind the other logins' ones, which may go through)
        if (!this._pendingWrites.has(owner)) this._pendingWrites.set(owner, state);
        if (tries >= this.timing.writeRetryMs.length) {
          this._writeTimer = setTimeout(() => this._write(), this.timing.writeAgainMs);
          if (this._writeTimer.unref) this._writeTimer.unref();
          return;
        }
        await new Promise((r) => { setTimeout(r, this.timing.writeRetryMs[tries++]); });
      }
    }
  }

  async _forgetCopy(owner) {
    if (!owner || !this.dir) return;
    this._pendingWrites.delete(owner);
    await this.flush();
    // (one that could not be written is not tried again over the removed file)
    this._pendingWrites.delete(owner);
    if (!this._pendingWrites.size) clearTimeout(this._writeTimer);
    for (const f of [this._stateFile(owner), this._rememberFile(owner)]) {
      try { await fs.promises.rm(f, { force: true }); } catch (err) { this.log.warn(`Vault: ${path.basename(f)} not removed (${err.code})`); }
    }
    if (owner === this._owner) this._rememberOn = false;
    await this._forgetHello(owner);
  }

  // ── Settings ─────────────────────────────────────────────

  _settingsFile() { return this.dir ? path.join(this.dir, 'settings.json') : null; }

  _readSettings() {
    const out = { autoLockMinutes: vault.DEFAULT_AUTO_LOCK, emergencyChecked: [] };
    const f = this._settingsFile();
    if (!f) return out;
    try {
      const o = JSON.parse(fs.readFileSync(f, 'utf8'));
      if (vault.AUTO_LOCK_CHOICES.includes(o.autoLockMinutes)) out.autoLockMinutes = o.autoLockMinutes;
      if (Array.isArray(o.emergencyChecked)) out.emergencyChecked = o.emergencyChecked.filter((x) => typeof x === 'string' && vault.EMERGENCY_ID_RE.test(x)).slice(-200);
    } catch { /* defaults */ }
    return out;
  }

  _protectAvailable() {
    try { return !!(this.protect && typeof this.protect.available === 'function' && this.protect.available()); } catch { return false; }
  }

  /** { autoLockMinutes, choices, remember, rememberAvailable, hello, helloAvailable, helloReason, helloBlocked } */
  settings() {
    return {
      autoLockMinutes: this._settings.autoLockMinutes,
      choices: [...vault.AUTO_LOCK_CHOICES],
      remember: this._rememberOn,
      rememberAvailable: this._protectAvailable(),
      ...this._helloStatus(),
    };
  }

  /**
   * { autoLockMinutes?: 0|1|5|15|60, remember?: boolean } → settings().
   * remember: true needs the vault unlocked (the user key is protected now).
   */
  async setSettings({ autoLockMinutes, remember } = {}) {
    await this._ensureLoaded();
    if (autoLockMinutes !== undefined) {
      if (!vault.AUTO_LOCK_CHOICES.includes(autoLockMinutes)) throw fail('invalid');
      this._settings = { ...this._settings, autoLockMinutes };
      const f = this._settingsFile();
      if (f) await atomicWrite(f, JSON.stringify(this._settings));
      this.touch();
    }
    if (remember === true) {
      if (!this._keys) throw fail('locked');
      if (!this._protectAvailable() || !this._owner || !this.dir) throw fail('unsupported');
      // Windows Hello asks for the person; a kept key would open without them
      if (this._helloOn) throw fail('hello_on');
      const plain = Buffer.from(this._keys.userKey);
      try {
        const blob = this.protect.encrypt(plain);
        await atomicWrite(this._rememberFile(this._owner), Buffer.from(blob));
      } finally {
        plain.fill(0);
      }
      this._rememberOn = true;
    } else if (remember === false) {
      if (this._owner && this.dir) await fs.promises.rm(this._rememberFile(this._owner), { force: true });
      this._rememberOn = false;
    }
    this._emit();
    return this.settings();
  }

  // ── Auto-lock ────────────────────────────────────────────

  /** Activity on the page: the auto-lock time starts again. */
  touch() {
    clearTimeout(this._lockTimer);
    this._lockTimer = null;
    const m = this._settings.autoLockMinutes;
    if (!this._keys || !(m > 0)) return;
    this._lockTimer = setTimeout(() => this.lock('timeout'), m * this.timing.minuteMs);
    if (this._lockTimer.unref) this._lockTimer.unref();
  }

  /** The main window was hidden / minimized: "immediately" (0) locks now. */
  windowHidden() {
    if (this._keys && this._settings.autoLockMinutes === 0) this.lock('hidden');
  }

  // ── Keys ─────────────────────────────────────────────────

  _myUserId() {
    const p = this._state.vaults.find((v) => v.kind === 'personal');
    return p ? p.ownerId : null;
  }

  _vault(id) {
    return this._state.vaults.find((v) => v.id === id) || null;
  }

  /** A sealed key → the key, or null (not ours). Opened once per unlock. */
  _open(sealedKey) {
    if (!this._keys || !sealedKey) return null;
    if (!this._sealed.has(sealedKey)) {
      let key = null;
      try { key = vc.openSealed(sealedKey, this._keys.publicKey, this._keys.secretKey); } catch { /* not ours */ }
      this._sealed.set(sealedKey, key);
    }
    return this._sealed.get(sealedKey);
  }

  /** The vault's keys to read with: Map keyRev → [keys] — those remembered, and what the server hands out now. */
  _keysOf(v) {
    const m = new Map();
    if (!this._keys || !v) return m;
    const put = (rev, key, first) => {
      if (!key) return;
      const l = m.get(rev) || [];
      if (l.some((k) => trust.same(k, key))) return;
      if (first) l.unshift(key); else l.push(key);
      m.set(rev, l);
    };
    for (const k of trust.keysOf(this._trust, v.id)) put(k.rev, k.key, true);
    // the personal vault has the one key its owner made: nothing else is ever used for it
    if (v.kind === 'personal' && m.size) return m;
    put(v.keyRev, this._open(v.sealedKey), true);
    if (v.pending) put(v.pending.keyRev, this._open(v.pending.sealedKey), true);
    return m;
  }

  /** Runs `fn(key)` with the keys of generation `keyRev` until one works → its result, or null. `own`: only keys known here. */
  _with(v, keyRev, fn, own = false) {
    for (const key of this._keysOf(v).get(keyRev) || []) {
      if (own && !trust.source(this._trust, v.id, keyRev, key)) continue;
      try { return fn(key); } catch { /* the next */ }
    }
    return null;
  }

  // ── Known keys (utils/vault-trust.js) ────────────────────
  //
  // Everything is readable with whatever key opens it. Written is only with a key this app knows: made here, there
  // when the vault came to this device, handed on by a holder of the key before (vc.follows), or confirmed by a person
  // (confirmKeys). The personal vault keeps the key and the kind it has.

  _trustFile() { return trust.fileName(this._keys.publicKey); }

  _loadTrust() {
    const name = this._trustFile();
    let text = this._trustMem.get(name) || null;
    if (this.dir) {
      for (let i = 0; ; i++) {
        try {
          text = fs.readFileSync(path.join(this.dir, name), 'utf8');
          break;
        } catch (err) {
          if (err && err.code === 'ENOENT') break;
          // held by another program for a moment (a virus scanner): nothing is learned or written until it is there
          if (i < 4) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50); continue; }
          this.log.warn(`Vault: known keys not readable now (${err && err.code}), reading only`);
          this._trust = { ...trust.empty(), hold: true };
          return;
        }
      }
    }
    const t0 = text ? trust.open(text, this._keys.userKey) : null;
    this._trust = t0 || trust.empty();
    if (t0) { this._noteTrust(); return; }
    // damaged, or gone although there was one: nothing is taken for known, a person is asked
    const lost = !!text || this._state.hadKeys === true;
    if (lost) this.log.warn('Vault: known keys damaged or gone, asked again');
    // the first time: from the copy as an earlier version left it
    for (const v of this._state.before && !lost ? this._state.before : []) this._learn(v, { items: this._state.items });
    if (lost) for (const v of this._state.vaults) this._learn(v, { doubt: true });
    this._saveTrust();
  }

  /** The copy remembers that there is a record of the known keys. */
  _noteTrust() {
    if (!this._state.hadKeys || this._state.before) this._state = { ...this._state, hadKeys: true, before: null };
  }

  /** Written at once (before anything is encrypted with a new key, and before the copy that needs an old one). */
  _saveTrust() {
    if (!this._keys || !this._trust || this._trust.hold) return;
    this._noteTrust();
    const name = this._trustFile();
    const text = trust.seal(this._trust, this._keys.userKey);
    this._trustMem.set(name, text);
    if (!this.dir) return;
    const file = path.join(this.dir, name);
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      fs.writeFileSync(`${file}.tmp`, text, { mode: 0o600 });
      fs.renameSync(`${file}.tmp`, file);
    } catch (err) {
      this.log.warn(`Vault: known keys not written (${err.code || err.message})`);
    }
  }

  /**
   * A vault this app sees for the first time: its key of now is remembered, to write with unless entries here say
   * otherwise (none of them opens with it) or `doubt` → true when something was added.
   */
  _learn(v, { items = null, doubt = false } = {}) {
    const tr = this._trust;
    if (tr.hold || tr.vaults.has(v.id)) return false;
    const key = this._open(v.sealedKey);
    if (!key) return false;
    const mine = items ? [...items.values()].filter((i) => i.vaultId === v.id && i.blob) : [];
    const fits = !mine.length || mine.some((i) => { try { vc.decryptItem(key, i); return true; } catch { return false; } });
    trust.add(tr, v.id, v.keyRev, key, fits && !doubt ? 1 : 0);
    if (v.kind === 'personal' && !tr.personal) {
      tr.personal = v.id;
      tr.me = v.ownerId || null;
    }
    return true;
  }

  /** The state with every vault as this app knows it; new vaults and proven keys are remembered. */
  _settled(s) {
    const tr = this._trust;
    if (tr.hold) return s;
    let dirty = false;
    // the personal vault first: another one that calls itself personal is then a shared one
    for (const v of s.vaults) if (v.kind === 'personal' && !tr.personal && !tr.vaults.has(v.id)) dirty = this._learn(v, { items: s.items }) || dirty;
    const vaults = s.vaults.map((v) => {
      if (tr.personal && v.id === tr.personal) {
        const k = trust.latest(tr, v.id) || { rev: v.keyRev };
        if (!tr.me && v.ownerId) {
          tr.me = v.ownerId;
          dirty = true;
        }
        const me = tr.me;
        if (v.kind === 'personal' && v.role === 'manage' && !v.pending && !v.needsRekey && v.keyRev === k.rev && v.ownerId === me && v.members.every((m) => m.userId === me)) return v;
        this.log.warn('Vault: the personal vault stays as it is known here');
        return { ...v, kind: 'personal', role: 'manage', ownerId: me, keyRev: k.rev, pending: null, needsRekey: false, members: v.members.filter((m) => m.userId === me) };
      }
      const x = v.kind === 'personal' ? { ...v, kind: 'shared' } : v;
      dirty = this._learn(x, { items: s.items }) || dirty;
      return x;
    });
    for (const v of vaults) {
      if (v.kind === 'personal') continue;
      for (const p of [v, v.pending]) {
        const key = p && this._open(p.sealedKey);
        if (key) dirty = trust.named(tr, v.id, p.keyRev, key) || dirty;
        dirty = (p && this._proven(v.id, p.keyRev, p.sealedKey)) || dirty;
        if (key && p === v) dirty = trust.inForce(tr, v.id, v.keyRev, key) || dirty;
      }
    }
    if (dirty) this._saveTrust();
    let noted = s.hadKeys && !s.before ? s : { ...s, hadKeys: true, before: null };
    const marks = vaults.filter((v) => v.created && this._writeKey(v)).map(vault.vaultMark).filter((m) => !(s.sure || []).includes(m));
    if (marks.length) noted = { ...noted, sure: [...(s.sure || []), ...marks].slice(-1000) };
    return vaults.every((v, i) => v === s.vaults[i]) ? noted : { ...noted, vaults };
  }

  /** A key handed on by a holder of the one before is remembered → true when it is new here. */
  _proven(id, rev, sealedKey) {
    const key = this._trust.hold ? null : this._open(sealedKey);
    if (!key || trust.keysOf(this._trust, id).some((k) => k.rev === rev && trust.same(k.key, key))) return false;
    const ok = trust.keysOf(this._trust, id).some((k) => (k.use === 1 || k.use === 2) && k.rev === rev - 1 && vc.follows(sealedKey, key, this._keys.publicKey, k.key, id, rev));
    return ok && trust.add(this._trust, id, rev, key);
  }

  /** The key a save must use now → { keyRev, key }, or null while this app does not know it (a person is asked). */
  _writeKey(v) {
    if (!this._keys || !this._trust || !v) return null;
    if (v.kind === 'personal') {
      const k = trust.latest(this._trust, v.id);
      return k && { keyRev: k.rev, key: k.key };
    }
    const keyRev = vault.wantedKeyRev(v);
    const key = this._open(v.pending ? v.pending.sealedKey : v.sealedKey);
    return key && trust.usable(this._trust, v.id, keyRev, key) ? { keyRev, key } : null;
  }

  /** The key a save would have to use now, known or not. */
  _askedKey(v) { return this._open(v.pending ? v.pending.sealedKey : v.sealedKey); }

  /** Did a person say that nobody made the vault's new key? */
  _denied(v) { return this._checkOf(v) === 'key' && trust.isDenied(this._trust, v.id, this._askedKey(v)); }

  /** What kind of question the key is: 'earlier' (the vault had a later one: a backup was put in), 'personal' (not remembered any more), else 'new'. */
  _askKind(v) {
    if (v.kind === 'personal') return 'personal';
    return trust.earlier(this._trust, v.id, vault.wantedKeyRev(v), this._askedKey(v)) ? 'earlier' : 'new';
  }

  /**
   * For the question about the own vault: every entry here, with a change of it that still waits, tried now with the key that is
   * asked about and with no other → { total, opens, titles (of the ones it opens), seen }. `seen` stands for exactly this answer:
   * the confirmation names it. One that does not open may be damaged, or the key somebody else's: the person looks at the titles.
   */
  _askEntries(v) {
    const key = this._askedKey(v);
    const entries = new Map(); // id → its title, null: not (all of it) opened
    const put = (i) => {
      let title = null;
      try { title = String(vc.decryptItem(key, i).title || ''); } catch { /* another key's, or damaged */ }
      entries.set(i.id, entries.get(i.id) === null ? null : title);
    };
    for (const i of this._state.items.values()) if (i.vaultId === v.id && i.blob) put(i);
    for (const o of this._state.outbox) if (o.vaultId === v.id && o.blob) put({ id: o.id, vaultId: o.vaultId, rev: o.baseRev + 1, blob: o.blob });
    const open = [...entries].filter(([, title]) => title !== null).sort((a, b) => a[1].localeCompare(b[1], 'de', { sensitivity: 'base' }) || (a[0] < b[0] ? -1 : 1));
    const seen = crypto.createHash('sha256').update(JSON.stringify([trust.keyCode(key), entries.size, open])).digest('hex').slice(0, 16);
    return { total: entries.size, opens: open.length, titles: open.map(([, title]) => title), seen };
  }

  /** What a person has to look at before this vault goes on: null | 'key' (a new key) | 'members' (before a key change). */
  _checkOf(v) {
    if (v.lost) return null;
    if (this._trust && this._trust.hold) return null;
    if (this._askedKey(v) && !this._writeKey(v)) return 'key';
    if (v.kind === 'personal') return null;
    return this._asks.has(v.id) && v.needsRekey && vault.canManage(v) ? 'members' : null;
  }

  /**
   * What is asked about a vault → { check: null | 'key' | 'members', kind? ('new' | 'earlier' | 'personal', with 'key'), entries? ('personal': { total, opens, titles, seen }, _askEntries()), code, denied, members: [{ userId, name, safetyNumber,
   * changed }] }. 'key': the vault got a new key that this app cannot place (changed by an older app); until a person
   * confirms it, entries stay readable and changes wait on this device (`denied`: a person said that nobody made it —
   * the same, and the page keeps warning). 'members': the vault needs a new key, and these
   * members' keys were never compared here (or are others than before).
   */
  async keyCheck(vaultId) {
    await this._ensureLoaded();
    this._needKeys();
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    const check = this._checkOf(v);
    if (check === 'key') return { check, kind: this._askKind(v), ...(v.kind === 'personal' ? { entries: this._askEntries(v) } : {}), code: trust.keyCode(this._askedKey(v)), denied: this._denied(v), members: [] };
    return { check, code: null, denied: false, members: check === 'members' ? this._asks.get(v.id).map(({ publicKey, ...m }) => ({ ...m })) : [] };
  }

  /**
   * A person confirmed what keyCheck() showed: { code } the new key (the own vault: with `entries`, the `seen` of its entries; { code, deny: true }: nobody made it), or { members: [{ userId, safetyNumber }] } the
   * members' numbers — exactly what was shown, anything else is refused ('safety').
   */
  async confirmKeys(vaultId, { code = null, deny = false, members = null, entries = null } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    const check = this._checkOf(v);
    if (check === 'key') {
      const key = this._askedKey(v);
      if (code !== trust.keyCode(key)) throw fail('safety');
      if (v.kind === 'personal' && !deny) {
        const n = this._askEntries(v);
        if (entries !== n.seen || (n.total && !n.opens)) throw fail('safety');
      }
      if (deny) trust.deny(this._trust, v.id, key);
      else trust.confirm(this._trust, v.id, vault.wantedKeyRev(v), key);
    } else if (check === 'members') {
      const shown = new Map((Array.isArray(members) ? members : []).map((m) => [m && m.userId, m && m.safetyNumber]));
      const asked = this._asks.get(v.id);
      if (!asked.every((m) => shown.get(m.userId) === m.safetyNumber)) throw fail('safety');
      for (const m of asked) trust.setPerson(this._trust, v.id, m.userId, m.publicKey);
      this._asks.delete(v.id);
    } else {
      return this.keyCheck(vaultId);
    }
    this._saveTrust();
    this._rebuild();
    this._emit();
    this.syncSoon();
    return this.keyCheck(vaultId);
  }

  _opened(keys, { recovering = false } = {}) {
    if (this._keys && this._keys !== keys) {
      vc.wipe(this._keys);
      this._wipeVaultKeys();
    }
    this._keys = keys;
    if (!this._trust) this._loadTrust();
    this._state = this._settled(this._state);
    this._recovering = recovering;
    this._lastLock = null;
    this._helloFails = 0;
    this._rebuild();
    this.touch();
    this._emit();
    this.syncSoon();
  }

  /** → a check after waiting: throws `locked` once another login is there (its account is none of ours). */
  _sameLogin() {
    const owner = this._owner;
    return () => { if (this._owner !== owner || vault.ownerKey(this._scopeNow()) !== owner) throw fail('locked'); };
  }

  /** → a question to ask after waiting: has nothing been locked, and is it still this login? */
  _since() {
    const [locks, owner] = [this._locks, this._owner];
    return () => this._locks === locks && this._owner === owner;
  }

  /** Forget every key and everything decrypted. reason: manual | timeout | hidden | system | server | account */
  lock(reason = 'manual') {
    this._locks++;
    clearTimeout(this._lockTimer);
    this._lockTimer = null;
    const was = !!this._keys;
    if (this._keys) vc.wipe(this._keys);
    this._keys = null;
    this._wipeVaultKeys();
    this._decrypted.clear();
    this._bases.clear();
    this._emergency.clear();
    this._importDraft = null;
    this._keysDraft = null;
    this._backupFiles.clear();
    this._recovering = false;
    this._wipeNewRecovery();
    // a setup not yet confirmed holds keys too: it starts over after a lock
    this._wipeSetup();
    // a copied secret does not outlive the unlock (only while it is still what we put there)
    this._clearClipboard();
    if (was) this._lastLock = { reason, at: this.now() };
    this._rebuild();
    this._emit();
  }

  _wipeVaultKeys() {
    trust.wipe(this._trust);
    this._trust = null;
    for (const k of this._sealed.values()) if (k) vc.wipe(k);
    this._sealed.clear();
    this._asks.clear();
  }

  _wipeSetup() {
    if (this._pendingSetup) {
      vc.wipe(this._pendingSetup.keys);
      this._pendingSetup = null;
    }
  }

  // ── Decrypted view ───────────────────────────────────────

  _decryptBlob(v, id, rev, keyRev, blob, own = false) {
    if (!blob) return null;
    // an entry of a later version's type is kept (shown read-only), not dropped as unreadable
    return this._with(v, keyRev, (key) => vault.normalizeEntry(vc.decryptItem(key, { id, vaultId: v.id, rev, blob }), { keepUnknown: true }), own);
  }

  /** Redoes the decrypted lists from the copy (unchanged blobs are not decrypted again). */
  _rebuild() {
    this._dataRev++;
    if (!this._keys) {
      this._entries = [];
      this._views = [];
      this._unreadable = 0;
      this._decrypted.clear();
      return;
    }
    const s = this._state;
    // vaults the server does not list any more: to read, not to change; what was taken over shows in the new vault
    const lost = (s.lost || []).map((l) => ({ ...l, vault: this._lostVault(l) }));
    const there = new Set([...s.items.keys(), ...s.outbox.map((o) => o.id)]);
    const left = (l, id) => !there.has(id) && !(l.take && there.has(l.take.sent[id]));
    const allItems = [...s.items.values(), ...lost.flatMap((l) => l.items.filter((i) => left(l, i.id)))];
    const allSaves = [...s.outbox, ...lost.flatMap((l) => l.outbox.filter((o) => left(l, o.id)))];
    const allVaults = [...s.vaults, ...lost.map((l) => l.vault)];
    const byId = new Map(allVaults.map((v) => [v.id, v]));
    const views = [];
    for (const v of allVaults) {
      if (!this._keysOf(v).has(v.keyRev)) continue;
      // null: shown as …
      views.push({ vault: v, name: this._with(v, v.keyRev, (key) => vc.decryptName(key, v.id, v.nameEnc)) });
    }
    const pending = new Map(allSaves.map((o) => [o.id, o]));
    const out = [];
    const seen = new Set();
    let unreadable = 0;
    const cached = (id, blob, make) => {
      const c = this._decrypted.get(id);
      if (c && c.blob === blob) return c.data;
      const data = make();
      if (data) this._decrypted.set(id, { blob, data });
      return data;
    };
    for (const item of allItems) {
      if (item.state === 'purged' || !byId.has(item.vaultId)) continue;
      seen.add(item.id);
      const p = pending.get(item.id);
      const src = p ? { blob: p.blob, rev: p.baseRev + 1, keyRev: p.keyRev, vaultId: p.vaultId } : { blob: item.blob, rev: item.rev, keyRev: item.keyRev, vaultId: item.vaultId };
      const v = byId.get(src.vaultId) || byId.get(item.vaultId);
      const data = cached(item.id, src.blob, () => this._decryptBlob(v, item.id, src.rev, src.keyRev, src.blob));
      if (!data) {
        unreadable++;
        continue;
      }
      out.push({
        id: item.id, vaultId: v.id, rev: item.rev, trashed: item.state === 'trash', trashedAt: item.trashedAt,
        updatedAt: item.updatedAt, updatedBy: item.updatedBy, device: item.device, data, pending: !!p,
      });
    }
    for (const p of allSaves) {
      if (seen.has(p.id)) continue;
      const v = byId.get(p.vaultId);
      if (!v) continue;
      const data = cached(p.id, p.blob, () => this._decryptBlob(v, p.id, p.baseRev + 1, p.keyRev, p.blob));
      if (!data) continue;
      out.push({
        id: p.id, vaultId: p.vaultId, rev: p.baseRev, trashed: false, trashedAt: null, updatedAt: null,
        updatedBy: this._myUserId(), device: this.deviceName, data, pending: true,
      });
    }
    const keep = new Set(out.map((e) => e.id));
    for (const id of [...this._decrypted.keys()]) if (!keep.has(id)) this._decrypted.delete(id);
    const coll = (a, b) => a.localeCompare(b, 'de', { sensitivity: 'base' });
    this._views = views.sort((a, b) => (a.vault.kind === b.vault.kind ? coll(a.name || '', b.name || '') : a.vault.kind === 'personal' ? -1 : 1));
    this._entries = out.sort((a, b) => coll(a.data.title, b.data.title));
    this._unreadable = unreadable;
  }

  _vaultView(x) {
    const v = x.vault;
    let count = 0;
    let trash = 0;
    for (const e of this._entries) if (e.vaultId === v.id) { if (e.trashed) trash++; else count++; }
    return {
      id: v.id, kind: v.kind, personal: v.kind === 'personal', name: x.name, role: v.role,
      canWrite: vault.canWrite(v), canManage: vault.canManage(v), ownerId: v.ownerId, keyRev: v.keyRev,
      needsRekey: v.needsRekey, rekeying: !!v.pending, check: this._checkOf(v), ...(this._checkOf(v) === 'key' ? { checkKind: this._askKind(v) } : {}), denied: this._denied(v), members: v.members.map((m) => ({ ...m })),
      updatedAt: v.updatedAt, count, trash, lost: v.lost || null,
    };
  }

  _needKeys() {
    if (!this._keys) throw fail('locked');
    return this._keys;
  }

  /** { entries: [summary] (no secrets), vaults, unreadable }. opts: { vaultId?, trash?: true = trash only } */
  async entries({ vaultId = null, trash = false } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const list = this._entries.filter((e) => (!vaultId || e.vaultId === vaultId) && e.trashed === (trash === true));
    return { entries: list.map(vault.entrySummary), vaults: this._views.map((x) => this._vaultView(x)), unreadable: this._unreadable };
  }

  _find(id, emergencyId = null) {
    this._needKeys();
    let e = null;
    if (emergencyId) {
      const view = this._emergency.get(emergencyId);
      if (!view) throw fail('not_found');
      e = view.entries.find((x) => x.id === id) || null;
    } else {
      e = this._entries.find((x) => x.id === id) || null;
    }
    if (!e) throw fail('not_found');
    return e;
  }

  /**
   * Entries for a login form or a web address: same site by `domain`, else
   * by `app` (an entry's `apps`); logins, not trashed, favourites first → [summary].
   */
  async match({ domain = null, app = null } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    return vault.matchEntries(this._entries, { domain, app }).map(vault.entrySummary);
  }

  /** One entry with its secrets (the detail page): { ...summary, data, base }; base: hand it back with save(). */
  async entry(id, { emergencyId = null } = {}) {
    await this._ensureLoaded();
    const e = this._find(id, emergencyId);
    // a signing key (preset keystore / ssh): its file's name, size, format, checksum and holder — worked out here
    const keyFile = vkeys.keyFileInfo(e.data);
    return { ...vault.entrySummary(e), data: JSON.parse(JSON.stringify(e.data)), ...(emergencyId ? {} : { base: this._baseOf(e) }), ...(keyFile ? { keyFile } : {}) };
  }

  /** A mark for an entry as it is now, kept in memory while unlocked. */
  _baseOf(e) {
    for (const [mark, b] of this._bases) {
      if (b.id !== e.id || b.vaultId !== e.vaultId || !vault.sameEntry(b.data, e.data)) continue;
      this._bases.delete(mark); // (to the end: the oldest goes first)
      this._bases.set(mark, b);
      return mark;
    }
    const mark = vc.newId();
    this._bases.set(mark, { id: e.id, vaultId: e.vaultId, data: e.data });
    if (this._bases.size > 200) this._bases.delete(this._bases.keys().next().value);
    return mark;
  }

  /**
   * A save made from `base` (entry()) while the entry may have changed: by somebody else, or on another device of this person.
   * → { vaultId, data, kept } to save (kept: the parts that came in from there), or { ok: false, code: 'changed', gone,
   * parts, base, entry } when a person has to decide: gone null — `parts` were changed on both sides; 'trash' | 'deleted' —
   * the entry went there. `entry` as entry(), with `byMe`; save() again with that `base` as `seen` and keep 'mine' | 'copy'.
   */
  _onTop({ id, vaultId, data, base, seen, keep }) {
    const b = this._bases.get(base);
    const from = b && b.id === id ? b : null;
    const e = this._entries.find((x) => x.id === id) || null;
    if (!e || e.trashed) return { ok: false, code: 'changed', gone: e ? 'trash' : 'deleted', parts: [], base: null, entry: null };
    const moved = !from || from.vaultId !== vaultId;
    if (from && e.vaultId === from.vaultId && vault.sameEntry(from.data, e.data)) return { vaultId, data, kept: [] };
    const now = this._baseOf(e);
    const mine = keep === 'mine' && seen === now;
    const r = vault.entryMerge(from && from.data, data, e.data, { mine });
    // (what it was made from is not known any more: whether the person or somebody else moved it, neither)
    if (!from && e.vaultId !== vaultId) r.clashes.push('vaultId');
    if (r.clashes.length && !mine) return { ok: false, code: 'changed', gone: null, parts: r.clashes, base: now, entry: { ...vault.entrySummary(e), byMe: e.updatedBy === this._myUserId(), data: JSON.parse(JSON.stringify(e.data)) } };
    return { vaultId: moved ? vaultId : e.vaultId, data: r.data, kept: r.kept };
  }

  /** { vaults: [view] } */
  async vaults() {
    await this._ensureLoaded();
    this._needKeys();
    return { vaults: this._views.map((x) => this._vaultView(x)) };
  }

  // ── Account ──────────────────────────────────────────────

  /** GET account: is Vault set up here? → status(). */
  async refreshAccount() {
    await this._ensureLoaded();
    const mine = this._sameLogin();
    const a = vault.parseAccountAnswer(await this._req('GET', 'account'));
    mine();
    if (!a) throw fail('invalid_answer');
    this._takeAccount(a.account);
    return this.status();
  }

/**
   * The server's answer about the account → true: it is ours. "No account", or one with another key, never touches the
   * copy: `gone` ('none' | 'other'), the page shows a hint (restoreAccount(), dropCopy()). A record of ours that
   * replaces the one that opened here: that one is kept beside it (unlock()).
   */
  _takeAccount(account) {
    const s = this._state;
    const mine = s.account;
    if (!mine) {
      this._setState({ ...s, account, known: true, gone: null });
      return !!account;
    }
    const gone = !account ? 'none' : account.publicKey !== mine.publicKey ? 'other' : null;
    if (gone) {
      if (s.gone !== gone) {
        this.log.warn(`Vault: the server has ${gone === 'none' ? 'no' : 'another'} account, the copy here stays`);
        this._setState({ ...s, gone });
        this._emit();
      }
      return false;
    }
    if (this._sentRecovery) this._sentRecovery.seen = true;
    const rec = (a) => JSON.stringify([a.kdf.alg, a.kdf.m, a.kdf.t, a.kdf.p, a.kdf.salt, a.userKeyPw, a.userKeyRk, a.privateKeyEnc]);
    const same = rec(account) === rec(mine);
    this._setState({ ...s, account, known: true, gone: null, kept: same ? s.kept || null : s.kept || mine });
    if (s.gone) this._emit();
    return true;
  }

  /**
   * The server has no account (a backup from before it was made): set up again from the copy — the record `password` opens
   * (never an older one than the server's last), so this master password and the recovery key stay, and the personal vault with the key known here;
   * its entries follow (_catchUp()), shared vaults stay to be taken over.
   */
  async restoreAccount(password) {
    await this._ensureLoaded();
    const keys = this._needKeys();
    const { account: a, gone } = this._state;
    const p = this._state.vaults.find((v) => v.kind === 'personal');
    if (!gone && a) throw fail('account_back');
    if (gone !== 'none' || !a || !p) throw fail('exists');
    if (typeof password !== 'string' || !password) throw fail('invalid');
    await this._ready;
    let own = null;
    try { own = this._anyRecord(a, (x) => { vc.wipe(vc.unlock(x, password)); return x; }, { older: true }); } catch (err) { throw fail(this._passwordCode(err, password)); }
    const k = this._writeKey(p);
    if (!k || this._trust.hold) throw fail('locked');
    const name = this._with(p, p.keyRev, (key) => vc.decryptName(key, p.id, p.nameEnc)) || t('vault.personalName');
    const body = {
      kdf: own.kdf, userKeyPw: own.userKeyPw, userKeyRk: own.userKeyRk, publicKey: own.publicKey, privateKeyEnc: own.privateKeyEnc,
      personal: { id: p.id, nameEnc: vc.encryptName(k.key, p.id, name), sealedKey: vc.sealKey(k.key, keys.publicKey) },
    };
    let account;
    try {
      account = vault.parseAccount((await this._req('POST', 'account', { body, restore: true })).account);
    } catch (err) {
      if (err && err.code === 'exists') await this.refreshAccount().catch(() => {});
      throw err;
    }
    if (this._keys !== keys) throw fail('locked');
    if (!account || !this._takeAccount(account)) throw fail('invalid_answer');
    // what lies in the trash goes up like the rest and then back into it
    const trashed = [];
    const items = new Map(this._state.items);
    for (const i of items.values()) if (i.vaultId === p.id && i.state === 'trash') { trashed.push(i.id); items.set(i.id, { ...i, state: 'live', trashedAt: null }); }
    this._setState({ ...this._state, items, kept: null, seq: 0, back: this._state.vaults.map((v) => v.id) });
    this._emit();
    await this.sync().catch(() => {});
    for (const id of trashed) if (this._confirmed(p.id, id)) await this._req('POST', `items/${this._seg(id)}/trash`).catch(() => {});
    if (trashed.length) await this.sync().catch(() => {});
    return this.status();
  }

  /** Is the account on the server still ours? Before anything that changes or deletes it. */
  async _ours() {
    const mine = this._sameLogin();
    const a = vault.parseAccountAnswer(await this._req('GET', 'account'));
    mine();
    if (!a) throw fail('invalid_answer');
    if (!this._takeAccount(a.account)) throw fail('account_gone');
  }

  /** "Kopie entfernen" while the server does not know this account: everything of it on this device goes. */
  async dropCopy({ confirm } = {}) {
    await this._ensureLoaded();
    if (confirm !== true) throw fail('invalid');
    if (!this._state.gone) throw fail('account_back');
    await this._wipeCopy();
    await this.refreshAccount().catch(() => {});
    this._emit();
    return this.status();
  }

  /** Whose copy this is: its login and the name of its key file. */
  _copyNow() {
    return { owner: this._owner, known: this._state.account && trust.fileName(vc.unb64(this._state.account.publicKey)) };
  }

  /** Removes a copy: the one open here, or of a login that is no longer the one of now (that one's stays as it is). */
  async _wipeCopy({ owner, known } = this._copyNow()) {
    if (owner === this._owner && vault.ownerKey(this._scopeNow()) === owner) {
      this.lock('account');
      this._setState({ ...vault.emptyState(), known: true });
    }
    await this._forgetCopy(owner);
    if (known) this._trustMem.delete(known);
    if (known && this.dir) await fs.promises.rm(path.join(this.dir, known), { force: true }).catch(() => {});
  }

  /**
   * Setup, step 1: keys and the personal vault are made here, nothing is sent
   * yet → { recoveryKey } to show (print / write down). Step 2: confirmSetup()
   * once the person confirmed keeping it. The master password needs ≥ 12
   * characters and must not be weak.
   */
  async setup({ password, personalName = null } = {}) {
    await this._ensureLoaded();
    if (this._state.account) throw fail('exists');
    if (!vault.goodMasterPassword(password)) throw fail('weak_password');
    await this._ready;
    this._wipeSetup();
    const name = (typeof personalName === 'string' && personalName.trim() ? personalName.trim() : t('vault.personalName')).slice(0, 200);
    const made = vc.createAccount(password, name, this.kdfOpts);
    this._pendingSetup = made;
    this._emit();
    return { recoveryKey: made.recoveryKey };
  }

  /** Setup, step 2: POST account → unlocked. */
  async confirmSetup() {
    await this._ensureLoaded();
    const p = this._pendingSetup;
    if (!p) throw fail('no_setup');
    let account;
    try {
      account = vault.parseAccount((await this._req('POST', 'account', { body: p.body })).account);
      if (!account) throw fail('invalid_answer');
    } catch (err) {
      // offline: the person may try again with the same recovery key; refused: start over
      if (!(err && err.transient) && this._pendingSetup === p) {
        this._wipeSetup();
        this._emit();
        if (err && err.code === 'exists') this.refreshAccount().catch(() => {});
      }
      throw err;
    }
    if (this._pendingSetup !== p) {
      // locked meanwhile: the account is there, its keys are wiped here. It opens with the master password
      if (!this._state.account) this._setState({ ...vault.emptyState(), account, known: true });
      this._emit();
      throw fail('locked');
    }
    this._pendingSetup = null;
    const { userKey, publicKey, secretKey, personalKey } = p.keys;
    this._setState({ ...vault.emptyState(), account, known: true });
    this._keys = { userKey, publicKey, secretKey };
    this._trust = trust.empty();
    this._trust.personal = p.body.personal.id;
    trust.add(this._trust, p.body.personal.id, 1, personalKey);
    vc.wipe(personalKey);
    this._saveTrust();
    this._opened(this._keys);
    return this.status();
  }

  cancelSetup() {
    this._wipeSetup();
    this._emit();
  }

  /** fn() on the server's record, else on the one that last opened here; `older`: only when the server's is not newer. */
  _anyRecord(account, fn, { older = false } = {}) {
    try {
      return fn(account);
    } catch (err) {
      const { kept } = this._state;
      if (!kept || (older && newerRev(account, kept))) throw err;
      try { return fn(kept); } catch (again) { throw err && err.code === 'user_key_damaged' ? err : again; }
    }
  }

  /**
   * Why `password` did not open the account → an error code. `user_key_damaged`: it is the right one, but what it opens
   * holds no key (status().passwordDamaged from then on, until the package is another one).
   */
  _passwordCode(err, password) {
    if (err && err.code === 'user_key_damaged' && this._state.account) {
      this._damagedPw = this._state.account.userKeyPw;
      this._emit();
      return 'user_key_damaged';
    }
    return this._newerThanKept(password) ? 'password_changed' : 'wrong_password';
  }

  /** The password was right here before the server had a newer record: changed on another device, it seems. Opens nothing. */
  _newerThanKept(password) {
    const { account, kept } = this._state;
    if (!account || !kept || !newerRev(account, kept)) return false;
    try { vc.wipe(vc.unlock(kept, password)); return true; } catch { return false; }
  }

  async _accountForUnlock() {
    await this._ensureLoaded();
    if (!this._state.account) await this.refreshAccount();
    if (!this._state.account) throw fail('no_account');
    await this._ready;
    return this._state.account;
  }

  /** The master password → unlocked (works offline with the copy). Argon2id blocks ~0.5–1 s. */
  async unlock({ password } = {}) {
    if (typeof password !== 'string' || !password) throw fail('invalid');
    let account = await this._accountForUnlock();
    let why = null;
    const same = this._since();
    try {
      this._opened(vc.unlock(account, password));
      if (this._state.kept) this._setState({ ...this._state, kept: null });
      return this.status();
    } catch (err) {
      why = err;
      if (!this._state.kept && (!(err instanceof vc.VaultCryptoError) || !['decrypt', 'user_key_damaged'].includes(err.code))) throw fail('invalid');
    }
    // the server's record is not newer than the one that last opened here (a backup): that one still opens the copy
    const kept = this._state.kept;
    if (kept && !newerRev(account, kept)) {
      try {
        this._opened(vc.unlock(kept, password));
        return this.status();
      } catch { /* the wrong password */ }
    }
    // changed on another device meanwhile? ask once
    const before = account.rev;
    try { await this.refreshAccount(); } catch { /* offline: the copy decides */ }
    if (!same()) throw fail('locked');
    account = this._state.account;
    if (!account || account.rev === before) throw fail(this._passwordCode(why, password));
    try {
      this._opened(vc.unlock(account, password));
    } catch (err) {
      throw fail(this._passwordCode(err, password));
    }
    return this.status();
  }

  /** The user key kept by "remember unlock" (DPAPI) → unlocked. */
  async unlockRemembered() {
    const account = await this._accountForUnlock();
    if (!this._protectAvailable()) throw fail('unsupported');
    if (!this._rememberOn || !this._owner || !this.dir) throw fail('not_remembered');
    const same = this._since();
    let buf;
    let file;
    try {
      file = await this._readCopy(this._rememberFile(this._owner), null);
      // the file may have been waited for: locked or another login meanwhile, nothing opens and nothing is turned off
      if (!same()) throw fail('locked');
      if (this._keys) return this.status();
      buf = Buffer.from(this.protect.decrypt(file));
    } catch (err) {
      if (!same()) throw fail('locked');
      // held by another program just now: it stays on, the password opens the vault meanwhile
      if (err && err.code === 'copy_held') throw err;
      await this.setSettings({ remember: false }).catch(() => {});
      throw fail('remember_failed');
    }
    const userKey = Uint8Array.from(buf);
    buf.fill(0);
    try {
      this._opened(this._anyRecord(account, (a) => vc.keysFrom(a, userKey)));
    } catch {
      vc.wipe(userKey);
      await this.setSettings({ remember: false }).catch(() => {});
      throw fail('remember_failed');
    }
    return this.status();
  }

  // ── Windows Hello ────────────────────────────────────────

  _helloStatus() {
    let reason = this._helloAvail.reason;
    let available = this._helloAvail.available;
    if (available && !this._protectAvailable()) {
      available = false;
      reason = 'no_protect';
    }
    return {
      hello: this._helloOn,
      helloAvailable: available,
      helloReason: available ? null : reason,
      helloBlocked: this._helloOn && this._helloFails >= vh.MAX_FAILS,
    };
  }

  _helloKeyName(owner = this._owner) {
    return vh.keyName(this.helloName, owner);
  }

  /** Is Windows Hello usable here (set up, not in a remote session)? Asks Windows again → { available, reason }. */
  checkHello() {
    if (!this.hello) return Promise.resolve({ available: false, reason: 'unsupported_os' });
    if (this._helloChecking) return this._helloChecking;
    this._helloChecking = (async () => {
      let a;
      try {
        a = await this.hello.available();
      } catch (err) {
        this.log.warn(`Vault: Windows Hello check failed (${err && err.message})`);
        a = null;
      }
      this._helloAvail = a && typeof a === 'object'
        ? { available: a.available === true, reason: a.available === true ? null : String(a.reason || 'error') }
        : { available: false, reason: 'error' };
      this._emit();
      const s = this._helloStatus();
      return { available: s.helloAvailable, reason: s.helloReason };
    })().finally(() => { this._helloChecking = null; });
    return this._helloChecking;
  }

  /** The record of this login (DPAPI-opened), or null; held by another program for long → an error 'copy_held'. */
  async _readHello(owner) {
    let raw;
    try {
      raw = await this._readCopy(this._helloFile(owner), null);
    } catch (err) {
      if (err && err.code === 'copy_held') throw err;
      return null;
    }
    try {
      return vh.parseRecord(this.protect.decrypt(raw));
    } catch {
      return null;
    }
  }

  /** Hello off for `owner`: the record goes, and the Windows Hello key (best effort, no prompt). */
  async _forgetHello(owner) {
    if (!owner || !this.dir) return;
    const had = fs.existsSync(this._helloFile(owner));
    try { await fs.promises.rm(this._helloFile(owner), { force: true }); } catch (err) { this.log.warn(`Vault: Windows Hello record not removed (${err.code})`); }
    if (this.hello && had) {
      try { await this.hello.remove(this._helloKeyName(owner)); } catch { /* the key stays unused */ }
    }
    if (owner === this._owner && this._helloOn) {
      this._helloOn = false;
      this._helloFails = 0;
      this._emit();
    }
  }

  _helloFail(status) {
    const map = { cancelled: 'hello_cancelled', prefers_password: 'hello_cancelled', locked: 'hello_locked', unavailable: 'hello_unavailable' };
    return map[status] || 'hello_failed';
  }

  /**
   * Windows Hello unlock on / off. On: { on: true, password } — needs the vault unlocked and the master password
   * (checked again: the key Hello guards is the one this password opens); Windows asks for face, fingerprint or PIN
   * (creating the key, then signing). Replaces "remember unlock". Off: { on: false } — the record and the Hello key go
   * (works locked, too). → settings()
   */
  async setHello({ on, password } = {}) {
    await this._ensureLoaded();
    if (on === false) {
      await this._forgetHello(this._owner);
      this._emit();
      return this.settings();
    }
    if (on !== true) throw fail('invalid');
    const keys = this._needKeys();
    if (!this.hello || !this._owner || !this.dir) throw fail('unsupported');
    if (!this._protectAvailable()) throw fail('unsupported');
    if (typeof password !== 'string' || !password) throw fail('invalid');
    await this._ready;
    let check;
    try {
      check = vc.unlock(this._state.account, password);
    } catch (err) {
      throw fail(err && err.code === 'user_key_damaged' ? this._passwordCode(err, password) : 'wrong_password');
    }
    const same = this._keys === keys && check.userKey.length === keys.userKey.length && Buffer.from(check.userKey).equals(Buffer.from(keys.userKey));
    vc.wipe(check);
    if (!same) throw fail('locked');
    // already on: nothing to do (a new key would replace the one the record needs)
    if (this._helloOn) return this.settings();
    const a = await this.checkHello();
    if (!a.available) throw fail('hello_unavailable');

    const owner = this._owner;
    const name = this._helloKeyName(owner);
    const challenge = vh.newChallenge();
    const made = await this.hello.create(name, challenge);
    if (!made || made.status !== 'ok' || !made.signature || !made.publicKey) {
      const status = made ? made.status : 'failed';
      this.log.info(`Vault: Windows Hello not turned on (${status})`);
      // cancelled after the key was made (at the signature): it stays unused
      if (status !== 'unavailable') { try { await this.hello.remove(name); } catch { /* unused */ } }
      if (made) wipeBytes(made.signature);
      throw fail(this._helloFail(status));
    }
    const signature = Buffer.from(made.signature);
    const wipeSig = () => { signature.fill(0); wipeBytes(made.signature); };
    let mode = 'pkcs1';
    try {
      if (!vh.verifies(made.publicKey, challenge, signature)) {
        // not the expected scheme: usable only when it signs the same bytes again
        const again = await this.hello.sign(name, challenge);
        const equal = again && again.status === 'ok' && again.signature && Buffer.from(again.signature).equals(signature);
        if (again) wipeBytes(again.signature);
        if (!equal) {
          this.log.warn('Vault: Windows Hello signature is not stable, not turned on');
          try { await this.hello.remove(name); } catch { /* unused */ }
          throw fail(again && again.status !== 'ok' ? this._helloFail(again.status) : 'hello_failed');
        }
        mode = 'repeat';
      }
      // locked, another login or Hello turned on elsewhere meanwhile: nothing is written
      if (!this._keys || this._keys !== keys || this._owner !== owner) {
        try { await this.hello.remove(name); } catch { /* unused */ }
        throw fail('locked');
      }
      let record;
      try {
        record = vh.seal({ keyName: name, challenge, publicKey: made.publicKey, signature, check: mode, userKey: keys.userKey });
      } catch (err) {
        this.log.warn(`Vault: Windows Hello key not usable (${err && err.code}), not turned on`);
        try { await this.hello.remove(name); } catch { /* unused */ }
        throw fail('hello_failed');
      }
      const plain = vh.encodeRecord(record);
      try {
        await atomicWrite(this._helloFile(owner), Buffer.from(this.protect.encrypt(plain)));
      } finally {
        plain.fill(0);
      }
    } finally {
      wipeSig();
    }
    if (this._rememberOn) {
      await fs.promises.rm(this._rememberFile(owner), { force: true }).catch(() => {});
      this._rememberOn = false;
    }
    this._helloOn = true;
    this._helloFails = 0;
    this.log.info(`Vault: Windows Hello unlock turned on (${mode})`);
    this._emit();
    return this.settings();
  }

  /**
   * Windows Hello → unlocked. One prompt at a time (a second call shares it). Failed / cancelled tries count;
   * after MAX_FAILS only the master password (status().helloBlocked). A key that is gone or changed (Hello reset,
   * PIN removed, another account) turns Hello off: `hello_invalid`.
   */
  unlockHello() {
    if (this._helloRun) return this._helloRun;
    this._helloRun = this._unlockHello().finally(() => {
      this._helloRun = null;
      this._emit();
    });
    this._emit();
    return this._helloRun;
  }

  async _unlockHello() {
    const account = await this._accountForUnlock();
    if (!this.hello || !this._helloOn || !this._owner || !this.dir) throw fail('hello_off');
    if (this._keys) return this.status();
    if (this._helloFails >= vh.MAX_FAILS) throw fail('hello_blocked');
    if (!this._protectAvailable()) throw fail('hello_unavailable');
    const owner = this._owner;
    const same = this._since();
    const record = await this._readHello(owner);
    if (!same()) throw fail('locked');
    if (this._keys) return this.status();
    if (!record || record.keyName !== this._helloKeyName(owner)) {
      this.log.warn('Vault: Windows Hello record unreadable, turned off');
      await this._forgetHello(owner);
      throw fail('hello_invalid');
    }
    const res = await this.hello.sign(record.keyName, Buffer.from(record.challenge, 'base64url'));
    if (!same()) {
      if (res) wipeBytes(res.signature);
      throw fail('locked');
    }
    if (!res || res.status !== 'ok' || !res.signature) {
      const status = res ? res.status : 'failed';
      this.log.info(`Vault: Windows Hello unlock: ${status}`);
      if (status === 'not_found') {
        await this._forgetHello(owner);
        throw fail('hello_invalid');
      }
      if (status === 'unavailable') {
        this.checkHello().catch(() => {});
        throw fail('hello_unavailable');
      }
      this._helloFails = status === 'prefers_password' ? vh.MAX_FAILS : this._helloFails + 1;
      throw fail(this._helloFail(status));
    }
    if (this._keys) {
      // opened with the password meanwhile
      wipeBytes(res.signature);
      return this.status();
    }
    let userKey;
    try {
      userKey = vh.open(record, res.signature);
    } catch (err) {
      this.log.warn(`Vault: Windows Hello key does not open the vault (${err && err.code}), turned off`);
      await this._forgetHello(owner);
      throw fail('hello_invalid');
    } finally {
      wipeBytes(res.signature);
    }
    let keys;
    try {
      keys = this._anyRecord(account, (a) => vc.keysFrom(a, userKey));
    } catch {
      vc.wipe(userKey);
      this.log.warn('Vault: Windows Hello key belongs to another account, turned off');
      await this._forgetHello(owner);
      throw fail('hello_invalid');
    }
    this._opened(keys);
    return this.status();
  }

  /** The recovery key → unlocked; then completeRecovery() sets a new password and a new recovery key. */
  async recover({ recoveryKey } = {}) {
    const account = await this._accountForUnlock();
    try {
      this._opened(this._anyRecord(account, (a) => vc.unlockWithRecovery(a, recoveryKey), { older: true }), { recovering: true });
    } catch (err) {
      throw fail(err && ['recovery_key', 'recovery_key_damaged'].includes(err.code) ? err.code : 'wrong_password');
    }
    return this.status();
  }

  /**
   * After recover(): the new master password, and the new recovery key to show. Nothing is changed yet — the old password and
   * the old recovery key go on until confirmRecoveryKey(); a lock or cancelRecoveryKey() drops both new ones.
   */
  async prepareRecovery({ password } = {}) {
    const keys = this._needKeys();
    if (!this._recovering) throw fail('invalid');
    if (!vault.goodMasterPassword(password)) throw fail('weak_password');
    await this._ready;
    const { account } = this._state;
    if (this._keys !== keys) throw fail('locked');
    if (!account || !vc.isUserKey(account, keys.userKey)) throw fail('key_mismatch');
    const { kdf, userKeyPw } = vc.changePassword(account, keys, password, this.kdfOpts);
    this._wipeNewRecovery();
    this._newRecovery = { ...vc.newRecoveryKey(), password: { kdf, userKeyPw }, sent: false };
    this.touch();
    return { recoveryKey: this._newRecovery.recoveryKey };
  }

  /** After recover(): a new master password and a new recovery key → { recoveryKey } (show once). Needs the server. */
  async completeRecovery({ password } = {}) {
    this._needKeys();
    // only after recover(): otherwise it would set a new password without the current one (changePassword checks it)
    if (!this._recovering) throw fail('invalid');
    if (!vault.goodMasterPassword(password)) throw fail('weak_password');
    await this._ready;
    const recoveryKey = await this._updateAccount((account, keys) => {
      const r = vc.recover(account, keys, password, this.kdfOpts);
      return { body: r.body, extra: r.recoveryKey };
    });
    this._recovering = false;
    this._emit();
    return { recoveryKey };
  }

  /**
   * The package of the master password holds no key (user_key_damaged): with the vault open here — Windows Hello, a kept
   * sign-in — the person types the same password once more and the key in use is sealed with it. Only then: a wrong password
   * (`wrong_password`) or a sound package (`not_damaged`) changes nothing, nor does a key that is not this account's.
   */
  async repairPassword({ password } = {}) {
    await this._ensureLoaded();
    const keys = this._needKeys();
    if (typeof password !== 'string' || !password) throw fail('invalid');
    await this._ready;
    const same = this._since();
    await this.refreshAccount();
    if (!same() || this._keys !== keys) throw fail('locked');
    await this._updateAccount((account, k) => {
      if (!same()) throw fail('locked');
      let why = null;
      try { vc.wipe(vc.unlock(account, password)); } catch (err) { why = err; }
      if (!why) throw fail('not_damaged');
      if (why.code !== 'user_key_damaged') throw fail('wrong_password');
      return { body: vc.changePassword(account, k, password, this.kdfOpts), extra: null };
    });
    this._damagedPw = null;
    this._emit();
    return this.status();
  }

  _wipeNewRecovery() {
    if (this._newRecovery) vc.wipe({ key: this._newRecovery.key });
    this._newRecovery = null;
  }

  /**
   * Another recovery key for the vault that is open: the master password once more, then the new key to show. Nothing is
   * changed yet — the one of now goes on until confirmRecoveryKey(); a lock or cancelRecoveryKey() drops the new one.
   */
  async newRecoveryKey({ password } = {}) {
    await this._ensureLoaded();
    const keys = this._needKeys();
    if (this._recovering) throw fail('invalid');
    if (typeof password !== 'string' || !password) throw fail('invalid');
    const same = this._since();
    await this._ready;
    await this.refreshAccount();
    const { account } = this._state;
    if (!same() || this._keys !== keys) throw fail('locked');
    if (!account) throw fail('no_account');
    if (!vc.isUserKey(account, keys.userKey)) throw fail('key_mismatch');
    try { vc.wipe(vc.unlock(account, password)); } catch (err) { throw fail(this._passwordCode(err, password)); }
    this._wipeNewRecovery();
    this._newRecovery = { ...vc.newRecoveryKey(), sent: false };
    this.touch();
    return { recoveryKey: this._newRecovery.recoveryKey };
  }

  _recoverySent() {
    const x = this._sentRecovery;
    if (!x) return null;
    const { account } = this._state;
    if (account && account.userKeyRk === x.userKeyRk) return 'taken';
    return x.read ? null : x.seen ? 'not' : 'open';
  }

  _recoveryWithPassword() {
    const x = this._sentRecovery;
    if (!x || !x.userKeyPw) return false;
    return this._recoverySent() !== 'taken' || this._state.account.userKeyPw === x.userKeyPw;
  }

  /** The person has read how it ended (status().recoverySent). */
  async recoverySeen() {
    // it may still be on its way: should it arrive after all, that is said
    if (this._recoverySent() === 'taken') this._sentRecovery = null;
    else if (this._sentRecovery) this._sentRecovery.read = true;
    this._emit();
    return this.status();
  }

  /** The person has kept it: from now on the new recovery key opens the account, the one before no longer. */
  async confirmRecoveryKey() {
    this._needKeys();
    const made = this._newRecovery;
    if (!made) throw fail('no_recovery_key');
    await this._updateAccount((account, keys) => {
      if (this._newRecovery !== made) throw fail('locked');
      const body = { ...vc.changeRecovery(account, keys, made), ...(made.password || {}) };
      made.userKeyRk = body.userKeyRk; // (a second try sends the same package)
      // (an answer that does not come leaves it open which one counts)
      made.sent = true;
      this._sentRecovery = { userKeyRk: body.userKeyRk, seen: false, userKeyPw: made.password ? body.userKeyPw : null };
      return { body, extra: null };
    });
    this._sentRecovery = null;
    if (made.password) this._recovering = false;
    if (this._newRecovery === made) this._wipeNewRecovery();
    this._emit();
    return this.status();
  }

  /** Not wanted → { unsure }: whether the new one may already be at the server (sent, no answer): then both are to be kept. */
  async cancelRecoveryKey() {
    const unsure = !!(this._newRecovery && this._newRecovery.sent);
    this._wipeNewRecovery();
    return { unsure };
  }

  /** A new master password (the user key stays — nothing else changes). `current` is checked first. */
  async changePassword({ current, password } = {}) {
    const keys = this._needKeys();
    if (typeof current !== 'string' || !current) throw fail('invalid');
    if (!vault.goodMasterPassword(password)) throw fail('weak_password');
    await this._ready;
    try {
      vc.wipe(vc.unlock(this._state.account, current));
    } catch (err) {
      throw fail(err && err.code === 'user_key_damaged' ? this._passwordCode(err, current) : 'wrong_password');
    }
    const same = this._since();
    if (!this._keys || this._keys !== keys) throw fail('locked');
    await this._updateAccount((account, k) => {
      if (!same()) throw fail('locked');
      return { body: vc.changePassword(account, k, password, this.kdfOpts), extra: null };
    });
    return this.status();
  }

  async _updateAccount(make) {
    // another person signed in meanwhile: what is made here is not for their account, and what comes back is not ours
    const mine = this._sameLogin();
    for (let i = 0; i < 2; i++) {
      await this._ours();
      mine();
      const keys = this._needKeys();
      const account = this._state.account;
      if (!account) throw fail('no_account');
      // what is sealed anew is this account's key, or nothing is sent
      if (!vc.isUserKey(account, keys.userKey)) throw fail('key_mismatch');
      const { body, extra } = make(account, keys);
      // whose packages these are: the server takes them for no other account (older plugins do not look at it)
      body.publicKey = account.publicKey;
      try {
        const a = vault.parseAccount((await this._req('PUT', 'account', { body })).account);
        mine();
        if (!a) throw fail('invalid_answer');
        if (!this._takeAccount(a)) throw fail('invalid_answer');
        this._setState({ ...this._state, kept: null });
        return extra;
      } catch (err) {
        // another device changed it meanwhile: take theirs and do it again on top
        const cur = err && err.code === 'conflict' && err.body ? vault.parseAccount(err.body.account) : null;
        if (!cur) throw err;
        mine();
        if (!this._takeAccount(cur)) throw fail('account_gone');
      }
    }
    throw fail('conflict');
  }

  /** Deletes the account and everything only this person had (needs the server, unlocked). confirm: 'DELETE'. */
  async deleteAccount({ confirm } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    if (confirm !== 'DELETE') throw fail('invalid');
    await this._ours();
    const copy = this._copyNow();
    const r = await this._req('POST', 'account/delete', { body: { confirm: 'DELETE' }, late: true });
    if (!r || r.account !== null) throw fail('invalid_answer');
    await this._wipeCopy(copy);
    this._emit();
    return this.status();
  }

  // ── Sync ─────────────────────────────────────────────────

  /** A sync in the background (once more after the running one, when one runs). */
  syncSoon() {
    this.sync().catch(() => {});
  }

  /** Send the outbox, fetch what changed, run key changes → { state: 'done'|'offline'|'error', code }. */
  sync() {
    if (this._syncing) {
      this._again = true;
      return this._syncing;
    }
    this._syncing = (async () => {
      let r;
      do {
        this._again = false;
        r = await this._syncOnce();
      } while (this._again && (r.state === 'done' || r.state === 'idle'));
      return r;
    })().finally(() => { this._syncing = null; });
    return this._syncing;
  }

  async _syncOnce() {
    await this._ensureLoaded();
    const owner = this._owner;
    this._sync = { ...this._sync, state: 'running' };
    this._emit();
    let res;
    try {
      await this._exclusive(() => this._syncLocked());
      res = { state: 'done', code: null };
    } catch (err) {
      res = { state: err && err.transient ? 'offline' : 'error', code: (err && err.code) || 'failed' };
      if (!(err && err.transient)) this.log.warn(`Vault: sync failed (${res.code})`);
    }
    // it was the sync of the login before: how it ended says nothing about this one's copy
    const other = this._owner !== owner || vault.ownerKey(this._scopeNow()) !== owner;
    if (other) res = { state: 'idle', code: null };
    this._sync = { ...res, at: other ? null : this.now() };
    this._emit();
    if (res.state === 'done' && this._keys) await this._runRekeys();
    return res;
  }

  /** One network write sequence at a time (sync, key change). */
  _exclusive(fn) {
    const scope = this._scopeNow();
    const run = this._mutex.then(() => accountJob(this.api, fn, { scope, anew: true }));
    this._mutex = run.catch(() => {});
    return run;
  }

  /**
   * Before saves go out: are their vaults on the server still the ones known here? Otherwise the pull comes first and sorts
   * it out (a vault missing, another one under its id, a backup brought back); the outbox follows at the end of the sync.
   */
  async _listFits() {
    const { outbox, seq, epoch } = this._state;
    if (!outbox.length || !this._keys) return true;
    const page = vault.parseSync(await this._req('GET', 'sync', { params: { since: seq, limit: 1 } }));
    if (!page) throw fail('invalid_answer');
    if (page.seq < seq || (epoch && page.epoch && page.epoch !== epoch)) return false;
    return [...new Set(outbox.map((o) => o.vaultId))].every((id) => {
      const here = this._vault(id);
      const there = page.vaults.find((v) => v.id === id);
      if (!here) return true;
      if (!there || (here.created && there.created && here.created !== there.created)) return false;
      // another key of the same generation by now (the server compares that alone, and would take it): what it is comes first
      const keys = (v) => [v, v.pending].filter(Boolean);
      return here.kind === 'personal' || !keys(here).some((a) => keys(there).some((b) => a.keyRev === b.keyRev && a.sealedKey !== b.sealedKey));
    });
  }

  async _syncLocked() {
    this._misses.forEach((n, id) => { if (!this._state.outbox.some((o) => o.id === id)) this._misses.delete(id); });
    if (this._trust && this._trust.hold) {
      this._loadTrust();
      this._setState(this._state);
      this._rebuild();
    }
    if (!this._state.account || this._state.gone) {
      const a = vault.parseAccountAnswer(await this._req('GET', 'account'));
      if (!a) throw fail('invalid_answer');
      if (!this._takeAccount(a.account)) return;
    }
    try {
      if (await this._listFits()) await this._flushLocked();
    } catch (err) {
      if (!err || err.code !== 'no_account') throw err;
      this._takeAccount(null);
      return;
    }
    if (!(await this._pull(null, this._state.seq))) return;
    await this._catchUp();
    // a vault shared with this person since: all its entries (they are older than our counter). mergePage keeps
    // such vaults in `fresh` (in the copy) until fetched, so an interrupted sync or a restart does not skip them.
    for (const id of [...this._state.fresh]) {
      if (!this._vault(id)) continue;
      if (!(await this._pull(id, 0))) return;
      this._setState({ ...this._state, fresh: this._state.fresh.filter((x) => x !== id) });
    }
    this._rebuild();
    // the outbox again: saves made while fetching, saves to encrypt again with a new key
    await this._flushLocked();
    if (this._keys && this._state.lost.some((l) => l.take)) {
      await this._settleTaken();
      this._rebuild();
    }
  }

  /** Every page of GET sync from `since`; false when the account is gone. */
  async _pull(vaultId, since) {
    let from = since;
    for (let guard = 0; guard < 200; guard++) {
      const params = { since: from, limit: vault.SYNC_LIMIT };
      if (vaultId) params.vault = vaultId;
      let raw;
      try {
        raw = await this._req('GET', 'sync', { params });
      } catch (err) {
        if (err && err.code === 'no_account') {
          this._takeAccount(null);
          return false;
        }
        throw err;
      }
      const page = vault.parseSync(raw);
      if (!page) throw fail('invalid_answer');
      if (page.account && !this._takeAccount(page.account)) return false;
      // our personal vault is not among them: is it still our account?
      const own = this._state.vaults.find((v) => v.kind === 'personal');
      if (own && !page.vaults.some((v) => v.id === own.id)) {
        const a = vault.parseAccountAnswer(await this._req('GET', 'account'));
        if (!a) throw fail('invalid_answer');
        if (!this._takeAccount(a.account)) return false;
      }
      // an older state than before (a backup brought back): _catchUp(), once unlocked
      const gens = new Map(page.vaults.map((v) => [v.id, v.keyRev]));
      const back = (page.epoch && this._state.epoch && page.epoch !== this._state.epoch) || page.seq < this._state.seq || this._state.vaults.some((v) => v.kind === 'shared' && gens.get(v.id) < v.keyRev);
      // (set before this page goes in: nothing of it lies over what is here)
      let s = vault.mergePage(back ? { ...this._state, back: this._state.vaults.map((v) => v.id) } : this._state, page, this.now());
      if (!page.more && !vaultId) s = { ...s, seq: page.next };
      this._setState(s);
      if (!page.more) return true;
      from = page.next;
    }
    throw fail('too_many_pages');
  }

  /** POST items for the outbox in requests ≤ ~48 KB / ≤ 100 entries. Only while unlocked (conflicts need the keys). */
  async _flushLocked() {
    const held = new Set();
    this._made = new Set(); // copies made in this run: one that is refused too waits, it makes no further one
    for (let round = 0; round < 60 && this._keys && this._state.outbox.length; round++) {
      this._rekeyOutbox();
      // a vault whose new key a person still has to confirm: its saves wait here
      const shut = this._shutter();
      const ready = this._state.outbox.filter((o) => { const v = this._vault(o.vaultId); return (!v || (this._writeKey(v) && !(this._state.back || []).includes(v.id) && !shut(o))) && !held.has(o.id); });
      if (!ready.length) break;
      const [batch] = vault.batches(ready);
      const results = vault.parseSaveResults(await this._req('POST', 'items', { body: { items: batch, device: this.deviceName } }));
      if (!results) throw fail('invalid_answer');
      // an entry or a vault the server does not know (any more): perhaps its data came back from a backup — the pull tells
      const gone = results.filter((x) => !x.ok && x.code === 'not_found' && !this._misses.has(x.id) && batch.some((b) => b.id === x.id && this._vault(b.vaultId)));
      for (const x of gone) { this._misses.set(x.id, true); held.add(x.id); }
      const before = new Map(this._state.outbox.map((o) => [o.id, o]));
      if (this._applyResults(batch, results.filter((x) => !gone.includes(x)))) break;
      // refused and still waiting: not again in this run
      const no = new Set(results.filter((x) => !x.ok).map((x) => x.id));
      for (const o of this._state.outbox) if (no.has(o.id) && before.get(o.id) === o) held.add(o.id);
    }
  }

  /** Saves still on an old key generation (the vault got a new key): encrypted again with the one a save must use now. */
  _rekeyOutbox() {
    let changed = false;
    const outbox = this._state.outbox.map((o) => {
      const v = this._vault(o.vaultId);
      const w = v && this._writeKey(v);
      if (!w || (o.keyRev === w.keyRev && this._opens(w.key, o))) return o;
      const again = this._reencrypt(o, o.baseRev);
      if (!again) return o;
      changed = true;
      return again;
    });
    if (changed) this._setState({ ...this._state, outbox });
  }

  /**
   * POST items' results → the copy. Returns true when the server asked for a
   * new key (stale_key): the rest waits for the next pull.
   */
  _applyResults(batch, results, { rekey = false } = {}) {
    let s = this._state;
    const byId = new Map(results.map((r) => [r.id, r]));
    const me = this._myUserId();
    let stale = false;
    for (const sent of batch) {
      const res = byId.get(sent.id);
      if (!res) continue;
      const queued = s.outbox.find((o) => o.id === sent.id) || null;
      // the entry was changed again meanwhile: that newer save stays queued (on top of the new revision)
      const changedAgain = !!queued && queued.blob !== sent.blob;
      // a conflict with exactly what we sent: our earlier try got through, only its answer was lost
      const echoed = !res.ok && res.code === 'conflict' && !!res.current && res.current.blob === sent.blob;
      const items = new Map(s.items);
      let outbox = s.outbox;
      if (res.ok || echoed) {
        const old = items.get(sent.id);
        const rev = echoed ? res.current.rev : res.rev || sent.baseRev + 1;
        items.set(sent.id, {
          id: sent.id, vaultId: sent.vaultId, rev, keyRev: sent.keyRev, blob: sent.blob,
          state: old && old.state === 'trash' ? 'trash' : 'live', trashedAt: old ? old.trashedAt : null,
          updatedAt: new Date(this.now()).toISOString(), updatedBy: me, device: this.deviceName,
          seq: (echoed ? res.current.seq : res.seq) || (old ? old.seq : 0),
        });
        if (changedAgain) {
          // its blob is bound to the old revision (AD): encrypt again on top of the new one; locked meanwhile
          // (no keys), or not to be encrypted anew: it stays as it is — never dropped (at worst a conflict copy once unlocked)
          // (made on another version than the one sent here, e.g. by a key change: it meets that one on its own)
          const again = queued.baseRev === sent.baseRev ? this._reencrypt(queued, rev) : null;
          if (again) outbox = outbox.filter((o) => o.id !== sent.id).concat([again]);
        } else if (queued) {
          outbox = outbox.filter((o) => o.id !== sent.id);
        }
      } else if (res.code === 'conflict' && res.current) {
        // 1.8.0: only backup codes ticked on both sides (a shared vault): both merged and sent again, no copy
        const taken = !rekey && this._state.lost.some((l) => l.take && Object.values(l.take.sent).includes(sent.id)); // (_settleTaken() sees to ours)
        const merged = !rekey && !taken && this._keys && this._sameAs(queued || sent, res.current) ? { save: null } : !rekey && this._keys ? this._backupMerged(sent, queued, res.current, items.get(sent.id)) : null;
        // both versions stay: the server's as the entry, ours as a copy
        items.set(sent.id, res.current);
        if (merged) {
          outbox = outbox.filter((o) => o.id !== sent.id).concat(merged.save ? [merged.save] : []);
          s = { ...s, items, outbox };
          continue;
        }
        // (a key change's save conflicting: just the newer version; a queued change of it meets it on its own)
        // locked meanwhile (no keys for the copy): ours stays queued and meets the conflict again once unlocked
        if (!rekey && this._keys) {
          const copy = taken || this._made.has(sent.id) ? null : this._conflictCopy(queued || sent);
          // (no copy possible: ours stays queued)
          if (copy || taken) outbox = outbox.filter((o) => o.id !== sent.id).concat(copy ? [copy] : []);
          if (copy) { this._made.add(copy.id); this._notice('conflict'); }
        }
      } else if (res.code === 'stale_key') {
        // the vault got a new key: the pull brings it, the next flush encrypts again
        stale = true;
      } else if (!rekey && queued) {
        const taken = this._state.lost.some((l) => l.take && Object.values(l.take.sent).includes(sent.id)); // (its source is still there)
        const copy = taken || this._made.has(sent.id) ? null : this._refusedCopy(queued, res.code);
        if (copy) this._made.add(copy.id);
        if (copy || taken) outbox = outbox.filter((o) => o.id !== sent.id).concat(copy ? [copy] : []);
        // else it stays queued and is tried again with every sync; told once
        const mark = `${queued.id}|${queued.blob}`;
        if (copy && !(res.code === 'not_found' && queued.baseRev === 0)) this._notice('kept', { why: res.code === 'forbidden' ? 'read_only' : 'deleted', from: queued.vaultId, into: copy.vaultId });
        else if (!copy && (taken || !this._told.has(mark))) this._notice(res.code === 'limit' ? 'limit' : 'refused');
        if (!copy && !taken) this._told.add(mark);
      }
      s = { ...s, items, outbox };
    }
    this._setState(s);
    this._rebuild();
    this._emit();
    return stale;
  }

  /** A waiting change of the own vault that its key does not open (the person took the key all the same): it stays here, nobody could read it. */
  _shutter() {
    const mine = this._state.vaults.find((v) => v.kind === 'personal');
    const w = mine ? this._writeKey(mine) : null;
    if (!w) return () => false;
    const print = trust.keyCode(w.key);
    return (o) => {
      if (o.vaultId !== mine.id || o.keyRev !== w.keyRev) return false;
      // asked for with every status: looked at once per save and key (kept: yes or no, never what is in it)
      const had = this._shutOf.get(o);
      if (had && had.print === print && had.blob === o.blob && had.baseRev === o.baseRev) return had.shut;
      let shut = false;
      try { vc.decryptItem(w.key, { id: o.id, vaultId: o.vaultId, rev: o.baseRev + 1, blob: o.blob }); } catch { shut = true; }
      this._shutOf.set(o, { print, blob: o.blob, baseRev: o.baseRev, shut });
      return shut;
    };
  }

  /** Is this save encrypted with `key` (not only with one of the same generation)? */
  _opens(key, save) {
    if ((this._keysOf(this._vault(save.vaultId)).get(save.keyRev) || []).length < 2) return true;
    try {
      vc.decryptItem(key, { id: save.id, vaultId: save.vaultId, rev: save.baseRev + 1, blob: save.blob });
      return true;
    } catch {
      return false;
    }
  }

  _plainOf(save) {
    const v = this._vault(save.vaultId);
    return v ? this._decryptBlob(v, save.id, save.baseRev + 1, save.keyRev, save.blob) : null;
  }

  /**
   * A conflict that differs only in the used marks of backup codes (two people ticked codes of a shared entry at the
   * same time) → { save } (the merged entry on top of the server's revision, to send) or { save: null } (the server's
   * version already holds everything), else null (a normal conflict: the copy "(Konflikt)"). The rules are
   * utils/vault.js backupMerge (the same as the portal and Android, backup-code-vectors.json "merge"); base is the
   * version ours was made from, when the copy still has it.
   */
  _backupMerged(sent, queued, current, baseItem) {
    try {
      const mineSave = queued || sent;
      if (current.vaultId !== mineSave.vaultId) return null;
      const v = this._vault(mineSave.vaultId);
      if (!v || !vault.canWrite(v)) return null;
      const mine = this._plainOf(mineSave);
      const theirs = this._decryptBlob(v, current.id, current.rev, current.keyRev, current.blob, true);
      if (!mine || !theirs || (mine.backup === undefined && theirs.backup === undefined)) return null;
      const base = baseItem && baseItem.rev === mineSave.baseRev && baseItem.blob
        ? this._decryptBlob(v, baseItem.id, baseItem.rev, baseItem.keyRev, baseItem.blob) : null;
      const merged = vault.backupMerge(mine, theirs, base);
      if (!merged) return null;
      if (vault.sameEntry(merged, theirs)) return { save: null };
      const save = this._encryptSave(v, mineSave.id, current.rev, merged);
      if (!save) return null;
      this.log.info('Vault: a conflict of backup code marks merged');
      return { save };
    } catch {
      return null;
    }
  }

  /** Does the server's version hold exactly what this save would write? */
  _sameAs(save, current) {
    const v = this._vault(current.vaultId);
    const mine = this._plainOf(save);
    const theirs = v && current.vaultId === save.vaultId && current.blob ? this._decryptBlob(v, current.id, current.rev, current.keyRev, current.blob) : null;
    if (!mine || !theirs) return false;
    // (a copy another device made in another language: the same but for "(Konflikt)" / "(conflict)")
    const plain = (d) => (save.baseRev === 0 ? { ...d, title: withoutSuffix(d.title) } : d);
    return vault.sameEntry(plain(mine), plain(theirs));
  }

  /**
   * The server holds an older state than this device (a backup was brought back): its entries count again, and nothing
   * this device has beyond them is lost — an entry the server does not have is sent anew, one that differs is kept as a
   * copy "(Konflikt)". The copy's id comes from its content, so several devices make one copy together.
   */
  async _catchUp() {
    const ready = () => new Set((this._state.back || []).filter((id) => {
      const v = this._vault(id);
      // a question about its key is open: what is here stays as it is until it is answered
      return v && this._keys && !this._trust.hold && this._checkOf(v) !== 'key';
    }));
    if (!ready().size) return;
    const theirs = new Map();
    let from = 0;
    for (let guard = 0; guard < 200; guard++) {
      const page = vault.parseSync(await this._req('GET', 'sync', { params: { since: from, limit: vault.SYNC_LIMIT } }));
      if (!page) throw fail('invalid_answer');
      for (const i of page.items) theirs.set(i.id, i);
      if (!page.more) break;
      from = page.next;
    }
    const now = ready();
    if (!now.size) return;
    const items = new Map(this._state.items);
    let outbox = this._state.outbox;
    let copies = 0;
    // an unsent change of this device goes on top of what the server has now, or as a new entry
    const queued = new Set();
    for (const q of this._state.outbox) {
      const s = theirs.get(q.id);
      if (!now.has(q.vaultId) || q.baseRev === 0 || (s && s.state === 'purged')) continue;
      const data = this._plainOf(q);
      if (!data) continue;
      const save = this._encryptSave(this._vault(q.vaultId), q.id, s ? s.rev : 0, data);
      if (!save) continue;
      if (s) items.set(q.id, s); else items.delete(q.id);
      outbox = outbox.map((o) => (o === q ? save : o));
      queued.add(q.id);
      this._misses.delete(q.id);
    }
    for (const it of [...items.values()]) {
      if (queued.has(it.id) || !now.has(it.vaultId)) continue;
      const s = theirs.get(it.id);
      if (s ? s.rev === it.rev && s.blob === it.blob : it.state !== 'live') continue;
      const v = this._vault(it.vaultId);
      const data = v ? this._decryptBlob(v, it.id, it.rev, it.keyRev, it.blob, true) : null;
      const there = s && s.blob && this._vault(s.vaultId) ? this._decryptBlob(this._vault(s.vaultId), s.id, s.rev, s.keyRev, s.blob) : null;
      let keep = !!s && !!data && !!there && vault.sameEntry(data, there);
      if (!keep && data && vault.canWrite(v) && vault.isKnownType(data.type)) {
        // (made with the vault's key: every member's device gets the same one, the server learns nothing from it)
        const id = s ? this._with(v, it.keyRev, (key) => { vc.decryptItem(key, it); return keyedId(key, 'copy', it.id, it.rev, JSON.stringify(data)); }) : it.id;
        items.delete(it.id);
        this._state = { ...this._state, items };
        const save = this._encryptSave(v, id, 0, s ? { ...data, title: `${data.title} ${t('vault.conflictSuffix')}`.trim() } : data);
        if (save) {
          outbox = [...outbox.filter((o) => o.id !== id), save];
          if (s) copies++;
          keep = true;
        } else items.set(it.id, it);
      }
      // readable, but not to be encrypted anew here: it stays
      if (!keep && !data && v && this._decryptBlob(v, it.id, it.rev, it.keyRev, it.blob)) continue;
      // (not readable or read-only here: the server's version when it has one)
      if (s && (keep || !data || !vault.canWrite(v))) {
        if (s.state === 'purged') items.delete(it.id); else items.set(it.id, s);
      }
    }
    for (const s of theirs.values()) if (now.has(s.vaultId) && !items.has(s.id) && s.state !== 'purged' && this._vault(s.vaultId) && !outbox.some((o) => o.id === s.id)) items.set(s.id, s);
    if (copies) this._notice('conflict');
    this.log.info(`Vault: the server has an older state, taken over (${copies} copies)`);
    this._setState({ ...this._state, items, outbox, back: this._state.back.filter((id) => !now.has(id)) });
    this._rebuild();
  }

  /**
   * A save the server refuses for good → what this person wrote, as an entry of its own: the entry was deleted for good
   * elsewhere (into the same vault), or this person may not write there any more (into the personal vault). null: keep it queued.
   */
  _refusedCopy(save, code) {
    const v = this._vault(save.vaultId);
    const data = this._plainOf(save);
    if (!data) return null;
    // never on the server as far as this device knows, and its id was deleted for good there (a copy made by another
    // device): under the next id, with the title it has
    if (code === 'not_found' && v && save.baseRev === 0) return this._encryptSave(v, keyedId(this._keys.userKey, 'next', save.id), 0, data);
    // the same change gives the same id on all devices of this person, also after an interrupted sync: one copy
    const id = keyedId(this._keys.userKey, 'kept', save.id, save.baseRev, JSON.stringify(data));
    if (code === 'not_found' && save.baseRev > 0) return this._conflictCopy(save, { id });
    // (into the personal vault with baseRev > 0: moved there out of a vault this person may only read now)
    if (code !== 'forbidden' || !v || (v.kind === 'personal' && !save.baseRev)) return null;
    const into = this._state.vaults.find((x) => x.kind === 'personal');
    return into ? this._conflictCopy(save, { id, into }) : null;
  }

  /** What this save would write (never the server's version) as an entry of its own. */
  _conflictCopy(save, { into = null, id = vc.newId() } = {}) {
    const v = into || this._vault(save.vaultId);
    const data = this._plainOf(save);
    if (!v || !data) return null;
    try {
      const suffix = t('vault.conflictSuffix');
      return this._encryptSave(v, id, 0, { ...data, title: withoutSuffix(data.title) !== String(data.title || '') ? data.title : `${data.title} ${suffix}`.trim() });
    } catch {
      return null;
    }
  }

  _reencrypt(save, baseRev) {
    const v = this._vault(save.vaultId);
    const data = this._plainOf(save);
    if (!v || !data) return null;
    try {
      return this._encryptSave(v, save.id, baseRev, data);
    } catch {
      return null;
    }
  }

  /**
   * The save of `data` as entry `id` on top of `baseRev`, encrypted with the key a save must use now; while that one is
   * not known here, with the newest known one (the save waits in the outbox and is encrypted again). null without any.
   */
  _encryptSave(v, id, baseRev, data) {
    let w = this._writeKey(v);
    if (!w) {
      const k = trust.latest(this._trust, v.id);
      w = k && { keyRev: k.rev, key: k.key };
    }
    if (!w) return null;
    // an entry that only a key not known here opens is not written anew with another one
    const was = this._state.items.get(id);
    const from = was && was.blob ? this._vault(was.vaultId) : null;
    if (from && !this._with(from, was.keyRev, (key) => vc.decryptItem(key, was), true)) return null;
    const blob = vc.encryptItem(w.key, { vaultId: v.id, itemId: id, rev: baseRev + 1 }, data);
    return { id, vaultId: v.id, blob, keyRev: w.keyRev, baseRev };
  }

  // ── A vault the server does not list any more ────────────

  /** As the page sees it: to read only. `lost`: { ended, unsent, unreadable, taking }. */
  _lostVault(l) {
    return {
      ...l.vault, role: 'read', needsRekey: false,
      lost: { ended: l.ended, unsent: l.outbox.length, taking: !!l.take },
    };
  }

  _setLost(id, next) {
    this._setState({ ...this._state, lost: this._state.lost.map((l) => (l.vault.id === id ? next : l)).filter(Boolean) });
  }

  /**
   * "Übernehmen": its entries, with the changes never sent, into a new vault of this person → { vaultId }. Id and key of the
   * new one come from the person's own key and the old id, the ids of its entries from both: done twice, after an
   * interruption, or on another device of the person it is the same vault with the same entries. Nothing here goes
   * before the server has confirmed an entry (_settleTaken()).
   */
  async takeLost(vaultId) {
    await this._ensureLoaded();
    this._needKeys();
    if (!this._taking) {
      this._taking = this._takeLost(vaultId).finally(() => { this._taking = null; });
      return this._taking;
    }
    await this._taking.catch(() => {});
    return this._state.lost.some((l) => l.vault.id === vaultId) ? this.takeLost(vaultId) : { vaultId: null };
  }

  async _takeLost(vaultId) {
    const keys = this._needKeys();
    if (this._trust.hold) throw fail('locked');
    const alive = () => { if (this._keys !== keys) throw fail('locked'); };
    const l = this._state.lost.find((x) => x.vault.id === vaultId);
    if (!l) throw fail('not_found');
    const old = this._lostVault(l);
    const name = this._with(old, old.keyRev, (key) => vc.decryptName(key, old.id, old.nameEnc)) || t('vault.lostName');
    const from = (what) => crypto.createHmac('sha256', keys.userKey).update(`gcv1:take-${what}:${vaultId}`).digest();
    let id = vc.b64(from('id').subarray(0, 16));
    let key = from('key');
    const began = l.take && trust.keysOf(this._trust, l.take.id).find((k) => k.rev === 1);
    if (began) { id = l.take.id; key = began.key; }
    for (let tries = 0; ; tries++) {
      // known before the server answers, and the only one: whatever key was seen under this id before opens at most
      trust.confirm(this._trust, id, 1, key);
      this._saveTrust();
      if (!this._vault(id)) {
        try {
          const body = { id, nameEnc: vc.encryptName(key, id, name), sealedKey: vc.sealKey(key, keys.publicKey) };
          const v = vault.parseVault((await this._req('POST', 'vaults', { body })).vault);
          alive();
          if (!v) throw fail('invalid_answer');
          this._applyVault(v);
        } catch (err) {
          if (!err || err.code !== 'exists') throw err;
          await this.sync(); // made by an earlier try, or by another device of this person
          alive();
        }
      }
      const v = this._vault(id);
      const is = v && this._open(v.sealedKey);
      if (v && is && v.keyRev === 1 && trust.same(is, key) && vault.canWrite(v)) break;
      if (v && v.keyRev > 1 && began && l.take.id === id && this._writeKey(v) && vault.canWrite(v)) break; // begun here, shared and changed since
      if (tries) throw fail('exists');
      id = vc.newId();
      key = vc.newVaultKey();
    }
    this._queueTaken(vaultId, id);
    this._rebuild();
    this._emit();
    await this.sync().catch(() => {}); // (offline: the entries wait in the outbox)
    return { vaultId: id };
  }

  /** Every entry of the lost vault not in the new one yet → the outbox, its unsent change first. */
  _queueTaken(vaultId, id) {
    const l = this._state.lost.find((x) => x.vault.id === vaultId);
    const v = this._vault(id);
    if (!l || !v) return;
    const sent = l.take && l.take.id === id ? { ...l.take.sent } : {};
    let outbox = this._state.outbox;
    const has = (x) => outbox.some((o) => o.id === x);
    const idOf = (...p) => keyedId(this._keys.userKey, 'take', id, ...p);
    for (const oldId of new Set([...l.outbox, ...l.items].map((x) => x.id))) {
      if (sent[oldId] && has(sent[oldId])) continue;
      const data = this._lostData(l, oldId);
      if (data && sent[oldId] && this._confirmed(id, sent[oldId]) && this._sameTaken(id, sent[oldId], data)) continue;
      if (!data) continue; // (not readable: stays where it is)
      let to = idOf(oldId);
      let what = data;
      const cur = this._state.items.get(to);
      if (cur) {
        // another device took it over already: the same → done, else ours next to it
        const now = this._decryptBlob(v, cur.id, cur.rev, cur.keyRev, cur.blob);
        if (!now || !vault.sameEntry(now, data)) {
          to = idOf(oldId, JSON.stringify(data));
          what = this._takenCopy(data);
        }
      }
      if (!has(to) && !this._state.items.has(to)) {
        const save = this._encryptSave(v, to, 0, what);
        if (!save) continue;
        outbox = [...outbox, save];
      }
      sent[oldId] = to;
    }
    this._setState({ ...this._state, outbox });
    this._setLost(vaultId, { ...l, take: { id, sent } });
  }

  /** The server has this entry, in that vault, and it opens with the vault's key. */
  _confirmed(vaultId, id) {
    const it = this._state.items.get(id);
    const v = this._vault(vaultId);
    return !!(it && v && it.vaultId === vaultId && it.state !== 'purged' && !this._state.outbox.some((o) => o.id === id) && this._decryptBlob(v, it.id, it.rev, it.keyRev, it.blob, true));
  }

  /** An entry of a lost vault as it is here, its unsent change first. */
  _lostData(l, id) {
    const old = this._lostVault(l);
    const o = l.outbox.find((x) => x.id === id);
    const it = o ? null : l.items.find((x) => x.id === id);
    return o ? this._decryptBlob(old, o.id, o.baseRev + 1, o.keyRev, o.blob) : it ? this._decryptBlob(old, it.id, it.rev, it.keyRev, it.blob) : null;
  }

  /** What the server has in the new vault is this very entry (or our copy of it, by its title). */
  _sameTaken(vaultId, to, data) {
    const it = this._state.items.get(to);
    const now = it && this._decryptBlob(this._vault(vaultId), it.id, it.rev, it.keyRev, it.blob, true);
    return !!now && (vault.sameEntry(now, data) || vault.sameEntry(now, this._takenCopy(data)));
  }

  _takenCopy(data) { return { ...data, title: `${data.title} ${t('vault.conflictSuffix')}`.trim() }; }

  /** What was taken over and is confirmed leaves the lost vault; the last one takes it along. */
  async _settleTaken() {
    for (const x of this._state.lost) {
      if (!x.take) continue;
      const is = (l, id) => { const d = this._lostData(l, id); return !!d && this._confirmed(l.take.id, l.take.sent[id]) && this._sameTaken(l.take.id, l.take.sent[id], d); };
      // the server has another version under that id (another device was first): ours goes next to it, then it counts
      if (Object.keys(x.take.sent).some((id) => this._lostData(x, id) && this._confirmed(x.take.id, x.take.sent[id]) && !is(x, id))) {
        this._queueTaken(x.vault.id, x.take.id);
        await this._flushLocked();
      }
      const l = this._state.lost.find((y) => y.vault.id === x.vault.id);
      const done = new Set(Object.keys(l.take.sent).filter((id) => is(l, id)));
      if (!done.size) continue;
      const trashed = l.items.filter((i) => done.has(i.id) && i.state === 'trash' && !l.outbox.some((o) => o.id === i.id)).map((i) => l.take.sent[i.id]);
      const items = l.items.filter((i) => !done.has(i.id));
      const outbox = l.outbox.filter((o) => !done.has(o.id));
      this._setLost(l.vault.id, items.length || outbox.length ? { ...l, items, outbox } : null);
      // what lay in the trash goes there again
      for (const x of trashed) await this._req('POST', `items/${this._seg(x)}/trash`).catch(() => {});
    }
  }

  /** "Kopie entfernen": only after the person confirmed it. */
  async removeLost(vaultId) {
    await this._ensureLoaded();
    this._needKeys();
    if (!this._state.lost.some((l) => l.vault.id === vaultId)) throw fail('not_found');
    this._setLost(vaultId, null);
    this._rebuild();
    this._emit();
  }

  // ── Entries ──────────────────────────────────────────────

  /**
   * Saves an entry (new when `id` is empty) into `vaultId` — another vault
   * than before moves it. Goes to the outbox first (works offline), the
   * server gets it right away when reachable → { id }. With `base` (the mark of entry() the data was made from) nothing that
   * came in meanwhile is replaced unseen: merged (`kept`), or asked about ('changed'), see _onTop(). keep 'copy': as a new entry.
   */
  async save({ id = null, vaultId, data, base = null, seen = null, keep = null } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    let kept = [];
    if (id != null && keep === 'copy') {
      const d = vault.normalizeEntry(data);
      if (!d) throw fail('invalid');
      const suffix = t('vault.conflictSuffix');
      data = { ...d, title: withoutSuffix(d.title) !== d.title ? d.title : `${d.title} ${suffix}`.trim() };
      id = null;
    } else if (id != null && base != null) {
      await this._ready;
      const on = this._onTop({ id, vaultId, data: vault.normalizeEntry(data), base, seen, keep });
      if (on.ok === false) return on;
      ({ vaultId, data, kept } = on);
    }
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    if (!vault.canWrite(v)) throw fail('read_only');
    const d = vault.normalizeEntry(data);
    if (!d) throw fail('invalid');
    if (id != null && !vault.isId(id)) throw fail('invalid');
    // an entry of a type this version does not know is read-only: saving over it would lose what it holds
    const before = id ? this._entries.find((e) => e.id === id) : null;
    if (before && !vault.isKnownType(before.data.type)) throw fail('read_only');
    await this._ready;
    const entryId = id || vc.newId();
    const s = this._state;
    const queued = s.outbox.find((o) => o.id === entryId);
    const item = s.items.get(entryId);
    const baseRev = queued ? queued.baseRev : item ? item.rev : 0;
    let save;
    try {
      save = this._encryptSave(v, entryId, baseRev, d);
    } catch (err) {
      throw fail(err && err.code === 'too_large' ? 'too_large' : 'invalid');
    }
    if (!save) throw fail(this._state.vaults.some((x) => (x.id === vaultId || (item && x.id === item.vaultId)) && this._checkOf(x) === 'key') ? 'key_check' : 'locked');
    this._setState(vault.queueSave(this._state, save));
    this._rebuild();
    this._emit();
    this.syncSoon();
    return { id: entryId, ...(kept.length ? { kept } : {}) };
  }

  /** Several new entries at once (import): one outbox, sent in batches → number queued. */
  async saveMany(vaultId, list) {
    await this._ensureLoaded();
    this._needKeys();
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    if (!vault.canWrite(v)) throw fail('read_only');
    await this._ready;
    // new ids each: appended in one go (queueSave per entry scans the outbox — quadratic for a big import)
    const saves = [];
    for (const raw of Array.isArray(list) ? list : []) {
      const d = vault.normalizeEntry(raw);
      if (!d) continue;
      let save = null;
      try { save = this._encryptSave(v, vc.newId(), 0, d); } catch { /* too large: left out */ }
      if (save) saves.push(save);
    }
    const n = saves.length;
    this._setState({ ...this._state, outbox: [...this._state.outbox, ...saves] });
    this._rebuild();
    this._emit();
    this.syncSoon();
    return n;
  }

  async _itemCall(method, p) {
    const item = vault.parseItem((await this._req(method, p, method === 'POST' ? { body: {} } : {})).item);
    if (!item) throw fail('invalid_answer');
    const s = this._state;
    const items = new Map(s.items);
    if (item.state === 'purged') items.delete(item.id);
    else items.set(item.id, item);
    this._setState({ ...s, items, outbox: item.state === 'purged' ? s.outbox.filter((o) => o.id !== item.id) : s.outbox });
    this._rebuild();
    this._emit();
    return item;
  }

  /** Into the trash (needs the server). */
  async trash(id) {
    await this._ensureLoaded();
    this._needKeys();
    await this._itemCall('POST', `items/${this._seg(id)}/trash`);
  }

  /** Out of the trash (needs the server). */
  async restore(id) {
    await this._ensureLoaded();
    this._needKeys();
    await this._itemCall('POST', `items/${this._seg(id)}/restore`);
  }

  /** Deleted for good, also from the trash (needs the server). */
  async purge(id) {
    await this._ensureLoaded();
    this._needKeys();
    try {
      await this._itemCall('DELETE', `items/${this._seg(id)}`);
    } catch (err) {
      if (!(err && err.code === 'not_found')) throw err;
      const s = this._state;
      const items = new Map(s.items);
      items.delete(id);
      this._setState({ ...s, items, outbox: s.outbox.filter((o) => o.id !== id) });
      this._rebuild();
      this._emit();
    }
  }

  /** The earlier versions an entry still has (≤ 10), decrypted → [{ rev, updatedAt, updatedBy, device, data }]. */
  async history(id) {
    await this._ensureLoaded();
    this._needKeys();
    const item = this._state.items.get(id);
    const v = item ? this._vault(item.vaultId) : null;
    if (!item || !v) throw fail('not_found');
    const list = vault.parseHistory(await this._req('GET', `items/${this._seg(id)}/history`));
    if (!list) throw fail('invalid_answer');
    const out = [];
    for (const h of list) {
      const data = this._decryptBlob(v, id, h.rev, h.keyRev, h.blob);
      if (data) out.push({ rev: h.rev, updatedAt: h.updatedAt, updatedBy: h.updatedBy, device: h.device, data });
    }
    return out;
  }

  // ── Vaults and members ───────────────────────────────────

  _applyVault(v) {
    const s = this._state;
    const here = s.vaults.find((x) => x.id === v.id);
    if (here && v.keyRev < here.keyRev) {
      // an answer from before a key change that came late (or a backup was put in): the sync says what is there now
      this.syncSoon();
      const y = this._views.find((x) => x.vault.id === v.id);
      return y ? this._vaultView(y) : null;
    }
    const vaults = s.vaults.some((x) => x.id === v.id) ? s.vaults.map((x) => (x.id === v.id ? v : x)) : [...s.vaults, v];
    this._setState({ ...s, vaults });
    this._rebuild();
    this._emit();
    const x = this._views.find((y) => y.vault.id === v.id);
    return x ? this._vaultView(x) : null;
  }

  _dropVault(vaultId) {
    const s = this._state;
    const items = new Map([...s.items].filter(([, it]) => it.vaultId !== vaultId));
    this._setState({ ...s, vaults: s.vaults.filter((v) => v.id !== vaultId), items, outbox: s.outbox.filter((o) => o.vaultId !== vaultId) });
    this._rebuild();
    this._emit();
  }

  _name(name) {
    if (typeof name !== 'string' || !name.trim() || name.trim().length > 200) throw fail('invalid');
    return name.trim();
  }

  /** A new shared vault ("Familie", "Team"); the creator manages it → view. */
  async createVault(name) {
    await this._ensureLoaded();
    const keys = this._needKeys();
    const n = this._name(name);
    await this._ready;
    if (this._trust.hold) throw fail('locked'); // (its key could not be remembered now)
    const id = vc.newId();
    const key = vc.newVaultKey();
    try {
      const body = { id, nameEnc: vc.encryptName(key, id, n), sealedKey: vc.sealKey(key, keys.publicKey) };
      // known before the server answers (a refused one is never seen again)
      trust.add(this._trust, id, 1, key);
      this._saveTrust();
      const v = vault.parseVault((await this._req('POST', 'vaults', { body })).vault);
      if (!v) throw fail('invalid_answer');
      return this._applyVault(v);
    } finally {
      vc.wipe(key);
    }
  }

  /** The vault's key of now, when this app knows it (else the person is asked first: 'key_check'). */
  _knownKey(v) {
    if (v.pending) throw fail('rekeying');
    const w = this._writeKey(v);
    if (!w) throw fail(this._checkOf(v) === 'key' ? 'key_check' : 'locked');
    return w.key;
  }

  async renameVault(vaultId, name) {
    await this._ensureLoaded();
    this._needKeys();
    const n = this._name(name);
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    const key = this._knownKey(v);
    const nv = vault.parseVault((await this._req('PUT', `vaults/${this._seg(vaultId)}`, { body: { nameEnc: vc.encryptName(key, vaultId, n) } })).vault);
    if (!nv) throw fail('invalid_answer');
    return this._applyVault(nv);
  }

  async deleteVault(vaultId) {
    await this._ensureLoaded();
    this._needKeys();
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    if (v.kind === 'personal') throw fail('forbidden');
    const r = await this._req('DELETE', `vaults/${this._seg(vaultId)}`);
    if (!r || r.removed !== vaultId) throw fail('invalid_answer'); // (a page in between is no answer)
    this._dropVault(vaultId);
  }

  /** Everyone one could share with → [{ id, name, hasVault, safetyNumber }] (compare the number with them). */
  async people() {
    await this._ensureLoaded();
    this._needKeys();
    await this._ready;
    const list = vault.parsePeople(await this._req('GET', 'people'));
    if (!list) throw fail('invalid_answer');
    this._people = new Map(list.map((p) => [p.id, p]));
    return list.map((p) => {
      let safetyNumber = null;
      if (p.publicKey) { try { safetyNumber = vc.safetyNumber(p.publicKey); } catch { /* damaged key */ } }
      return { id: p.id, name: p.name, hasVault: !!(p.publicKey && safetyNumber), safetyNumber };
    });
  }

  /** The person whose number was shown and compared (`safetyNumber` of people()); another key now: 'safety'. */
  async _person(userId, safetyNumber) {
    if (!Number.isSafeInteger(userId) || userId <= 0) throw fail('invalid');
    if (!this._people.has(userId)) await this.people();
    const p = this._people.get(userId);
    if (!p) throw fail('not_found');
    if (!p.publicKey) throw fail('no_account');
    if (!safetyNumber || vc.safetyNumber(p.publicKey) !== safetyNumber) throw fail('safety');
    return p;
  }

  /** Adds a person: the vault key sealed to their public key; `safetyNumber`: the one shown and compared → view. */
  async addMember(vaultId, userId, role, safetyNumber) {
    await this._ensureLoaded();
    this._needKeys();
    if (!vault.ROLES.includes(role)) throw fail('invalid');
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    if (v.kind === 'personal') throw fail('forbidden');
    const person = await this._person(userId, safetyNumber);
    const key = this._knownKey(v);
    let sealedKey;
    try { sealedKey = vc.sealKey(key, person.publicKey); } catch { throw fail('invalid'); }
    // the person compared this key's number (people()): a later key change uses this one only
    trust.setPerson(this._trust, vaultId, userId, person.publicKey);
    this._saveTrust();
    const nv = vault.parseVault((await this._req('POST', `vaults/${this._seg(vaultId)}/members`, { body: { userId, role, sealedKey } })).vault);
    if (!nv) throw fail('invalid_answer');
    return this._applyVault(nv);
  }

  async setRole(vaultId, userId, role) {
    await this._ensureLoaded();
    this._needKeys();
    if (!vault.ROLES.includes(role) || !Number.isSafeInteger(userId) || userId <= 0) throw fail('invalid');
    const nv = vault.parseVault((await this._req('PUT', `vaults/${this._seg(vaultId)}/members/${userId}`, { body: { role } })).vault);
    if (!nv) throw fail('invalid_answer');
    return this._applyVault(nv);
  }

  /** Removes someone (or leaves, with one's own id) → view, or null after leaving. A manager's app then changes the key. */
  async removeMember(vaultId, userId) {
    await this._ensureLoaded();
    this._needKeys();
    if (!Number.isSafeInteger(userId) || userId <= 0) throw fail('invalid');
    const r = await this._req('DELETE', `vaults/${this._seg(vaultId)}/members/${userId}`);
    if (!r || typeof r !== 'object' || !Object.prototype.hasOwnProperty.call(r, 'vault')) throw fail('invalid_answer');
    const nv = r.vault ? vault.parseVault(r.vault) : null;
    if (r.vault && !nv) throw fail('invalid_answer');
    let view = null;
    if (!nv || userId === this._myUserId()) this._dropVault(vaultId);
    else view = this._applyVault(nv);
    this.syncSoon();
    return view;
  }

  // ── Key change (README › Schlüsselwechsel) ───────────────

  async _runRekeys() {
    for (const v of this._state.vaults) {
      if (!vault.canManage(v) || v.kind === 'personal' || (!v.needsRekey && !v.pending)) continue;
      try {
        await this._exclusive(() => this._rekey(v.id));
      } catch (err) {
        this.log.warn(`Vault: key change failed (${(err && err.code) || (err && err.message)})`);
      }
    }
  }

  /**
   * Gives a vault a new key: start (sealed to exactly the current members) →
   * every entry encrypted again with it (batches ≤ 48 KB / ≤ 100) → finish.
   * Resumes an interrupted change (the new key is in `pending`).
   */
  async _rekey(vaultId) {
    const keys = this._keys;
    let v = this._vault(vaultId);
    if (!keys || !v) return false;
    // lock() zeroes the keys this run holds (newKey too): after any await, stop unless still the same unlock
    const alive = () => this._keys === keys;
    let newRev;
    let newKey;
    if (v.kind === 'personal') return false;
    const cur = this._open(v.sealedKey);
    if (!cur || !(v.pending ? trust.source : trust.usable)(this._trust, vaultId, v.keyRev, cur)) return false;
    if (v.pending) {
      // going on with a change: only with a key that a holder of the vault's key of now made, or that a person confirmed
      const w = this._writeKey(v);
      if (!w || !(trust.confirmed(this._trust, vaultId, w.keyRev, w.key) || vc.follows(v.pending.sealedKey, w.key, keys.publicKey, cur, vaultId, w.keyRev))) return false;
      newRev = w.keyRev;
      newKey = w.key;
    } else {
      const people = vault.parsePeople(await this._req('GET', 'people'));
      const me = this._myUserId();
      if (!people || me == null || !alive()) return false;
      const pks = new Map(people.map((p) => [p.id, p.publicKey]));
      // the new key goes only to members whose key a person here compared
      const ask = [];
      for (const m of v.members) {
        if (m.userId === me) continue;
        const publicKey = pks.get(m.userId);
        if (!publicKey) return false;
        const known = trust.personOf(this._trust, vaultId, m.userId);
        if (known !== publicKey) ask.push({ userId: m.userId, name: m.name, safetyNumber: vc.safetyNumber(publicKey), changed: !!known, publicKey });
      }
      if (ask.length) {
        const before = JSON.stringify(this._asks.get(vaultId) || null);
        this._asks.set(vaultId, ask);
        // the page reads the vaults again (the question is part of them)
        if (JSON.stringify(ask) !== before) this._rebuild();
        this._emit();
        return false;
      }
      this._asks.delete(vaultId);
      const key = vc.newVaultKey();
      newRev = v.keyRev + 1;
      const sealed = v.members.map((m) => ({ userId: m.userId, sealedKey: vc.sealNext(key, m.userId === me ? keys.publicKey : pks.get(m.userId), cur, vaultId, newRev) }));
      // remembered before it is sent: an interrupted change goes on with it
      trust.attempt(this._trust, vaultId, newRev, key);
      this._saveTrust();
      let nv;
      try {
        nv = vault.parseVault((await this._req('POST', `vaults/${this._seg(vaultId)}/rekey/start`, { body: { keyRev: newRev, keys: sealed } })).vault);
      } catch (err) {
        if (alive() && err && err.status) {
          trust.remove(this._trust, vaultId, newRev, key);
          this._saveTrust();
        }
        vc.wipe(key);
        throw err;
      }
      vc.wipe(key);
      if (!nv) throw fail('invalid_answer');
      if (!alive()) return false;
      this._applyVault(nv);
      v = this._vault(vaultId);
      const w = v && v.pending && v.pending.keyRev === newRev ? this._writeKey(v) : null;
      if (!w) return false;
      newKey = w.key;
    }
    for (let round = 0; round < 10; round++) {
      if (!alive()) return false;
      const left = [...this._state.items.values()].filter((it) => it.vaultId === vaultId && it.state !== 'purged' && it.keyRev !== newRev);
      if (!left.length) break;
      const saves = [];
      for (const it of left) {
        const obj = it.blob ? this._with(v, it.keyRev, (key) => vc.decryptItem(key, it), true) : null;
        if (!obj) continue;
        // the JSON as it is (unknown types and keys too), bound to the next revision
        const blob = vc.encryptItemBytes(newKey, { vaultId, itemId: it.id, rev: it.rev + 1 }, new Uint8Array(Buffer.from(JSON.stringify(obj), 'utf8')));
        saves.push({ id: it.id, vaultId, blob, keyRev: newRev, baseRev: it.rev });
      }
      if (!saves.length) break;
      for (const batch of vault.batches(saves)) {
        const results = vault.parseSaveResults(await this._req('POST', 'items', { body: { items: batch, device: this.deviceName } }));
        if (!results) throw fail('invalid_answer');
        this._applyResults(batch, results, { rekey: true });
        if (!alive()) return false;
      }
      // conflicts brought newer versions: fetch them and go again
      if (!(await this._pull(null, this._state.seq))) return false;
      v = this._vault(vaultId) || v;
    }
    const name = alive() ? this._with(v, v.keyRev, (key) => vc.decryptName(key, vaultId, v.nameEnc)) : null;
    if (name === null) return false;
    const done = vault.parseVault((await this._req('POST', `vaults/${this._seg(vaultId)}/rekey/finish`, { body: { nameEnc: vc.encryptName(newKey, vaultId, name) } })).vault);
    if (!done) throw fail('invalid_answer');
    this._applyVault(done);
    return true;
  }

  // ── Emergency access (README › Notfallzugriff) ───────────

  /** { granted: [Emergency] (I gave), received: [Emergency] (I got) } */
  async emergency() {
    await this._ensureLoaded();
    const r = vault.parseEmergencyList(await this._req('GET', 'emergency'));
    if (!r) throw fail('invalid_answer');
    const w = this._emergencyCheck;
    const asks = (e) => {
      const at = Date.parse(e.createdAt || '');
      return !!w && e.status === 'ready' && at >= w.from && at < w.until && !this._settings.emergencyChecked.includes(e.id);
    };
    return { ...r, granted: r.granted.map((e) => ({ ...e, check: asks(e) })) };
  }

  /** The person answered the question about this trusted person (sealed anew, or not wanted): not asked again on this PC. */
  async emergencyChecked(id) {
    if (typeof id !== 'string' || !vault.EMERGENCY_ID_RE.test(id)) throw fail('invalid');
    if (!this._settings.emergencyChecked.includes(id)) {
      this._settings = { ...this._settings, emergencyChecked: [...this._settings.emergencyChecked, id].slice(-200) };
      const f = this._settingsFile();
      if (f) await atomicWrite(f, JSON.stringify(this._settings));
    }
    return {};
  }

  /** Names a trusted person: the user key sealed to them, released after waitHours (1–720) → Emergency. */
  async emergencyAdd(userId, waitHours, safetyNumber) {
    await this._ensureLoaded();
    const keys = this._needKeys();
    if (!Number.isSafeInteger(waitHours) || waitHours < 1 || waitHours > 720) throw fail('invalid');
    const person = await this._person(userId, safetyNumber);
    let sealedKey;
    try { sealedKey = vc.sealForEmergency(keys, person.publicKey); } catch { throw fail('invalid'); }
    const e = vault.parseEmergency((await this._req('POST', 'emergency', { body: { granteeId: userId, waitHours, sealedKey } })).emergency);
    if (!e) throw fail('invalid_answer');
    return e;
  }

  /** The grantor withdraws it, or the trusted person declines it. */
  async emergencyRemove(id) {
    await this._ensureLoaded();
    if (typeof id !== 'string' || !vault.EMERGENCY_ID_RE.test(id)) throw fail('invalid');
    await this._req('DELETE', `emergency/${id}`);
    this._emergency.delete(id);
  }

  /** request (trusted person), deny / approve (grantor) → Emergency. */
  async emergencyStep(id, step) {
    await this._ensureLoaded();
    if (typeof id !== 'string' || !vault.EMERGENCY_ID_RE.test(id) || !vault.EMERGENCY_STEPS.includes(step)) throw fail('invalid');
    // approving hands out read access to every vault: only while unlocked
    if (step === 'approve') this._needKeys();
    const e = vault.parseEmergency((await this._req('POST', `emergency/${id}/${step}`, { body: {} })).emergency);
    if (!e) throw fail('invalid_answer');
    return e;
  }

  /**
   * What a trusted person sees after the release: the grantor's vaults and
   * entries, read-only → { grantor: { id, name }, vaults: [{ id, kind, name }], entries: [summary] }.
   * The decrypted entries stay in memory (entry / copy / totp with emergencyId) until lock.
   */
  async emergencyOpen(id) {
    await this._ensureLoaded();
    const mine = this._needKeys();
    if (typeof id !== 'string' || !vault.EMERGENCY_ID_RE.test(id)) throw fail('invalid');
    await this._ready;
    const access = vault.parseAccess(await this._req('GET', `emergency/${id}/access`));
    if (!access) throw fail('invalid_answer');
    let grantor;
    try { grantor = vc.openEmergency(access, mine); } catch (err) { throw fail(err && err.code === 'access_damaged' ? 'access_damaged' : 'decrypt'); }
    const keysByVault = new Map();
    try {
      for (const v of access.vaults) {
        const m = new Map();
        try { m.set(v.keyRev, vc.openSealed(v.sealedKey, grantor.publicKey, grantor.secretKey)); } catch { /* skip */ }
        if (v.pending && v.pending.sealedKey) { try { m.set(v.pending.keyRev, vc.openSealed(v.pending.sealedKey, grantor.publicKey, grantor.secretKey)); } catch { /* skip */ } }
        keysByVault.set(v.id, m);
      }
      const vaults = [];
      for (const v of access.vaults) {
        const k = keysByVault.get(v.id).get(v.keyRev);
        if (!k) continue;
        let name = null;
        try { name = vc.decryptName(k, v.id, v.nameEnc); } catch { /* … */ }
        vaults.push({ id: v.id, kind: v.kind, name });
      }
      const entries = [];
      let since = 0;
      for (let guard = 0; guard < 100; guard++) {
        const page = vault.parseItemsPage(await this._req('GET', `emergency/${id}/items`, { params: { since, limit: vault.SYNC_LIMIT } }));
        if (!page) throw fail('invalid_answer');
        for (const it of page.items) {
          const k = keysByVault.has(it.vaultId) ? keysByVault.get(it.vaultId).get(it.keyRev) : null;
          if (!k || !it.blob) continue;
          let data = null;
          try { data = vault.normalizeEntry(vc.decryptItem(k, it), { keepUnknown: true }); } catch { /* unreadable */ }
          if (!data) continue;
          entries.push({ id: it.id, vaultId: it.vaultId, rev: it.rev, trashed: it.state === 'trash', trashedAt: it.trashedAt, updatedAt: it.updatedAt, updatedBy: it.updatedBy, device: it.device, data });
        }
        if (!page.more) break;
        since = page.next;
      }
      entries.sort((a, b) => a.data.title.localeCompare(b.data.title, 'de', { sensitivity: 'base' }));
      if (!this._keys) throw fail('locked');
      this._emergency.set(id, { grantor: { id: access.grantor.id, name: access.grantor.name }, vaults, entries });
      return { grantor: { id: access.grantor.id, name: access.grantor.name }, vaults, entries: entries.map(vault.entrySummary) };
    } finally {
      for (const m of keysByVault.values()) for (const k of m.values()) vc.wipe(k);
      vc.wipe(grantor);
    }
  }

  // ── Import ───────────────────────────────────────────────

  /**
   * An export of another password manager (text of the file) → importPreview(opts). The parsed entries wait in
   * memory for importPreview() / importSave(); duplicates are counted against `vaultId` (or every vault).
   */
  async importParse(text, opts = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const own = vault.encryptedExport(text);
    if (own) {
      // the app's own encrypted export: opened with the password it was made with
      if (!opts.password) throw fail('import_password');
      await this._ready;
      let list;
      try { list = vc.exportOpen(own, opts.password); } catch { throw fail('wrong_password'); }
      const entries = list.map((x) => (x && x.data ? vault.normalizeEntry(x.data) : null)).filter(Boolean);
      if (!entries.length) throw fail('import_unknown');
      this._importDraft = { source: 'Vault', entries, tagsFrom: [], recycledFlags: [] };
      const { password: _password, ...rest } = opts;
      return this.importPreview(rest);
    }
    const r = vault.parseImport(text);
    // 1.8.0 'import_backup_codes': no export, but a file of backup codes — the page opens the backup code import
    if (!r.ok) throw fail(r.code === 'encrypted' ? 'import_encrypted' : r.code === 'backup_codes' ? 'import_backup_codes' : 'import_unknown');
    this._importDraft = {
      source: r.source, entries: r.entries, tagsFrom: r.tagsFrom || [], recycledFlags: r.recycledFlags || [],
    };
    return this.importPreview(opts);
  }

  /**
   * The entries of the parsed import with the choices of the preview (1.7.0): takeRecycled (KeePass's recycle bin,
   * default off), keepTags ("Ordner/Gruppen als Tags übernehmen", default on), extraTag (one more tag for all).
   */
  _importList({ keepTags = true, extraTag = '', takeRecycled = false, takeBackup = true } = {}) {
    const draft = this._importDraft;
    if (!draft) throw fail('no_import');
    const chosen = draft.entries.filter((e, i) => takeRecycled === true || !draft.recycledFlags[i]);
    const tagged = vault.importWithTags(chosen, { keep: keepTags !== false, extra: typeof extraTag === 'string' ? extraTag : '' }).filter(Boolean);
    // 1.8.0 „Backup-Codes übernehmen“ (default on): codes in a note or a custom field of a login become its `backup`
    return vault.importWithBackup(tagged, { take: takeBackup !== false, today: vault.localDay(this.now()) }).filter(Boolean);
  }

  /**
   * The preview of the parsed import (again after a choice changed, without the file again) →
   * { source, counts, duplicates, recycled, tagsFrom, tags: { tags: [{ tag, count }], tagged, untagged },
   *   preview: [{ index, type, title, username, host, hasPassword, hasTotp, duplicate, tags }] } — no secrets.
   * opts: { vaultId?, keepTags?, extraTag?, takeRecycled?, takeBackup? } (see _importList). 1.8.0 backup: how many
   * logins hold backup codes in a note or a custom field („Backup-Codes übernehmen“).
   */
  async importPreview({ vaultId = null, keepTags = true, extraTag = '', takeRecycled = false, takeBackup = true } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const draft = this._importDraft;
    if (!draft) throw fail('no_import');
    const list = this._importList({ keepTags, extraTag, takeRecycled, takeBackup });
    const backup = vault.importBackupCount(this._importList({ keepTags, extraTag, takeRecycled, takeBackup: false }));
    // what the file brings, without the extra tag (the preview's "Ordner/Gruppen werden zu Tags")
    const brought = vault.importTags(this._importList({ keepTags: true, extraTag: '', takeRecycled }));
    const existing = this._entries.filter((e) => !e.trashed && (!vaultId || e.vaultId === vaultId)).map((e) => e.data);
    const flags = vault.duplicateFlags(list, existing);
    return {
      source: draft.source,
      counts: vault.importCounts(list),
      duplicates: flags.filter(Boolean).length,
      recycled: draft.recycledFlags.filter(Boolean).length,
      tagsFrom: draft.tagsFrom.slice(),
      tags: brought,
      backup,
      preview: list.map((e, index) => ({
        index, type: e.type, title: e.title, username: vault.entryUsername(e), host: e.urls.map(vault.urlHost).find(Boolean) || null,
        hasPassword: !!(e.fields.password || e.fields.secret), hasTotp: !!(e.fields.totp), duplicate: flags[index],
        tags: vault.entryTags(e),
      })),
    };
  }

  /**
   * The parsed import into `vaultId` (duplicates left out unless skipDuplicates: false; the preview's choices
   * keepTags, extraTag, takeRecycled) → { saved, skipped }. Duplicates are found without tags and never pass
   * their tags on to the entries already there.
   */
  async importSave(vaultId, { skipDuplicates = true, keepTags = true, extraTag = '', takeRecycled = false, takeBackup = true } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const draft = this._importDraft;
    if (!draft) throw fail('no_import');
    const all = this._importList({ keepTags, extraTag, takeRecycled, takeBackup });
    const existing = this._entries.filter((e) => !e.trashed && e.vaultId === vaultId).map((e) => e.data);
    const list = skipDuplicates ? vault.withoutDuplicates(all, existing).keep : all;
    const saved = await this.saveMany(vaultId, list);
    this._importDraft = null;
    return { saved, skipped: draft.entries.length - saved };
  }

  // ── Tags (plugin 1.7.0) ──────────────────────────────────

  /**
   * "Tags verwalten": every tag of the entries outside the trash → { tags: [{ tag, key, count, vaults: { vaultId: n },
   * canChange }], tagged, untagged } (canChange: it is in a vault one may write).
   */
  async tags() {
    await this._ensureLoaded();
    this._needKeys();
    const live = this._entries.filter((e) => !e.trashed).map(vault.entrySummary);
    const writable = new Set(this._state.vaults.filter(vault.canWrite).map((v) => v.id));
    const tagged = live.filter((e) => e.tags.length).length;
    return {
      tags: vault.tagIndex(live).map((it) => ({ ...it, canChange: Object.keys(it.vaults).some((vid) => writable.has(vid)) })),
      tagged,
      untagged: live.length - tagged,
    };
  }

  /**
   * Renames tag `from` to `to` (onto an existing name: merged) or removes it (`to` null) in every vault one may write,
   * or only in `scope`; entries in the trash change too (a restored entry shows no old name). Read-only vaults and
   * entries of a later format are left out and counted. dryRun: only what it would do (the dialog's text).
   * → { count, byVault: { vaultId: n }, kept: { vaultId: n }, locked, merge, saved, queued, failed }.
   * Each changed entry is a new version on the server (its history keeps the last 10).
   */
  async retag({ from, to = null, scope = null, dryRun = false } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    if (typeof from !== 'string' || (to !== null && typeof to !== 'string')) throw fail('invalid');
    if (scope !== null && !this._vault(scope)) throw fail('not_found');
    const writable = this._state.vaults.filter(vault.canWrite).map((v) => v.id);
    const plan = vault.retagPlan(this._entries, { from, to, writable, scope });
    if (!plan) throw fail('invalid');
    const byVault = {};
    for (const c of plan.changes) byVault[c.vaultId] = (byVault[c.vaultId] || 0) + 1;
    const info = { count: plan.changes.length, byVault, kept: plan.kept, locked: plan.locked, merge: plan.merge };
    if (dryRun || !plan.changes.length) return { ...info, saved: 0, queued: 0, failed: 0 };
    await this._ready;
    const res = await this._exclusive(() => this._retagLocked(plan.changes, from, to));
    if (res.queued) this.syncSoon();
    return { ...info, ...res };
  }

  /**
   * The saves of retag(): sent right away in batches ≤ 48 KB / ≤ 100 entries, each on top of the revision it was
   * changed from. A conflict (changed elsewhere meanwhile) takes the server's version, changes it again and sends it
   * once more; stale_key fetches the vault's new key first. What still fails is counted. An entry with an unsent
   * change and everything after a network failure go to the outbox (offline: sent with the next sync).
   */
  async _retagLocked(changes, from, to) {
    const keys = this._keys;
    let saved = 0;
    let queued = 0;
    let failed = 0;
    const waits = (c) => { const v = this._vault(c.vaultId); return !!v && !this._writeKey(v); };
    const encrypt = (vaultId, id, rev, data) => {
      const v = this._vault(vaultId);
      try { return v && vault.canWrite(v) ? this._encryptSave(v, id, rev, data) : null; } catch { return null; }
    };
    // a change of the entry that is not sent yet, also one made since this began: what it holds stays, only its tag changes
    const waiting = (id) => this._state.outbox.find((o) => o.id === id);
    const inWaiting = (q) => {
      const has = this._plainOf(q);
      if (!has) { failed++; return; }
      const data = vault.retagEntry(has, from, to);
      if (!data) return; // (without the tag now)
      const save = encrypt(q.vaultId, q.id, q.baseRev, data);
      if (save) enqueue(save); else failed++;
    };
    const enqueue = (save) => {
      this._setState(vault.queueSave(this._state, save));
      queued++;
    };
    const later = (save) => { const q = waiting(save.id); if (q) inWaiting(q); else enqueue(save); };
    let todo = changes;
    for (let round = 0; round < 2 && todo.length; round++) {
      if (this._keys !== keys) throw fail('locked');
      const direct = [];
      for (const c of todo) {
        const q = waiting(c.id);
        if (q) { inWaiting(q); continue; }
        const save = encrypt(c.vaultId, c.id, c.rev, c.data);
        if (!save) failed++;
        else if (waits(c)) enqueue(save);
        else direct.push(save);
      }
      const redo = [];
      let stale = false;
      let offline = false;
      for (const batch of vault.batches(direct)) {
        if (offline) {
          batch.forEach(later);
          continue;
        }
        if (this._keys !== keys) throw fail('locked');
        let results;
        try {
          results = vault.parseSaveResults(await this._req('POST', 'items', { body: { items: batch, device: this.deviceName } }));
        } catch (err) {
          if (!(err && err.transient)) throw err;
          offline = true;
          batch.forEach(later);
          continue;
        }
        if (!results) throw fail('invalid_answer');
        const byId = new Map(results.map((r) => [r.id, r]));
        for (const sent of batch) {
          const r = byId.get(sent.id);
          const echoed = !!r && !r.ok && r.code === 'conflict' && !!r.current && r.current.blob === sent.blob;
          if (r && (r.ok || echoed)) saved++;
          else if (r && round === 0 && r.code === 'conflict' && r.current) redo.push(sent.id);
          else if (r && round === 0 && r.code === 'stale_key') {
            stale = true;
            redo.push(sent.id);
          } else failed++;
        }
        // like a key change: a conflict takes the server's version, no copy "(Konflikt)"
        this._applyResults(batch, results, { rekey: true });
      }
      if (!redo.length) break;
      if (stale && !(await this._pull(null, this._state.seq))) throw fail('no_account');
      this._rebuild();
      todo = [];
      for (const id of redo) {
        const e = this._entries.find((x) => x.id === id);
        // gone, or no longer carrying the tag (changed elsewhere): nothing left to do
        const data = e ? vault.retagEntry(e.data, from, to) : null;
        if (data) todo.push({ id, vaultId: e.vaultId, rev: e.rev, data });
      }
    }
    this._rebuild();
    this._emit();
    return { saved, queued, failed };
  }

  // ── Generator, 2FA codes, clipboard ──────────────────────

  /** A new password → { password, strength, bits }. Random bytes (format hex / base64url): bits = 8 × bytes. */
  generate(opts = {}) {
    const o = vault.generatorOptions(opts);
    const password = vault.generatePassword(o);
    if (o.format !== 'chars') {
      const bits = o.bytes * 8;
      return { password, strength: bits >= 100 ? 'very_strong' : 'strong', bits };
    }
    return { password, strength: vault.passwordStrength(password), bits: Math.round(vault.passwordBits(password)) };
  }

  // ── API keys ─────────────────────────────────────────────

  /** The format of a pasted key, recognised here only → { match: { preset, service, kind, environment? } | null }. */
  detectSecret(text) {
    return { match: vault.detectSecret(text) };
  }

  /**
   * Lines of a note that look like API keys („In API-Key umwandeln“) → { found: [{ index, title, service, preset,
   * envName, expires, environment, kind, masked }] } — the values masked; main keeps them.
   */
  async noteSecrets(id) {
    await this._ensureLoaded();
    const e = this._find(id);
    if (e.data.type !== 'note') return { found: [] };
    return {
      found: vault.noteSecrets(e.data.notes).items.map((x, index) => ({
        index, title: x.title, service: x.service, preset: x.preset, envName: x.envName, expires: x.expires,
        environment: x.environment, kind: x.kind, masked: vault.maskSecret(x.secret),
      })),
    };
  }

  /**
   * Turns what noteSecrets() found into API keys. mode 'new': one new entry per pick in the note's vault, and with
   * `remove` the picked lines leave the note (its earlier version stays in the history). mode 'replace': the note
   * itself becomes the API key (one pick), the other lines stay its note. New API keys take the note's tags.
   * picks: [{ index, title?, service? }] → { created, ids }.
   */
  async convertNote(id, { mode = 'new', picks = [], remove = true } = {}) {
    await this._ensureLoaded();
    const e = this._find(id);
    if (e.trashed || e.data.type !== 'note') throw fail('invalid');
    const v = this._vault(e.vaultId);
    if (!v) throw fail('not_found');
    if (!vault.canWrite(v)) throw fail('read_only');
    const found = vault.noteSecrets(e.data.notes).items;
    const seen = new Set();
    const chosen = [];
    for (const p of Array.isArray(picks) ? picks : []) {
      const it = p && Number.isSafeInteger(p.index) ? found[p.index] : null;
      if (!it || seen.has(p.index)) continue;
      seen.add(p.index);
      chosen.push({ it, title: typeof p.title === 'string' ? p.title.trim() : '', service: typeof p.service === 'string' ? p.service.trim() : null });
    }
    if (!chosen.length || (mode === 'replace' && chosen.length !== 1) || !['new', 'replace'].includes(mode)) throw fail('invalid');
    const today = vault.localDay(this.now());
    const fieldsOf = ({ it, service }) => {
      const f = { preset: it.preset, service: service === null ? it.service : service, secret: it.secret, envName: it.envName, expires: it.expires, environment: it.environment, created: today };
      return Object.fromEntries(Object.entries(f).filter(([, x]) => typeof x === 'string' && x !== ''));
    };
    const used = chosen.flatMap((c) => c.it.lines);
    if (mode === 'replace') {
      const c = chosen[0];
      const data = { ...e.data, type: 'apikey', fields: fieldsOf(c), notes: vault.noteWithout(e.data.notes, used) };
      if (!data.notes) delete data.notes;
      await this.save({ id: e.id, vaultId: e.vaultId, data });
      return { created: 0, ids: [e.id] };
    }
    const ids = [];
    // 1.7.0: the new API keys take the note's tags
    const tags = vault.entryTags(e.data);
    for (const c of chosen) {
      const r = await this.save({ vaultId: e.vaultId, data: { v: 1, type: 'apikey', title: c.title || c.it.title || c.it.service || 'API-Key', fields: fieldsOf(c), ...(tags.length ? { tags } : {}) } });
      ids.push(r.id);
    }
    if (remove) {
      const notes = vault.noteWithout(e.data.notes, used);
      const data = { ...e.data };
      if (notes) data.notes = notes; else delete data.notes;
      await this.save({ id: e.id, vaultId: e.vaultId, data });
    }
    return { created: ids.length, ids };
  }

  // ── Backup codes (plugin 1.8.0) ──────────────────────────

  /**
   * The text of a file, a paste or a PDF → the codes in it (utils/vault.js parseBackupCodes) and the entries they may
   * belong to. { text } (a paste, a dropped text file read by the page) or { bytes, fileName } (a file: a PDF is read
   * with utils/vault-pdf.js, a text decoded as UTF-8 / UTF-16 / Windows-1252) → { kind: 'text' | 'pdf', fileName,
   * found: { codes: [{ c, used, sure, n? }], shape, expected, service, serviceFrom, account, single, lines, ignored,
   * error }, target: { best, ranked: [{ id, vaultId, title, username, score, why, backupTotal, backupLeft }] } }.
   * Codes: `too_large` (text > 64 KB, PDF > 5 MB), `encrypted` (a protected PDF), `no_text` (a scan without a text
   * layer), `unreadable`. Nothing is kept: the bytes are dropped after reading, nothing is written to disk.
   */
  async backupParse({ text = null, bytes = null, fileName = '' } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const name = typeof fileName === 'string' ? fileName.slice(0, 260) : '';
    let kind = 'text';
    let body = typeof text === 'string' ? text : null;
    if (body === null) {
      const b = bytes instanceof Uint8Array ? bytes : null;
      if (!b) throw fail('invalid');
      if (Buffer.from(b.subarray(0, 1024)).toString('latin1').includes('%PDF-')) {
        kind = 'pdf';
        const r = await vpdf.textItems(b);
        if (r.error) throw fail(r.error === 'not_pdf' ? 'unreadable' : r.error);
        if (!r.items.length) throw fail('no_text');
        body = vault.pdfText(r.items);
      } else {
        if (b.length > vault.MAX_BACKUP_TEXT * 4) throw fail('too_large');
        body = vault.decodeText(b);
      }
    }
    if (body.length > vault.MAX_BACKUP_TEXT) throw fail('too_large');
    const found = vault.parseBackupCodes(body, { fileName: name });
    this._needKeys();
    return { kind, fileName: name, found, target: this._backupTargets(found) };
  }

  /** The entries the codes may belong to (backupTarget over the writable login / 2FA entries), with what the dialog shows. */
  _backupTargets(found) {
    const live = this._entries.filter((e) => !e.trashed && vault.backupPlace(e.data) && vault.backupEditable(e.data));
    const summaries = live.map(vault.entrySummary);
    const writable = this._state.vaults.filter(vault.canWrite).map((v) => v.id);
    const r = vault.backupTarget(summaries, { service: found.service, account: found.account }, { writable });
    const byId = new Map(summaries.map((e) => [e.id, e]));
    return {
      best: r.best,
      ranked: r.ranked.map((x) => {
        const e = byId.get(x.id);
        return { ...x, vaultId: e.vaultId, title: e.title, username: e.username, backupTotal: e.backupTotal == null ? null : e.backupTotal, backupLeft: e.backupLeft == null ? null : e.backupLeft };
      }),
    };
  }

  /**
   * A file of the backup code import (picked in the dialog or dropped on the page): read into memory (a text up to
   * 64 KB, a PDF up to 5 MB; only .txt, .text, .csv, .md, .pdf or no extension) → backupParse() plus a token for
   * backupTrash() („Originaldatei löschen?“). Never followed: links; a folder, a missing file → `missing`.
   */
  async _backupFile(p) {
    if (typeof p !== 'string' || !path.isAbsolute(p) || p.length > 4096) throw fail('invalid');
    const base = path.basename(p);
    const ext = path.extname(base).slice(1).toLowerCase();
    const pdf = ext === 'pdf';
    if (!pdf && !BACKUP_TEXT_EXT.includes(ext)) throw fail('format');
    // one handle for the check and the read (no gap in which the path could change); a text file: 64 KB of characters
    // may take up to 4 bytes each (UTF-8) — parseBackupCodes checks the text again
    const max = pdf ? vpdf.MAX_BYTES : vault.MAX_BACKUP_TEXT * 4;
    let fh;
    try { fh = await fs.promises.open(p, 'r'); } catch { throw fail('missing'); }
    let st;
    let bytes;
    try {
      st = await fh.stat();
      if (!st.isFile()) throw fail('missing');
      if (!st.size) throw fail('empty');
      if (st.size > max) throw fail('too_large');
      const buf = Buffer.alloc(st.size);
      const { bytesRead } = await fh.read(buf, 0, st.size, 0);
      bytes = new Uint8Array(buf.buffer, buf.byteOffset, bytesRead);
    } finally {
      await fh.close().catch(() => {});
    }
    const r = await this.backupParse({ bytes, fileName: base });
    let token = null;
    if (this.trashItem) {
      token = vc.newId();
      this._backupFiles.set(token, { path: p, size: st.size, mtimeMs: st.mtimeMs });
      while (this._backupFiles.size > BACKUP_TOKENS_MAX) this._backupFiles.delete(this._backupFiles.keys().next().value);
    }
    return { ...r, token };
  }

  /**
   * Files of the backup code import, one result each (the dialog shows them one after the other): paths the preload
   * read from dropped File objects (Electron webUtils) → { files: [{ …backupParse(), token, name }], rejected: [{ name,
   * code }] }. At most 10.
   */
  async backupFiles(paths) {
    await this._ensureLoaded();
    this._needKeys();
    const files = [];
    const rejected = [];
    const all = Array.isArray(paths) ? paths : [];
    for (const p of all.slice(0, BACKUP_FILES_MAX)) {
      const name = typeof p === 'string' ? path.basename(p).slice(0, 260) : '';
      try {
        files.push({ ...(await this._backupFile(p)), name });
      } catch (err) {
        if (err && err.code === 'locked') throw err;
        rejected.push({ name, code: (err && err.code) || 'unreadable' });
      }
    }
    for (const p of all.slice(BACKUP_FILES_MAX, BACKUP_FILES_MAX + 50)) rejected.push({ name: typeof p === 'string' ? path.basename(p).slice(0, 260) : '', code: 'too_many' });
    return { files, rejected };
  }

  /** „Datei wählen …“ of the backup code import (text files and PDFs) → backupFiles(), or `cancelled`. */
  async backupPick() {
    this._needKeys();
    if (!this.dialog || typeof this.dialog.showOpenDialog !== 'function') throw fail('unsupported');
    const win = this.getMainWindow();
    const opts = {
      properties: ['openFile', 'multiSelections'],
      filters: [{ name: t('vault.backupFileFilter'), extensions: ['txt', 'text', 'csv', 'md', 'pdf'] }, { name: t('vault.backupFileAll'), extensions: ['*'] }],
    };
    const r = win ? await this.dialog.showOpenDialog(win, opts) : await this.dialog.showOpenDialog(opts);
    if (!r || r.canceled || !Array.isArray(r.filePaths) || !r.filePaths.length) throw fail('cancelled');
    return this.backupFiles(r.filePaths);
  }

  /**
   * „Originaldatei löschen?“ after the codes were saved: the file of a token from backupFiles() into the recycle bin
   * (shell.trashItem — never deleted for good), only while it is still the file that was read (size, time).
   * Codes: `unsupported` (no recycle bin here), `not_found` (unknown token), `changed` (the file changed or is gone).
   */
  async backupTrash(token) {
    if (!this.trashItem) throw fail('unsupported');
    const f = typeof token === 'string' ? this._backupFiles.get(token) : null;
    if (!f) throw fail('not_found');
    this._backupFiles.delete(token);
    let st;
    try { st = await fs.promises.lstat(f.path); } catch { throw fail('changed'); }
    if (!st.isFile() || st.size !== f.size || st.mtimeMs !== f.mtimeMs) throw fail('changed');
    try {
      await this.trashItem(f.path);
    } catch {
      throw fail('failed');
    }
    return {};
  }

  /** A login / 2FA entry one may change the backup codes of (unlocked, writable vault, not a later format). */
  _backupEntry(id) {
    const e = this._find(id);
    if (e.trashed || !vault.backupPlace(e.data)) throw fail('invalid');
    const v = this._vault(e.vaultId);
    if (!v) throw fail('not_found');
    if (!vault.canWrite(v) || !vault.backupEditable(e.data)) throw fail('read_only');
    return e;
  }

  /**
   * Saves a set of backup codes: { id } replaces the codes of that login / 2FA entry (the old set stays in its
   * history), else { vaultId, title } makes „Neuer Eintrag“ (a login without a password, only with the codes).
   * codes: [{ c, used? }] (used true → today), source: file | pdf | paste | manual | note | import → { id, total }.
   */
  async backupSave({ id = null, vaultId = null, title = '', codes = [], source = 'manual' } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const list = (Array.isArray(codes) ? codes : []).slice(0, vault.MAX_BACKUP_CODES * 2);
    const today = vault.localDay(this.now());
    const src = vault.BACKUP_SOURCES.includes(source) ? source : 'manual';
    let data;
    let target;
    if (id) {
      const e = this._backupEntry(id);
      data = vault.backupApply(e.data, list, { today, source: src });
      target = { id: e.id, vaultId: e.vaultId };
    } else {
      const name = typeof title === 'string' ? title.trim().slice(0, 200) : '';
      if (!name) throw fail('invalid');
      data = vault.backupNewEntry(name, list, { today, source: src });
      target = { id: null, vaultId };
    }
    if (!data || !data.backup) throw fail('empty');
    const r = await this.save({ id: target.id, vaultId: target.vaultId, data });
    return { id: r.id, total: data.backup.codes.length };
  }

  /**
   * Ticks one backup code (used: true → today) or opens it again (false) → { left, total }. The code by its text
   * (compared without blanks / "-", any case). Needs a writable vault (read role and emergency access: `read_only`).
   * Each tick is a new version (history); a conflict of ticks only is merged on its own (see _backupMerged).
   */
  async backupMark(id, code, used) {
    await this._ensureLoaded();
    const e = this._backupEntry(id);
    const data = vault.backupSetUsed(e.data, code, used ? vault.localDay(this.now()) : null);
    if (!data) throw fail('not_found');
    await this.save({ id: e.id, vaultId: e.vaultId, data });
    const info = vault.backupInfo(data);
    return { left: info.left, total: info.total };
  }

  /**
   * Codes an entry keeps in its note or a custom field („In der Notiz stehen 10 Backup-Codes. Übernehmen?“) →
   * { offer: { from: 'note' | 'custom', codes: [{ c, used }], lines | index, name? } | null }.
   */
  async backupOffer(id) {
    await this._ensureLoaded();
    const e = this._find(id);
    if (e.trashed) return { offer: null };
    return { offer: vault.backupOffer(e.data) };
  }

  /** Takes the offer over into the codes (replacing a set); remove: the note lines / the custom field go → { id, total }. */
  async backupTakeOver(id, { remove = true } = {}) {
    await this._ensureLoaded();
    const e = this._backupEntry(id);
    const offer = vault.backupOffer(e.data);
    if (!offer) throw fail('empty');
    const data = vault.backupTakeOver(e.data, offer, { remove: remove !== false, today: vault.localDay(this.now()) });
    if (!data || !data.backup) throw fail('empty');
    await this.save({ id: e.id, vaultId: e.vaultId, data });
    return { id: e.id, total: data.backup.codes.length };
  }

  /** { strength, bits, good (fit as master password), words } */
  // ── Signing keys from files (.jks, .keystore, .p12, .pfx, .key, .pub, .pem, .ppk) ──

  /**
   * Files of the signing key import (picked in the dialog or dropped on the page), added to the check list: each read
   * into memory (at most 20 KB — a bigger one is listed as „Zu groß“ without being read; never a link or a folder),
   * recognised by its content → keysRows(). A file already in the list (same path) is not read again.
   */
  async keysAdd(paths) {
    await this._ensureLoaded();
    this._needKeys();
    const draft = this._keysDraft || { files: [], secrets: new Map() };
    const all = Array.isArray(paths) ? paths : [];
    for (const p of all.slice(0, vkeys.MAX_KEY_FILES)) {
      if (typeof p !== 'string' || !path.isAbsolute(p) || p.length > 4096) continue;
      if (draft.files.some((f) => f.path === p)) continue;
      if (draft.files.length >= vkeys.MAX_KEY_FILES * 2) break;
      draft.files.push({ id: vc.newId(), path: p, ...(await this._keyFile(p)) });
    }
    this._needKeys();
    this._keysDraft = draft;
    return this.keysRows();
  }

  /** One file of the signing key import → readKeyFile() (a missing file, a folder: a row „beschädigt“). */
  async _keyFile(p) {
    const name = path.basename(p).slice(0, 260);
    let fh;
    try { fh = await fs.promises.open(p, 'r'); } catch { return { name, size: 0, kind: 'skip', code: 'missing' }; }
    try {
      const st = await fh.stat();
      if (!st.isFile()) return { name, size: 0, kind: 'skip', code: 'missing' };
      if (st.size > vkeys.MAX_KEY_FILE) return vkeys.readKeyFile({ name, size: st.size });
      const buf = Buffer.alloc(st.size);
      const { bytesRead } = await fh.read(buf, 0, st.size, 0);
      return vkeys.readKeyFile({ name, bytes: buf.subarray(0, bytesRead) });
    } catch {
      return { name, size: 0, kind: 'skip', code: 'missing' };
    } finally {
      await fh.close().catch(() => {});
    }
  }

  /** „Dateien wählen …“ of the signing key import (several; „Schlüssel“ and „Alle Dateien“) → keysAdd(), or `cancelled`. */
  async keysPick() {
    this._needKeys();
    if (!this.dialog || typeof this.dialog.showOpenDialog !== 'function') throw fail('unsupported');
    const win = this.getMainWindow();
    const opts = {
      properties: ['openFile', 'multiSelections'],
      filters: [
        { name: t('vault.keysFileFilter'), extensions: ['jks', 'keystore', 'p12', 'pfx', 'key', 'pub', 'pem', 'ppk'] },
        { name: t('vault.backupFileAll'), extensions: ['*'] },
      ],
    };
    const r = win ? await this.dialog.showOpenDialog(win, opts) : await this.dialog.showOpenDialog(opts);
    if (!r || r.canceled || !Array.isArray(r.filePaths) || !r.filePaths.length) throw fail('cancelled');
    return this.keysAdd(r.filePaths);
  }

  /** The rows of the check list (no secret) → { rows, counts: { files, entries, skipped, waiting } }. */
  async keysRows() {
    await this._ensureLoaded();
    this._needKeys();
    const rows = await this._keyRows();
    const views = rows.map(vkeys.rowView);
    return {
      rows: views,
      counts: {
        files: this._keysDraft ? this._keysDraft.files.length : 0,
        entries: views.filter((r) => vkeys.READY_STATES.includes(r.state) || vkeys.WAIT_STATES.includes(r.state)).length,
        skipped: views.filter((r) => r.state === 'skipped' || r.state === 'duplicate').length,
        waiting: views.filter((r) => vkeys.WAIT_STATES.includes(r.state)).length,
      },
    };
  }

  async _keyRows() {
    const draft = this._keysDraft;
    if (!draft) return [];
    // fingerprints already in the vault (outside the trash): such a key is listed „Duplikat – wird übersprungen“
    const have = vkeys.vaultFingerprints(this._entries.filter((e) => !e.trashed).map((e) => e.data));
    return vkeys.keyRows(draft.files, draft.secrets, have);
  }

  /**
   * What was typed at a row of the check list: { row, password?, keyPassword?, passphrase?, alias? } (null / missing:
   * unchanged, '' clears it) → keysRows(). Checked here; kept only in memory until keysSave() / keysClear() / lock.
   */
  async keysCheck({ row, password, keyPassword, passphrase, alias } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    const draft = this._keysDraft;
    if (!draft) throw fail('no_import');
    if (!draft.files.some((f) => f.id === row)) throw fail('not_found');
    const s = { ...(draft.secrets.get(row) || {}) };
    const put = (k, v) => {
      if (v === undefined || v === null) return;
      if (v === '') delete s[k];
      else s[k] = v;
    };
    put('password', password);
    put('keyPassword', keyPassword);
    put('passphrase', passphrase);
    put('alias', alias);
    draft.secrets.set(row, s);
    return this.keysRows();
  }

  /** „Abbrechen“ / leaving the page: the files and passwords of the check list are forgotten. */
  keysClear() {
    this._keysDraft = null;
    return {};
  }

  /**
   * The ready rows of the check list into `vaultId` (rows in `skip`: „Nicht importieren“) → { saved, skipped }. Rows
   * still waiting for a password are not saved; a duplicate (fingerprint already in the vault) is left out.
   */
  async keysSave(vaultId, { skip = [] } = {}) {
    await this._ensureLoaded();
    this._needKeys();
    if (!this._keysDraft) throw fail('no_import');
    const v = this._vault(vaultId);
    if (!v) throw fail('not_found');
    if (!vault.canWrite(v)) throw fail('read_only');
    const leave = new Set(Array.isArray(skip) ? skip : []);
    const rows = await this._keyRows();
    const list = rows.filter((r) => !leave.has(r.id)).map(vkeys.buildEntry).filter(Boolean);
    const saved = list.length ? await this.saveMany(vaultId, list) : 0;
    this._keysDraft = null;
    return { saved, skipped: rows.length - saved };
  }

  /**
   * „.jks speichern …“ / „Privaten Schlüssel speichern …“ / „.pub speichern …“ of a signing key entry: what: 'file' |
   * 'private' | 'public' → the Save dialog with the original name, then the file (a private one readable only by this
   * Windows user where the file system has modes) → { path }, or `cancelled`. Codes: `empty` (the entry has none).
   */
  async keyExport(id, what, { emergencyId = null } = {}) {
    await this._ensureLoaded();
    if (!this.dialog || typeof this.dialog.showSaveDialog !== 'function') throw fail('unsupported');
    const e = this._find(id, emergencyId);
    const out = vkeys.keyFileExport(e.data, what);
    if (!out || !out.bytes || !out.bytes.length) throw fail('empty');
    const win = this.getMainWindow();
    const ext = out.ext ? out.ext.slice(1) : '';
    const opts = {
      defaultPath: out.name,
      filters: [...(ext ? [{ name: `.${ext}`, extensions: [ext] }] : []), { name: t('vault.backupFileAll'), extensions: ['*'] }],
    };
    const r = win ? await this.dialog.showSaveDialog(win, opts) : await this.dialog.showSaveDialog(opts);
    if (!r || r.canceled || !r.filePath) throw fail('cancelled');
    try {
      await fs.promises.writeFile(r.filePath, out.bytes, out.secret ? { mode: 0o600 } : {});
    } catch {
      throw fail('failed');
    } finally {
      if (out.secret) out.bytes.fill(0);
    }
    return { path: r.filePath };
  }

  /**
   * Every entry readable here (the trash left out) as an encrypted file, saved where the person picks → { path, count }.
   * `password`: this account's master password (checked); it opens the file again (importParse()).
   */
  async exportEncrypted(password) {
    await this._ensureLoaded();
    this._needKeys();
    if (typeof password !== 'string' || !password) throw fail('invalid');
    if (!this.dialog || typeof this.dialog.showSaveDialog !== 'function') throw fail('unsupported');
    await this._ready;
    try {
      this._anyRecord(this._state.account, (a) => vc.wipe(vc.unlock(a, password)), { older: true });
    } catch (err) {
      throw fail(this._passwordCode(err, password));
    }
    const names = new Map(this._views.map((x) => [x.vault.id, x.name || '']));
    const entries = this._entries.filter((e) => !e.trashed).map((e) => ({ vaultName: names.get(e.vaultId) || '', data: e.data }));
    if (!entries.length) throw fail('empty');
    const text = vc.exportSeal(entries, password, this.kdfOpts);
    const win = this.getMainWindow();
    const opts = { defaultPath: `Vault-${new Date(this.now()).toISOString().slice(0, 10)}.gcvault`, filters: [{ name: '.gcvault', extensions: ['gcvault'] }, { name: t('vault.backupFileAll'), extensions: ['*'] }] };
    const r = win ? await this.dialog.showSaveDialog(win, opts) : await this.dialog.showSaveDialog(opts);
    if (!r || r.canceled || !r.filePath) throw fail('cancelled');
    try { await fs.promises.writeFile(r.filePath, text, { mode: 0o600 }); } catch { throw fail('failed'); }
    return { path: r.filePath, count: entries.length };
  }

  strength(password) {
    return {
      strength: vault.passwordStrength(password),
      bits: Math.round(vault.passwordBits(password)),
      good: vault.goodMasterPassword(password),
      words: vault.wordCount(password),
    };
  }

  /** The current 2FA code of an entry ({ id, emergencyId? }) or of an otpauth URI / secret ({ uri }) → { code, secondsLeft, period, digits }. */
  async totp({ id = null, emergencyId = null, uri = null } = {}) {
    let text = typeof uri === 'string' ? uri : '';
    if (id) {
      await this._ensureLoaded();
      text = this._find(id, emergencyId).data.fields.totp || '';
    }
    const p = vault.parseTotp(text);
    if (!p) throw fail(text ? 'invalid' : 'empty');
    return vault.totpCode(p, this.now());
  }

  /**
   * Wi-Fi networks nearby, for a Wi-Fi entry ("WLAN in der Nähe suchen"; Windows Native Wifi API,
   * services/wifi-scan.js) → { networks: [{ ssid, security, signal, connected }] }. Only while unlocked.
   * Codes: `no_adapter`, `service_off`, `radio_off`, `location_denied` (Windows' location access is off),
   * `failed`.
   */
  async wifiScan() {
    this._needKeys();
    const scan = this._wifiScan || require('./wifi-scan').scanWifi;
    try {
      return { networks: await scan({ log: this.log }) };
    } catch (err) {
      const code = err && WIFI_CODES.includes(err.code) ? err.code : 'failed';
      this.log.info(`Vault: Wi-Fi scan: ${code}${err && err.win32 != null ? ` (Windows error ${err.win32})` : ''}`);
      throw fail(code);
    }
  }

  // ── Wi-Fi shares (plugin 1.4.0, README "WLAN-Freigaben") ─

  /** A Wi-Fi entry of the person's own vaults (not an emergency view) and its Wi-Fi, or invalid / not_found. */
  _wifiEntry(id) {
    const e = this._find(id);
    const w = e.data && e.data.type === 'wifi' ? vault.wifiOf(e.data) : null;
    if (!w) throw fail('invalid');
    return { e, w };
  }

  /**
   * The running shares of a Wi-Fi entry → { shares: [{ id, target, expiresAt, createdBy, canEnd, current }],
   * targets: { wall, portal } }. Never the password: the renderer only needs where, how long, who and whether
   * the share still shows what the entry holds (`current: false` → "Aktualisieren").
   */
  async wifiShares(id) {
    await this._ensureLoaded();
    const { e } = this._wifiEntry(id);
    const r = vault.parseShares(await this._req('GET', 'wifi-shares', { params: { item: id } }));
    if (!r) throw fail('invalid_answer');
    return {
      shares: r.shares.filter((x) => x.itemId === id).map((x) => ({
        id: x.id, target: x.target, expiresAt: x.expiresAt, createdBy: x.createdBy, canEnd: x.canEnd, current: vault.wifiSame(e.data, x),
      })),
      targets: r.targets,
    };
  }

  /**
   * Show a Wi-Fi entry on the wall tablet or the portal's start page: this device decrypts the entry and sends a copy
   * of network name, security, password and hidden (nothing else) → { share: { id, target, expiresAt } }.
   * duration: '5m' | '1h' | '24h' | 'forever', or 'keep' (renew the copy of a running share, same end).
   * Codes of the plugin: `forbidden` (read role), `conflict` (in the trash), `no_wall`, `unavailable`, `limit`,
   * `rate_limited`.
   */
  async wifiShare(id, target, duration) {
    await this._ensureLoaded();
    if (!vault.SHARE_TARGETS.includes(target) || !(vault.SHARE_DURATIONS.includes(duration) || duration === 'keep')) throw fail('invalid');
    const { e, w } = this._wifiEntry(id);
    if (e.trashed) throw fail('conflict');
    if (this._state.outbox.some((o) => o.id === id)) await this.sync(); // (saved a moment ago: the server has to know it)
    const r = await this._req('POST', 'wifi-shares', { body: { itemId: id, target, duration, ssid: w.ssid, security: w.security, password: w.password, hidden: w.hidden } });
    const share = vault.parseShare(r && r.share);
    if (!share) throw fail('invalid_answer');
    return { share: { id: share.id, target: share.target, expiresAt: share.expiresAt } };
  }

  /**
   * The Wi-Fi QR code of an entry as a picture for the page → { image: 'data:image/svg+xml;base64,…', ssid, hidden }.
   * Built here from the decrypted entry: the page never gets the code's text (it holds the password). Also for an
   * opened emergency access (emergencyId).
   */
  async wifiQr(id, { emergencyId = null } = {}) {
    await this._ensureLoaded();
    const e = this._find(id, emergencyId);
    const w = e.data && e.data.type === 'wifi' ? vault.wifiOf(e.data) : null;
    if (!w) throw fail('invalid');
    const image = require('../utils/qr-image').qrDataUrl(vault.wifiText(w));
    if (!image) throw fail('too_large');
    return { image, ssid: w.ssid, hidden: w.hidden };
  }

  /** End a share now (write role in its vault). */
  async wifiShareEnd(shareId) {
    await this._ensureLoaded();
    this._needKeys();
    if (typeof shareId !== 'string' || !vault.EMERGENCY_ID_RE.test(shareId)) throw fail('invalid');
    await this._req('DELETE', `wifi-shares/${shareId}`);
  }

  /**
   * 2FA keys from a QR code for the entry editor ("QR-Code scannen", services/totp-qr.js):
   * { source: 'screen' | 'clipboard' | 'file', getWindow? } → { uris: ['otpauth://totp/…'] } (at least one;
   * otpauth-migration exports become one URI per TOTP account). Only while unlocked; one scan at a time
   * (a second call waits for the first). The URIs are never logged.
   * Codes: `none_found`, `hotp`, `invalid_code`, `no_image`, `unsupported`, `cancelled`, `failed`.
   */
  async totpQr({ source, getWindow = null } = {}) {
    this._needKeys();
    if (!QR_SOURCES.includes(source)) throw fail('invalid');
    const scan = this._totpQr || require('./totp-qr').scanTotpQr;
    const prev = this._qrRun || Promise.resolve();
    const run = prev.catch(() => {}).then(async () => {
      this._needKeys();
      try {
        const uris = await scan({ source, getWindow, log: this.log });
        this._needKeys();   // locked meanwhile (auto-lock): the keys found stay here
        if (!Array.isArray(uris) || !uris.length) throw Object.assign(new Error('none_found'), { code: 'none_found' });
        this.log.info(`Vault: QR scan (${source}): ${uris.length} 2FA code(s)`);
        return { uris: uris.slice() };
      } catch (err) {
        if (err && err.code === 'locked') throw err;
        const code = err && QR_CODES.includes(err.code) ? err.code : 'failed';
        this.log.info(`Vault: QR scan (${source}): ${code}${code === 'failed' && err && err.name ? ` (${err.name})` : ''}`);
        throw fail(code);
      }
    });
    this._qrRun = run;
    try {
      return await run;
    } finally {
      if (this._qrRun === run) this._qrRun = null;
    }
  }

  /**
   * Copies a value to the clipboard and clears it after 30 s when it is still
   * there: { id, field, emergencyId? } (field: username, password, totp, notes,
   * url, custom:<n>, any key of fields) or { text } (e.g. a generated password).
   */
  async copy({ id = null, field = null, emergencyId = null, text = null } = {}) {
    if (!this.clipboard || typeof this.clipboard.writeText !== 'function') throw fail('unsupported');
    let value = typeof text === 'string' ? text : '';
    if (id) {
      await this._ensureLoaded();
      value = vault.entryValue(this._find(id, emergencyId).data, field, this.now());
    }
    if (!value) throw fail('empty');
    await this.clipboard.writeText(value);   // Electron ≥ 44: a Promise
    if (this._copied) clearTimeout(this._copied.timer);
    const timer = setTimeout(() => {
      if (this._copied && this._copied.timer === timer) this._clearClipboard();
    }, this.timing.clipboardMs);
    if (timer.unref) timer.unref();
    this._copied = { timer, value };
    return { clearsInMs: this.timing.clipboardMs };
  }

  /**
   * Clears the clipboard when it still holds what copy() put there. readText() is asynchronous since
   * Electron 44 (a Promise), synchronous before: a synchronous one clears at once. → Promise (tests).
   */
  _clearClipboard() {
    const copied = this._copied;
    if (!copied) return Promise.resolve();
    clearTimeout(copied.timer);
    this._copied = null;
    const cb = this.clipboard;
    const clear = (current) => {
      if (current !== copied.value) return;
      if (typeof cb.clear === 'function') cb.clear();
      else cb.writeText('');
    };
    try {
      const current = typeof cb.readText === 'function' ? cb.readText() : copied.value;
      if (current && typeof current.then === 'function') return Promise.resolve(current).then(clear).catch(() => { /* clipboard busy */ });
      clear(current);
    } catch { /* clipboard busy */ }
    return Promise.resolve();
  }

  // ── Push ─────────────────────────────────────────────────

  _onPush(entry) {
    const ctx = vault.pushContext(entry);
    if (!ctx) return;
    // a vault shared just now, an emergency request: fetch
    if (this._state.account) this.syncSoon();
    this.emit('push', { ...ctx, notificationId: entry && Number.isSafeInteger(entry.id) ? entry.id : null });
  }

  /** Context for a click on a Vault toast while the page exists, else null (the inbox opens). */
  clickContext(entry) {
    if (!this.available()) return null;
    return vault.pushContext(entry);
  }
}

/**
 * opts.protect from Electron's safeStorage (Windows: DPAPI, bound to the
 * Windows user): VaultService.safeStorageProtect(require('electron').safeStorage).
 */
VaultService.safeStorageProtect = function safeStorageProtect(safeStorage) {
  return {
    available: () => !!(safeStorage && safeStorage.isEncryptionAvailable()),
    encrypt: (buf) => safeStorage.encryptString(Buffer.from(buf).toString('base64')),
    decrypt: (buf) => Buffer.from(safeStorage.decryptString(Buffer.from(buf)), 'base64'),
  };
};

VaultService.DEFAULT_TIMING = DEFAULT_TIMING;

module.exports = VaultService;
