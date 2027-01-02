'use strict';

/**
 * GateControl – Drive vault folders (Core, Drive 1.9 feature `vault`)
 *
 * The keys and the flows of the end-to-end encrypted folders of Drive (plugin README "Tresor-Ordner"; the format is
 * utils/drive-vault.js). Used by DriveService (services/drive.js), which lists, uploads, opens and renames with it.
 *
 * - The device key: X25519, made once per server on first use; the private key lies in the store only as Electron
 *   safeStorage (Windows: DPAPI, bound to the Windows user) — never plain. Without safeStorage (`protect`) this PC
 *   cannot use vaults ('vault_unsupported'). Device id and safety number come from the public key.
 * - The vault keys (TK per key version) are unwrapped with the device key and kept in memory only (per server; gone
 *   at a server change and when the app ends). Names are decrypted with them (a cache node id → name for the
 *   breadcrumbs).
 * - Flows: make (TK, vault id, the recovery key — shown once), open (GET keys of this device: approved → the keys;
 *   pending: waits for an approval; none: may ask), ask for access (POST devices → the safety number to compare),
 *   approve / decline a request of another device (its safety number shown before), open with the recovery key
 *   (the device approves itself with the key's proof), a new vault key (`needsRotation`; with a new recovery key when
 *   Drive says `recovery_required`), stale keys (409 stale_key: the keys are fetched again, the caller retries once).
 *
 * - Drive 1.11 "Tresor-Sperre" (services/drive-vault-lock.js): the device key unwraps the vault keys only while
 *   `isUnlocked()` (after Windows Hello); before that an approved vault is 'locked'. forget() wipes the keys and the
 *   decrypted names (the device key stays under DPAPI). A vault made here or opened with its recovery key keeps the
 *   keys it got that way until the next lock.
 *
 * - Drive 1.35 "Tresor löschen": this PC's device state for a vault (deviceState), the device's proof of a server
 *   challenge (deleteProof; only while unlocked), the recovery key's proof (recoveryProof); drop() forgets a vault that
 *   is gone (after the delete and on the live event `vault` 'deleted').
 *
 * - Known keys: this PC remembers (DPAPI, prints only) the vault keys it knows, the devices it approved and the recovery
 *   key it saw. Everything is readable with whatever key opens it; new names and files take the current key only when it
 *   was made here, was there when the vault came to this PC, was handed on by a holder of the key before
 *   (utils/drive-vault.js follows) or a person confirmed it (keyCheck / confirmKey) — else 'vault_key_check'. A new key
 *   goes only to devices approved here or confirmed in rotate() — else 'vault_devices_check' with what to confirm.
 *
 * Errors: DriveError (MessengerApi) with code 'vault_unsupported' · 'vault_locked' (no key here) · 'recovery_key'
 * (wrong recovery key) · 'safety' (the safety number did not match) · the plugin's codes.
 */

const crypto = require('crypto');
const os = require('os');
const MessengerApi = require('./messenger-api');
const drive = require('../utils/drive');
const V = require('../utils/drive-vault');
const { sure } = require('../utils/steady-store');

const { MessengerError: DriveError } = MessengerApi;

const STORE_KEY = 'driveVault';
const RETRY_OPEN_MS = 30 * 1000;
const KEYS_SURE_MS = 30 * 1000; // sure(): the keys asked for this long ago are asked for again before a write
const NAMES_MAX = 20000;

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

const isStale = (err) => !!err && err.status === 409 && !!err.body && err.body.reason === 'stale_key';

class DriveVault {
  /**
   * @param {object} opts
   * @param {object} opts.api - DriveApi
   * @param {object} [opts.store] - electron-store (the protected device key per server)
   * @param {object} [opts.protect] - { available(), encrypt(buf) → Buffer, decrypt(Buffer) → buf } (safeStorage)
   * @param {() => string} opts.scope - the server (origin + token): keys and caches per server
   * @param {() => string} [opts.deviceName] - the name other devices see ("Desktop-PC")
   * @param {object} [opts.log]
   * @param {() => number} [opts.now]
   * @param {() => boolean} [opts.isUnlocked] - Drive 1.11: may the device key unwrap vault keys now (Windows Hello)?
   * @param {object} [opts.crypto] - the format (utils/drive-vault.js; Notizen & Aufgaben: withPrefix('gcnotes-v1'))
   * @param {string} [opts.storeKey] - the store key of the device keys ('driveVault')
   * @param {string} [opts.label] - name in log lines ('Drive vault')
   */
  constructor({ api, store = null, protect = null, scope, deviceName = null, log = null, now = Date.now, isUnlocked = null, crypto: format = null, storeKey = STORE_KEY, label = 'Drive vault' } = {}) {
    this.api = api;
    this.V = format || V;
    this.storeKey = storeKey;
    this.label = label;
    this.store = store;
    this.protect = protect;
    this.scope = typeof scope === 'function' ? scope : () => '';
    this.deviceName = typeof deviceName === 'function' ? deviceName : () => os.hostname().slice(0, 80) || 'PC';
    this.log = log || noopLog();
    this.now = now;
    this.isUnlocked = typeof isUnlocked === 'function' ? isUnlocked : () => true;
    this._scope = null;
    this._device = null;      // { id, publicRaw, publicKey, safetyNumber } of this server
    this._keys = new Map();   // vaultId → Map keyVersion → TK
    this._current = new Map(); // vaultId → the vault's current key version (last seen)
    this._states = new Map();  // vaultId → { state, at }
    this._names = new Map();   // node id → { name, vaultId } (decrypted)
    this._opening = new Map();
    this._asked = new Map();   // vaultId → when its keys were asked for last (sure())
    this._wraps = new Map();   // `${vaultId} ${keyVersion}` → the wrap its key in memory came from
    this._known = null;        // this server's known keys (_knownOf)
    this._locks = 0;           // +1 on every forget() / clear(): a flow of an earlier unlock stops
  }

  // ── scope, device ─────────────────────────────────────────

  /** How often the vaults were locked: create() compares with the count of when the person asked. */
  get locks() { this._ensureScope(); return this._locks; }

  /** Drive 1.11: the vaults lock — every vault key wiped, the decrypted names forgotten (the device stays). */
  forget() {
    this._locks++;
    for (const m of this._keys.values()) for (const k of m.values()) this.V.wipe(k);
    this._keys.clear();
    this._states.clear();
    this._asked.clear();
    this._names.clear();
    this._opening.clear();
  }

  /** Forget every key and name (a server change, the app ends). */
  clear() {
    this._locks++;
    for (const m of this._keys.values()) for (const k of m.values()) this.V.wipe(k);
    this._keys.clear();
    this._current.clear();
    this._states.clear();
    this._asked.clear();
    this._names.clear();
    this._opening.clear();
    this._wraps.clear();
    this._known = null;
    this._device = null;
  }

  _ensureScope() {
    const s = this.scope();
    if (s !== this._scope) {
      this.clear();
      this._scope = s;
    }
  }

  /** Whether it is still the login of `scope`: an answer that comes later teaches nothing to another one. */
  _still(scope) {
    this._ensureScope();
    return this._scope === scope;
  }

  _scopeKey() {
    return crypto.createHash('sha256').update(this.scope() || '').digest('hex').slice(0, 16);
  }

  /** Can this PC keep a device key (safeStorage / DPAPI)? */
  supported() {
    try { return !!(this.protect && this.protect.available()); } catch { return false; }
  }

  _need() {
    if (!this.supported()) throw new DriveError('no protected key storage', { code: 'vault_unsupported' });
  }

  _record() {
    let v = null;
    try { v = this.store && this.store.get(this.storeKey); } catch { v = null; }
    const r = v && typeof v === 'object' && v.devices && typeof v.devices === 'object' ? v.devices[this._scopeKey()] : null;
    return r && typeof r.pub === 'string' && typeof r.enc === 'string' ? r : null;
  }

  /** This PC's device of this server, made on first use → { id, publicKey, safetyNumber, name } (create: false → null when none). */
  async device({ create = true } = {}) {
    this._ensureScope();
    this._need();
    if (this._device) return this._public();
    const r = this._record();
    if (r) {
      let pub;
      try { pub = this.V.unb64u(r.pub, 32, 'public key'); } catch { pub = null; }
      if (pub) {
        this._device = { publicRaw: pub, publicKey: r.pub, id: this.V.deviceId(pub), safetyNumber: this.V.safetyNumber(pub) };
        return this._public();
      }
    }
    if (!create) return null;
    const kp = this.V.generateKeyPair();
    let enc;
    try {
      enc = Buffer.from(this.protect.encrypt(kp.privateRaw)).toString('base64');
    } finally {
      this.V.wipe(kp.privateRaw);
    }
    const pub = this.V.b64u(kp.publicRaw);
    try {
      const all = (this.store && this.store.get(this.storeKey)) || {};
      const devices = all && typeof all.devices === 'object' && all.devices ? { ...all.devices } : {};
      devices[this._scopeKey()] = { pub, enc, at: this.now() };
      sure(this.store).set(this.storeKey, { v: 1, devices });
    } catch (err) {
      throw new DriveError(`device key not stored: ${err.message}`, { code: 'vault_unsupported' });
    }
    this._device = { publicRaw: kp.publicRaw, publicKey: pub, id: this.V.deviceId(kp.publicRaw), safetyNumber: this.V.safetyNumber(kp.publicRaw) };
    this.log.info(`${this.label}: device key made (DPAPI)`);
    return this._public();
  }

  _public() {
    const d = this._device;
    return { id: d.id, publicKey: d.publicKey, safetyNumber: d.safetyNumber, name: this.deviceName() };
  }

  /** The device's private key for one operation (wiped by the caller). */
  _private() {
    const r = this._record();
    if (!r || !this._device || r.pub !== this._device.publicKey) throw new DriveError('no device key', { code: 'vault_locked' });
    let raw;
    try { raw = Buffer.from(this.protect.decrypt(Buffer.from(r.enc, 'base64'))); } catch { raw = null; }
    if (!raw || raw.length !== 32 || !this.V.publicFromPrivate(raw).equals(this._device.publicRaw)) {
      if (raw) this.V.wipe(raw);
      throw new DriveError('device key unreadable', { code: 'vault_unsupported' });
    }
    return raw;
  }

  // ── known keys ────────────────────────────────────────────

  get _knownKey() { return `${this.storeKey}Known`; }

  /** What this PC knows of the vaults of this server: { [vaultId]: { keys: { [version]: [print] }, devices: [id], recovery: [public key], denied: [code] } } */
  _loadKnown() {
    this._ensureScope(); // (the list of this login, never the one before's)
    if (this._known) return this._known;
    let o = null;
    try {
      const all = this.store && this.store.get(this._knownKey);
      const text = all && all.servers && all.servers[this._scopeKey()];
      if (typeof text === 'string') o = JSON.parse(Buffer.from(this.protect.decrypt(Buffer.from(text, 'base64'))).toString('utf8'));
    } catch {
      this.log.warn(`${this.label}: known keys unreadable, made again`);
    }
    this._known = new Map(o && typeof o === 'object' ? Object.entries(o) : []);
    // a version before this one started the list anew (a person confirmed a key there) and left `top` as it was: it says nothing any more
    for (const k of this._known.values()) if (k && k.top && !((k.keys || {})[k.top.v] || []).includes(k.top.p)) delete k.top;
    return this._known;
  }

  _saveKnown() {
    try {
      const all = (this.store && this.store.get(this._knownKey)) || {};
      const servers = all && typeof all.servers === 'object' && all.servers ? { ...all.servers } : {};
      servers[this._scopeKey()] = Buffer.from(this.protect.encrypt(Buffer.from(JSON.stringify(Object.fromEntries(this._loadKnown())), 'utf8'))).toString('base64');
      this.store.set(this._knownKey, { v: 1, servers });
    } catch (err) {
      this.log.warn(`${this.label}: known keys not stored (${err.message})`);
    }
  }

  _knownOf(vaultId) {
    const all = this._loadKnown();
    if (!all.has(vaultId)) all.set(vaultId, { keys: {}, devices: [], recovery: [] });
    return all.get(vaultId);
  }

  _isKnown(vaultId, keyVersion, tk) {
    const k = this._loadKnown().get(vaultId);
    return !!k && (k.keys[keyVersion] || []).includes(this.V.keyPrint(tk));
  }

  /**
   * May this key be written with? It is the vault's key of now as this app knows it (`top`: the last one the server named that a
   * holder of the one before made, or a person confirmed) — an earlier one the server names again is asked about.
   */
  _isNow(vaultId, keyVersion, tk) {
    const k = this._loadKnown().get(vaultId);
    if (!k || !k.top) return this._isKnown(vaultId, keyVersion, tk);
    return k.top.v === keyVersion && k.top.p === this.V.keyPrint(tk);
  }

  /** Remembers a key (and, with them, a device or the recovery key's public key); `now`: it is the vault's key from here on. */
  _learn(vaultId, { keyVersion = null, tk = null, deviceId = null, recoveryPub = null, now = false }) {
    const k = this._knownOf(vaultId);
    const put = (list, x) => { if (list.includes(x)) return list; return [...list, x].slice(-200); };
    if (tk) k.keys[keyVersion] = put(k.keys[keyVersion] || [], this.V.keyPrint(tk));
    if (tk && now) k.top = { v: keyVersion, p: this.V.keyPrint(tk) };
    if (deviceId) k.devices = put(k.devices, deviceId);
    if (recoveryPub) k.recovery = put(k.recovery, recoveryPub);
    this._saveKnown();
  }

  /** After a vault's keys were opened: the first time all of them are remembered, later those that follow the vault's key of now, one by one. */
  _judge(vaultId, list) {
    const m = this._keys.get(vaultId);
    if (!m || !m.size) return;
    const k = this._loadKnown().get(vaultId);
    const want = this._current.get(vaultId) || Math.max(...m.keys());
    if (!k || !Object.keys(k.keys).length) {
      for (const [kv, tk] of m) this._learn(vaultId, { keyVersion: kv, tk, now: kv === want });
      return;
    }
    if (k.top) {
      for (const w of [...list].sort((a, b) => a.keyVersion - b.keyVersion)) {
        const tk = m.get(w.keyVersion);
        const before = m.get(w.keyVersion - 1);
        if (!tk || !before || w.keyVersion > want || !this._isNow(vaultId, w.keyVersion - 1, before)) continue;
        if (this.V.follows(w.wrap, tk, this._device.publicRaw, before, vaultId, w.keyVersion)) this._learn(vaultId, { keyVersion: w.keyVersion, tk, now: true });
      }
      return;
    }
    // a record of a version before this one: as it was, and the key of now is noted once
    for (const w of [...list].sort((a, b) => a.keyVersion - b.keyVersion)) {
      const tk = m.get(w.keyVersion);
      const before = m.get(w.keyVersion - 1);
      if (!tk || !before || this._isKnown(vaultId, w.keyVersion, tk) || !this._isKnown(vaultId, w.keyVersion - 1, before)) continue;
      if (this.V.follows(w.wrap, tk, this._device.publicRaw, before, vaultId, w.keyVersion)) this._learn(vaultId, { keyVersion: w.keyVersion, tk });
    }
    if (m.get(want) && this._isKnown(vaultId, want, m.get(want))) this._learn(vaultId, { keyVersion: want, tk: m.get(want), now: true });
  }

  /** null, or 'key': the current key is open here but not known — nothing new is encrypted until a person confirms it. */
  checkOf(vaultId) {
    const m = this.keysOf(vaultId);
    if (!m) return null;
    const want = this._current.get(vaultId) || Math.max(...m.keys());
    const tk = m.get(want);
    return tk && !this._isNow(vaultId, want, tk) ? 'key' : null;
  }

  /** What is asked about the key → { check: null | 'key', kind? ('new' | 'earlier': the vault had a later one, a backup was put in), keyVersion, code, denied } (denied: a person said that nobody made it). */
  keyCheck(vaultId) {
    const m = this.keys(vaultId);
    const check = this.checkOf(vaultId);
    const keyVersion = this._current.get(vaultId) || Math.max(...m.keys());
    const code = check ? this.V.keyPrint(m.get(keyVersion)).slice(0, 16) : null;
    const kind = check ? { kind: this._isKnown(vaultId, keyVersion, m.get(keyVersion)) ? 'earlier' : 'new' } : {};
    return { check, ...kind, keyVersion, code, denied: !!code && (this._knownOf(vaultId).denied || []).includes(code) };
  }

  /** For a vault's view: { denied, checkKind? }. */
  _question(vaultId) {
    if (!this.isOpen(vaultId)) return { denied: false };
    const q = this.keyCheck(vaultId);
    return { denied: q.denied, ...(q.kind ? { checkKind: q.kind } : {}) };
  }

  /** A person confirmed the key keyCheck() showed (`code`), or said that nobody made it (`deny`) → like keyCheck(). */
  confirmKey(vaultId, code, { deny = false } = {}) {
    const q = this.keyCheck(vaultId);
    if (q.check) {
      if (code !== q.code) throw new DriveError('not the key that was shown', { code: 'safety' });
      const k = this._knownOf(vaultId);
      k.denied = (k.denied || []).filter((c) => c !== code);
      if (deny) {
        k.denied = [...k.denied, code].slice(-50);
        this._saveKnown();
        return this.keyCheck(vaultId);
      }
      if (q.kind !== 'earlier') k.keys = {};
      this._learn(vaultId, { keyVersion: q.keyVersion, tk: this.keys(vaultId).get(q.keyVersion), now: true });
    }
    return this.keyCheck(vaultId);
  }

  // ── keys ──────────────────────────────────────────────────

  /** The keys of a vault in memory (Map keyVersion → TK) or null. */
  keysOf(vaultId) {
    this._ensureScope();
    const m = this._keys.get(vaultId);
    return m && m.size ? m : null;
  }

  isOpen(vaultId) {
    return !!this.keysOf(vaultId);
  }

  /** Any vault key in memory (Drive 1.11: the lock's timers wipe them)? */
  hasKeys() {
    for (const m of this._keys.values()) if (m.size) return true;
    return false;
  }

  /** 'open' | 'locked' (approved, Windows Hello first) | 'pending' | 'none' | 'revoked' | 'unsupported' | null (not asked yet) */
  stateOf(vaultId) {
    if (this.isOpen(vaultId)) return 'open';
    if (!this.supported()) return 'unsupported';
    const s = this._states.get(vaultId);
    return s ? s.state : null;
  }

  _addKeys(vaultId, list, privRaw, pubRaw) {
    const m = this._keys.get(vaultId) || new Map();
    for (const w of list) {
      const at = `${vaultId} ${w.keyVersion}`;
      if (m.has(w.keyVersion) && (!this._wraps.has(at) || this._wraps.get(at) === w.wrap)) continue;
      try {
        m.set(w.keyVersion, this.V.unwrapKey(w.wrap, privRaw, pubRaw, vaultId, w.keyVersion));
        this._wraps.set(at, w.wrap);
      } catch (err) {
        this.log.warn(`${this.label}: a key of version ${w.keyVersion} did not open (${err.code || 'error'})`);
      }
    }
    if (m.size) this._keys.set(vaultId, m);
    this._judge(vaultId, list);
    return m;
  }

  /**
   * Opens a vault on this device: GET keys → { state: 'open' | 'pending' | 'none' | 'revoked', keyVersion }.
   * 'none': this device never asked (404) — it may ask (request()). `fresh`: ask again although the keys are here.
   */
  async open(vaultId, { fresh = false } = {}) {
    this._ensureScope();
    const id = drive.vaultIdOf(vaultId);
    if (!id) throw new DriveError('invalid vault', { code: 'invalid' });
    if (!fresh && this.isOpen(id)) return { state: 'open', keyVersion: this._current.get(id) || null };
    if (this._opening.has(id)) return this._opening.get(id);
    const run = this._open(id).finally(() => this._opening.delete(id));
    this._opening.set(id, run);
    return run;
  }

  async _open(id) {
    const dev = await this.device({ create: false });
    if (!dev) { this._states.set(id, { state: 'none', at: this.now() }); return { state: 'none', keyVersion: null }; }
    let r;
    try {
      r = await this.api.vaultKeys(id, dev.id);
    } catch (err) {
      if (err && err.status === 404 && err.code === 'not_found') {
        this._states.set(id, { state: 'none', at: this.now() });
        return { state: 'none', keyVersion: null };
      }
      throw err;
    }
    if (r.keyVersion) this._current.set(id, r.keyVersion);
    if (r.state !== 'approved') {
      this._states.set(id, { state: r.state, at: this.now() });
      return { state: r.state, keyVersion: r.keyVersion };
    }
    // Drive 1.11: the device key unwraps nothing while the vaults are locked
    if (!this.isUnlocked()) {
      const st = this.isOpen(id) ? 'open' : 'locked';
      this._states.set(id, { state: st, at: this.now() });
      return { state: st, keyVersion: r.keyVersion };
    }
    const priv = this._private();
    try {
      this._addKeys(id, r.keys, priv, this._device.publicRaw);
      this._asked.set(id, this.now());
    } finally {
      this.V.wipe(priv);
    }
    const open = this.isOpen(id);
    this._states.set(id, { state: open ? 'open' : 'none', at: this.now() });
    return { state: open ? 'open' : 'none', keyVersion: r.keyVersion };
  }

  /** Opens it quietly when this device has a key (a listing): at most every 30 s per vault, never makes a key. */
  async tryOpen(vaultId) {
    if (!this.supported() || this.isOpen(vaultId)) return this.stateOf(vaultId);
    const s = this._states.get(vaultId);
    if (s && this.now() - s.at < RETRY_OPEN_MS && !(s.state === 'locked' && this.isUnlocked())) return s.state;
    try { return (await this.open(vaultId)).state; } catch (err) {
      this._states.set(vaultId, { state: (s && s.state) || null, at: this.now() });
      this.log.info(`${this.label}: not opened (${err.code || 'error'})`);
      return this.stateOf(vaultId);
    }
  }

  /** The keys of an open vault (else 'vault_locked'). */
  keys(vaultId) {
    const m = this.keysOf(vaultId);
    if (!m) throw new DriveError('vault is locked', { code: 'vault_locked' });
    return m;
  }

  /** The current key → { keyVersion, tk } (its version: the last the server named, else the newest here). */
  current(vaultId) {
    const m = this.keys(vaultId);
    const want = this._current.get(vaultId) || Math.max(...m.keys());
    const tk = m.get(want);
    if (!tk) throw new DriveError('the current vault key is missing here', { code: 'stale_key' });
    if (!this._isNow(vaultId, want, tk)) throw new DriveError('the vault has a new key not known here', { code: 'vault_key_check' });
    return { keyVersion: want, tk };
  }

  /**
   * Before something is written: are the keys here still the vault's? Asked again when that was a while ago — the server compares
   * the generation only, and after a backup was put in there can be another key of the same one. `cur`: the key a longer write
   * (an upload) began with; another one by now → 'stale_key', withCurrent() starts over.
   */
  async sure(vaultId, cur = null) {
    // (also when the PC's clock was put back since)
    if (this.isOpen(vaultId) && Math.abs(this.now() - (this._asked.get(vaultId) || 0)) >= KEYS_SURE_MS) {
      const r = await this.open(vaultId, { fresh: true });
      // this device was taken out of the vault: nothing goes out with the key that is still in memory
      if (r.state !== 'open') throw new DriveError('this device has no access to the vault any more', { code: r.state === 'locked' ? 'vault_locked' : 'vault_no_access' });
    }
    if (!cur) return;
    const now = this.current(vaultId);
    if (now.keyVersion !== cur.keyVersion || this.V.keyPrint(now.tk) !== this.V.keyPrint(cur.tk)) throw new DriveError('the vault has another key by now', { code: 'stale_key' });
  }

  /** Runs `fn(current)` and, on 409 stale_key, once more after fetching the keys again. */
  async withCurrent(vaultId, fn) {
    await this.sure(vaultId);
    try {
      return await fn(this.current(vaultId));
    } catch (err) {
      if (!isStale(err) && !(err && err.code === 'stale_key' && !err.status)) throw err;
      const kv = drive.posId(err.body && err.body.keyVersion);
      if (kv) this._current.set(vaultId, kv);
      await this.open(vaultId, { fresh: true });
      return fn(this.current(vaultId));
    }
  }

  // ── names ─────────────────────────────────────────────────

  /** A vault node's name (null: no key for it here). Remembered for the breadcrumbs. */
  nameOf(node) {
    if (!node || !node.encrypted || !node.vaultId || !node.nameCipher) return null;
    const m = this.keysOf(node.vaultId);
    if (!m) return null;
    try {
      const name = this.V.decryptName(m, node.vaultId, node.nameCipher);
      this._remember(node.id, name, node.vaultId);
      return name;
    } catch {
      return null;
    }
  }

  _remember(id, name, vaultId) {
    this._names.delete(id);
    this._names.set(id, { name, vaultId });
    while (this._names.size > NAMES_MAX) this._names.delete(this._names.keys().next().value);
  }

  /** The name remembered for node `id` (breadcrumbs), or null. */
  knownName(id) {
    const n = this._names.get(id);
    return n ? n.name : null;
  }

  /** A name → { nameCipher, keyVersion } under the current key. */
  encryptName(vaultId, name, cur = null) {
    // a key wiped by a lock in between (Drive 1.11) never encrypts anything
    if (cur && this.keys(vaultId).get(cur.keyVersion) !== cur.tk) throw new DriveError('vault is locked', { code: 'vault_locked' });
    const c = cur || this.current(vaultId);
    return { nameCipher: this.V.encryptName(c.tk, vaultId, c.keyVersion, name), keyVersion: c.keyVersion };
  }

  // ── listing ───────────────────────────────────────────────

  /** A vault as the page shows it (its name when open, this device's state). */
  view(v) {
    const dev = this._device;
    const mine = dev ? v.myDevices.find((d) => d.deviceId === dev.id) : null;
    let name = null;
    const m = this.keysOf(v.id);
    if (m && v.nameCipher) { try { name = this.V.decryptName(m, v.id, v.nameCipher); this._remember(v.nodeId, name, v.id); } catch { name = null; } }
    if (v.keyVersion) this._current.set(v.id, Math.max(this._current.get(v.id) || 0, v.keyVersion));
    return {
      id: v.id, nodeId: v.nodeId, areaId: v.areaId, parentId: v.parentId, name, keyVersion: v.keyVersion,
      check: this.checkOf(v.id), ...this._question(v.id), needsRotation: v.needsRotation, pending: v.pending, recoveryHolder: v.recoveryHolder, createdAt: v.createdAt,
      state: this.isOpen(v.id) ? 'open' : mine ? (mine.state === 'approved' ? (this.isUnlocked() ? 'approved' : 'locked') : mine.state) : 'none',
    };
  }

  /** GET vaults → [view] (open ones are tried quietly first). */
  async list() {
    this._ensureScope();
    const list = await this.api.vaults();
    if (this.supported() && await this.device({ create: false })) {
      for (const v of list) await this.tryOpen(v.id);
    }
    return list.map((v) => this.view(v));
  }

  async get(vaultId) {
    return this.view(await this.api.vault(vaultId));
  }

  // ── flows ─────────────────────────────────────────────────

  /**
   * A new vault folder `name` in `parentId` → { vault, node, recoveryKey } — recoveryKey (text) is shown once; Drive
   * keeps only its public key and the SHA-256 of its proof.
   */
  async create(parentId, name, { locks = this.locks } = {}) {
    const scope = this.scope();
    const dev = await this.device();
    const id = this.V.newVaultId();
    const tk = this.V.newVaultKey();
    const rec = await this.V.newRecoveryKey();
    const rk = this.V.recoveryKeyPair(rec.key);
    try {
      const body = {
        id,
        parentId,
        nameCipher: this.V.encryptName(tk, id, 1, name),
        recoveryPub: this.V.b64u(rk.publicRaw),
        recoveryAuth: this.V.recoveryAuth(rec.key),
        recoveryWrap: this.V.wrapKey(tk, rk.publicRaw, id, 1),
        device: { publicKey: dev.publicKey, name: dev.name, platform: 'windows' },
        wrap: this.V.wrapKey(tk, this._device.publicRaw, id, 1),
      };
      const r = await this.api.createVault(body);
      if (this._still(scope)) {
        this._learn(id, { keyVersion: 1, tk, deviceId: dev.id, recoveryPub: body.recoveryPub, now: true });
        this._current.set(id, 1);
        this._asked.set(id, this.now());
      }
      // locked meanwhile: it is made and its recovery key is shown, but it stays closed
      if (this._locks === locks) {
        this._keys.set(id, new Map([[1, Buffer.from(tk)]]));
        this._states.set(id, { state: 'open', at: this.now() });
        this._remember(r.node.id, name, id);
      }
      return { vault: this.view(r.vault), node: { ...r.node, name, vaultRoot: true }, recoveryKey: rec.text };
    } finally {
      this.V.wipe(tk);
      this.V.wipe(rec.key);
      this.V.wipe(rk.privateRaw);
    }
  }

  /** This device asks for the vault (pending) → { device, safetyNumber } — the number the approving device compares. */
  async request(vaultId) {
    const dev = await this.device();
    const d = await this.api.askVault(vaultId, { publicKey: dev.publicKey, name: dev.name, platform: 'windows' });
    this._states.set(vaultId, { state: d.state === 'approved' ? 'approved' : d.state, at: this.now() });
    if (d.state === 'approved') await this.open(vaultId, { fresh: true }).catch(() => null);
    return { device: d, safetyNumber: dev.safetyNumber, state: this.stateOf(vaultId) || d.state };
  }

  /** The devices of a vault, each with its safety number (mine: this PC). */
  async devices(vaultId) {
    const dev = this.supported() ? await this.device({ create: false }) : null;
    const list = await this.api.vaultDevices(vaultId);
    return list.map((d) => {
      let safetyNumber = null;
      try { safetyNumber = this.V.safetyNumber(this.V.unb64u(d.publicKey, 32)); } catch { safetyNumber = null; }
      return { ...d, safetyNumber, mine: !!dev && d.deviceId === dev.id };
    });
  }

  /** Every key of the vault wrapped for public key `pubRaw` → [{ keyVersion, wrap }]. */
  _wrapsFor(vaultId, pubRaw, keys) {
    return [...keys.entries()].sort((a, b) => a[0] - b[0]).map(([kv, tk]) => ({ keyVersion: kv, wrap: this.V.wrapKey(tk, pubRaw, vaultId, kv) }));
  }

  /**
   * Approves the request of device `deviceId` (after the person compared its safety number: `safetyNumber` must be
   * the one shown) — every key version wrapped for its public key → device.
   */
  async approve(vaultId, deviceId, safetyNumber) {
    const scope = this.scope();
    await this.sure(vaultId);
    const h = this._hold(vaultId);
    try {
      const d = (await this.devices(vaultId)).find((x) => x.deviceId === deviceId);
      h.live();
      if (!d || d.state === 'revoked') throw new DriveError('no such request', { code: 'not_found' });
      if (!d.safetyNumber || d.safetyNumber !== safetyNumber) throw new DriveError('safety number differs', { code: 'safety' });
      const pub = this.V.unb64u(d.publicKey, 32, 'public key');
      if (this.V.deviceId(pub) !== d.deviceId) throw new DriveError('device id does not match its key', { code: 'safety' });
      const done = await this.api.approveVaultDevice(vaultId, deviceId, { wraps: this._wrapsFor(vaultId, pub, h.keys) });
      if (this._still(scope)) this._learn(vaultId, { deviceId });
      return done;
    } finally {
      h.done();
    }
  }

  /** Copies of the vault's keys for a flow with awaits, and live(): throws once they were locked meanwhile. */
  _hold(vaultId) {
    const keys = new Map([...this.keys(vaultId)].map(([kv, tk]) => [kv, Buffer.from(tk)]));
    const { keyVersion } = this.current(vaultId); // a key not known here is not handed on
    const locks = this._locks;
    return {
      keys, keyVersion,
      live: () => { if (this._locks !== locks) throw new DriveError('vault is locked', { code: 'vault_locked' }); },
      done: () => { for (const k of keys.values()) this.V.wipe(k); },
    };
  }

  /** Declines a request (or removes a device) → device. */
  decline(vaultId, deviceId) {
    return this.api.revokeVaultDevice(vaultId, deviceId);
  }

  /**
   * Opens the vault with its recovery key (the 56 characters written down): the recovery key pair is checked against
   * recoveryPub, its wraps unwrapped, this device asks and approves itself with the key's proof → { state: 'open' }.
   */
  async recover(vaultId, text, { locks = this.locks } = {}) {
    const scope = this.scope();
    const key = await this.V.parseRecoveryKey(text);
    const rk = this.V.recoveryKeyPair(key);
    try {
      const dev = await this.device();
      const r = await this.api.vaultRecovery(vaultId);
      if (this.V.b64u(rk.publicRaw) !== r.recoveryPub) throw new DriveError('not this vault\'s recovery key', { code: 'recovery_key' });
      const keys = new Map();
      for (const w of r.keys) {
        try { keys.set(w.keyVersion, this.V.unwrapKey(w.wrap, rk.privateRaw, rk.publicRaw, vaultId, w.keyVersion)); } catch { /* another version */ }
      }
      if (!keys.size) throw new DriveError('the recovery key opens nothing', { code: 'recovery_key' });
      if (r.keyVersion) this._current.set(vaultId, r.keyVersion);
      const asked = await this.api.askVault(vaultId, { publicKey: dev.publicKey, name: dev.name, platform: 'windows' });
      if (asked.state !== 'approved') {
        await this.api.approveVaultDevice(vaultId, dev.id, { wraps: this._wrapsFor(vaultId, this._device.publicRaw, keys), via: 'recovery', recoveryAuth: this.V.recoveryAuth(key) });
      }
      if (this._still(scope)) this._learn(vaultId, { recoveryPub: r.recoveryPub });
      // locked meanwhile: this PC is approved, the vault stays closed
      if (this._locks !== locks) throw new DriveError('vault is locked', { code: 'vault_locked' });
      const m = this._keys.get(vaultId) || new Map();
      for (const [kv, tk] of keys) if (!m.has(kv)) m.set(kv, tk);
      this._keys.set(vaultId, m);
      this._judge(vaultId, []);
      this._asked.set(vaultId, this.now());
      this._states.set(vaultId, { state: 'open', at: this.now() });
      // the versions the recovery key did not have (none, normally) come with the device's own keys
      await this.open(vaultId, { fresh: true }).catch(() => null);
      return { state: 'open' };
    } finally {
      this.V.wipe(key);
      this.V.wipe(rk.privateRaw);
    }
  }

  /**
   * A new vault key (`needsRotation`: someone lost the area) for exactly the approved devices and the recovery key
   * → { vault, recoveryKey } — recoveryKey (text, shown once) only when Drive asked for a new one (recovery_required)
   * or `newRecovery`. Devices not approved on this PC, and a recovery key it never saw, are confirmed first: the call
   * without them fails with 'vault_devices_check', its `check` = { devices: [{ deviceId, name, platform, userId,
   * safetyNumber }], recovery } — then again with `devices` ([{ deviceId, safetyNumber }] as shown) and, when
   * `recovery`, after recover() with the key's text or with `newRecovery: true`.
   */
  async rotate(vaultId, { devices: shown = [], newRecovery = false } = {}) {
    const scope = this.scope();
    await this.sure(vaultId);
    const h = this._hold(vaultId);
    const { keys } = h;
    const before = keys.get(h.keyVersion);
    let v;
    try {
      v = await this.api.vault(vaultId);
      h.live();
      // made on another device meanwhile: the keys first
      if (v.keyVersion !== h.keyVersion) throw new DriveError('the vault has another key by now', { code: 'stale_key' });
    } catch (err) {
      h.done();
      throw err;
    }
    const next = v.keyVersion + 1;
    const known = this._knownOf(vaultId);
    const seen = new Map((Array.isArray(shown) ? shown : []).map((d) => [d && d.deviceId, d && d.safetyNumber]));
    /** The approved devices as they are now, each known or confirmed; throws the question otherwise. */
    const approved = async (recoveryNeeded) => {
      const list = (await this.devices(vaultId)).filter((d) => d.state === 'approved');
      h.live();
      for (const d of list) if (this.V.deviceId(this.V.unb64u(d.publicKey, 32, 'public key')) !== d.deviceId) throw new DriveError('device id does not match its key', { code: 'safety' });
      const ask = list.filter((d) => !d.mine && !known.devices.includes(d.deviceId) && seen.get(d.deviceId) !== d.safetyNumber);
      const recovery = recoveryNeeded && !known.recovery.includes(v.recoveryPub);
      if (ask.length || recovery) {
        const err = new DriveError('devices to confirm', { code: 'vault_devices_check' });
        err.check = { devices: ask.map((d) => ({ deviceId: d.deviceId, name: d.name, platform: d.platform, userId: d.userId, safetyNumber: d.safetyNumber })), recovery };
        throw err;
      }
      return list;
    };
    const tk = this.V.newVaultKey();
    let rec = null;
    try {
      const all = new Map(keys);
      all.set(next, tk);
      const body = async (forceRecovery) => {
        const devices = await approved(!forceRecovery);
        const b = { keyVersion: next, wraps: devices.map((d) => ({ deviceId: d.deviceId, wrap: this.V.wrapNext(tk, this.V.unb64u(d.publicKey, 32), before, vaultId, next) })) };
        if (forceRecovery) {
          if (!rec) rec = await this.V.newRecoveryKey();
          h.live();
          const rk = this.V.recoveryKeyPair(rec.key);
          try {
            b.recovery = { pub: this.V.b64u(rk.publicRaw), auth: this.V.recoveryAuth(rec.key), wraps: this._wrapsFor(vaultId, rk.publicRaw, all) };
          } finally {
            this.V.wipe(rk.privateRaw);
          }
        } else {
          if (!v.recoveryPub) throw new DriveError('no recovery key', { code: 'invalid' });
          b.recoveryWrap = this.V.wrapKey(tk, this.V.unb64u(v.recoveryPub, 32), vaultId, next);
        }
        return b;
      };
      let out;
      let forceRecovery = newRecovery === true;
      for (let i = 0; ; i++) {
        try {
          const b = await body(forceRecovery);
          out = await this.api.rotateVault(vaultId, b);
          if (!this._still(scope)) break;
          this._learn(vaultId, { keyVersion: next, tk, now: true });
          for (const w of b.wraps) this._learn(vaultId, { deviceId: w.deviceId });
          if (b.recovery) this._learn(vaultId, { recoveryPub: b.recovery.pub });
          break;
        } catch (err) {
          const b = (err && err.status === 409 && err.body) || null;
          if (i < 2 && b && b.reason === 'recovery_required') { forceRecovery = true; continue; }
          if (i < 2 && b && Array.isArray(b.devices)) continue; // the list of devices changed in between
          throw err;
        }
      }
      // locked meanwhile: the new key is known, it stays closed
      const m = this._keys.get(vaultId);
      if (m && m.size) m.set(next, Buffer.from(tk));
      if (this._still(scope)) this._current.set(vaultId, next);
      return { vault: this.view(out), recoveryKey: rec ? rec.text : null };
    } finally {
      h.done();
      this.V.wipe(tk);
      if (rec) this.V.wipe(rec.key);
    }
  }

  /** The live event / push `vault` { vault, event, keyVersion }: a new key → fetched on next use. */
  onEvent(data) {
    const id = drive.vaultIdOf(data && data.vault);
    if (!id) return;
    const kv = drive.posId(data.keyVersion);
    if (kv) this._current.set(id, Math.max(this._current.get(id) || 0, kv));
    if (data.event === 'approved' || data.event === 'rotated') this._states.delete(id);
    // Drive 1.35: deleted (here or elsewhere) — its keys and names go
    if (data.event === 'deleted') this.drop(id);
  }

  // ── "Tresor löschen" (Drive 1.35, 'vaultDelete') ──────────

  /** The vault is gone: its keys overwritten, its key version, state and decrypted names forgotten (the device stays). */
  drop(vaultId) {
    const m = this._keys.get(vaultId);
    if (m) for (const k of m.values()) this.V.wipe(k);
    this._keys.delete(vaultId);
    this._current.delete(vaultId);
    this._states.delete(vaultId);
    this._opening.delete(vaultId);
    for (const [id, n] of [...this._names]) if (n.vaultId === vaultId) this._names.delete(id);
  }

  /**
   * This PC's device for the vault: 'approved' | 'pending' | 'revoked' | 'none' (never asked, no device key here) |
   * 'unsupported' (no DPAPI) — asked at the server (GET keys?deviceId), nothing unwrapped.
   */
  async deviceState(vaultId) {
    this._ensureScope();
    if (!this.supported()) return 'unsupported';
    const dev = await this.device({ create: false });
    if (!dev) return 'none';
    try {
      return (await this.api.vaultKeys(vaultId, dev.id)).state;
    } catch (err) {
      if (err && err.status === 404) return 'none';
      throw err;
    }
  }

  /**
   * The device's proof for "Tresor löschen" → { deviceId, proof }: a challenge of the server (60 s, once) opened with
   * the device key — only while the vaults are unlocked (Windows Hello), else 'vault_locked'.
   */
  async deleteProof(vaultId) {
    this._ensureScope();
    this._need();
    if (!this.isUnlocked()) throw new DriveError('vaults are locked', { code: 'vault_locked' });
    const dev = await this.device({ create: false });
    if (!dev) throw new DriveError('no vault device on this PC', { code: 'forbidden' });
    const { challenge } = await this.api.vaultChallenge(vaultId, dev.id);
    const priv = this._private();
    try {
      return { deviceId: dev.id, proof: this.V.openProof(challenge, priv, this._device.publicRaw, vaultId, dev.id) };
    } catch (err) {
      if (err instanceof this.V.DriveVaultError) throw new DriveError('the challenge did not open', { code: 'vault_decrypt' });
      throw err;
    } finally {
      this.V.wipe(priv);
    }
  }

  /** The recovery key's proof (recoveryAuth) of the typed text — a wrong text: 'recovery_key'. */
  async recoveryProof(text) {
    let key;
    try { key = await this.V.parseRecoveryKey(text); } catch { throw new DriveError('not a recovery key', { code: 'recovery_key' }); }
    try {
      return this.V.recoveryAuth(key);
    } finally {
      this.V.wipe(key);
    }
  }
}

DriveVault.STORE_KEY = STORE_KEY;
DriveVault.isStale = isStale;

module.exports = DriveVault;
