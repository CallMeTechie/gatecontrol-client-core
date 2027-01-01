'use strict';

/**
 * GateControl – "Ordner sichern" (Core service, Drive's folder backup / sync)
 *
 * Folders of this PC in Drive (plugin `gatecontrol-drive`), in the main
 * process of the Windows Pro app — also while the window is closed (tray):
 *
 * - "Nur sichern" (mode 'backup'): one way, PC → Drive, into
 *   Meine Dateien › Geräte › <PC> › <folder>. The folder stays complete on the
 *   PC. A file deleted on the PC stays in Drive for 30 days, then goes into
 *   Drive's trash: Drive 1.5 ('deleteAfter') keeps the time itself
 *   (DELETE nodes/<id>?after=2592000&device=<id>, the node gets `deleteAt`;
 *   a file that is back on the PC calls it off: PATCH { deleteAt: null } or a
 *   new version); older Drives: the folder's state keeps the list ("pending")
 *   and the PC moves the files into the trash after 30 days. A list kept by
 *   an older version goes to Drive on the first run with the time left. What
 *   changes in Drive is never written back to the PC.
 * - "Abgleichen" (mode 'sync'): both ways with a Drive folder the person
 *   picked (writable); every file complete on each device. Drive's changes
 *   come from its change log (GET changes?since=, live event `changed` of the
 *   push stream, else every 5 min). A conflict (both sides changed, or the
 *   commit's `baseRev` is old → 409) keeps the PC's bytes as
 *   "Name (Konflikt <PC> <Datum>).ext" next to it — nothing is lost. Moves and
 *   renames that are sure (utils/drive-sync.js planMoves) are moves on the
 *   other side; files deleted on one side go to Windows' recycle bin /
 *   Drive's trash.
 * - Watching: fs.watch (recursive) per folder → a run 3 s after the last
 *   change; a full run at start and every 15 minutes. Files that are still
 *   being written (changed in the last 2 s) wait for the next run.
 * - Vault folders (Drive 1.9 'vault', end-to-end encrypted on the devices):
 *   never part of "Ordner sichern" — nodes with `encrypted: true` are left out
 *   of Drive's tree (their names are opaque, their contents ciphertext), a
 *   folder of the PC is never uploaded into one, and a vault folder cannot be
 *   the Drive folder of "Abgleichen" ('encrypted').
 * - Left out: temporary files (~$*, *.tmp, Thumbs.db, desktop.ini,
 *   .DS_Store), node_modules and .git (switch, on by default), files over a
 *   size (10 GB by default), empty files on Drives before 1.5 (the media upload
 *   takes no empty body; Drive 1.5 'emptyFiles': they go up as `size: 0`
 *   without media and come down as empty files) and names Drive does not take.
 *   A folder that lies in Drive itself (`blockedPaths`: the folder
 *   "GateControl Drive" of the Pro app's files on demand) is not taken (`in_drive`).
 * - Guard: deleting more than 500 files at once, or more than 20 % of a
 *   folder (at least 10 files), waits for the person ("Löschen übertragen" /
 *   "Wiederherstellen").
 * - Ransomware (utils/drive-guard.js): many existing files changed into
 *   high-entropy content, or renamed to a ransomware extension (≥ 50, or ≥ 20 %
 *   of a folder with ≥ 20 files): nothing goes up, the folder waits for the
 *   person ("Hochladen" / "Pausiert lassen"). Every commit carries the entropy
 *   of the first 64 KB (Drive 1.6 'guard'). Drive itself can stop this device
 *   (423 `device_locked`, the live event `guard`, me.guard): every folder stops
 *   at once ("Von Drive gestoppt") until the person decides on the page; after
 *   "Rückgängig machen" the files of each folder come back from Drive – a PC
 *   file that differs stays next to it as a conflict copy that is not
 *   uploaded (with files new on the PC since then: "zurückgehalten").
 * - Virus scan (Drive 1.19 'scan'): a file the host blocks (`scan.blocked`, also later: change op 'scan') does not
 *   come down — it counts in `blocked` (with `blockedName`), not as a failure; a copy already on the PC stays
 *   (never deleted by itself), the change of its `scan` is no new content.
 * - PDFs with a text layer: their text goes with the commit (search);
 *   pictures and videos carry when they were taken (Drive 1.7 'takenAt') and where (Drive 1.16 'photoPlaces', EXIF GPS,
 *   not with the person's keepGeo off).
 * - Time travel (Drive 1.7 'timeTravel', DriveService event 'timetravel'):
 *   every folder of this PC whose Drive folder is the folder sent back in
 *   time, lies in it or holds it runs at once.
 *   "Abgleichen": what the time travel changed comes to the PC as any change
 *   in Drive – a PC file changed since the last run is kept as a conflict
 *   copy next to the file from Drive; files the time travel moved into the
 *   trash go into the recycle bin (only while unchanged on the PC, the
 *   mass-delete question is not asked for this one run).
 *   "Nur sichern": the PC is never written. Drive stays the backup of the PC:
 *   the next run uploads the PC's file again where Drive now has another one
 *   (the time travel's file stays as an older version), files it moved into
 *   the trash that the PC still has go up again; files it brought back that
 *   the PC does not have stay in Drive (like anything only in Drive).
 * - Drive on an older state (a backup was put back on the server; Drive 1.37.4: `reset` in the change log): noted in the
 *   state first (`older`), then both sides are compared anew by content. Nothing is deleted, neither here nor in Drive: what
 *   Drive does not know any more goes up again, what came back there comes ("Abgleichen"), two versions both stay (a conflict
 *   copy; "Nur sichern": the older one as a version). Many files: asked first (`older` in the status).
 * - Control: pause all / a folder, upload / download limit (KB/s, shared by
 *   every transfer of a direction), "nur im Heimnetz" (networks marked as
 *   home: utils/drive-sync.js localNetworks + fingerprints), "nur mit VPN".
 *   A run needs Drive to be available (DriveService.status()); network
 *   failures wait and try again (1 min … 15 min).
 * - The device: the plugin knows it by the app's device token (me.deviceId,
 *   kept for the page); its name in Drive is the folder Geräte › <PC> (the
 *   host name when the first folder is added); the page also shows the PC's
 *   stable short id (getDeviceKey). Drive 1.5 ('devices' in me.features):
 *   the PC registers itself (PUT devices/<id>, id 'pc-' + the short id, kept
 *   in the settings) and gets its own folder Meine Dateien › Geräte › <Name>
 *   (unique per person: a second "PC" is "PC (2)"); "Nur sichern" goes below
 *   it, and the folder list goes to Drive (PUT devices/<id>/folders) for the
 *   portal page "Geräte". Older Drives: the folder Geräte › <PC> by name.
 *
 * Still to fetch: what is to come back from Drive (the answer "Wiederherstellen", "Rückgängig machen") is noted in the
 * state (`owed`) before the first file is loaded and goes off the list when it is there, or gone in Drive. A missing file
 * on it was not deleted by the person, whatever ended the run. The same holds for what this PC could not look at: files
 * that could not be read, links, files left out now, another folder in the place of this one (asked first).
 *
 * Stored: the folder list and the settings in the electron-store key
 * `driveSync` (no tokens), the state of each folder (the last agreed files
 * with size / time / SHA-256 / node / rev, Drive's tree below the folder,
 * the change-log cursor, pending deletes, what is still to fetch) in <dir>/<folder id>.json (written
 * to a temporary file, then renamed). A broken state file starts the folder
 * fresh: everything is compared by content, nothing is deleted.
 *
 * Events: 'change' (status()).
 */

const EventEmitter = require('events');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const DriveApi = require('./drive-api');
const MessengerApi = require('./messenger-api');
const drive = require('../utils/drive');
const S = require('../utils/drive-sync');
const Kind = require('../utils/answer-kind');
const G = require('../utils/drive-guard');
const { pdfText, isPdf } = require('../utils/pdf-text');
const { shot: readShot, isMediaName } = require('../utils/taken-at');
const { createLimiter } = require('../utils/throttle');
const { guessMime } = require('../utils/gatedrop');
const { openFolder } = require('../utils/foreign-file');
const SC = require('../utils/scan');
const { dialogPath: defaultDialogPath } = require('../utils/user-folders');
const { accountJob, serverKey, ownerOf, whose, whyUnsure } = require('../utils/account-job');

const { MessengerError: DriveError } = MessengerApi;

const STORE_KEY = 'driveSync';
const DAY = 24 * 60 * 60 * 1000;
const DEFAULT_TIMING = {
  startMs: 15000,             // first run after start (the tunnel and the plugin check first)
  fullMs: 15 * 60 * 1000,     // full run of every folder
  pollMs: 5 * 60 * 1000,      // Drive's change log of "Abgleichen" folders without a live event
  watchMs: 3000,              // a run after the last change on disk
  liveMs: 2000,               // a run after Drive's live event
  settleMs: 2000,             // files changed in the last 2 s are still being written
  retryMinMs: 60 * 1000,
  retryMaxMs: 15 * 60 * 1000,
  emitMs: 250,
  statfsMs: 3000,             // a drive that does not say how much is free
  saveEvery: 200,             // the state file is written every 200 actions (and at the end)
  watch: true,
};

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

const isNetwork = (err) => !!err && (err.code === 'network' || err.code === 'timeout' || err.code === 'not_configured' || err.code === 'offline'
  || err.status === 502 || err.status === 503 || err.status === 504 || err.status === 429);
// no space left on this PC: nothing more is loaded in this run
const isFull = (err) => !!err && (err.code === 'disk_full' || err.code === 'ENOSPC' || err.code === 'EDQUOT');
/** The code of an error for the page; of Node's own the one messenger-api.js gives them (disk_full, file_access, network …). */
const codeOf = (err) => drive.errorCode(err && typeof err.code === 'string' && /^E[A-Z]+$/.test(err.code) ? MessengerApi.toMessengerError(err) : err);
const isLoad = (a) => a.op === 'download' || a.op === 'merge';
// Drive 1.6 'guard': Drive stopped this device – the run ends at once
const isLocked = (err) => !!err && err.status === 423 && err.code === 'device_locked';

// after a full disk: how long nothing is loaded while the free space has not grown
const FULL_MIN_MS = 15 * 60 * 1000;
const FULL_MAX_MS = 6 * 60 * 60 * 1000;

class SyncStop extends Error {}

class DriveSync extends EventEmitter {
  /**
   * @param {object} opts
   * @param {object} opts.drive - DriveService (status(), 'state' events, its api)
   * @param {object} [opts.api] - DriveApi (default: drive.api)
   * @param {object} opts.store - electron-store
   * @param {string} opts.dir - folder of the state files (%APPDATA%\…\drive-sync)
   * @param {object} [opts.log]
   * @param {(p: string) => Promise<void>} [opts.trashItem] - into the recycle bin (Electron shell.trashItem)
   * @param {object} [opts.dialog] - Electron dialog (pick a folder)
   * @param {(key: string) => string|undefined} [opts.dialogPath] - where the folder dialog starts
   *   (utils/user-folders dialogPath: the profile of the person signed in, also when the app runs as another Windows user)
   * @param {object} [opts.shell] - Electron shell (open a folder)
   * @param {Function} [opts.getMainWindow]
   * @param {() => string} [opts.hostname]
   * @param {() => object} [opts.getInterfaces] - os.networkInterfaces
   * @param {() => object} [opts.getGateways] - { '<net>/<prefix>': '<gateway mac>' } (optional)
   * @param {() => boolean} [opts.isVpnUp]
   * @param {() => string|null} [opts.getDeviceKey] - the PC's stable short id (Pro: first 8 hex of the machine fingerprint)
   * @param {() => Array<{ key: string, path: string }>} [opts.knownFolders] - Desktop, Dokumente, Bilder …
   * @param {() => string[]} [opts.blockedPaths] - folders that cannot be added (Pro: the folder
   *   "GateControl Drive" of "Dateien bei Bedarf" – it is Drive itself)
   * @param {string} [opts.appVersion] - sent with the device (Drive 1.5 'devices')
   * @param {object} [opts.pushClient] - live events of the plugin (changed)
   * @param {object} [opts.timing]
   * @param {() => number} [opts.now]
   * @param {(dir: string) => Promise<{ bavail: number, bsize: number }>} [opts.statfs] - the free space (tests)
   * @param {(file: string, o: object) => Promise<string|null>} [opts.readPdfText] - text layer of a PDF (tests)
   */
  constructor({
    drive: driveSvc, api = null, store, dir, log, trashItem = null, dialog = null, shell = null, getMainWindow = null,
    hostname = () => os.hostname(), getInterfaces = () => os.networkInterfaces(), getGateways = null, isVpnUp = null, getDeviceKey = null,
    knownFolders = null, blockedPaths = null, appVersion = '', pushClient = null, timing = {}, now = Date.now, readPdfText = null,
    dialogPath = defaultDialogPath, statfs = (dir) => fs.promises.statfs(dir),
  } = {}) {
    super();
    this.log = log || noopLog();
    this.readPdfText = typeof readPdfText === 'function' ? readPdfText : (file, o) => pdfText(file, { ...o, log: this.log });
    this._guard = null;            // Drive 1.6: { locked, incident } – Drive stopped this device
    this.driveSvc = driveSvc || null;
    this.api = api || (driveSvc && driveSvc.api) || new DriveApi({ log: this.log });
    this.store = store;
    this.dir = dir;
    this.trashItem = typeof trashItem === 'function' ? trashItem : async () => { throw new DriveError('no recycle bin', { code: 'unsupported' }); }; // never deleted for good
    this.dialog = dialog;
    this.shell = shell;
    this.getMainWindow = typeof getMainWindow === 'function' ? getMainWindow : () => null;
    this.hostname = hostname;
    this.getInterfaces = getInterfaces;
    this.getGateways = typeof getGateways === 'function' ? getGateways : () => ({});
    this.isVpnUp = typeof isVpnUp === 'function' ? isVpnUp : () => true;
    this.getDeviceKey = typeof getDeviceKey === 'function' ? getDeviceKey : () => null;
    this.knownFolders = typeof knownFolders === 'function' ? knownFolders : () => [];
    this.dialogPath = typeof dialogPath === 'function' ? dialogPath : () => undefined;
    this.blockedPaths = typeof blockedPaths === 'function' ? blockedPaths : () => [];
    this.appVersion = typeof appVersion === 'string' ? appVersion.slice(0, 40) : '';
    this._devReg = null;           // Drive 1.5: { device, at } of the last PUT devices/<id>
    this._devReport = { key: '', at: 0 };
    this.pushClient = pushClient;
    this.timing = { ...DEFAULT_TIMING, ...timing };
    this.now = now;
    this.statfs = statfs;

    this._cfg = S.normalizeConfig(null);
    this._rt = new Map();          // folder id → runtime status
    this._states = new Map();      // folder id → loaded state
    this._loading = new Map();     // folder id → the state being read
    this._writes = new Map();      // folder id → the last write (one after the other)
    this._watchers = new Map();
    this._debounce = new Map();
    this._queue = new Map();       // folder id → { full, remote }
    this._running = null;          // folder id of the run
    this._pumping = false;
    this._started = false;
    this._timers = [];
    this._retryTimer = null;
    this._retry = 0;
    this._unsub = [];
    this._emitTimer = null;
    this._lastEmit = 0;
    this._device = { id: null };
    this._person = null;           // { scope, owner } of the access of now (_who)
    this._meAt = 0;
    this._deferrals = new Map();    // `${folder}|${key}` → runs a file waited (still being written)
    this.up = createLimiter(() => this._cfg.settings.upKBs);
    this.down = createLimiter(() => this._cfg.settings.downKBs);
    this._load();
  }

  // ── Config ───────────────────────────────────────────────

  _load() {
    let raw = null;
    try { raw = this.store && this.store.get(STORE_KEY); } catch { raw = null; }
    this._cfg = S.normalizeConfig(raw);
  }

  _save() {
    try { if (this.store) this.store.set(STORE_KEY, this._cfg); } catch (err) { this.log.warn(`Drive sync settings not saved: ${err.message}`); }
  }

  _folder(id) {
    return this._cfg.folders.find((f) => f.id === id) || null;
  }

  _scopeKey() {
    const s = typeof this.api.scope === 'function' ? this.api.scope() : '';
    return hash16(s);
  }

  // ── Whose folder ─────────────────────────────────────────

  _serverKey() {
    return serverKey(typeof this.api.scope === 'function' ? this.api.scope() : '');
  }

  /** Who the access of now belongs to, asked from the server: { scope, owner }. */
  async _who() {
    const scope = this._scopeKey();
    if (this._person && this._person.scope === scope) return this._person;
    const { me } = await this.api.me();
    const owner = ownerOf(this.api, me);
    if (!owner) throw new DriveError('no person', { code: 'no_user' });
    this._person = { scope, owner };
    return this._person;
  }

  /**
   * Does the folder belong to the access of now? → { ok }, { ask } (who is that? _who()), { adopt } (the same person with a new
   * access) or { reason }: 'other_server', 'other_person', 'unsure' (its person or its Drive folder may be another one:
   * continueFolder()).
   */
  _belongs(f) {
    const scope = this._scopeKey();
    if (!f.scope || f.scope === scope) return f.moved ? { reason: 'moved_area' } : { ok: true };
    const server = this._serverKey();
    if (!server) return { ask: true };
    if (f.owner && f.owner.server !== server) return { reason: 'other_server' };
    if (!f.owner || f.doubt === scope) return { reason: 'unsure' };
    if (!this._person || this._person.scope !== scope) return { ask: true };
    const w = whose(f.owner, this._person.owner);
    return w === 'same' ? { adopt: true } : { reason: w === 'server' ? 'other_server' : w === 'person' ? 'other_person' : 'unsure' };
  }

  /** Is its folder in Drive the one it was: number, name and area? (For the access of now.) */
  async _targetStands(f) {
    const { nodeId, areaId, label } = f.target;
    // nothing was sent yet: its folder is made on the first run
    if (!nodeId) return f.mode === 'backup';
    const names = String(label || '').split(' › ');
    // not noted yet (_noteTarget): from the label. An area may have the separator in its name: then it does not fit
    const name = f.target.name !== null ? f.target.name : f.mode === 'backup' ? f.remoteName || '-' : names.length > 1 ? names[names.length - 1] : '';
    return this.api.isPlace(nodeId, { name, areaId, area: f.target.area || names[0] });
  }

  /**
   * Its folder in Drive as it is now. Renamed or moved in its area: what it is called and where it lies is noted, to show it
   * and to find it again with another access (_targetStands). In another area others may see it: it stands still and asks.
   */
  async _noteTarget(f, { node: n, above }, areas) {
    const t = f.target;
    const other = t.areaId ? n.areaId !== t.areaId : !(await this._areaFits(f, n.areaId));
    if (other) {
      const a = (await this.api.areas()).areas.find((x) => x.id === n.areaId);
      f.moved = { areaId: n.areaId, area: a ? a.label : n.areaId };
      this._save();
      this._tellStopped(f, 'moved_area');
      throw new SyncStop('moved_area');
    }
    const a = (areas || []).find((x) => x.id === n.areaId);
    const next = { ...t, name: n.parentId === null ? '' : n.name, area: a ? a.label : t.area, areaId: n.areaId };
    if (above && (n.parentId === null ? next.area : n.name)) next.label = [next.area || String(t.label || '').split(' › ')[0], ...above, ...(next.name ? [next.name] : [])].join(' › ').slice(0, 600);
    if (JSON.stringify(next) === JSON.stringify(t)) return;
    f.target = next;
    this._save();
  }

  /** Its area was never noted: does what is known of its place fit this one? */
  async _areaFits(f, areaId) {
    const a = (await this.api.areas()).areas.find((x) => x.id === areaId);
    return !!a && (f.mode === 'backup' ? a.kind === 'mine' : a.label === String(f.target.label || '').split(' › ')[0]);
  }

  /**
   * A new access of the same person, and only the area of its folder in Drive is another one: it is theirs from now on, and
   * stands still with the question about the area. → was it so?
   */
  async _askMoved(f) {
    const t = f.target;
    if (!t.nodeId || !t.areaId || !this._person || this._person.scope !== this._scopeKey()) return false;
    let n;
    try { n = await this.api.node(t.nodeId); } catch (err) { if (err && (err.status === 404 || Kind.isRefusal(err))) return false; throw err; }
    const a = (await this.api.areas()).areas.find((x) => x.id === n.areaId);
    // the own files of another number are another person's
    if (a && a.kind === 'mine') return false;
    const name = t.name !== null ? t.name : f.mode === 'backup' ? f.remoteName : String(t.label || '').split(' › ').slice(1).pop();
    if (!a || a.id === t.areaId || !n.isDir || n.deleted || n.encrypted || n.parentId === null || !name || S.keyOf(n.name) !== S.keyOf(name)) return false;
    await this._beginAnew(f, { ...this._person, doubt: null });
    f.moved = { areaId: a.id, area: a.label };
    this._save();
    return true;
  }

  /** It stood still because of another area: is that still so? Back in its own, or gone: the run decides as ever. */
  async _lookMoved(f) {
    let n = null;
    try { n = await this.api.node(f.target.nodeId); } catch (err) { if (!err || err.status !== 404) throw err; }
    if (n && n.areaId === f.moved.areaId) return;
    f.moved = null;
    f.told = null;
    this._save();
  }

  /**
   * The folder goes on with the access of now. What was known of both sides is not taken over: a server set up anew may give
   * the same numbers, and what it does not have would look deleted. So both sides are compared afresh, as at the first run:
   * the same files are not uploaded again, and nothing is deleted on either side.
   */
  async _adopt(f) {
    const { scope, owner } = this._person;
    await this._beginAnew(f, { scope, owner, doubt: null });
    this.log.info('Drive sync: a folder goes on with the new access of its person');
  }

  async _beginAnew(f, more) {
    await this._state(f).catch(() => null);
    this._states.set(f.id, freshState(more.scope || f.scope));
    await this._writeState(f.id);
    Object.assign(f, { ...more, moved: null, told: null, adopted: true });
    Object.assign(this._runtime(f.id), { confirm: null, suspect: null, older: null, allowDeletes: false, allowSuspect: false, allowOlder: false, dirty: true });
    this._save();
  }

  /** It stands still: said once for this access ('stopped' { reason, name, person }). */
  _tellStopped(f, reason) {
    const scope = reason === 'moved_area' ? hash16(`${this._scopeKey()} ${f.moved.areaId}`) : this._scopeKey();
    if (f.told === scope || f.paused || this._cfg.settings.paused) return;
    f.told = scope;
    this._save();
    this.emit('stopped', { id: f.id, reason, name: path.win32.basename(f.path) || f.path, person: reason === 'other_person' && this._person ? this._person.owner.name : null, area: reason === 'moved_area' ? f.moved.area : null });
  }

  /** "Weiter sichern" into the area its folder lies in now. `area`: the one the question named; another one or none → { ok: false, code: 'changed' }. */
  _continueMoved(f, area) {
    return accountJob(this.api, async () => {
      const { node, above } = await this.api.nodeAbove(f.target.nodeId);
      const a = (await this.api.areas()).areas.find((x) => x.id === node.areaId);
      if (!a || !node.isDir || node.deleted || node.encrypted) return { ok: false, code: 'target_other', error: 'its folder in Drive cannot be used' };
      if (node.areaId !== f.moved.areaId || area !== node.areaId) {
        f.moved = node.areaId === f.target.areaId ? null : { areaId: node.areaId, area: a.label };
        this._save();
        this._emit(true);
        return { ok: false, code: 'changed', error: 'it lies in another area again' };
      }
      // the same files are there: both sides are compared afresh, nothing is deleted
      f.target = { ...f.target, areaId: a.id, area: null };
      await this._noteTarget(f, { node, above }, [a]);
      await this._beginAnew(f, {});
      this._emit(true);
      this.sync(f.id, { full: true });
      return { ok: true };
    }, { anew: true });
  }

  /**
   * "Weiter sichern" for a folder nobody knows the person of ('unsure') → { ok } | { ok: false, code: 'target_other' }: its
   * folder in Drive must be there for the access of now, under its name.
   */
  async continueFolder(id, { area = null } = {}) {
    const f = this._folder(id);
    if (!f) throw new DriveError('no such folder', { code: 'not_found' });
    if (this._belongs(f).reason === 'moved_area') return this._continueMoved(f, area);
    if (this._belongs(f).reason !== 'unsure') throw new DriveError('nothing to confirm', { code: 'invalid' });
    return accountJob(this.api, async () => {
      const { owner } = await this._who();
      // asked before it was known who is there now
      if (f.owner && !['same', 'unsure'].includes(whose(f.owner, owner))) { this._emit(true); throw new DriveError('of somebody else', { code: 'invalid' }); }
      if (!(await this._targetStands(f))) {
        if (!(await this._askMoved(f))) return { ok: false, code: 'target_other', error: 'its folder in Drive is another one' };
        this._emit(true);
        return { ok: false, code: 'changed', error: 'its folder lies in another area' };
      }
      await this._adopt(f);
      this._emit(true);
      this.sync(f.id, { full: true });
      return { ok: true };
    }, { anew: true });
  }

  _runtime(id) {
    if (!this._rt.has(id)) {
      // a folder that never ran: "being checked" until its first run ends
      const f = this._folder(id);
      const fresh = !!f && !f.lastSyncAt;
      this._rt.set(id, {
        state: fresh ? 'syncing' : 'idle', reason: fresh ? 'queued' : null, dirty: true, total: 0, done: 0, current: null, failed: 0, failure: null, blocked: 0, blockedName: null,
        confirm: null, asks: null, allowDeletes: false, restore: false, files: null, bytes: null, skipped: 0, named: [], apart: [], waits: 0, pendingDeletes: 0, pendingUntil: null,
        conflicts: 0, watching: false, suspect: null, allowSuspect: false, older: null, allowOlder: false, held: 0, timeTravel: 0,
      });
    }
    return this._rt.get(id);
  }

  // ── Lifecycle ────────────────────────────────────────────

  start() {
    if (this._started) return;
    this._started = true;
    const d = this.driveSvc;
    if (d && typeof d.on === 'function') {
      const onState = (st) => { if (st && st.state === 'available') this.syncAll({ full: true }); else this._emit(); };
      const onGuard = (g) => this._onGuard(g);
      // Drive 1.7: a folder went back in time – the folders of this PC that lie there run now
      const onTimeTravel = (e) => { this.afterTimeTravel(e && e.folderId).catch((err) => this.log.info(`Drive sync after a time travel: ${drive.errorCode(err)}`)); };
      d.on('state', onState);
      d.on('guard', onGuard);
      d.on('timetravel', onTimeTravel);
      this._unsub.push(() => { d.removeListener('state', onState); d.removeListener('guard', onGuard); d.removeListener('timetravel', onTimeTravel); });
    }
    const pc = this.pushClient;
    if (pc && typeof pc.on === 'function') {
      const onEvent = (ev) => {
        if (!ev || ev.event !== 'plugin' || !ev.data || ev.data.plugin !== drive.PLUGIN_ID) return;
        if (ev.data.type !== 'changed') return;
        clearTimeout(this._liveTimer);
        this._liveTimer = setTimeout(() => this._queueSync({ remote: true }), this.timing.liveMs);
        if (this._liveTimer.unref) this._liveTimer.unref();
      };
      const onHello = () => this._queueSync({ remote: true });
      pc.on('event', onEvent);
      pc.on('hello', onHello);
      this._unsub.push(() => { pc.removeListener('event', onEvent); pc.removeListener('hello', onHello); });
    }
    for (const f of this._cfg.folders) this._watch(f);
    const first = setTimeout(() => this.syncAll({ full: true }), this.timing.startMs);
    const full = setInterval(() => this.syncAll({ full: true }), this.timing.fullMs);
    const poll = setInterval(() => this._queueSync({ remote: true }), this.timing.pollMs);
    for (const t of [first, full, poll]) { if (t.unref) t.unref(); this._timers.push(t); }
  }

  stop() {
    this._started = false;
    for (const t of this._timers.splice(0)) { clearTimeout(t); clearInterval(t); }
    clearTimeout(this._retryTimer);
    clearTimeout(this._liveTimer);
    clearTimeout(this._emitTimer);
    for (const t of this._debounce.values()) clearTimeout(t);
    this._debounce.clear();
    for (const id of [...this._watchers.keys()]) this._unwatch(id);
    for (const off of this._unsub.splice(0)) { try { off(); } catch { /* gone */ } }
    this._queue.clear();
  }

  /** server:setup: runs stop; folders of the old server wait ("anderer Server"). */
  resetForNewServer() {
    this._queue.clear();
    this._states.clear();
    this._guard = null;
    for (const rt of this._rt.values()) { rt.confirm = null; rt.allowDeletes = false; rt.restore = false; rt.suspect = null; rt.allowSuspect = false; rt.older = null; rt.allowOlder = false; }
    this._device = { id: null };
    this._meAt = 0;
    this._emit(true);
    if (this._started) this.syncAll({ full: true });
    return Promise.resolve(this.status());
  }

  // ── Status ───────────────────────────────────────────────

  /**
   * → { ok, settings, device: { name, id }, network: { home, known }, paused, state, folders: [view], known: [{ key, path, folderId }] }
   * state of the whole: 'idle' | 'syncing' | 'paused' | 'waiting' | 'error' | 'confirm' | 'empty'
   */
  status() {
    const s = this._cfg.settings;
    const folders = this._cfg.folders.map((f) => this._view(f));
    const pick = (st) => folders.some((f) => f.state === st);
    const state = !folders.length ? 'empty' : this._isLocked() ? 'locked' : s.paused ? 'paused' : pick('confirm') ? 'confirm' : pick('syncing') ? 'syncing'
      : pick('error') ? 'error' : pick('waiting') ? 'waiting' : folders.every((f) => f.state === 'paused') ? 'paused' : 'idle';
    const last = folders.reduce((m, f) => Math.max(m, f.lastSyncAt || 0), 0) || null;
    let known = [];
    try { known = (this.knownFolders() || []).filter((k) => k && typeof k.path === 'string' && k.path).slice(0, 10); } catch { known = []; }
    return {
      ok: true,
      settings: { ...s, homeNets: undefined, homeCount: s.homeNets.length },
      device: { name: s.deviceName || S.deviceName(this._host()), id: this._device.id, key: this._deviceKey() },
      network: { home: this._atHome(), known: s.homeNets.length },
      paused: s.paused,
      state,
      // Drive 1.6 'guard': Drive stopped this device ({ locked, incident }) or null
      guard: this._isLocked() ? { locked: true, incident: this._guard.incident || null } : null,
      lastSyncAt: last,
      folders,
      known: known.map((k) => {
        const f = this._cfg.folders.find((x) => x.path.toLowerCase() === k.path.toLowerCase());
        return { key: String(k.key || ''), path: k.path, folderId: f ? f.id : null, mode: f ? f.mode : null };
      }),
    };
  }

  _view(f) {
    const rt = this._runtime(f.id);
    const belongs = this._belongs(f);
    let state = rt.state;
    let reason = rt.reason;
    if (belongs.reason) { state = 'error'; reason = belongs.reason; } else if (!belongs.ok) { state = 'waiting'; reason = 'offline'; } else if (this._isLocked()) { state = 'locked'; reason = 'guard_locked'; } else if (f.paused || this._cfg.settings.paused) { if (state !== 'syncing') { state = 'paused'; reason = this._cfg.settings.paused ? 'all' : 'folder'; } } else if (rt.suspect) { state = 'confirm'; reason = 'suspect'; } else if (rt.older) { state = 'confirm'; reason = 'older'; } else if (rt.confirm) { state = 'confirm'; reason = 'mass_delete'; }
    return {
      id: f.id,
      path: f.path,
      name: path.win32.basename(f.path) || f.path,
      mode: f.mode,
      target: { ...f.target },
      paused: f.paused,
      state,
      reason,
      total: rt.total,
      done: rt.done,
      current: rt.current,
      failed: rt.failed,
      failure: rt.failure,
      // Drive 1.19: files the virus scan blocks — not loaded onto this PC
      blocked: rt.blocked || 0,
      blockedName: rt.blockedName || null,
      confirm: rt.confirm ? { ...rt.confirm } : null,
      // "ungewöhnliche Änderungen": { count, sample, why: 'entropy' | 'extension' }
      suspect: rt.suspect ? { ...rt.suspect, sample: rt.suspect.sample.slice() } : null,
      older: rt.older ? { ...rt.older } : null,
      files: rt.files,
      bytes: rt.bytes,
      // what is left out; of these the ones whose name does not go on the other side (the first few)
      skipped: rt.skipped,
      skippedNames: { count: rt.named.length, names: rt.named.slice(0, 5) },
      // both sides had them until one of them gave them a name the other does not take: { pc, drive } (the names now)
      apart: { count: rt.apart.length, items: rt.apart.slice(0, 5).map((x) => ({ ...x })) },
      pendingDeletes: rt.pendingDeletes,
      // the first time one of them goes into Drive's trash (ms) or null
      pendingUntil: rt.pendingUntil,
      // files new / differing on the PC after "Rückgängig machen", not uploaded
      held: rt.held,
      // files that come back from Drive only when the folder above has a name again that goes there (`apart` names it)
      waits: rt.waits,
      conflicts: rt.conflicts,
      watching: rt.watching,
      lastSyncAt: f.lastSyncAt,
      // 'other_person': who is signed in now (from the server); 'unsure': continueFolder() is offered
      person: reason === 'other_person' && this._person ? this._person.owner.name : null,
      // 'moved_area': the area its Drive folder lies in now → continueFolder(id, { area: areaId })
      // why 'unsure': whyUnsure, 'target': its Drive folder was not found again
      why: reason !== 'unsure' ? null : f.doubt === this._scopeKey() ? 'target' : whyUnsure(f.owner, this._person && this._person.scope === this._scopeKey() ? this._person.owner : null),
      moved: reason === 'moved_area' ? { ...f.moved } : null,
      canContinue: reason === 'unsure' || reason === 'moved_area',
    };
  }

  _emit(now = false) {
    const fire = () => {
      this._emitTimer = null;
      this._lastEmit = Date.now();
      this.emit('change', this.status());
    };
    if (now) { clearTimeout(this._emitTimer); fire(); return; }
    if (this._emitTimer) return;
    const wait = Math.max(0, this.timing.emitMs - (Date.now() - this._lastEmit));
    this._emitTimer = setTimeout(fire, wait);
    if (this._emitTimer.unref) this._emitTimer.unref();
  }

  _deviceKey() {
    let k = null;
    try { k = this.getDeviceKey(); } catch { k = null; }
    return typeof k === 'string' && /^[0-9a-f]{4,64}$/.test(k) ? k : null;
  }

  _host() {
    try { return this.hostname(); } catch { return 'PC'; }
  }

  // ── Network ──────────────────────────────────────────────

  _fingerprints() {
    let ifaces = {};
    let gws = {};
    try { ifaces = this.getInterfaces() || {}; } catch { ifaces = {}; }
    try { gws = this.getGateways() || {}; } catch { gws = {}; }
    return S.networkFingerprints(S.localNetworks(ifaces), gws);
  }

  _atHome() {
    const s = this._cfg.settings;
    return s.homeNets.length > 0 && S.atHome(this._fingerprints(), s.homeNets);
  }

  /** "Dieses Netz ist mein Heimnetz" (on) / forget all home networks (off) → status. */
  setHome(on) {
    const s = this._cfg.settings;
    if (on) {
      const now = this._fingerprints();
      if (!now.length) throw new DriveError('no network', { code: 'no_network' });
      s.homeNets = [...new Set([...now, ...s.homeNets])].slice(0, 10);
    } else {
      s.homeNets = [];
      s.homeOnly = false;
    }
    this._save();
    this._emit(true);
    if (on) this.syncAll({ full: false });
    return this.status();
  }

  // ── Settings ─────────────────────────────────────────────

  /** Changes settings: paused, skipDev, maxFileBytes, upKBs, downKBs, homeOnly, vpnOnly → status. */
  setSettings(patch) {
    const p = patch && typeof patch === 'object' ? patch : {};
    const keys = ['paused', 'skipDev', 'maxFileBytes', 'upKBs', 'downKBs', 'homeOnly', 'vpnOnly'];
    const next = { ...this._cfg.settings };
    for (const k of keys) if (Object.prototype.hasOwnProperty.call(p, k)) next[k] = p[k];
    if (next.homeOnly && !next.homeNets.length) throw new DriveError('no home network', { code: 'no_home' });
    const wasPaused = this._cfg.settings.paused;
    this._cfg.settings = S.normalizeSettings(next);
    this._save();
    this._emit(true);
    if (wasPaused && !this._cfg.settings.paused) this.syncAll({ full: true });
    else if (['skipDev', 'maxFileBytes', 'homeOnly', 'vpnOnly'].some((k) => k in p)) this.syncAll({ full: true });
    return this.status();
  }

  // ── Folders ──────────────────────────────────────────────

  /** Folder dialog → { ok, path } | { ok: false, code: 'cancelled' } */
  async pickFolder() {
    if (!this.dialog || typeof this.dialog.showOpenDialog !== 'function') throw new DriveError('no dialog', { code: 'unsupported' });
    const win = this.getMainWindow();
    const start = this.dialogPath('home');
    const opts = { properties: ['openDirectory', 'dontAddToRecent'], ...(start ? { defaultPath: start } : {}) };
    const r = win ? await this.dialog.showOpenDialog(win, opts) : await this.dialog.showOpenDialog(opts);
    if (!r || r.canceled || !Array.isArray(r.filePaths) || !r.filePaths[0]) return { ok: false, code: 'cancelled', error: 'cancelled' };
    return { ok: true, path: r.filePaths[0] };
  }

  /**
   * Adds a folder → { ok, folder }.
   * @param {{ path: string, mode: 'backup' | 'sync', targetId?: number }} o
   *   targetId: the Drive folder of "Abgleichen" (writable)
   */
  async addFolder({ path: p, mode, targetId = null } = {}) {
    if (!S.MODES.includes(mode)) throw new DriveError('invalid mode', { code: 'invalid' });
    if (typeof p !== 'string' || !p || p.length > 4096 || !path.isAbsolute(p)) throw new DriveError('invalid path', { code: 'invalid' });
    const abs = path.resolve(p);
    let st;
    try { st = await fs.promises.stat(abs); } catch { throw new DriveError('folder not found', { code: 'folder_missing' }); }
    if (!st.isDirectory()) throw new DriveError('not a folder', { code: 'not_a_folder' });
    if (path.parse(abs).root === abs) throw new DriveError('a whole drive', { code: 'drive_root' });
    if (this._cfg.folders.length >= S.MAX_FOLDERS) throw new DriveError('too many folders', { code: 'too_many' });
    if (S.overlaps(abs, this._cfg.folders, path.sep)) throw new DriveError('overlaps a folder', { code: 'overlap' });
    if (this.dir && S.overlaps(abs, [{ path: this.dir }], path.sep)) throw new DriveError('the app folder', { code: 'overlap' });
    let blocked = [];
    try { blocked = (this.blockedPaths() || []).filter((b) => typeof b === 'string' && b); } catch { blocked = []; }
    if (blocked.length && S.overlaps(abs, blocked.map((b) => ({ path: b })), path.sep)) throw new DriveError('lies in Drive itself', { code: 'in_drive' });
    const s = this._cfg.settings;
    if (!s.deviceName) s.deviceName = S.deviceName(this._host());
    const folder = { id: crypto.randomBytes(8).toString('hex'), path: abs, mode, remoteName: null, target: { nodeId: null, areaId: null, label: null, name: null, area: null }, scope: this._scopeKey(), paused: false, addedAt: this.now(), lastSyncAt: null };
    if (mode === 'sync') {
      const id = drive.posId(targetId);
      if (!id) throw new DriveError('no Drive folder', { code: 'invalid' });
      if (this._cfg.folders.some((f) => f.mode === 'sync' && f.target.nodeId === id && f.scope === folder.scope)) throw new DriveError('Drive folder synced already', { code: 'target_taken' });
      const r = await this.api.folder(id, { limit: 1 });
      if (r.node.encrypted) throw new DriveError('a vault folder', { code: 'encrypted' });
      if (!r.writable) throw new DriveError('read only', { code: 'forbidden' });
      const area = (await this.api.areas().catch(() => ({ areas: [] }))).areas.find((a) => a.id === r.node.areaId);
      const names = r.crumbs.filter((c) => c.id !== r.node.id).map((c) => c.name);
      if (r.node.parentId === null) names.splice(0, names.length, area ? area.label : r.node.name);
      else {
        if (area && names.length) names[0] = area.label;
        names.push(r.node.name);
      }
      folder.target = { nodeId: r.node.id, areaId: r.node.areaId, label: names.join(' › ').slice(0, 600), name: r.node.parentId === null ? '' : r.node.name, area: area ? area.label : null };
    } else {
      const base = drive.safeName(path.basename(abs)) || 'Ordner';
      const taken = new Set(this._cfg.folders.filter((f) => f.mode === 'backup' && f.remoteName).map((f) => S.keyOf(f.remoteName)));
      folder.remoteName = S.freeName(base, taken);
      folder.target.label = ['Meine Dateien', S.DEVICES_FOLDER, s.deviceName, folder.remoteName].join(' › ');
    }
    const clean = S.normalizeFolder(folder);
    this._cfg.folders.push(clean);
    this._save();
    this._states.set(clean.id, freshState(clean.scope));
    await this._writeState(clean.id).catch((err) => this.log.warn(`Drive sync state not written: ${err.message}`));
    this._watch(clean);
    this._emit(true);
    this.sync(clean.id, { full: true });
    return { ok: true, folder: this._view(clean) };
  }

  /** Stops a folder: nothing is deleted, neither on the PC nor in Drive. */
  async removeFolder(id) {
    const f = this._folder(id);
    if (!f) throw new DriveError('no such folder', { code: 'not_found' });
    // "deletes nothing": deletes Drive keeps the time of (Drive 1.5 'deleteAfter') are called off
    await this._unmarkAll(f).catch((err) => this.log.info(`Drive sync: delayed deletes not called off (${drive.errorCode(err)})`));
    this._unwatch(id);
    this._queue.delete(id);
    this._cfg.folders = this._cfg.folders.filter((x) => x.id !== id);
    this._save();
    this._rt.delete(id);
    this._states.delete(id);
    if (this.dir) await fs.promises.rm(this._statePath(id), { force: true }).catch(() => {});
    this._emit(true);
    this._reportFolders({ force: true });
    return { ok: true };
  }

  /** Pause / go on: one folder (id) or all (id null). */
  setPaused(id, paused) {
    if (id === null || id === undefined) return this.setSettings({ paused: !!paused });
    const f = this._folder(id);
    if (!f) throw new DriveError('no such folder', { code: 'not_found' });
    f.paused = !!paused;
    this._save();
    this._emit(true);
    if (!f.paused) this.sync(f.id, { full: true });
    return this.status();
  }

  /**
   * The answer to "Viele Dateien gelöscht": 'apply' (delete on the other side too) | 'restore' (bring them back).
   * 'apply' is for what the question named (`confirm.count`, `from`), with `both` also for the other direction (`also`).
   * sum: `confirm.sum` of the question the page showed; it is another one by now: 'changed', nothing is done.
   */
  confirmDeletes(id, decision, { both = false, sum = null } = {}) {
    const f = this._folder(id);
    const rt = f && this._rt.get(id);
    if (!f || !rt || !rt.confirm) throw new DriveError('nothing to confirm', { code: 'not_found' });
    if (decision !== 'apply' && decision !== 'restore') throw new DriveError('invalid decision', { code: 'invalid' });
    if (sum && sum !== rt.confirm.sum) throw new DriveError('another question by now', { code: 'changed' });
    const { from } = rt.confirm;
    const named = { pc: new Set(), drive: new Set(), ...(both ? rt.asks : { [from]: rt.asks[from] }) };
    rt.confirm = null;
    rt.allowDeletes = decision === 'apply' ? named : false;
    rt.restore = decision === 'restore';
    this._emit(true);
    this.sync(id, { full: true });
    return this.status();
  }

  /**
   * The answer to "ungewöhnliche Änderungen" (many files changed into encrypted-looking content):
   * 'upload' (they are the person's changes: upload them) | 'keep' (the folder stays paused).
   */
  confirmSuspect(id, decision) {
    const f = this._folder(id);
    const rt = f && this._rt.get(id);
    if (!f || !rt || !rt.suspect) throw new DriveError('nothing to confirm', { code: 'not_found' });
    if (decision !== 'upload' && decision !== 'keep') throw new DriveError('invalid decision', { code: 'invalid' });
    rt.suspect = null;
    if (decision === 'keep') {
      f.paused = true;
      rt.allowSuspect = false;
      this._save();
      this._emit(true);
      return this.status();
    }
    rt.allowSuspect = true;
    this._emit(true);
    this.sync(id, { full: true });
    return this.status();
  }

  /** The answer to "Drive is on an older state": 'go' (compare and bring over what is missing) | 'keep' (the folder stays paused). */
  confirmOlder(id, decision) {
    const f = this._folder(id);
    const rt = f && this._rt.get(id);
    if (!f || !rt || !rt.older) throw new DriveError('nothing to confirm', { code: 'not_found' });
    if (decision !== 'go' && decision !== 'keep') throw new DriveError('invalid decision', { code: 'invalid' });
    rt.older = null;
    rt.allowOlder = decision === 'go';
    if (decision === 'keep') {
      f.paused = true;
      this._save();
    }
    this._emit(true);
    if (decision === 'go') this.sync(id, { full: true });
    return this.status();
  }

  // ── Guard (Drive 1.6) ────────────────────────────────────

  _isLocked() {
    return !!(this._guard && this._guard.locked);
  }

  /**
   * The guard state of DriveService ('guard' event): locked → every folder stops; free again →
   * every folder runs (after "Rückgängig machen" first bringing the files back from Drive).
   */
  _onGuard(g) {
    if (!g || typeof g !== 'object') return;
    const was = this._isLocked();
    this._guard = g.locked ? { locked: true, incident: g.incident || null } : null;
    if (g.decided === 'undo') {
      // noted at once, in the settings: a state that cannot be written now, or an app that ends, does not lose it
      for (const f of this._cfg.folders) if (!f.scope || f.scope === this._scopeKey()) f.undo = true;
      this._save();
      this.log.info('Drive sync: Drive undid the changes of this PC – the files come back from Drive');
    }
    this._emit(true);
    if ((was && !g.locked) || g.decided) {
      this._retry = 0;
      this.syncAll({ full: true });
    }
  }

  /** A write was refused because Drive stopped this device (423 device_locked). */
  _lockedBy(err) {
    if (!(err && err.status === 423 && err.code === 'device_locked')) return false;
    const inc = drive.normalizeIncident(err.body && err.body.incident);
    this._guard = { locked: true, incident: inc || (this._guard && this._guard.incident) || null };
    this.log.warn('Drive sync: Drive stopped this PC after unusual changes – nothing more goes up');
    if (this.driveSvc && typeof this.driveSvc.guard === 'function') this.driveSvc.guard({ fresh: true }).catch(() => {});
    this._emit(true);
    return true;
  }

  // ── Time travel (Drive 1.7) ──────────────────────────────

  /**
   * How the Drive folder `nodeId` relates to the folder `f` of this PC: 'same', 'inside' (it lies in
   * f's Drive folder), 'contains' (it holds f's Drive folder) or null. Errors count as null.
   */
  async _relation(f, nodeId) {
    const id = drive.posId(nodeId);
    if (!id || !f.target || !f.target.nodeId || (f.scope && f.scope !== this._scopeKey())) return null;
    if (f.target.nodeId === id) return 'same';
    try {
      const st = await this._state(f);
      if (st.rootId === f.target.nodeId && st.tree && st.tree[id] && st.tree[id].isDir) return 'inside';
    } catch { /* no state yet */ }
    try {
      const r = await this.api.folder(f.target.nodeId, { limit: 1 });
      if (r.crumbs.some((c) => c.id === id)) return 'contains';
    } catch { /* gone, offline */ }
    return null;
  }

  /** The folders of this PC the Drive folder `nodeId` touches → [{ id, path, name, mode, relation }] (the time travel's preview). */
  async linkedFolders(nodeId) {
    const out = [];
    for (const f of this._cfg.folders) {
      const relation = await this._relation(f, nodeId);
      if (relation) out.push({ id: f.id, path: f.path, name: path.win32.basename(f.path) || f.path, mode: f.mode, relation });
    }
    return out;
  }

  /**
   * After a time travel of the Drive folder `nodeId`: the folders of this PC it touches run now.
   * "Nur sichern" uploads the PC's files again where Drive has another one now (`reassert`, kept in
   * the state until a run went through); "Abgleichen" takes Drive's changes without asking about
   * mass deletes in this run. → [{ id, mode }]
   */
  async afterTimeTravel(nodeId) {
    const out = [];
    for (const f of this._cfg.folders) {
      if (!(await this._relation(f, nodeId))) continue;
      if (f.mode === 'backup') {
        const st = await this._state(f);
        st.reassert = true;
        await this._writeState(f.id).catch((err) => this.log.warn(`Drive sync state not written: ${err.message}`));
      } else {
        this._runtime(f.id).timeTravel = this.now();
      }
      this.log.info(`Drive sync: a time travel in Drive touches a folder of this PC (${f.mode}) – it runs now`);
      this.sync(f.id, { full: true });
      out.push({ id: f.id, mode: f.mode });
    }
    return out;
  }

  /** Opens the local folder in the Explorer. */
  async openFolder(id) {
    const f = this._folder(id);
    if (!f) throw new DriveError('no such folder', { code: 'not_found' });
    if (!this.shell || typeof this.shell.openPath !== 'function') throw new DriveError('no shell', { code: 'unsupported' });
    return openFolder(this.shell, f.path);
  }

  // ── Watching ─────────────────────────────────────────────

  _watch(f) {
    if (!this.timing.watch || this._watchers.has(f.id)) return;
    const rt = this._runtime(f.id);
    try {
      const w = fs.watch(f.path, { recursive: true, persistent: false }, (_ev, file) => {
        const name = file ? String(file).split(/[\\/]/).pop() : '';
        if (name && S.isTempName(name)) return;
        rt.dirty = true;
        clearTimeout(this._debounce.get(f.id));
        const t = setTimeout(() => { this._debounce.delete(f.id); this.sync(f.id, { full: false }); }, this.timing.watchMs);
        if (t.unref) t.unref();
        this._debounce.set(f.id, t);
      });
      w.on('error', (err) => {
        this.log.info(`Drive sync: watching a folder stopped (${err.code || err.message})`);
        this._unwatch(f.id);
      });
      this._watchers.set(f.id, w);
      rt.watching = true;
    } catch (err) {
      rt.watching = false;
      this.log.info(`Drive sync: folder not watched (${err.code || err.message}); full runs only`);
    }
  }

  _unwatch(id) {
    const w = this._watchers.get(id);
    if (w) { try { w.close(); } catch { /* closed */ } }
    this._watchers.delete(id);
    clearTimeout(this._debounce.get(id));
    this._debounce.delete(id);
    const rt = this._rt.get(id);
    if (rt) rt.watching = false;
  }

  // ── The queue ────────────────────────────────────────────

  /** Runs every folder (full: also scans the PC). */
  syncAll({ full = true, byHand = false } = {}) {
    for (const f of this._cfg.folders) this.sync(f.id, { full, byHand });
    return { ok: true };
  }

  _queueSync({ remote = false } = {}) {
    for (const f of this._cfg.folders) if (f.mode === 'sync') this.sync(f.id, { full: false, remote });
  }

  /** Queues a run of the folder `id` → { ok }. Runs one folder after the other. byHand: also what waits for space is tried. */
  sync(id, { full = true, remote = false, byHand = false } = {}) {
    if (!this._folder(id)) return { ok: false, code: 'not_found' };
    if (byHand) Object.assign(this._runtime(id), { full: null, probe: null });
    const q = this._queue.get(id) || { full: false, remote: true };
    q.full = q.full || full;
    q.remote = q.remote && remote;
    this._queue.set(id, q);
    this._pump();
    return { ok: true };
  }

  /** Waits until the queue is empty (tests, quit). */
  async idle() {
    // a run ends with the report of the folders to Drive (Drive 1.5 'devices'): idle after that, too
    while (this._pumping || this._queue.size || this._reporting) await new Promise((r) => setTimeout(r, 10));
  }

  async _pump() {
    if (this._pumping) return;
    this._pumping = true;
    try {
      while (this._queue.size) {
        const [id, q] = this._queue.entries().next().value;
        this._queue.delete(id);
        const f = this._folder(id);
        if (!f) continue;
        this._running = id;
        try {
          await this._run(f, q);
        } catch (err) {
          this.log.warn(`Drive sync run failed: ${err.code || err.message}`);
        } finally {
          this._running = null;
        }
      }
    } finally {
      this._pumping = false;
      this._emit(true);
    }
    this._reporting = (this._reporting || 0) + 1;
    try {
      await this._reportFolders();
    } finally {
      this._reporting -= 1;
    }
  }

  _retryLater() {
    if (this._retryTimer || !this._started) return;
    const wait = Math.min(this.timing.retryMaxMs, this.timing.retryMinMs * (2 ** this._retry));
    this._retry = Math.min(this._retry + 1, 8);
    this._retryTimer = setTimeout(() => { this._retryTimer = null; this.syncAll({ full: false }); }, wait);
    if (this._retryTimer.unref) this._retryTimer.unref();
  }

  // ── Gates ────────────────────────────────────────────────

  /** Why the folder cannot run now ({ state, reason }) or null. */
  _blocked(f) {
    const s = this._cfg.settings;
    const belongs = this._belongs(f);
    if (belongs.reason) return { state: 'error', reason: belongs.reason };
    if (!belongs.ok) return { state: 'waiting', reason: 'offline' };
    if (this._isLocked()) return { state: 'locked', reason: 'guard_locked' };
    if (s.paused) return { state: 'paused', reason: 'all' };
    if (f.paused) return { state: 'paused', reason: 'folder' };
    const ds = this.driveSvc && typeof this.driveSvc.status === 'function' ? this.driveSvc.status() : { state: 'available' };
    if (ds.state === 'unavailable') return { state: 'waiting', reason: ds.reason === 'not_installed' || ds.reason === 'unsupported' ? 'unavailable' : (ds.reason || 'unavailable') };
    if (ds.state !== 'available') return { state: 'waiting', reason: 'offline' };
    if (s.homeOnly && !this._atHome()) return { state: 'waiting', reason: 'not_home' };
    if (s.vpnOnly) {
      let up = false;
      try { up = !!this.isVpnUp(); } catch { up = false; }
      if (!up) return { state: 'waiting', reason: 'no_vpn' };
    }
    return null;
  }

  _check(f) {
    const b = this._blocked(f);
    if (b) throw new SyncStop(b.reason);
  }

  /** While Drive keeps this device stopped: ask again now and then (a release in the portal without a live event). */
  _recheckGuard() {
    if (this._guardAsked && this.now() - this._guardAsked < 5 * 60 * 1000) return;
    this._guardAsked = this.now();
    if (this.driveSvc && typeof this.driveSvc.guard === 'function') this.driveSvc.guard({ fresh: true }).catch(() => {});
  }

  // ── State files ──────────────────────────────────────────

  _statePath(id) {
    return path.join(this.dir, `${id}.json`);
  }

  _state(f) {
    if (this._states.has(f.id)) return Promise.resolve(this._states.get(f.id));
    if (!this._loading.has(f.id)) this._loading.set(f.id, this._readState(f).finally(() => this._loading.delete(f.id)));
    return this._loading.get(f.id);
  }

  async _readState(f) {
    let st = null;
    if (this.dir) {
      try {
        st = parseState(JSON.parse(await fs.promises.readFile(this._statePath(f.id), 'utf8')));
      } catch (err) {
        if (err.code !== 'ENOENT') this.log.warn(`Drive sync state of a folder unreadable (${err.code || err.message}); it starts fresh`);
      }
    }
    if (!st || st.scope !== (f.scope || st.scope)) st = freshState(f.scope);
    this._states.set(f.id, st);
    return st;
  }

  _writeState(id) {
    const write = async () => {
      const st = this._states.get(id);
      if (!st || !this.dir) return;
      await fs.promises.mkdir(this.dir, { recursive: true });
      const file = this._statePath(id);
      const tmp = `${file}.${crypto.randomBytes(4).toString('hex')}.tmp`;
      try {
        await fs.promises.writeFile(tmp, JSON.stringify(st));
        await fs.promises.rename(tmp, file);
      } catch (err) {
        await fs.promises.rm(tmp, { force: true }).catch(() => {});
        throw err;
      }
    };
    const run = (this._writes.get(id) || Promise.resolve()).then(write);
    this._writes.set(id, run.catch(() => {}));
    return run;
  }

  // ── A run ────────────────────────────────────────────────

  /** One pass belongs to the server and device it began with (utils/account-job.js). */
  _run(f, q) { return accountJob(this.api, () => this._pass(f, q), { anew: true }); }

  async _pass(f, q) {
    const rt = this._runtime(f.id);
    if (!this._belongs(f).ok) {
      try {
        if (f.moved && this._belongs(f).reason === 'moved_area') await this._lookMoved(f);
        if (this._belongs(f).ask) await this._who();
        if (this._belongs(f).adopt) {
          if (await this._targetStands(f)) await this._adopt(f);
          else if (!(await this._askMoved(f))) { f.doubt = this._scopeKey(); this._save(); }
        }
      } catch (err) {
        this.log.info(`Drive sync: whose folder it is could not be asked (${codeOf(err)})`);
        if (isNetwork(err)) this._retryLater();
      }
      const { reason } = this._belongs(f);
      if (reason) this._tellStopped(f, reason);
    }
    const blocked = this._blocked(f);
    if (blocked) {
      rt.state = blocked.state;
      rt.reason = blocked.reason;
      if (blocked.reason === 'guard_locked') this._recheckGuard();
      this._emit();
      return;
    }
    const st = await this._state(f);
    const ctx = { f, st, rt, root: f.path, into: new Map(), actions: 0, me: null, deferred: 0, uploaded: new Set(), entropy: new Map(), started: this.now() };
    rt.state = 'syncing';
    rt.reason = 'checking';
    rt.total = 0;
    rt.done = 0;
    rt.current = null;
    rt.failed = 0;
    rt.failure = null;
    rt.blocked = 0;
    rt.blockedName = null;
    this._emit();
    try {
      await this._ensureLocal(ctx);
      // seat, licence and the device's id: on the first run and every 30 minutes
      if (!this._meAt || this.now() - this._meAt > 30 * 60 * 1000) await this._me(ctx);
      // Drive 1.5: empty files go up without media (older Drives: they are left out)
      ctx.emptyOk = await this._has('emptyFiles');
      // Drive 1.5: Drive keeps the 30 days of "Nur sichern"; 1.6: the entropy goes with each commit
      ctx.deleteAfter = await this._has('deleteAfter');
      ctx.guard = await this._has('guard');
      // Drive 1.7: when a photo / video was taken goes with its commit; 1.16 'photoPlaces': where (not with keepGeo off)
      ctx.takenAt = await this._has('takenAt');
      ctx.geo = typeof this.api.geoAllowed === 'function' ? await this.api.geoAllowed().catch(() => false) : false;
      await this._ensureTarget(ctx);
      const touched = await this._pullRemote(ctx);
      if (q.remote && !q.full && !touched && !rt.dirty && rt.watching && !f.undo && !st.undo && !st.older && !Object.keys(st.owed).length && st.base && Object.keys(st.base).length) {
        rt.state = 'idle';
        rt.reason = null;
        return;
      }
      rt.dirty = false;
      await this._reconcile(ctx);
      await this._expirePending(ctx);
      if (ctx.sent) st.top = (await this.api.me()).latest || null;
      f.lastSyncAt = this.now();
      st.lastSyncAt = f.lastSyncAt;
      if (!rt.failed && !ctx.deferred && !ctx.noRoom) f.adopted = false;
      this._save();
      if (ctx.noRoom) {
        // what did not fit comes later; the folder is looked at again then, also without a change in Drive
        rt.dirty = true;
        this._retryLater();
      } else this._retry = 0;
      // files still being written: the folder is not up to date yet (another run follows)
      rt.state = ctx.noRoom ? 'waiting' : rt.failed ? 'error' : ctx.deferred ? 'syncing' : 'idle';
      rt.reason = ctx.noRoom ? 'disk_full' : rt.failed ? 'some_failed' : ctx.deferred ? 'settling' : null;
    } catch (err) {
      // moved to another area while this ran: the folder asks; only one below it: both sides are looked at again
      if (ctx.movedAway) { rt.dirty = true; await this.api.nodeAbove(f.target.nodeId).then((at) => this._noteTarget(f, at)).catch(() => {}); }
      if (ctx.movedAway && !f.moved) {
        rt.state = 'syncing';
        rt.reason = 'settling';
        this._retryLater();
      } else if (err instanceof SyncStop || (err && err.code === 'server_changed')) {
        const b = this._blocked(f) || { state: 'waiting', reason: err.message };
        rt.state = b.state;
        rt.reason = b.reason;
      } else if (this._lockedBy(err)) {
        rt.state = 'locked';
        rt.reason = 'guard_locked';
      } else if (isNetwork(err)) {
        rt.state = 'waiting';
        rt.reason = 'offline';
        this._retryLater();
      } else if (isFull(err)) {
        rt.state = 'waiting';
        rt.reason = 'disk_full';
        rt.dirty = true;
        this._retryLater();
      } else {
        rt.state = 'error';
        rt.reason = codeOf(err);
        this.log.warn(`Drive sync of a folder failed: ${rt.reason}`);
        if (err && (err.status === 401 || err.status === 403 || err.status === 404) && this.driveSvc && typeof this.driveSvc.check === 'function') this.driveSvc.check().catch(() => {});
      }
    } finally {
      rt.current = null;
      if (rt.state !== 'syncing') rt.total = rt.done;
      await this._writeState(f.id).catch((err) => this.log.warn(`Drive sync state not written: ${err.message}`));
      this._emit();
    }
  }

  async _ensureLocal(ctx) {
    let st;
    try { st = await fs.promises.stat(ctx.root); } catch { st = null; }
    if (!st || !st.isDirectory()) throw new DriveError('folder missing', { code: 'folder_missing' });
    ctx.place = await placeOf(ctx.root);
  }

  /** The folder went away during the run (a disk unplugged, renamed): nothing is made in its place. */
  async _stillThere(ctx) {
    const s = await this._stat(ctx.root);
    if (!s || !s.isDirectory()) throw new DriveError('folder missing', { code: 'folder_missing' });
  }

  /** Is `rel` really not on this PC? Not sure (no access, the disk is away) is no. */
  async _gone(ctx, rel) {
    try {
      await fs.promises.lstat(this._abs(ctx, rel));
      return false;
    } catch (err) {
      if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') return false;
    }
    await this._stillThere(ctx);
    return true;
  }

  async _me(ctx) {
    if (ctx.me) return ctx.me;
    const m = await this.api.me();
    if (!m.licence.valid) throw new DriveError('no licence', { code: 'not_licensed' });
    if (!m.me.seat) throw new DriveError('no seat', { code: 'no_seat' });
    this._device.id = m.me.deviceId || null;
    this._meAt = this.now();
    ctx.me = m;
    const owner = ownerOf(this.api, m.me);
    if (owner) {
      this._person = { scope: this._scopeKey(), owner };
      let noted = false;
      for (const f of this._cfg.folders) {
        if (f.scope !== this._person.scope || JSON.stringify(f.owner) === JSON.stringify(owner)) continue;
        f.owner = owner;
        noted = true;
      }
      if (noted) this._save();
    }
    // Drive 1.6 'guard': Drive stopped this device – nothing goes up
    if (m.guard && m.guard.locked) {
      this._guard = { locked: true, incident: m.guard.incident || null };
      this._emit(true);
      this._recheckGuard(); // the page learns it too (DriveService 'guard')
      throw new SyncStop('guard_locked');
    }
    return m;
  }

  /** Can this Drive do `name` (Drive 1.5 features)? false on older Drives or errors. */
  async _has(name) {
    if (!this.api || typeof this.api.has !== 'function') return false;
    try { return !!(await this.api.has(name)); } catch { return false; }
  }

  /** This PC's own device id for Drive 1.5 ('pc-' + the short device key, or random), kept in the settings. */
  _deviceId() {
    const s = this._cfg.settings;
    if (s.deviceId) return s.deviceId;
    const key = this._deviceKey();
    s.deviceId = key && /^[A-Za-z0-9]{4,32}$/.test(key) ? `pc-${key.toLowerCase()}` : `pc-${crypto.randomBytes(8).toString('hex')}`;
    this._save();
    return s.deviceId;
  }

  /**
   * Drive 1.5 ('devices'): PUT devices/<id> → the device with its folder Meine Dateien ›
   * Geräte › <Name> (Drive makes it and keeps names unique per person). At most every 30 minutes.
   * null on older Drives.
   */
  async _registerDevice() {
    if (!(await this._has('devices'))) return null;
    if (this._devReg && this.now() - this._devReg.at < 30 * 60 * 1000 && this._devReg.device.folder) return this._devReg.device;
    const s = this._cfg.settings;
    const device = await this.api.putDevice(this._deviceId(), { name: s.deviceName || S.deviceName(this._host()), platform: 'windows', version: this.appVersion });
    this._devReg = { device, at: this.now() };
    return device;
  }

  /**
   * Drive 1.5 ('devices'): tells Drive the folders of this PC (portal "Geräte") – when the list
   * changed, else at most every 30 minutes. Failures only go to the log.
   */
  async _reportFolders({ force = false } = {}) {
    try {
      if (!this._cfg.folders.length && !force) return;
      if (!(await this._has('devices'))) return;
      const scope = this._scopeKey();
      const list = this._cfg.folders.filter((f) => !f.scope || f.scope === scope)
        .map((f) => ({ localPath: f.path, mode: f.mode, nodeId: f.target.nodeId || null, lastBackup: f.lastSyncAt || null }));
      const key = JSON.stringify(list.map((f) => [f.localPath, f.mode, f.nodeId]));
      if (!force && key === this._devReport.key && this.now() - this._devReport.at < 30 * 60 * 1000) return;
      const dev = await this._registerDevice();
      if (!dev) return;
      await this.api.putDeviceFolders(dev.id, list);
      this._devReport = { key, at: this.now() };
    } catch (err) {
      this.log.info(`Drive devices: folders not reported (${drive.errorCode(err)})`);
    }
  }

  /** The Drive folder: "Abgleichen" — the one picked; "Nur sichern" — Meine Dateien › Geräte › <PC> › <name> (made). */
  async _ensureTarget(ctx) {
    const { f, st } = ctx;
    if (f.mode === 'sync') {
      if (st.rootId !== f.target.nodeId) Object.assign(st, freshState(st.scope), { rootId: f.target.nodeId });
      try {
        await this._noteTarget(f, await this.api.nodeAbove(f.target.nodeId), ctx.me && ctx.me.areas);
      } catch (err) {
        if (err && err.status === 404) throw new DriveError('Drive folder gone', { code: 'target_gone' });
        throw err;
      }
      return;
    }
    if (f.target.nodeId) {
      try {
        const at = await this.api.nodeAbove(f.target.nodeId);
        const n = at.node;
        if (n.isDir && !n.deleted) {
          if (st.rootId !== n.id) Object.assign(st, freshState(st.scope), { rootId: n.id });
          await this._noteTarget(f, at, ctx.me && ctx.me.areas);
          return;
        }
      } catch (err) {
        if (!(err && err.status === 404)) throw err;
      }
    }
    // Drive 1.5: below the device's own folder (Meine Dateien › Geräte › <Name>, unique per person)
    const dev = await this._registerDevice().catch((err) => {
      this.log.info(`Drive devices: not registered (${drive.errorCode(err)}) – the folder is made by name`);
      return null;
    });
    if (dev && dev.folder) {
      const leaf = f.remoteName || 'Ordner';
      const find = async () => (await this.api.childrenAll(dev.folder.id)).find((n) => n.isDir && !n.deleted && !n.encrypted && S.keyOf(n.name) === S.keyOf(leaf)) || null;
      let n = await find();
      if (!n) {
        try {
          n = await this.api.mkdir(dev.folder.id, leaf, { rename: false });
        } catch (err) {
          if (!(err && err.status === 409)) throw err;
          n = await find();
        }
      }
      if (!n || !n.isDir) throw new DriveError('a file is in the way', { code: 'exists' });
      f.target = { nodeId: n.id, areaId: n.areaId || dev.folder.areaId, label: ['Meine Dateien', S.DEVICES_FOLDER, dev.name || dev.folder.name, leaf].join(' › '), name: n.name || null, area: null };
      this._save();
      Object.assign(st, freshState(st.scope), { rootId: n.id, base: st.rootId ? {} : st.base });
      return;
    }
    // Made (again): Meine Dateien › Geräte › <PC> › <name>
    const m = await this._me(ctx);
    const mine = m.areas.find((a) => a.kind === 'mine' && a.writable);
    if (!mine) throw new DriveError('no own area', { code: 'no_area' });
    const segs = [S.DEVICES_FOLDER, this._cfg.settings.deviceName || S.deviceName(this._host()), f.remoteName || 'Ordner'];
    let parent = mine.rootId;
    let rel = '';
    for (const seg of segs) {
      rel = S.joinRel(rel, seg);
      let n = await this.api.byPath(mine.id, rel);
      if (!n) {
        try {
          n = await this.api.mkdir(parent, seg, { rename: false });
        } catch (err) {
          if (!(err && err.status === 409)) throw err;
          n = await this.api.byPath(mine.id, rel);
        }
      }
      if (!n || !n.isDir) throw new DriveError('a file is in the way', { code: 'exists' });
      parent = n.id;
    }
    f.target = { nodeId: parent, areaId: mine.id, label: ['Meine Dateien', ...segs].join(' › '), name: segs[segs.length - 1], area: mine.label };
    this._save();
    Object.assign(st, freshState(st.scope), { rootId: parent, base: st.rootId ? {} : st.base });
  }

  /** Drive's side: the whole tree (first run) or the change log since the cursor → anything new? */
  async _pullRemote(ctx) {
    const { st } = ctx;
    if (!st.tree || st.cursor === null) {
      const m = await this._me(ctx);
      const cursor = m.latest || 0;
      st.tree = await this._scanRemote(st.rootId);
      st.cursor = cursor;
      return true;
    }
    // what went up after the last look at the log: was it put back since?
    if (st.top > st.cursor && (await this.api.changes(st.top, { limit: 1 })).reset) return this._pullAnew(ctx);
    let touched = false;
    for (let round = 0; round < 200; round++) {
      const page = await this.api.changes(st.cursor, { limit: 1000 });
      const r = S.applyChanges(st.tree, st.rootId, page.changes);
      if (page.reset) return this._pullAnew(ctx);
      if (r.rootGone) {
        st.tree = null;
        st.cursor = null;
        throw new DriveError('Drive folder gone', { code: 'target_gone' });
      }
      for (const id of r.rescan) {
        const sub = await this._scanRemote(id);
        Object.assign(st.tree, sub);
      }
      touched = touched || r.touched;
      st.cursor = page.next;
      if (!page.more) break;
    }
    return touched;
  }

  /** Drive is on an older state: noted before the position in the log moves on (Drive says it only to the old one). */
  async _pullAnew(ctx) {
    Object.assign(ctx.st, { older: true, tree: null, cursor: null, top: null });
    await this._writeState(ctx.f.id);
    this.log.warn('Drive sync: Drive is on an older state (a backup was put back) – both sides are compared anew');
    return this._pullRemote(ctx);
  }

  /** Every node below `rootId` → tree. */
  async _scanRemote(rootId) {
    const tree = {};
    const dirs = [rootId];
    let count = 0;
    while (dirs.length) {
      const id = dirs.shift();
      for (const n of await this.api.childrenAll(id)) {
        // Drive 1.9: vault folders and their content are never synced (opaque names, ciphertext); Drive 1.32: nor a
        // placeholder (`local`, a vault folder whose content lies only on one device)
        if (n.deleted || n.encrypted || n.local) continue;
        tree[n.id] = S.slimNode(n);
        if (n.isDir) dirs.push(n.id);
        if (++count > 500000) throw new DriveError('too many files', { code: 'too_many_files' });
      }
    }
    return tree;
  }

  /** This PC's side → Map key → { path, dir, size, mtime } (left-out files counted in rt.skipped). */
  async _scanLocal(ctx) {
    const { root, rt } = ctx;
    const settings = this._cfg.settings;
    const out = new Map();
    const unreadable = [];
    const left = new Set(); // here, but left out
    const unsure = [];      // here, but not looked at: they (and what is below) stay as they are on both sides
    const failed = [];      // … those of them that could not be read (no links)
    const named = new Map(); // left out for the name: key → path
    const here = new Map();  // … key → { dir, abs, size, mtime, id }
    let skipped = 0;
    let bytes = 0;
    let files = 0;
    const walk = async (abs, rel) => {
      let entries;
      try {
        entries = await fs.promises.readdir(abs, { withFileTypes: true });
      } catch (err) {
        if (!rel) throw new DriveError('folder unreadable', { code: 'folder_missing' });
        unreadable.push(S.keyOf(rel));
        return;
      }
      for (const e of entries) {
        const r = S.joinRel(rel, e.name.normalize('NFC'));
        if (e.isSymbolicLink()) { unsure.push(S.keyOf(r)); continue; }
        if (e.isDirectory()) {
          const why = S.excluded(r, { dir: true }, settings);
          if (why) {
            skipped++;
            if (why === 'name') {
              named.set(S.keyOf(r), r);
              here.set(S.keyOf(r), { dir: true, name: e.name, abs: path.join(abs, e.name), id: await idOf(path.join(abs, e.name)) });
            }
            continue;
          }
          out.set(S.keyOf(r), { path: r, dir: true, size: 0, mtime: 0 });
          await walk(path.join(abs, e.name), r);
        } else if (e.isFile()) {
          let s;
          try { s = await fs.promises.stat(path.join(abs, e.name)); } catch { unsure.push(S.keyOf(r)); failed.push(S.keyOf(r)); rt.dirty = true; continue; }
          const why = S.excluded(r, { dir: false, size: s.size }, settings) || (s.size === 0 && !ctx.emptyOk ? 'empty' : null);
          if (why) { left.add(S.keyOf(r)); if (why !== 'temp') skipped++; if (why === 'name') { named.set(S.keyOf(r), r); here.set(S.keyOf(r), { dir: false, name: e.name, size: s.size, mtime: Math.floor(s.mtimeMs), id: await idOf(path.join(abs, e.name)) }); } continue; }
          files++;
          bytes += s.size;
          out.set(S.keyOf(r), { path: r, dir: false, size: s.size, mtime: Math.floor(s.mtimeMs) });
        } else unsure.push(S.keyOf(r));
      }
    };
    await walk(root, '');
    await this._findApart(ctx, out, here, { dirs: unreadable, unsure });
    await this._stillThere(ctx);
    rt.skipped = skipped;
    rt.files = files;
    rt.bytes = bytes;
    return { local: out, unread: { dirs: unreadable, unsure, failed, left, skipped, named, here } };
  }

  /**
   * The list of what is still to fetch, compared with both sides: a file that moved in Drive is fetched to its new place,
   * one that is gone there or here already goes off the list.
   */
  _settleOwed(ctx, local, remote, unread) {
    const { st } = ctx;
    if (!Object.keys(st.owed).length) return;
    const at = new Map();
    for (const [k, r] of remote) at.set(r.nodeId, k);
    const next = {};
    for (const [k, o] of Object.entries(st.owed)) {
      const key = at.has(o.nodeId) ? at.get(o.nodeId) : k;
      const r = remote.get(key);
      if (!r || r.dir !== o.dir || !S.isInside(r.path)) {
        if (o.undo) this._holdBack(ctx, local, unread, S.keyOf(o.pc));
        continue;
      }
      if (!o.undo && local.has(key) && !unseen(unread, key)) continue;
      if (S.excluded(r.path, { dir: r.dir }, this._cfg.settings) === 'name') {
        // renamed in Drive to what does not come to this PC: nothing of the person's was deleted here
        if (o.undo) this._holdBack(ctx, local, unread, S.keyOf(o.pc));
        else delete st.base[k];
        continue;
      }
      // another file of the same name in Drive now
      if (r.nodeId !== o.nodeId) Object.assign(o, { nodeId: r.nodeId, rev: r.rev, size: r.size, mtime: r.mtime, sha256: r.sha256 });
      o.path = r.path;
      next[key] = o;
    }
    st.owed = next;
  }

  /** The PC's file that has nothing in Drive after "Rückgängig machen": not uploaded while unchanged. */
  _holdBack(ctx, local, unread, key) {
    const { st } = ctx;
    if (unseen(unread, key)) {
      st.unseen = [...new Set([...st.unseen, key])];
      delete st.base[key];
      return;
    }
    const l = local.get(key);
    if (!l || l.dir) return;
    st.quarantine[key] = { size: l.size, mtime: l.mtime };
    delete st.base[key];
  }

  /** The folder above a held-back file (or one still to be replaced) has another name or place now: held back there. */
  _followHeld(ctx, local, remote, unread) {
    const { st } = ctx;
    const went = [];
    const look = (k, was) => { if (was && !local.has(k) && !unseen(unread, k) && !unread.left.has(k)) went.push([S.baseName(k), was]); };
    for (const [k, q] of Object.entries(st.quarantine)) look(k, q);
    for (const o of Object.values(st.owed)) if (o.undo) look(S.keyOf(o.pc), o.bad);
    if (!went.length) return;
    for (const [k, l] of local) {
      if (l.dir || st.base[k] || st.quarantine[k] || remote.has(k)) continue;
      const name = S.baseName(k);
      if (went.some(([n, w]) => n === name && w.size === l.size && w.mtime === l.mtime)) this._holdBack(ctx, local, unread, k);
    }
  }

  /** What could not be looked at when "Rückgängig machen" was noted: what is new there is held back once it can be. */
  _holdUnseen(ctx, local, remote, unread) {
    const { st } = ctx;
    if (!st.unseen.length) return;
    const seen = st.unseen.filter((u) => !unseen(unread, u));
    st.unseen = st.unseen.filter((u) => unseen(unread, u));
    for (const u of seen) for (const [k, l] of local) if (!l.dir && S.under(k, u) && !st.base[k] && !remote.has(k)) this._holdBack(ctx, local, unread, k);
  }

  /**
   * The views the planner sees: what is left out goes from all three (it stays as it is on both sides), and what this PC
   * could not look at or still has to get back after "Rückgängig machen". keep: those of them both sides had; owed: what
   * is to be fetched.
   */
  _views(ctx, local, unread) {
    const settings = this._cfg.settings;
    const { st, f } = ctx;
    const all = S.remoteByPath(st.tree, st.rootId);
    this._settleOwed(ctx, local, all, unread);
    this._holdUnseen(ctx, local, all, unread);
    const back = new Set();
    for (const [k, o] of Object.entries(st.owed)) if (o.undo) { back.add(k); back.add(S.keyOf(o.pc)); }
    const parted = Object.keys(st.parted).filter((k) => all.has(k) && !local.has(k));
    const apart = [];
    const told = new Set(); // each name on the PC once, also where it may be one of several
    for (const k of parted) {
      const p = st.parted[k].find((x) => !told.has(x.key));
      if (p) { told.add(p.key); apart.push({ pc: p.name, drive: S.baseName(st.base[k].path) }); }
    }
    const out = (k) => unread.left.has(k) || back.has(k) || parted.some((u) => S.under(k, u)) || unread.unsure.some((u) => S.under(k, u));
    const big = new Set(); // in Drive, but left out now
    const named = new Map(unread.named);
    let more = 0;
    const remote = new Map();
    const sync = f.mode === 'sync';
    const was = new Map(sync ? Object.entries(st.base).map(([k, e]) => [e.nodeId, k]) : []);
    const outDirs = new Set(); // folders of Drive that are left out, with all that is in them
    // a device's name does not come to this PC; what both sides have already goes on as it was
    const device = (rel) => S.devicePaths(rel).some((p) => !local.has(S.keyOf(p)) && !st.base[S.keyOf(p)]);
    for (const [k, r] of all) {
      const above = outDirs.has(S.parentOf(k));
      const why = above ? 'above' : S.excluded(r.path, { dir: r.dir, size: r.size }, settings) || (sync && device(r.path) ? 'name' : null);
      if (why || (!r.dir && !r.size && !ctx.emptyOk)) {
        if (r.dir) outDirs.add(k);
        if (sync && st.base[k]) big.add(k);
        // it has such a name only since it was renamed in Drive: the PC keeps it under the old one
        if (sync && was.has(r.nodeId) && !all.has(was.get(r.nodeId))) {
          const old = was.get(r.nodeId);
          big.add(old);
          if (!above && local.has(old)) apart.push({ pc: S.baseName(local.get(old).path), drive: S.baseName(r.path) });
        }
        if (sync && why === 'name' && !named.has(k)) { named.set(k, r.path); more++; }
        continue;
      }
      if (!out(k)) remote.set(k, r);
    }
    ctx.rt.skipped = unread.skipped + more;
    ctx.rt.named = [...named.values()].map((p) => S.baseName(p));
    ctx.rt.apart = apart;
    ctx.rt.waits = Object.entries(st.owed).filter(([k, o]) => !o.dir && parted.some((u) => S.under(k, u))).length;
    const base = {};
    const keep = [...back];
    for (const [k, e] of Object.entries(st.base)) {
      if (S.excluded(e.path, { dir: e.dir, size: e.size }, settings)) continue;
      if (out(k) || big.has(k)) { keep.push(k); continue; }
      // a folder the PC could not read: its files count as unchanged
      if (unread.dirs.some((u) => S.under(k, u))) { if (!local.has(k)) local.set(k, { path: e.path, dir: e.dir, size: e.size, mtime: e.mtime }); }
      base[k] = e;
    }
    this._followHeld(ctx, local, all, unread);
    // held back after "Rückgängig machen" (not uploaded while unchanged)
    const view = new Map();
    for (const [k, l] of local) if (!out(k) && !big.has(k)) view.set(k, l);
    for (const [k, q] of Object.entries(st.quarantine || {})) {
      if (unseen(unread, k) || unread.left.has(k)) continue; // here, only not to be looked at now
      const l = local.get(k);
      // it may be one of those that could not be looked at, or in a folder that is left out for its name
      if (!l && !st.base[k] && (unread.failed.length || unread.dirs.length || [...unread.here.values()].some((h) => h.dir))) continue;
      if (!l || l.dir || l.size !== q.size || l.mtime !== q.mtime || st.base[k]) { delete st.quarantine[k]; continue; }
      view.delete(k);
    }
    ctx.rt.held = Object.keys(st.quarantine).filter((k) => local.has(k) || unseen(unread, k) || unread.left.has(k)).length;
    return { base, local: view, remote, keep, owed: Object.keys(st.owed).filter((k) => !st.owed[k].undo) };
  }

  /**
   * What the person gave a name on this PC that does not go to Drive: Drive keeps it under the old one. Noted in the state
   * (`parted`: old key → what it is now; all of them where several look the same, by size and time) when it is found
   * unchanged (a folder: see sameFolder), and true as long as one of them is there, also when it is changed
   * then. Only what was not there in the run before (`outside`) can be it: a copy of long ago is not.
   */
  async _findApart(ctx, local, here, unread) {
    const { st } = ctx;
    const next = {};
    const gone = (k) => !!st.base[k] && !local.has(k);
    // a folder by what is in it: one file as it was, or half of the names (some may have been changed or deleted since)
    const sameFolder = (k, mine, bad, inside) => {
      if (bad.some((o) => { const s = inside.get(S.keyOf(o.pc).slice(k.length + 1)); return s && s.size === o.bad.size && s.mtime === o.bad.mtime; })) return true;
      const pairs = mine.map((x) => [st.base[x], inside.get(x.slice(k.length + 1))]).filter(([, s]) => s);
      return pairs.some(([b, s]) => b.size > 0 && s.size === b.size && s.mtime === b.mtime) || (pairs.length > 0 && 2 * pairs.length >= mine.length);
    };
    const known = new Set(Object.values(st.parted).flat().map((p) => p.key)); // by their names
    const taken = new Set(known);
    for (const [k, list] of Object.entries(st.parted)) {
      if (!gone(k)) continue;
      const still = [];
      for (const p of list) {
        if (unseen(unread, p.key)) { still.push(p); continue; } // not to be looked at now: as it was
        const hk = here.has(p.key) ? p.key : p.id ? [...here.keys()].find((x) => !known.has(x) && here.get(x).id === p.id && here.get(x).dir === st.base[k].dir) : null;
        if (!hk) continue;
        still.push({ key: hk, id: here.get(hk).id || p.id, name: here.get(hk).name });
        taken.add(hk);
      }
      if (still.length) next[k] = still;
    }
    const seen = new Set(st.outside);
    const fresh = [...here].filter(([hk]) => !seen.has(hk) && !taken.has(hk));
    if (fresh.length) {
      const missing = Object.keys(st.base).filter((k) => gone(k) && !next[k] && !unseen(unread, k)).sort((a, b) => a.length - b.length);
      const dirs = new Map(); // what is in such a folder, read once
      for (const k of missing) {
        if (Object.keys(next).some((x) => S.under(k, x))) continue;
        const b = st.base[k];
        const mine = b.dir ? missing.filter((x) => x !== k && S.under(x, k) && !st.base[x].dir && !st.owed[x]) : [];
        // what still waits to be replaced after "Rückgängig machen", as it was then
        const bad = b.dir ? Object.values(st.owed).filter((o) => o.undo && o.bad && S.under(S.keyOf(o.pc), k)) : [];
        if (b.dir && !mine.length && !bad.length) continue;
        for (const [hk, h] of fresh) {
          if (h.dir !== b.dir) continue;
          if (h.dir && !dirs.has(hk)) dirs.set(hk, await filesIn(h.abs));
          const same = h.dir
            ? sameFolder(k, mine, bad, dirs.get(hk))
            : h.size === b.size && h.mtime === b.mtime;
          // several that went, or several that came, may look the same: not sure which is which, Drive keeps them all
          if (same) (next[k] = next[k] || []).push({ key: hk, id: h.id, name: h.name });
        }
      }
    }
    st.parted = next;
    st.outside = [...new Set([...here.keys(), ...st.outside.filter((k) => unseen(unread, k))])].slice(0, 10000);
  }

  /** A move of a folder takes along what is noted below it. */
  _moveParted(ctx, fromKey, to) {
    const at = (k) => (S.under(k, fromKey) ? S.keyOf(to) + k.slice(fromKey.length) : k);
    ctx.st.parted = Object.fromEntries(Object.entries(ctx.st.parted).map(([k, list]) => [at(k), list.map((p) => ({ ...p, key: at(p.key) }))]));
  }

  /** What is to come back from Drive is not going to be deleted there: a delete it waits for is called off. */
  async _callOff(ctx) {
    const { st } = ctx;
    const owed = Object.keys(st.owed);
    if (!owed.length) return;
    for (const [k, p] of Object.entries(st.pending)) {
      if (!owed.some((x) => S.under(x, k))) continue;
      if (p.server && p.nodeId) {
        try { await this.api.unmark(p.nodeId); } catch (err) { if (!(err && err.status === 404)) throw err; }
      }
      delete st.pending[k];
    }
  }

  async _reconcile(ctx) {
    const { f, st, rt } = ctx;
    let { local, unread } = await this._scanLocal(ctx);
    // after "Rückgängig machen" (Drive 1.6 'guard'): the files come back from Drive first
    if (f.undo || st.undo) await this._listUndo(ctx, local, unread);
    if (Object.values(st.owed).some((o) => o.undo)) {
      const all = S.remoteByPath(st.tree, st.rootId);
      this._settleOwed(ctx, local, all, unread);
      this._followHeld(ctx, local, all, unread);
      await this._callOff(ctx);
      await this._fetchUndo(ctx);
      ({ local, unread } = await this._scanLocal(ctx));
    }
    if (st.older) await this._compareAnew(ctx, local);
    // Moves first (as moves: nothing is uploaded or downloaded again)
    for (let round = 0; round < 50; round++) {
      const v = this._views(ctx, local, unread);
      // what is still to be fetched was not moved
      const known = { ...v.base };
      for (const k of v.owed) delete known[k];
      const moves = S.planMoves({ base: known, local: v.local, remote: v.remote, mode: f.mode });
      if (!moves.length) break;
      let moved = false;
      for (const m of moves) {
        this._check(f);
        const ok = m.op === 'moveRemote' ? await this._moveRemote(ctx, m) : await this._moveLocal(ctx, m);
        if (ok && m.op === 'moveLocal') local = rebaseMap(local, m.fromKey, m.to);
        moved = moved || ok;
      }
      if (!moved) break;
    }

    const v = this._views(ctx, local, unread);
    await this._callOff(ctx);
    // after a time travel ("Nur sichern"): the PC's files go up again where Drive has another one now
    const reassert = f.mode === 'backup' && st.reassert === true;
    const p = S.plan({ mode: f.mode, base: v.base, local: v.local, remote: v.remote, restoreDeleted: rt.restore, reassert, owed: v.owed, keep: v.keep });
    let actions = p.actions;
    if (st.older && !(await this._olderGoes(ctx, actions, v))) return;
    const isDelete = (a) => a.op === 'trashRemote' || (a.op === 'pendingDelete' && !st.pending[a.key]);
    const deletes = actions.filter(isDelete).reduce((n, a) => n + (a.files || 0), 0);
    // The same guard the other way: many files gone in Drive at once (or a Drive answer that lost a
    // folder) must not empty the PC folder without asking.
    const driveDeletes = actions.filter((a) => a.op === 'deleteLocal').reduce((n, a) => n + (a.files || 0), 0);
    const massPc = S.massDelete(deletes, p.files);
    const massDrive = S.massDelete(driveDeletes, p.files);
    // a time travel of this person (Drive 1.7) moved many files into Drive's trash: no question for that run
    const tt = rt.timeTravel && ctx.started >= rt.timeTravel && this.now() - rt.timeTravel < 30 * 60 * 1000;
    if (rt.timeTravel && ctx.started >= rt.timeTravel) rt.timeTravel = 0;
    // another folder in its place (another disk under the same letter, a new one of the same name), or not known yet whether
    // it is the one of the last run (a state of an older version): asked however few
    const other = deletes > 0 && !!ctx.place && st.place !== ctx.place;
    // asked and not answered yet: still a question when there are fewer now
    const open = st.asked;
    // the answer „Löschen übertragen“ is for the files the question was about: not for the other direction, nor for others
    const gone = { pc: new Set(), drive: new Set() };
    for (const a of actions) {
      const to = isDelete(a) ? gone.pc : a.op === 'deleteLocal' ? gone.drive : null;
      if (!to) continue;
      if (!a.dir) { to.add(a.key); continue; }
      for (const [k, x] of a.op === 'deleteLocal' ? v.local : v.remote) if (!x.dir && S.under(k, a.key)) to.add(k);
    }
    const yes = rt.allowDeletes;
    const covered = (from) => yes === true || (!!yes && [...gone[from]].every((k) => yes[from].has(k)));
    const ok = { pc: covered('pc'), drive: covered('drive') };
    const ask = !rt.restore && ((!ok.pc && deletes > 0 && (open || massPc || other)) || (!ok.drive && driveDeletes > 0 && (open || (massDrive && !tt))));
    if (ask) {
      // what waits for the answer stays as it is on both sides, also the few of the other direction
      const waits = { pc: ok.pc ? 0 : deletes, drive: ok.drive ? 0 : driveDeletes };
      actions = actions.filter((a) => !(!ok.pc && isDelete(a)) && !(!ok.drive && a.op === 'deleteLocal'));
      st.asked = true;
      const from = waits.drive && (!waits.pc || (massDrive && !massPc && !other)) ? 'drive' : 'pc';
      const also = waits[from === 'pc' ? 'drive' : 'pc']; // so many in the other direction
      rt.asks = { pc: ok.pc ? new Set() : gone.pc, drive: ok.drive ? new Set() : gone.drive };
      rt.confirm = { count: waits[from], total: p.files, from, ...(also ? { also } : {}), sum: sumOf(rt.asks) };
      this.log.info(`Drive sync: ${deletes} of ${p.files} files deleted on this PC, ${driveDeletes} in Drive — waiting for the person`);
    } else {
      rt.confirm = null;
      st.asked = false;
    }
    if (ctx.place && (!ask || ok.pc)) st.place = ctx.place;
    rt.allowDeletes = false;
    if (rt.restore) {
      rt.restore = false;
      await this._noteRestore(ctx, v, actions);
    }

    // Ransomware: many existing files changed into encrypted-looking content (or renamed to a
    // ransomware extension) → nothing of this run goes to Drive; the person decides.
    if (!rt.allowSuspect) {
      const sus = await this._suspicious(ctx, actions, v);
      if (sus.trip) {
        rt.suspect = { count: sus.count, sample: sus.sample, why: sus.why };
        rt.total = 0;
        rt.done = 0;
        this.log.warn(`Drive sync: ${sus.count} files changed in an unusual way (${sus.why}) — nothing uploaded, waiting for the person`);
        rt.pendingDeletes = Object.keys(st.pending).length;
        return;
      }
    }
    rt.suspect = null;
    rt.allowSuspect = false;

    // small files first: where the free space is short, it is the smallest one that is tried
    const loaded = actions.filter(isLoad).sort((a, b) => (a.size || 0) - (b.size || 0));
    actions = actions.map((a) => (isLoad(a) ? loaded.shift() : a));

    const transfers = actions.filter((a) => a.op === 'upload' || a.op === 'download' || a.op === 'merge');
    rt.total = transfers.length;
    rt.done = 0;
    rt.reason = transfers.length ? 'transfer' : null;
    this._emit();
    // a new file that did not go up may be one of those that went, under another name: these stay in Drive until it is there
    const unseenNames = new Set(unread.failed.filter((k) => !st.base[k]).map((k) => S.baseName(k)));
    const unsent = (a) => {
      if (unseenNames.size && Object.entries(v.base).some(([k, b]) => !b.dir && S.under(k, a.key) && unseenNames.has(S.baseName(k)))) return true;
      const waiting = transfers.filter((u) => u.op === 'upload' && !u.nodeId && !st.base[u.key]).map((u) => v.local.get(u.key)).filter(Boolean);
      return waiting.length > 0 && Object.entries(v.base).some(([k, b]) => !b.dir && S.under(k, a.key) && waiting.some((l) => l.size === b.size && l.mtime === b.mtime));
    };
    for (const a of actions) {
      this._check(f);
      if ((a.op === 'trashRemote' || a.op === 'pendingDelete') && unsent(a)) { rt.dirty = true; continue; }
      const loads = isLoad(a);
      if (loads && ctx.full) { rt.done++; continue; }
      const room = loads ? await this._room(ctx, a) : null;
      if (room === 'no') { this._waits(ctx); continue; }
      try {
        await this._do(ctx, a);
        if (room === 'try') rt.hintWrong = true; // the drive names less than there is
        if (loads) rt.full = null;
      } catch (err) {
        if (err instanceof SyncStop || isNetwork(err) || isLocked(err) || err.code === 'folder_missing') throw err;
        if (loads && isFull(err)) {
          // what goes to Drive still does
          await this._noRoom(ctx, room);
          this._waits(ctx);
          continue;
        }
        if (SC.isRefusal(err.code)) {
          // blocked by the virus scan: not a failure of the run (the next one does not try it again while it is)
          rt.blocked++;
          rt.blockedName = S.baseName(a.path || a.key);
          this.log.info(`Drive sync: a file is blocked by the virus scan (${err.code})`);
          if (a.op === 'download' || a.op === 'merge') { rt.done++; rt.current = null; this._emit(); }
          continue;
        }
        rt.failed++;
        rt.failure = { name: S.baseName(a.path || a.key), code: codeOf(err) };
        this.log.info(`Drive sync: ${a.op} of a file failed (${rt.failure.code})`);
      }
      if (a.op === 'upload' || a.op === 'download' || a.op === 'merge') { rt.done++; rt.current = null; this._emit(); }
      if (++ctx.actions % this.timing.saveEvery === 0) await this._writeState(f.id).catch(() => {});
    }
    rt.pendingDeletes = Object.keys(st.pending).length;
    if (reassert && !rt.failed) st.reassert = false;
  }

  /** Drive is on an older state: what was agreed with the newer one goes, also the deletes that were to follow. */
  async _compareAnew(ctx, local) {
    const { st } = ctx;
    st.base = S.stillAgreed(st.base, local, S.remoteByPath(st.tree, st.rootId));
    for (const p of Object.values(st.pending)) {
      if (!p.server || !p.nodeId) continue;
      try { await this.api.unmark(p.nodeId); } catch (err) { if (!(err && err.status === 404)) throw err; }
    }
    st.pending = {};
    st.parted = Object.fromEntries(Object.entries(st.parted).filter(([k]) => st.base[k]));
  }

  /** Few files: they go at once. Many: the person is asked, and until then nothing moves. → go on with the run? */
  async _olderGoes(ctx, actions, v) {
    const { st, rt } = ctx;
    const n = { up: 0, down: 0, both: 0 };
    for (const a of actions) {
      if (a.op === 'upload') n.up++;
      if (a.op === 'download') n.down++;
      if (a.op !== 'merge') continue;
      const l = v.local.get(a.key);
      const same = l && l.size === a.size && a.sha256 && (await this._hash(ctx, this._abs(ctx, a.path), l.size).catch(() => null)) === a.sha256;
      if (!same) n.both++;
    }
    const total = new Set([...v.local, ...v.remote].filter(([, x]) => !x.dir).map(([k]) => k)).size;
    if (!rt.allowOlder && S.massDelete(n.up + n.down + n.both, total)) {
      rt.older = { ...n, total };
      rt.total = 0;
      rt.done = 0;
      this.log.info(`Drive sync: after the older state of Drive ${n.up} files would go up, ${n.down} come down, ${n.both} exist twice — waiting for the person`);
      return false;
    }
    rt.older = null;
    rt.allowOlder = false;
    st.older = false;
    return true;
  }

  /** Bytes free where the folder lies, or null (unknown, or a drive that does not answer). */
  async _free(ctx) {
    if (ctx.mute) return null; // it did not answer before: not asked again in this run
    let timer;
    try {
      const late = new Promise((r) => { timer = setTimeout(() => { ctx.mute = true; r(null); }, this.timing.statfsMs); });
      const s = await Promise.race([this.statfs(ctx.root), late]);
      const n = s ? Number(s.bavail) * Number(s.bsize) : NaN;
      return Number.isFinite(n) ? n : null;
    } catch { return null; } finally { clearTimeout(timer); }
  }

  /**
   * Is there room for a file that is to be loaded? 'yes' | 'no' | 'try'. Asked before, so a full disk costs no data. The free
   * bytes are a hint only: some network and cloud drives name 0 or too little. So where they say no, one file per pause is tried
   * all the same ('try'); if that works, the hint is not asked for this folder any more.
   * After a write that failed although there seemed to be room (a quota) nothing is loaded until there is more, or the pause is
   * over. „Jetzt abgleichen“ ends both pauses.
   */
  async _room(ctx, a) {
    const { rt } = ctx;
    const free = await this._free(ctx);
    if (rt.full && this.now() < rt.full.until && (free === null || rt.full.free === null || free <= rt.full.free)) { ctx.full = true; return 'no'; }
    if (rt.hintWrong || free === null || !Number.isFinite(a.size) || a.size <= free) return 'yes';
    if (rt.probe && this.now() < rt.probe.until) return 'no';
    rt.probe = this._pause(rt.probe);
    return 'try';
  }

  _pause(before) {
    const times = before ? before.times + 1 : 1;
    return { times, until: this.now() + Math.min(FULL_MAX_MS, FULL_MIN_MS * 2 ** (times - 1)) };
  }

  /** Writing failed for want of space. With 'try' the hint was right, smaller files may still fit. */
  async _noRoom(ctx, room) {
    if (room === 'try') return;
    ctx.full = true;
    ctx.rt.hintWrong = false;
    ctx.rt.full = { ...this._pause(ctx.rt.full), free: await this._free(ctx) };
  }

  /** A file from Drive waits for space. */
  _waits(ctx) {
    if (!ctx.noRoom) this.log.warn('Drive sync: no space left on this PC — files from Drive wait');
    ctx.noRoom = true;
    ctx.rt.done++;
    ctx.rt.current = null;
    this._emit();
  }

  /**
   * The ransomware check of a run (utils/drive-guard.js): existing files changed into high-entropy
   * content that was not high-entropy before, and new files named like a file that went plus a
   * ransomware extension → { trip, count, sample, why }. The entropies are kept for the commits.
   */
  async _suspicious(ctx, actions, v) {
    const { base, local } = v;
    ctx.entropy = ctx.entropy || new Map();
    const changed = actions.filter((a) => (a.op === 'upload' || a.op === 'merge') && base[a.key] && !base[a.key].dir);
    const fresh = actions.filter((a) => a.op === 'upload' && !base[a.key]);
    // fewer than 4 candidates can never reach a threshold (20 % of at least 20 files)
    if (changed.length + fresh.length < 4) return { trip: false, count: 0, sample: [], why: null };
    const gone = new Map(); // folder key → names of files that left the PC
    for (const [k, b] of Object.entries(base)) {
      if (b.dir || local.has(k)) continue;
      const d = S.parentOf(k);
      if (!gone.has(d)) gone.set(d, []);
      gone.get(d).push(S.baseName(k));
    }
    const list = [];
    let ent = 0;
    let ext = 0;
    for (const a of changed) {
      const e = await G.fileEntropy(this._abs(ctx, a.path));
      if (e !== null) ctx.entropy.set(a.key, e);
      if (G.suspiciousChange(a.path, e, base[a.key].ent)) { list.push({ dir: S.parentOf(a.key), name: S.baseName(a.path) }); ent++; }
    }
    for (const a of fresh) {
      if (G.ransomRename(S.baseName(a.key), gone.get(S.parentOf(a.key)))) { list.push({ dir: S.parentOf(a.key), name: S.baseName(a.path) }); ext++; }
    }
    const files = new Map();
    for (const [k, b] of Object.entries(base)) if (!b.dir) files.set(S.parentOf(k), (files.get(S.parentOf(k)) || 0) + 1);
    const r = G.guardTrips(list, (d) => files.get(d) || 0);
    return { ...r, why: ext > ent ? 'extension' : 'entropy' };
  }

  /**
   * The answer "Wiederherstellen" is noted before anything is loaded: what comes back from Drive stays on the list until it
   * is here; what was deleted in Drive counts as new on the PC, so that it goes up again whenever that is.
   */
  async _noteRestore(ctx, v, actions) {
    const { st } = ctx;
    for (const a of actions) {
      if (!v.base[a.key]) continue;
      if ((a.op === 'download' || a.op === 'mkdirLocal') && !v.local.has(a.key)) {
        st.owed[a.key] = { path: a.path, pc: a.path, dir: a.op === 'mkdirLocal', undo: false, aside: null, nodeId: a.nodeId, rev: a.rev, size: a.size || 0, mtime: a.mtime || null, sha256: a.sha256 || null };
      } else if ((a.op === 'upload' || a.op === 'mkdirRemote') && !v.remote.has(a.key)) {
        delete st.base[a.key];
        delete st.pending[a.key];
      }
    }
    await this._writeState(ctx.f.id);
    await this._callOff(ctx);
  }

  /**
   * After "Rückgängig machen": Drive has the files as they were before. Every file of the last
   * agreed state that differs on the PC (or is gone there) comes back from Drive, as it is there now — noted first,
   * whatever ends this run. Files that are new on the PC since then are held back (not uploaded).
   */
  async _listUndo(ctx, local, unread) {
    const { st, rt } = ctx;
    const remote = S.remoteByPath(st.tree, st.rootId);
    const owe = (k, r, l, pc) => { st.owed[k] = { path: r.path, pc, dir: false, undo: true, aside: null, bad: l ? { size: l.size, mtime: l.mtime } : null, nodeId: r.nodeId, rev: r.rev, size: r.size, mtime: r.mtime, sha256: r.sha256 }; };
    for (const [k, b] of Object.entries(st.base)) {
      if (b.dir) continue;
      const r = remote.get(k);
      const l = local.get(k);
      // gone in Drive (a file the incident made, trashed by the undo): the PC's copy is held back
      if (!r) { this._holdBack(ctx, local, unread, k); continue; }
      if (r.dir || (l && l.dir)) continue;
      if (l && l.size === b.size && l.mtime === b.mtime && r.nodeId === b.nodeId && r.rev === b.rev) continue;
      owe(k, r, l, l ? l.path : b.path);
    }
    // files new on the PC (not in the last agreed state): held back; where Drive has one of that name, it is Drive's that counts
    for (const [k, l] of local) {
      if (l.dir || st.base[k]) continue;
      const r = remote.get(k);
      if (!r) this._holdBack(ctx, local, unread, k);
      else if (!r.dir && !st.owed[k]) owe(k, r, l, l.path);
    }
    st.unseen = [...new Set([...st.unseen, ...unread.dirs, ...unread.failed])];
    // and what lies in a folder that is left out for its name, in case it gets a good one: all but what is as it was
    for (const [hk, h] of unread.here) {
      if (!h.dir) continue;
      const old = Object.keys(st.parted).filter((k) => st.parted[k].some((p) => p.key === hk));
      for (const [rel, x] of await filesIn(h.abs)) {
        if (!old.some((k) => { const b = st.base[S.joinRel(k, rel)]; return b && b.size === x.size && b.mtime === x.mtime; })) st.quarantine[S.joinRel(hk, rel)] = x;
      }
    }
    st.undo = false;
    try {
      await this._writeState(ctx.f.id);
    } catch (err) {
      st.undo = true;
      throw err;
    }
    ctx.f.undo = false;
    this._save();
    rt.held = Object.keys(st.quarantine).length;
  }

  /**
   * Fetches what "Rückgängig machen" still owes this PC: the version of then, also when Drive has a newer one. The PC's
   * differing bytes stay next to it as a conflict copy, held back like the new files. Nothing on the PC is overwritten
   * without a copy. What does not work now stays on the list and out of everything else.
   */
  async _fetchUndo(ctx) {
    const { st, rt } = ctx;
    const device = this._cfg.settings.deviceName || S.deviceName(this._host());
    // what lies in a folder that has another name here for now waits for it: the folder is not made a second time
    const away = Object.keys(st.parted).filter((k) => st.base[k] && st.base[k].dir);
    const list = Object.entries(st.owed).filter(([k, o]) => o.undo && !away.some((d) => S.under(k, d))).sort(([, a], [, b]) => a.size - b.size);
    // the names of the copies, noted before the first one is made
    for (const [, o] of list) {
      for (const p of new Set([o.pc, o.path])) {
        const s = await this._stat(this._abs(ctx, p));
        if (!s || !s.isFile()) continue;
        if (!o.aside || await this._stat(this._abs(ctx, o.aside))) {
          let at = this.now();
          do {
            o.aside = S.joinRel(S.parentOf(p), S.conflictName(S.baseName(p), device, at));
            at += 60000;
          } while (st.quarantine[S.keyOf(o.aside)] || await this._stat(this._abs(ctx, o.aside)));
        }
        st.quarantine[S.keyOf(o.aside)] = { size: s.size, mtime: Math.floor(s.mtimeMs) };
        break;
      }
    }
    await this._writeState(ctx.f.id);
    let back = 0;
    for (const [k, o] of list) {
      this._check(ctx.f);
      const seen = { room: null };
      try {
        if (await this._undoFile(ctx, k, o, seen)) back++;
        else if (seen.room === 'no') this._waits(ctx);
      } catch (err) {
        if (err instanceof SyncStop || isNetwork(err) || isLocked(err) || err.code === 'folder_missing') throw err;
        if (isFull(err)) { await this._noRoom(ctx, seen.room); this._waits(ctx); continue; }
        if (SC.isRefusal(err.code)) { rt.blocked++; rt.blockedName = S.baseName(o.path); continue; }
        rt.failed++;
        rt.failure = { name: S.baseName(o.path), code: codeOf(err) };
        this.log.info(`Drive sync: a file did not come back from Drive (${rt.failure.code})`);
      }
    }
    rt.current = null;
    this.log.info(`Drive sync: ${back} of ${list.length} files back from Drive`);
  }

  /** One of them → loaded? */
  async _undoFile(ctx, k, o, seen) {
    const { st, rt } = ctx;
    let there = null;
    for (const p of new Set([o.pc, o.path])) {
      if (await this._gone(ctx, p)) continue;
      const abs = this._abs(ctx, p);
      const s = await fs.promises.lstat(abs);
      if (!s.isFile()) { delete st.owed[k]; return false; } // a folder or a link of that name now: as any other difference
      const mtime = Math.floor(s.mtimeMs);
      const sha = await this._hash(ctx, abs, s.size);
      if (sha && sha === o.sha256 && p === o.path) {
        this._record(ctx, k, { ...(st.base[k] || {}), path: p, dir: false, size: s.size, mtime, sha256: sha, nodeId: o.nodeId, rev: o.rev });
        delete st.owed[k];
        return false;
      }
      there = { abs, size: s.size, mtime };
      break;
    }
    // room first: the PC's file only moves aside for one that fits
    seen.room = ctx.full ? 'no' : await this._room(ctx, o);
    if (seen.room === 'no') return false;
    if (there) {
      if (!o.aside || !(await this._gone(ctx, o.aside))) throw new DriveError('conflict copy exists', { code: 'exists' });
      await fs.promises.rename(there.abs, this._abs(ctx, o.aside));
      st.quarantine[S.keyOf(o.aside)] = { size: there.size, mtime: there.mtime };
      rt.conflicts++;
    }
    const node = st.tree && st.tree[o.nodeId];
    let version = null;
    if (node && node.rev !== o.rev) {
      const v = (await this.api.versions(o.nodeId)).versions.find((x) => x.rev === o.rev);
      if (v) version = v.id;
      else Object.assign(o, { rev: node.rev, size: node.size, mtime: node.mtime, sha256: node.sha256 }); // Drive no longer has it
    }
    await this._download(ctx, { key: k, path: o.path, nodeId: o.nodeId, rev: o.rev, size: o.size, mtime: o.mtime, sha256: o.sha256 }, { force: true, version });
    if (seen.room === 'try') rt.hintWrong = true;
    rt.full = null;
    if (S.keyOf(o.pc) !== k) delete st.base[S.keyOf(o.pc)];
    return true;
  }

  // ── Actions ──────────────────────────────────────────────

  /** Where `rel` lies on this PC; never outside the folder. */
  _abs(ctx, rel) {
    if (!S.isInside(rel)) throw new DriveError('not inside the folder', { code: 'invalid' });
    return path.join(ctx.root, ...String(rel).split('/'));
  }

  /** The Drive folder of the parent of `key` (the root for the top). */
  _parentNode(ctx, key) {
    const pk = S.parentOf(key);
    if (!pk) return ctx.st.rootId;
    const b = ctx.st.base[pk];
    if (b && b.dir && b.nodeId) return b.nodeId;
    const r = S.remoteByPath(ctx.st.tree, ctx.st.rootId).get(pk);
    if (r && r.dir) return r.nodeId;
    return null;
  }

  async _ensureParent(ctx, key, relPath) {
    const pk = S.parentOf(key);
    if (!pk) return ctx.st.rootId;
    const have = this._parentNode(ctx, key);
    if (have) return have;
    await this._mkdirRemote(ctx, { key: pk, path: S.parentOf(relPath) });
    return this._parentNode(ctx, key);
  }

  _record(ctx, key, entry) {
    ctx.st.base[key] = entry;
  }

  _forget(ctx, key) {
    for (const k of Object.keys(ctx.st.base)) if (S.under(k, key)) delete ctx.st.base[k];
    for (const k of Object.keys(ctx.st.pending)) if (S.under(k, key)) delete ctx.st.pending[k];
  }

  /**
   * A commit, only while the folder it goes to lies in the area it was: others may see it in another one. Looked at again at
   * most every 3 seconds for each folder, so many small files cost hardly more requests.
   */
  async _commit(ctx, body) {
    const seen = ctx.into.get(body.parentId);
    if (!seen || this.now() - seen > 3000) {
      this._sameArea(ctx, await this.api.node(body.parentId).catch((err) => { if (err && err.status === 404) return null; throw err; }));
      ctx.into.set(body.parentId, this.now());
    }
    ctx.sent = true;
    return this.api.commit(body);
  }

  _sameArea(ctx, node) {
    if (!node || !node.areaId || !ctx.f.target.areaId || node.areaId === ctx.f.target.areaId) return;
    ctx.movedAway = true;
    throw new SyncStop('moved_area');
  }

  _tree(ctx, node) {
    this._sameArea(ctx, node);
    if (!ctx.st.tree || !node || node.encrypted) return;
    ctx.st.tree[node.id] = S.slimNode(node);
  }

  async _do(ctx, a) {
    switch (a.op) {
      case 'mkdirRemote': return this._mkdirRemote(ctx, a);
      case 'mkdirLocal': {
        await this._stillThere(ctx);
        await fs.promises.mkdir(this._abs(ctx, a.path), { recursive: true });
        this._record(ctx, a.key, { path: a.path, dir: true, size: 0, mtime: 0, sha256: null, nodeId: a.nodeId, rev: a.rev });
        delete ctx.st.owed[a.key];
        return undefined;
      }
      case 'record': this._record(ctx, a.key, a.entry); return undefined;
      case 'forget': this._forget(ctx, a.key); return undefined;
      case 'upload': return this._upload(ctx, a);
      case 'download': return this._download(ctx, a);
      case 'merge': return this._merge(ctx, a);
      case 'deleteLocal': return this._deleteLocal(ctx, a);
      case 'trashRemote': return this._trashRemote(ctx, a);
      case 'pendingDelete': return this._pendingDelete(ctx, a);
      case 'kindClash': return this._kindClash(ctx, a);
      default: return undefined;
    }
  }

  /**
   * "Nur sichern": a file (folder) deleted on the PC stays in Drive for 30 days. Drive 1.5
   * ('deleteAfter') keeps the time (DELETE ?after=…&device=…); older Drives: the list here.
   */
  async _pendingDelete(ctx, a) {
    if (ctx.st.pending[a.key]) return;
    if (!(await this._gone(ctx, a.path))) { ctx.rt.dirty = true; return; }
    const p = { at: this.now(), nodeId: a.nodeId, path: a.path, dir: !!a.dir, server: false, deleteAt: null };
    if (ctx.deleteAfter && a.nodeId) {
      const r = await this._markRemote(a.nodeId, S.BACKUP_DELETE_DAYS * DAY / 1000);
      if (r) Object.assign(p, { server: true, deleteAt: r.deleteAt || this.now() + S.BACKUP_DELETE_DAYS * DAY });
    }
    ctx.st.pending[a.key] = p;
  }

  /** DELETE nodes/<id>?after=<s>&device=<id> → { deleteAt } | null when the node is gone (404). */
  async _markRemote(nodeId, seconds) {
    const after = Math.max(60, Math.round(seconds));
    try {
      const r = await this.api.trash(nodeId, { after, device: this._deviceId() });
      return { deleteAt: r.deleteAt || this.now() + after * 1000 };
    } catch (err) {
      if (err && err.status === 404) return null;
      throw err;
    }
  }

  /** Calls off the delayed deletes Drive keeps for this folder (removing the folder deletes nothing). */
  async _unmarkAll(f) {
    if (!this.dir) return;
    let st = this._states.get(f.id);
    if (!st) {
      try { st = parseState(JSON.parse(await fs.promises.readFile(this._statePath(f.id), 'utf8'))); } catch { st = null; }
    }
    const list = st ? Object.values(st.pending).filter((p) => p.server && p.nodeId) : [];
    for (const p of list.slice(0, 5000)) {
      try { await this.api.unmark(p.nodeId); } catch (err) { if (!(err && (err.status === 404 || err.status === 400))) throw err; }
    }
  }

  async _mkdirRemote(ctx, a) {
    const parentId = await this._ensureParent(ctx, a.key, a.path);
    if (!parentId) throw new DriveError('parent missing', { code: 'parent_missing' });
    const name = S.baseName(a.path);
    let node;
    try {
      node = await this.api.mkdir(parentId, name, { rename: false });
    } catch (err) {
      if (!(err && err.status === 409)) throw err;
      const kids = await this.api.childrenAll(parentId);
      node = kids.find((n) => S.keyOf(n.name) === S.keyOf(name));
      // a vault folder (Drive 1.9) is never a folder of the PC: nothing goes into it
      if (!node || !node.isDir || node.encrypted) throw new DriveError('a file is in the way', { code: 'exists' });
      for (const k of kids) this._tree(ctx, k);
    }
    this._tree(ctx, node);
    this._record(ctx, a.key, { path: a.path, dir: true, size: 0, mtime: 0, sha256: null, nodeId: node.id, rev: node.rev });
  }

  /**
   * Changed in the last moments (still being written)? Then the file waits for
   * the next run (ctx.deferred) — at most 3 times, a file that is written all
   * the time (a log) goes anyway. A time in the future is not "settling".
   */
  _settling(ctx, s, key) {
    const age = this.now() - s.mtimeMs;
    if (!(age >= 0 && age < this.timing.settleMs)) { this._deferrals.delete(`${ctx.f.id}|${key}`); return false; }
    const k = `${ctx.f.id}|${key}`;
    const n = this._deferrals.get(k) || 0;
    if (n >= 3) { this._deferrals.delete(k); return false; }
    this._deferrals.set(k, n + 1);
    while (this._deferrals.size > 10000) this._deferrals.delete(this._deferrals.keys().next().value);
    ctx.deferred++;
    ctx.rt.dirty = true;
    this._later(ctx.f.id);
    return true;
  }

  async _stat(p) {
    try { return await fs.promises.stat(p); } catch { return null; }
  }

  async _hash(ctx, p, size) {
    if (size > drive.SHA_MAX_BYTES) return null;
    ctx.rt.reason = 'hashing';
    return sha256File(p).catch(() => null);
  }

  _progress(ctx, name) {
    return (sent, total) => {
      ctx.rt.current = { name, sent, total: total || null };
      this._emit();
    };
  }

  async _uploadMedia(ctx, abs, size, name) {
    // Drive 1.5 ('emptyFiles'): no media for an empty file – commit with `empty`
    if (!size) return { mediaId: null, empty: true };
    ctx.rt.reason = 'transfer';
    ctx.rt.current = { name, sent: 0, total: size };
    this._emit();
    return this.api.upload({ path: abs, size, mime: guessMime(name) }, { onProgress: this._progress(ctx, name), throttle: () => this.up.stream() });
  }

  async _upload(ctx, a) {
    const { f, st } = ctx;
    const abs = this._abs(ctx, a.path);
    const s = await this._stat(abs);
    if (!s || !s.isFile() || (!s.size && !ctx.emptyOk)) return;
    if (this._settling(ctx, s, a.key)) return;
    const name = S.baseName(a.path);
    const parentId = await this._ensureParent(ctx, a.key, a.path);
    if (!parentId) throw new DriveError('parent missing', { code: 'parent_missing' });
    const mtime = Math.floor(s.mtimeMs);
    const sha = await this._hash(ctx, abs, s.size);
    const b = st.base[a.key];
    // after a time travel ("Nur sichern", reassert): Drive has the PC's bytes already
    if (a.reassert && sha && a.sha256 === sha && a.nodeId) {
      this._record(ctx, a.key, { ...(b || {}), path: a.path, dir: false, size: s.size, mtime, sha256: sha, nodeId: a.nodeId, rev: a.baseRev });
      return;
    }
    // only the time changed: nothing to upload
    if (b && sha && b.sha256 === sha && a.nodeId && b.nodeId === a.nodeId && b.rev === a.baseRev) {
      this._record(ctx, a.key, { ...b, path: a.path, size: s.size, mtime });
      return;
    }
    if (!a.nodeId) {
      const c = await this.api.check({ parentId, name, sha256: sha, size: s.size });
      if (c.same && c.node) {
        this._tree(ctx, c.node);
        this._record(ctx, a.key, { path: a.path, dir: false, size: s.size, mtime, sha256: sha, nodeId: c.node.id, rev: c.node.rev });
        return;
      }
    }
    const up = await this._uploadMedia(ctx, abs, s.size, name);
    const extra = await this._commitExtra(ctx, a.key, abs, name, s.size);
    const opts = f.mode === 'backup'
      ? { onConflict: 'version' }
      : { onConflict: null, baseRev: a.nodeId ? a.baseRev : null };
    let res;
    try {
      res = await this._commit(ctx, { mediaId: up.mediaId, empty: !!up.empty, parentId, name, mtime, ...opts, ...extra.send });
    } catch (err) {
      if (err && err.status === 409 && err.code === 'conflict') {
        const cur = drive.normalizeNode(err.body && err.body.current);
        return this._conflict(ctx, a, { mediaId: up.mediaId, empty: !!up.empty, sha, size: s.size, mtime, parentId, cur, extra });
      }
      throw err;
    }
    this._tree(ctx, res.node);
    this._record(ctx, a.key, { path: a.path, dir: false, size: s.size, mtime, sha256: sha || res.node.sha256, nodeId: res.node.id, rev: res.node.rev, ent: extra.ent });
    if (ctx.uploaded) ctx.uploaded.add(a.key);
  }

  /**
   * What goes with a commit: the text layer of a PDF (search), the entropy of the first 64 KB
   * (sent to Drive 1.6 'guard', kept in the state as `ent` for the ransomware check).
   * → { send: { text?, entropy? }, ent }
   */
  async _commitExtra(ctx, key, abs, name, size) {
    const send = {};
    let ent = ctx.entropy && ctx.entropy.has(key) ? ctx.entropy.get(key) : null;
    if (size > 0 && ent === null) ent = await G.fileEntropy(abs);
    if (ctx.guard && ent !== null) send.entropy = ent;
    if (size > 0 && isPdf(name)) {
      const text = await Promise.resolve(this.readPdfText(abs, { size })).catch(() => null);
      if (text) send.text = text;
    }
    if ((ctx.takenAt || ctx.geo) && size > 0 && isMediaName(name)) {
      const r = await readShot(abs, { name, geo: !!ctx.geo }).catch(() => ({ takenAt: null, geo: null }));
      if (ctx.takenAt && r.takenAt) send.takenAt = r.takenAt;
      if (ctx.geo && r.geo) send.geo = r.geo;
    }
    return { send, ent };
  }

  /**
   * Both sides changed: the PC's bytes (already uploaded as `mediaId`) become
   * "Name (Konflikt <PC> <Datum>).ext" next to the file — in Drive and on the PC —
   * and Drive's file comes to its place on the PC.
   */
  async _conflict(ctx, a, { mediaId, empty = false, sha, size, mtime, parentId, cur, extra = null }) {
    const { st, rt } = ctx;
    if (cur && sha && cur.sha256 === sha) {
      this._tree(ctx, cur);
      this._record(ctx, a.key, { path: a.path, dir: false, size, mtime, sha256: sha, nodeId: cur.id, rev: cur.rev });
      return;
    }
    const dirRel = S.parentOf(a.path);
    const device = this._cfg.settings.deviceName || S.deviceName(this._host());
    const cname = S.conflictName(S.baseName(a.path), device, this.now());
    let crel = S.joinRel(dirRel, cname);
    const from = this._abs(ctx, a.path);
    let to = this._abs(ctx, crel);
    if (await this._stat(to)) throw new DriveError('conflict copy exists', { code: 'exists' });
    // the PC's copy moves aside first (a file that is open stays as it is: nothing is uploaded twice)
    await fs.promises.rename(from, to);
    let res;
    try {
      res = await this._commit(ctx, { mediaId, empty, parentId, name: cname, mtime, onConflict: 'rename', ...(extra ? extra.send : {}) });
    } catch (err) {
      await fs.promises.rename(to, from).catch(() => {});
      throw err;
    }
    if (res.node.name !== cname) {
      const other = S.joinRel(dirRel, res.node.name);
      if (!(await this._stat(this._abs(ctx, other)))) {
        await fs.promises.rename(to, this._abs(ctx, other)).then(() => { crel = other; to = this._abs(ctx, other); }).catch(() => {});
      }
    }
    this._tree(ctx, res.node);
    this._record(ctx, S.keyOf(crel), { path: crel, dir: false, size, mtime, sha256: sha || res.node.sha256, nodeId: res.node.id, rev: res.node.rev, ent: extra ? extra.ent : null });
    delete st.base[a.key];
    rt.conflicts++;
    this.log.info('Drive sync: a conflict — the PC\'s copy is kept next to the file');
    if (cur && !cur.isDir) {
      this._tree(ctx, cur);
      await this._download(ctx, { key: a.key, path: a.path, nodeId: cur.id, rev: cur.rev, size: cur.size, mtime: cur.mtime, sha256: cur.sha256 }, { force: true });
    }
  }

  async _merge(ctx, a) {
    const { f } = ctx;
    const abs = this._abs(ctx, a.path);
    const s = await this._stat(abs);
    if (!s || !s.isFile()) return;
    if (this._settling(ctx, s, a.key)) return;
    const mtime = Math.floor(s.mtimeMs);
    const sha = await this._hash(ctx, abs, s.size);
    if (sha && a.sha256 && sha === a.sha256 && s.size === a.size) {
      this._record(ctx, a.key, { path: a.path, dir: false, size: s.size, mtime, sha256: sha, nodeId: a.nodeId, rev: a.rev });
      return;
    }
    const parentId = await this._ensureParent(ctx, a.key, a.path);
    if (!parentId) throw new DriveError('parent missing', { code: 'parent_missing' });
    const name = S.baseName(a.path);
    const up = await this._uploadMedia(ctx, abs, s.size, name);
    const extra = await this._commitExtra(ctx, a.key, abs, name, s.size);
    if (f.mode === 'backup' && f.adopted && !(a.mtime <= mtime)) {
      // After a new access, and newer in Drive than here: that one stays, this PC's goes beside it under a name of its own
      // (as a conflict of "Abgleichen"). Nothing moves on this PC, its next change is backed up into the file as ever.
      const copy = S.conflictName(name, this._cfg.settings.deviceName || S.deviceName(this._host()), this.now());
      const res = await this._commit(ctx, { mediaId: up.mediaId, empty: !!up.empty, parentId, name: copy, mtime, onConflict: 'rename', ...extra.send });
      this._tree(ctx, res.node);
      this._record(ctx, a.key, { path: a.path, dir: false, size: s.size, mtime, sha256: sha, nodeId: a.nodeId, rev: a.rev, ent: extra.ent });
      ctx.rt.conflicts++;
      this.log.info('Drive sync: a file is newer in Drive – the PC\'s copy is kept next to it');
      return;
    }
    if (f.mode === 'backup') {
      // "Nur sichern": the PC's file is the new version (Drive keeps the old one as a version)
      const res = await this._commit(ctx, { mediaId: up.mediaId, empty: !!up.empty, parentId, name, mtime, onConflict: 'version', ...extra.send });
      this._tree(ctx, res.node);
      this._record(ctx, a.key, { path: a.path, dir: false, size: s.size, mtime, sha256: sha || res.node.sha256, nodeId: res.node.id, rev: res.node.rev, ent: extra.ent });
      if (ctx.uploaded) ctx.uploaded.add(a.key);
      return;
    }
    const tree = ctx.st.tree && ctx.st.tree[a.nodeId];
    const cur = tree ? { id: tree.id, isDir: false, rev: tree.rev, size: tree.size, mtime: tree.mtime, sha256: tree.sha256, name: tree.name, parentId: tree.parentId } : null;
    await this._conflict(ctx, a, { mediaId: up.mediaId, empty: !!up.empty, sha, size: s.size, mtime, parentId, cur, extra });
  }

  async _download(ctx, a, { force = false, version = null } = {}) {
    const { st } = ctx;
    const abs = this._abs(ctx, a.path);
    const have = await this._stat(abs);
    if (have && !force) {
      const b = st.base[a.key];
      if (have.isDirectory()) throw new DriveError('a folder is in the way', { code: 'exists' });
      // changed on the PC since the scan: the next run compares both
      if (!b || b.size !== have.size || b.mtime !== Math.floor(have.mtimeMs)) { ctx.deferred++; ctx.rt.dirty = true; this._later(ctx.f.id); return; }
    }
    const remote = ctx.st.tree && ctx.st.tree[a.nodeId];
    if (remote && remote.blocked) throw new DriveError('blocked by the virus scan', { status: 423, code: remote.blocked });
    await this._stillThere(ctx);
    await fs.promises.mkdir(path.dirname(abs), { recursive: true });
    const name = S.baseName(a.path);
    const c = await this.api.content(a.nodeId, version);
    const tmp = path.join(path.dirname(abs), `.${crypto.randomBytes(5).toString('hex')}${S.DOWNLOAD_SUFFIX}`);
    ctx.rt.reason = 'transfer';
    ctx.rt.current = { name, sent: 0, total: a.size || null };
    this._emit();
    try {
      // Drive 1.5: an empty file has no media
      if (c.empty) await fs.promises.writeFile(tmp, '');
      // Drive 1.20: from the home gateway when it holds the file (lan), else from the server
      else await this.api.downloadTo(c, tmp, { onProgress: this._progress(ctx, name), throttle: () => this.down.stream() });
      if (Number.isFinite(a.mtime) && a.mtime > 0) await fs.promises.utimes(tmp, new Date(), new Date(a.mtime));
      await fs.promises.rename(tmp, abs);
    } catch (err) {
      await fs.promises.rm(tmp, { force: true }).catch(() => {});
      throw err;
    }
    const s = await fs.promises.stat(abs);
    const ent = s.size > 0 ? await G.fileEntropy(abs) : null;
    this._record(ctx, a.key, { path: a.path, dir: false, size: s.size, mtime: Math.floor(s.mtimeMs), sha256: a.sha256 || null, nodeId: a.nodeId, rev: a.rev, ent });
    delete st.owed[a.key];
  }

  async _deleteLocal(ctx, a) {
    const abs = this._abs(ctx, a.path);
    const s = await this._stat(abs);
    if (s && !a.dir) {
      const b = ctx.st.base[a.key];
      if (!b || b.size !== s.size || b.mtime !== Math.floor(s.mtimeMs)) { ctx.rt.dirty = true; return; }
    }
    if (s) await this.trashItem(abs);
    this._forget(ctx, a.key);
  }

  async _trashRemote(ctx, a) {
    if (!(await this._gone(ctx, a.path))) { ctx.rt.dirty = true; return; } // back since the scan, or not to be seen now
    try {
      await this.api.trash(a.nodeId);
    } catch (err) {
      if (!(err && err.status === 404)) throw err;
    }
    if (ctx.st.tree) S.dropSubtree(ctx.st.tree, a.nodeId);
    this._forget(ctx, a.key);
  }

  async _kindClash(ctx, a) {
    if (ctx.f.mode === 'backup') throw new DriveError('a file and a folder of the same name', { code: 'kind_clash' });
    // the PC's item moves aside (it comes back as a new one with the next run)
    const device = this._cfg.settings.deviceName || S.deviceName(this._host());
    const crel = S.joinRel(S.parentOf(a.path), S.conflictName(S.baseName(a.path), device, this.now()));
    if (await this._stat(this._abs(ctx, crel))) throw new DriveError('conflict copy exists', { code: 'exists' });
    await fs.promises.rename(this._abs(ctx, a.path), this._abs(ctx, crel));
    this._forget(ctx, a.key);
    ctx.rt.conflicts++;
    ctx.rt.dirty = true;
    this._later(ctx.f.id);
  }

  async _moveRemote(ctx, m) {
    const toParentKey = S.parentOf(m.toKey);
    const fromParentKey = S.parentOf(m.fromKey);
    let parentId = null;
    try {
      parentId = toParentKey === fromParentKey ? null : await this._ensureParent(ctx, m.toKey, m.to);
    } catch (err) {
      if (isNetwork(err) || isLocked(err)) throw err;
      return false;
    }
    const name = S.baseName(m.to);
    try {
      const node = await this.api.place(m.nodeId, { name: name !== S.baseName(m.from) ? name : null, parentId });
      this._tree(ctx, node);
    } catch (err) {
      if (isNetwork(err) || isLocked(err)) throw err;
      this.log.info(`Drive sync: a move in Drive failed (${drive.errorCode(err)}); delete and upload instead`);
      return false;
    }
    ctx.st.base = S.rebase(ctx.st.base, m.fromKey, m.to);
    this._moveParted(ctx, m.fromKey, m.to);
    return true;
  }

  async _moveLocal(ctx, m) {
    const from = this._abs(ctx, m.from);
    const to = this._abs(ctx, m.to);
    if (await this._stat(to)) return false;
    try {
      await fs.promises.mkdir(path.dirname(to), { recursive: true });
      await fs.promises.rename(from, to);
    } catch (err) {
      this.log.info(`Drive sync: a move on this PC failed (${err.code || err.message})`);
      return false;
    }
    ctx.st.base = S.rebase(ctx.st.base, m.fromKey, m.to);
    this._moveParted(ctx, m.fromKey, m.to);
    return true;
  }

  /**
   * "Nur sichern": files deleted on the PC 30 days ago go into Drive's trash – Drive 1.5
   * ('deleteAfter') does that itself (a list of an older version goes there with the time left);
   * a file back on the PC calls the delete off.
   */
  async _expirePending(ctx) {
    const { f, st } = ctx;
    if (f.mode !== 'backup') { st.pending = {}; ctx.rt.pendingUntil = null; return; }
    const limit = S.BACKUP_DELETE_DAYS * DAY;
    const keys = Object.keys(st.pending).sort((a, b) => a.length - b.length);
    for (const k of keys) {
      const p = st.pending[k];
      if (!p) continue;
      const b = st.base[k];
      if (!b || !(await this._gone(ctx, b.path))) {
        // back on the PC: Drive calls its delete off (a new version did that already)
        if (b && p.server && p.nodeId && !(ctx.uploaded && ctx.uploaded.has(k))) {
          this._check(f);
          try { await this.api.unmark(p.nodeId); } catch (err) { if (!(err && err.status === 404)) throw err; }
        }
        delete st.pending[k];
        continue;
      }
      if (p.server) continue; // Drive moves it into the trash at deleteAt (change log: delete)
      const left = limit - (this.now() - p.at);
      if (left > 0) {
        // an older version kept the list: Drive keeps the time from now on
        if (ctx.deleteAfter && p.nodeId) {
          this._check(f);
          const r = await this._markRemote(p.nodeId, left / 1000);
          if (r) Object.assign(p, { server: true, deleteAt: r.deleteAt });
          else this._forget(ctx, k);
        }
        continue;
      }
      this._check(f);
      const node = st.tree && st.tree[p.nodeId];
      if (node && (b.dir || node.rev === b.rev)) {
        try { await this.api.trash(p.nodeId); } catch (err) { if (!(err && err.status === 404)) throw err; }
        S.dropSubtree(st.tree, p.nodeId);
      }
      this._forget(ctx, k);
    }
    const all = Object.values(st.pending);
    ctx.rt.pendingDeletes = all.length;
    ctx.rt.pendingUntil = all.length ? Math.min(...all.map((p) => p.deleteAt || p.at + limit)) : null;
  }

  /** Another run soon (a file still being written, a conflict copy to upload). */
  _later(id) {
    if (this._debounce.has(id)) return;
    const t = setTimeout(() => { this._debounce.delete(id); this.sync(id, { full: false }); }, Math.max(this.timing.watchMs, this.timing.settleMs + 500));
    if (t.unref) t.unref();
    this._debounce.set(id, t);
  }
}

const hash16 = (s) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 16);

function freshState(scope) {
  return { v: 1, scope: scope || null, rootId: null, cursor: null, tree: null, base: {}, pending: {}, quarantine: {}, owed: {}, unseen: [], parted: {}, outside: [], undo: false, asked: false, place: null, lastSyncAt: null, reassert: false, older: false, top: null };
}

/** A short name of a question: which files it is about, on which side they were deleted. */
function sumOf({ pc, drive }) {
  const h = crypto.createHash('sha256');
  for (const [from, keys] of [['pc', pc], ['drive', drive]]) h.update(`${from}\n${[...keys].sort().join('\n')}\n`);
  return h.digest('hex').slice(0, 16);
}

/** Is `k` (or a folder above it) something this PC could not look at in this scan? */
const unseen = (unread, k) => unread.unsure.some((u) => S.under(k, u)) || unread.dirs.some((u) => S.under(k, u));

const entOf = (v) => (Number.isFinite(v) && v >= 0 && v <= 8 ? v : null);

/** A state file → state, or null when it is not one. */
function parseState(raw) {
  if (!raw || typeof raw !== 'object' || raw.v !== 1) return null;
  const st = freshState(typeof raw.scope === 'string' ? raw.scope : null);
  st.rootId = drive.posId(raw.rootId);
  st.cursor = drive.count(raw.cursor);
  st.lastSyncAt = drive.msOf(raw.lastSyncAt);
  st.reassert = raw.reassert === true;
  st.older = raw.older === true;
  st.top = drive.count(raw.top);
  st.undo = raw.undo === true;
  st.asked = raw.asked === true;
  st.place = typeof raw.place === 'string' && /^\d{1,20}:\d{1,20}$/.test(raw.place) ? raw.place : null;
  if (raw.tree && typeof raw.tree === 'object') {
    st.tree = {};
    for (const [id, n] of Object.entries(raw.tree)) {
      if (n && drive.posId(n.id) === Number(id) && typeof n.name === 'string') st.tree[id] = { id: n.id, parentId: drive.posId(n.parentId), name: n.name, isDir: n.isDir === true, size: drive.count(n.size) || 0, sha256: drive.sha256Of(n.sha256), rev: drive.count(n.rev) || 0, mtime: drive.msOf(n.mtime) };
    }
  }
  for (const [k, e] of Object.entries(raw.base && typeof raw.base === 'object' ? raw.base : {})) {
    if (!e || !S.isInside(e.path) || S.keyOf(e.path) !== k) continue;
    st.base[k] = { path: e.path, dir: e.dir === true, size: drive.count(e.size) || 0, mtime: drive.count(e.mtime) || 0, sha256: drive.sha256Of(e.sha256), nodeId: drive.posId(e.nodeId), rev: drive.count(e.rev) || 0, ent: entOf(e.ent) };
  }
  for (const [k, p] of Object.entries(raw.pending && typeof raw.pending === 'object' ? raw.pending : {})) {
    if (p && drive.msOf(p.at) && st.base[k]) st.pending[k] = { at: drive.msOf(p.at), nodeId: drive.posId(p.nodeId), path: st.base[k].path, dir: p.dir === true, server: p.server === true, deleteAt: drive.msOf(p.deleteAt) };
  }
  for (const [k, q] of Object.entries(raw.quarantine && typeof raw.quarantine === 'object' ? raw.quarantine : {})) {
    if (q && drive.count(q.size) !== null && drive.count(q.mtime) !== null && k.length <= 4096) st.quarantine[k] = { size: q.size, mtime: q.mtime };
  }
  for (const [k, o] of Object.entries(raw.owed && typeof raw.owed === 'object' ? raw.owed : {})) {
    if (!o || !S.isInside(o.path) || S.keyOf(o.path) !== k || !drive.posId(o.nodeId)) continue;
    if ((o.pc !== undefined && !S.isInside(o.pc)) || (o.aside && !S.isInside(o.aside))) continue;
    st.owed[k] = { path: o.path, pc: o.pc || o.path, dir: o.dir === true, undo: o.undo === true, aside: o.aside || null, bad: o.bad && drive.count(o.bad.size) !== null && drive.count(o.bad.mtime) !== null ? { size: o.bad.size, mtime: o.bad.mtime } : null,
      nodeId: o.nodeId, rev: drive.count(o.rev) || 0, size: drive.count(o.size) || 0, mtime: drive.msOf(o.mtime), sha256: drive.sha256Of(o.sha256) };
  }
  for (const [k, list] of Object.entries(raw.parted && typeof raw.parted === 'object' ? raw.parted : {})) {
    const ok = (Array.isArray(list) ? list : []).filter((p) => p && typeof p.key === 'string' && p.key.length <= 4096).slice(0, 100)
      .map((p) => ({ key: p.key, id: typeof p.id === 'string' && /^\d{1,20}$/.test(p.id) ? p.id : null, name: S.baseName(typeof p.name === 'string' ? p.name.slice(0, 400) : p.key) }));
    if (st.base[k] && ok.length) st.parted[k] = ok;
  }
  st.outside = (Array.isArray(raw.outside) ? raw.outside : []).filter((k) => typeof k === 'string' && k.length <= 4096).slice(0, 10000);
  st.unseen = (Array.isArray(raw.unseen) ? raw.unseen : []).filter((k) => S.isInside(k)).slice(0, 10000);
  if (!st.rootId) { st.tree = null; st.cursor = null; }
  return st;
}

/** Which folder on which disk this is ('<disk>:<number>'), or null where the disk does not say (or not the same twice). */
async function placeOf(dir) {
  const ask = async () => { const s = await fs.promises.stat(dir, { bigint: true }); return s.ino > 0n && s.dev >= 0n ? `${s.dev}:${s.ino}` : null; };
  try {
    const a = await ask();
    return a && a === await ask() ? a : null;
  } catch { return null; }
}

/** The number the disk gives a file or folder, as text (on Windows too long for a Number), or null. */
async function idOf(file) {
  try { const s = await fs.promises.stat(file, { bigint: true }); return s.ino > 0n ? String(s.ino) : null; } catch { return null; }
}

/** The files below `dir` → Map 'folder/name' in lower case → { size, mtime }; what cannot be read is missing. */
async function filesIn(dir, rel = '', out = new Map()) {
  const entries = await fs.promises.readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const e of entries) {
    const r = S.joinRel(rel, e.name);
    if (e.isDirectory()) await filesIn(path.join(dir, e.name), r, out);
    else if (e.isFile()) {
      const s = await fs.promises.stat(path.join(dir, e.name)).catch(() => null);
      if (s) out.set(S.keyOf(r), { size: s.size, mtime: Math.floor(s.mtimeMs) });
    }
  }
  return out;
}

/** The keys of `map` below `fromKey` rewritten to below `toPath`. */
function rebaseMap(map, fromKey, toPath) {
  const out = new Map();
  const toKey = S.keyOf(toPath);
  for (const [k, e] of map) {
    if (!S.under(k, fromKey)) { out.set(k, e); continue; }
    out.set(toKey + k.slice(fromKey.length), { ...e, path: toPath + e.path.slice(fromKey.length) });
  }
  return out;
}

/** SHA-256 of a file (hex), streamed. */
function sha256File(p) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    const s = fs.createReadStream(p);
    s.on('error', reject);
    s.on('data', (c) => h.update(c));
    s.on('end', () => resolve(h.digest('hex')));
  });
}

DriveSync.STORE_KEY = STORE_KEY;
DriveSync.DEFAULT_TIMING = DEFAULT_TIMING;
DriveSync.parseState = parseState;

module.exports = DriveSync;
