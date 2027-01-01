'use strict';

/**
 * GateControl – Notizen & Aufgaben API (Core service)
 *
 * REST calls of the plugin `gatecontrol-notizen` (README "API", plugin 1.0.0) over the device token of the existing
 * ApiClient. The only file that knows the plugin's paths; answers are cleaned by utils/notes.js:
 *
 *   GET    /api/v1/client/plugins                          is the plugin there (and licensed — else it is not listed)?
 *   GET    …/gatecontrol-notizen/api/me · nav?area · views/<name>?area · people · search?q&area · prefs · sources
 *   POST   …/api/parse { text, area } · PUT prefs · POST sources/<plugin>/sync
 *   GET|POST lists · PATCH|DELETE lists/<id> · PUT lists/<id>/members · POST groups · PATCH|DELETE groups/<id>
 *   POST   tasks · GET|PATCH|DELETE tasks/<id> · POST tasks/<id>/complete
 *   POST   tasks/<id>/move { to } · GET yesterday?area · POST yesterday { action, to?, ids?, area? }
 *          („Gestern offen geblieben“, plugin 1.3.0 — an older plugin answers 404)
 *   GET    shopping[?since] · POST shopping/ops { ops } · PUT shopping/lists/<uid>/family { on }
 *   POST   shopping/lists/<uid>/going · POST shopping/lists/<uid>/assign { userId, dueAt?, notify? }
 *   POST   lists/<n>/restore (a deleted shopping list back from the trash — its owner, 30 days)
 *          (the shopping lists of the hub, plugin 1.4.0 — an older plugin answers 404)
 *   GET|POST places · PATCH|DELETE places/<id> · PUT places/favs { key, placeId | null }
 *   POST   places/search { key | q, address?, nearPlaceId | nearFamilyId } · POST tasks/<id>/place/consent { accept }
 *          (places, plugin 1.5.0 — an older plugin answers 404. A PC watches no place: places/watch and places/fired
 *          are the phone's and are not called here; a search never carries a position, only a place to search near)
 *   POST   tasks/<id>/complete { done, userId? } · POST family/seen · POST parse { text, area, listId? } · PUT prefs { feedback }
 *          (whose turn, stars, the family's list — plugin 1.6.0: `turn`, `people`, `stars` of POST / PATCH tasks; a parent
 *          ticks off for a member of the family with `userId`; an older plugin passes the new fields over in silence)
 *   GET    items/<id> · POST items/<id>/complete · POST items/<id>/carry
 *   GET    events/calendars · POST events { title, date, time?, endTime?, endDate?, allDay?, location?, calendarId?,
 *          reminder?, repeat?, clientId? } · PATCH|DELETE events/<id> · POST parse { text, mode: 'event' }
 *          („Termin“, plugin 1.9.0 `calendarEvents`: an event in a calendar of Mail, stored only there — an older plugin
 *          answers 404; PATCH / DELETE only for events made through the hub)
 *   GET|POST notebooks · PATCH|DELETE notebooks/<id> · PUT notebooks/<id>/members
 *   GET|POST notes · GET|PATCH|DELETE notes/<id> · POST notes/<id>/check · POST notes/<id>/task
 *   POST   attachments · GET|DELETE attachments/<id> · PUT attachments/<id>/text
 *   GET|POST vaults · GET vaults/<id> · GET vaults/<id>/keys?deviceId · GET|PUT vaults/<id>/recovery
 *   GET|POST vaults/<id>/devices · POST …/devices/<did>/approve · DELETE …/devices/<did> · POST vaults/<id>/rotate
 *          (Drive's vault routes, the interface services/drive-vault.js uses — with the notebook instead of a node)
 *   GET    import/mstodo/accounts · POST import/mstodo/consent · GET import/mstodo/preview?accountId
 *   POST   import/mstodo/start · GET import/jobs/<id> · GET import/mstodo/links · DELETE import/mstodo/links/<id>
 *   POST   import/dsnote/start · POST import/dsnote/<job>/notebook · …/notes · …/finish
 *   PUT    …/gatecontrol-notizen/media                     an attachment's bytes (resumable above 50 MB) → { mediaId }
 *   GET    /plugin-media/<token>                           an attachment (the signed `url` of an Attachment, 1 h)
 *
 * Failures are thrown as MessengerApi's error class { status, code, message, body }.
 */

const MessengerApi = require('./messenger-api');
const { knowInstallation } = require('../utils/account-job');
const GateDropApi = require('./gatedrop-api');
const N = require('../utils/notes');
const E = require('../utils/notes-events');
const drive = require('../utils/drive');

const { MessengerError: NotesError } = MessengerApi;

const MAX_FILE_BYTES = 104857600;            // plugin.json media.maxBytes (100 MB)
const IMAGE_MAX = 16 * 1024 * 1024;          // a picture shown in a note
const IMPORT_TIMEOUT_MS = 120 * 1000;        // a batch of an import (the server copies attachments)
const PLACE_SEARCH_TIMEOUT_MS = 45 * 1000;   // the server asks the map service one search after the other
const MEDIA_URL_RE = /^\/plugin-media\/[A-Za-z0-9._~-]{10,600}$/;

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

class NotesApi {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClient / ApiClientPro (its axios `client`, re-read on every call)
   * @param {object} [opts.log]
   * @param {object} [opts.http] - MessengerApi-compatible transport (tests)
   */
  constructor({ apiClient, log, http = null } = {}) {
    this.log = log || noopLog();
    this.http = http || new MessengerApi({ apiClient, log: this.log });
    this.media = new GateDropApi({ http: this.http, log: this.log, mediaPath: N.MEDIA_PATH, maxFileBytes: MAX_FILE_BYTES, label: 'Notizen' });
  }

  scope() {
    return typeof this.http.scope === 'function' ? this.http.scope() : '';
  }

  api(method, path, opts) {
    return this.http._call(method, N.API_BASE + path, opts);
  }

  _id(v) {
    const id = N.posId(v);
    if (!id) throw new NotesError('invalid id', { code: 'invalid' });
    return id;
  }

  _vid(v) {
    const id = N.vaultIdOf(v);
    if (!id) throw new NotesError('invalid vault', { code: 'invalid' });
    return id;
  }

  // ── availability ─────────────────────────────────────────

  /** GET /api/v1/client/plugins → the plugin's entry or null (a plugin without licence is not listed). Throws on errors. */
  async plugin() {
    const data = await this.http._call('GET', N.PLUGINS_PATH);
    const list = Array.isArray(data.plugins) ? data.plugins : [];
    return list.find((x) => x && x.id === N.PLUGIN_ID) || null;
  }

  async me() {
    await knowInstallation(this);
    return N.normalizeMe(await this.api('GET', 'me'));
  }

  // ── menu, views, search ──────────────────────────────────

  async nav(area) { return N.normalizeNav(await this.api('GET', 'nav', { params: { area } })); }

  async view(name, area) {
    const v = N.viewName(name);
    if (!v) throw new NotesError('invalid view', { code: 'invalid' });
    return N.normalizeView(await this.api('GET', `views/${encodeURIComponent(v)}`, { params: area ? { area } : undefined }));
  }

  async parse(text, area) {
    const r = await this.api('POST', 'parse', { body: { text, ...(area ? { area } : {}) }, reads: true });
    return N.normalizeParsed(r.parsed);
  }

  /**
   * POST parse → what the parser made of the line, the shopping list it names ({ via, word, list, lists } | null, plugin
   * 1.4.0) and the place it names ({ via, word, key, label, title, certain, place, options, search } | null, plugin 1.5.0).
   */
  async suggest(text, area, listId = null) {
    // `listId` (plugin 1.6.0): the list the line is typed in — only there the server reads stars
    const r = await this.api('POST', 'parse', { body: { text, ...(area ? { area } : {}), ...(listId ? { listId } : {}) }, reads: true });
    return { parsed: N.normalizeParsed(r.parsed), attach: N.normalizeAttach(r.attach), place: N.normalizePlaceSuggest(r.place) };
  }

  /** POST parse { text, mode: 'event' } (plugin 1.9.0) → what the parser makes of the line as an event (location, endTime …). */
  async parseEvent(text) {
    const r = await this.api('POST', 'parse', { body: { text, mode: 'event' }, reads: true });
    return N.normalizeParsed(r.parsed);
  }

  async people() { return N.normalizePeople(await this.api('GET', 'people')); }

  async search(q, area) { return N.normalizeSearch(await this.api('GET', 'search', { params: { q, ...(area ? { area } : {}) } })); }

  async prefs() { return N.normalizePrefs((await this.api('GET', 'prefs')).prefs); }

  async setPrefs(body) { return N.normalizePrefs((await this.api('PUT', 'prefs', { body })).prefs); }

  async sources() { return N.normalizeSources(await this.api('GET', 'sources')); }

  async syncSource(plugin) {
    const r = await this.api('POST', `sources/${encodeURIComponent(plugin)}/sync`, { body: {} });
    return { scheduled: r.scheduled === true, reason: N.line(r.reason, 40) };
  }

  // ── lists and groups ─────────────────────────────────────

  async lists(area) {
    const r = await this.api('GET', 'lists', { params: area ? { area } : undefined });
    return { lists: (r.lists || []).map(N.normalizeList).filter(Boolean), groups: (Array.isArray(r.groups) ? r.groups : []).map(N.normalizeGroup).filter(Boolean) };
  }

  async createList(body) { return N.normalizeList((await this.api('POST', 'lists', { body })).list); }

  async updateList(id, body) { return N.normalizeList((await this.api('PATCH', `lists/${this._id(id)}`, { body })).list); }

  async deleteList(id) { const r = await this.api('DELETE', `lists/${this._id(id)}`); return { left: r.left === true }; }

  async setListMembers(id, members) { return N.normalizeList((await this.api('PUT', `lists/${this._id(id)}/members`, { body: { members } })).list); }

  async createGroup(body) { return N.normalizeGroup((await this.api('POST', 'groups', { body })).group); }

  async updateGroup(id, body) { await this.api('PATCH', `groups/${this._id(id)}`, { body }); return {}; }

  async deleteGroup(id) { await this.api('DELETE', `groups/${this._id(id)}`); return {}; }

  // ── tasks and items ──────────────────────────────────────

  async createTask(body) {
    const r = await this.api('POST', 'tasks', { body });
    return { task: N.normalizeTask(r.task), parsed: r.parsed ? N.normalizeParsed(r.parsed) : null, attach: N.normalizeAttach(r.attach), place: N.normalizePlaceSuggest(r.place) };
  }

  async task(id) { return N.normalizeTask((await this.api('GET', `tasks/${this._id(id)}`)).task); }

  async updateTask(id, body) { return N.normalizeTask((await this.api('PATCH', `tasks/${this._id(id)}`, { body })).task); }

  /** `userId` (plugin 1.6.0, the family's list, parents): ticked off for this member of the family — the stars are theirs. */
  async completeTask(id, done, userId = null) {
    const r = await this.api('POST', `tasks/${this._id(id)}/complete`, { body: { done, ...(userId ? { userId: this._id(userId) } : {}) } });
    return { task: N.normalizeTask(r.task), next: r.next ? N.normalizeTask(r.next) : null };
  }

  /** POST family/seen: the note „Umzug abgeschlossen“ was read (plugin 1.6.0) — once per person. */
  async familySeen() { await this.api('POST', 'family/seen', { body: {} }); return {}; }

  async deleteTask(id) { await this.api('DELETE', `tasks/${this._id(id)}`); return {}; }

  /** A task to another day ('today' | 'tomorrow' | 'weekend' | 'YYYY-MM-DD'); a second call with the same day changes nothing. */
  async moveTask(id, to) { return N.normalizeTask((await this.api('POST', `tasks/${this._id(id)}/move`, { body: { to } })).task); }

  // ── „Gestern offen geblieben“ ────────────────────────────

  async yesterday(area) { return N.normalizeYesterday(await this.api('GET', 'yesterday', { params: area ? { area } : undefined })); }

  /** Every task of the card (or `ids`) at once → { changed, failed: [{ id, code }], yesterday } */
  async decideYesterday(body) {
    const r = await this.api('POST', 'yesterday', { body });
    return {
      changed: N.count(r.changed) || 0,
      failed: (Array.isArray(r.failed) ? r.failed : []).slice(0, 200).map((f) => (f && N.posId(f.id) ? { id: f.id, code: N.errorCode(f) } : null)).filter(Boolean),
      yesterday: N.normalizeYesterday(r.yesterday),
    };
  }

  // ── shopping lists (plugin 1.4.0) ────────────────────────

  _uid(v) {
    const id = N.shopIdOf(v);
    if (!id) throw new NotesError('invalid list', { code: 'invalid' });
    return id;
  }

  /** GET shopping[?since=<serverTime>] → { lists, items, serverTime } (with `since`: every list, the items changed since, tombstones) */
  async shopping(since = null) { return N.normalizeShopping(await this.api('GET', 'shopping', { params: since ? { since } : undefined })); }

  /** POST shopping/ops { ops } (≤ 200, in order, safe to repeat) → { applied, rejected, serverTime, completed } */
  async shoppingOps(ops) { return N.normalizeOpsAnswer(await this.api('POST', 'shopping/ops', { body: { ops } })); }

  /** POST lists/<n>/restore: a list the person deleted comes back with its members (the owner, within 30 days). */
  async restoreList(id) { await this.api('POST', `lists/${this._id(id)}/restore`, { body: {} }); return {}; }

  async shoppingFamily(uid, on) {
    const r = await this.api('PUT', `shopping/lists/${this._uid(uid)}/family`, { body: { on: on === true } });
    return { list: N.normalizeShopList(r.list) };
  }

  async shoppingGoing(uid) {
    const r = await this.api('POST', `shopping/lists/${this._uid(uid)}/going`, { body: {} });
    return { notified: N.count(r.notified) || 0, chat: r.chat === true };
  }

  async shoppingAssign(uid, body) {
    const r = await this.api('POST', `shopping/lists/${this._uid(uid)}/assign`, { body });
    return { list: N.normalizeShopList(r.list), notified: N.count(r.notified) || 0 };
  }

  // ── places (plugin 1.5.0) ────────────────────────────────

  /** GET places → { places („Meine Orte“), family (Zuhause, the rule places of Familie), favs (the remembered place per kind / name) } */
  async places() { return N.normalizePlaces(await this.api('GET', 'places')); }

  async _place(p) {
    const place = N.normalizePlace((await p).place);
    if (!place) throw new NotesError('bad place answer', { code: 'bad_response' });
    return place;
  }

  createPlace(body) { return this._place(this.api('POST', 'places', { body })); }

  updatePlace(id, body) { return this._place(this.api('PATCH', `places/${this._id(id)}`, { body })); }

  /** DELETE places/<id> — tasks that hang on the place keep it; a second call answers `gone`. */
  /** plugin 1.8.0: a place another plugin still uses → 409 in_use { usedBy }; force deletes it all the same. */
  async deletePlace(id, { force = false } = {}) {
    const r = await this.api('DELETE', `places/${this._id(id)}`, force ? { params: { force: 1 } } : undefined);
    return { gone: r.gone === true };
  }

  async setPlaceFav(body) { return N.normalizeFavs((await this.api('PUT', 'places/favs', { body })).favs); }

  /** POST places/search (utils/notes.js placeSearchArg: near one of the person's places — no position leaves this PC). */
  async searchPlaces(body) { return N.normalizePlaceSearch(await this.api('POST', 'places/search', { body, timeout: PLACE_SEARCH_TIMEOUT_MS, reads: true })); }

  /** POST tasks/<id>/place/consent { accept } — the person whose phone is to watch the place → 'accepted' | 'declined' */
  async placeConsent(id, accept) {
    const r = await this.api('POST', `tasks/${this._id(id)}/place/consent`, { body: { accept: accept === true } });
    if (r.consent !== 'accepted' && r.consent !== 'declined') throw new NotesError('bad consent answer', { code: 'bad_response' });
    return r.consent;
  }

  async item(id) {
    const r = await this.api('GET', `items/${this._id(id)}`);
    return { item: N.normalizeItem(r.item), taskId: N.posId(r.taskId) };
  }

  async completeItem(id, done) {
    const r = await this.api('POST', `items/${this._id(id)}/complete`, { body: { done } });
    return { item: N.normalizeItem(r.item), taskId: N.posId(r.taskId) };
  }

  async carryItem(id) { return N.normalizeTask((await this.api('POST', `items/${this._id(id)}/carry`, { body: {} })).task); }

  // ── events of the calendar in Mail (plugin 1.9.0) ────────

  /** GET events/calendars → utils/notes-events.js normalizeCalendars */
  async eventCalendars() { return E.normalizeCalendars(await this.api('GET', 'events/calendars')); }

  /** POST events (the body of utils/notes-events.js eventCreate, with the clientId of this PC) → { event, items, clientId, replayed } */
  async createEvent(body) {
    const r = E.normalizeCreated(await this.api('POST', 'events', { body }));
    if (!r.event.id) throw new NotesError('bad event answer', { code: 'bad_response' });
    return r;
  }

  async updateEvent(id, body) { return E.normalizeCreated(await this.api('PATCH', `events/${this._id(id)}`, { body })); }

  /** DELETE events/<id> → { removed } (false: not made through the hub, or gone already) — safe to repeat. */
  async deleteEvent(id) { const r = await this.api('DELETE', `events/${this._id(id)}`); return { removed: r.removed === true }; }

  // ── notebooks and notes ──────────────────────────────────

  async notebooks(area) {
    const r = await this.api('GET', 'notebooks', { params: area ? { area } : undefined });
    return { notebooks: (r.notebooks || []).map(N.normalizeNotebook).filter(Boolean), total: N.count(r.total) || 0 };
  }

  async createNotebook(body) { return N.normalizeNotebook((await this.api('POST', 'notebooks', { body })).notebook); }

  async updateNotebook(id, body) { return N.normalizeNotebook((await this.api('PATCH', `notebooks/${this._id(id)}`, { body })).notebook); }

  async deleteNotebook(id) { const r = await this.api('DELETE', `notebooks/${this._id(id)}`); return { left: r.left === true }; }

  async setNotebookMembers(id, members) { return N.normalizeNotebook((await this.api('PUT', `notebooks/${this._id(id)}/members`, { body: { members } })).notebook); }

  async notes(params) {
    const r = await this.api('GET', 'notes', { params });
    return { notes: (r.notes || []).map(N.normalizeNoteSummary).filter(Boolean), next: typeof r.next === 'string' && /^\d{1,15}:\d{1,15}$/.test(r.next) ? r.next : null };
  }

  async note(id) { return this._note(this.api('GET', `notes/${this._id(id)}`)); }

  async _note(p) {
    const n = N.normalizeNote((await p).note);
    if (!n) throw new NotesError('bad note answer', { code: 'bad_response' });
    return n;
  }

  createNote(body) { return this._note(this.api('POST', 'notes', { body })); }

  updateNote(id, body) { return this._note(this.api('PATCH', `notes/${this._id(id)}`, { body })); }

  async deleteNote(id) { await this.api('DELETE', `notes/${this._id(id)}`); return {}; }

  checkNote(id, line, done) { return this._note(this.api('POST', `notes/${this._id(id)}/check`, { body: { line, done } })); }

  async noteToTask(id, body) {
    const r = await this.api('POST', `notes/${this._id(id)}/task`, { body });
    return { task: N.normalizeTask(r.task), note: r.note ? N.normalizeNote(r.note) : null };
  }

  // ── attachments ──────────────────────────────────────────

  async addAttachment(body) { return N.normalizeAttachment((await this.api('POST', 'attachments', { body })).attachment); }

  async attachment(id) { return N.normalizeAttachment((await this.api('GET', `attachments/${this._id(id)}`)).attachment); }

  async deleteAttachment(id) { await this.api('DELETE', `attachments/${this._id(id)}`); return {}; }

  async setAttachmentText(id, text) { await this.api('PUT', `attachments/${this._id(id)}/text`, { body: { text } }); return {}; }

  /** Uploads a file of this PC (or a temporary ciphertext) → { mediaId, mime, bytes }. */
  upload(file, opts) { return this.media.upload(file, opts); }

  _mediaUrl(url) {
    if (typeof url !== 'string' || !MEDIA_URL_RE.test(url) || url.includes('..')) throw new NotesError('invalid media url', { code: 'invalid' });
    return url;
  }

  /** The bytes of an attachment's signed URL (a picture in a note) → { mime, data }. */
  async mediaBytes(url, maxBytes = IMAGE_MAX) { return this.http._binary(this._mediaUrl(url), maxBytes, 60000); }

  /** Streams an attachment into `dest` (writable) → { bytes, mime }. */
  streamMedia(url, dest, opts = {}) { return this.media._stream(this._mediaUrl(url), dest, { maxBytes: MAX_FILE_BYTES, ...opts }); }

  // ── Tresor notebooks (the interface of services/drive-vault.js) ──

  async _vaultAnswer(p) {
    const v = N.normalizeVault((await p).vault);
    if (!v) throw new NotesError('bad vault answer', { code: 'bad_response' });
    return v;
  }

  async vaults() {
    const r = await this.api('GET', 'vaults');
    return (Array.isArray(r.vaults) ? r.vaults : []).slice(0, 1000).map(N.normalizeVault).filter(Boolean);
  }

  vault(id) { return this._vaultAnswer(this.api('GET', `vaults/${this._vid(id)}`)); }

  /** POST vaults { id, area, nameCipher, recoveryPub, recoveryAuth, recoveryWrap, device, wrap } → { vault, notebook } */
  async createVault(body) {
    const r = await this.api('POST', 'vaults', { body: { ...body, id: this._vid(body && body.id) } });
    const vault = N.normalizeVault(r.vault);
    const notebook = N.normalizeNotebook(r.notebook);
    if (!vault || !notebook) throw new NotesError('bad vault answer', { code: 'bad_response' });
    return { vault, notebook };
  }

  async vaultKeys(id, deviceId) {
    const r = drive.normalizeVaultKeys(await this.api('GET', `vaults/${this._vid(id)}/keys`, { params: { deviceId: this._vid(deviceId) } }));
    if (!r) throw new NotesError('bad keys answer', { code: 'bad_response' });
    return r;
  }

  async vaultRecovery(id) {
    const r = drive.normalizeVaultRecovery(await this.api('GET', `vaults/${this._vid(id)}/recovery`));
    if (!r) throw new NotesError('bad recovery answer', { code: 'bad_response' });
    return r;
  }

  setVaultRecovery(id, body) { return this._vaultAnswer(this.api('PUT', `vaults/${this._vid(id)}/recovery`, { body })); }

  async vaultDevices(id) {
    const r = await this.api('GET', `vaults/${this._vid(id)}/devices`);
    return (Array.isArray(r.devices) ? r.devices : []).slice(0, 500).map(drive.normalizeVaultDevice).filter(Boolean);
  }

  async _deviceAnswer(p) {
    const d = drive.normalizeVaultDevice((await p).device);
    if (!d) throw new NotesError('bad device answer', { code: 'bad_response' });
    return d;
  }

  askVault(id, { publicKey, name = null, platform = 'windows' }) {
    const body = { publicKey, platform };
    if (name) body.name = String(name).slice(0, 80);
    return this._deviceAnswer(this.api('POST', `vaults/${this._vid(id)}/devices`, { body }));
  }

  approveVaultDevice(id, deviceId, body) { return this._deviceAnswer(this.api('POST', `vaults/${this._vid(id)}/devices/${this._vid(deviceId)}/approve`, { body })); }

  revokeVaultDevice(id, deviceId) { return this._deviceAnswer(this.api('DELETE', `vaults/${this._vid(id)}/devices/${this._vid(deviceId)}`)); }

  rotateVault(id, body) { return this._vaultAnswer(this.api('POST', `vaults/${this._vid(id)}/rotate`, { body })); }

  // ── moving over ──────────────────────────────────────────

  async msAccounts() { return N.normalizeMsAccounts(await this.api('GET', 'import/mstodo/accounts')); }

  async msConsent(accountId, deviceId = null) {
    const r = N.normalizeConsent(await this.api('POST', 'import/mstodo/consent', { body: { accountId, ...(deviceId ? { deviceId } : {}) }, timeout: 30000 }));
    if (!r) throw new NotesError('bad consent answer', { code: 'bad_response' });
    return r;
  }

  async msPreview(accountId) { return N.normalizeMsPreview(await this.api('GET', 'import/mstodo/preview', { params: { accountId }, timeout: 90000 })); }

  async msStart(body) { return N.normalizeJob((await this.api('POST', 'import/mstodo/start', { body })).job); }

  async job(id) { return N.normalizeJob((await this.api('GET', `import/jobs/${this._id(id)}`)).job); }

  async msLinks() { return N.normalizeMsLinks(await this.api('GET', 'import/mstodo/links')); }

  async msUnlink(id) { await this.api('DELETE', `import/mstodo/links/${this._id(id)}`); return {}; }

  async dsStart(body) { return N.normalizeJob((await this.api('POST', 'import/dsnote/start', { body })).job); }

  async dsNotebook(job, body) {
    const r = await this.api('POST', `import/dsnote/${this._id(job)}/notebook`, { body });
    const id = N.posId(r.notebookId);
    if (!id) throw new NotesError('bad notebook answer', { code: 'bad_response' });
    return id;
  }

  async dsNotes(job, notebookId, notes) {
    const r = await this.api('POST', `import/dsnote/${this._id(job)}/notes`, { body: { notebookId, notes }, timeout: IMPORT_TIMEOUT_MS });
    return { imported: N.count(r.imported) || 0, skipped: N.count(r.skipped) || 0 };
  }

  async dsFinish(job, body) { return N.normalizeJob((await this.api('POST', `import/dsnote/${this._id(job)}/finish`, { body })).job); }
}

NotesApi.NotesError = NotesError;
NotesApi.MAX_FILE_BYTES = MAX_FILE_BYTES;

module.exports = NotesApi;
