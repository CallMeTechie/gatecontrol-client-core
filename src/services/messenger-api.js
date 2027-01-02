'use strict';

/**
 * GateControl – Messenger API (Core service)
 *
 * REST calls of the Messenger plugin for the Windows apps, over the device
 * token of the existing ApiClient (same headers, same axios instance; it is
 * re-read on every call because configure() replaces it):
 *
 *   GET  /api/v1/client/plugins                              usable plugins (is the messenger there?)
 *   ALL  /api/v1/client/plugins/gatecontrol-messenger/api/…  the chat API (plugin README "App-API")
 *   PUT  /api/v1/client/plugins/gatecontrol-messenger/media  raw upload → { mediaId, mime, bytes }
 *   GET  /api/v1/client/plugins/gatecontrol-messenger/media/<id>  download
 *   GET  /avatars/<file>                                     account pictures
 *   GET  /notify-media/<file>                                pictures of notifications (Messenger 1.6 notice cards)
 *
 * Every failure is thrown as a MessengerError { status, code, message }:
 * `code` is the plugin's code (`not_found`, `edit_window`, …), the host's
 * upload codes (`too_large`, `unsupported_type`, `quota_exceeded`, …),
 * 'network' (no answer, or a 401 / 403 that is none of GateControl: `blocked`, utils/answer-kind.js), 'timeout' or
 * `http_<status>`.
 */

const {
  PLUGIN_ID, API_BASE, MEDIA_BASE, PLUGINS_PATH, MEDIA_KINDS, isMediaId, isAvatarPath, isNotifyMediaPath, isApiPath, posInt, baseMime, toBuffer, prefsBody,
  BRIDGE_FLOWS, isBridgeNet, isBridgeId,
} = require('../utils/messenger');
const scan = require('../utils/scan');
const { isRedirected } = require('../utils/same-origin');
const { jobOf } = require('../utils/account-job');
const Kind = require('../utils/answer-kind');

const JSON_TIMEOUT_MS = 15000;
// POST bridges/:network/login/:process/:step waits at the server for the phone (up to 15 s per call).
const BRIDGE_WAIT_TIMEOUT_MS = 30000;
// Routes that know chats over a bridge (Messenger 1.14): they carry ?bridged=1 while `bridged` is set — and (1.20, while
// `channels` is set as well) ?channels=1: GET conversations leaves the channels out, GET channels lists them.
// Messenger 1.21: … and (while `persons` is set) ?people=1 — one entry per person, `way` on every message, persons/….
const BRIDGED_ROUTE_RE = /^(?:conversations|messages|channels|persons)(?:\/|$)/;
const UPLOAD_TIMEOUT_MS = 10 * 60 * 1000;
const DOWNLOAD_TIMEOUT_MS = 5 * 60 * 1000;
const DEFAULT_MAX_DOWNLOAD = 64 * 1024 * 1024;
const AVATAR_MAX = 2 * 1024 * 1024;
const NOTICE_IMAGE_MAX = 1024 * 1024;

class MessengerError extends Error {
  constructor(message, { status = null, code = 'failed', body = null, retryAfter = null } = {}) {
    super(message);
    this.name = 'MessengerError';
    this.status = status;
    this.code = code;
    // Seconds of a `Retry-After` (423 scan_pending: the host's virus scan is still running); not enumerable.
    if (Number.isSafeInteger(retryAfter) && retryAfter > 0) Object.defineProperty(this, 'retryAfter', { value: retryAfter, enumerable: false, writable: true });
    // The refusal's JSON body (extra fields such as Vault's `current` / `account` / `left`); not enumerable, so
    // errors still compare and log as before.
    if (body && typeof body === 'object') Object.defineProperty(this, 'body', { value: body, enumerable: false });
  }

  /** Network trouble, timeouts, 5xx and 429: worth another try later. */
  get transient() {
    if (this.code === 'network' || this.code === 'timeout' || this.code === 'not_configured') return true;
    return this.status === 429 || this.status === 408 || (this.status >= 500 && this.status !== 507);
  }
}

/** What Node names in err.syscall for files only ('read' and 'write' are sockets' too), and codes only files have. */
const FILE_CALLS = new Set(['open', 'opendir', 'scandir', 'stat', 'lstat', 'fstat', 'access', 'rename', 'mkdir', 'unlink', 'rm', 'rmdir', 'copyfile', 'ftruncate', 'utime', 'futime']);
const FILE_CODES = new Set(['EIO', 'EBUSY', 'EISDIR', 'ENOTDIR', 'EROFS']);

/**
 * axios error (or anything thrown) → MessengerError. A file on this PC: 'disk_full', or 'file_access' (it could not be
 * opened, read or written) – not 'network'.
 */
function toMessengerError(err) {
  if (err instanceof MessengerError) return err;
  const res = err && err.response;
  if (res) {
    let data = res.data;
    if (Buffer.isBuffer(data) || data instanceof ArrayBuffer) {
      try { data = JSON.parse(Buffer.from(data).toString('utf8')); } catch { data = null; }
    }
    // a block of the address, a firewall, the page of a proxy: nobody has refused anything, the server was not reached
    if (Kind.isForeign(res.status, data, res.headers)) {
      const e = new MessengerError(`HTTP ${res.status}, not an answer of GateControl`, { code: 'network' });
      Object.defineProperty(e, 'blocked', { value: true, enumerable: false });
      return e;
    }
    const code = data && typeof data === 'object' && typeof data.code === 'string' ? data.code
      : (data && typeof data === 'object' && typeof data.error === 'string' && /^[a-z_]{2,40}$/.test(data.error) ? data.error : `http_${res.status}`);
    const message = data && typeof data === 'object' && typeof data.error === 'string' ? data.error : `HTTP ${res.status}`;
    const retryAfter = res.status === 423 || res.status === 429 || res.status === 503 ? scan.retryAfterOf(res.headers && res.headers['retry-after']) : null;
    return new MessengerError(message, { status: res.status, code, body: data && typeof data === 'object' ? data : null, retryAfter });
  }
  const c = err && err.code;
  if (isRedirected(err)) return new MessengerError('the server redirects to another address', { code: 'redirected' });
  // a file on this PC, not the connection
  if (c === 'ENOSPC' || c === 'EDQUOT') return new MessengerError('no space left on this PC', { code: 'disk_full' });
  if (typeof c === 'string' && (FILE_CALLS.has(err.syscall) || FILE_CODES.has(c))) return new MessengerError(`a file on this PC could not be read or written (${c})`, { code: 'file_access' });
  if (c === 'ECONNABORTED' || c === 'ETIMEDOUT' || (err && /timeout/i.test(String(err.message)))) {
    return new MessengerError('timeout', { code: 'timeout' });
  }
  return new MessengerError((err && err.message) || 'network error', { code: 'network' });
}

/**
 * A refusal of a streamed download (`responseType: 'stream'`) carries its JSON body as a stream: read it (≤ 16 KiB,
 * ≤ 3 s) into a Buffer first, so toMessengerError sees the code (423 quarantined, scan_pending, …).
 */
async function bufferErrorBody(err) {
  const res = err && err.response;
  const d = res && res.data;
  if (!d || typeof d.on !== 'function' || typeof d.read !== 'function') return err;
  const chunks = [];
  let size = 0;
  await new Promise((resolve) => {
    const done = () => { clearTimeout(timer); resolve(); };
    const timer = setTimeout(() => { try { d.destroy(); } catch { /* ignore */ } done(); }, 3000);
    d.on('data', (c) => {
      size += c.length;
      if (size > 16384) { try { d.destroy(); } catch { /* ignore */ } done(); return; }
      chunks.push(Buffer.from(c));
    });
    d.on('end', done);
    d.on('error', done);
    d.on('close', done);
  });
  res.data = Buffer.concat(chunks);
  return err;
}

class MessengerApi {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClient / ApiClientPro (its axios `client`)
   * @param {object} [opts.log]
   */
  constructor({ apiClient, log } = {}) {
    this.apiClient = apiClient;
    this.log = log || { info() {}, warn() {}, debug() {}, error() {} };
    // Messenger 1.14: this app shows chats over a bridge — set by the service once the server names the feature
    // (`linked_services` / `bridge_chats`). Without the mark such a chat does not exist for a client (404).
    this.bridged = false;
    // Messenger 1.20: … and knows channels (`bridge_channels`): they leave GET conversations for GET channels
    this.channels = false;
    // Messenger 1.21: … and knows persons (`chat_people`): one entry per human over several ways
    this.persons = false;
    // the answers to changes belong to the account as well (a service that keeps them sets it)
    this.strict = false;
  }

  /** The access every request uses: in a job (utils/account-job.js) its own, compared right before each request. */
  _client() {
    const job = jobOf(this.apiClient);
    if (job && job.scope !== this.scope()) throw this.changed();
    const c = job ? job.client : this.apiClient && this.apiClient.client;
    if (!c) throw new MessengerError('not configured', { code: 'not_configured' });
    return c;
  }

  /** An answer for another account than the one of now counts for nothing. `done`: what was asked for has been done. */
  _same(scope, done = false) {
    if (scope === this.scope()) return;
    throw Object.assign(this.changed(), done ? { done: true } : {});
  }

  changed() { return new MessengerError('another server or token is set up', { code: 'server_changed' }); }

  /** The configured server (origin + token) — changes reset the caches. */
  scope() {
    const a = this.apiClient || {};
    // an address that only became https is the same server (ApiClient._toHttps)
    return a.serverUrl && a.apiKey ? `${String(a.scopeUrl || a.serverUrl).replace(/\/+$/, '')}\n${a.apiKey}` : '';
  }

  /**
   * `reads`: a POST that only asks (a search, a question to the AI, a check before a change). Its answer is compared with the
   * access of now like that of a GET; for another account it counts for nothing ('server_changed').
   * A POST that changes something is not marked: the server of before has carried it out, and the services keep the books by its
   * answer. Were it an error, they would take it for failed – and send it again for the account of now, or ask the person to.
   * `strict` (chat, mail) compares those as well; the error says so then (`done`), and nobody sends them again.
   */
  async _call(method, path, { body, params, timeout = JSON_TIMEOUT_MS, headers = null, reads = false } = {}) {
    const client = this._client();
    const scope = this.scope();
    const asks = method === 'GET' || reads === true;
    const compare = asks || this.strict;
    try {
      const res = await client.request({ method, url: path, data: body, params, timeout, ...(headers ? { headers } : {}) });
      const data = res.data;
      if (compare) this._same(scope, !asks);
      if (data && typeof data === 'object' && data.ok === false) {
        throw new MessengerError(typeof data.error === 'string' ? data.error : 'refused', { status: res.status, code: data.code || 'failed', body: data });
      }
      return data && typeof data === 'object' ? data : {};
    } catch (err) {
      if (compare && !(err instanceof MessengerError)) this._same(scope);
      throw toMessengerError(err);
    }
  }

  /** Plugin route below …/gatecontrol-messenger/api/. */
  api(method, path, opts) {
    if (this.bridged && BRIDGED_ROUTE_RE.test(path)) {
      const o = opts || {};
      return this._call(method, API_BASE + path, { ...o, params: { ...(o.params || {}), bridged: 1, ...(this.channels ? { channels: 1 } : {}), ...(this.persons ? { people: 1 } : {}) } });
    }
    return this._call(method, API_BASE + path, opts);
  }

  // ── Availability ─────────────────────────────────────────

  /**
   * Is the messenger usable for this token? GET /api/v1/client/plugins
   * → { available, tab, version } ; available=false on servers without the
   * route (404) or without the plugin. Other failures throw.
   */
  async availability() {
    let data;
    try {
      data = await this._call('GET', PLUGINS_PATH);
    } catch (err) {
      if (err.status === 404) return { available: false, reason: 'unsupported', tab: null, version: null };
      throw err;
    }
    const list = Array.isArray(data.plugins) ? data.plugins : [];
    const p = list.find((x) => x && x.id === PLUGIN_ID);
    if (!p) return { available: false, reason: 'not_installed', tab: null, version: null };
    const tab = p.tab && typeof p.tab === 'object' ? { label: typeof p.tab.label === 'string' ? p.tab.label.slice(0, 40) : null } : null;
    return { available: !!tab, reason: tab ? null : 'hidden', tab, version: typeof p.version === 'string' ? p.version : null };
  }

  // ── Chat API ─────────────────────────────────────────────

  async me() { return this.api('GET', 'me'); }

  /** PUT prefs: readReceipts / typing / preview and (1.4.0) partial privacy / notify / chats. */
  async setPrefs(prefs) {
    return this.api('PUT', 'prefs', { body: prefsBody(prefs) });
  }

  async people() { return this.api('GET', 'people'); }

  async conversations({ since } = {}) {
    return this.api('GET', 'conversations', { params: since ? { since } : undefined });
  }

  /** Messenger 1.20: the page „Kanäle“ → { channels: [conversation], removed, unread, serverTime } (only with ?channels=1). */
  async channelList({ since } = {}) {
    if (!this.bridged || !this.channels) throw new MessengerError('not supported', { code: 'unsupported' });
    return this.api('GET', 'channels', { params: since ? { since } : undefined });
  }

  async createConversation(body) { return this.api('POST', 'conversations', { body }); }

  async conversation(id) { return this.api('GET', `conversations/${this._id(id)}`); }

  async patchConversation(id, body) { return this.api('PATCH', `conversations/${this._id(id)}`, { body }); }

  /**
   * { limit, before | after | changedSince | around } — `around` (Messenger
   * ≥ 1.1.0) answers the page around a message with hasMoreBefore /
   * hasMoreAfter; every answer of 1.1.0 carries `serverTime`.
   */
  async messages(id, { limit, before, after, changedSince, around } = {}) {
    const params = {};
    if (Number.isSafeInteger(limit) && limit > 0) params.limit = Math.min(100, limit);
    if (posInt(before)) params.before = posInt(before);
    else if (posInt(after)) params.after = posInt(after);
    else if (posInt(around)) params.around = posInt(around);
    else if (typeof changedSince === 'string' && changedSince) params.changedSince = changedSince;
    return this.api('GET', `conversations/${this._id(id)}/messages`, { params });
  }

  async send(id, body) { return this.api('POST', `conversations/${this._id(id)}/messages`, { body }); }

  // ── Messenger 1.21: persons (only with ?people=1) ──

  _needPersons() {
    if (!this.bridged || !this.persons) throw new MessengerError('not supported', { code: 'unsupported' });
  }

  /** GET persons/:id → { conversation (the list entry), person } */
  async person(id) { this._needPersons(); return this.api('GET', `persons/${this._id(id)}`); }

  /**
   * GET persons/:id/messages { limit, before | after | around | changedSince, way } → { messages (by time), hasMore,
   * [hasMoreBefore, hasMoreAfter], ways: [{ conversationId, way, lastReadId, readUpTo, deliveredUpTo }], serverTime }
   */
  async personMessages(id, { limit, before, after, changedSince, around, way } = {}) {
    this._needPersons();
    const params = {};
    if (Number.isSafeInteger(limit) && limit > 0) params.limit = Math.min(100, limit);
    if (posInt(before)) params.before = posInt(before);
    else if (posInt(after)) params.after = posInt(after);
    else if (posInt(around)) params.around = posInt(around);
    else if (typeof changedSince === 'string' && changedSince) params.changedSince = changedSince;
    if (typeof way === 'string' && /^[a-z]{2,20}$/.test(way)) params.way = way;
    return this.api('GET', `persons/${this._id(id)}/messages`, { params });
  }

  /** POST persons/:id/messages — the server picks the way → { message, duplicate, way, conversationId } */
  async personSend(id, body) { this._needPersons(); return this.api('POST', `persons/${this._id(id)}/messages`, { body }); }

  /** POST persons/:id/read { upTo? } → { unread, ways: [{ conversationId, way, lastReadId, unread }] } */
  async personRead(id, upTo = null) { this._needPersons(); return this.api('POST', `persons/${this._id(id)}/read`, { body: posInt(upTo) ? { upTo: posInt(upTo) } : {} }); }

  async personSearch(id, q, way = null) {
    this._needPersons();
    return this.api('GET', `persons/${this._id(id)}/search`, { params: { q, ...(typeof way === 'string' && /^[a-z]{2,20}$/.test(way) ? { way } : {}) } });
  }

  /** PATCH persons/:id { name?, notify?, mutedUntil? } → { conversation, person } */
  async patchPerson(id, body) { this._needPersons(); return this.api('PATCH', `persons/${this._id(id)}`, { body }); }

  /** Messenger 1.27: PUT persons/:id { replyPref } („Nachrichten senden über“: auto | gatecontrol | network) → { conversation, person } */
  async setReplyPref(id, replyPref) { this._needPersons(); return this.api('PUT', `persons/${this._id(id)}`, { body: { replyPref } }); }

  async archivePerson(id, archived) { this._needPersons(); return this.api('POST', `persons/${this._id(id)}/archive`, { body: { archived: archived === true } }); }

  /** POST persons { conversationIds, userId?, name? } → { conversation, person } */
  async mergePersons(body) { this._needPersons(); return this.api('POST', 'persons', { body }); }

  /** DELETE persons/:id/ways/:conversationId („Trennen“) — without a way: every way → { person | null, conversations } */
  async splitPerson(id, conversationId = null) {
    this._needPersons();
    return this.api('DELETE', conversationId ? `persons/${this._id(id)}/ways/${this._id(conversationId)}` : `persons/${this._id(id)}`);
  }

  async personSuggestions() { this._needPersons(); return this.api('GET', 'persons/suggestions'); }

  async answerSuggestion(id, action) {
    this._needPersons();
    if (typeof id !== 'string' || !/^\d{1,15}-\d{1,15}$/.test(id)) throw new MessengerError('invalid id', { code: 'invalid' });
    return this.api('POST', `persons/suggestions/${id}`, { body: { action } });
  }

  async personCandidates(conversationId) { this._needPersons(); return this.api('GET', 'persons/candidates', { params: { conversationId: this._id(conversationId) } }); }

  async edit(messageId, text) { return this.api('PATCH', `messages/${this._id(messageId)}`, { body: { text } }); }

  async remove(messageId, scope = 'me') {
    return this.api('DELETE', `messages/${this._id(messageId)}`, { params: { for: scope === 'all' ? 'all' : 'me' } });
  }

  async react(messageId, emoji) {
    return this.api('PUT', `messages/${this._id(messageId)}/reaction`, { body: { emoji: emoji == null ? null : emoji } });
  }

  async read(id, upTo) { return this.api('POST', `conversations/${this._id(id)}/read`, { body: { upTo: this._id(upTo) } }); }

  async typing(id, stop = false) { return this.api('POST', `conversations/${this._id(id)}/typing`, { body: stop ? { stop: true } : {} }); }

  async active(id, active = true) { return this.api('POST', `conversations/${this._id(id)}/active`, { body: active ? {} : { active: false } }); }

  async search(id, q) { return this.api('GET', `conversations/${this._id(id)}/search`, { params: { q } }); }

  async mediaList(id, { kind = 'all', before, limit } = {}) {
    const params = { kind: MEDIA_KINDS.includes(kind) ? kind : 'all' };
    if (posInt(before)) params.before = posInt(before);
    if (Number.isSafeInteger(limit) && limit > 0) params.limit = Math.min(100, limit);
    return this.api('GET', `conversations/${this._id(id)}/media`, { params });
  }

  // ── Messenger 1.4.0: status and stories ─────────────────

  async myStatus() { return this.api('GET', 'status'); }

  async putStatus(body) { return this.api('PUT', 'status', { body }); }

  async deleteStatus() { return this.api('DELETE', 'status'); }

  async statusFeed() { return this.api('GET', 'status/feed'); }

  async createStory(body) { return this.api('POST', 'status/stories', { body }); }

  async deleteStory(id) { return this.api('DELETE', `status/stories/${this._id(id)}`); }

  async storySeen(id) { return this.api('POST', `status/stories/${this._id(id)}/seen`, { body: {} }); }

  async storyViewers(id) { return this.api('GET', `status/stories/${this._id(id)}/viewers`); }

  async storyReact(id, emoji) { return this.api('POST', `status/stories/${this._id(id)}/react`, { body: { emoji } }); }

  // Messenger 1.25: a contact's WhatsApp status — watched; an answer or a reaction as a message into the WhatsApp chat
  async bridgedStorySeen(id) { return this.api('POST', `status/bridged/${this._id(id)}/seen`, { body: {} }); }

  async bridgedStoryReply(id, body) { return this.api('POST', `status/bridged/${this._id(id)}/reply`, { body }); }

  // ── Messenger 1.4.0: blocks, archive, pins, lists, export, reminders, suggest ──

  async blocks() { return this.api('GET', 'blocks'); }

  async block(userId) { return this.api('POST', 'blocks', { body: { userId: this._id(userId) } }); }

  async unblock(userId) { return this.api('DELETE', `blocks/${this._id(userId)}`); }

  async archive(id, archived) { return this.api('POST', `conversations/${this._id(id)}/archive`, { body: { archived: archived === true } }); }

  async pin(id, messageId) { return this.api('POST', `conversations/${this._id(id)}/pins`, { body: { messageId: this._id(messageId) } }); }

  async unpin(id, messageId) { return this.api('DELETE', `conversations/${this._id(id)}/pins/${this._id(messageId)}`); }

  async lists() { return this.api('GET', 'lists'); }

  async putLists(lists) { return this.api('PUT', 'lists', { body: { lists } }); }

  /** One part of the text export (newest first, `before` continues with older ones). */
  async exportChat(id, { before } = {}) {
    const params = { format: 'txt' };
    if (posInt(before)) params.before = posInt(before);
    return this.api('GET', `conversations/${this._id(id)}/export`, { params, timeout: 60000 });
  }

  async remind(messageId, at) { return this.api('POST', `messages/${this._id(messageId)}/remind`, { body: { at } }); }

  async reminders() { return this.api('GET', 'reminders'); }

  async deleteReminder(id) { return this.api('DELETE', `reminders/${this._id(id)}`); }

  async suggest(messageId) { return this.api('GET', `messages/${this._id(messageId)}/suggest`); }

  async toList(messageId, body) { return this.api('POST', `messages/${this._id(messageId)}/to-list`, { body }); }

  async toCalendar(messageId, body) { return this.api('POST', `messages/${this._id(messageId)}/to-calendar`, { body }); }

  async familiePlaces() { return this.api('GET', 'familie/places'); }
  /** Messenger 1.28 (`profilePlaces`): the place choice — profile places and Familie's places with `ref`. */
  async places() { return this.api('GET', 'places'); }

  /**
   * Messenger 1.10: the file of a message into the person's Drive
   * (`folderId`: a folder picked with Drive's own API; without: Meine Dateien › Messenger)
   * → { saved: { nodeId, name, where } }. Drive's codes: no_seat, not_licensed, forbidden,
   * not_found, quota, drive_unavailable, rate_limited, …
   */
  async toDrive(messageId, folderId = null) {
    const body = folderId ? { folderId: this._id(folderId) } : {};
    return this.api('POST', `messages/${this._id(messageId)}/to-drive`, { body, timeout: 60000 });
  }

  // ── Messenger 1.4.0: polls, events, live arrival ─────────

  async vote(messageId, optionIds) { return this.api('POST', `messages/${this._id(messageId)}/vote`, { body: { optionIds } }); }

  async addPollOption(messageId, text) { return this.api('POST', `messages/${this._id(messageId)}/options`, { body: { text } }); }

  async closePoll(messageId) { return this.api('POST', `messages/${this._id(messageId)}/close`, { body: {} }); }

  async nudgePoll(messageId) { return this.api('POST', `messages/${this._id(messageId)}/nudge`, { body: {} }); }

  async rsvp(messageId, body) { return this.api('POST', `messages/${this._id(messageId)}/rsvp`, { body }); }

  async checkItem(messageId, itemId, done) {
    const item = String(itemId || '');
    if (!/^[A-Za-z0-9_-]{1,40}$/.test(item)) throw new MessengerError('invalid item', { code: 'invalid' });
    return this.api('POST', `messages/${this._id(messageId)}/checklist/${item}`, { body: { done: done === true } });
  }

  async patchEvent(messageId, body) { return this.api('PATCH', `messages/${this._id(messageId)}/event`, { body }); }

  async stopArrival(messageId) { return this.api('POST', `messages/${this._id(messageId)}/arrival/stop`, { body: {} }); }

  // ── Messenger 1.4.0: home actions and plugin cards ───────

  async actions() { return this.api('GET', 'actions'); }

  /** op: run | approve | deny → { message, result }. body: { actionId, plugin } for a card button. */
  async action(messageId, op, body = {}) {
    if (!['run', 'approve', 'deny'].includes(op)) throw new MessengerError('invalid op', { code: 'invalid' });
    return this.api('POST', `messages/${this._id(messageId)}/action/${op}`, { body, timeout: 30000 });
  }

  /** The picture of a plugin card → { mime, bytes, data (base64) }. */
  async cardImage(messageId) { return this.api('GET', `messages/${this._id(messageId)}/card/image`); }

  /**
   * POST to a path of the plugin's client API from a push action
   * (`reply` / `mark_read`): relative, validated (no `..`, no query).
   */
  async postPath(path, body = {}) {
    const p = String(path || '').replace(/^\/+/, '');
    if (!isApiPath(p)) throw new MessengerError('invalid path', { code: 'invalid' });
    const b = body && typeof body === 'object' ? body : {};
    // Messenger 1.20: a button of a bridged push (`bridged: true`) says that this app knows channels as well
    // Messenger 1.21: … and persons
    return this.api('POST', p, { body: b.bridged === true && (this.channels || this.persons) ? { ...b, ...(this.channels ? { channels: true } : {}), ...(this.persons ? { people: true } : {}) } : b });
  }

  // ── Messenger 1.13 / 1.14: linked services and chats over a bridge ──

  /** The own links to other messengers → { bridges: { available, location, networks } }. */
  async bridges() { return this.api('GET', 'bridges'); }

  /** The notes before the first link were read → { consent }. */
  async bridgeConsent(network) { return this.api('POST', `bridges/${this._net(network)}/consent`, { body: { accept: true } }); }

  /** Start linking with a pairing code ('phone') or a QR code ('qr') → { login: { processId, step } }. */
  async bridgeLogin(network, flow) {
    if (!BRIDGE_FLOWS.includes(flow)) throw new MessengerError('invalid flow', { code: 'invalid' });
    return this.api('POST', `bridges/${this._net(network)}/login`, { body: { flow }, timeout: BRIDGE_WAIT_TIMEOUT_MS });
  }

  /**
   * The next step of a login: with `input` ({ <fieldId>: value }) it sends what the person typed, without it the
   * server waits for the phone → { login: { processId, step } | { processId, waiting: true } }.
   */
  async bridgeStep(network, processId, stepId, input = null) {
    const path = `bridges/${this._net(network)}/login/${this._bid(processId)}/${this._bid(stepId)}`;
    return this.api('POST', path, { body: input ? { input } : {}, timeout: BRIDGE_WAIT_TIMEOUT_MS });
  }

  /** Drop a login that was not finished. */
  async bridgeCancel(network, processId) { return this.api('DELETE', `bridges/${this._net(network)}/login/${this._bid(processId)}`); }

  /** Unlink the own account. */
  async bridgeUnlink(network, loginId) { return this.api('DELETE', `bridges/${this._net(network)}/logins/${this._bid(loginId)}`); }

  /**
   * Messenger 1.15: is this number at the service, under which name → { found, name, … }. The number goes in the
   * body only (never into the path or a log); the bridge asks the service, so the call may take up to 15 s.
   */
  async bridgeResolve(network, number) {
    return this.api('POST', `bridges/${this._net(network)}/resolve`, { body: { number }, timeout: BRIDGE_WAIT_TIMEOUT_MS });
  }

  /** Messenger 1.15: the direct chat with this number, made or found → { conversation, created }. */
  async bridgeChat(network, number) {
    return this.api('POST', `bridges/${this._net(network)}/chats`, { body: { number }, timeout: BRIDGE_WAIT_TIMEOUT_MS });
  }

  /** Messenger 1.17: what of the older messages comes over at a new link (0, 30 or -1 = everything) → { history }. */
  async bridgeHistory(days) { return this.api('PUT', 'bridges/history', { body: { days } }); }

  /**
   * Messenger 1.21 (GateControl with gc.bridges version 9): PUT bridges/recognition { allowed } → { recognition }.
   * Messenger 1.23: one consent per service — `network` other than whatsapp goes in the body → { recognition, recognitions }.
   */
  async bridgeRecognition(allowed, network = 'whatsapp') {
    const net = this._net(network);
    return this.api('PUT', 'bridges/recognition', { body: { allowed: allowed === true, ...(net !== 'whatsapp' ? { network: net } : {}) } });
  }

  /** Messenger 1.23: the linking step of a service with the QR code only on a second screen → { handoff }. */
  async bridgeHandoff(network, target) { return this.api('POST', `bridges/${this._net(network)}/handoff`, { body: { target } }); }

  /** Messenger 1.23: the second screen is not needed any more → { handoff: null }. */
  async bridgeHandoffEnd(network) { return this.api('DELETE', `bridges/${this._net(network)}/handoff`); }

  /** Messenger 1.17: fetch a file of the older history now (placeholder state on_request) → { message }. */
  async fetchFile(messageId) { return this.api('POST', `messages/${this._id(messageId)}/fetch`, { body: {} }); }

  /**
   * Messenger 1.18: the people for „Neuer Chat“ — GateControl, the WhatsApp contacts (sealed `ref`, no number) and the
   * address book of Mail → see utils normalizeNewChatContacts. `q` (≤ 100 characters) goes as a query parameter.
   */
  async newChatContacts(network, q) {
    const params = { network: this._net(network), ...(q ? { q } : {}) };
    return this.api('GET', 'contacts/new-chat', { params, timeout: BRIDGE_WAIT_TIMEOUT_MS });
  }

  /**
   * Messenger 1.18: the direct chat with a contact of contacts/new-chat → { conversation, created }: { ref } (a WhatsApp
   * contact, nothing checked) or { contactId, phoneKind } (an address book number, checked at the service — up to 15 s).
   */
  async bridgeContactChat(network, body) {
    return this.api('POST', `bridges/${this._net(network)}/chats`, { body, timeout: BRIDGE_WAIT_TIMEOUT_MS });
  }

  /** Messenger 1.14: an own message the bridge did not take, once more → { message }. */
  async resend(messageId) { return this.api('POST', `messages/${this._id(messageId)}/resend`, { body: {}, timeout: BRIDGE_WAIT_TIMEOUT_MS }); }

  // ── Media ────────────────────────────────────────────────

  /**
   * Raw upload (no JSON, no multipart) → { mediaId, mime, bytes }.
   * @param {{ data: Buffer|Uint8Array|ArrayBuffer, mime: string, onProgress?: Function }} file
   */
  async upload({ data, mime, onProgress } = {}) {
    const buf = toBuffer(data);
    const type = baseMime(mime);
    if (!buf || !buf.length) throw new MessengerError('empty file', { code: 'length_required' });
    if (!type) throw new MessengerError('no type', { code: 'unsupported_type' });
    const client = this._client();
    try {
      const res = await client.request({
        method: 'PUT',
        url: MEDIA_BASE,
        data: buf,
        headers: { 'Content-Type': type, 'Content-Length': String(buf.length) },
        timeout: UPLOAD_TIMEOUT_MS,
        maxBodyLength: Infinity,
        maxContentLength: 1024 * 1024,
        transformRequest: [(d) => d],
        onUploadProgress: typeof onProgress === 'function' ? (e) => { try { onProgress({ loaded: e.loaded, total: e.total || buf.length }); } catch { /* UI */ } } : undefined,
      });
      const d = res.data || {};
      if (!isMediaId(d.mediaId)) throw new MessengerError('bad upload answer', { status: res.status, code: 'bad_response' });
      return { mediaId: d.mediaId, mime: typeof d.mime === 'string' ? d.mime : type, bytes: Number(d.bytes) || buf.length };
    } catch (err) {
      throw toMessengerError(err);
    }
  }

  /** Download a file of a message → { mime, data: Buffer }. */
  async download(mediaId, { maxBytes = DEFAULT_MAX_DOWNLOAD } = {}) {
    if (!isMediaId(mediaId)) throw new MessengerError('invalid media id', { code: 'invalid' });
    return this._binary(`${MEDIA_BASE}/${mediaId}`, maxBytes, DOWNLOAD_TIMEOUT_MS);
  }

  /** Account picture (/avatars/… of the own server) → { mime, data }. */
  async avatar(path) {
    if (!isAvatarPath(path)) throw new MessengerError('invalid avatar path', { code: 'invalid' });
    const r = await this._binary(path, AVATAR_MAX, JSON_TIMEOUT_MS);
    if (!/^image\/(png|jpeg|webp)$/.test(r.mime)) throw new MessengerError('not a picture', { code: 'bad_response' });
    return r;
  }

  /**
   * Picture of a notification (`imageUrl` of a notice card: /notify-media/…
   * of the own server, core 1.169+) → { mime, data } — over the device
   * token like the push pictures, images up to 1 MiB only.
   */
  async noticeImage(path) {
    if (!isNotifyMediaPath(path)) throw new MessengerError('invalid picture path', { code: 'invalid' });
    const r = await this._binary(path, NOTICE_IMAGE_MAX, JSON_TIMEOUT_MS);
    if (!/^image\/(png|jpeg|webp)$/.test(r.mime) || !r.data.length) throw new MessengerError('not a picture', { code: 'bad_response' });
    return r;
  }

  async _binary(url, maxBytes, timeout) {
    const client = this._client();
    const scope = this.scope();
    try {
      const res = await client.request({
        method: 'GET', url, responseType: 'arraybuffer', timeout, maxContentLength: maxBytes, maxBodyLength: maxBytes,
        headers: { Accept: '*/*' },
      });
      this._same(scope);
      const data = Buffer.from(res.data);
      return { mime: baseMime(res.headers && res.headers['content-type']) || 'application/octet-stream', data };
    } catch (err) {
      throw toMessengerError(err);
    }
  }

  _id(v) {
    const n = posInt(v);
    if (!n) throw new MessengerError('invalid id', { code: 'invalid' });
    return n;
  }

  _net(v) {
    if (!isBridgeNet(v)) throw new MessengerError('invalid network', { code: 'invalid' });
    return v;
  }

  /** A login / process / step id of the bridge as a path segment. */
  _bid(v) {
    if (!isBridgeId(v)) throw new MessengerError('invalid id', { code: 'invalid' });
    return encodeURIComponent(v);
  }
}

MessengerApi.MessengerError = MessengerError;
MessengerApi.toMessengerError = toMessengerError;
MessengerApi.bufferErrorBody = bufferErrorBody;

module.exports = MessengerApi;
