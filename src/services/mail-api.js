'use strict';

/**
 * GateControl – Mail API (Core service)
 *
 * REST calls of the plugin `gatecontrol-mail` (client API "C2" of the Mail
 * contract) over the device token of the existing ApiClient. The only file
 * that knows the plugin's paths; answers are cleaned by utils/mail.js:
 *
 *   GET    /api/v1/client/plugins                                    is the plugin there?
 *   GET    …/gatecontrol-mail/api/me                                 features, limits, Microsoft, accounts, unread, settings
 *   PUT    …/api/settings { threads?, swipeLeft?, swipeRight? } (Mail 1.13 `swipeV2`: { threads?, swipe { left?, right? }, confirmDelete? })
 *   GET    …/api/providers · POST accounts/discover { email }
 *   POST   …/api/accounts { provider, email, password, … }           (the server checks IMAP and SMTP first)
 *   POST   …/api/accounts/microsoft { code, codeVerifier, redirectUri, name?, color?, kind? }
 *   PATCH  …/api/accounts/<id> · POST accounts/<id>/microsoft · DELETE accounts/<id>
 *   GET    …/api/folders · GET messages?box&folder&tab&unread&flagged&attachments&before&limit · POST search { q, … } (GET search?q&… before Mail 1.25)
 *   GET    …/api/threads/<id> · GET messages/<id> · POST messages/<id>/images { allow }
 *   POST   …/api/messages/flags | move | archive | delete | junk | tab { ids, …, threads? }
 *          (Mail 1.13: copy too; the app's selection of ≤ 2000 in parts of 500; answers with count, ids, undo, purged)
 *   POST   …/api/messages/undo { token } · GET messages/ids?box&folder&tab&unread&flagged&attachments   (Mail 1.13)
 *   GET    …/api/messages/<id>/attachments/<aid>                     → { mediaId, name, mime, size }
 *   GET    …/api/img/<token> · GET cid/<messageId>/<attachmentId>    pictures of the reading frame (binary)
 *                                                                    (cid/ and attachments: 409 busy { reason: 'loading', retryAfter } while the provider sends)
 *   POST   …/api/drafts · PUT/GET/DELETE drafts/<id> · GET drafts (the list) · POST drafts/<id>/send { sendAt?, rev? }
 *   POST   …/api/outbox/<id>/cancel · GET outbox · GET contacts?q
 *   GET|POST …/api/ai/<id> · POST ai/<id>/todo/<index> { action }
 *   POST   …/api/messages/<id>/attachments/<aid>/drive/suggest | drive/save · POST messages/<id>/drive/save-all
 *   GET    …/api/filing · POST filing/<id>/confirm | dismiss
 *   PUT    …/gatecontrol-mail/media (resumable like Drive)           → { mediaId }   attachments from this PC
 *
 * Phase 2 (calendar and contacts, client API "C3"):
 *   GET|POST …/api/calendars · PATCH|DELETE calendars/<id> · POST calendars/subscribe · PATCH overlays/<id>
 *   PUT    …/api/calendar/settings · GET events?from&to&calendars · GET events/<id>?occurrence
 *   POST   …/api/events · PATCH|DELETE events/<id> · POST events/<id>/respond
 *   GET    …/api/invitations · GET invitations/<id> · POST invitations/<id>/respond | apply | dismiss
 *   GET    …/api/addressbooks · PATCH addressbooks/<id> · PUT cards/settings
 *   GET|POST …/api/cards · GET|PATCH|DELETE cards/<id> · GET|PUT|DELETE cards/<id>/photo · GET cards/<id>/activity
 *   GET    …/api/cards/lookup?email · cards/draft?messageId&email · cards/duplicates · cards/export
 *   POST   …/api/cards/merge · cards/duplicates/ignore · cards/import
 * Mail 1.4.0 (the GC contact as the master; servers before answer 404 not_found):
 *   GET    …/api/cards/duplicates?details=1 · cards/merges · cards/conflicts · cards/favorites · events/upcoming
 *   POST   …/api/cards/merge/preview · cards/merge/auto · cards/merges/<id>/undo · cards/<id>/unmerge
 *   POST   …/api/cards/<id>/conflicts/<cid>/accept | dismiss · PUT cards/favorites · DELETE cards/<id>?linked
 *   POST   …/api/groups · GET|PATCH|DELETE groups/<id> · POST groups/<id>/members
 * Mail 1.9.0 (free/busy, shared calendars, resources; only with the features of `GET me`):
 *   POST   …/api/freebusy · freebusy/suggest
 *   GET|POST …/api/calendars/<id>/shares · PATCH|DELETE calendars/<id>/shares/<shareId>
 *   GET    …/api/shared · PATCH shared/<calendarId> · GET principals?q
 *   GET    …/api/resources?from&to&kind · POST resources/<id>/book
 *   GET    …/api/bookings?state · GET bookings/<id> · POST bookings/<id>/decide · DELETE bookings/<id>
 *   GET    …/gatecontrol-mail/media/<mediaId>                        an attachment (streamed), an account's picture (avatar)
 *
 * Failures are thrown as MessengerApi's error class { status, code, message }; the plugin's refusal
 * `{ error: { code, … } }` gives `code` and, as `detail`, the other short fields (hint, field, …).
 */

const MessengerApi = require('./messenger-api');
const GateDropApi = require('./gatedrop-api');
const mail = require('../utils/mail');

const { MessengerError: MailError } = MessengerApi;

const JSON_TIMEOUT_MS = 25000;
const BULK_TIMEOUT_MS = 60000;      // a part of 500 mails: the plugin moves them on the mail server first
const JOB_MIN_MS = 500;             // a job's state: asked again after this …
const JOB_MAX_MS = 2000;            // … up to this
const JOB_LOST_MS = 90000;          // no answer to it for this long: given up
const JOB_STILL_MS = 10 * 60000;    // … nor when nothing of it has changed for this long
const ACCOUNT_TIMEOUT_MS = 90000;   // adding an account: the server logs in to IMAP and SMTP first
const AI_PAUSE_MS = 1000;
const AI_MISSED_MAX = 3;
const AI_WAIT_MS = 10 * 60000;       // a model at home needs minutes
const IMAGE_TIMEOUT_MS = 20000;
const AVATAR_MAX_BYTES = 2 * 1024 * 1024;
// POST ai/<id>/todo/<n>: into a calendar; Mail 1.19.0: taken over as a task (or out again)
const TODO_ACTIONS = Object.freeze(['family_calendar', 'calendar', 'task', 'untask']);

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

/** The plugin's refusal `{ error: { code, hint?, … } }` → code + detail on the error. */
function pluginError(err) {
  const e = err instanceof MailError ? err : MessengerApi.toMessengerError(err);
  const b = e.body;
  const inner = b && b.error && typeof b.error === 'object' && !Array.isArray(b.error) ? b.error : null;
  if (inner && mail.codeOf(inner.code)) {
    e.code = inner.code;
    const detail = {};
    for (const [k, v] of Object.entries(inner)) {
      if (k === 'code' || detail[k] !== undefined) continue;
      if (typeof v === 'string' && v.length <= 300) detail[k] = v.replace(/[\u0000-\u001F\u007F]/g, ' ');
      else if (typeof v === 'number' && Number.isFinite(v)) detail[k] = v;
      else if (k === 'hint' && v && typeof v === 'object') {
        const h = { de: typeof v.de === 'string' ? v.de.slice(0, 300) : null, en: typeof v.en === 'string' ? v.en.slice(0, 300) : null };
        if (h.de || h.en) detail.hint = h;
      }
    }
    // Mail 1.9.0: violations / conflicts / decidedBy of rule_violation, resource_busy and already_decided
    Object.assign(detail, mail.refusalDetail(inner));
    // Mail 1.26.0: 409 conflict — the draft as it is there
    const draft = inner.code === 'conflict' && inner.draft ? mail.normalizeDraft(inner.draft) : null;
    if (draft) detail.draft = draft;
    if (Object.keys(detail).length) Object.defineProperty(e, 'detail', { value: detail, enumerable: false, configurable: true });
  } else if (b && typeof b.code !== 'string' && typeof b.error === 'string' && mail.codeOf(b.error)) {
    e.code = b.error;
  }
  return e;
}

class MailApi {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClient / ApiClientPro (its axios `client`, re-read on every call)
   * @param {object} [opts.log]
   * @param {object} [opts.http] - MessengerApi-compatible transport (tests)
   * @param {() => string} [opts.getLang] - 'de' | 'en' for the plugin's texts
   * @param {(ms: number) => Promise<void>} [opts.sleep]
   */
  constructor({ apiClient, log, http = null, getLang = null, sleep = null, now = Date.now } = {}) {
    this.log = log || noopLog();
    this.http = http || new MessengerApi({ apiClient, log: this.log });
    // Every request, not only a GET: its answer is compared with the sign-in of now. Searches and the AI are asked with POST, and
    // the answer to a change says something about the account of before as well.
    this.http.strict = true;
    this.getLang = typeof getLang === 'function' ? getLang : () => null;
    this._sleep = typeof sleep === 'function' ? sleep : (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
    this.now = now;
    this.media = new GateDropApi({
      http: this.http, log: this.log, sleep,
      mediaPath: mail.MEDIA_PATH, maxFileBytes: mail.MAX_UPLOAD_BYTES, label: 'Mail',
    });
  }

  scope() {
    return typeof this.http.scope === 'function' ? this.http.scope() : '';
  }

  _lang() {
    let l = null;
    try { l = this.getLang(); } catch { l = null; }
    return l === 'de' || l === 'en' ? { lang: l } : {};
  }

  /** JSON call below …/gatecontrol-mail/api/. */
  async api(method, p, { body, params, timeout = JSON_TIMEOUT_MS, reads = false } = {}) {
    try {
      return await this.http._call(method, mail.API_BASE + p, { body, params: { ...(params || {}), ...this._lang() }, timeout, reads });
    } catch (err) {
      throw pluginError(err);
    }
  }

  _id(v) {
    const id = mail.posId(v);
    if (!id) throw new MailError('invalid id', { code: 'invalid' });
    return id;
  }

  _ids(v) {
    const ids = mail.idList(v);
    if (!ids) throw new MailError('invalid ids', { code: 'invalid' });
    return ids;
  }

  // ── Availability, account ────────────────────────────────

  /** GET /api/v1/client/plugins → the plugin's entry ({ id, version, … }) or null. Throws on errors. */
  async plugin() {
    const data = await this.http._call('GET', mail.PLUGINS_PATH);
    const list = Array.isArray(data.plugins) ? data.plugins : [];
    return list.find((x) => x && x.id === mail.PLUGIN_ID) || null;
  }

  async me() { return mail.normalizeMe(await this.api('GET', 'me')); }

  /** PUT settings; `v2`: the plugin has `swipeV2` (Mail 1.13, see utils/mail.js settingsPatch). */
  async settings(patch, { v2 = false } = {}) {
    const body = mail.settingsPatch(patch, { v2 });
    if (!body) throw new MailError('invalid settings', { code: 'invalid' });
    const r = await this.api('PUT', 'settings', { body });
    return mail.normalizeSettings(r.settings || r);
  }

  async providers() { return mail.normalizeProviders(await this.api('GET', 'providers')); }

  async discover(email) {
    if (!mail.isEmail(email)) throw new MailError('invalid email', { code: 'invalid' });
    return mail.normalizeDiscover(await this.api('POST', 'accounts/discover', { body: { email: email.trim() }, timeout: ACCOUNT_TIMEOUT_MS, reads: true }));
  }

  _account(r) {
    const a = mail.normalizeAccount(r && (r.account || r));
    if (!a) throw new MailError('bad account answer', { code: 'bad_response' });
    return a;
  }

  async addAccount(input) {
    const body = mail.accountBody(input);
    if (!body) throw new MailError('invalid account', { code: 'invalid' });
    return this._account(await this.api('POST', 'accounts', { body, timeout: ACCOUNT_TIMEOUT_MS }));
  }

  /** POST accounts/microsoft (id: null) or accounts/<id>/microsoft (sign in again). */
  async microsoft(id, { code, codeVerifier, redirectUri, name, color, kind } = {}) {
    if (typeof code !== 'string' || !code || code.length > 4096 || typeof codeVerifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(codeVerifier)) {
      throw new MailError('invalid sign-in', { code: 'invalid' });
    }
    const body = { code, codeVerifier, redirectUri };
    if (id) return this._account(await this.api('POST', `accounts/${this._id(id)}/microsoft`, { body, timeout: ACCOUNT_TIMEOUT_MS }));
    const extra = mail.accountPatch({ name, color, kind }, { partial: true }) || {};
    return this._account(await this.api('POST', 'accounts/microsoft', { body: { ...body, ...extra }, timeout: ACCOUNT_TIMEOUT_MS }));
  }

  async updateAccount(id, patch) {
    const body = mail.accountPatch(patch);
    if (!body) throw new MailError('invalid patch', { code: 'invalid' });
    return this._account(await this.api('PATCH', `accounts/${this._id(id)}`, { body, timeout: body.password ? ACCOUNT_TIMEOUT_MS : JSON_TIMEOUT_MS }));
  }

  async deleteAccount(id) {
    await this.api('DELETE', `accounts/${this._id(id)}`);
    return { ok: true };
  }

  // ── Folders, lists ───────────────────────────────────────

  async folders() { return mail.normalizeFolders(await this.api('GET', 'folders')); }

  async messages(query) {
    const params = mail.listQuery(query);
    if (!params) throw new MailError('invalid list', { code: 'invalid' });
    return mail.normalizeList(await this.api('GET', 'messages', { params }));
  }

  /**
   * `post` (feature `searchPost`): the words, the filters and the sender in the body. An address stands in the access log of the
   * server and is judged by a firewall in front of it; older plugins know only that way.
   */
  async search(query, { post = false } = {}) {
    const params = mail.searchQuery(query);
    if (!params) throw new MailError('invalid search', { code: 'invalid' });
    const timeout = params.stage && params.stage !== 'far' ? JSON_TIMEOUT_MS : 60000;
    return mail.normalizeList(await (post ? this.api('POST', 'search', { body: mail.searchBody(params), timeout, reads: true }) : this.api('GET', 'search', { params, timeout })));
  }

  /** „Mit KI“ (feature `aiSearch`): a sentence → filters. Only the sentence and the day go along. */
  async understand(q, today) {
    const s = typeof q === 'string' ? q.replace(/\s+/g, ' ').trim() : '';
    if ([...s].length < 3 || s.length > 300) throw new MailError('invalid sentence', { code: 'invalid' });
    return mail.normalizeUnderstood(await this._aiAnswer('search/understand', { q: s, ...(typeof today === 'string' ? { today } : {}) }));
  }

  /**
   * „Antwort aus den Treffern“: the text of the mails `ids` (≤ 5) goes to the AI. `to`: the receivers the person was shown
   * (me.aiSearch.recipients) — the server sends nothing when they changed (409 recipients_changed).
   */
  async answer({ question, ids, to, today } = {}) {
    const s = typeof question === 'string' ? question.replace(/\s+/g, ' ').trim() : '';
    const list = Array.isArray(ids) ? ids.map((x) => this._id(x)) : [];
    if ([...s].length < 3 || s.length > 300 || !list.length || list.length > 5 || new Set(list).size !== list.length) throw new MailError('invalid question', { code: 'invalid' });
    return mail.normalizeAnswer(await this._aiAnswer('search/answer', { question: s, ids: list, to: mail.aiRecipients(to), ...(typeof today === 'string' ? { today } : {}) }), list);
  }

  /** A question to the AI; one that takes longer (a model at home) is fetched until it is there, AI_WAIT_MS at most. */
  async _aiAnswer(p, body) {
    const until = Date.now() + AI_WAIT_MS;
    const who = this.scope();
    // another sign-in meanwhile: the answer is about the mails of the one before
    const mine = (r) => { if (this.scope() !== who) throw new MailError('server changed', { code: 'server_changed' }); return r; };
    let r = mine(await this.api('POST', p, { body, timeout: 60000, reads: true }));
    let missed = 0;
    while (r && typeof r.pending === 'string') {
      if (!/^[0-9a-f]{24}$/.test(r.pending) || Date.now() > until) throw new MailError('no answer in time', { code: 'timeout' });
      // the server waits itself before it answers; should it not, never a flood
      await this._sleep(AI_PAUSE_MS);
      mine(null);
      try {
        r = await this.api('GET', `search/ai/${r.pending}`, { timeout: 60000 });
        missed = 0;
      } catch (err) {
        // a short gap in the connection does not cost the answer
        if (!err || !err.transient || ++missed > AI_MISSED_MAX) throw err;
      }
      mine(null);
    }
    return r;
  }

  async thread(id) { return mail.normalizeThread(await this.api('GET', `threads/${this._id(id)}`)); }

  _message(r) {
    const m = mail.normalizeMessage(r && r.message ? r.message : r);
    if (!m) throw new MailError('bad message answer', { code: 'bad_response' });
    return m;
  }

  async message(id) { return this._message(await this.api('GET', `messages/${this._id(id)}`, { timeout: 60000 })); }

  async allowImages(id, allow) {
    if (allow !== 'once' && allow !== 'sender') throw new MailError('invalid allow', { code: 'invalid' });
    return this._message(await this.api('POST', `messages/${this._id(id)}/images`, { body: { allow }, timeout: 60000 }));
  }

  _bulkIds(v) {
    const ids = mail.idList(v, mail.BULK_MAX);
    if (!ids) throw new MailError('invalid ids', { code: 'invalid' });
    return ids;
  }

  /**
   * POST messages/<path> for [ids] (≤ 2000) in parts of 500 with the same [extra] fields (`threads: true` only when
   * asked) → mergeBulk of the answers ({ ok, items, count, ids, undo, purged }). A part refused after others went
   * through does not undo those: the answer then carries `partial { code, ids }` (the ids not done); the first
   * part refused throws.
   */
  async _bulk(p, ids, extra = {}, { threads = false, jobs = false, onProgress = null } = {}) {
    const list = this._bulkIds(ids);
    if (jobs) {
      const body = { ids: list, ...extra, job: true };
      if (threads === true) body.threads = true;
      const a = await this._job(await this.api('POST', `messages/${p}`, { body, timeout: BULK_TIMEOUT_MS }), onProgress);
      const r = mail.mergeBulk([mail.normalizeBulk(a)]);
      const partial = mail.normalizePartial(a.partial);
      if (partial) r.partial = partial;
      // the state got lost on the way: what is not known to be done counts as not done
      if (a.lost) { const done = new Set(r.ids || []); const rest = list.filter((id) => !done.has(id)); if (rest.length) r.partial = { code: a.lost, ids: [...new Set([...(partial ? partial.ids : []), ...rest])] }; }
      return r;
    }
    const parts = [];
    const todo = mail.chunks(list);
    for (let i = 0; i < todo.length; i += 1) {
      const body = { ids: todo[i], ...extra };
      if (threads === true) body.threads = true;
      try {
        parts.push(mail.normalizeBulk(await this.api('POST', `messages/${p}`, { body, timeout: BULK_TIMEOUT_MS })));
      } catch (err) {
        if (!parts.length) throw err;
        const r = mail.mergeBulk(parts);
        r.partial = { code: err.code || 'error', ids: todo.slice(i).flat() };
        return r;
      }
    }
    return mail.mergeBulk(parts);
  }

  /**
   * The answer `a` of a change as a job (Mail 1.23 `jobs`) until the job has ended: asked again every second or so, `onProgress`
   * with { total, done, failed, ids (done so far) }. Only an answer about this very job counts, anything else (a Wi-Fi's sign-in
   * page) is like none; short interruptions do not matter. Given up, with the last answer and `lost` (the code): no answer for
   * JOB_LOST_MS, the plugin does not know the job any more (it was restarted), a refusal that will not pass (signed out), or the
   * job has not moved for JOB_STILL_MS. Another server meanwhile: the error, nothing of the old one is told.
   */
  async _job(a, onProgress) {
    let last = a && typeof a === 'object' ? a : {};
    const first = mail.normalizeJob(last.job);
    let since = null;
    let moved = this.now();
    for (let wait = JOB_MIN_MS; ; wait = Math.min(JOB_MAX_MS, wait * 1.5)) {
      const job = mail.normalizeJob(last.job);
      if (job && onProgress) onProgress({ total: job.total, done: job.done, failed: job.failed, ids: (mail.normalizeBulk(last).ids || []) });
      if (!job || !job.running) return last;
      const lost = (code) => ({ ...last, job: undefined, lost: code });
      if (this.now() - moved > JOB_STILL_MS) return lost('timeout');
      await this._sleep(wait);
      let code = 'bad_response';
      try {
        const next = await this.api('GET', `messages/jobs/${job.id}`, { timeout: JSON_TIMEOUT_MS });
        const n = mail.normalizeJob(next && next.job);
        if (n && n.id === first.id) {
          if (n.done !== job.done || n.failed !== job.failed) moved = this.now();
          last = next;
          since = null;
          continue;
        }
      } catch (err) {
        if (err.code === 'server_changed') throw err;
        if (err.code === 'not_found') return lost('interrupted');
        if (!err.transient) return lost(err.code || 'error');
        code = err.code || 'network';
      }
      since = since === null ? this.now() : since;
      if (this.now() - since > JOB_LOST_MS) return lost(code);
    }
  }

  async flags(ids, { unread, flagged, threads, jobs, onProgress } = {}) {
    const body = {};
    if (typeof unread === 'boolean') body.unread = unread;
    if (typeof flagged === 'boolean') body.flagged = flagged;
    if (body.unread === undefined && body.flagged === undefined) throw new MailError('nothing to change', { code: 'invalid' });
    return this._bulk('flags', ids, body, { threads, jobs, onProgress });
  }

  async move(ids, folderId, o = {}) { return this._bulk('move', ids, { folderId: this._id(folderId) }, o); }

  /** POST messages/copy (Mail 1.13 `copy`): into a folder of the same account. */
  async copy(ids, folderId, o = {}) { return this._bulk('copy', ids, { folderId: this._id(folderId) }, o); }

  /**
   * POST messages/archive | delete | junk { ids }. `purge` (delete, Mail 1.20.4 `purge`): true — these were chosen in the
   * trash, they go for good (nothing outside it is touched); false — into the trash, never for good.
   */
  async act(action, ids, { threads, purge, jobs, onProgress } = {}) {
    if (!['archive', 'delete', 'junk'].includes(action)) throw new MailError('invalid action', { code: 'invalid' });
    return this._bulk(action, ids, action === 'delete' && typeof purge === 'boolean' ? { purge } : {}, { threads, jobs, onProgress });
  }

  async setTab(ids, tab, { threads } = {}) {
    if (!mail.TABS.includes(tab)) throw new MailError('invalid tab', { code: 'invalid' });
    return this._bulk('tab', ids, { tab }, { threads });
  }

  /** POST messages/undo { token } (Mail 1.13 `undo`) → { kind, restored, failed, items }. */
  async undo(token, { jobs = false, onProgress = null } = {}) {
    const list = mail.undoTokens(token);
    if (!list || list.length !== 1) throw new MailError('invalid token', { code: 'invalid' });
    if (!jobs) return mail.normalizeUndone(await this.api('POST', 'messages/undo', { body: { token: list[0] }, timeout: BULK_TIMEOUT_MS }));
    const a = await this._job(await this.api('POST', 'messages/undo', { body: { token: list[0], job: true }, timeout: BULK_TIMEOUT_MS }), onProgress);
    if (a.lost) throw new MailError('undo interrupted', { code: a.lost });
    return mail.normalizeUndone(a);
  }

  /** GET messages/ids (Mail 1.13 `bulkAll`) → { ids, total, max, truncated }: every mail of a list for "Alle auswählen". */
  async ids(query) {
    const params = mail.idsQuery(query);
    if (!params) throw new MailError('invalid list', { code: 'invalid' });
    return mail.normalizeIds(await this.api('GET', 'messages/ids', { params }));
  }

  async attachment(id, aid) {
    const m = mail.normalizeMedia(await this.api('GET', `messages/${this._id(id)}/attachments/${this._id(aid)}`, { timeout: 120000 }));
    if (!m) throw new MailError('bad attachment answer', { code: 'bad_response' });
    return m;
  }

  /**
   * A picture of the reading frame → { mime, data: Buffer }; only image/* (never SVG):
   * img/<token> answers { mime, size, data (base64, ≤ 700 KB) }, cid/<m>/<a> answers { mediaId, mime, size, url } and
   * the bytes come from the plugin's media route.
   */
  async picture(target) {
    const okMime = (m) => typeof m === 'string' && /^image\/[a-z0-9.+-]{1,40}$/.test(m.toLowerCase()) && m.toLowerCase() !== 'image/svg+xml';
    if (target && target.kind === 'img' && mail.isToken(target.token)) {
      const r = await this.api('GET', `img/${target.token}`, { timeout: IMAGE_TIMEOUT_MS });
      const mime = typeof r.mime === 'string' ? r.mime.split(';')[0].trim().toLowerCase() : '';
      if (!okMime(mime) || typeof r.data !== 'string' || r.data.length > Math.ceil(mail.IMAGE_MAX_BYTES / 3) * 4 + 8 || !/^[A-Za-z0-9+/=\s]+$/.test(r.data)) {
        throw new MailError('not a picture', { code: 'invalid' });
      }
      const data = Buffer.from(r.data, 'base64');
      if (!data.length || data.length > mail.IMAGE_MAX_BYTES) throw new MailError('not a picture', { code: 'invalid' });
      return { mime, data };
    }
    if (target && target.kind === 'cid') {
      const r = await this.api('GET', `cid/${this._id(target.messageId)}/${this._id(target.attachmentId)}`, { timeout: IMAGE_TIMEOUT_MS });
      const mime = typeof r.mime === 'string' ? r.mime.split(';')[0].trim().toLowerCase() : '';
      if (!mail.isMediaId(r.mediaId) || !okMime(mime)) throw new MailError('not a picture', { code: 'invalid' });
      const chunks = [];
      const { Writable } = require('stream');
      const sink = new Writable({ write(c, _e, cb) { chunks.push(c); cb(); } });
      const got = await this.media.streamTo(`${mail.MEDIA_PATH}/${r.mediaId}`, sink, { maxBytes: mail.IMAGE_MAX_BYTES });
      const real = got && got.mime ? got.mime.toLowerCase() : mime;
      if (real && real.startsWith('image/') && !okMime(real)) throw new MailError('not a picture', { code: 'invalid' });
      return { mime, data: Buffer.concat(chunks) };
    }
    throw new MailError('invalid picture', { code: 'invalid' });
  }

  /**
   * An account's picture (`Account.avatar`, Mail 1.1.2) → { mime, data: Buffer }: the plugin's media file, a raster
   * picture of at most 2 MB.
   */
  async avatar(mediaId, mimeHint = null) {
    if (!mail.isMediaId(mediaId)) throw new MailError('invalid media id', { code: 'invalid' });
    const chunks = [];
    const { Writable } = require('stream');
    const sink = new Writable({ write(c, _e, cb) { chunks.push(c); cb(); } });
    const got = await this.media.streamTo(`${mail.MEDIA_PATH}/${mediaId}`, sink, { maxBytes: AVATAR_MAX_BYTES });
    const raster = (m) => typeof m === 'string' && /^image\/(png|jpe?g|gif|webp|bmp|avif)$/.test(m);
    const sent = got && typeof got.mime === 'string' ? got.mime.toLowerCase() : '';
    // a generic type (octet-stream) takes the account's; another image type (SVG) is refused
    const mime = raster(sent) ? sent : (!sent.startsWith('image/') && raster(mimeHint) ? mimeHint : null);
    const data = Buffer.concat(chunks);
    if (!data.length || !mime) throw new MailError('not a picture', { code: 'invalid' });
    return { mime, data };
  }

  // ── Writing ──────────────────────────────────────────────

  _draft(r) {
    const d = mail.normalizeDraft(r);
    if (!d) throw new MailError('bad draft answer', { code: 'bad_response' });
    return d;
  }

  async createDraft(input) {
    const body = mail.draftBody(input);
    if (!body) throw new MailError('invalid draft', { code: 'invalid' });
    const r = await this.api('POST', 'drafts', { body, timeout: 120000 });
    return { ...this._draft(r), ...(r && r.existing === true ? { existing: true } : {}) };
  }

  async updateDraft(id, input) {
    const body = mail.draftBody(input);
    if (!body) throw new MailError('invalid draft', { code: 'invalid' });
    delete body.replyTo;
    delete body.mode;
    delete body.clientKey;
    return this._draft(await this.api('PUT', `drafts/${this._id(id)}`, { body, timeout: 120000 }));
  }

  async draft(id) { return this._draft(await this.api('GET', `drafts/${this._id(id)}`)); }

  /** Mail 1.26.0: the person's own drafts, the last changed first. */
  async drafts() { return mail.normalizeDraftList(await this.api('GET', 'drafts')); }

  async deleteDraft(id) {
    await this.api('DELETE', `drafts/${this._id(id)}`);
    return { ok: true };
  }

  /** `rev` (Mail 1.26.0): the state the person saw; another one by now → 409 conflict. */
  async send(id, sendAt = null, rev = null) {
    const body = mail.posId(rev) ? { rev } : {};
    if (sendAt !== null && sendAt !== undefined) {
      const at = mail.msOf(sendAt);
      if (!at) throw new MailError('invalid time', { code: 'invalid' });
      body.sendAt = at;
    }
    const r = mail.normalizeSend(await this.api('POST', `drafts/${this._id(id)}/send`, { body }));
    if (!r) throw new MailError('bad send answer', { code: 'bad_response' });
    return r;
  }

  async cancelSend(outboxId) {
    const r = await this.api('POST', `outbox/${this._id(outboxId)}/cancel`, { body: {} });
    const draftId = mail.posId(r.draftId);
    if (!draftId) throw new MailError('bad cancel answer', { code: 'bad_response' });
    return { draftId };
  }

  async outbox() { return mail.normalizeOutbox(await this.api('GET', 'outbox')); }

  async contacts(q) {
    const s = typeof q === 'string' ? q.trim() : '';
    if (!s || s.length > 100) return { items: [] };
    return mail.normalizeContacts(await this.api('GET', 'contacts', { params: { q: s } }));
  }

  // ── AI ───────────────────────────────────────────────────

  async ai(id) { return mail.normalizeAi(await this.api('GET', `ai/${this._id(id)}`)); }

  /** POST ai/<id>: an existing result comes back as it is; `again` asks the AI anew ("Neu erstellen"). */
  async runAi(id, { again = false } = {}) { return mail.normalizeAi(await this.api('POST', `ai/${this._id(id)}`, { body: again ? { again: true } : {}, timeout: 120000 })); }

  /**
   * A to-do of the AI into the family calendar (`family_calendar`) or the person's own calendar (`calendar`, Phase 2) →
   * { where, eventId }; Mail 1.19.0: taken over as a task into „Notizen & Aufgaben“ (`task`) or out again (`untask`) →
   * { taken }.
   */
  async todo(id, index, action = 'family_calendar', calendarId = null) {
    if (!Number.isSafeInteger(index) || index < 0 || index > 50 || !TODO_ACTIONS.includes(action)) throw new MailError('invalid todo', { code: 'invalid' });
    const body = { action };
    if (action === 'calendar' && calendarId) body.calendarId = this._id(calendarId);
    const r = await this.api('POST', `ai/${this._id(id)}/todo/${index}`, { body });
    if (action === 'task' || action === 'untask') {
      const t = r && typeof r.todo === 'object' && r.todo ? r.todo : {};
      return { taken: typeof t.taken === 'boolean' ? t.taken : action === 'task' };
    }
    return { where: mail.line(r.where, 300), eventId: mail.posId(r.eventId) };
  }

  // ── Drive ────────────────────────────────────────────────

  async suggest(id, aid) {
    const r = await this.api('POST', `messages/${this._id(id)}/attachments/${this._id(aid)}/drive/suggest`, { body: {}, timeout: 120000, reads: true });
    return { suggestion: mail.normalizeSuggestion(r.suggestion), duplicate: r.duplicate === true };
  }

  _savedTo(v) {
    const o = v && typeof v === 'object' ? v : null;
    const nodeId = o && mail.posId(o.nodeId);
    return nodeId ? { nodeId, where: mail.line(o.where, 500) } : null;
  }

  async saveToDrive(id, aid, { folderId, name, remember } = {}) {
    const body = {};
    if (folderId !== undefined && folderId !== null) body.folderId = this._id(folderId);
    if (typeof name === 'string' && name.trim()) body.name = name.trim().slice(0, 255);
    if (typeof remember === 'boolean') body.remember = remember;
    const r = await this.api('POST', `messages/${this._id(id)}/attachments/${this._id(aid)}/drive/save`, { body, timeout: 300000 });
    const savedTo = this._savedTo(r.savedTo);
    if (!savedTo) throw new MailError('bad save answer', { code: 'bad_response' });
    return { savedTo };
  }

  async saveAll(id) {
    const r = await this.api('POST', `messages/${this._id(id)}/drive/save-all`, { body: {}, timeout: 600000 });
    const saved = (Array.isArray(r.saved) ? r.saved : []).map((x) => {
      const aid = mail.posId(x && x.attachmentId);
      const to = this._savedTo(x && x.savedTo);
      return aid && to ? { attachmentId: aid, savedTo: to } : null;
    }).filter(Boolean);
    const failed = (Array.isArray(r.failed) ? r.failed : []).map((x) => {
      const aid = mail.posId(x && x.attachmentId);
      return aid ? { attachmentId: aid, code: mail.codeOf(x.code) || 'failed' } : null;
    }).filter(Boolean);
    return { saved, failed };
  }

  async filing() { return mail.normalizeFiling(await this.api('GET', 'filing')); }

  async confirmFiling(id, { folderId, name } = {}) {
    const body = {};
    if (folderId !== undefined && folderId !== null) body.folderId = this._id(folderId);
    if (typeof name === 'string' && name.trim()) body.name = name.trim().slice(0, 255);
    const r = await this.api('POST', `filing/${this._id(id)}/confirm`, { body, timeout: 300000 });
    const savedTo = this._savedTo(r.savedTo);
    if (!savedTo) throw new MailError('bad filing answer', { code: 'bad_response' });
    return { savedTo };
  }

  async dismissFiling(id) {
    await this.api('POST', `filing/${this._id(id)}/dismiss`, { body: {} });
    return { ok: true };
  }

  // ── Calendar (Phase 2) ───────────────────────────────────

  _bad(what) { return new MailError(`invalid ${what}`, { code: 'invalid' }); }

  async calendars() { return mail.normalizeCalendars(await this.api('GET', 'calendars')); }

  _calendar(r) {
    const c = mail.normalizeCalendar(r && (r.calendar || r));
    if (!c) throw new MailError('bad calendar answer', { code: 'bad_response' });
    return c;
  }

  async createCalendar({ name, color } = {}) {
    const body = mail.calendarPatch({ name, color });
    if (!body || !body.name) throw this._bad('calendar');
    return this._calendar(await this.api('POST', 'calendars', { body }));
  }

  async updateCalendar(id, patch) {
    const body = mail.calendarPatch(patch);
    if (!body) throw this._bad('calendar');
    return this._calendar(await this.api('PATCH', `calendars/${this._id(id)}`, { body }));
  }

  async deleteCalendar(id) {
    await this.api('DELETE', `calendars/${this._id(id)}`);
    return { ok: true };
  }

  async subscribe(input) {
    const body = mail.subscribeBody(input);
    if (!body) throw this._bad('subscription');
    return this._calendar(await this.api('POST', 'calendars/subscribe', { body, timeout: 60000 }));
  }

  async updateOverlay(id, patch) {
    const body = mail.overlayPatch(patch);
    if (typeof id !== 'string' || !/^(?:familie|birthdays|alltag:\d{1,16})$/.test(id) || !body) throw this._bad('overlay');
    const r = await this.api('PATCH', `overlays/${encodeURIComponent(id)}`, { body });
    const o = mail.normalizeOverlay(r && (r.overlay || r));
    if (!o) throw new MailError('bad overlay answer', { code: 'bad_response' });
    return o;
  }

  async calSettings(patch) {
    const body = mail.calSettingsPatch(patch);
    if (!body) throw this._bad('settings');
    const r = await this.api('PUT', 'calendar/settings', { body });
    return mail.normalizeCalPrefs(r.prefs || r);
  }

  async events(query) {
    const params = mail.eventsQuery(query);
    if (!params) throw this._bad('range');
    return mail.normalizeEvents(await this.api('GET', 'events', { params, timeout: 60000 }));
  }

  _event(r) {
    const e = mail.normalizeEvent(r && r.event ? r.event : r);
    if (!e) throw new MailError('bad event answer', { code: 'bad_response' });
    return e;
  }

  async event(id, occurrence = null) {
    const params = {};
    if (occurrence !== null && occurrence !== undefined) {
      if (!mail.occOf(occurrence)) throw this._bad('occurrence');
      params.occurrence = occurrence;
    }
    return this._event(await this.api('GET', `events/${this._id(id)}`, { params, timeout: 60000 }));
  }

  _saved(r) {
    const out = mail.normalizeSaved(r);
    if (!out.event) throw new MailError('bad event answer', { code: 'bad_response' });
    return out;
  }

  async createEvent(input) {
    const body = mail.eventBody(input);
    if (!body) throw this._bad('event');
    return this._saved(await this.api('POST', 'events', { body, timeout: 90000 }));
  }

  async updateEvent(id, input) {
    const body = mail.eventBody(input, { patch: true });
    if (!body) throw this._bad('event');
    return this._saved(await this.api('PATCH', `events/${this._id(id)}`, { body, timeout: 90000 }));
  }

  async deleteEvent(id, opts) {
    const params = mail.deleteEventQuery(opts);
    if (!params) throw this._bad('delete');
    const r = await this.api('DELETE', `events/${this._id(id)}`, { params, timeout: 90000 });
    const s = r && typeof r.sent === 'object' && r.sent ? r.sent : {};
    return { ok: true, sent: { mail: mail.count(s.mail) || 0, internal: mail.count(s.internal) || 0 } };
  }

  async respondEvent(id, input) {
    const body = mail.respondBody(input);
    if (!body) throw this._bad('response');
    return this._event(await this.api('POST', `events/${this._id(id)}/respond`, { body, timeout: 90000 }));
  }

  async invitations(state = 'open') {
    const params = state === 'open' ? { state: 'open' } : {};
    return mail.normalizeInvitations(await this.api('GET', 'invitations', { params }));
  }

  _invitation(r) {
    const i = mail.normalizeInvitation(r && r.invitation ? r.invitation : r);
    if (!i) throw new MailError('bad invitation answer', { code: 'bad_response' });
    return i;
  }

  async invitation(id) { return this._invitation(await this.api('GET', `invitations/${this._id(id)}`)); }

  _inviteResult(r) {
    const out = mail.normalizeInviteResult(r);
    if (!out.invitation) throw new MailError('bad invitation answer', { code: 'bad_response' });
    return out;
  }

  async respondInvitation(id, input) {
    const body = mail.respondBody(input, { invitation: true });
    if (!body) throw this._bad('response');
    return this._inviteResult(await this.api('POST', `invitations/${this._id(id)}/respond`, { body, timeout: 90000 }));
  }

  async applyInvitation(id) { return this._inviteResult(await this.api('POST', `invitations/${this._id(id)}/apply`, { body: {}, timeout: 90000 })); }

  async dismissInvitation(id, { decline = false } = {}) {
    await this.api('POST', `invitations/${this._id(id)}/dismiss`, { body: decline ? { decline: true } : {}, timeout: 90000 });
    return { ok: true };
  }

  // ── Contacts (Phase 2) ───────────────────────────────────

  async addressbooks() { return mail.normalizeAddressbooks(await this.api('GET', 'addressbooks')); }

  async updateAddressbook(id, { visible, name } = {}) {
    const body = {};
    if (typeof visible === 'boolean') body.visible = visible;
    if (name !== undefined) { const n = mail.line(name, 80); if (!n) throw this._bad('name'); body.name = n; }
    if (!Object.keys(body).length) throw this._bad('address book');
    const r = await this.api('PATCH', `addressbooks/${this._id(id)}`, { body });
    return mail.normalizeAddressbook(r && (r.addressbook || r));
  }

  async cardSettings(patch) {
    const body = mail.cardPrefsPatch(patch);
    if (!body) throw this._bad('settings');
    const r = await this.api('PUT', 'cards/settings', { body });
    return mail.normalizeCardPrefs(r.prefs || r);
  }

  async cards(query) {
    const params = mail.cardsQuery(query);
    if (!params) throw this._bad('query');
    return mail.normalizeCardList(await this.api('GET', 'cards', { params, timeout: 60000 }));
  }

  _card(r) {
    const c = mail.cardOf(r);
    if (!c) throw new MailError('bad contact answer', { code: 'bad_response' });
    return c;
  }

  async card(id) { return this._card(await this.api('GET', `cards/${this._id(id)}`)); }

  async createCard(input) {
    const body = mail.cardBody(input);
    if (!body) throw this._bad('contact');
    return this._card(await this.api('POST', 'cards', { body, timeout: 60000 }));
  }

  async updateCard(id, input) { return (await this.patchCard(id, input)).card; }

  /** PATCH cards/<id> → { card, writeBack } (1.4.0: what went back to the providers; [] before). */
  async patchCard(id, input) {
    const body = mail.cardBody(input, { patch: true });
    if (!body) throw this._bad('contact');
    const r = await this.api('PATCH', `cards/${this._id(id)}`, { body, timeout: 60000 });
    return { card: this._card(r), writeBack: mail.normalizeWriteBack(r && r.writeBack) };
  }

  /** DELETE cards/<id> (1.4.0: `linked` 'keep' | 'delete' — the linked cards at their providers too). */
  async deleteCard(id, { linked = null } = {}) {
    const params = mail.deleteCardQuery({ linked });
    if (!params) throw this._bad('linked');
    await this.api('DELETE', `cards/${this._id(id)}`, { params, timeout: 60000 });
    return { ok: true };
  }

  async cardPhoto(id) {
    const p = mail.normalizeCardPhoto(await this.api('GET', `cards/${this._id(id)}/photo`, { timeout: IMAGE_TIMEOUT_MS }));
    if (!p) throw new MailError('not a picture', { code: 'invalid' });
    return p;
  }

  /** A JPEG / PNG of at most 256 KB (Buffer) as the contact's photo. */
  async putCardPhoto(id, { mime, data }) {
    if (!mail.PHOTO_MIMES.includes(mime) || !Buffer.isBuffer(data) || !data.length || data.length > mail.PHOTO_MAX_BYTES) throw new MailError('photo too large', { code: 'too_large' });
    return this._card(await this.api('PUT', `cards/${this._id(id)}/photo`, { body: { mime, data: data.toString('base64') }, timeout: 60000 }));
  }

  async deleteCardPhoto(id) { return this._card(await this.api('DELETE', `cards/${this._id(id)}/photo`, { timeout: 60000 })); }

  async lookup(email) {
    if (!mail.isEmail(email)) throw this._bad('email');
    return mail.normalizeLookup(await this.api('GET', 'cards/lookup', { params: { email: email.trim().toLowerCase() } }));
  }

  async activity(id) { return mail.normalizeActivity(await this.api('GET', `cards/${this._id(id)}/activity`, { timeout: 60000 })); }

  async cardDraft({ messageId, email } = {}) {
    if (!mail.isEmail(email)) throw this._bad('email');
    const params = { email: email.trim() };
    if (messageId !== undefined && messageId !== null) params.messageId = this._id(messageId);
    return mail.normalizeCardDraft(await this.api('GET', 'cards/draft', { params, timeout: 120000 }));
  }

  /** GET cards/duplicates (`details`: 1.4.0 — each card in full with its source and the preview of the merge). */
  async duplicates({ details = false } = {}) {
    return mail.normalizeDuplicates(await this.api('GET', 'cards/duplicates', { params: details ? { details: 1 } : undefined, timeout: 90000 }));
  }

  async merge(input) { return (await this.mergeCards(input)).card; }

  /** POST cards/merge → { card, mergeId } (1.4.0: always a GC contact; mergeId null before). */
  async mergeCards(input) {
    const body = mail.mergeBody(input);
    if (!body) throw this._bad('merge');
    const r = await this.api('POST', 'cards/merge', { body, timeout: 90000 });
    return { card: this._card(r), mergeId: mail.posId(r && r.mergeId) };
  }

  /** POST cards/merge/preview { ids } → Preview ("So wird der Kontakt"). */
  async mergePreview(ids) {
    const body = mail.previewBody({ ids });
    if (!body) throw this._bad('ids');
    const p = mail.normalizePreview((await this.api('POST', 'cards/merge/preview', { body, timeout: 60000, reads: true })).preview);
    if (!p) throw new MailError('bad preview answer', { code: 'bad_response' });
    return p;
  }

  /** POST cards/merge/auto → { merged, open, items: [Merge] } (the certain duplicates now). */
  async autoMerge() { return mail.normalizeAutoMerge(await this.api('POST', 'cards/merge/auto', { body: {}, timeout: 120000 })); }

  /** GET cards/merges?limit → { items: [Merge] } (newest first). */
  async merges(limit = 50) {
    const n = Number.isSafeInteger(limit) && limit >= 1 && limit <= 200 ? limit : 50;
    return mail.normalizeMerges(await this.api('GET', 'cards/merges', { params: { limit: n }, timeout: 60000 }));
  }

  _unmerged(r) {
    const o = r && typeof r === 'object' ? r : {};
    return { card: o.card ? mail.normalizeCard(o.card) : null, unlinked: mail.idList(o.unlinked) || [], restored: mail.idList(o.restored) || [] };
  }

  /** POST cards/merges/<id>/undo { keepMaster? } → { card | null, unlinked, restored } ("Rückgängig"). */
  async undoMerge(id, opts = {}) {
    const body = mail.unmergeBody(opts, { withIds: false });
    if (!body) throw this._bad('undo');
    return this._unmerged(await this.api('POST', `cards/merges/${this._id(id)}/undo`, { body, timeout: 90000 }));
  }

  /** POST cards/<id>/unmerge { ids?, keepMaster? } → { card | null, unlinked, restored } ("Verknüpfung lösen"). */
  async unmerge(id, opts = {}) {
    const body = mail.unmergeBody(opts);
    if (!body) throw this._bad('unmerge');
    return this._unmerged(await this.api('POST', `cards/${this._id(id)}/unmerge`, { body, timeout: 90000 }));
  }

  /** GET cards/conflicts → { items: [{ card, conflicts }] }. */
  async conflicts() { return mail.normalizeConflicts(await this.api('GET', 'cards/conflicts', { timeout: 60000 })); }

  /** POST cards/<id>/conflicts/<cid>/accept { mode? } → Card ("Übernehmen": replace, "Zusätzlich": add). */
  async acceptConflict(id, cid, mode = null) {
    const body = mail.acceptBody({ mode });
    if (!body) throw this._bad('mode');
    return this._card(await this.api('POST', `cards/${this._id(id)}/conflicts/${this._id(cid)}/accept`, { body, timeout: 60000 }));
  }

  /** POST cards/<id>/conflicts/<cid>/dismiss → Card ("Verwerfen"). */
  async dismissConflict(id, cid) {
    return this._card(await this.api('POST', `cards/${this._id(id)}/conflicts/${this._id(cid)}/dismiss`, { body: {}, timeout: 60000 }));
  }

  /** GET cards/favorites → { items } (in their order). */
  async favorites() { return mail.normalizeFavorites(await this.api('GET', 'cards/favorites')); }

  /** PUT cards/favorites { ids } → { items } (the order; cards not named are no favourites any more). */
  async putFavorites(ids) {
    const body = mail.favoritesBody({ ids });
    if (!body) throw this._bad('ids');
    return mail.normalizeFavorites(await this.api('PUT', 'cards/favorites', { body }));
  }

  /** GET events/upcoming?days&limit → { timeZone, today, items, more } (the calendar widget of the start page). */
  async upcoming(query = {}) {
    const params = mail.upcomingQuery(query);
    if (!params) throw this._bad('query');
    return mail.normalizeUpcoming(await this.api('GET', 'events/upcoming', { params }));
  }

  // ── Free/busy, shared calendars, resources (Mail 1.9.0) ─

  /** POST freebusy { from, to, attendees, resources? } → { from, to, items: [Row] } (the asker first, never titles). */
  async freeBusy(input) {
    const body = mail.freeBusyBody(input);
    if (!body) throw this._bad('freebusy');
    return mail.normalizeFreeBusy(await this.api('POST', 'freebusy', { body, timeout: 60000, reads: true }));
  }

  /** POST freebusy/suggest { duration, from?, to?, attendees, resources?, limit? } → { items, unknown, workHours, timeZone }. */
  async suggestTimes(input) {
    const body = mail.suggestBody(input);
    if (!body) throw this._bad('suggest');
    return mail.normalizeSuggest(await this.api('POST', 'freebusy/suggest', { body, timeout: 60000, reads: true }));
  }

  /** GET calendars/<id>/shares → { items: [Share], freeBusy }. */
  async shares(calendarId) { return mail.normalizeShares(await this.api('GET', `calendars/${this._id(calendarId)}/shares`)); }

  _share(r) {
    const s = mail.normalizeShare(r && r.share);
    if (!s) throw new MailError('bad share answer', { code: 'bad_response' });
    return s;
  }

  /** POST calendars/<id>/shares { type, id, level } → Share (the same person / group again: the new level). */
  async addShare(calendarId, input) {
    const body = mail.shareBody(input);
    if (!body) throw this._bad('share');
    return this._share(await this.api('POST', `calendars/${this._id(calendarId)}/shares`, { body }));
  }

  /** PATCH calendars/<id>/shares/<shareId> { level } → Share. */
  async updateShare(calendarId, shareId, level) {
    if (!mail.LEVELS.includes(level)) throw this._bad('level');
    return this._share(await this.api('PATCH', `calendars/${this._id(calendarId)}/shares/${this._id(shareId)}`, { body: { level } }));
  }

  /** DELETE calendars/<id>/shares/<shareId> → { ok } („Nicht mehr teilen“). */
  async removeShare(calendarId, shareId) {
    await this.api('DELETE', `calendars/${this._id(calendarId)}/shares/${this._id(shareId)}`);
    return { ok: true };
  }

  /** GET shared → { items: [SharedCalendar], accounts } („Mit mir geteilt“). */
  async shared() { return mail.normalizeShared(await this.api('GET', 'shared')); }

  /** PATCH shared/<calendarId> { visible?, color? } → SharedCalendar („Anzeigen“; the first time: accepted). */
  async updateShared(calendarId, patch) {
    const body = mail.sharedPatch(patch);
    if (!body) throw this._bad('shared');
    const r = await this.api('PATCH', `shared/${this._id(calendarId)}`, { body });
    const item = mail.normalizeSharedCalendar(r && r.item);
    if (!item) throw new MailError('bad shared answer', { code: 'bad_response' });
    return item;
  }

  /** GET principals?q= → { items } — people who may use Mail and groups, to share with (never addresses). */
  async principals(q) {
    const params = mail.principalsQuery(q);
    if (!params) return { items: [] };
    return mail.normalizePrincipals(await this.api('GET', 'principals', { params }));
  }

  /** GET resources?from&to&kind → { items: [Resource (+ busy)], kinds } — only what the person may book. */
  async resources(query = {}) {
    const params = mail.resourcesQuery(query);
    if (!params) throw this._bad('range');
    return mail.normalizeResources(await this.api('GET', 'resources', { params }));
  }

  /** POST resources/<id>/book → { event, sent, bookings } — an own event with the resource as attendee. */
  async book(resourceId, input) {
    const body = mail.bookBody(input);
    if (!body) throw this._bad('booking');
    return this._saved(await this.api('POST', `resources/${this._id(resourceId)}/book`, { body, timeout: 90000 }));
  }

  /** GET bookings?state=open|done|mine → { items: [Booking], counts: { open } }. */
  async bookings(state = 'mine') {
    if (!mail.BOOKING_LISTS.includes(state)) throw this._bad('state');
    return mail.normalizeBookings(await this.api('GET', 'bookings', { params: { state } }));
  }

  _booking(r) {
    const b = mail.normalizeBooking(r && r.booking ? r.booking : r);
    if (!b) throw new MailError('bad booking answer', { code: 'bad_response' });
    return b;
  }

  /** GET bookings/<id> → Booking (the booker or an approver). */
  async booking(id) { return this._booking(await this.api('GET', `bookings/${this._id(id)}`)); }

  /** POST bookings/<id>/decide { decision, comment?, override? } → Booking (409 already_decided: someone was first). */
  async decide(id, input) {
    const body = mail.decideBody(input);
    if (!body) throw this._bad('decision');
    return this._booking(await this.api('POST', `bookings/${this._id(id)}/decide`, { body, timeout: 60000 }));
  }

  /** DELETE bookings/<id> → { ok } (the booker calls it off; the resource leaves the event). */
  async cancelBooking(id) {
    await this.api('DELETE', `bookings/${this._id(id)}`, { timeout: 60000 });
    return { ok: true };
  }

  async ignoreDuplicates(list) {
    const ids = mail.idList(list);
    if (!ids || ids.length < 2 || ids.length > 10) throw this._bad('ids');
    await this.api('POST', 'cards/duplicates/ignore', { body: { ids } });
    return { ok: true };
  }

  /** POST cards/import { addressbookId?, vcf } → { imported, updated, skipped }. */
  async importVcf(vcf, addressbookId = null) {
    if (typeof vcf !== 'string' || !vcf.trim() || Buffer.byteLength(vcf, 'utf8') > mail.VCF_MAX_BYTES) throw new MailError('vcf too large', { code: 'too_large' });
    const body = { vcf };
    if (addressbookId) body.addressbookId = this._id(addressbookId);
    const r = await this.api('POST', 'cards/import', { body, timeout: 300000 });
    return { imported: mail.count(r.imported) || 0, updated: mail.count(r.updated) || 0, skipped: mail.count(r.skipped) || 0 };
  }

  async exportVcf({ book = 'all', group = null } = {}) {
    const params = { book: book === 'all' || !book ? 'all' : this._id(book) };
    if (group) params.group = this._id(group);
    const out = mail.normalizeExport(await this.api('GET', 'cards/export', { params, timeout: 300000 }));
    if (!out) throw new MailError('bad export answer', { code: 'bad_response' });
    return out;
  }

  async createGroup(input) {
    const body = mail.groupBody(input);
    if (!body) throw this._bad('group');
    const g = mail.normalizeGroup((await this.api('POST', 'groups', { body })).group);
    if (!g) throw new MailError('bad group answer', { code: 'bad_response' });
    return g;
  }

  async updateGroup(id, input) {
    const body = mail.groupBody(input, { patch: true });
    if (!body) throw this._bad('group');
    const r = await this.api('PATCH', `groups/${this._id(id)}`, { body });
    return mail.normalizeGroup(r && (r.group || r));
  }

  async deleteGroup(id) {
    await this.api('DELETE', `groups/${this._id(id)}`);
    return { ok: true };
  }

  async group(id) { return mail.normalizeGroupDetail(await this.api('GET', `groups/${this._id(id)}`)); }

  async groupMembers(id, input) {
    const body = mail.membersBody(input);
    if (!body) throw this._bad('members');
    return mail.normalizeGroupDetail(await this.api('POST', `groups/${this._id(id)}/members`, { body }));
  }

  // ── Media ────────────────────────────────────────────────

  /** A file of this PC as a media of the plugin → { mediaId, mime, bytes }. */
  async upload(file, opts) {
    try {
      return await this.media.upload(file, opts);
    } catch (err) {
      throw pluginError(err);
    }
  }

  /** The bytes of an attachment's media into `dest` (writable stream). */
  async download(mediaId, dest, { onProgress, maxBytes = 200 * 1024 * 1024 } = {}) {
    if (!mail.isMediaId(mediaId)) throw new MailError('invalid media id', { code: 'invalid' });
    return this.media.streamTo(`${mail.MEDIA_PATH}/${mediaId}`, dest, { onProgress, maxBytes });
  }
}

MailApi.MailError = MailError;
MailApi.pluginError = pluginError;

module.exports = MailApi;
