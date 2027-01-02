'use strict';

/**
 * GateControl – DNS-Schutz (Core service)
 *
 * The data side of the card "DNS-Schutz" and of its tray entries in the
 * Windows apps: the server-side DNS filter of the VPN devices (plugin
 * gatecontrol-dns from 1.0.0, server from 1.264.0; contract: the plugin's
 * README "App-API"), over the device token of the existing ApiClient:
 *
 *   GET  /api/v1/client/permissions      `vpnDns: { plugin, state }` — is there a DNS protection?
 *   GET  …/plugins/<plugin>/api/status   state of this device, counters, what the person may do
 *   POST …/api/pause                     { minutes } | { forever: true } | { extend }
 *   POST …/api/resume                    {}
 *   …/api/pages/…                        plugin 1.3.0: one page for a while (recent, check, allow, end, ask, answer).
 *                                        What was last blocked is handed to the card and kept nowhere, not in the
 *                                        snapshot and not in the log.
 *   …/api/pages/home-…                   plugin 1.4.0: the same at home without the VPN (`status.home`). The server learns
 *                                        which PC this is from the gateway: services/home-proof.js, only while the card is shown.
 *
 * - Availability: only while `permissions.vpnDns` is an object. The field
 *   missing (server < 1.264.0) or null (no plugin, off, no licence): no card,
 *   no tray entry, no error. The plugin's id is taken from the answer. Asked
 *   at start, every 10 min while there is none, after a push reconnect and on
 *   check(); network errors are retried (5 s … 5 min).
 * - The apps draw what the server says (`may`) and check nothing themselves.
 * - There are no live events: `status` is asked again every 45 s while the
 *   card is watched (watch(true)), every 5 min otherwise (tray, outage), and
 *   shortly after the end of a running pause or of "Internet pausiert"
 *   (`status.internet`, plugin 1.1.0). 429 stretches the interval.
 * - A plugin that is gone or switched off under us (the core's 404 — server
 *   1.301.0: `reason: "plugin_unavailable"`, older: no `error` text —, 501
 *   unsupported, 409 off, 403 without a person) is "no DNS protection"; the
 *   plugin's own 404 (unknown device, with its sentence) asks the status
 *   again; a plugin in trouble (502 / 503 / 504, no network) keeps the last
 *   answer (`stale`).
 * - 'outage' when the filter goes from running to "fallback" (the plugin
 *   tells only admins; the app shows its own Windows notification).
 *
 * Events: 'change' (snapshot()), 'outage' ({ since }).
 */

const EventEmitter = require('events');
const os = require('os');
const MessengerApi = require('./messenger-api');
const dns = require('../utils/dns-protect');
const { sharedCheck } = require('../utils/account-job');
const Kind = require('../utils/answer-kind');
const { localHeaders } = require('../utils/home-cache');
const { normalizeProof, sendProof } = require('./home-proof');

const { MessengerError } = MessengerApi;

const DEFAULT_TIMING = {
  recheckMs: 10 * 60 * 1000,   // no DNS protection: ask permissions again
  retryMinMs: 5000,            // network errors: 5 s …
  retryMaxMs: 5 * 60 * 1000,   // … 5 min
  goneMinMs: 60 * 1000,        // the plugin refused although permissions names it: at once, then 1 min … recheckMs
  pollMs: 45 * 1000,           // status while the card is shown
  idleMs: 5 * 60 * 1000,       // status otherwise
  afterPauseMs: 2000,          // status this long after the end of a pause
  proveMs: 60 * 1000,          // the gateway is not asked again sooner which PC this is
};

// Refusals that mean "no DNS protection (any more)".
const GONE = (e) => dns.pluginGone(e) || e.status === 501 || (e.status === 409 && e.code === 'off') || (e.status === 403 && (e.code === 'forbidden' || e.code === 'no_user'));

const noProof = () => ({ at: -Infinity, problem: null, running: null });

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

class DnsProtectService extends EventEmitter {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClient / ApiClientPro (configure() changes it in place)
   * @param {object} [opts.log]
   * @param {object} [opts.pushClient] - PushClient: a reconnect ('hello') asks again
   * @param {() => string} [opts.getLocale] - 'de' | 'en': the language of the plugin's error texts
   * @param {object} [opts.api] - MessengerApi-compatible transport (tests)
   * @param {object} [opts.timing]
   * @param {() => number} [opts.now]
   * @param {() => object} [opts.getInterfaces] - os.networkInterfaces (this PC's LAN addresses for X-GC-Local)
   * @param {Function} [opts.prove] - sendProof (tests)
   */
  constructor({ apiClient, log, pushClient = null, getLocale = null, api = null, timing = {}, now = Date.now, getInterfaces = () => os.networkInterfaces(), prove = sendProof } = {}) {
    super();
    this.log = log || noopLog();
    this.api = api || new MessengerApi({ apiClient, log: this.log });
    this.timing = { ...DEFAULT_TIMING, ...timing };
    this.now = now;
    this.pushClient = pushClient;
    this.getLocale = getLocale;
    this.getInterfaces = getInterfaces;
    this.sendProof = prove;
    this._proof = noProof();

    this._avail = { state: 'unknown', reason: null, plugin: null, filter: null, checkedAt: null };
    this._data = null;
    this._fetchedAt = null;
    this._stale = false;
    this._error = null;
    this._down = null;        // filter in the fallback? null: not known yet
    this._watched = false;
    this._slow = 0;           // 429: the poll interval is doubled this often
    this._retry = 0;
    this._gone = 0;
    this._checkTimer = null;
    this._pollTimer = null;
    this._checking = null;
    this._refreshing = null;
    this._started = false;
    this._unsub = [];
    this._last = '';
    this._scope = this._scopeNow();
  }

  // ── Lifecycle ────────────────────────────────────────────

  start() {
    if (this._started) return;
    this._started = true;
    const pc = this.pushClient;
    if (pc && typeof pc.on === 'function') {
      // A reconnect may come with another server state (plugin installed, switched on or off).
      const onHello = () => { this.check().catch(() => {}); };
      pc.on('hello', onHello);
      this._unsub.push(() => pc.removeListener('hello', onHello));
    }
    this.check().catch(() => {});
  }

  stop() {
    this._started = false;
    clearTimeout(this._checkTimer);
    clearTimeout(this._pollTimer);
    this._checkTimer = null;
    this._pollTimer = null;
    for (const off of this._unsub.splice(0)) { try { off(); } catch { /* gone */ } }
  }

  /** server:setup: the old server's state is dropped, the new one is asked. */
  resetForNewServer() {
    this._scope = this._scopeNow();
    this._forget();
    this._avail = { state: 'unknown', reason: null, plugin: null, filter: null, checkedAt: null };
    this._publish();
    if (this._started) return this.check().catch(() => this.snapshot());
    return Promise.resolve(this.snapshot());
  }

  _forget() {
    this._proof = noProof(); // whatever still runs belongs to the other account
    this._refreshing = null;
    this._data = null;
    this._fetchedAt = null;
    this._stale = false;
    this._error = null;
    this._down = null;
    this._slow = 0;
    this._retry = 0;
    this._gone = 0;
  }

  // ── State ────────────────────────────────────────────────

  /**
   * { state: 'unknown'|'available'|'unavailable'|'error', reason, plugin,
   *   filter: 'starting'|'filtering'|'fallback'|null, checkedAt,
   *   data: status (utils/dns-protect.js normalizeStatus) | null, fetchedAt,
   *   stale, error } — reason of 'unavailable': old_server, none, auth,
   *   not_configured, or the plugin's refusal (not_found, unsupported, off,
   *   forbidden, no_user). `stale`: the answer is the last one before the
   *   plugin or the network failed (`error` = code).
   */
  snapshot() {
    return {
      ...this._avail,
      data: this._data ? { ...JSON.parse(JSON.stringify(this._data)), ...(this._data.home ? { home: { ...this._data.home, problem: this._data.home.state === 'prove' ? this._proof.problem : null } } : {}) } : null,
      fetchedAt: this._fetchedAt,
      stale: this._stale,
      error: this._error,
    };
  }

  available() {
    return this._avail.state === 'available';
  }

  /** The card is on screen (true) or not: how often `status` is asked. */
  watch(on) {
    const next = on === true;
    if (next === this._watched) return;
    this._watched = next;
    if (!this.available() || !this._started) return;
    // Shown again: an answer older than the short interval is asked now.
    if (next) this._proveSoon();
    if (next && (!this._fetchedAt || this.now() - this._fetchedAt >= this.timing.pollMs)) this.refresh().catch(() => {});
    else this._schedulePoll();
  }

  _publish() {
    const snap = this.snapshot();
    const key = JSON.stringify(snap);
    if (key === this._last) return;
    this._last = key;
    this.emit('change', snap);
  }

  /** The filter's state as seen now: running → fallback emits 'outage' once. */
  _noteFilter(down, since = null) {
    const before = this._down;
    this._down = down;
    if (before === false && down) this.emit('outage', { since });
  }

  _scopeNow() {
    return typeof this.api.scope === 'function' ? this.api.scope() : '';
  }

  /** URL / token changed under us (configure()): the state belongs to the old one. */
  _ensureScope() {
    const s = this._scopeNow();
    if (s === this._scope) return;
    this._scope = s;
    this._forget();
  }

  _params() {
    const l = typeof this.getLocale === 'function' ? this.getLocale() : null;
    return l === 'de' || l === 'en' ? { lang: l } : undefined;
  }

  /** Language, and the own addresses in the LAN: only with them the server looks whether this PC is at home. */
  _opts(more = {}) {
    const headers = localHeaders(this.getInterfaces);
    return { params: this._params(), ...(Object.keys(headers).length ? { headers } : {}), ...more };
  }

  // ── At home without the VPN (plugin 1.4.0) ───────────────

  /** What is asked for this PC goes to pages/home-… while it is at home without the VPN. */
  _own(op, peerId) { return this._data && this._data.home && !peerId ? `pages/home-${op}` : `pages/${op}`; }

  /** The server does not know yet which PC this is: the gateway tells it. Only while the card is shown, once a minute. */
  _proveSoon() {
    const h = this._data && this._data.home;
    if (!h || h.state !== 'prove') { if (h) this._proof.problem = null; return; }
    if (!this._watched || this._proof.running || Math.abs(this.now() - this._proof.at) < this.timing.proveMs) return;
    this.prove().catch(() => {});
  }

  /** → 'ok' or why not ('behind_router' | 'unsure' | …); a second call waits for the first. */
  prove() {
    const mine = this._proof;
    if (!mine.running) {
      mine.at = this.now();
      mine.running = this._prove().catch((err) => { this.log.debug(`dns-protect: not proven (${(err && err.code) || 'error'})`); return 'failed'; })
        .then((r) => {
          mine.running = null;
          // another account meanwhile: this answer is not about it
          if (mine !== this._proof) return 'failed';
          mine.problem = r === 'ok' ? null : r;
          if (r !== 'ok') { this._publish(); return r; }
          return this._refreshNow().then(() => r);
        });
    }
    return mine.running;
  }

  async _prove() {
    const scope = this._scope;
    const p = normalizeProof(await this._pages((base) => this.api._call('POST', `${base}pages/home-prove`, { body: {}, ...this._opts({ reads: true }) })));
    if (!p || scope !== this._scope) return 'failed';
    return this.sendProof(p);
  }

  // ── Availability ─────────────────────────────────────────

  /** Ask GET permissions now → snapshot(). */
  check() {
    return sharedCheck(this, () => this._scopeNow(), () => this._check());
  }

  async _check() {
    this._ensureScope();
    clearTimeout(this._checkTimer);
    this._checkTimer = null;
    let next = this.timing.recheckMs;
    const at = this.now();
    const none = (reason) => {
      this._retry = 0;
      this._data = null;
      this._fetchedAt = null;
      this._stale = false;
      this._error = null;
      this._down = null;
      clearTimeout(this._pollTimer);
      this._pollTimer = null;
      this._avail = { state: 'unavailable', reason, plugin: null, filter: null, checkedAt: at };
    };
    let ask = false;
    try {
      const v = dns.vpnDnsOf(await this.api._call('GET', dns.PERMISSIONS_PATH));
      if (!v.supported) none('old_server');
      else if (!v.plugin) none('none');
      else {
        this._retry = 0;
        if (this._avail.plugin && this._avail.plugin !== v.plugin) this._forget();
        this._avail = { state: 'available', reason: null, plugin: v.plugin, filter: v.filter, checkedAt: at };
        this._noteFilter(v.filter === 'fallback');
        ask = true;
        next = 0; // while it runs, `status` is the clock
      }
    } catch (err) {
      if (err && err.code === 'server_changed') throw err;
      const e = err instanceof MessengerError ? err : MessengerApi.toMessengerError(err);
      if (Kind.isRefusal(e)) none('auth');
      else if (e.code === 'not_configured') none('not_configured');
      else if (e.status === 404) none('old_server');
      else {
        // Network / 5xx: keep what is shown (the card stays, with the last answer).
        const keep = this._avail.state === 'available';
        this._avail = { ...this._avail, state: keep ? 'available' : 'error', reason: e.code || 'network', checkedAt: at };
        next = Kind.retryMs(this.timing, this._retry, err);
        this._retry = Math.min(this._retry + 1, 10);
      }
    }
    if (this._started && next > 0) this._scheduleCheck(next);
    if (ask) await this._refreshNow();
    else this._publish();
    return this.snapshot();
  }

  _scheduleCheck(ms) {
    clearTimeout(this._checkTimer);
    this._checkTimer = setTimeout(() => this.check().catch(() => {}), ms);
    if (this._checkTimer.unref) this._checkTimer.unref();
  }

  // ── Status ───────────────────────────────────────────────

  /** GET status now → snapshot() (never throws; trouble is in `stale` / `error`). */
  refresh() {
    if (!this.available()) return this.check();
    return this._refreshNow();
  }

  _refreshNow() {
    if (this._refreshing) return this._refreshing;
    const run = this._refresh().finally(() => { if (this._refreshing === run) this._refreshing = null; });
    this._refreshing = run;
    return run;
  }

  async _refresh() {
    this._ensureScope();
    const base = dns.apiBase(this._avail.plugin);
    if (!this.available() || !base) return this.snapshot();
    const scope = this._scope;
    try {
      const raw = await this.api._call('GET', `${base}status`, this._opts());
      if (scope !== this._scope) return this.snapshot();
      this._take(raw);
      this._proveSoon();
    } catch (err) {
      if (scope !== this._scope) return this.snapshot();
      this._failed(err instanceof MessengerError ? err : MessengerApi.toMessengerError(err));
    }
    this._publish();
    this._schedulePoll();
    return this.snapshot();
  }

  /** A `status` of the plugin (from GET status or inside the answer of a change). */
  _take(raw) {
    const data = dns.normalizeStatus(raw);
    if (!data) throw new MessengerError('unexpected answer', { code: 'bad_response', status: 502 });
    this._data = data;
    this._fetchedAt = this.now();
    this._stale = false;
    this._error = null;
    this._slow = 0;
    this._avail = { ...this._avail, state: 'available', reason: null, filter: data.state === 'fallback' ? 'fallback' : data.state === 'starting' || data.state === 'off' ? 'starting' : 'filtering' };
    this._noteFilter(data.state === 'fallback', data.outage ? data.outage.since : null);
    // "off": the core reports only a running protection — permissions decides.
    if (data.state !== 'off') { this._gone = 0; return; }
    if (this._started) this._scheduleCheck(Math.min(this.timing.recheckMs, this.timing.retryMinMs * (2 ** this._gone)));
    this._gone = Math.min(this._gone + 1, 10);
  }

  _failed(e) {
    if (GONE(e)) {
      // No DNS protection (any more): no card; permissions is asked again later.
      this._data = null;
      this._fetchedAt = null;
      this._stale = false;
      this._error = null;
      this._down = null;
      this._avail = { state: 'unavailable', reason: e.status === 404 ? 'not_found' : e.code, plugin: null, filter: null, checkedAt: this.now() };
      clearTimeout(this._pollTimer);
      this._pollTimer = null;
      // permissions is asked again at once the first time (the server may report no DNS protection now), then
      // after 1 min … recheckMs while it still names a plugin that refuses
      if (this._started) this._scheduleCheck(this._gone === 0 ? 0 : Math.min(this.timing.recheckMs, this.timing.goneMinMs * (2 ** (this._gone - 1))));
      this._gone = Math.min(this._gone + 1, 10);
      return;
    }
    if (e.status === 429) this._slow = Math.min(this._slow + 1, 4);
    this._stale = !!this._data;
    this._error = e.code || 'failed';
  }

  _schedulePoll() {
    clearTimeout(this._pollTimer);
    this._pollTimer = null;
    if (!this._started || !this.available()) return;
    let ms = (this._watched ? this.timing.pollMs : this.timing.idleMs) * (2 ** this._slow);
    // A running pause — or "Internet pausiert" of the family plugin, or an opened page — ends: ask shortly after.
    if (!this._stale) {
      const at = dns.serverNow(this.snapshot(), this.now());
      const p = this._data && this._data.pages;
      const grants = p ? [...p.running, ...p.children.flatMap((k) => k.running)].map((g) => g.until) : [];
      for (const end of [...grants, this._data && this._data.pause && this._data.pause.until, this._data && this._data.internet && this._data.internet.until]) {
        if (end) ms = Math.min(ms, Math.max(0, end - at) + this.timing.afterPauseMs);
      }
    }
    this._pollTimer = setTimeout(() => this._refreshNow().catch(() => {}), ms);
    if (this._pollTimer.unref) this._pollTimer.unref();
  }

  // ── Changes ──────────────────────────────────────────────

  /**
   * POST pause { minutes } | { forever: true } | { extend } for the asking
   * device → { ok, snapshot }. Refusals throw a MessengerError with the
   * plugin's code and sentence (`not_allowed` with body.reason,
   * `forever_not_allowed`, `too_long`, `not_filtering`, …); the status is
   * asked again after one.
   */
  async pause(args) {
    const body = dns.pauseBody(args);
    if (!body) throw new MessengerError('invalid argument', { code: 'invalid' });
    await this._change('pause', body);
    return { ok: true, snapshot: this.snapshot() };
  }

  /** POST resume → { ok, resumed, snapshot } (`resumed: false`: nothing was paused — no error). */
  async resume() {
    const raw = await this._change('resume', {});
    return { ok: true, resumed: raw.resumed !== false, snapshot: this.snapshot() };
  }

  /** GET pages/recent (at home without the VPN: pages/home-recent) → { ok, entries }: what was last blocked on this device. Only for the card that asks. */
  async recentPages() {
    const raw = await this._pages((base) => this.api._call('GET', `${base}${this._own('recent')}`, this._opts()));
    return { ok: true, entries: dns.normalizeRecent(raw) };
  }

  /** POST pages/check → { ok, page }: what a typed address is about, before anything is opened. */
  async checkPage(args) {
    const body = dns.pageBody('check', args);
    if (!body) throw new MessengerError('invalid argument', { code: 'invalid' });
    const page = dns.normalizeCheck(await this._pages((base) => this.api._call('POST', `${base}${this._own('check', body.peerId)}`, { body, ...this._opts({ reads: true }) })));
    if (!page) throw new MessengerError('unexpected answer', { code: 'bad_response', status: 502 });
    return { ok: true, page };
  }

  /**
   * pages/allow | end | ask | answer → { ok, stronger, snapshot }; refusals throw like pause(). At home without the VPN also
   * request | withdraw ("this PC is mine"), and end with `home: true` for a page that is open there.
   */
  async changePage(op, args) {
    const body = ['allow', 'end', 'ask', 'answer', 'request', 'withdraw'].includes(op) ? dns.pageBody(op, args) : null;
    if (!body) throw new MessengerError('invalid argument', { code: 'invalid' });
    const home = op === 'request' || op === 'withdraw' || (op === 'end' && !!args && args.home === true);
    const raw = await this._change(home ? `pages/home-${op}` : op === 'allow' || op === 'ask' ? this._own(op, body.peerId) : `pages/${op}`, body);
    const s = raw.stronger || (raw.grant && raw.grant.stronger);
    return { ok: true, stronger: typeof s === 'string' && s !== '', snapshot: this.snapshot() };
  }

  async _pages(call) {
    this._ensureScope();
    const base = dns.apiBase(this._avail.plugin);
    if (!this.available() || !base) throw new MessengerError('not available', { code: 'unavailable' });
    try { return await call(base); } catch (err) { throw err instanceof MessengerError ? err : MessengerApi.toMessengerError(err); }
  }

  async _change(op, body) {
    this._ensureScope();
    const base = dns.apiBase(this._avail.plugin);
    if (!this.available() || !base) throw new MessengerError('not available', { code: 'unavailable' });
    const scope = this._scope;
    let raw;
    try {
      raw = await this.api._call('POST', `${base}${op}`, { body, ...this._opts() });
    } catch (err) {
      const e = err instanceof MessengerError ? err : MessengerApi.toMessengerError(err);
      if (scope === this._scope) {
        if (GONE(e)) { this._failed(e); this._publish(); }
        // Refused: what the server allows has changed — show it.
        // (a 404 here is the plugin's own: the device or person it was about is unknown)
        else if (e.status === 403 || e.status === 404 || e.status === 409) this._refreshNow().catch(() => {});
      }
      throw e;
    }
    if (scope === this._scope) {
      try { this._take(raw.status); } catch { this._refreshNow().catch(() => {}); return raw; }
      this._publish();
      this._schedulePoll();
    }
    return raw;
  }
}

DnsProtectService.DEFAULT_TIMING = DEFAULT_TIMING;

module.exports = DnsProtectService;
