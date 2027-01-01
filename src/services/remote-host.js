'use strict';

/**
 * GateControl – Fernzugriff: this PC as a host (Core service, stage 2 "Windows-Schalter")
 *
 * The existing switch "Remote Desktop erlauben" registers the PC with the plugin
 * `gatecontrol-remote` (1.1): it shows up at once under Fernzugriff › Geräte and for everybody
 * allowed. Standard "nur mit Code": the app shows a code (a new one after every session and when
 * one runs out); a helper redeems it and the person here confirms in a dialog ("Ansehen und
 * steuern" / "Nur ansehen" / "Ablehnen", 30 s). "Ohne Code für Berechtigte" is the second switch.
 *
 * Port 3389 stays closed until the plugin asks for a session: silent data pushes on the topic
 * plugin:gatecontrol-remote:remote_signal (notification center → addPushHandler) say
 *   remote.request / remote.request.cancel    a helper asks (→ event 'request')
 *   remote.firewall.open { sessionKey, allow, port, until }   a rule for exactly one address
 *   remote.firewall.close { sessionKey }     the session is over → the rule goes, a new code
 *   remote.code.void                         too many wrong codes → a new code
 * The app reports every rule (POST host/firewall). On start (and when the switch goes on) it
 * removes all rules "GateControl RDP *" and asks GET host/firewall for the ones still open.
 *
 * A server without the plugin (or with 1.0): status 'unavailable' — the caller keeps the old
 * behaviour (rdp-allow.js, 3389 for the whole VPN).
 *
 * Stage 7 (plugin 1.5, contract stage 7): the second switch "Bildschirm teilen" (setScreen) — also on Windows Home.
 * The PC registers with screen: { view, control } and rdp.offered (the first switch); one code serves both. A
 * request of kind 'screen' is asked here like any other ("Nur ansehen" / "Ansehen und steuern"); allowed, the plugin
 * hands the sending side of a ticket of GateControl's relay and ScreenShare sends the picture (and, in control, takes
 * the helper's mouse and keyboard). After the session a new code. Signal remote.screen.end: the helper or the plugin
 * ended it.
 *
 * status: 'off' | 'starting' | 'ready' | 'rdp_off' | 'home' | 'no_right' | 'unavailable' | 'offline' | 'error'
 * stillOpen: a rule could not be closed; it is tried again until it is gone
 * screen: { enabled, status: 'off' | 'ready' | 'unavailable', session: ScreenShare.status() | null }
 * Events: 'state' (status()), 'request' ({ requestId, from: { userId, name }, mode, via, kind, expiresAt } | null),
 *   'switchedOff' ({ rdp, screen, answered }: these were on for somebody else, or that is not certain, see resetForNewServer();
 *                 answered: the server said who is signed in)
 */

const { EventEmitter } = require('events');
const { IPV4_RE } = require('../utils/validation');
const RemoteHostApi = require('./remote-host-api');
const { storedOwner, whose } = require('../utils/account-job');
const { SESSION_KEY_RE } = require('../utils/rdp-session');

const SIGNAL_TOPIC = 'plugin:gatecontrol-remote:remote_signal';
const OWNER_KEY = 'remote.owner';
const WHO_TRIES = 6;
const WHO_PAUSE_MS = 5000;
const CLOSE_AGAIN_MS = [5000, 15000, 30000, 60000, 300000]; // the last one from then on
const QUIT_MS = 5000;
const HEARTBEAT_MS = 60000;
const REQUEST_MS = 30000;
const MAX_RULE_MS = 8 * 3600000;
const UNAVAILABLE_CODES = new Set(['not_found', 'not_running', 'offline', 'forbidden', 'http_404', 'http_503']);

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

class RemoteHost extends EventEmitter {
  /**
   * @param {object} o
   * @param {object} o.api - RemoteHostApi
   * @param {object} o.firewall - services/remote-desktop-control.js sessions
   * @param {object} o.info - services/remote-desktop-control.js windows
   * @param {object} [o.notificationCenter] - addPushHandler(handler)
   * @param {object} [o.screenShare] - ScreenShare (stage 7; without it "Bildschirm teilen" is not offered)
   * @param {object} [o.log]
   * @param {string} [o.name] - the PC's name (os.hostname())
   * @param {string} [o.appVersion]
   * @param {object} [o.store] - { get, set }: for whom the switches are on (OWNER_KEY)
   * @param {(ms: number) => Promise<void>} [o.pause] - tests
   * @param {() => number} [o.now]
   * @param {Function} [o.setTimer] / [o.clearTimer] - tests
   */
  constructor({ api, firewall, info, notificationCenter = null, screenShare = null, log, name = null, appVersion = null, store = null,
    pause = (ms) => new Promise((r) => { const timer = setTimeout(r, ms); if (timer.unref) timer.unref(); }), now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
    super();
    this.api = api;
    this.screenShare = screenShare;
    this.firewall = firewall;
    this.info = info;
    this.log = log || noopLog();
    this.name = name || require('os').hostname();
    this.appVersion = appVersion;
    this.store = store;
    this.pause = pause;
    this.now = now;
    this._set = setTimer;
    this._clear = clearTimer;
    this._timers = new Map(); // beat | code | request → timer
    this._rules = new Map(); // sessionKey → { allow, untilTimer }
    this._open = new Map(); // what could not be closed: sessionKey → is it reported when it is (an access, or null)
    this._openAll = false; // the same of rules nobody knows the key of
    this._closeTry = 0;
    this._opening = 0;
    this._state = { enabled: false, status: 'off', deviceId: null, shareMode: 'code', allowOpen: true, code: null, codeExpiresAt: null, request: null, sessions: 0, builtInOpen: null, edition: null, error: null,
      rdpAvailable: null, screenEnabled: false, screenStatus: 'off' };
    this._seq = 0;
    this._deciding = null; // a promise while it is asked whether the person of now is the one the switches are on for
    this._access = 0; // another server or token: what was asked for before counts no more
    this._screenRequest = null; // the request whose picture runs (or ran): { requestId }
    if (screenShare) screenShare.on('session', (st) => this._onScreen(st));
    if (notificationCenter && typeof notificationCenter.addPushHandler === 'function') {
      this._offPush = notificationCenter.addPushHandler({ notification: (n) => this._push(n) });
    }
  }

  /** The state for the UI (never a session key or an address). */
  status() {
    const s = this._state;
    return { enabled: s.enabled, status: s.status, deviceId: s.deviceId, shareMode: s.shareMode, allowOpen: s.allowOpen, code: s.code, codeExpiresAt: s.codeExpiresAt,
      request: s.request ? { ...s.request } : null, sessions: this._rules.size, stillOpen: this._open.size > 0 || this._openAll, builtInOpen: s.builtInOpen, edition: s.edition, error: s.error, rdpAvailable: s.rdpAvailable,
      screen: { supported: !!this.screenShare, enabled: s.screenEnabled, status: s.screenStatus, session: this.screenShare ? this.screenShare.status() : null } };
  }

  /** Is a switch on — the PC should be registered? */
  _wanted() { return this._state.enabled || (this._state.screenEnabled && !!this.screenShare); }

  _update(patch) {
    Object.assign(this._state, patch);
    this.emit('state', this.status());
  }

  _timer(name, ms, fn) {
    const old = this._timers.get(name);
    if (old) this._clear(old);
    this._timers.delete(name);
    if (ms == null) return;
    const t = this._set(() => { if (this._timers.get(name) === t) this._timers.delete(name); fn(); }, Math.max(0, ms));
    this._timers.set(name, t);
  }

  /** App start: clean up the rules, then register when a switch is on (screen: "Bildschirm teilen", stage 7). */
  async start(enabled, screen = false) {
    await this._closeAll();
    this._state.screenEnabled = screen === true && !!this.screenShare;
    this._state.enabled = enabled === true;
    if (this._wanted()) {
      // set up anew, and the app ended before it was decided
      const kept = this._kept();
      return kept && kept.access !== this.api.access() ? this._decide() : this._register();
    }
    return this.status();
  }

  /** The switch "Remote Desktop erlauben" is on → registers the PC; returns status(). */
  async enable() {
    while (this._deciding) await this._deciding;
    this._state.enabled = true;
    return this._register();
  }

  /** Stage 7: "Bildschirm teilen" on / off. Off ends a running session; with both switches off the PC signs off. */
  async setScreen(on) {
    if (on && !this.screenShare) throw Object.assign(new Error('screen sharing not available'), { code: 'unsupported' });
    while (on && this._deciding) await this._deciding;
    this._update({ screenEnabled: on === true });
    if (!on) {
      if (this.screenShare && this.screenShare.busy) this.screenShare.stop('switched_off');
      if (this._state.request && this._state.request.kind === 'screen') this._endRequest(false);
      this._update({ screenStatus: 'off' });
      if (!this._state.enabled) return this._signOff();
    }
    return this._register();
  }

  /** Register (or update) the PC with what its switches offer now. */
  async _register() {
    if (this._deciding) return this.status(); // it follows, or not
    const seq = ++this._seq;
    this._update({ status: 'starting', error: null });
    const det = await this.info.detect();
    if (seq !== this._seq) return this.status();
    const rdpOn = this._state.enabled && det.rdpAvailable !== false;
    const screenOn = this._state.screenEnabled && !!this.screenShare;
    this._update({ edition: det.edition, rdpAvailable: det.rdpAvailable !== false });
    if (!rdpOn && !screenOn) {
      // Windows Home with only "Remote Desktop erlauben": nothing to offer (the app shows "Bildschirm teilen");
      // a PC registered for its screen before signs off
      if (this._state.deviceId) {
        for (const k of [...this._timers.keys()]) if (k !== 'close') this._timer(k, null);
        this._update({ deviceId: null, code: null, codeExpiresAt: null });
        try { await this.api.unregister(); } catch (err) { this.log.warn('Remote host: sign-off failed:', err && err.code); }
      }
      this._update({ status: det.rdpAvailable === false && this._state.enabled ? 'home' : 'off' });
      return this.status();
    }
    // also at a server without the plugin, where the old way goes on
    this._keep().catch((err) => this.log.debug('Remote host: person not known', err && err.code));
    let r;
    try {
      r = await this.api.register({ name: this.name, edition: det.edition || 'pro',
        rdp: { available: det.rdpAvailable !== false, enabled: det.rdpEnabled !== false, port: 3389, offered: rdpOn },
        ...(screenOn ? { screen: { view: true, control: true } } : {}), osUser: det.osUser, appVersion: this.appVersion });
    } catch (err) {
      if (seq !== this._seq) return this.status();
      if (err && err.code === 'screen_unavailable') this._update({ screenStatus: 'unavailable' });
      return this._failed(err, true);
    }
    if (seq !== this._seq) return this.status();
    const builtInOpen = rdpOn ? await Promise.resolve(this.firewall.builtInOpen()).catch(() => null) : null;
    if (seq !== this._seq) return this.status();
    const h = (r && r.host) || {};
    const fresh = !this._state.deviceId || this._state.deviceId !== (h.deviceId || null);
    // a plugin before 1.5 does not know the screen of a PC (no `screen` in the answer)
    const screenOk = screenOn && !!(h.screen && h.screen.view === true);
    this._update({ deviceId: h.deviceId || null, shareMode: h.shareMode === 'open' ? 'open' : 'code', allowOpen: h.allowOpen !== false,
      status: rdpOn && h.state === 'rdp_off' ? 'rdp_off' : 'ready', builtInOpen,
      screenStatus: screenOn ? (screenOk ? 'ready' : 'unavailable') : 'off' });
    if (rdpOn) await this._restoreRules();
    else for (const key of [...this._rules.keys()]) await this._closeRule(key, false);
    if (seq !== this._seq) return this.status();
    if (fresh || !this._state.code) await this.newCode();
    this._timer('beat', HEARTBEAT_MS, () => this.heartbeat());
    return this.status();
  }

  _failed(err, retry) {
    const code = err && err.code;
    let status = 'error';
    if (code === 'home_edition') status = 'home';
    else if (code === 'no_share_right') status = 'no_right';
    else if (UNAVAILABLE_CODES.has(code)) status = 'unavailable';
    else if (code === 'network' || code === 'timeout' || code === 'not_configured' || (err && err.transient)) status = 'offline';
    this.log.warn(`Remote host: ${status} (${code || (err && err.message)})`);
    this._update({ status, error: status === 'error' ? String(code || 'failed') : null });
    // offline: try again with the next beat
    if (retry && status === 'offline') this._timer('beat', HEARTBEAT_MS, () => this._register());
    return this.status();
  }

  /** "Remote Desktop erlauben" is off: its rules go; with "Bildschirm teilen" on the PC stays registered for it. */
  async disable() {
    this._update({ enabled: false });
    if (this._state.screenEnabled && this.screenShare) {
      if (this._state.request && this._state.request.kind !== 'screen') this._endRequest(false);
      for (const key of [...this._rules.keys()]) await this._closeRule(key, false);
      await this._closeAll();
      return this._register();
    }
    return this._signOff();
  }

  /** Both switches are off: the PC is signed off, every rule goes, a running screen session ends. */
  async _signOff() {
    this._seq++;
    if (this.screenShare && this.screenShare.busy) this.screenShare.stop('switched_off');
    for (const k of [...this._timers.keys()]) if (k !== 'close') this._timer(k, null);
    const wasRegistered = !!this._state.deviceId && this._state.status !== 'unavailable';
    this._update({ enabled: false, screenEnabled: false, screenStatus: 'off', status: 'off', code: null, codeExpiresAt: null, request: null, deviceId: null, error: null });
    this.emit('request', null);
    for (const key of [...this._rules.keys()]) await this._closeRule(key, false);
    await this._closeAll();
    if (wasRegistered) { try { await this.api.unregister(); } catch (err) { this.log.warn('Remote host: sign-off failed:', err && err.code); } }
    return this.status();
  }

  /**
   * Another server or token: what runs for the one before ends here (a shared screen, the rules of its sessions, a question
   * that is open). The new one is told none of it. The switches stay on, and the PC is registered there, only when it is
   * certainly the same person; else they are off: 'switchedOff' { rdp, screen }.
   */
  async resetForNewServer() {
    this._access++;
    this._seq++;
    for (const k of [...this._timers.keys()]) if (k !== 'close') this._timer(k, null);
    this._screenRequest = null;
    this._update({ deviceId: null, status: this._wanted() ? 'starting' : 'off', screenStatus: 'off', shareMode: 'code', allowOpen: true, code: null, codeExpiresAt: null, request: null, error: null });
    this.emit('request', null);
    if (this.screenShare && this.screenShare.busy) this.screenShare.stop('switched_off');
    // from here on no signal counts until it is decided (_push)
    return this._decide(() => this._closeEvery());
  }

  async _closeEvery() {
    for (const key of [...this._rules.keys()]) await this._closeRule(key, false);
    await this._closeAll();
  }

  /** For whom the switches are on: { access, owner }, or null (never registered, or before this was kept). */
  _kept() {
    const v = this.store ? this.store.get(OWNER_KEY) : null;
    return v && typeof v.access === 'string' && v.access ? { access: v.access, owner: storedOwner(v.owner) } : null;
  }

  /** A switch is on: kept is who is signed in. */
  async _keep() {
    if (!this.store) return;
    const same = this._sameAccess();
    const access = this.api.access();
    const kept = this._kept();
    if (kept && kept.access === access && kept.owner) return;
    this.store.set(OWNER_KEY, { access, owner: null }); // also without an answer: another access is noticed
    const owner = await this.api.person();
    if (same() && owner) this.store.set(OWNER_KEY, { access, owner });
  }

  _decide(before = async () => {}) {
    const same = this._sameAccess();
    const mine = (async () => { await before(); return same() && this._wanted() ? this._askWho() : false; })().finally(() => { if (this._deciding === mine) this._deciding = null; });
    this._deciding = mine;
    return mine.then((go) => (go && this._wanted() ? this._register() : this.status()));
  }

  /** → may the PC be registered with the access of now? */
  async _askWho() {
    const same = this._sameAccess();
    const kept = this._kept();
    let now = null;
    // right after a change the tunnel is made anew: no answer for a moment says nothing
    for (let n = 0; kept && kept.owner && n < WHO_TRIES; n++) {
      if (n) await this.pause(WHO_PAUSE_MS);
      if (!same() || !this._wanted()) return false;
      try { now = await this.api.person(); break; } catch (err) {
        if (!(err && (err.transient || err.code === 'network' || err.code === 'timeout'))) break;
      }
    }
    if (!same() || !this._wanted()) return false;
    if (kept && whose(kept.owner, now) === 'same') {
      this.store.set(OWNER_KEY, { access: this.api.access(), owner: now });
      return true;
    }
    const was = { rdp: this._state.enabled, screen: this._state.screenEnabled, answered: !!now };
    if (this.store) this.store.set(OWNER_KEY, null);
    this.log.info('Remote host: off, it is not certain that it is the same person');
    this._update({ enabled: false, screenEnabled: false, screenStatus: 'off', status: 'off' });
    if (this._state.request) this._endRequest(false);
    this.emit('switchedOff', was);
    await this._closeEvery();
    return false;
  }

  /** → () => is it still the access of now? (for what goes on after an answer) */
  _sameAccess() {
    const was = this._access;
    return () => was === this._access;
  }

  /** Every 60 s and after changes: the state to the server, waiting requests back. */
  async heartbeat() {
    if (!this._wanted() || !this._state.deviceId) return this.status();
    const same = this._sameAccess();
    const det = await this.info.detect();
    if (!same()) return this.status();
    try {
      const r = await this.api.state({ rdp: { enabled: det.rdpEnabled !== false }, osUser: det.osUser, online: true });
      if (!same()) return this.status();
      this._update({ shareMode: r.shareMode === 'open' ? 'open' : 'code', allowOpen: r.allowOpen !== false,
        status: this._state.enabled && det.rdpAvailable !== false && det.rdpEnabled === false ? 'rdp_off' : 'ready' });
      const p = Array.isArray(r.pending) ? r.pending[0] : null;
      if (p && !this._state.request) this._ask(p);
    } catch (err) {
      if (!same()) return this.status();
      // the plugin forgot the PC (deleted by an administrator): register again
      if (err && err.code === 'not_found') { this._timer('beat', null); return this._register(); }
      this.log.debug('Remote host: heartbeat failed', err && err.code);
    }
    this._timer('beat', HEARTBEAT_MS, () => this.heartbeat());
    return this.status();
  }

  /** A new code (after every session, when one runs out, on request). */
  async newCode() {
    if (!this._wanted() || !this._state.deviceId) return this.status();
    const same = this._sameAccess();
    try {
      const c = await this.api.code();
      if (!same()) return this.status();
      this._update({ code: c.code, codeExpiresAt: c.expiresAt });
      const left = Date.parse(c.expiresAt) - this.now();
      this._timer('code', Number.isFinite(left) ? left + 500 : HEARTBEAT_MS, () => this.newCode());
    } catch (err) {
      if (!same()) return this.status();
      this.log.debug('Remote host: no code', err && err.code);
      this._update({ code: null, codeExpiresAt: null });
      this._timer('code', HEARTBEAT_MS, () => this.newCode());
    }
    return this.status();
  }

  /** "Ohne Code für Berechtigte" on / off. */
  async setShareMode(mode) {
    const m = mode === 'open' ? 'open' : 'code';
    const same = this._sameAccess();
    const r = await this.api.share(m);
    if (!same()) return this.status();
    this._update({ shareMode: r.shareMode === 'open' ? 'open' : 'code' });
    return this.status();
  }

  /** "In Windows einschalten" (Remote Desktop off in Windows). */
  async enableRdpInWindows() {
    await this.info.enable();
    return this.heartbeat();
  }

  _ask(p) {
    const req = { requestId: String(p.requestId), from: { userId: p.from && p.from.userId ? p.from.userId : null, name: p.from && p.from.name ? String(p.from.name).slice(0, 120) : null },
      mode: p.mode === 'view' ? 'view' : 'control', via: p.via === 'app' ? 'app' : 'browser', kind: p.kind === 'screen' ? 'screen' : 'rdp',
      expiresAt: p.expiresAt || new Date(this.now() + REQUEST_MS).toISOString() };
    if (!RemoteHostApi.REQUEST_RE.test(req.requestId)) return;
    // a screen request without the switch (or while a session runs): nothing to ask — it runs out at the plugin
    if (req.kind === 'screen' && (!this._state.screenEnabled || !this.screenShare || this.screenShare.busy)) return;
    this._update({ request: req });
    this.emit('request', { ...req });
    const left = Date.parse(req.expiresAt) - this.now();
    this._timer('request', Number.isFinite(left) ? Math.min(left, REQUEST_MS) : REQUEST_MS, () => {
      if (this._state.request && this._state.request.requestId === req.requestId) this._endRequest(true);
    });
  }

  _endRequest(renew) {
    this._timer('request', null);
    this._update({ request: null });
    this.emit('request', null);
    if (renew) this.newCode().catch(() => {});
  }

  /** The answer of the person here: 'allow' (mode view|control) or 'deny'. */
  async decide(requestId, decision, mode) {
    const cur = this._state.request;
    if (!cur || cur.requestId !== requestId) throw Object.assign(new Error('no such request'), { code: 'request_expired' });
    const allow = decision === 'allow';
    const same = this._sameAccess();
    if (cur.kind === 'screen') return this._decideScreen(cur, allow, mode);
    try {
      await this.api.decide(requestId, allow ? 'allow' : 'deny', allow && mode === 'view' ? 'view' : undefined);
    } finally {
      // denied or failed: the code is used — show a new one; allowed: a new one after the session
      if (same()) this._endRequest(!allow);
    }
    return this.status();
  }

  /**
   * Stage 7: the answer to a screen request. Control only when it was asked for and the person chose it now
   * (mode 'control' said explicitly); anything else is view. Allowed: the picture starts (ScreenShare).
   */
  async _decideScreen(cur, allow, mode) {
    const granted = allow && cur.mode === 'control' && mode === 'control' ? 'control' : 'view';
    const same = this._sameAccess();
    let r;
    try {
      r = await this.api.decide(cur.requestId, allow ? 'allow' : 'deny', allow ? granted : undefined);
    } catch (err) {
      if (same()) this._endRequest(true);
      throw err;
    }
    if (!same()) return this.status(); // nothing is shown to the one of before
    this._endRequest(!allow);
    if (!allow) return this.status();
    const scr = r && r.screen;
    if (!scr || typeof scr.ref !== 'string') {
      this.log.warn('Remote host: no relay ticket for the screen');
      await this.api.screenEnd(cur.requestId, 'failed').catch(() => {});
      await this.newCode();
      return this.status();
    }
    const mode2 = r.request && r.request.mode === 'control' && granted === 'control' ? 'control' : 'view';
    this._screenRequest = { requestId: cur.requestId };
    try {
      await this.screenShare.start({ requestId: cur.requestId, ref: scr.ref, wsPath: scr.wsPath, mode: mode2, viewerName: cur.from && cur.from.name });
    } catch (err) {
      this.log.warn('Remote host: screen not shared:', err && err.code);
      this._update({ error: err && err.code ? String(err.code) : 'failed' });
    }
    return this.status();
  }

  /** ScreenShare's session changed: the state to the UI; at the end the plugin hears a start that never ran, and a new code. */
  _onScreen(st) {
    this._update({});
    if (!st || st.state !== 'ended') return;
    const req = this._screenRequest;
    this._screenRequest = null;
    if (req && !st.started && st.reason !== 'viewer' && st.reason !== 'ended_by_plugin') {
      this.api.screenEnd(req.requestId, st.reason === 'sender' || st.reason === 'switched_off' ? 'stopped' : 'failed').catch(() => {});
    }
    if (this._wanted()) this.newCode().catch(() => {});
  }

  /** "Nur ansehen" in the bar (stage 7). */
  screenViewOnly() { if (this.screenShare) this.screenShare.downgrade(); return this.status(); }

  /** "Beenden" in the bar (stage 7). */
  screenStop() { if (this.screenShare) this.screenShare.stop('sender'); return this.status(); }

  // ── Signals ──────────────────────────────────────────────

  _push(n) {
    if (!n || n.kind !== 'data' || n.topic !== SIGNAL_TOPIC) return false;
    const d = n.data && typeof n.data === 'object' ? n.data : {};
    if (!this._wanted() || this._deciding) return 'consumed';
    Promise.resolve().then(() => this._signal(d)).catch((err) => this.log.warn('Remote host: signal failed:', err && err.message));
    return 'consumed';
  }

  async _signal(d) {
    switch (d.type) {
      case 'remote.request': return this._ask(d);
      case 'remote.request.cancel':
        if (this._state.request && this._state.request.requestId === d.requestId) this._endRequest(true);
        return null;
      case 'remote.firewall.open': return this._openRule(d);
      case 'remote.firewall.close': return this._closeRule(d.sessionKey, true);
      case 'remote.code.void': return this.newCode();
      // stage 7: the helper or the plugin ended the screen session (the relay already did)
      case 'remote.screen.end':
        if (this.screenShare && this._screenRequest && this._screenRequest.requestId === d.requestId) this.screenShare.end(typeof d.reason === 'string' ? d.reason.slice(0, 40) : 'ended_by_plugin');
        return null;
      default: return null;
    }
  }

  async _openRule(d) {
    const key = String(d.sessionKey || '');
    if (!SESSION_KEY_RE.test(key)) return;
    if (typeof d.allow !== 'string' || !IPV4_RE.test(d.allow) || (d.port != null && Number(d.port) !== 3389)) {
      await this.api.firewallReport(key, 'failed', 'invalid').catch(() => {});
      return;
    }
    const same = this._sameAccess();
    try {
      this._opening++;
      try { await this.firewall.open(key, d.allow, 3389); } finally { this._opening--; }
      if (!same()) { await this._close(key, null); return; }
    } catch (err) {
      if (!same()) return;
      this.log.warn('Remote host: rule not opened:', err && err.message);
      await this.api.firewallReport(key, 'failed', 'netsh').catch(() => {});
      return;
    }
    const until = Date.parse(d.until);
    const ms = Math.min(Number.isFinite(until) ? until - this.now() : MAX_RULE_MS, MAX_RULE_MS);
    const old = this._rules.get(key);
    if (old && old.timer) this._clear(old.timer);
    this._rules.set(key, { allow: d.allow, timer: this._set(() => { this._closeRule(key, true).catch(() => {}); }, Math.max(0, ms)) });
    this._update({});
    await this.api.firewallReport(key, 'open').catch((err) => this.log.warn('Remote host: open not reported:', err && err.code));
  }

  async _closeRule(key, report) {
    if (!SESSION_KEY_RE.test(String(key || ''))) return;
    const r = this._rules.get(key);
    if (r && r.timer) this._clear(r.timer);
    this._rules.delete(key);
    const same = this._sameAccess();
    const closed = await this._close(key, report ? this._access : null);
    this._update({});
    if (report && same()) {
      if (closed) await this.api.firewallReport(key, 'closed').catch(() => {});
      // the session is over: a new code
      if (same()) await this.newCode();
    }
  }

  /** → is the rule gone? If not it is tried again until it is, and status() says `stillOpen`. */
  async _close(key, report) {
    try {
      await this.firewall.close(key);
      this._open.delete(key);
      return true;
    } catch (err) {
      this.log.warn('Remote host: a rule could not be closed:', err && err.message);
      this._open.set(key, report);
      this._closeAgain();
      return false;
    }
  }

  /** Every rule of the sessions. null or an error: one may still be there. */
  async _closeAll() {
    const n = await Promise.resolve().then(() => this.firewall.closeAll()).catch((err) => {
      if (err && err.code === 'unsupported') return 0; // there are none here
      this.log.warn('Remote host: the rules could not be closed:', err && err.message);
      return null;
    });
    if (typeof n === 'number') this._open.clear();
    this._openAll = typeof n !== 'number';
    if (this._openAll) this._closeAgain();
    this._update({});
    return !this._openAll;
  }

  _closeAgain() {
    if (this._timers.has('close')) return;
    const ms = CLOSE_AGAIN_MS[Math.min(this._closeTry++, CLOSE_AGAIN_MS.length - 1)];
    this._timer('close', ms, () => { this._tryClose().catch((err) => this.log.warn('Remote host:', err && err.message)); });
  }

  async _tryClose() {
    for (const [key, access] of [...this._open]) {
      if (this._rules.has(key)) { this._open.delete(key); continue; } // in use again
      if (await this._close(key, access) && access === this._access) await this.api.firewallReport(key, 'closed').catch(() => {});
    }
    // all at once only while no session needs its rule
    if (this._openAll) { if (this._rules.size) this._closeAgain(); else await this._closeAll(); }
    if (!this._open.size && !this._openAll) this._closeTry = 0;
    this._update({});
  }

  /** After a start of the app: the rules the plugin still wants (the app removed all of them first). */
  async _restoreRules() {
    const same = this._sameAccess();
    let list = [];
    try { list = ((await this.api.firewallList()) || {}).open || []; } catch { list = []; }
    if (!same()) return;
    for (const x of list) await this._openRule(x);
  }

  /** App exit: the screen ends at once; → resolves when the rules are gone too (or after QUIT_MS). */
  stop() {
    if (this.screenShare && this.screenShare.busy) this.screenShare.stop('switched_off');
    const open = this.holdsRules;
    this._access++;
    this._seq++;
    for (const k of [...this._timers.keys()]) this._timer(k, null);
    for (const r of this._rules.values()) if (r.timer) this._clear(r.timer);
    if (this._offPush) this._offPush();
    if (!open) return Promise.resolve();
    const quit = new Promise((r) => { const timer = setTimeout(r, QUIT_MS); if (timer.unref) timer.unref(); });
    const all = async () => {
      await Promise.resolve().then(() => this.firewall.closeAll()).catch(() => null);
      if (!this._opening) return;
      while (this._opening) await this.pause(50); // one that was just being opened
      await Promise.resolve().then(() => this.firewall.closeAll()).catch(() => null);
    };
    return Promise.race([all(), quit]).then(() => {});
  }

  /** Is somebody connected to this PC now (or being let in)? */
  get connected() { return this._rules.size > 0 || this._opening > 0 || !!(this.screenShare && this.screenShare.busy); }

  /** Is a rule open, being opened or not closed yet? */
  get holdsRules() { return this._rules.size > 0 || this._opening > 0 || this._open.size > 0 || this._openAll; }
}

RemoteHost.SIGNAL_TOPIC = SIGNAL_TOPIC;
RemoteHost.HEARTBEAT_MS = HEARTBEAT_MS;
RemoteHost.OWNER_KEY = OWNER_KEY;

module.exports = RemoteHost;
