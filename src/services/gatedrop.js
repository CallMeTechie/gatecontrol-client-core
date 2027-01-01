'use strict';

/**
 * GateControl – GateDrop (Core service)
 *
 * Sharing like Quick Share, through the own GateControl server (plugin
 * `gatecontrol-gatedrop`, contract "GateDrop – Schnittstelle" B, C, G):
 *
 *   - Availability: the plugin list (GET /api/v1/client/plugins), like Schule.
 *   - Presence: PUT presence { lan: [{ ip, prefix }], port: 47731, listening }
 *     at start, every 5 min and when the LAN addresses change (checked every 30 s).
 *   - LAN listener (services/gatedrop-listener.js) while the plugin is there.
 *   - Send: files (≤ 20, ≤ 2 GB each), text, link, note to people, own
 *     devices, the NAS or a public link. Only own devices in the same WLAN
 *     selected → the items go as `local` and the files directly (protocol C,
 *     push to a listening device or offered for pull); everything else, and
 *     every failed direct transfer, goes through the server (upload, resumable
 *     above 50 MB; after a failed direct one POST sends/<id>/items).
 *   - Receive: pushes with `data.gatedrop` — `{ transfer … }` (silent: take
 *     the files directly, push or pull) and `{ send }` (fetch the items from
 *     the server) — are saved to Downloads\GateControl (unique names), then
 *     one toast "… hat dir … geschickt" with "Ordner öffnen" / "Anzeigen"
 *     (text: "Kopieren", link: "Öffnen"). A click opens the GateDrop page.
 *   - Sent while this PC was offline (GateDrop 1.1.0): GET pending lists the
 *     sends waiting for this device; they are fetched like a `{ send }` push
 *     and acknowledged with POST sends/<id>/opened. Polled when GateDrop
 *     becomes available, on every push-stream hello, after resume from sleep,
 *     after a network change and with the 5-minute presence tick (debounced,
 *     one poll at a time). Handled send ids (last 500, store
 *     `gatedropHandled`) are shared with the push path: a send is saved once,
 *     whichever way it arrives first; a failed download stays unhandled and
 *     the next poll tries again (only the items still missing).
 *   - Lists: inbox (Empfangen / Gesendet / Links), end a link.
 *   - Who may send to this PC (GateDrop 1.2.0, GET/PUT device): only its
 *     owner ("Nur ich", default) or everyone of this GateControl ("Alle im
 *     GateControl-Netz"). Others' devices open for everyone come with the
 *     targets (`peopleDevices`) and are sent to like own devices; a send from
 *     another person names that person in the toast, an own device its name.
 *
 * Events: 'state' (status()), 'compose' ({ files, rejected }) open the send
 * dialog, 'progress' ({ id, dir, phase, sent, total, name }), 'received'
 * (record), 'changed' ({ kind }), 'navigate' ({ tab, sendId }).
 * Phases out: upload → sent → direct / failed (direct failed, the server takes
 * over) → done | error; in: download / direct → done | failed. GateDrop 1.4: 'scanning' while
 * the host still checks a file (423 scan_pending, sent again); 'error' of a scan refusal carries
 * { code: 'infected' | 'scan_blocked', name, finding } (utils/scan.js refusalFields). A received
 * record lists the files the virus scan blocks in `blocked` [{ index, name, scan }].
 *
 * GateDrop 1.5 (the pick-up): a send saved from a push is acknowledged at once (POST sends/<id>/opened); a direct
 * transfer to this PC reports ok only with every file and always with `bytes` (else 'incomplete'); after its own
 * ok as the sender this PC asks GET sends/<id> until the receiver decided and uploads the files (POST
 * sends/<id>/items) when the delivery waits for them (pending + direct_failed).
 * GateDrop 1.6: our ok leaves the delivery 'direct' until the receiver confirms (then 'delivered' / 'opened' with
 * pickedAt); without a confirmation 20 s later the plugin takes the server way (pending + direct_failed → upload). The
 * ~30 s of asking show phase 'sent' ("Wird übertragen …") instead of an early "direkt gesendet".
 *
 * Waiting for the other end of a direct transfer (a device pulls from us, or
 * pushes to us) GET transfers/<id> is asked every few seconds: when that end
 * reported a failure (or the plugin let the ticket expire) the wait ends at
 * once and the server path takes over — no minute of "Wird gesendet".
 */

const EventEmitter = require('events');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { t } = require('../i18n');
const GateDropApi = require('./gatedrop-api');
const GateDropListener = require('./gatedrop-listener');
const directDefault = require('./gatedrop-direct');
const gd = require('../utils/gatedrop');
const { buildToastXml } = require('../utils/toast-xml');
const { isSafeExternalUrl } = require('../utils/external-url');
const SC = require('../utils/scan');
const { unsafeToOpen, visibleName, openForeign, openFolder, markInternet, markedStream } = require('../utils/foreign-file');
const { userPath } = require('../utils/user-folders');
const { accountJob, accountChanged, personOf, sharedCheck, whose } = require('../utils/account-job');

const { GateDropError } = GateDropApi;

const DEFAULT_TIMING = {
  recheckMs: 30 * 60 * 1000,
  retryMinMs: 5000,
  retryMaxMs: 5 * 60 * 1000,
  presenceMs: 5 * 60 * 1000,
  networkCheckMs: 30 * 1000,
  targetsTtlMs: 30 * 1000,
  inboxTtlMs: 30 * 1000,
  pullStartMs: 15 * 1000,      // a device that should pull from us: first request within 15 s
  directPollMs: 2000,          // waiting for the other end of a direct transfer: GET transfers/<id> every 2 s …
  directPollFastForMs: 30 * 1000, // … for the first 30 s,
  directPollSlowMs: 10 * 1000, // then every 10 s (it gave up → the server path right away)
  preparedTtlMs: 60 * 60 * 1000,
  pendingDebounceMs: 2000,     // GET pending: triggers close together → one poll
  resumeDelayMs: 5000,         // after resume from sleep: give the network a moment
  scanWaitMs: 10 * 60 * 1000,  // GateDrop 1.4: a send refused with 423 scan_pending is sent again (Retry-After, ~5 s) this long
  scanRecheckMs: [10000, 20000, 40000, 60000, 120000, 120000, 120000, 120000], // a received file still being checked: look again
  scanRecheckLateMs: 5 * 60 * 1000, // … then every 5 minutes
  scanRecheckMax: 8 + 48,           // … for about 4 hours in all (afterwards: GET pending at the next connect)
  // GateDrop 1.5/1.6: after this PC's own ok of a direct transfer, GET sends/<id> at these waits (ms, ~30 s in all — the
  // 1.6 plugin falls back after 20 s) until the receiving end decided — it confirmed (pickedAt), or not everything
  // arrived / no confirmation and the files must go up (pending + direct_failed)
  directVerifyMs: [0, 1000, 2000, 3000, 5000, 8000, 11000],
};
const MAX_SAVED = 100;
const MAX_HANDLED = 500;
const MAX_NONCES = 60;
const PARTS_KEY = 'gatedropParts';
const PART_RE = /\.[0-9a-f]{8}\.gdpart$/;
const MAX_PARTS = 500;
const MAX_SEEN = 300;
/** A caller's own job id for the 'progress' events of a send. */
const JOB_RE = /^[A-Za-z0-9_-]{1,64}$/;

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

/** Downloads\GateControl of the person signed in (also when the app runs as another Windows user). */
function defaultDownloadsDir() {
  return path.join(userPath('downloads'), 'GateControl');
}

/** A saved file for the page; unsafe: only „show in its folder“ (openItem refuses it). */
const localFile = (f) => ({ name: visibleName(f.name), path: f.path, bytes: f.bytes, ...(unsafeToOpen(path.basename(f.path)) ? { unsafe: true } : {}) });

class GateDropService extends EventEmitter {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClient / ApiClientPro
   * @param {object} [opts.log]
   * @param {object} [opts.store] - electron-store (received files: `gatedropSaved`)
   * @param {object} [opts.notificationCenter] - NotificationCenter (push handler, toast rules, click route)
   * @param {object} [opts.pushClient] - PushClient ('hello' → ask again, presence)
   * @param {object} [opts.api] - GateDropApi (tests)
   * @param {object|false} [opts.listener] - GateDropListener; false: no listener
   * @param {object|null} [opts.firewall] - the area gatedrop of src/system (Windows): checks / repairs the
   *   inbound rule for the listener once it runs; null: not checked (tests, other platforms)
   * @param {() => string} [opts.downloadsDir] - default Downloads\GateControl of the person signed in
   *   (utils/user-folders.js); the folder chosen on the page (store `folderKey`) comes first
   * @param {object} [opts.shell] - Electron shell (openPath, showItemInFolder, openExternal)
   * @param {object} [opts.clipboard] - Electron clipboard (writeText)
   * @param {Function} [opts.Notification] - Electron Notification
   * @param {string} [opts.platform]
   * @param {string} [opts.protocol] - the app's toast protocol (buttons)
   * @param {string} [opts.toastImagePath]
   * @param {Function} [opts.showWindow]
   * @param {object} [opts.direct] - { pushTo, pullFrom } (tests)
   * @param {Function} [opts.resolveCandidate] - default: private IPv4 only
   * @param {() => object} [opts.getInterfaces]
   * @param {object} [opts.timing]
   * @param {() => number} [opts.now]
   * @param {string} [opts.storeKey] - saved files (default `gatedropSaved`)
   * @param {string} [opts.handledKey] - handled send ids (default `gatedropHandled`)
   * @param {string} [opts.folderKey] - the folder for received files chosen on the page (default `gatedropFolder`)
   * @param {object|null} [opts.powerMonitor] - Electron powerMonitor ('resume'); default: electron's, when there
   */
  constructor({
    apiClient, log, store = null, notificationCenter = null, pushClient = null, api = null, listener = null,
    downloadsDir = defaultDownloadsDir, shell = null, clipboard = null, Notification = null, platform = process.platform,
    protocol = null, toastImagePath = null, showWindow = null, direct = null, resolveCandidate = gd.parseCandidate,
    getInterfaces = () => os.networkInterfaces(), timing = {}, now = Date.now, storeKey = 'gatedropSaved',
    handledKey = 'gatedropHandled', folderKey = 'gatedropFolder', powerMonitor, firewall = null,
  } = {}) {
    super();
    this.log = log || noopLog();
    this.api = api || new GateDropApi({ apiClient, log: this.log });
    this.store = store;
    this.storeKey = storeKey;
    this.handledKey = handledKey;
    this.folderKey = folderKey;
    this._powerMonitor = powerMonitor;
    this.notificationCenter = notificationCenter;
    this.pushClient = pushClient;
    this.getInterfaces = getInterfaces;
    this.listener = listener === false ? null : (listener || new GateDropListener({ log: this.log, getInterfaces }));
    if (this.listener && !this.listener.resolveIncoming) this.listener.resolveIncoming = (id) => this._resolveIncoming(id);
    // The listener binds after the availability check: its state (listening,
    // why not) reaches the window only through this event.
    if (this.listener && typeof this.listener.on === 'function') this.listener.on('state', () => this._directChanged());
    this.firewall = firewall && typeof firewall.ensure === 'function' ? firewall : null;
    this._firewall = null;       // last answer of firewall.ensure() { checked, issues }
    this._firewallChecking = null;
    this._directKey = null;
    this.downloadsDir = typeof downloadsDir === 'function' ? downloadsDir : () => downloadsDir;
    this.shell = shell;
    this.clipboard = clipboard;
    this._Notification = Notification;
    this.platform = platform;
    this.protocol = protocol;
    this.toastImagePath = toastImagePath;
    this.showWindow = showWindow;
    this.direct = direct || directDefault;
    this.resolveCandidate = resolveCandidate;
    this.timing = { ...DEFAULT_TIMING, ...timing };
    this.now = now;

    this._state = { state: 'unknown', reason: null, version: null, checkedAt: null };
    this._retry = 0;
    this._timers = {};
    this._checking = null;
    this._started = false;
    this._unsub = [];
    this._scope = this.api.scope();
    this._targets = null;        // { at, data }
    this._inbox = new Map();     // kind → { at, data }
    this._prepared = new Map();  // token → { path, name, size, mime, at }
    this._pendingCompose = null;
    this._marked = new Set();    // files saved in this run with the mark „from the internet“
    this._nonces = new Map();    // toast button nonce → action
    this._seen = new Set();      // handled direct transfers (replays)
    this._handled = null;        // Set of handled send ids (store `gatedropHandled`), loaded on first use
    this._inflight = new Map();  // send id → Promise of its running download (push and poll share it)
    this._cleared = false; // what an earlier run left half (_clearParts): once
    this._direct = new Set(); // direct transfers to this PC on their way (_directRun)
    this._person = null; // who is signed in, once something was loaded (account-job.js personOf)
    this._failToasted = new Set(); // sends whose failure was already shown (a poll retries quietly)
    this._receiveErrors = new Map(); // send id → why its automatic download failed (the page shows it, inbox())
    this._acked = new Set();     // sends acknowledged (POST opened) in this session
    this._polling = null;        // running GET pending
    this._pollAgain = false;     // a trigger came in while it ran
    this._pendingOff = undefined; // plugin version without GET pending (404)
    this._jobs = new Set();
    this._lanKey = '';
    this._lastPresence = null;
    this._toasts = new Set();
  }

  // ── Lifecycle ────────────────────────────────────────────

  start() {
    if (this._started) return;
    this._started = true;
    if (!this._cleared) this._job(this._clearParts());
    this._cleared = true;
    const nc = this.notificationCenter;
    if (nc) {
      if (typeof nc.addPushHandler === 'function') {
        this._unsub.push(nc.addPushHandler({ notification: (n) => this._onPush(n), protocol: (nonce) => this._onProtocol(nonce) }));
      }
      if (typeof nc.addClickRoute === 'function') {
        this._unsub.push(nc.addClickRoute(gd.APP_ROUTE, (entry) => this.clickContext(entry)));
      }
    }
    const pc = this.pushClient;
    if (pc && typeof pc.on === 'function') {
      // Stream (re)connected: what was sent while we were away is waiting.
      const onHello = () => {
        if (this._state.state !== 'available') this.check().catch(() => {});
        else {
          this.reportPresence({ force: true }).catch(() => {});
          this.schedulePending();
        }
      };
      pc.on('hello', onHello);
      this._unsub.push(() => pc.removeListener('hello', onHello));
    }
    const pm = this._powerMonitorOf();
    if (pm) {
      const onResume = () => this.schedulePending(this.timing.resumeDelayMs);
      pm.on('resume', onResume);
      this._unsub.push(() => pm.removeListener('resume', onResume));
    }
    this._every('network', this.timing.networkCheckMs, () => this._checkNetwork());
    this._every('presence', this.timing.presenceMs, () => {
      this.reportPresence({ force: true }).catch(() => {});
      this.schedulePending();
    });
    this.check().catch(() => {});
  }

  _powerMonitorOf() {
    if (this._powerMonitor !== undefined) return this._powerMonitor && typeof this._powerMonitor.on === 'function' ? this._powerMonitor : null;
    try {
      const pm = require('electron').powerMonitor;
      return pm && typeof pm.on === 'function' ? pm : null;
    } catch {
      return null;
    }
  }

  stop() {
    this._started = false;
    for (const k of Object.keys(this._timers)) { clearTimeout(this._timers[k]); clearInterval(this._timers[k]); }
    this._timers = {};
    for (const off of this._unsub.splice(0)) { try { off(); } catch { /* gone */ } }
    if (this.listener) this.listener.stop().catch(() => {});
  }

  _every(name, ms, fn) {
    clearInterval(this._timers[name]);
    this._timers[name] = setInterval(fn, ms);
    if (this._timers[name].unref) this._timers[name].unref();
  }

  /** server:setup: caches and state of the old server are dropped. */
  resetForNewServer() {
    this._endDownloads();
    this._targets = null;
    this._inbox.clear();
    this._retry = 0;
    this._lastPresence = null;
    this._pendingOff = undefined;
    this._failToasted.clear();
    this._acked.clear();
    this._scope = this.api.scope();
    this._setState({ state: 'unknown', reason: null, version: null, checkedAt: null });
    if (this._started) return this.check().catch(() => this.status());
    return Promise.resolve(this.status());
  }

  /** One direct transfer to this PC: end() stops it, what is there of it goes. */
  _directRun(p) {
    const run = {
      ended: false,
      count: p.items.length || p.itemCount || 1,
      open: new Set(),
      end: () => {
        run.ended = true;
        for (const target of run.open) target.stream.destroy(new Error('another server or token is set up'));
        if (p.mode === 'push' && this.listener) this.listener.cancelIncoming(p.transferId, 'server_changed');
      },
      sink: async (meta) => {
        if (run.ended) throw new GateDropError('another server or token is set up', { code: 'server_changed' });
        const target = await this._sink(meta);
        target.stream.on('error', () => {}); // end() may come before anybody reads from it
        const abort = async () => { run.open.delete(target); await target.abort(); };
        if (run.ended) { await abort(); throw new GateDropError('another server or token is set up', { code: 'server_changed' }); }
        run.open.add(target);
        return {
          path: target.path,
          stream: target.stream,
          commit: async () => {
            const at = await target.commit();
            run.open.delete(target);
            if (!run.ended) return at;
            await fs.promises.unlink(at).catch(() => {}); // complete just as it ended
            throw new GateDropError('another server or token is set up', { code: 'server_changed' });
          },
          abort,
        };
      },
    };
    return run;
  }

  /**
   * Downloads on their way end, what is there of them goes. The same person gets them again with the next look for what
   * waits (pollPending); else it is said once how many there were.
   */
  _endDownloads() {
    const was = this._person;
    this._person = null;
    let count = typeof this.api.endDownloads === 'function' ? this.api.endDownloads() : 0;
    for (const run of [...this._direct]) { run.end(); count += run.count; }
    if (!count) return;
    const scope = this.api.scope();
    this._job((async () => {
      const now = await accountJob(this.api, () => personOf(this.api), { scope, anew: true }).catch(() => null);
      if (whose(was, now) === 'same') return;
      this._showToast({ title: t('gatedrop.toast.failed'), body: t(count === 1 ? 'gatedrop.toast.endedOne' : 'gatedrop.toast.ended', { n: count }), buttons: [], context: { tab: 'received', sendId: null } });
    })());
  }

  /** Whose downloads these are (_endDownloads): asked beside everything else, nothing waits for it. */
  async _whoAmI() {
    if (this._person) return;
    const scope = this.api.scope();
    const now = await accountJob(this.api, () => personOf(this.api), { anew: true }).catch(() => null);
    if (now && scope === this.api.scope()) this._person = now;
  }

  /** Wait for background work (direct transfers, downloads) — tests and shutdown. */
  async idle() {
    while (this._jobs.size) await Promise.allSettled([...this._jobs]);
  }

  _job(promise) {
    const p = Promise.resolve(promise).catch((err) => this.log.warn(`GateDrop: ${err.message}`)).finally(() => this._jobs.delete(p));
    this._jobs.add(p);
    return p;
  }

  // ── Availability ─────────────────────────────────────────

  status() {
    const l = this._listenerStatus();
    return {
      ...this._state,
      listening: l.listening,
      port: l.port,
      addresses: l.addresses.map((a) => ({ ip: a.ip, prefix: a.prefix })),
      // Why direct receiving is off / at risk ({ state: on|warn|off, reason, detail }).
      direct: gd.directState({ available: this.available(), listener: l, firewall: this._firewall }),
      // where received files go (the chosen folder or Downloads\GateControl) and whether it was chosen
      folder: this.folder(),
      folderCustom: !!this._customFolder(),
      folderDefault: this.downloadsDir(),
    };
  }

  _listenerStatus() {
    return this.listener ? this.listener.status() : { listening: false, port: gd.PORT, addresses: [], started: false, skipped: [], bindErrors: [] };
  }

  /** The firewall drops what the listener would get: do not offer direct transfers. */
  _firewallBlocks() {
    const issues = (this._firewall && this._firewall.issues) || [];
    return issues.some((i) => i.code === 'firewall_shields_up' || i.code === 'firewall_blocked' || i.code === 'firewall_rule');
  }

  /** Listener or firewall state changed: tell the window (and the log) when "direct" changed. */
  _directChanged() {
    const d = this.status().direct;
    const key = JSON.stringify([d.state, d.reason, d.detail, this._listenerStatus().listening]);
    if (key === this._directKey) return;
    const first = this._directKey === null;
    this._directKey = key;
    if (!first || d.state !== 'off' || d.reason !== 'unavailable') {
      this.log.info(`GateDrop direct receive: ${d.state}${d.reason ? ` (${d.reason}${d.detail ? `: ${d.detail}` : ''})` : ''}`);
    }
    this.emit('state', this.status());
  }

  /** Windows Firewall: check / repair the inbound rule (one run at a time). */
  checkFirewall() {
    if (!this.firewall) return Promise.resolve(null);
    if (this._firewallChecking) return this._firewallChecking;
    this._firewallChecking = (async () => {
      try {
        const r = await this.firewall.ensure();
        this._firewall = r.ok === false ? { checked: false, issues: [{ code: 'firewall_unknown', detail: r.code || null }] } : r;
      } catch (err) {
        this._firewall = { checked: false, issues: [{ code: 'firewall_unknown', detail: err.message }] };
      }
      this._directChanged();
      await this.reportPresence().catch(() => {});
      return this._firewall;
    })().finally(() => { this._firewallChecking = null; });
    return this._firewallChecking;
  }

  available() {
    return this._state.state === 'available';
  }

  check() {
    return sharedCheck(this, () => this.api.scope(), () => this._check());
  }

  async _check() {
    const was = this.available();
    this._ensureScope();
    clearTimeout(this._timers.check);
    let next = this.timing.recheckMs;
    try {
      const p = await this.api.plugin();
      this._retry = 0;
      if (!p) this._setState({ state: 'unavailable', reason: 'not_installed', version: null, checkedAt: this.now() });
      else this._setState({ state: 'available', reason: null, version: typeof p.version === 'string' ? p.version.slice(0, 40) : null, checkedAt: this.now() });
    } catch (err) {
      if (err && err.code === 'server_changed') throw err;
      if (err && err.status === 404) {
        this._setState({ state: 'unavailable', reason: 'unsupported', version: null, checkedAt: this.now() });
      } else if (err && (err.status === 401 || err.status === 403)) {
        this._setState({ state: 'unavailable', reason: err.status === 401 ? 'auth' : 'forbidden', version: null, checkedAt: this.now() });
      } else if (err && err.code === 'not_configured') {
        this._setState({ state: 'unavailable', reason: 'not_configured', version: null, checkedAt: this.now() });
      } else {
        const keep = this._state.state === 'available';
        this._setState({ ...this._state, state: keep ? 'available' : 'error', reason: (err && err.code) || 'network', checkedAt: this.now() });
        next = Math.min(this.timing.retryMaxMs, this.timing.retryMinMs * (2 ** this._retry));
        this._retry = Math.min(this._retry + 1, 10);
      }
    }
    await this._applyAvailability();
    if (this.available()) this._job(this._whoAmI());
    // Became available (app start, server back): fetch what waits for this PC.
    if (!was && this.available()) this.schedulePending();
    if (this._started) {
      this._timers.check = setTimeout(() => this.check().catch(() => {}), next);
      if (this._timers.check.unref) this._timers.check.unref();
    }
    return this.status();
  }

  async _applyAvailability() {
    if (!this.listener || !this._started) return;
    if (this.available()) {
      if (!this.listener.listening) {
        try { await this.listener.start(); } catch (err) { this.log.warn(`GateDrop listener: ${err.message}`); }
      }
      this._lanKey = this._lanSignature();
      await this.reportPresence().catch(() => {});
      if (this.firewall && !this._firewall && this.listener.listening) this._job(this.checkFirewall());
    } else if (this._state.state === 'unavailable' && this.listener.listening) {
      await this.listener.stop().catch(() => {});
    }
  }

  _setState(s) {
    const before = JSON.stringify([this._state.state, this._state.reason, this._state.version]);
    this._state = { state: s.state, reason: s.reason || null, version: s.version || null, checkedAt: s.checkedAt || null };
    if (JSON.stringify([this._state.state, this._state.reason, this._state.version]) !== before) this.emit('state', this.status());
  }

  _ensureScope() {
    const s = this.api.scope();
    if (s === this._scope) return;
    this._scope = s;
    this._targets = null;
    this._inbox.clear();
    this._lastPresence = null;
  }

  // ── Presence ─────────────────────────────────────────────

  _lanSignature() {
    try { return gd.lanAddresses(this.getInterfaces()).map((a) => `${a.ip}/${a.prefix}`).join(','); } catch { return ''; }
  }

  async _checkNetwork() {
    if (!this.available()) return;
    const key = this._lanSignature();
    if (key === this._lanKey) return;
    this._lanKey = key;
    this.log.info('GateDrop: network changed');
    if (this.listener) await this.listener.refresh().catch(() => {});
    this._targets = null;
    await this.reportPresence({ force: true }).catch(() => {});
    this.emit('state', this.status());
    this.schedulePending();
    // Another network can have another firewall profile (Public / Private).
    if (this.firewall && this.listener && this.listener.listening) this._job(this.checkFirewall());
  }

  /** PUT presence (skipped when nothing changed, unless force). */
  async reportPresence({ force = false } = {}) {
    if (!this.available()) return null;
    const l = this._listenerStatus();
    const lan = l.listening ? l.addresses.map((a) => ({ ip: a.ip, prefix: a.prefix })) : gd.lanAddresses(this.getInterfaces()).map((a) => ({ ip: a.ip, prefix: a.prefix }));
    // Listening but the Windows Firewall drops the connections: a device
    // would only run into the 2 s connect timeout — let the server deliver.
    const body = { lan, port: gd.PORT, listening: l.listening && !this._firewallBlocks() };
    const key = JSON.stringify(body);
    if (!force && key === this._lastPresence) return null;
    try {
      await this.api.presence(body);
      this._lastPresence = key;
      return body;
    } catch (err) {
      this.log.debug(`GateDrop presence failed: ${err.code || err.message}`);
      throw err;
    }
  }

  // ── Targets / lists ──────────────────────────────────────

  async targets({ refresh = false } = {}) {
    this._ensureScope();
    if (!refresh && this._targets && this.now() - this._targets.at < this.timing.targetsTtlMs) return { ok: true, ...this._copy(this._targets.data) };
    try {
      const data = await this.api.targets();
      this._targets = { at: this.now(), data };
      return { ok: true, ...this._copy(data) };
    } catch (err) {
      if (this._targets && err.transient) return { ok: true, ...this._copy(this._targets.data), stale: true };
      throw err;
    }
  }

  /** Inbox list kind received | sent | links → { ok, kind, items, stale? }. Received entries carry `local` (saved files). */
  async inbox({ kind = 'received', refresh = false } = {}) {
    this._ensureScope();
    const k = gd.INBOX_KINDS.includes(kind) ? kind : 'received';
    const hit = this._inbox.get(k);
    let items;
    let stale = false;
    if (!refresh && hit && this.now() - hit.at < this.timing.inboxTtlMs) items = hit.data;
    else {
      try {
        items = await this.api.inbox(k);
        this._inbox.set(k, { at: this.now(), data: items });
      } catch (err) {
        if (!hit || !err.transient) throw err;
        items = hit.data;
        stale = true;
      }
    }
    const out = this._copy(items);
    if (k === 'received') {
      const saved = this._savedList();
      for (const s of out) {
        const rec = saved.find((r) => r.sendId === s.id);
        s.local = rec ? rec.files.filter((f) => this._exists(f.path)).map(localFile) : [];
        // the automatic download failed (not saved here): why — the page says so and offers "Speichern"
        const why = this._receiveErrors.get(s.id);
        if (why && !s.local.length) s.receiveError = why;
      }
      // Direct transfers the server lists later (or never): show what we saved.
      const known = new Set(out.map((s) => s.id));
      for (const r of saved) {
        if (r.sendId && known.has(r.sendId)) continue;
        out.push({
          id: r.sendId || `local-${r.key}`, at: r.at, from: r.from, to: null, text: r.text, link: r.link, note: r.note || null,
          items: r.files.map((f, i) => ({ index: i, mediaId: null, name: f.name, mime: gd.guessMime(f.name), bytes: f.bytes })),
          deliveries: [], opened: false, expiresAt: null,
          local: r.files.filter((f) => this._exists(f.path)).map(localFile),
          localOnly: true, via: r.via,
        });
      }
      out.sort((a, b) => (b.at || 0) - (a.at || 0));
    }
    return { ok: true, kind: k, items: out, stale };
  }

  /**
   * Who may send to this PC (GET device, GateDrop 1.2.0) →
   * { ok, supported, receiveFrom: 'self' | 'everyone' | null }. supported false:
   * a plugin older than 1.2.0 (404) or a token GateDrop knows no app
   * installation of (409 no_device) — the setting is not offered then.
   */
  async deviceAccess() {
    this._ensureScope();
    if (!this.available()) return { ok: true, supported: false, receiveFrom: null };
    try {
      const d = await this.api.getDevice();
      this._setReceiveFrom(d.receiveFrom);
      return { ok: true, supported: true, receiveFrom: d.receiveFrom };
    } catch (err) {
      if (err && (err.status === 404 || (err.status === 409 && err.code === 'no_device'))) return { ok: true, supported: false, receiveFrom: null };
      throw err;
    }
  }

  /** PUT device { receiveFrom } → { ok, supported: true, receiveFrom } */
  async setDeviceAccess(mode) {
    if (!gd.RECEIVE_FROM.includes(mode)) throw new GateDropError('invalid mode', { code: 'invalid' });
    if (!this.available()) throw new GateDropError('GateDrop is not available', { code: 'unavailable' });
    this._ensureScope();
    const d = await this.api.putDevice(mode);
    this._setReceiveFrom(d.receiveFrom);
    this.log.info(`GateDrop: this PC takes sends from ${d.receiveFrom === 'everyone' ? 'everyone' : 'its owner only'}`);
    return { ok: true, supported: true, receiveFrom: d.receiveFrom };
  }

  _setReceiveFrom(mode) {
    const me = this._targets && this._targets.data && this._targets.data.me;
    if (me) me.receiveFrom = mode;
  }

  async sendDetails(id) {
    return { ok: true, send: await this.api.send(id) };
  }

  async endLink(token) {
    await this.api.endLink(token);
    this._inbox.delete('links');
    this.emit('changed', { kind: 'links' });
    return { ok: true };
  }

  _copy(v) { return JSON.parse(JSON.stringify(v)); }

  // ── Files to send ────────────────────────────────────────

  /**
   * Check local files (dialog, drag & drop, "Senden an") → { files: [{ id,
   * name, size, mime }], rejected: [{ name, reason }] }. The ids stand for
   * the paths in send(): the renderer never sends paths of its own choosing.
   */
  async prepareFiles(paths) {
    const files = [];
    const rejected = [];
    const list = Array.isArray(paths) ? paths : [];
    this._sweepPrepared();
    for (const p of list) {
      if (typeof p !== 'string' || !p || p.length > 4096 || p.includes('\u0000') || !(path.isAbsolute(p) || path.win32.isAbsolute(p))) {
        rejected.push({ name: typeof p === 'string' ? path.basename(p).slice(0, 120) : '', reason: 'invalid' });
        continue;
      }
      const name = gd.safeFileName(path.basename(p), 'datei');
      if (files.length >= gd.MAX_ITEMS) { rejected.push({ name, reason: 'too_many' }); continue; }
      let st;
      try { st = await fs.promises.stat(p); } catch { rejected.push({ name, reason: 'missing' }); continue; }
      if (st.isDirectory()) { rejected.push({ name, reason: 'directory' }); continue; }
      if (!st.isFile()) { rejected.push({ name, reason: 'invalid' }); continue; }
      if (st.size === 0) { rejected.push({ name, reason: 'empty' }); continue; }
      if (st.size > gd.MAX_FILE_BYTES) { rejected.push({ name, reason: 'too_large' }); continue; }
      const id = crypto.randomBytes(12).toString('base64url');
      const f = { path: p, name, size: st.size, mime: gd.guessMime(name), at: this.now() };
      this._prepared.set(id, f);
      files.push({ id, name, size: st.size, mime: f.mime });
    }
    return { ok: true, files, rejected };
  }

  _sweepPrepared() {
    const limit = this.now() - this.timing.preparedTtlMs;
    for (const [id, f] of this._prepared) if (f.at < limit) this._prepared.delete(id);
    while (this._prepared.size > 400) this._prepared.delete(this._prepared.keys().next().value);
  }

  /** Files from "Senden an", the command line or drag & drop → open the send dialog. */
  async compose(paths) {
    const r = await this.prepareFiles(paths);
    this._pendingCompose = { files: r.files, rejected: r.rejected, at: this.now() };
    this.emit('compose', { files: r.files, rejected: r.rejected });
    return r;
  }

  /** The files of the last compose not yet picked up by the window (it was still loading). */
  takeCompose() {
    const p = this._pendingCompose;
    this._pendingCompose = null;
    if (!p || this.now() - p.at > 10 * 60 * 1000) return { files: [], rejected: [] };
    return { files: p.files, rejected: p.rejected };
  }

  // ── Send ─────────────────────────────────────────────────

  /**
   * @param {object} o
   * @param {string[]} [o.files] - ids from prepareFiles()
   * @param {string} [o.text] [o.link] [o.note]
   * @param {object} o.to - { people, devices, nas, link: { expires, pin } }
   * @param {string} [o.job] - id of the 'progress' events of this send (the caller's
   *   own, so it can follow the upload before the answer arrives)
   * @returns {Promise<{ ok, id, job, deliveries, link, direct }>} after the send exists on
   *   the server; direct transfers and fallbacks continue in the background ('progress').
   *   The job ends with phase 'done' ({ via: 'direct' | 'server' }) or 'error' ({ code }).
   */
  send(o) { return accountJob(this.api, () => this._send(o)); }

  async _send({ files = [], text = null, link = null, note = null, to, job = null } = {}) {
    if (!this.available()) throw new GateDropError('GateDrop is not available', { code: 'unavailable' });
    const list = [];
    for (const id of Array.isArray(files) ? files : []) {
      const f = typeof id === 'string' ? this._prepared.get(id) : null;
      if (!f) throw new GateDropError('unknown file', { code: 'invalid' });
      list.push(f);
    }
    if (list.length > gd.MAX_ITEMS) throw new GateDropError('too many files', { code: 'too_many' });
    const body = { items: [] };
    if (text !== null && text !== undefined && text !== '') {
      if (typeof text !== 'string' || text.length > gd.MAX_TEXT) throw new GateDropError('text too long', { code: 'invalid' });
      body.text = text;
    }
    if (link !== null && link !== undefined && link !== '') {
      const l = gd.linkArg(link);
      if (!l) throw new GateDropError('invalid link', { code: 'invalid' });
      body.link = l;
    }
    if (note !== null && note !== undefined && note !== '') {
      if (typeof note !== 'string' || note.length > gd.MAX_NOTE) throw new GateDropError('note too long', { code: 'invalid' });
      body.note = note;
    }
    if (!list.length && !body.text && !body.link) throw new GateDropError('nothing to send', { code: 'empty' });
    body.to = gd.sendTargets(to);
    if (!body.to) throw new GateDropError('no target', { code: 'no_target' });
    if (body.to.link && !list.length) throw new GateDropError('a link needs files', { code: 'invalid' });
    // Drive takes files only (a text, a link or a note stay in GateDrop).
    if (body.to.drive && !list.length) throw new GateDropError('Drive needs files', { code: 'drive_needs_files' });

    // Fresh files: changed or gone since they were picked?
    for (const f of list) {
      let st;
      try { st = await fs.promises.stat(f.path); } catch { throw new GateDropError(`${f.name} is gone`, { code: 'missing' }); }
      if (!st.isFile() || st.size !== f.size) throw new GateDropError(`${f.name} changed`, { code: 'changed' });
    }

    const jobId = typeof job === 'string' && JOB_RE.test(job) ? job : crypto.randomBytes(8).toString('hex');
    const total = list.reduce((s, f) => s + f.size, 0);
    const end = (phase, extra) => this.emit('progress', { id: jobId, dir: 'out', phase, sent: phase === 'done' ? total : 0, total, ...extra });
    const upload = this._uploader(list, jobId, total);
    let result;
    let localOk = false;
    try {
      localOk = list.length > 0 && await this._allDirect(body.to);
      if (list.length) {
        if (localOk) body.items = list.map((f) => ({ name: f.name, bytes: f.size, mime: f.mime, local: true }));
        else body.items = (await upload.run()).map((it) => ({ mediaId: it.mediaId, name: it.name }));
      }
      try {
        result = await this._scanWait(() => this.api.createSend(body), jobId, total);
      } catch (err) {
        // 409 upload_required: a target needs the files on the server after all.
        if (!(localOk && err && err.code === 'upload_required')) throw err;
        body.items = (await upload.run()).map((it) => ({ mediaId: it.mediaId, name: it.name }));
        result = await this._scanWait(() => this.api.createSend(body), jobId, total);
      }
    } catch (err) {
      // 409 unavailable (GateDrop 1.2.0): another person's device was closed for others meanwhile.
      if (err && err.status === 409 && err.code === 'unavailable') {
        // GateDrop 1.3: Drive alone was picked and is gone (not installed, no seat, no licence).
        err.code = body.to.drive && !body.to.devices.length ? 'drive_unavailable' : 'target_unavailable';
        this._targets = null;
      }
      // GateDrop 1.4: 422 infected / 423 scan_blocked { name } — nothing was sent
      end('error', { code: (err && err.code) || 'failed', ...SC.refusalFields(err) });
      throw err;
    }
    this._inbox.delete('sent');
    this._inbox.delete('links');
    this.emit('progress', { id: jobId, dir: 'out', phase: 'sent', sent: total, total, sendId: result.id });

    const direct = list.length ? result.direct : [];
    if (direct.length) {
      this._job(Promise.allSettled(direct.map((d) => accountJob(this.api, () => this._sendDirect(d, list, result.id, upload, jobId, total, { local: localOk }))))
        .then((outcomes) => {
          this._inbox.delete('sent');
          this.emit('changed', { kind: 'sent' });
          // A fallback that could not get the files to the server: the send is incomplete.
          const bad = outcomes.find((o) => o.status === 'rejected');
          if (bad) end('error', { sendId: result.id, code: (bad.reason && bad.reason.code) || 'failed' });
          else end('done', { sendId: result.id, via: outcomes.every((o) => o.value && o.value.via === 'direct') ? 'direct' : 'server' });
        }));
    } else {
      end('done', { sendId: result.id, via: 'server' });
    }
    this.emit('changed', { kind: 'sent' });
    return { ok: true, id: result.id, job: jobId, deliveries: result.deliveries, link: result.link, direct: direct.map((d) => ({ deviceId: d.deviceId, mode: d.mode })) };
  }

  /**
   * Only devices in the same network that listen — own ones or others' open
   * for everyone (peopleDevices) — → items may go `local`.
   */
  async _allDirect(to) {
    if (!to.devices.length || to.people.length || to.nas.length || to.link || to.drive) return false;
    let targets;
    try { targets = await this.targets(); } catch { return false; }
    const all = [...(targets.devices || []), ...(targets.peopleDevices || [])];
    return to.devices.every((id) => {
      const d = all.find((x) => x.id === id);
      return !!(d && d.direct);
    });
  }

  /**
   * Uploads files by local index, each at most once (memoized):
   * run() → all, run([indexes]) → those → [{ index, mediaId, name }].
   */
  _uploader(list, jobId, total) {
    const done = new Map(); // index → Promise<{ index, mediaId, name }>
    let chain = Promise.resolve();
    let base = 0;
    const one = (index) => {
      if (done.has(index)) return done.get(index);
      const f = list[index];
      // One file after the other (progress, bandwidth); a failed one may be tried again.
      const p = chain.then(async () => {
        const start = base;
        let r;
        try {
          r = await this.api.upload(f, {
            onProgress: (sent) => this.emit('progress', { id: jobId, dir: 'out', phase: 'upload', sent: Math.min(total, start + sent), total, name: f.name }),
          });
        } catch (err) {
          // 422 infected (the host's virus scan): which file — „<Name> abgelehnt – Schadsoftware gefunden“
          if (err && SC.isScanCode(err.code) && !err.fileName) Object.defineProperty(err, 'fileName', { value: f.name, enumerable: false });
          throw err;
        }
        base += f.size;
        return { index, mediaId: r.mediaId, name: f.name };
      });
      chain = p.catch(() => {});
      done.set(index, p);
      p.catch(() => done.delete(index));
      return p;
    };
    return {
      started: () => done.size > 0,
      run: (indexes = null) => {
        const want = (Array.isArray(indexes) ? indexes : list.map((_, i) => i)).filter((i) => Number.isSafeInteger(i) && i >= 0 && i < list.length);
        return Promise.all([...new Set(want)].map(one));
      },
    };
  }

  /** POST transfers/<id>/result, tried 3 times (the answer decides the fallback) → answer or null. */
  async _report(transferId, body) {
    for (let i = 0; i < 3; i++) {
      try {
        return await this.api.transferResult(transferId, body);
      } catch (err) {
        this.log.warn(`GateDrop transfer result failed: ${err.code || err.message}`);
        if (err.transient === false || i === 2) return null;
        await new Promise((r) => { const tm = setTimeout(r, 2000 * (i + 1)); if (tm.unref) tm.unref(); });
      }
    }
    return null;
  }

  /**
   * While this PC waits for the other end of a direct transfer: GET transfers/<id>
   * every directPollMs (directPollSlowMs after directPollFastForMs). The other end
   * reported a failure, or the ticket expired (status failed / expired) → onEnd({ status, side, peer })
   * once. Errors of the poll are ignored (the wait has its own limits). → stop()
   */
  _watchTransfer(transferId, onEnd) {
    let stopped = false;
    let timer = null;
    const since = this.now();
    const schedule = () => {
      if (stopped) return;
      const fast = this.now() - since < this.timing.directPollFastForMs;
      timer = setTimeout(tick, fast ? this.timing.directPollMs : this.timing.directPollSlowMs);
      if (timer.unref) timer.unref();
    };
    const tick = async () => {
      timer = null;
      if (stopped) return;
      let st = null;
      try { st = await this.api.transferStatus(transferId); } catch (err) { this.log.debug(`GateDrop transfer status: ${err.code || err.message}`); }
      if (stopped) return;
      if (st && (st.status === 'failed' || st.status === 'expired')) {
        stopped = true;
        try { onEnd(st); } catch (err) { this.log.warn(`GateDrop: ${err.message}`); }
        return;
      }
      schedule();
    };
    schedule();
    return () => { stopped = true; clearTimeout(timer); };
  }

  /** "receiver_failed: pull_failed" — what the other end reported (GateDrop 1.2.1+), for the log. */
  static _why(code, st) {
    const peer = st && st.peer && st.peer.error ? st.peer.error : st && st.status === 'expired' ? 'expired' : null;
    return peer ? `${code}: ${peer}` : code;
  }

  async _sendDirect(d, list, sendId, upload, jobId, total, { local = true } = {}) {
    const progress = (sent) => this.emit('progress', { id: jobId, dir: 'out', phase: 'direct', sent, total, deviceId: d.deviceId });
    let ok = false;
    let bytes = 0;
    let error = null;
    let peer = null; // the receiver gave up (pull): GET transfers/<id>
    try {
      if (d.mode === 'push') {
        const r = await this.direct.pushTo({
          candidates: d.candidates, transferId: d.transferId, ticket: d.ticket, key: d.key,
          files: list.map((f) => ({ path: f.path, name: f.name, size: f.size })),
          onProgress: progress, resolveCandidate: this.resolveCandidate,
        });
        ok = true;
        bytes = r.bytes;
      } else {
        if (!this.listener || !this.listener.listening) throw Object.assign(new Error('not listening'), { code: 'not_listening' });
        const offer = this.listener.offerOutgoing({
          transferId: d.transferId, ticket: d.ticket, key: d.key,
          items: list.map((f) => ({ path: f.path, name: f.name, size: f.size })),
        });
        const startTimer = setTimeout(() => { if (!offer.started()) this.listener.cancelOutgoing(d.transferId, 'not_fetched'); }, this.timing.pullStartMs);
        // The device reports a failed fetch to the plugin right away: stop waiting then.
        const stopWatch = this._watchTransfer(d.transferId, (st) => {
          peer = st;
          this.listener.cancelOutgoing(d.transferId, 'receiver_failed');
        });
        try {
          const r = await offer.done;
          ok = true;
          bytes = r.bytes;
          progress(total);
        } finally {
          clearTimeout(startTimer);
          stopWatch();
        }
      }
    } catch (err) {
      error = err.code || err.message || 'failed';
      this.log.info(`GateDrop direct to ${d.deviceId || 'device'} failed (${GateDropService._why(error, peer)}) – server path`);
    }
    const answer = await this._report(d.transferId, ok ? { ok: true, bytes } : { ok: false, error });
    let indexes = null;
    if (ok) {
      // GateDrop 1.5/1.6: the receiving end decides — it may report that not everything arrived (also after our ok)
      const after = await this._afterDirectOk(d, answer, sendId,
        () => this.emit('progress', { id: jobId, dir: 'out', phase: 'sent', sent: total, total, sendId, deviceId: d.deviceId, handover: true }));
      if (!after.upload) return { ok: true, via: after.via };
      indexes = Array.isArray(after.missing) ? after.missing : list.map((_, i) => i);
      this.log.info(`GateDrop direct to ${d.deviceId || 'device'}: the receiver did not get everything – server path`);
    } else if (answer && answer.fallback === 'upload') {
      // fallback 'server': the files are on the server, the plugin delivers.
      // fallback 'upload': upload the `missing` local items, then POST sends/<id>/items.
      indexes = answer.missing && answer.missing.length ? answer.missing : list.map((_, i) => i);
    } else if (!answer && local) indexes = list.map((_, i) => i); // no answer: the files must get there anyway
    if (indexes && indexes.length && sendId) {
      this.emit('progress', { id: jobId, dir: 'out', phase: 'failed', sent: 0, total });
      const items = await upload.run(indexes);
      await this._scanWait(() => this.api.addItems(sendId, items.map((it) => ({ index: it.index, mediaId: it.mediaId }))), jobId, total);
    }
    return { ok: true, via: 'server' };
  }

  /**
   * After this PC's own ok of a direct transfer: only the receiving device's confirmation is the pick-up. GateDrop 1.5
   * marks the delivery 'delivered' (pickedAt null) on our ok, 1.6 leaves it 'direct' until the receiver confirms
   * ('delivered' / 'opened' with pickedAt); without a confirmation 20 s after our ok 1.6 takes the server way itself.
   * Its failure ('incomplete', no confirmation, …) waits for the files (pending + direct_failed — what
   * `fallback: 'upload'` means): they go up. Our own answer says so when the receiver was first; else GET sends/<id> is
   * asked at `timing.directVerifyMs` (~30 s) until it decided. Meanwhile the job shows phase 'sent' ("Wird übertragen …",
   * `onWait`). An older plugin (no pickedAt) is not waited for.
   * → { via: 'direct' | 'server', upload?: true, missing?: [indexes] }
   */
  async _afterDirectOk(d, answer, sendId, onWait = () => {}) {
    const missingOf = (send) => (send ? send.items.filter((it) => !it.mediaId && !SC.isBlocked(it.scan)).map((it) => it.index) : null);
    const own = answer && answer.delivery;
    if (own && own.status === 'pending' && own.error === 'direct_failed') {
      let send = null;
      try { send = await this.api.send(sendId); } catch { send = null; }
      return { via: 'server', upload: true, missing: missingOf(send) };
    }
    if (own && (own.pickedAt || own.status === 'opened')) return { via: 'direct' };
    if (!sendId || !d.deviceId) return { via: 'direct' };
    const waits = Array.isArray(this.timing.directVerifyMs) ? this.timing.directVerifyMs : [];
    let waiting = false;
    for (const ms of waits) {
      if (ms > 0) await this._sleep(ms);
      let send = null;
      try { send = await this.api.send(sendId); } catch (err) { this.log.debug(`GateDrop send ${sendId}: ${err.code || err.message}`); continue; }
      const verdict = GateDropService._pickup(send, d.deviceId);
      if (verdict === 'upload') return { via: 'server', upload: true, missing: missingOf(send) };
      if (verdict === 'server') return { via: 'server' }; // the files were on the server: it delivered
      if (verdict === 'direct') return { via: 'direct' };
      if (!waiting) { waiting = true; onWait(); }
    }
    this.log.info(`GateDrop direct to ${d.deviceId}: no confirmation of the receiver – done as sent`);
    return { via: 'direct' };
  }

  /**
   * Where the delivery of `send` (GET sends/<id>) to the device `deviceId` stands after this PC's ok:
   * 'upload' (pending + direct_failed: the files still on this PC must go up), 'server' (delivered via the server),
   * 'wait' (not confirmed yet: 'direct' since 1.6, 'delivered' via direct without pickedAt in 1.5) or 'direct' (done:
   * confirmed, opened, nothing more to do — failed / expired / removed — or an older plugin without pickedAt).
   */
  static _pickup(send, deviceId) {
    const dl = send && !send.removed ? send.deliveries.find((x) => x.kind === 'device' && x.target === deviceId) : null;
    if (!dl) return 'direct';
    if (dl.status === 'pending' && dl.error === 'direct_failed') return 'upload';
    if (dl.status === 'delivered' && dl.via === 'server') return 'server';
    if (!('pickedAt' in dl) || dl.pickedAt || dl.status === 'opened') return 'direct';
    if (dl.status === 'direct' || dl.status === 'delivered') return 'wait';
    return 'direct';
  }

  _sleep(ms) {
    return new Promise((r) => { const tm = setTimeout(r, ms); if (tm.unref) tm.unref(); });
  }

  /**
   * GateDrop 1.4: POST sends (or sends/<id>/items) refused with 423 scan_pending — the host still checks a file —
   * is sent again after its Retry-After (~5 s), for at most `timing.scanWaitMs` (the portal: every 5 s, 10 min);
   * meanwhile the job shows phase 'scanning'. Other refusals (422 infected, 423 scan_blocked) are thrown.
   */
  _scanWait(fn, jobId, total) {
    const wait = Math.max(0, this.timing.scanWaitMs || 0);
    return SC.retryWhilePending(fn, {
      sleep: (ms) => this._sleep(ms),
      tries: Math.max(1, Math.ceil(wait / 1000) + 1),
      maxWaitMs: wait,
      onWait: () => this.emit('progress', { id: jobId, dir: 'out', phase: 'scanning', sent: 0, total }),
    });
  }

  // ── Receive ──────────────────────────────────────────────

  /** NotificationCenter push handler → 'consumed' | 'quiet' | false */
  _onPush(n) {
    if (!gd.isGateDropPush(n)) return false;
    const p = gd.parsePushData(n.data);
    // "Link geladen" / "Link gesperrt" (topic link): a normal notification.
    if (!p || p.kind === 'link') return false;
    // Data pushes (`kind: "data"`, core 1.193) are only dispatched; a visible
    // "… hat dir … geschickt" stays in the inbox without the center's toast.
    const hidden = n.kind === 'data';
    // `silent` without kind data: quiet hours → no toast of ours either.
    p.quiet = !hidden && n.silent === true;
    if (p.kind === 'direct') {
      const key = `t:${p.transferId}`;
      if (this._seen.has(key)) return 'consumed';
      this._remember(key);
      this._job(this.receiveDirect(p));
      return 'consumed';
    }
    // A send: saved once, whether this push or GET pending gets there first.
    if (!this._isHandled(p.sendId) && !this._inflight.has(p.sendId)) this._job(this._receiveOnce(p));
    return hidden ? 'consumed' : 'quiet';
  }

  _remember(key) {
    this._seen.add(key);
    while (this._seen.size > MAX_SEEN) this._seen.delete(this._seen.values().next().value);
  }

  /** The sender reached the listener before the silent push: ask the plugin. */
  async _resolveIncoming(transferId) {
    const p = await this.api.transfer(transferId);
    if (!p || p.kind !== 'direct' || p.mode !== 'push' || p.transferId !== transferId) return;
    if (this._seen.has(`t:${transferId}`)) return;
    this._remember(`t:${transferId}`);
    this._job(this.receiveDirect(p));
  }

  /** A direct transfer to this PC (push: wait for the sender; pull: fetch it). */
  receiveDirect(p) { return accountJob(this.api, () => this._receiveDirect(p)); }

  async _receiveDirect(p) {
    if (!p.items.length && p.itemCount) {
      // The push left the item list out (too long): GET transfers/<id>.
      try {
        const full = await this.api.transfer(p.transferId);
        if (full && full.items.length) p = { ...p, items: full.items, sendId: p.sendId || full.sendId, from: p.from || full.from };
      } catch (err) {
        this.log.warn(`GateDrop transfer ${p.transferId} could not be read: ${err.code || err.message}`);
      }
    }
    const jobId = p.transferId;
    const total = p.items.reduce((s, it) => s + (it.bytes || 0), 0);
    const progress = (sent) => this.emit('progress', { id: jobId, dir: 'in', phase: 'direct', sent, total });
    let saved = [];
    let error = null;
    let peer = null; // the sender gave up (push): GET transfers/<id>
    const run = this._directRun(p);
    this._direct.add(run);
    if (accountChanged(this.api)) run.end(); // while it was asked
    try {
      if (p.mode === 'push') {
        if (!this.listener || !this.listener.listening) throw Object.assign(new Error('not listening'), { code: 'not_listening' });
        const onItem = (e) => { if (e.transferId === p.transferId) progress(e.bytes); };
        this.listener.on('incoming-item', onItem);
        const waiting = this.listener.expectIncoming({
          transferId: p.transferId, ticket: p.ticket, key: p.key, items: p.items, count: p.itemCount || null, expiresAt: p.expiresAt,
          sink: run.sink,
        });
        // The sender reports a failed push to the plugin right away: stop waiting then (not 10 minutes).
        const stopWatch = this._watchTransfer(p.transferId, (st) => {
          peer = st;
          this.listener.cancelIncoming(p.transferId, 'sender_failed');
        });
        try {
          saved = await waiting;
        } finally {
          stopWatch();
          this.listener.removeListener('incoming-item', onItem);
        }
      } else {
        if (!p.items.length) throw Object.assign(new Error('no items'), { code: 'no_items' });
        const r = await this.direct.pullFrom({
          candidates: p.candidates, transferId: p.transferId, ticket: p.ticket, key: p.key, items: p.items,
          sink: run.sink, onProgress: progress, resolveCandidate: this.resolveCandidate,
        });
        saved = r.items;
      }
      // GateDrop 1.5: ok only with every file — a part (an unknown count, a missing item) is no success
      const missing = await this._missingOf(p, saved);
      if (missing) throw Object.assign(new Error(`incomplete (${missing})`), { code: 'incomplete', saved });
    } catch (err) {
      error = err.code || err.message || 'failed';
      // Files that did arrive before it broke off: the server path brings all again.
      for (const f of err.saved || err.received || []) { try { await fs.promises.unlink(f.path); } catch { /* gone */ } }
      saved = [];
    } finally {
      this._direct.delete(run);
    }
    if (run.ended || accountChanged(this.api)) {
      // another access: nothing of it stays, and nothing is shown to whoever is there now
      for (const f of saved) { try { await fs.promises.unlink(f.path); } catch { /* gone */ } }
      this.emit('progress', { id: jobId, dir: 'in', phase: 'failed', sent: 0, total });
      return { ok: false, error: 'server_changed' };
    }
    // ok always with `bytes`: the plaintext size of every file (the plugin compares it with the send's files)
    const bytes = saved.reduce((s, f) => s + f.bytes, 0);
    try {
      await this.api.transferResult(p.transferId, error ? { ok: false, error } : { ok: true, bytes });
    } catch (err) {
      this.log.warn(`GateDrop transfer result failed: ${err.code || err.message}`);
    }
    if (error) {
      this.log.info(`GateDrop direct receive failed (${GateDropService._why(error, peer)}) – the server path follows`);
      this.emit('progress', { id: jobId, dir: 'in', phase: 'failed', sent: 0, total });
      return { ok: false, error };
    }
    // it is here: also when another access was set up while that was reported
    const rec = this._record({ key: p.transferId, sendId: p.sendId, transferId: p.transferId, from: p.from, files: saved, via: 'direct' });
    if (accountChanged(this.api)) return { ok: true, record: rec };
    if (p.sendId) this._markHandled(p.sendId);
    this.emit('progress', { id: jobId, dir: 'in', phase: 'done', sent: total, total });
    this._toastReceived(rec, { quiet: p.quiet === true });
    return { ok: true, record: rec };
  }

  /**
   * Did a direct transfer to this PC bring every file? → null (all there) or why not: 'unknown' (the count is not
   * known — the push left the items out and GET transfers/<id> did not say), 'missing' (an item is not there) or
   * 'size' (an item has fewer bytes than announced).
   */
  async _missingOf(p, saved) {
    let items = p.items;
    if (!items.length) {
      try {
        const full = await this.api.transfer(p.transferId);
        if (full && full.items.length) items = full.items;
      } catch (err) {
        this.log.debug(`GateDrop transfer ${p.transferId}: ${err.code || err.message}`);
      }
    }
    if (!items.length) return p.itemCount && saved.length >= p.itemCount ? null : 'unknown';
    const got = new Map(saved.map((f) => [f.index, f]));
    for (const it of items) {
      const f = got.get(it.index);
      if (!f) return 'missing';
      if (Number.isSafeInteger(it.bytes) && f.bytes !== it.bytes) return 'size';
    }
    return null;
  }

  /**
   * A send to fetch from the server: GET sends/<id> (unless the push has it), download every item.
   * @param {object} p - { sendId, send?, from?, quiet? } (parsePushData kind 'send', or a send of GET pending)
   * @param {object} [o]
   * @param {boolean} [o.failToast=true] - toast "… konnte nicht geladen werden" on failure
   * @param {boolean} [o.resume=false] - keep the items an earlier attempt saved (only the missing ones
   *   are downloaded; nothing new and nothing failed → { ok: true, skipped: 'saved' } without a toast)
   * @returns {Promise<{ ok, record?, failed?, error?, skipped?, blocked? }>} ok with failed > 0: some items are missing.
   *   GateDrop 1.4: files the virus scan blocks are not loaded (record.blocked); only blocked files → { ok: true,
   *   skipped: 'blocked', blocked } (still being checked: { ok: false, error: 'scan_pending' }, looked at again later)
   */
  receiveSend(p, o) { return accountJob(this.api, () => this._receiveSend(p, o)); }

  async _receiveSend(p, { failToast = true, resume = false } = {}) {
    let send = p.send && (p.send.items.length || p.send.text || p.send.link) ? p.send : null;
    try {
      if (!send) send = await this.api.send(p.sendId);
      if (!send) throw new GateDropError('send not found', { code: 'not_found' });
    } catch (err) {
      this.log.warn(`GateDrop send ${p.sendId} could not be loaded: ${err.code || err.message}`);
      if (failToast) this._toastFailed(p.from, { quiet: p.quiet === true });
      return { ok: false, error: err.code || 'failed' };
    }
    const from = send.from || p.from;
    const prior = resume ? this._savedList().find((r) => r.sendId === send.id) || null : null;
    const have = prior ? prior.files.filter((f) => Number.isSafeInteger(f.index) && this._exists(f.path)) : [];
    const haveIdx = new Set(have.map((f) => f.index));
    const files = [];
    const total = send.items.reduce((s, it) => s + (it.bytes || 0), 0);
    let base = 0;
    let failed = 0;
    // GateDrop 1.4: files the host's virus scan blocks are not loaded; one still being checked is looked at again
    const blocked = send.items.filter((it) => SC.isBlocked(it.scan)).map((it) => ({ index: it.index, name: it.name, scan: it.scan }));
    for (const it of send.items) {
      if (accountChanged(this.api)) break;
      if (!it.mediaId || !it.available) continue; // local on the sender's device / removed / blocked
      if (haveIdx.has(it.index)) continue; // saved by an earlier attempt
      let target = null;
      try {
        target = await this._sink({ index: it.index, name: it.name, bytes: it.bytes });
        const r = await this.api.download(it.mediaId, target.stream, {
          onProgress: (got) => this.emit('progress', { id: send.id, dir: 'in', phase: 'download', sent: base + got, total, name: it.name }),
        });
        files.push({ index: it.index, name: it.name, path: await target.commit(), bytes: r.bytes });
        base += r.bytes;
      } catch (err) {
        failed++;
        if (target) { try { await target.abort(); } catch { /* best effort */ } }
        this.log.warn(`GateDrop item ${it.name} could not be loaded: ${err.code || err.message}`);
      }
    }
    if (accountChanged(this.api)) {
      // ended by another access: what is complete stays and is known, nothing is shown to whoever is there now
      if (files.length) this._record({ key: send.id, sendId: send.id, from, files: [...have, ...files].sort((a, b) => a.index - b.index), via: 'server', blocked });
      return { ok: false, error: 'server_changed' };
    }
    // after the files of this run: the next look must not load them a second time
    this._scanRecheck(p, send, blocked);
    // GateDrop 1.4: a file the host still checks (pending) is loaded once it is clean
    const checking = blocked.some((b) => b.scan && b.scan.state === 'pending');
    if (!files.length && !have.length && !send.text && !send.link && blocked.length && !failed) {
      // only blocked files: nothing to save (the inbox shows them as blocked); done with it unless one is still checked
      return checking ? { ok: false, error: 'scan_pending', blocked } : { ok: true, failed: 0, skipped: 'blocked', blocked };
    }
    if (!files.length && !have.length && !send.text && !send.link && (failed || send.items.length)) {
      if (failToast) this._toastFailed(from, { quiet: p.quiet === true });
      return { ok: false, error: 'download_failed' };
    }
    // Saved before (all of it, or the text / link): nothing new to show.
    if (prior && !files.length) return failed ? { ok: false, error: 'download_failed', failed } : { ok: true, record: prior, failed: 0, skipped: 'saved', ...(checking ? { checking: true } : {}) };
    const all = [...have, ...files].sort((a, b) => a.index - b.index);
    const rec = this._record({ key: send.id, sendId: send.id, from, files: all, text: send.text, link: send.link, note: send.note, via: 'server', blocked });
    this._inbox.delete('received');
    this.emit('progress', { id: send.id, dir: 'in', phase: 'done', sent: total, total });
    // A second attempt names only what it added.
    const fresh = new Set(files.map((f) => f.path));
    this._toastReceived(have.length ? { ...rec, files: rec.files.filter((f) => fresh.has(f.path)), text: null, link: null, note: null } : rec, { quiet: p.quiet === true });
    // a file still being checked comes later: the send is not done yet (not handled, not acknowledged)
    return { ok: true, record: rec, failed, ...(checking ? { checking: true } : {}) };
  }

  // ── Handled sends / GET pending ──────────────────────────

  _handledSet() {
    if (!this._handled) {
      let ids = [];
      try {
        const raw = this.store && this.store.get(this.handledKey);
        ids = raw && Array.isArray(raw.ids) ? raw.ids.filter((x) => typeof x === 'string' && x.length <= 128) : [];
      } catch { ids = []; }
      this._handled = new Set(ids.slice(-MAX_HANDLED));
    }
    return this._handled;
  }

  _isHandled(id) {
    return typeof id === 'string' && this._handledSet().has(id);
  }

  /** Remember a send as saved (oldest dropped beyond 500), persisted in the store. */
  _markHandled(id) {
    if (typeof id !== 'string' || !id) return;
    const set = this._handledSet();
    set.delete(id);
    set.add(id);
    while (set.size > MAX_HANDLED) set.delete(set.values().next().value);
    if (this.store) {
      try { this.store.set(this.handledKey, { v: 1, ids: [...set] }); } catch (err) { this.log.warn(`GateDrop handled list could not be saved: ${err.message}`); }
    }
  }

  /**
   * One download per send, whichever path asks first (push or GET pending):
   * handled → { ok, skipped: 'handled' }; running → that same promise.
   * Handled once every item is saved; a failure toast only the first time.
   * Handled → acknowledged right away with POST sends/<id>/opened (GateDrop 1.5: the pick-up — the sender sees
   * "empfangen" at once, not only after the next GET pending in up to 5 minutes); a failed receipt is tried
   * again by the next poll.
   */
  _receiveOnce(p, { failToast: toast = true } = {}) {
    const id = p.sendId;
    if (this._isHandled(id)) return Promise.resolve({ ok: true, skipped: 'handled' });
    const running = this._inflight.get(id);
    if (running) return running;
    const failToast = toast && !this._failToasted.has(id);
    const run = accountJob(this.api, () => this.receiveSend(p, { failToast, resume: true })
      .catch((err) => ({ ok: false, error: (err && err.code) || 'failed' }))
      .then(async (r) => {
        this._noteReceive(id, r);
        if (r.ok && !r.failed && !r.checking) {
          this._markHandled(id);
          this._failToasted.delete(id);
          await this._ack(id);
        } else {
          this._failToasted.add(id);
          while (this._failToasted.size > MAX_HANDLED) this._failToasted.delete(this._failToasted.values().next().value);
        }
        return r;
      }))
      .finally(() => this._inflight.delete(id));
    this._inflight.set(id, run);
    return run;
  }

  /** Remembers why the download of send `id` failed (inbox() → receiveError), forgets it once it worked. */
  _noteReceive(id, r) {
    if (typeof id !== 'string' || !id) return;
    if (r && r.ok && !r.failed) { this._receiveErrors.delete(id); return; }
    const why = r && r.failed ? 'download_failed' : (r && typeof r.error === 'string' && r.error) || 'failed';
    this._receiveErrors.set(id, why.slice(0, 40));
    while (this._receiveErrors.size > MAX_HANDLED) this._receiveErrors.delete(this._receiveErrors.keys().next().value);
    if (this._receiveErrors.get(id) !== 'scan_pending') this.emit('changed', { kind: 'received' });
  }

  /** Poll GET pending soon (triggers close together → one poll). */
  schedulePending(delayMs = this.timing.pendingDebounceMs) {
    if (!this._started) return;
    clearTimeout(this._timers.pending);
    this._timers.pending = setTimeout(() => {
      this._timers.pending = null;
      this._job(this.pollPending());
    }, Math.max(0, delayMs));
    if (this._timers.pending.unref) this._timers.pending.unref();
  }

  /**
   * GET pending → save each send waiting for this PC (as a `{ send }` push),
   * then POST sends/<id>/opened. Never two at once: a call while one runs
   * makes it go round once more.
   * @returns {Promise<{ ok, supported?, received?, failed?, error? }>}
   */
  pollPending() {
    if (this._polling) {
      this._pollAgain = true;
      return this._polling;
    }
    this._polling = (async () => {
      let r;
      do {
        this._pollAgain = false;
        r = await this._pollOnce();
      } while (this._pollAgain && this._started && this.available());
      return r;
    })().finally(() => { this._polling = null; });
    return this._polling;
  }

  async _pollOnce() {
    if (!this.available()) return { ok: false, error: 'unavailable' };
    this._ensureScope();
    // An older plugin (no GET pending) stays skipped until its version changes.
    if (this._pendingOff !== undefined && this._pendingOff === this._state.version) return { ok: true, supported: false };
    let list;
    try {
      list = await this.api.pending();
    } catch (err) {
      this.log.debug(`GateDrop pending failed: ${err.code || err.message}`);
      return { ok: false, error: (err && err.code) || 'failed' };
    }
    if (list === null) {
      this._pendingOff = this._state.version;
      this.log.info('GateDrop: the plugin has no pending list (older than 1.1.0)');
      return { ok: true, supported: false };
    }
    this._pendingOff = undefined;
    let received = 0;
    let failed = 0;
    // Own devices are named in the toast ("Pixel hat dir …") and this
    // device's delivery is found by me.deviceId: needs `me`. The entries are
    // own sends (role "sent") when they come from one's own devices — the
    // role says nothing here, the delivery to this device does.
    if (list.some((s) => !this._isHandled(s.id)) && !this._targets) await this.targets().catch(() => {});
    const me = this._targets && this._targets.data && this._targets.data.me;
    const myId = me && me.deviceId;
    for (const send of list) {
      const mine = myId ? send.deliveries.find((d) => d.kind === 'device' && d.target === myId) : null;
      if (mine && mine.status === 'opened') { this._markHandled(send.id); continue; } // taken care of here before
      const r = await this._receiveOnce({ kind: 'send', sendId: send.id, send, from: send.from });
      if (r.ok && !r.failed) {
        if (!r.skipped) received++;
        // a file still being checked: stays in the pending list until it came too
        if (!r.checking) await this._ack(send.id);
      } else {
        failed++;
      }
    }
    if (received || failed) this.log.info(`GateDrop pending: ${received} saved, ${failed} failed of ${list.length}`);
    return { ok: true, supported: true, received, failed };
  }

  /** POST sends/<id>/opened: the receipt, the plugin drops the send from `pending`. */
  async _ack(id) {
    if (this._acked.has(id)) return;
    try {
      await this.api.opened(id);
      this._acked.add(id);
      while (this._acked.size > MAX_HANDLED) this._acked.delete(this._acked.values().next().value);
    } catch (err) {
      this.log.debug(`GateDrop opened ${id} failed: ${err.code || err.message}`);
    }
  }

  /**
   * Save a received send again (button on the page, e.g. after it was
   * deleted or the automatic download failed).
   */
  async saveSend(sendId) {
    const send = await this.api.send(sendId);
    if (!send) throw new GateDropError('send not found', { code: 'not_found' });
    const r = await this.receiveSend({ kind: 'send', sendId: send.id, send, from: send.from });
    this._noteReceive(send.id, r);
    if (r.ok && !r.failed && !r.checking) this._markHandled(send.id);
    return r;
  }

  /**
   * Target of one received file: Downloads\GateControl\<unique name>, written
   * as <name>.gdpart first (marked „from the internet“) and renamed when complete.
   */
  async _sink({ name }) {
    const dir = await this._receiveDir();
    await fs.promises.mkdir(dir, { recursive: true });
    const base = gd.safeFileName(name, 'datei');
    const tmp = path.join(dir, `${base}.${crypto.randomBytes(4).toString('hex')}.gdpart`);
    if (path.dirname(tmp) !== dir) throw new GateDropError('bad name', { code: 'invalid' });
    let finalPath = null;
    for (let n = 1; n < 1000 && !finalPath; n++) {
      const candidate = path.join(dir, gd.numberedName(base, n));
      if (path.dirname(candidate) !== dir) throw new GateDropError('bad name', { code: 'invalid' });
      try {
        const fh = await fs.promises.open(candidate, 'wx');
        await fh.close();
        finalPath = candidate;
      } catch (err) {
        if (err.code !== 'EEXIST') throw err;
      }
    }
    if (!finalPath) throw new GateDropError('no free name', { code: 'exists' });
    const part = { tmp, to: finalPath };
    this._parts((list) => [...list, part]);
    const done = () => this._parts((list) => list.filter((x) => x.tmp !== tmp));
    let stream;
    try {
      stream = await markedStream(tmp, 'wx');
    } catch (err) {
      await fs.promises.unlink(tmp).catch(() => {});
      await fs.promises.unlink(finalPath).catch(() => {});
      done();
      throw err;
    }
    const cleanup = async () => {
      stream.destroy();
      await fs.promises.unlink(tmp).catch(() => {});
      await fs.promises.unlink(finalPath).catch(() => {});
      done();
    };
    return {
      path: finalPath,
      stream,
      commit: async () => {
        if (!stream.closed && !stream.writableFinished) await new Promise((r) => stream.once('close', r));
        await fs.promises.rename(tmp, finalPath);
        done();
        this._marked.add(finalPath);
        return finalPath;
      },
      abort: cleanup,
    };
  }

  /** The files being received: [{ tmp, to }], kept for the next start should the app end before they are complete. */
  _parts(change = null) {
    if (!this.store) return [];
    let list = [];
    try {
      const raw = this.store.get(PARTS_KEY);
      list = raw && Array.isArray(raw.items) ? raw.items.filter((x) => x && typeof x.tmp === 'string' && typeof x.to === 'string') : [];
    } catch { /* none */ }
    if (!change) return list;
    try { this.store.set(PARTS_KEY, { v: 1, items: change(list).slice(-MAX_PARTS) }); } catch (err) { this.log.warn(`GateDrop: files on their way could not be noted: ${err.message}`); }
    return list;
  }

  /**
   * After a start: what a run before has left half. Only the noted pairs, never by a pattern (other files lie in that folder),
   * the file under its real name only while it is empty and its part is still beside it.
   */
  async _clearParts() {
    const list = this._parts();
    if (!list.length) return;
    for (const { tmp, to } of list) {
      if (!PART_RE.test(tmp) || !path.isAbsolute(tmp) || path.dirname(tmp) !== path.dirname(to)) continue;
      try {
        if (!(await fs.promises.lstat(tmp)).isFile()) continue;
        const st = await fs.promises.lstat(to).catch(() => null);
        if (st && st.isFile() && st.size === 0) await fs.promises.unlink(to);
        await fs.promises.unlink(tmp);
      } catch { /* gone */ }
    }
    const old = new Set(list.map((x) => x.tmp));
    this._parts((now) => now.filter((x) => !old.has(x.tmp)));
  }

  // ── Saved files ──────────────────────────────────────────

  _savedList() {
    try {
      const raw = this.store && this.store.get(this.storeKey);
      return raw && Array.isArray(raw.items) ? raw.items.filter((r) => r && Array.isArray(r.files)) : [];
    } catch {
      return [];
    }
  }

  _record({ key, sendId = null, transferId = null, from = null, files = [], text = null, link = null, note = null, via, blocked = [] }) {
    const rec = {
      key: String(key), sendId, transferId, at: this.now(),
      from: from ? { id: from.id || null, name: from.name || null, deviceId: from.deviceId || null, deviceName: from.deviceName || null, own: typeof from.own === 'boolean' ? from.own : null } : null,
      files: files.map((f) => ({ ...(Number.isSafeInteger(f.index) ? { index: f.index } : {}), name: f.name, path: f.path, bytes: f.bytes, ...(f.marked === true || this._marked.has(f.path) ? { marked: true } : {}) })),
      text: text || null, link: link || null, note: note || null, via,
    };
    // GateDrop 1.4: files of the send the virus scan blocks (not saved) — [{ index, name, scan }]
    const saved = new Set(rec.files.map((f) => f.index));
    const bl = (Array.isArray(blocked) ? blocked : []).filter((b) => !saved.has(b.index)).slice(0, gd.MAX_ITEMS)
      .map((b) => ({ index: b.index, name: b.name, scan: b.scan }));
    if (bl.length) rec.blocked = bl;
    const list = this._savedList().filter((r) => r.key !== rec.key && !(rec.sendId && r.sendId === rec.sendId));
    list.unshift(rec);
    if (this.store) {
      try { this.store.set(this.storeKey, { v: 1, items: list.slice(0, MAX_SAVED) }); } catch (err) { this.log.warn(`GateDrop list could not be saved: ${err.message}`); }
    }
    this.emit('received', this._copy(rec));
    this.emit('changed', { kind: 'received' });
    return rec;
  }

  _exists(p) {
    try { return fs.statSync(p).isFile(); } catch { return false; }
  }

  /** Only files GateDrop saved itself may be shown / opened from the page. */
  isSavedPath(p) {
    if (typeof p !== 'string') return false;
    return this._savedList().some((r) => r.files.some((f) => f.path === p));
  }

  // ── Folder for received files ────────────────────────────

  /** The folder chosen on the page (store `gatedropFolder`), or null. */
  _customFolder() {
    let v = null;
    try { v = this.store ? this.store.get(this.folderKey) : null; } catch { v = null; }
    return typeof v === 'string' && v && path.isAbsolute(v) ? v : null;
  }

  /** Where received files go: the folder chosen on the page, else Downloads\GateControl. */
  folder() {
    return this._customFolder() || this.downloadsDir();
  }

  /**
   * The folder to write into now: the chosen one while it is there (a USB
   * drive, a share …); when it is gone, Downloads\GateControl (said in the log).
   */
  async _receiveDir() {
    const custom = this._customFolder();
    if (!custom) return this.downloadsDir();
    const ok = await fs.promises.stat(custom).then((st) => st.isDirectory(), () => false);
    if (ok) return custom;
    const fallback = this.downloadsDir();
    this.log.warn(`GateDrop: chosen folder "${custom}" is not there – "${fallback}" instead`);
    return fallback;
  }

  /** → { ok, folder, custom, defaultFolder } */
  folderInfo() {
    return { ok: true, folder: this.folder(), custom: !!this._customFolder(), defaultFolder: this.downloadsDir() };
  }

  /**
   * "Speicherort für empfangene Dateien": an existing folder this process can
   * write into (checked with a file it makes and deletes) → folderInfo().
   */
  async setFolder(dir) {
    if (typeof dir !== 'string' || !dir || dir.length > 4096 || !path.isAbsolute(dir) || dir.includes('\0')) throw new GateDropError('invalid folder', { code: 'invalid' });
    const target = path.resolve(dir);
    const st = await fs.promises.stat(target).catch(() => null);
    if (!st || !st.isDirectory()) throw new GateDropError('folder not found', { code: 'folder_missing' });
    const probe = path.join(target, `.gatecontrol-${crypto.randomBytes(4).toString('hex')}.tmp`);
    try {
      const fh = await fs.promises.open(probe, 'wx');
      await fh.close();
      await fs.promises.unlink(probe);
    } catch (err) {
      await fs.promises.unlink(probe).catch(() => {});
      throw new GateDropError(`folder not writable (${err.code || err.message})`, { code: 'folder_readonly' });
    }
    if (!this.store) throw new GateDropError('no store', { code: 'unsupported' });
    this.store.set(this.folderKey, target);
    this.log.info(`GateDrop: received files go to "${target}"`);
    this.emit('state', this.status());
    return this.folderInfo();
  }

  /** "Zurücksetzen": back to Downloads\GateControl → folderInfo(). */
  resetFolder() {
    if (this.store) {
      try {
        if (typeof this.store.delete === 'function') this.store.delete(this.folderKey);
        else this.store.set(this.folderKey, null);
      } catch (err) { this.log.warn(`GateDrop folder could not be reset: ${err.message}`); }
    }
    this.emit('state', this.status());
    return this.folderInfo();
  }

  async openFolder() {
    const dir = await this._receiveDir();
    await fs.promises.mkdir(dir, { recursive: true }).catch(() => {});
    if (this.shell && typeof this.shell.openPath === 'function') {
      const r = await openFolder(this.shell, dir);
      if (!r.ok) throw new GateDropError(r.error, { code: r.code });
    }
    return { ok: true };
  }

  showItem(p) {
    if (!this.isSavedPath(p)) throw new GateDropError('unknown file', { code: 'invalid' });
    if (this.shell && typeof this.shell.showItemInFolder === 'function') this.shell.showItemInFolder(p);
    return { ok: true };
  }

  /** Opens a saved file in its program → { ok } | { ok: false, code: 'unsafe' } (such types: showItem() only). */
  async openItem(p) {
    if (!this.isSavedPath(p)) throw new GateDropError('unknown file', { code: 'invalid' });
    if (unsafeToOpen(path.basename(p))) return { ok: false, code: 'unsafe', error: 'file type is not opened directly' };
    // saved by an older version of the app: without the mark. A newer one's is left alone, the person may have removed it
    if (!this._savedList().some((r) => r.files.some((f) => f.path === p && f.marked === true))) await markInternet(p);
    if (this.shell && typeof this.shell.openPath === 'function') {
      const r = await openForeign(this.shell, p);
      if (r.code === 'open_failed') throw new GateDropError(r.error, { code: r.code });
      return r;
    }
    return { ok: true };
  }

  async copyText(text) {
    if (typeof text !== 'string' || !text || text.length > gd.MAX_TEXT + 2048) throw new GateDropError('invalid text', { code: 'invalid' });
    if (this.clipboard && typeof this.clipboard.writeText === 'function') await this.clipboard.writeText(text); // Electron ≥ 44: a Promise
    return { ok: true };
  }

  async openLink(url) {
    if (!isSafeExternalUrl(url)) throw new GateDropError('invalid link', { code: 'invalid' });
    if (this.shell && typeof this.shell.openExternal === 'function') await this.shell.openExternal(url);
    return { ok: true };
  }

  // ── Toasts ───────────────────────────────────────────────

  _NotificationClass() {
    if (this._Notification) return this._Notification;
    if (this.notificationCenter && typeof this.notificationCenter.notificationClass === 'function') return this.notificationCenter.notificationClass();
    try { return require('electron').Notification; } catch { return null; }
  }

  _nonce(action) {
    const nonce = crypto.randomBytes(12).toString('base64url');
    this._nonces.set(nonce, action);
    while (this._nonces.size > MAX_NONCES) this._nonces.delete(this._nonces.keys().next().value);
    return nonce;
  }

  /** Toast button (NotificationCenter.handleProtocolUrl → here). */
  _onProtocol(nonce) {
    const a = this._nonces.get(nonce);
    if (!a) return false;
    this._nonces.delete(nonce);
    const run = async () => {
      if (a.type === 'folder') await this.openFolder();
      else if (a.type === 'show') this.showItem(a.path);
      else if (a.type === 'copy') await this.copyText(a.text);
      else if (a.type === 'open') await this.openLink(a.url);
      if (a.sendId && a.type !== 'copy') await this._ack(a.sendId);
    };
    run().catch((err) => this.log.warn(`GateDrop toast action failed: ${err.message}`));
    return true;
  }

  _decide(quiet = false) {
    const nc = this.notificationCenter;
    if (nc && typeof nc.decideToast === 'function') return nc.decideToast({ priority: 'normal', topic: `${gd.TOPIC_PREFIX}received`, silent: quiet });
    return quiet ? { show: false, silent: true } : { show: true, silent: false };
  }

  /**
   * "Pixel" for one's own devices, else the person's name ("Marc" — also for
   * a direct transfer from Marc's device to this PC when it is open for
   * everyone). `from.own` (GateDrop 1.2.0) decides; without it (older
   * plugins): a direct transfer or a sender with the own user id is own.
   */
  _fromName(from, { device = false } = {}) {
    if (!from) return t('gatedrop.someone');
    let own = from.own;
    if (typeof own !== 'boolean') {
      const me = this._targets && this._targets.data && this._targets.data.me;
      own = device || (!!me && !!me.id && from.id === me.id);
    }
    return (own && from.deviceName) || from.name || from.deviceName || t('gatedrop.someone');
  }

  _folderLabel(file = null) {
    const dir = file ? path.dirname(file) : this.folder();
    return `${path.basename(path.dirname(dir))}\\${path.basename(dir)}`;
  }

  _toastReceived(rec, { quiet = false } = {}) {
    const from = this._fromName(rec.from, { device: rec.via === 'direct' });
    let title;
    let body = '';
    const buttons = [];
    if (rec.files.length) {
      title = rec.files.length === 1
        ? t('gatedrop.toast.receivedFile', { from, name: rec.files[0].name })
        : t('gatedrop.toast.receivedFiles', { from, count: rec.files.length });
      body = t('gatedrop.toast.savedIn', { folder: this._folderLabel(rec.files[0].path) });
      buttons.push({ label: t('gatedrop.toast.openFolder'), action: { type: 'folder', sendId: rec.sendId } });
      buttons.push({ label: t('gatedrop.toast.show'), action: { type: 'show', path: rec.files[0].path, sendId: rec.sendId } });
    } else if (rec.link) {
      title = t('gatedrop.toast.receivedLink', { from });
      body = rec.link;
      buttons.push({ label: t('gatedrop.toast.open'), action: { type: 'open', url: rec.link, sendId: rec.sendId } });
      buttons.push({ label: t('gatedrop.toast.copy'), action: { type: 'copy', text: rec.link } });
    } else if (rec.text) {
      title = t('gatedrop.toast.receivedText', { from });
      body = rec.text.length > 200 ? `${rec.text.slice(0, 200)}…` : rec.text;
      buttons.push({ label: t('gatedrop.toast.copy'), action: { type: 'copy', text: rec.text } });
    } else {
      return null;
    }
    if (rec.note) body = body ? `${rec.note} · ${body}` : rec.note;
    return this._showToast({ title, body, buttons, quiet, context: { tab: 'received', sendId: rec.sendId } });
  }

  /**
   * GateDrop 1.4 (no live event of its own): a received file the host still checks (scan pending + blocked) is
   * looked at again after `timing.scanRecheckMs[n]` — once it is clean it is loaded like the others (resume).
   */
  _scanRecheck(p, send, blocked) {
    const key = `scan:${send.id}`;
    this._scanTries = this._scanTries || new Map();
    const pending = blocked.some((b) => b.scan && b.scan.state === 'pending');
    clearTimeout(this._timers[key]);
    delete this._timers[key];
    const steps = Array.isArray(this.timing.scanRecheckMs) ? this.timing.scanRecheckMs : [];
    const n = this._scanTries.get(send.id) || 0;
    const max = Math.max(steps.length, Number(this.timing.scanRecheckMax) || 0);
    if (!pending || !this._started || n >= max) { this._scanTries.delete(send.id); return; }
    const wait = n < steps.length ? steps[n] : Number(this.timing.scanRecheckLateMs) || steps[steps.length - 1] || 60000;
    this._scanTries.set(send.id, n + 1);
    while (this._scanTries.size > 50) this._scanTries.delete(this._scanTries.keys().next().value);
    this._timers[key] = setTimeout(() => {
      delete this._timers[key];
      this._receiveOnce({ kind: 'send', sendId: send.id, from: p.from, quiet: true }, { failToast: false }).catch(() => {});
    }, wait);
    if (this._timers[key].unref) this._timers[key].unref();
  }

  _toastFailed(from, { quiet = false } = {}) {
    return this._showToast({
      quiet,
      title: t('gatedrop.toast.failed'),
      body: t('gatedrop.toast.failedBody', { from: this._fromName(from) }),
      buttons: [],
      context: { tab: 'received', sendId: null },
    });
  }

  _showToast({ title, body, buttons, context, quiet = false }) {
    const decision = this._decide(quiet);
    if (!decision.show) return null;
    const N = this._NotificationClass();
    if (!N || (typeof N.isSupported === 'function' && !N.isSupported())) return null;
    // Windows refuses the app's toasts (NotificationCenter.toastBlocked): the app shows it itself
    const nc = this.notificationCenter && typeof this.notificationCenter.fallback === 'function' ? this.notificationCenter : null;
    const fallback = () => nc.fallback({ title, body, route: gd.APP_ROUTE, context });
    if (nc && typeof nc.toastBlocked === 'function' && nc.toastBlocked()) { fallback(); return null; }
    let options;
    if (this.platform === 'win32') {
      const btns = this.protocol ? buttons.map((b) => ({ label: b.label, nonce: this._nonce(b.action) })) : [];
      options = {
        toastXml: buildToastXml({
          title, body, attribution: 'GateDrop', silent: decision.silent, buttons: btns, scheme: this.protocol,
          imagePath: this.toastImagePath, launch: 'gatecontrol-gatedrop',
        }),
      };
    } else {
      options = { title, body, silent: !!decision.silent };
    }
    let n;
    try { n = new N(options); } catch (err) { this.log.warn(`GateDrop toast: ${err.message}`); return null; }
    this._toasts.add(n);
    const forget = () => this._toasts.delete(n);
    n.on('click', () => {
      forget();
      if (this.showWindow) { try { this.showWindow(); } catch { /* window gone */ } }
      this.emit('navigate', context);
    });
    n.on('close', forget);
    n.on('failed', (_e, error) => {
      forget();
      this.log.warn(`GateDrop toast failed: ${error}`);
      if (nc && typeof nc.reportToastFailure === 'function' && nc.reportToastFailure(error)) fallback();
    });
    n.on('show', () => { if (nc && typeof nc.reportToastShown === 'function') nc.reportToastShown(); });
    try { n.show(); } catch (err) { this.log.warn(`GateDrop toast: ${err.message}`); }
    while (this._toasts.size > 20) this._toasts.delete(this._toasts.values().next().value);
    return n;
  }

  /** Click on a GateDrop entry of the inbox / its toast → the page (route plg-gatecontrol-gatedrop). */
  clickContext(entry) {
    if (!this.available() || !entry || !gd.isGateDropPush(entry)) return null;
    const p = gd.parsePushData(entry.data);
    return { tab: entry.topic === `${gd.TOPIC_PREFIX}link` ? 'links' : 'received', sendId: p && p.sendId ? p.sendId : null };
  }

  // ── Command line ("Senden an") ───────────────────────────

  /** argv with --gatedrop-send → compose() with the files; true when it was one. */
  handleArgv(argv) {
    const { parseSendArgs } = require('../utils/gatedrop-shell');
    const paths = parseSendArgs(argv);
    if (!paths) return false;
    this.compose(paths).catch((err) => this.log.warn(`GateDrop compose failed: ${err.message}`));
    return true;
  }
}

GateDropService.DEFAULT_TIMING = DEFAULT_TIMING;
GateDropService.GateDropError = GateDropError;

module.exports = GateDropService;
