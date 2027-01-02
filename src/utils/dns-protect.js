'use strict';

/**
 * Pure helpers of "DNS-Schutz" (the server-side DNS filter of the VPN
 * devices, plugin gatecontrol-dns from 1.0.0, server from 1.264.0): what
 * GET /api/v1/client/permissions says about it, the cleaned answer of the
 * plugin's `status`, the body of `pause`, and the entries of the tray menu.
 * Plugin 1.1.0 (server from 1.267.0) adds, without changing anything else:
 * `status.internet` ("Internet pausiert" of the family plugin also holds over
 * the VPN), the reason `internet_paused`, `pause.minutes` and, in `GET
 * people`, `people[].pause` / `people[].internet`. Plugin 1.2.0 adds
 * `status.profile.home` ("gilt zu Hause und unterwegs"); server 1.301.0 tells
 * the core's 404 (plugin gone) from the plugin's own (pluginGone). An older
 * plugin or server simply does not send them.
 * Plugin 1.3.0 adds `status.pages` (one page for a while, normalizePages) and
 * the reason `children` (a child may not pause the whole protection).
 * No Electron, no network.
 */

const { posInt } = require('./messenger');

const PERMISSIONS_PATH = '/api/v1/client/permissions';
const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const FILTER_STATES = ['starting', 'filtering', 'fallback'];
const STATES = ['active', 'paused', 'fallback', 'unfiltered', 'starting', 'off'];
const DEVICE_STATES = ['filtered', 'ownDns', 'excluded', 'disabled'];
const COUNTER_SCOPES = ['device', 'person', 'server'];
const PAUSE_SCOPES = ['peer', 'user', 'all'];
const REASONS = ['admins_only', 'profile', 'not_filtered', 'no_device', 'fallback', 'off', 'paused_for_all', 'internet_paused', 'children'];
// „Eine Seite geht nicht?“ (plugin 1.3.0)
const PAGE_REASONS = ['admins_only', 'profile', 'children', 'not_filtered', 'no_device'];
// where this PC stands at home without the VPN (plugin 1.4.0)
const HOME_STATES = ['gateway_old', 'filter_off', 'prove', 'behind_router', 'unassigned', 'requested', 'ready'];
const PAGE_CAN = ['allow', 'ask', 'danger', 'no', 'wait'];
const PAGE_FOR = [15, 60, 'morning'];
const ASK_STATES = ['open', 'allowed', 'denied', 'expired'];
// The minutes the plugin offers; the chips of the card and the tray entries.
const DURATIONS = [5, 30, 60, 240];
const EXTEND_MINUTES = 30;
const MAX_MINUTES = 7 * 24 * 60;
const DOMAIN_RE = /^[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?)*$/i;
const DNS_RE = /^[0-9a-fA-F:.]{2,45}$/;

// Server text is shown as text only; control characters never.
const clean = (v, max) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').trim().slice(0, max) : '');
const count = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : 0);
const msOf = (v) => {
  if (typeof v !== 'string' || v.length > 40) return null;
  const n = Date.parse(v);
  return Number.isFinite(n) && n > 0 ? n : null;
};

/** `…/plugins/<plugin>/api/` of the plugin the server names, or null. */
function apiBase(plugin) {
  return typeof plugin === 'string' && PLUGIN_ID_RE.test(plugin) ? `/api/v1/client/plugins/${plugin}/api/` : null;
}

/**
 * The `vpnDns` field of GET permissions:
 *   { supported: false }                      the field is missing (server < 1.264.0)
 *   { supported: true, plugin: null }         null: no DNS protection (no plugin / off / no licence)
 *   { supported: true, plugin, filter }       it runs: filter = starting | filtering | fallback
 */
function vpnDnsOf(answer) {
  const a = answer && typeof answer === 'object' ? answer : {};
  if (!Object.prototype.hasOwnProperty.call(a, 'vpnDns')) return { supported: false, plugin: null, filter: null };
  const v = a.vpnDns;
  if (!v || typeof v !== 'object' || !apiBase(v.plugin)) return { supported: true, plugin: null, filter: null };
  return { supported: true, plugin: v.plugin, filter: FILTER_STATES.includes(v.state) ? v.state : 'starting' };
}

function normalizeMay(raw) {
  const m = raw && typeof raw === 'object' ? raw : {};
  const durations = [...new Set((Array.isArray(m.durations) ? m.durations : []).filter((n) => DURATIONS.includes(n)))].sort((a, b) => a - b);
  const max = posInt(m.maxMinutes);
  return {
    pause: m.pause === true,
    resume: m.resume === true,
    extend: m.extend === true,
    reason: REASONS.includes(m.reason) ? m.reason : null,
    durations,
    maxMinutes: max ? Math.min(max, MAX_MINUTES) : null,
    forever: m.forever === true,
  };
}

function normalizePause(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const openEnd = raw.openEnd === true;
  const until = openEnd ? null : msOf(raw.until);
  // Neither an end nor "until switched on again": nothing to show.
  if (!openEnd && !until) return null;
  const by = raw.by && typeof raw.by === 'object' && clean(raw.by.name, 80) ? { userId: posInt(raw.by.userId), name: clean(raw.by.name, 80) } : null;
  return {
    scope: PAUSE_SCOPES.includes(raw.scope) ? raw.scope : 'peer',
    until,
    openEnd,
    since: msOf(raw.since),
    by,
    byMe: raw.byMe === true,
    // the duration that was picked (with "+30 Min." the whole of it); null without an end or from a plugin < 1.1.0
    minutes: !openEnd && typeof raw.minutes === 'number' && posInt(raw.minutes) && raw.minutes <= MAX_MINUTES ? raw.minutes : null,
  };
}

/**
 * "Internet pausiert" (plugin 1.1.0: the family plugin paused the internet of
 * the person, and over the VPN only "Immer erlaubt" answers): { until } (ms)
 * or null. Not a state of the protection — it keeps running, and pausing it
 * does not bring the internet back.
 */
function normalizeInternet(raw) {
  if (!raw || typeof raw !== 'object' || raw.paused !== true) return null;
  const until = msOf(raw.until);
  return until ? { until } : null;
}

function normalizeDevice(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const ownDns = typeof raw.ownDns === 'string' && DNS_RE.test(raw.ownDns) ? raw.ownDns : null;
  return {
    peerId: posInt(raw.peerId),
    name: clean(raw.name, 80),
    state: DEVICE_STATES.includes(raw.state) ? raw.state : 'filtered',
    ownDns,
  };
}

function normalizeTop(raw) {
  if (!Array.isArray(raw)) return null;
  const out = [];
  for (const x of raw) {
    if (out.length >= 5) break;
    if (!x || typeof x !== 'object' || typeof x.domain !== 'string' || x.domain.length > 253 || !DOMAIN_RE.test(x.domain)) continue;
    out.push({ domain: x.domain.toLowerCase(), count: count(x.count) });
  }
  return out;
}

/**
 * The plugin's `status` (GET status, and `status` inside the answers of
 * pause / resume) → what the apps show; times as ms. An answer without a
 * known `state` is null.
 */
function normalizeStatus(raw) {
  const r = raw && typeof raw === 'object' ? raw : {};
  if (!STATES.includes(r.state)) return null;
  const c = r.counters && typeof r.counters === 'object' ? r.counters : {};
  const queries = count(c.queries);
  const blocked = Math.min(count(c.blocked), queries);
  const pct = typeof c.percent === 'number' && Number.isFinite(c.percent) ? Math.min(100, Math.max(0, c.percent)) : 0;
  const pause = r.state === 'paused' ? normalizePause(r.pause) : null;
  // home (plugin 1.2.0): the profile is shared with the DNS filter of a home network that is switched on
  const profile = r.profile && typeof r.profile === 'object' && clean(r.profile.name, 80) ? { name: clean(r.profile.name, 80), safeSearch: r.profile.safeSearch === true, home: r.profile.home === true } : null;
  return {
    state: r.state,
    device: normalizeDevice(r.device),
    profile,
    pause,
    // null in the fallback and while off: the plugin sends it only while the filter runs
    internet: r.state === 'fallback' || r.state === 'off' ? null : normalizeInternet(r.internet),
    outage: r.state === 'fallback' ? { since: msOf(r.outage && r.outage.since) } : null,
    counters: { scope: COUNTER_SCOPES.includes(c.scope) ? c.scope : 'server', queries, blocked, percent: pct },
    top: normalizeTop(r.top),
    may: normalizeMay(r.may),
    // null: not offered here (an older plugin or server, switched off) — nothing is shown then
    // at home without the VPN (plugin 1.4.0) the own part is the one of the home network; null: in the VPN or away
    ...withHome(normalizePages(r.pages), r.home),
    manage: r.manage === true,
    serverTime: msOf(r.serverTime),
  };
}

const domainOf = (v) => (typeof v === 'string' && v.length <= 253 && DOMAIN_RE.test(v) ? v.toLowerCase() : null);
const listOf = (v) => (typeof v === 'string' && /^[a-z0-9_-]{1,64}$/i.test(v) ? v : null);
const byOf = (v) => (v && typeof v === 'object' && clean(v.name, 80) ? { userId: posInt(v.userId), name: clean(v.name, 80) } : null);
// a device of a home network has no peer id
const pageDevice = (v) => (v && typeof v === 'object' && (posInt(v.peerId) || posInt(v.homeDevice)) ? { peerId: posInt(v.peerId), name: clean(v.name, 80) } : null);
const many = (v, max, fn) => (Array.isArray(v) ? v.slice(0, max).map(fn).filter(Boolean) : []);

/** A page that is open for a while: { id, domain, peerId, device, until (ms), danger, by, byMe } or null. */
function normalizeGrant(g) {
  const domain = g && typeof g === 'object' ? domainOf(g.domain) : null;
  const until = domain ? msOf(g.until) : null;
  if (!until || !posInt(g.id)) return null;
  return { id: g.id, domain, peerId: posInt(g.peerId), device: clean(g.device, 80), until, danger: g.danger === true, by: byOf(g.by), byMe: g.byMe === true };
}

/** A child's question: { id, domain, list, state, at, expiresAt, device, userId, name, by, until } or null. */
function normalizeAsk(a) {
  const domain = a && typeof a === 'object' ? domainOf(a.domain) : null;
  if (!domain || !posInt(a.id) || !ASK_STATES.includes(a.state)) return null;
  return { id: a.id, domain, list: listOf(a.list), state: a.state, at: msOf(a.at), expiresAt: msOf(a.expiresAt), device: pageDevice(a.device), userId: posInt(a.userId), name: clean(a.name, 80), by: byOf(a.by), until: msOf(a.until), danger: a.danger === true, can: a.can === 'allow' && a.danger !== true ? 'allow' : a.can === 'wait' ? 'wait' : 'no' };
}

/**
 * `status.pages` (plugin 1.3.0) → { mode: 'allow' | 'ask' | null, reason, recent, danger, choices: [{ for, until }],
 * running, asks, inbox, children: [{ userId, name, devices, running }] } or null.
 */
function normalizePages(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  return {
    mode: raw.mode === 'allow' || raw.mode === 'ask' ? raw.mode : null,
    reason: PAGE_REASONS.includes(raw.reason) ? raw.reason : null,
    recent: raw.recent === true,
    danger: raw.danger === true,
    choices: many(raw.choices, 8, (c) => (c && PAGE_FOR.includes(c.for) ? { for: c.for, until: msOf(c.until) } : null)),
    running: many(raw.running, 50, normalizeGrant),
    asks: many(raw.asks, 50, normalizeAsk),
    inbox: many(raw.inbox, 50, normalizeAsk),
    children: many(raw.children, 50, (k) => (k && posInt(k.userId) ? { userId: k.userId, name: clean(k.name, 80), devices: many(k.devices, 50, pageDevice), running: many(k.running, 50, normalizeGrant) } : null)),
  };
}

/**
 * `status.home` (plugin 1.4.0) → { pages, home: { state, device, mode, reason } | null }. While this PC is at home without the VPN, what
 * somebody may do on it is what holds there; the questions and devices of the children stay as they are. `home.mode`
 * and `home.reason` as in `pages`, also before it is ready: what it will be.
 */
function withHome(pages, raw) {
  const h = raw && typeof raw === 'object' && HOME_STATES.includes(raw.state) ? raw : null;
  if (!h) return { pages, home: null };
  const own = normalizePages(h);
  const ready = h.state === 'ready';
  const mine = ready ? { mode: own.mode, reason: own.reason, recent: own.recent, danger: own.danger, choices: own.choices, running: own.running.map((g) => ({ ...g, home: true })), asks: own.asks }
    : { mode: null, reason: null, recent: false, danger: false, running: [], asks: [] };
  return { pages: { ...(pages || own), ...mine }, home: { state: h.state, device: ready && h.device ? clean(h.device.name, 80) : null, mode: own.mode, reason: own.reason } };
}

/** GET pages/recent → [{ domain, agoSeconds, list, can, asked }]. An unknown `can` allows nothing. */
function normalizeRecent(raw) {
  return many(raw && raw.entries, 50, (e) => {
    const domain = e && typeof e === 'object' ? domainOf(e.domain) : null;
    return domain ? { domain, agoSeconds: count(e.agoSeconds), list: listOf(e.list), danger: e.danger === true, can: PAGE_CAN.includes(e.can) ? e.can : 'no', asked: ASK_STATES.includes(e.asked) ? e.asked : null } : null;
  });
}

/** POST pages/check → { domain, blocked, danger, alwaysBlocked, list, can, device } or null. */
function normalizeCheck(raw) {
  const p = raw && raw.page;
  const domain = p && typeof p === 'object' ? domainOf(p.domain) : null;
  return domain ? { domain, blocked: p.blocked === true, danger: p.danger === true, alwaysBlocked: p.alwaysBlocked === true, list: listOf(p.list), can: PAGE_CAN.includes(p.can) ? p.can : 'no', device: pageDevice(p.device) } : null;
}

/** 'https://me@Shop.example:8443/x?code=1' → 'Shop.example': a pasted address may carry secrets, only the host leaves the PC. */
function hostOf(v) {
  const m = typeof v === 'string' && v.length <= 2000 ? /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^/\\?#\s]*@)?([^/\\:?#@\s]+)/i.exec(v.trim()) : null;
  return m ? m[1] : '';
}

/** What the person typed or picked → the body of pages/<op>, or null. Nothing but the known fields goes out. */
function pageBody(op, args) {
  const a = args && typeof args === 'object' ? args : {};
  const peer = a.peerId === undefined || a.peerId === null ? {} : { peerId: posInt(a.peerId) };
  if (peer.peerId === null) return null;
  if (op === 'request' || op === 'withdraw') return {};
  if (op === 'end') return posInt(a.id) ? { id: posInt(a.id) } : null;
  if (op === 'answer') {
    if (!posInt(a.id) || typeof a.allow !== 'boolean') return null;
    if (a.for !== undefined && !PAGE_FOR.includes(a.for)) return null;
    return { id: posInt(a.id), allow: a.allow, ...(a.allow && a.for !== undefined ? { for: a.for } : {}) };
  }
  const domain = hostOf(a.domain);
  if (!domain) return null;
  if (op === 'check' || op === 'ask') return { domain, ...peer };
  if (op !== 'allow') return null;
  if (a.danger === true) return { domain, ...peer, danger: true };
  return PAGE_FOR.includes(a.for) ? { domain, ...peer, for: a.for } : null;
}

/**
 * The answer of GET people (only with `status.manage`: admins and parents)
 * → { all: { may, pause } | null, people: [{ userId, name, role, self, may,
 * pause, internet, devices: [{ peerId, name, state, pause, internetPaused }] }] }
 * or null. `people[].pause` is the person's pause as the plugin (1.1.0) says
 * it; an older plugin does not send it — then the common pause of all its
 * filtered devices, as the plugin would derive it. Not shown in the Windows
 * apps yet ("Für andere unterbrechen" waits for its design).
 */
function normalizePeople(raw) {
  const r = raw && typeof raw === 'object' ? raw : null;
  if (!r || !Array.isArray(r.people)) return null;
  const all = r.all && typeof r.all === 'object' ? { may: normalizeMay(r.all.may), pause: normalizePause(r.all.pause) } : null;
  const people = [];
  for (const p of r.people) {
    const userId = p && typeof p === 'object' ? posInt(p.userId) : null;
    if (!userId || people.length >= 500) continue;
    const devices = (Array.isArray(p.devices) ? p.devices : []).slice(0, 100).map((d) => {
      const dev = normalizeDevice(d);
      return dev && dev.peerId ? { ...dev, pause: normalizePause(d.pause), internetPaused: msOf(d.internetPaused) } : null;
    }).filter(Boolean);
    let pause = normalizePause(p.pause);
    if (!pause && !Object.prototype.hasOwnProperty.call(p, 'pause')) {
      const filtered = devices.filter((d) => d.state === 'filtered');
      pause = filtered.length && filtered.every((d) => d.pause) ? filtered[0].pause : null;
    }
    people.push({
      userId,
      name: clean(p.name, 80),
      role: p.role === 'admin' ? 'admin' : 'user',
      self: p.self === true,
      may: normalizeMay(p.may),
      pause,
      internet: normalizeInternet(p.internet),
      devices,
    });
  }
  return { all, people };
}

/**
 * A 404 under /api/v1/client/plugins/<id>/api/: is the plugin gone (true) or
 * did the plugin answer "unknown device / person" itself (false)? Server
 * 1.301.0: the core says `reason: "plugin_unavailable"` (a plugin cannot fake
 * it); a plugin's own 404 carries its sentence in `error`; a 404 with neither
 * comes from the core of an older server — the plugin is gone.
 */
function pluginGone(err) {
  if (!err || err.status !== 404) return false;
  const b = err.body && typeof err.body === 'object' ? err.body : {};
  if (b.reason === 'plugin_unavailable') return true;
  return !(typeof b.error === 'string' && b.error.trim());
}

/**
 * Body of POST pause — exactly one of { minutes: 1…7 days } | { forever:
 * true } | { extend: 1…7 days } ("+30 Min."), else null.
 */
function pauseBody(args) {
  const a = args && typeof args === 'object' ? args : {};
  const given = ['minutes', 'forever', 'extend'].filter((k) => a[k] !== undefined && a[k] !== null && a[k] !== false);
  if (given.length !== 1) return null;
  if (given[0] === 'forever') return a.forever === true ? { forever: true } : null;
  const n = posInt(a[given[0]]);
  if (!n || n > MAX_MINUTES || typeof a[given[0]] !== 'number') return null;
  return { [given[0]]: n };
}

/** The server's clock now: its time plus what passed here since the answer. */
function serverNow(snapshot, now) {
  const s = snapshot && snapshot.data;
  if (!s || !s.serverTime || !snapshot.fetchedAt) return now;
  return s.serverTime + Math.max(0, now - snapshot.fetchedAt);
}

/**
 * A server time on this PC's clock. Only a clock that is off by a minute or
 * more is corrected — below that the server's instant is shown as it is.
 */
function onLocalClock(ms, snapshot) {
  const s = snapshot && snapshot.data;
  if (!ms || !s || !s.serverTime || !snapshot.fetchedAt) return ms;
  const skew = snapshot.fetchedAt - s.serverTime;
  return Math.abs(skew) >= 60000 ? ms + skew : ms;
}

function clockText(ms, locale) {
  try {
    return new Intl.DateTimeFormat(locale === 'en' ? 'en-GB' : 'de-DE', { hour: '2-digit', minute: '2-digit', hour12: false }).format(new Date(ms));
  } catch {
    return '';
  }
}

/**
 * Tray entries of "DNS-Schutz" (mockup E), Electron-free (menu template
 * items): a line with the state and, when the server allows it, "DNS-Schutz
 * unterbrechen" with the allowed durations or "DNS-Schutz wieder
 * einschalten". Nothing while the server reports no DNS protection; in the
 * fallback only the line. Not allowed (`may.pause` false): no entry.
 *
 * @param {object} opts
 * @param {object} opts.snapshot - DnsProtectService.snapshot()
 * @param {Function} opts.t - i18n t()
 * @param {string} [opts.locale]
 * @param {(how: object) => void} opts.pause - { minutes } | { forever: true }
 * @param {() => void} opts.resume
 * @returns {object[]}
 */
function dnsProtectMenuItems({ snapshot, t, locale = 'de', pause, resume }) {
  const s = snapshot && snapshot.state === 'available' ? snapshot.data : null;
  if (!s || s.state === 'off' || s.state === 'starting') return [];
  const line = (label) => ({ label, enabled: false });
  if (s.state === 'fallback') return [line(t('dnsProtect.tray.fallback'))];
  if (s.state === 'unfiltered') return [line(t('dnsProtect.tray.unfiltered'))];
  // "Internet pausiert" (Familie): a second grey line under the state, until the server says it is over
  const internet = s.internet
    ? [line(t('dnsProtect.tray.internetPaused', { time: clockText(onLocalClock(s.internet.until, snapshot), locale) }))]
    : [];
  if (s.state === 'paused') {
    const p = s.pause;
    const until = p && p.until ? clockText(onLocalClock(p.until, snapshot), locale) : '';
    return [
      line(until ? t('dnsProtect.tray.pausedUntil', { time: until }) : t('dnsProtect.tray.paused')),
      ...internet,
      ...(s.may.resume ? [{ label: t('dnsProtect.tray.resume'), click: () => resume() }] : []),
    ];
  }
  const items = [line(t('dnsProtect.tray.active')), ...internet];
  if (!s.may.pause) return items;
  const submenu = s.may.durations.map((m) => ({ label: t(`dnsProtect.tray.minutes.${m}`), click: () => pause({ minutes: m }) }));
  if (submenu.length) submenu.push({ type: 'separator' });
  submenu.push({ label: t('dnsProtect.forever'), enabled: s.may.forever, click: () => pause({ forever: true }) });
  items.push({ label: t('dnsProtect.tray.pause'), submenu });
  return items;
}

module.exports = {
  PERMISSIONS_PATH,
  FILTER_STATES,
  STATES,
  REASONS,
  DURATIONS,
  EXTEND_MINUTES,
  MAX_MINUTES,
  apiBase,
  vpnDnsOf,
  normalizeMay,
  normalizePause,
  normalizeInternet,
  normalizeStatus,
  normalizePeople,
  normalizePages,
  normalizeRecent,
  normalizeCheck,
  pageBody,
  PAGE_REASONS,
  pluginGone,
  pauseBody,
  serverNow,
  onLocalClock,
  clockText,
  dnsProtectMenuItems,
};
