'use strict';

// "DNS-Schutz" (the DNS filter of the VPN devices, plugin gatecontrol-dns,
// server from 1.264.0): the pure helpers (utils/dns-protect.js — what
// permissions says, the cleaned status, the body of a pause, the tray
// entries), the service (services/dns-protect.js — only while the server
// reports a DNS protection, older servers and a missing plugin without an
// error, pause / resume, the last answer while the plugin is in trouble, how
// often it asks, 'outage' when the filter fails), its IPC (dnsprotect:*) and
// the dnsProtect.* texts.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const Module = require('node:module');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const dns = require('../src/utils/dns-protect');
const DnsProtectService = require('../src/services/dns-protect');
const MessengerApi = require('../src/services/messenger-api');
const { registerBaseHandlers } = require('./fixtures/ipc');
const de = require('../src/i18n/locales/de.json');
const en = require('../src/i18n/locales/en.json');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const { MessengerError } = MessengerApi;
const ms = (iso) => Date.parse(iso);
const t = (key, p) => (p ? `${key}(${Object.values(p).join(',')})` : key);

// Thursday, 12 November 2026, 14:48 in Berlin
const NOW = ms('2026-11-12T13:48:00.000Z');
const PLUGIN = 'gatecontrol-dns';
const BASE = `/api/v1/client/plugins/${PLUGIN}/api/`;
const PERMS = { ok: true, permissions: {}, vpnDns: { plugin: PLUGIN, state: 'filtering' } };

const MAY = { pause: true, resume: false, extend: false, reason: null, durations: [5, 30, 60], maxMinutes: 60, forever: false };
const status = (o = {}) => ({
  ok: true,
  state: 'active',
  enabled: true,
  device: { peerId: 21, name: 'Annas Laptop', platform: 'windows', state: 'filtered', ownDns: null },
  profile: { id: 'p1a2b3c4d', name: 'Standard', safeSearch: false },
  pause: null,
  outage: null,
  counters: { scope: 'device', queries: 2106, blocked: 318, percent: 15.1 },
  top: [{ domain: 'googlesyndication.com', count: 74 }, { domain: 'doubleclick.net', count: 61 }],
  may: { ...MAY },
  today: [],
  devices: [],
  manage: false,
  log: { enabled: true, visible: true },
  serverTime: '2026-11-12T13:48:00.000Z',
  ...o,
});
const PAUSE = { scope: 'peer', until: '2026-11-12T14:12:00.000Z', openEnd: false, since: '2026-11-12T13:42:00.000Z', by: { userId: 2, name: 'Anna' }, byMe: true, remainingSeconds: 1440 };
const paused = (o = {}) => status({ state: 'paused', pause: { ...PAUSE }, may: { ...MAY, pause: false, resume: true, extend: true }, ...o });
const fallback = () => status({ state: 'fallback', outage: { since: '2026-11-12T13:31:00.000Z' }, may: { ...MAY, pause: false, reason: 'fallback' } });

const refusal = (statusCode, code, extra = {}) => new MessengerError(extra.error || code, { status: statusCode, code, body: { ok: false, code, ...extra } });

/** A transport like MessengerApi: routes → answer | Error | function. */
function fakeApi(routes) {
  const api = {
    routes: { [`GET ${dns.PERMISSIONS_PATH}`]: PERMS, ...routes },
    calls: [],
    key: 'https://gc.example\ntoken',
    scope() { return this.key; },
    async _call(method, path, opts = {}) {
      const short = path.startsWith(BASE) ? path.slice(BASE.length) : path;
      this.calls.push([method, short, opts.body, opts.params]);
      let r = this.routes[`${method} ${short}`];
      if (typeof r === 'function') r = r(opts.body);
      if (r === undefined) throw refusal(404, 'not_found');
      if (r instanceof Error) throw r;
      return JSON.parse(JSON.stringify(r));
    },
  };
  return api;
}

function service(routes = {}, opts = {}) {
  const api = fakeApi({ 'GET status': status(), ...routes });
  let clock = NOW;
  const s = new DnsProtectService({ api, log, now: () => clock, getLocale: () => 'de', ...opts });
  return { s, api, tick: (n) => { clock += n; }, asked: (route) => api.calls.filter((c) => `${c[0]} ${c[1]}` === route).length };
}

describe('utils/dns-protect', () => {
  it('permissions: the field missing, null, or the plugin that serves the apps', () => {
    assert.deepEqual(dns.vpnDnsOf({ ok: true, permissions: {} }), { supported: false, plugin: null, filter: null });
    assert.deepEqual(dns.vpnDnsOf({ vpnDns: null }), { supported: true, plugin: null, filter: null });
    assert.deepEqual(dns.vpnDnsOf({ vpnDns: { plugin: PLUGIN, state: 'fallback' } }), { supported: true, plugin: PLUGIN, filter: 'fallback' });
    // an unknown state is "not filtering yet", a plugin id that is no id is "none"
    assert.equal(dns.vpnDnsOf({ vpnDns: { plugin: PLUGIN, state: 'weird' } }).filter, 'starting');
    assert.equal(dns.vpnDnsOf({ vpnDns: { plugin: '../../admin', state: 'filtering' } }).plugin, null);
    assert.equal(dns.vpnDnsOf(null).supported, false);
    assert.equal(dns.apiBase('other-dns'), '/api/v1/client/plugins/other-dns/api/');
    assert.equal(dns.apiBase('a/b'), null);
  });

  it('status: only known fields, times as ms, server text cleaned', () => {
    const s = dns.normalizeStatus(status({
      device: { peerId: 21, name: 'Annas\u0007 Laptop', platform: 'windows', state: 'filtered', ownDns: null, ip: '10.8.0.13' },
      top: [{ domain: 'Ads.Example.com', count: 7 }, { domain: '<img src=x>', count: 3 }, { domain: 'ok.example', count: -1 }, null, ...Array(9).fill({ domain: 'x.example', count: 1 })],
      may: { ...MAY, durations: [240, 5, 5, 17, '30'], maxMinutes: 99999999 },
    }));
    assert.equal(s.state, 'active');
    assert.deepEqual(s.device, { peerId: 21, name: 'Annas  Laptop', state: 'filtered', ownDns: null });
    assert.deepEqual(s.counters, { scope: 'device', queries: 2106, blocked: 318, percent: 15.1 });
    assert.equal(s.top.length, 5);
    assert.deepEqual(s.top.slice(0, 2), [{ domain: 'ads.example.com', count: 7 }, { domain: 'ok.example', count: 0 }]);
    assert.deepEqual(s.may.durations, [5, 240]);
    assert.equal(s.may.maxMinutes, dns.MAX_MINUTES);
    assert.equal(s.serverTime, NOW);
    // profile.home (plugin 1.2.0): shared with a home network's DNS filter; missing → false
    assert.deepEqual(s.profile, { name: 'Standard', safeSearch: false, home: false });
    assert.equal(dns.normalizeStatus(status({ profile: { id: 'p1', name: 'Kinder', safeSearch: true, home: true } })).profile.home, true);
    assert.equal(dns.normalizeStatus(status({ profile: { id: 'p1', name: 'Kinder', home: 'yes' } })).profile.home, false);
    assert.equal(dns.normalizeStatus(status({ profile: null })).profile, null);
    assert.equal(s.pause, null);
    assert.equal(s.outage, null);
    assert.equal(dns.normalizeStatus({ ok: true, state: 'whatever' }), null);
    assert.equal(dns.normalizeStatus(null), null);
    assert.equal(dns.normalizeStatus(status({ top: null })).top, null);
  });

  it('status: pause, open end, outage, a device with its own DNS server', () => {
    const p = dns.normalizeStatus(paused());
    // a plugin < 1.1.0 sends no `minutes`
    assert.deepEqual(p.pause, { scope: 'peer', until: ms('2026-11-12T14:12:00Z'), openEnd: false, since: ms('2026-11-12T13:42:00Z'), by: { userId: 2, name: 'Anna' }, byMe: true, minutes: null });
    const open = dns.normalizeStatus(paused({ pause: { scope: 'all', until: null, openEnd: true, since: null, by: null, byMe: false, remainingSeconds: null, minutes: null } }));
    assert.deepEqual(open.pause, { scope: 'all', until: null, openEnd: true, since: null, by: null, byMe: false, minutes: null });
    // a pause only counts while the state says so; one without an end is none
    assert.equal(dns.normalizeStatus(status({ pause: { ...PAUSE } })).pause, null);
    assert.equal(dns.normalizeStatus(paused({ pause: { scope: 'peer', until: 'soon' } })).pause, null);
    assert.deepEqual(dns.normalizeStatus(fallback()).outage, { since: ms('2026-11-12T13:31:00Z') });
    assert.equal(dns.normalizeStatus(fallback()).may.reason, 'fallback');
    const own = dns.normalizeStatus(status({ state: 'unfiltered', device: { peerId: 3, name: 'PC', state: 'ownDns', ownDns: '1.1.1.1' } }));
    assert.deepEqual([own.device.state, own.device.ownDns], ['ownDns', '1.1.1.1']);
    assert.equal(dns.normalizeStatus(status({ device: { peerId: 3, name: 'PC', state: 'ownDns', ownDns: '<b>' } })).device.ownDns, null);
    assert.equal(dns.normalizeStatus(status({ device: null })).device, null);
    assert.equal(dns.normalizeMay({ reason: 'made_up' }).reason, null);
  });

  it('plugin 1.1.0: the picked duration, "Internet pausiert", the new reason', () => {
    // pause.minutes: the whole picked duration (with "+30 Min." 60), never with an open end
    assert.equal(dns.normalizeStatus(paused({ pause: { ...PAUSE, minutes: 60 } })).pause.minutes, 60);
    for (const bad of [0, -5, 1.5, '30', dns.MAX_MINUTES + 1]) assert.equal(dns.normalizePause({ ...PAUSE, minutes: bad }).minutes, null, String(bad));
    assert.equal(dns.normalizePause({ ...PAUSE, until: null, openEnd: true, minutes: 30 }).minutes, null);
    // internet paused (Familie): the protection runs, pausing it is not offered
    const INTERNET = { paused: true, until: '2026-11-12T14:33:00.000Z', remainingSeconds: 2700 };
    const MAY_IP = { ...MAY, pause: false, durations: [], reason: 'internet_paused' };
    const a = dns.normalizeStatus(status({ internet: { ...INTERNET }, may: MAY_IP }));
    assert.equal(a.state, 'active');
    assert.deepEqual(a.internet, { until: ms('2026-11-12T14:33:00Z') });
    assert.equal(a.may.reason, 'internet_paused');
    assert.deepEqual(a.may.durations, []);
    // already paused when the internet pause began: both
    const p = dns.normalizeStatus(paused({ internet: { ...INTERNET } }));
    assert.equal(p.state, 'paused');
    assert.ok(p.pause && p.internet);
    // another reason stays the reason, the internet pause is still told
    assert.equal(dns.normalizeStatus(status({ internet: { ...INTERNET }, may: { ...MAY, pause: false, reason: 'profile' } })).internet.until, ms('2026-11-12T14:33:00Z'));
    // missing (plugin < 1.1.0), null, not paused, no end, the fallback: none
    for (const o of [{}, { internet: null }, { internet: { paused: false, until: INTERNET.until } }, { internet: { paused: true, until: null } }, { internet: 'yes' }]) {
      assert.equal(dns.normalizeStatus(status(o)).internet, null, JSON.stringify(o));
    }
    assert.equal(dns.normalizeStatus({ ...fallback(), internet: { ...INTERNET } }).internet, null);
  });

  it('people: the pause of a person (1.1.0) or the common one of its devices (older plugin)', () => {
    const dev = (peerId, pause = null, o = {}) => ({ peerId, name: `Gerät ${peerId}`, platform: 'android', state: 'filtered', ownDns: null, profile: null, suspended: !!pause, pause, internetPaused: null, timesSuspended: null, today: null, may: { ...MAY }, ...o });
    const USER_PAUSE = { ...PAUSE, scope: 'user', byMe: false, minutes: 30 };
    const r = dns.normalizePeople({
      ok: true,
      all: { may: { ...MAY, durations: [5, 30, 60, 240], forever: true }, pause: null },
      people: [
        { userId: 2, name: 'Marc', role: 'admin', self: true, may: { ...MAY }, pause: null, internet: null, devices: [dev(20)] },
        { userId: 4, name: 'Lea\u0007', role: 'user', self: false, may: { ...MAY, pause: false, durations: [], reason: 'internet_paused' }, pause: { ...USER_PAUSE }, internet: { paused: true, until: '2026-11-12T14:33:00.000Z', remainingSeconds: 2700 }, devices: [dev(21, { ...USER_PAUSE }, { internetPaused: '2026-11-12T14:33:00.000Z' }), dev(22, { ...USER_PAUSE })] },
        // an older plugin: no `pause` on the person — all filtered devices paused → the first one's
        { userId: 5, name: 'Tom', role: 'user', self: false, may: { ...MAY }, devices: [dev(31, { ...PAUSE }), dev(32, null, { state: 'ownDns' })] },
        { userId: 6, name: 'Mia', role: 'user', self: false, may: { ...MAY }, devices: [dev(41, { ...PAUSE }), dev(42)] },
        { userId: 'x', name: 'kaputt', devices: [] },
      ],
    });
    assert.deepEqual(r.all.may.durations, [5, 30, 60, 240]);
    assert.equal(r.all.pause, null);
    assert.deepEqual(r.people.map((p) => p.userId), [2, 4, 5, 6]);
    assert.deepEqual([r.people[0].role, r.people[0].self, r.people[0].pause], ['admin', true, null]);
    const lea = r.people[1];
    assert.equal(lea.name, 'Lea');
    assert.deepEqual([lea.pause.scope, lea.pause.minutes, lea.pause.until], ['user', 30, ms('2026-11-12T14:12:00Z')]);
    assert.deepEqual(lea.internet, { until: ms('2026-11-12T14:33:00Z') });
    assert.equal(lea.may.reason, 'internet_paused');
    assert.deepEqual(lea.devices.map((d) => [d.peerId, d.internetPaused]), [[21, ms('2026-11-12T14:33:00Z')], [22, null]]);
    assert.equal(r.people[2].pause.scope, 'peer');
    assert.equal(r.people[3].pause, null);
    assert.equal(dns.normalizePeople({ ok: true, all: null, people: [] }).all, null);
    assert.equal(dns.normalizePeople({ ok: false }), null);
    assert.equal(dns.normalizePeople(null), null);
  });

  it('pause body: exactly one of minutes, forever, extend', () => {
    assert.deepEqual(dns.pauseBody({ minutes: 30 }), { minutes: 30 });
    assert.deepEqual(dns.pauseBody({ forever: true, minutes: undefined, extend: null }), { forever: true });
    assert.deepEqual(dns.pauseBody({ extend: 30 }), { extend: 30 });
    for (const bad of [null, {}, { minutes: 30, forever: true }, { minutes: 0 }, { minutes: '30' }, { minutes: 1.5 }, { minutes: dns.MAX_MINUTES + 1 }, { forever: 'yes' }, { extend: -5 }]) {
      assert.equal(dns.pauseBody(bad), null, JSON.stringify(bad));
    }
  });

  it('the server\'s clock decides; a PC clock that is off is corrected', () => {
    const snap = { data: { serverTime: NOW }, fetchedAt: 1000 };
    assert.equal(dns.serverNow(snap, 1000), NOW);
    assert.equal(dns.serverNow(snap, 61000), NOW + 60000);
    assert.equal(dns.serverNow({ data: null }, 5000), 5000);
    const until = ms('2026-11-12T14:12:00Z');
    assert.equal(dns.onLocalClock(until, { data: { serverTime: NOW }, fetchedAt: NOW + 900 }), until);
    assert.equal(dns.onLocalClock(until, { data: { serverTime: NOW }, fetchedAt: NOW + 3600000 }), until + 3600000);
    assert.match(dns.clockText(until, 'de'), /^\d\d:12$/);
  });

  it('tray entries follow the state and what the server allows', () => {
    const calls = [];
    const items = (data, extra = {}) => dns.dnsProtectMenuItems({
      snapshot: { state: 'available', data: data ? dns.normalizeStatus(data) : null, fetchedAt: NOW, ...extra }, t, locale: 'de',
      pause: (how) => calls.push(['pause', how]), resume: () => calls.push(['resume']),
    });
    // active: the state and the submenu with the allowed durations
    const a = items(status());
    assert.deepEqual(a.map((i) => [i.label, i.enabled]), [['dnsProtect.tray.active', false], ['dnsProtect.tray.pause', undefined]]);
    assert.deepEqual(a[1].submenu.map((i) => i.label || i.type), ['dnsProtect.tray.minutes.5', 'dnsProtect.tray.minutes.30', 'dnsProtect.tray.minutes.60', 'separator', 'dnsProtect.forever']);
    assert.equal(a[1].submenu.at(-1).enabled, false);
    a[1].submenu[1].click();
    assert.deepEqual(calls.pop(), ['pause', { minutes: 30 }]);
    const adm = items(status({ may: { ...MAY, durations: [5, 30, 60, 240], forever: true } }));
    assert.equal(adm[1].submenu.length, 6);
    adm[1].submenu.at(-1).click();
    assert.deepEqual(calls.pop(), ['pause', { forever: true }]);
    // not allowed: the state only
    assert.deepEqual(items(status({ may: { ...MAY, pause: false, reason: 'admins_only' } })).map((i) => i.label), ['dnsProtect.tray.active']);
    // paused: until when, and "wieder einschalten" when allowed
    const p = items(paused());
    assert.match(p[0].label, /^dnsProtect\.tray\.pausedUntil\(\d\d:12\)$/);
    assert.equal(p[0].enabled, false);
    p[1].click();
    assert.deepEqual(calls.pop(), ['resume']);
    const all = items(paused({ pause: { scope: 'all', until: null, openEnd: true, since: null, by: null, byMe: false }, may: { ...MAY, pause: false, reason: 'paused_for_all' } }));
    assert.deepEqual(all.map((i) => i.label), ['dnsProtect.tray.paused']);
    // "Internet pausiert" (Familie): a grey line under the state, no "unterbrechen"
    const INTERNET = { paused: true, until: '2026-11-12T14:33:00.000Z', remainingSeconds: 2700 };
    const ip = items(status({ internet: { ...INTERNET }, may: { ...MAY, pause: false, durations: [], reason: 'internet_paused' } }));
    assert.equal(ip.length, 2);
    assert.equal(ip[0].label, 'dnsProtect.tray.active');
    assert.match(ip[1].label, /^dnsProtect\.tray\.internetPaused\(\d\d:33\)$/);
    assert.equal(ip[1].enabled, false);
    // paused before the internet pause began: the state, the internet line, "wieder einschalten"
    const pip = items(paused({ internet: { ...INTERNET } }));
    assert.deepEqual(pip.map((i) => i.label.replace(/\(.*\)$/, '')), ['dnsProtect.tray.pausedUntil', 'dnsProtect.tray.internetPaused', 'dnsProtect.tray.resume']);
    // fallback: one line; not filtered: one line; nothing while there is no DNS protection
    assert.deepEqual(items(fallback()).map((i) => [i.label, i.enabled]), [['dnsProtect.tray.fallback', false]]);
    assert.deepEqual(items(status({ state: 'unfiltered' })).map((i) => i.label), ['dnsProtect.tray.unfiltered']);
    assert.deepEqual(items(status({ state: 'starting' })), []);
    assert.deepEqual(items(null), []);
    assert.deepEqual(items(status(), { state: 'unavailable' }), []);
    assert.deepEqual(dns.dnsProtectMenuItems({ snapshot: null, t, pause() {}, resume() {} }), []);
  });
});

describe('DnsProtectService', () => {
  it('older server, no plugin, no token: no DNS protection and no error', async () => {
    for (const [answer, reason] of [
      [{ ok: true, permissions: {} }, 'old_server'],
      [{ ok: true, permissions: {}, vpnDns: null }, 'none'],
      [refusal(401, 'unauthorized'), 'auth'],
      [refusal(404, 'http_404'), 'old_server'],
      [new MessengerError('not configured', { code: 'not_configured' }), 'not_configured'],
    ]) {
      const { s, api } = service({ [`GET ${dns.PERMISSIONS_PATH}`]: answer });
      const snap = await s.check();
      assert.deepEqual([snap.state, snap.reason, snap.plugin, snap.data], ['unavailable', reason, null, null], reason);
      assert.equal(api.calls.length, 1);
      assert.equal(s.available(), false);
      await assert.rejects(s.pause({ minutes: 5 }), (e) => e.code === 'unavailable');
    }
  });

  it('the plugin named by permissions is asked, in the app\'s language', async () => {
    const { s, api } = service({ [`GET ${dns.PERMISSIONS_PATH}`]: { ok: true, vpnDns: { plugin: 'other-dns', state: 'filtering' } } });
    const events = [];
    s.on('change', (x) => events.push(x));
    await s.check();
    // another plugin id → another base: the fake answers 404 → no DNS protection
    assert.deepEqual(api.calls.at(-1).slice(0, 2), ['GET', '/api/v1/client/plugins/other-dns/api/status']);
    assert.deepEqual([s.snapshot().state, s.snapshot().reason], ['unavailable', 'not_found']);

    const ok = service();
    const snap = await ok.s.check();
    assert.deepEqual(ok.api.calls.map((c) => [c[0], c[1], c[3]]), [['GET', dns.PERMISSIONS_PATH, undefined], ['GET', 'status', { lang: 'de' }]]);
    assert.deepEqual([snap.state, snap.plugin, snap.filter, snap.stale, snap.error, snap.fetchedAt], ['available', PLUGIN, 'filtering', false, null, NOW]);
    assert.equal(snap.data.state, 'active');
    assert.equal(snap.data.counters.blocked, 318);
  });

  it('pause, "+30 Min." and resume take the status of the answer', async () => {
    const { s, api, asked } = service({
      'POST pause': (body) => ({ ok: true, pause: PAUSE, status: paused(body.extend ? { pause: { ...PAUSE, until: '2026-11-12T14:42:00.000Z' } } : {}) }),
      'POST resume': { ok: true, resumed: true, status: status() },
    });
    await s.check();
    const changes = [];
    s.on('change', (x) => changes.push(x.data.state));
    const r = await s.pause({ minutes: 30 });
    assert.deepEqual(api.calls.at(-1), ['POST', 'pause', { minutes: 30 }, { lang: 'de' }]);
    assert.deepEqual([r.ok, r.snapshot.data.state, r.snapshot.data.pause.until], [true, 'paused', ms('2026-11-12T14:12:00Z')]);
    assert.equal((await s.pause({ extend: 30 })).snapshot.data.pause.until, ms('2026-11-12T14:42:00Z'));
    const back = await s.resume();
    assert.deepEqual([back.resumed, back.snapshot.data.state], [true, 'active']);
    assert.deepEqual(api.calls.at(-1).slice(0, 3), ['POST', 'resume', {}]);
    assert.deepEqual(changes, ['paused', 'paused', 'active']);
    assert.equal(asked('GET status'), 1); // no second call after a change
    await assert.rejects(s.pause({ minutes: 30, forever: true }), (e) => e.code === 'invalid');
    api.routes['POST resume'] = { ok: true, resumed: false, status: status() };
    assert.equal((await s.resume()).resumed, false);
  });

  it('a refusal carries the plugin\'s sentence and reloads the status', async () => {
    const { s, api, asked } = service({
      'POST pause': refusal(403, 'not_allowed', { reason: 'profile', error: 'Für dein Profil hat der Admin das Unterbrechen gesperrt.' }),
    });
    await s.check();
    api.routes['GET status'] = status({ may: { ...MAY, pause: false, reason: 'profile' } });
    await assert.rejects(s.pause({ minutes: 5 }), (e) => e.code === 'not_allowed' && e.status === 403 && e.body.reason === 'profile' && /Profil/.test(e.message));
    await new Promise((r) => setImmediate(r));
    assert.equal(asked('GET status'), 2);
    assert.equal(s.snapshot().data.may.reason, 'profile');
    api.routes['POST pause'] = refusal(403, 'forever_not_allowed');
    await assert.rejects(s.pause({ forever: true }), (e) => e.code === 'forever_not_allowed');
    // a wrong body is the app's mistake: nothing to reload
    await new Promise((r) => setImmediate(r));
    const before = asked('GET status');
    api.routes['POST pause'] = refusal(400, 'invalid', { detail: 'minutes' });
    await assert.rejects(s.pause({ minutes: 5 }), (e) => e.code === 'invalid');
    await new Promise((r) => setImmediate(r));
    assert.equal(asked('GET status'), before);
  });

  it('the plugin gone or switched off: no card; the plugin in trouble: the last answer', async () => {
    for (const [err, reason] of [
      // a server before 1.301.0: the core's 404 without reason and text
      [refusal(404, 'not_found'), 'not_found'],
      // from 1.301.0: the core says so
      [refusal(404, 'not_found', { reason: 'plugin_unavailable' }), 'not_found'],
      [refusal(404, 'not_found', { reason: 'plugin_unavailable', error: 'Plugin not available' }), 'not_found'],
      [refusal(501, 'unsupported'), 'unsupported'],
      [refusal(409, 'off'), 'off'],
      [refusal(403, 'no_user'), 'no_user'],
    ]) {
      const { s, api } = service();
      await s.check();
      api.routes['GET status'] = err;
      const snap = await s.refresh();
      assert.deepEqual([snap.state, snap.reason, snap.data, snap.plugin], ['unavailable', reason, null, null], reason);
      // … and a change that meets it says the same
      const c = service({ 'POST pause': err });
      await c.s.check();
      await assert.rejects(c.s.pause({ minutes: 5 }));
      assert.equal(c.s.snapshot().state, 'unavailable');
    }
    for (const err of [refusal(502, 'plugin_error'), refusal(503, 'not_running'), refusal(504, 'timeout'), refusal(503, 'unavailable'), refusal(429, 'rate_limited'), new MessengerError('network error', { code: 'network' })]) {
      const { s, api } = service();
      await s.check();
      api.routes['GET status'] = err;
      const snap = await s.refresh();
      assert.deepEqual([snap.state, snap.stale, snap.error, snap.data.state], ['available', true, err.code, 'active'], err.code);
      api.routes['GET status'] = paused();
      assert.deepEqual([(await s.refresh()).stale, s.snapshot().error, s.snapshot().data.state], [false, null, 'paused']);
    }
    // the plugin's own 404 (with its sentence): the protection is still there, the status is asked again
    const own = refusal(404, 'not_found', { error: 'Dieses Gerät kennt der DNS-Schutz nicht.' });
    assert.equal(dns.pluginGone(own), false);
    const p = service({ 'POST pause': own });
    await p.s.check();
    const before = p.asked('GET status');
    await assert.rejects(p.s.pause({ minutes: 5 }), (e) => e.message === 'Dieses Gerät kennt der DNS-Schutz nicht.');
    await new Promise((r) => setImmediate(r));
    assert.equal(p.s.snapshot().state, 'available');
    assert.equal(p.asked('GET status'), before + 1);
    const g = service();
    await g.s.check();
    g.api.routes['GET status'] = own;
    const kept = await g.s.refresh();
    assert.deepEqual([kept.state, kept.stale, kept.error], ['available', true, 'not_found']);
    for (const e of [null, refusal(403, 'forbidden'), refusal(404, 'not_found', { error: '   ' })]) assert.equal(dns.pluginGone(e), !!e && e.status === 404, String(e && e.code));
    // trouble before the first answer: the card says "not reachable"
    const first = service({ 'GET status': refusal(503, 'not_running') });
    const snap = await first.s.check();
    assert.deepEqual([snap.state, snap.data, snap.stale, snap.error], ['available', null, false, 'not_running']);
    // an answer the app does not understand is trouble, not a state
    const odd = service({ 'GET status': { ok: true, state: 'brand_new' } });
    assert.equal((await odd.s.check()).error, 'bad_response');
  });

  it('no network at the start is an error that is asked again; a card that was there stays', async () => {
    const { s, api } = service({ [`GET ${dns.PERMISSIONS_PATH}`]: new MessengerError('network error', { code: 'network' }) });
    assert.deepEqual([(await s.check()).state, s.snapshot().reason], ['error', 'network']);
    api.routes[`GET ${dns.PERMISSIONS_PATH}`] = PERMS;
    assert.equal((await s.check()).state, 'available');
    api.routes[`GET ${dns.PERMISSIONS_PATH}`] = refusal(502, 'http_502');
    const snap = await s.check();
    assert.deepEqual([snap.state, snap.data.state], ['available', 'active']);
  });

  it('"outage" once when the filter goes from running to the fallback', async () => {
    const { s, api } = service();
    const outages = [];
    s.on('outage', (o) => outages.push(o));
    await s.check();
    api.routes['GET status'] = fallback();
    const snap = await s.refresh();
    assert.deepEqual([snap.filter, snap.data.state], ['fallback', 'fallback']);
    assert.deepEqual(outages, [{ since: ms('2026-11-12T13:31:00Z') }]);
    await s.refresh();
    assert.equal(outages.length, 1);
    api.routes['GET status'] = status();
    await s.refresh();
    api.routes['GET status'] = fallback();
    await s.refresh();
    assert.equal(outages.length, 2);

    // already down when the app starts: shown, not announced
    const down = service({ [`GET ${dns.PERMISSIONS_PATH}`]: { ok: true, vpnDns: { plugin: PLUGIN, state: 'fallback' } }, 'GET status': fallback() });
    const seen = [];
    down.s.on('outage', (o) => seen.push(o));
    assert.equal((await down.s.check()).filter, 'fallback');
    assert.deepEqual(seen, []);
  });

  it('asks again: 45 s while watched, 5 min otherwise, shortly after the end of a pause', async () => {
    const timers = [];
    const realSet = global.setTimeout;
    const realClear = global.clearTimeout;
    global.setTimeout = (fn, delay) => { const h = { fn, delay, unref() {} }; timers.push(h); return h; };
    global.clearTimeout = (h) => { const i = timers.indexOf(h); if (i >= 0) timers.splice(i, 1); };
    try {
      const pc = new EventEmitter();
      const { s, api, asked, tick } = service({}, { pushClient: pc });
      s.start();
      await s.check();
      assert.deepEqual(timers.map((x) => x.delay), [DnsProtectService.DEFAULT_TIMING.idleMs]);
      s.watch(true);
      assert.deepEqual(timers.map((x) => x.delay), [DnsProtectService.DEFAULT_TIMING.pollMs]);
      // a pause that ends before the next question: asked 2 s after its end
      api.routes['GET status'] = paused({ pause: { ...PAUSE, until: '2026-11-12T13:49:00.000Z' } });
      s.watch(false);
      await s.refresh();
      assert.deepEqual(timers.map((x) => x.delay), [60000 + 2000]);
      // one that runs longer: the usual interval
      api.routes['GET status'] = paused();
      await s.refresh();
      assert.deepEqual(timers.map((x) => x.delay), [DnsProtectService.DEFAULT_TIMING.idleMs]);
      // "Internet pausiert" that ends before the next question: asked 2 s after its end, too
      api.routes['GET status'] = status({ internet: { paused: true, until: '2026-11-12T13:50:00.000Z', remainingSeconds: 120 }, may: { ...MAY, pause: false, durations: [], reason: 'internet_paused' } });
      await s.refresh();
      assert.deepEqual(timers.map((x) => x.delay), [120000 + 2000]);
      // 429 stretches the interval
      api.routes['GET status'] = refusal(429, 'rate_limited');
      s.watch(true);
      tick(60000);
      await s.refresh();
      assert.deepEqual(timers.map((x) => x.delay), [DnsProtectService.DEFAULT_TIMING.pollMs * 2]);
      // the timer asks the status
      api.routes['GET status'] = status();
      const before = asked('GET status');
      await timers[0].fn();
      await new Promise((r) => setImmediate(r));
      assert.equal(asked('GET status'), before + 1);
      // shown again after a while: asked at once
      s.watch(false);
      tick(10 * 60000);
      s.watch(true);
      await new Promise((r) => setImmediate(r));
      assert.equal(asked('GET status'), before + 2);
      // a push reconnect asks permissions again
      const perms = asked(`GET ${dns.PERMISSIONS_PATH}`);
      pc.emit('hello');
      await new Promise((r) => setImmediate(r));
      assert.equal(asked(`GET ${dns.PERMISSIONS_PATH}`), perms + 1);
      // the plugin gone (the core's 404): permissions at once, then after 1 min while it still names the plugin
      api.routes['GET status'] = refusal(404, 'not_found', { reason: 'plugin_unavailable' });
      await s.refresh();
      assert.deepEqual(timers.map((x) => x.delay), [0]);
      await timers[0].fn();
      await new Promise((r) => setImmediate(r));
      assert.deepEqual(timers.map((x) => x.delay), [DnsProtectService.DEFAULT_TIMING.goneMinMs]);
      api.routes['GET status'] = status();
      // no DNS protection: permissions again after 10 min, no status timer
      api.routes[`GET ${dns.PERMISSIONS_PATH}`] = { ok: true, vpnDns: null };
      await s.check();
      assert.deepEqual(timers.map((x) => x.delay), [DnsProtectService.DEFAULT_TIMING.recheckMs]);
      s.stop();
      assert.deepEqual(timers, []);
      assert.equal(pc.listenerCount('hello'), 0);
    } finally {
      global.setTimeout = realSet;
      global.clearTimeout = realClear;
    }
  });

  it('another server or token: the old state is gone', async () => {
    const { s, api } = service();
    await s.check();
    api.key = 'https://other.example\ntoken';
    api.routes[`GET ${dns.PERMISSIONS_PATH}`] = { ok: true, permissions: {} };
    const changes = [];
    s.on('change', (x) => changes.push(x.state));
    const snap = await s.resetForNewServer();
    assert.deepEqual([snap.state, snap.data], ['unknown', null]);
    assert.deepEqual([(await s.check()).state, s.snapshot().reason], ['unavailable', 'old_server']);
    assert.deepEqual(changes, ['unknown', 'unavailable']);
  });
});

describe('at home without the VPN (plugin 1.4.0)', () => {
  const LAN = { Ethernet: [{ address: '192.168.1.23', family: 'IPv4', internal: false }] };
  const HOME = (o = {}) => ({ state: 'ready', device: { id: 71, name: 'Annas PC' }, mode: 'allow', reason: null, recent: true, choices: [{ for: 15, minutes: 15 }], danger: false, running: [{ id: 7, domain: 'shop.example', device: 'Annas PC', until: '2026-11-12T14:00:00.000Z' }], asks: [], ...o });
  const VPN = { mode: 'allow', recent: true, choices: [{ for: 60 }], running: [{ id: 7, domain: 'vpn.example', peerId: 21, until: '2026-11-12T14:00:00.000Z' }], inbox: [{ id: 3, domain: 'spiele.example', state: 'open', name: 'Mia', device: { homeDevice: 72, name: 'Mias Tablet' }, can: 'allow' }], children: [] };
  const PROOF = { ok: true, nonce: 'n'.repeat(43), urls: ['https://192.168.1.5:8444/home-proof'], tlsSha256: 'a'.repeat(64), seconds: 60 };
  const at = (home, more = {}, opts = {}) => service({ 'GET status': status({ pages: VPN, home }), ...more }, { getInterfaces: () => LAN, ...opts });

  it('the own part is the one of the home network, the children stay; each call goes where it belongs', async () => {
    const back = { ok: true, status: status({ pages: VPN, home: HOME() }) };
    const { s, api } = at(HOME(), { 'GET pages/home-recent': { ok: true, entries: [{ domain: 'shop.example', can: 'allow' }] }, 'POST pages/home-check': { ok: true, page: { domain: 'shop.example', can: 'allow', device: { id: 71 } } },
      'POST pages/home-allow': back, 'POST pages/home-end': back, 'POST pages/end': back, 'POST pages/allow': back, 'POST pages/answer': back });
    const { data } = await s.check();
    assert.deepEqual(data.home, { state: 'ready', device: 'Annas PC', mode: 'allow', reason: null, problem: null });
    assert.deepEqual([data.pages.choices.map((c) => c.for), data.pages.running.map((g) => [g.domain, g.home]), data.pages.inbox.map((a) => a.device)], [[15], [['shop.example', true]], [{ peerId: null, name: 'Mias Tablet' }]]);
    assert.equal((await s.recentPages()).entries.length, 1);
    assert.equal((await s.checkPage({ domain: 'shop.example' })).page.can, 'allow');
    await s.changePage('allow', { domain: 'https://shop.example/x?code=1', for: 15 });
    assert.deepEqual(api.calls.at(-1).slice(0, 3), ['POST', 'pages/home-allow', { domain: 'shop.example', for: 15 }]);
    await s.changePage('allow', { domain: 'shop.example', for: 15, peerId: 30 }); // for a child, in the VPN
    await s.changePage('end', { id: 7, home: true });
    await s.changePage('end', { id: 7 });
    await s.changePage('answer', { id: 3, allow: true, for: 15 });
    assert.deepEqual(api.calls.slice(-4).map((c) => c[1]), ['pages/allow', 'pages/home-end', 'pages/end', 'pages/answer']);
  });

  it('in the VPN, away, an older plugin or an unknown state: as before', async () => {
    for (const home of [undefined, null, 'x', { state: 'weird' }]) {
      const d = dns.normalizeStatus(status({ pages: VPN, home }));
      assert.deepEqual([d.home, d.pages.running[0].domain, d.pages.running[0].home], [null, 'vpn.example', undefined]);
    }
    // not ready yet: nothing can be done, but the app knows what it will be (a child asks the parents)
    for (const [mode, reason] of [['allow', null], ['ask', null], [null, 'children'], [null, 'profile'], [null, 'admins_only']]) {
      const d = dns.normalizeStatus(status({ home: HOME({ state: 'unassigned', mode, reason }) }));
      assert.deepEqual([d.home, d.pages.mode, d.pages.running], [{ state: 'unassigned', device: null, mode, reason }, null, []]);
    }
  });

  it('proves which PC it is: only while the card is shown, once a minute, then the status again', async () => {
    const sent = [];
    const { s, api, asked, tick } = at(HOME({ state: 'prove' }), { 'POST pages/home-prove': PROOF }, { prove: async (p) => { sent.push(p); api.routes['GET status'] = status({ home: HOME() }); return 'ok'; } });
    await s.check();
    assert.deepEqual([sent, asked('POST pages/home-prove')], [[], 0]);
    s._started = true; s._watched = true;
    await s.refresh();
    assert.equal(await s.prove(), 'ok'); // the one under way
    assert.deepEqual([sent.length, asked('POST pages/home-prove'), s.snapshot().data.home.state], [1, 1, 'ready']);
    assert.deepEqual(sent[0], { nonce: PROOF.nonce, urls: PROOF.urls, tlsSha256: PROOF.tlsSha256 });
    assert.ok(!JSON.stringify(s.snapshot()).includes(PROOF.nonce));
    // it does not work: why is in the snapshot, and the gateway is left alone for a minute
    api.routes['GET status'] = status({ home: HOME({ state: 'prove' }) });
    s.sendProof = async () => 'unsure';
    tick(61000); await s.refresh(); await s._proof.running;
    assert.equal(s.snapshot().data.home.problem, 'unsure');
    await s.refresh();
    assert.equal(asked('POST pages/home-prove'), 2);
    api.routes['POST pages/home-prove'] = refusal(409, 'gateway_old');
    assert.equal(await s.prove(), 'failed');
    s.stop();
  });

  it('another account does not see what the gateway said about the one before and asks at once; a clock set back stops nothing', async () => {
    let answer;
    const { s, api, asked, tick } = at(HOME({ state: 'prove' }), { 'POST pages/home-prove': PROOF }, { prove: () => new Promise((r) => { answer = r; }) });
    await s.check();
    s._started = true; s._watched = true;
    await s.refresh();
    const first = s.prove();
    await new Promise((r) => setImmediate(r));
    const old = answer;
    api.key = 'https://other.example\ntoken';
    await s.check();
    await new Promise((r) => setImmediate(r));
    assert.equal(asked('POST pages/home-prove'), 2, 'the other one asks for itself');
    old('behind_router');
    assert.equal(await first, 'failed');
    assert.equal(s.snapshot().data.home.problem, null);
    answer('unsure');
    await s.prove();
    assert.equal(s.snapshot().data.home.problem, 'unsure');
    tick(-3600_000);
    await s.refresh();
    assert.equal(asked('POST pages/home-prove'), 3);
    s.stop();
  });

  it('asks for the PC and takes it back', async () => {
    const st = (state) => ({ ok: true, status: status({ home: HOME({ state }) }) });
    const { s, api } = at(HOME({ state: 'unassigned' }), { 'POST pages/home-request': st('requested'), 'POST pages/home-withdraw': st('unassigned') });
    await s.check();
    assert.equal((await s.changePage('request')).snapshot.data.home.state, 'requested');
    assert.equal((await s.changePage('withdraw')).snapshot.data.home.state, 'unassigned');
    assert.deepEqual(api.calls.at(-1).slice(0, 3), ['POST', 'pages/home-withdraw', {}]);
  });
});

describe('one page for a while (plugin 1.3.0)', () => {
  const GRANT = { id: 7, domain: 'Shop.Example', peerId: 21, device: 'Annas Laptop', since: '2026-11-12T13:00:00.000Z', until: '2026-11-12T14:00:00.000Z', remainingSeconds: 3600, danger: false, by: { userId: 2, name: 'Anna' }, byMe: true };
  const ASK = { id: 3, domain: 'spiele.example', list: 'ads', state: 'open', at: '2026-11-12T13:40:00.000Z', expiresAt: '2026-11-12T15:40:00.000Z', device: { peerId: 30, name: 'Mias Tablet' }, userId: 5, name: 'Mia', by: null, until: null, can: 'allow', danger: false };
  const PAGES = { mode: 'allow', reason: null, recent: true, danger: false, choices: [{ for: 15, minutes: 15 }, { for: 60, minutes: 60 }, { for: 'morning', until: '2026-11-13T06:00:00.000Z' }], running: [GRANT], asks: [], inbox: [ASK], children: [{ userId: 5, name: 'Mia', devices: [{ peerId: 30, name: 'Mias Tablet' }], running: [] }] };

  it('status.pages: missing or null is "not offered"; only known fields and clean names', () => {
    assert.equal(dns.normalizeStatus(status()).pages, null);
    assert.equal(dns.normalizeStatus(status({ pages: null })).pages, null);
    const p = dns.normalizeStatus(status({ pages: { ...PAGES, mode: 'all', reason: 'x', choices: [{ for: 90 }, ...PAGES.choices], running: [GRANT, { ...GRANT, domain: '<b>' }, { ...GRANT, until: 'x' }, null] } })).pages;
    assert.deepEqual([p.mode, p.reason, p.choices.map((c) => c.for), p.running.length, p.running[0].domain], [null, null, [15, 60, 'morning'], 1, 'shop.example']);
    assert.deepEqual([p.inbox[0].name, p.inbox[0].device.name, p.children[0].devices[0].peerId], ['Mia', 'Mias Tablet', 30]);
    const inbox = (o) => dns.normalizeStatus(status({ pages: { ...PAGES, inbox: [{ ...ASK, ...o }] } })).pages.inbox[0];
    assert.deepEqual([inbox({}).can, inbox({ danger: true }).can, inbox({ danger: true }).danger, inbox({ can: 'wait' }).can, inbox({ can: undefined }).can, inbox({ can: 'x' }).can], ['allow', 'no', true, 'wait', 'no', 'no'], 'only an explicit allow offers it');
    assert.equal(dns.normalizeStatus(status({ may: { ...MAY, pause: false, reason: 'children' } })).may.reason, 'children');
  });

  it('bodies: only the known fields, nothing half', () => {
    assert.deepEqual(dns.pageBody('allow', { domain: ' https://shop.example/x ', for: 60, x: 1 }), { domain: 'shop.example', for: 60 });
    for (const x of ['https://me:geheim@shop.example:8443/reset?code=geheim#geheim', 'shop.example?code=geheim', ' shop.example/geheim ', 'shop.example\\geheim', 'https://shop.example\\@andere.example', 'https://shop.example?x=@andere.example']) assert.deepEqual(dns.pageBody('check', { domain: x }), { domain: 'shop.example' }, x);
    assert.deepEqual(dns.pageBody('allow', { domain: 'a.example', peerId: 30, danger: true, for: 60 }), { domain: 'a.example', peerId: 30, danger: true });
    assert.deepEqual(dns.pageBody('answer', { id: 3, allow: false, for: 15 }), { id: 3, allow: false });
    assert.deepEqual(dns.pageBody('answer', { id: 3, allow: true, for: 'morning' }), { id: 3, allow: true, for: 'morning' });
    for (const [op, a] of [['allow', { domain: 'a.example' }], ['allow', { domain: 'a.example', for: 90 }], ['allow', { for: 60 }], ['ask', { domain: '' }], ['ask', { domain: 'x'.repeat(2001) }], ['ask', { domain: 'a.example', peerId: 'x' }], ['end', {}], ['answer', { id: 3 }], ['answer', { id: 3, allow: 1 }], ['drop', { domain: 'a.example' }], ['check', null]]) assert.equal(dns.pageBody(op, a), null, op + JSON.stringify(a));
  });

  it('what was last blocked goes to the one who asks and stays nowhere', async () => {
    const { s } = service({ 'GET status': status({ pages: PAGES }), 'GET pages/recent': { ok: true, entries: [{ domain: 'Geheim.Example', agoSeconds: 20, list: 'ads', can: 'allow', asked: null }, { domain: 'x.example', can: 'later' }, { domain: 'nicht gut' }] } });
    const seen = [];
    s.on('change', (x) => seen.push(x));
    await s.check();
    const r = await s.recentPages();
    assert.deepEqual(r.entries.map((e) => [e.domain, e.can]), [['geheim.example', 'allow'], ['x.example', 'no']]);
    assert.ok(!JSON.stringify([seen, s.snapshot()]).includes('geheim'));
  });

  it('open, end, ask, answer take the status of the answer; a refusal carries its sentence', async () => {
    const { s, api } = service({
      'GET status': status({ pages: { ...PAGES, running: [] } }),
      'POST pages/check': { ok: true, page: { domain: 'shop.example', blocked: true, danger: false, alwaysBlocked: false, list: 'ads', can: 'allow', device: { peerId: 21, name: 'Annas Laptop' } } },
      'POST pages/allow': { ok: true, grant: { ...GRANT, stronger: 'schedule' }, status: status({ pages: PAGES }) },
      'POST pages/end': { ok: true, ended: true, status: status({ pages: { ...PAGES, running: [] } }) },
      'POST pages/answer': refusal(409, 'ask_answered', { error: 'Ben hat schon geantwortet.' }),
    });
    await s.check();
    assert.equal((await s.checkPage({ domain: 'shop.example' })).page.can, 'allow');
    const a = await s.changePage('allow', { domain: 'shop.example', for: 60 });
    assert.deepEqual([a.stronger, a.snapshot.data.pages.running.length], [true, 1]);
    assert.deepEqual(api.calls.at(-1).slice(0, 3), ['POST', 'pages/allow', { domain: 'shop.example', for: 60 }]);
    s._started = true;
    s._data.pages.running[0].until = s._data.serverTime + 30000;
    s._schedulePoll();
    assert.ok(s._pollTimer._idleTimeout <= 32000, 'asked shortly after the page ends, not after 5 min');
    assert.equal((await s.changePage('end', { id: 7 })).snapshot.data.pages.running.length, 0);
    await assert.rejects(s.changePage('answer', { id: 3, allow: true }), (e) => e.code === 'ask_answered' && /Ben/.test(e.message));
    for (const op of ['recent', 'check', '../pause', undefined]) await assert.rejects(s.changePage(op, { domain: 'a.example', for: 60 }), (e) => e.code === 'invalid');
    s.stop();
  });
});

describe('dnsprotect:* IPC', () => {
  function register(s) {
    const handlers = {};
    const sent = [];
    const win = { isDestroyed: () => false, webContents: { send: (ch, p) => sent.push([ch, p]) } };
    registerBaseHandlers({ handle: (c, fn) => { handlers[c] = fn; }, on() {} }, {
      app: { getVersion: () => '1.0.0' }, dialog: {}, getMainWindow: () => win, store: { get() {}, set() {}, store: {} },
      wgService: {}, apiClient: {}, killSwitch: {}, log, connectTunnel() {}, disconnectTunnel() {}, toggleKillSwitch() {},
      installUpdate() {}, getTunnelState: () => ({}), wgConfigFile: 'wg.conf', ...(s ? { dnsProtect: s } : {}),
    });
    return { handlers, sent };
  }

  it('channels, argument checks and the event', async () => {
    const { s, api } = service({
      'POST pause': (body) => (body.forever ? refusal(403, 'not_allowed', { reason: 'profile', error: 'Gesperrt.' }) : { ok: true, pause: PAUSE, status: paused() }),
      'POST resume': { ok: true, resumed: true, status: status() },
    });
    const { handlers, sent } = register(s);
    for (const ch of ['dnsprotect:status', 'dnsprotect:check', 'dnsprotect:refresh', 'dnsprotect:pause', 'dnsprotect:resume', 'dnsprotect:watch', 'dnsprotect:prove', 'dnsprotect:pages-recent', 'dnsprotect:pages-check', 'dnsprotect:pages-change']) assert.ok(handlers[ch], ch);
    assert.equal(handlers['dnsprotect:status']().state, 'unknown');
    assert.equal((await handlers['dnsprotect:check']()).state, 'available');
    assert.equal(sent.at(-1)[0], 'dnsprotect:change');
    assert.equal((await handlers['dnsprotect:refresh']()).data.state, 'active');
    const p = await handlers['dnsprotect:pause'](null, { minutes: 30, peerId: 99, all: true });
    assert.deepEqual([p.ok, p.snapshot.data.state], [true, 'paused']);
    // only the three ways reach the server — no target
    assert.deepEqual(api.calls.at(-1).slice(0, 3), ['POST', 'pause', { minutes: 30 }]);
    assert.equal(sent.at(-1)[1].data.state, 'paused');
    for (const bad of [null, {}, { minutes: '30' }, { minutes: 5, extend: 30 }]) assert.equal((await handlers['dnsprotect:pause'](null, bad)).code, 'invalid');
    assert.deepEqual(await handlers['dnsprotect:pause'](null, { forever: true }), { ok: false, code: 'not_allowed', error: 'Gesperrt.', status: 403, reason: 'profile' });
    assert.equal((await handlers['dnsprotect:resume']()).resumed, true);
    assert.equal((await handlers['dnsprotect:pages-change'](null, { op: 'pause', minutes: 5 })).code, 'invalid');
    assert.equal((await handlers['dnsprotect:pages-check'](null, {})).code, 'invalid');
    assert.deepEqual(await handlers['dnsprotect:watch'](null, { on: true }), { ok: true });
  });

  it('no service → no dnsprotect:* channels', () => {
    assert.ok(!Object.keys(register(null).handlers).some((c) => c.startsWith('dnsprotect:')));
  });
});

describe('i18n dnsProtect.* (de / en)', () => {
  function flatten(obj, prefix = '', out = {}) {
    for (const [k, v] of Object.entries(obj)) {
      const key = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, key, out);
      else out[key] = String(v);
    }
    return out;
  }
  const placeholders = (s) => [...String(s).matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]).sort();

  it('same keys and placeholders, no empty strings', () => {
    const d = flatten(de.dnsProtect, 'dnsProtect');
    const e = flatten(en.dnsProtect, 'dnsProtect');
    assert.deepEqual(Object.keys(d).filter((k) => !(k in e)), []);
    assert.deepEqual(Object.keys(e).filter((k) => !(k in d)), []);
    for (const k of Object.keys(d)) {
      assert.deepEqual(placeholders(e[k]), placeholders(d[k]), k);
      assert.ok(d[k].trim() && e[k].trim(), k);
    }
    assert.equal(d['dnsProtect.title'], 'DNS-Schutz');
    assert.equal(d['dnsProtect.tray.fallback'], 'DNS-Schutz: ausgefallen (ungefiltert)');
  });

  it('a text for every duration and every reason the card explains', () => {
    const d = flatten(de.dnsProtect, 'dnsProtect');
    for (const m of dns.DURATIONS) {
      assert.ok(d[`dnsProtect.dur.${m}`], `dur ${m}`);
      assert.ok(d[`dnsProtect.tray.minutes.${m}`], `tray ${m}`);
    }
    for (const r of ['profile', 'admins_only', 'internet_paused', 'children']) assert.ok(d[`dnsProtect.banner.${r}`], r);
    for (const k of ['banner.internetTitle', 'banner.internetText', 'tray.internetPaused', 'profile.home']) assert.ok(d[`dnsProtect.${k}`], k);
    for (const s of ['active', 'paused', 'fallback', 'unfiltered', 'starting']) assert.ok(d[`dnsProtect.chip.${s}`], s);
  });
});
