'use strict';

// Fernzugriff stage 2 (the Windows switch): RemoteHost registers the PC with the plugin, shows codes,
// asks the person here, opens 3389 per session for exactly one address and reports it.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const RemoteHost = require('../src/services/remote-host');
const RemoteHostApi = require('../src/services/remote-host-api');
const RdpSessionFirewall = require('../src/system/rdp-session-firewall');
const WindowsRdpInfo = require('../src/system/windows-rdp-info');

const KEY = 'fw_abcdefghijklmnop';
const RQ = 'rq_abcdefghijklmnop';

const ME = { server: '0123456789abcdef', installation: null, user: 3, name: 'Marc' };
const memStore = (init = {}) => { const d = new Map(Object.entries(init)); return { d, get: (k) => d.get(k), set: (k, v) => d.set(k, v) }; };

function fakeApi(over = {}) {
  const calls = [];
  let n = 0;
  const api = {
    calls,
    access: () => 'a',
    person: async () => ME,
    register: async (b) => { calls.push(['register', b]); return { host: { deviceId: 100001, shareMode: 'code', allowOpen: true, state: 'ready' }, codeRequired: true }; },
    state: async (b) => { calls.push(['state', b]); return { shareMode: 'code', allowOpen: true, pending: [] }; },
    share: async (m) => { calls.push(['share', m]); return { shareMode: m }; },
    unregister: async () => { calls.push(['unregister']); return { removed: true }; },
    code: async () => { n++; calls.push(['code']); return { code: `482-913-07${n}`, expiresAt: new Date(Date.now() + 600000).toISOString() }; },
    decide: async (id, d, m) => { calls.push(['decide', id, d, m]); return { request: { id, state: d === 'allow' ? 'allowed' : 'denied' } }; },
    firewallList: async () => { calls.push(['firewallList']); return { open: [] }; },
    firewallReport: async (k, s, r) => { calls.push(['report', k, s, r]); return { ok: true }; },
    ...over,
  };
  return api;
}

function fakeFirewall() {
  const fw = { rules: new Map(), cleaned: 0 };
  fw.open = async (k, ip) => { fw.rules.set(k, ip); };
  fw.close = async (k) => { fw.rules.delete(k); };
  fw.closeAll = async () => { fw.cleaned++; const n = fw.rules.size; fw.rules.clear(); return n; };
  fw.builtInOpen = async () => false;
  return fw;
}

const info = (x = {}) => ({ detect: async () => ({ edition: 'pro', editionId: 'Professional', rdpAvailable: true, rdpEnabled: true, osUser: 'marc', ...x }), enable: async () => {} });

function make(o = {}) {
  let handler = null;
  const timers = [];
  const host = new RemoteHost({
    api: o.api || fakeApi(), firewall: o.firewall || fakeFirewall(), info: o.info || info(), name: 'PC-MARC', appVersion: '1.95.0',
    notificationCenter: { addPushHandler: (h) => { handler = h; return () => {}; } },
    setTimer: (fn, ms) => { const t = { fn, ms }; timers.push(t); return t; }, clearTimer: (t) => { t.cleared = true; },
  });
  const push = (data) => handler.notification({ kind: 'data', topic: RemoteHost.SIGNAL_TOPIC, data });
  const tick = () => new Promise((r) => setImmediate(r));
  return { host, push, tick, timers };
}

test('enable: register, clean rules, code; disable signs off and removes every rule', async () => {
  const api = fakeApi();
  const fw = fakeFirewall();
  const { host } = make({ api, firewall: fw });
  await host.start(false);
  assert.equal(fw.cleaned, 1);
  const s = await host.enable();
  assert.equal(s.status, 'ready');
  assert.equal(s.deviceId, 100001);
  assert.match(s.code, /^\d{3}-\d{3}-\d{3}$/);
  assert.deepEqual(api.calls[0], ['register', { name: 'PC-MARC', edition: 'pro', rdp: { available: true, enabled: true, port: 3389, offered: true }, osUser: 'marc', appVersion: '1.95.0' }]);
  const off = await host.disable();
  assert.equal(off.status, 'off');
  assert.equal(off.code, null);
  assert.ok(api.calls.some((c) => c[0] === 'unregister'));
});

test('Home, no right, a server without the plugin, offline', async () => {
  assert.equal((await make({ info: info({ edition: 'home', rdpAvailable: false }) }).host.enable()).status, 'home');
  const err = (code, status) => async () => { throw new RemoteHostApi.RemoteHostError(code, { code, status }); };
  assert.equal((await make({ api: fakeApi({ register: err('no_share_right', 403) }) }).host.enable()).status, 'no_right');
  assert.equal((await make({ api: fakeApi({ register: err('not_found', 404) }) }).host.enable()).status, 'unavailable');
  const m = make({ api: fakeApi({ register: err('network', null) }) });
  assert.equal((await m.host.enable()).status, 'offline');
  assert.ok(m.timers.some((t) => t.ms === RemoteHost.HEARTBEAT_MS && !t.cleared), 'tries again');
});

test('a request: the dialog, allow with "nur ansehen"; deny gives a new code', async () => {
  const api = fakeApi();
  const { host, push, tick } = make({ api });
  await host.enable();
  const seen = [];
  host.on('request', (r) => seen.push(r));
  assert.equal(push({ type: 'remote.request', requestId: RQ, from: { userId: 3, name: 'Sabine' }, mode: 'control', via: 'browser', expiresAt: new Date(Date.now() + 30000).toISOString() }), 'consumed');
  await tick();
  assert.equal(seen[0].from.name, 'Sabine');
  await host.decide(RQ, 'allow', 'view');
  assert.deepEqual(api.calls.find((c) => c[0] === 'decide'), ['decide', RQ, 'allow', 'view']);
  assert.equal(host.status().request, null);
  const codesBefore = api.calls.filter((c) => c[0] === 'code').length;
  push({ type: 'remote.request', requestId: 'rq_zyxwvutsrqponm', from: { name: 'Tom' }, mode: 'control', via: 'app' });
  await tick();
  await host.decide('rq_zyxwvutsrqponm', 'deny');
  await tick();
  assert.equal(api.calls.filter((c) => c[0] === 'code').length, codesBefore + 1, 'a new code after deny');
  await assert.rejects(host.decide(RQ, 'allow'), (e) => e.code === 'request_expired');
});

test('firewall per session: open for exactly one address, report, close with a new code', async () => {
  const api = fakeApi();
  const fw = fakeFirewall();
  const { host, push, tick } = make({ api, firewall: fw });
  await host.enable();
  push({ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.1', port: 3389, until: new Date(Date.now() + 3600000).toISOString() });
  await tick(); await tick();
  assert.equal(fw.rules.get(KEY), '10.8.0.1');
  assert.deepEqual(api.calls.find((c) => c[0] === 'report'), ['report', KEY, 'open', undefined]);
  assert.equal(host.status().sessions, 1);
  push({ type: 'remote.firewall.close', sessionKey: KEY });
  await tick(); await tick(); await tick();
  assert.equal(fw.rules.size, 0);
  assert.ok(api.calls.some((c) => c[0] === 'report' && c[2] === 'closed'));
  // anything else than an IPv4 address, another port: refused
  push({ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.0/24', port: 3389 });
  await tick(); await tick();
  assert.equal(fw.rules.size, 0);
  assert.ok(api.calls.some((c) => c[0] === 'report' && c[2] === 'failed'));
  // other pushes are not ours
  const other = make();
  assert.equal(other.host._push({ kind: 'data', topic: 'plugin:gatecontrol-gatedrop:received', data: {} }), false);
});

test('the rules still open after a restart of the app come back', async () => {
  const api = fakeApi({ firewallList: async () => ({ open: [{ sessionKey: KEY, allow: '10.8.0.62', port: 3389, until: new Date(Date.now() + 60000).toISOString() }] }) });
  const fw = fakeFirewall();
  const { host } = make({ api, firewall: fw });
  await host.start(true);
  assert.equal(fw.rules.get(KEY), '10.8.0.62');
});

test('session firewall: rule names and arguments, never anything else than an IPv4 address', async () => {
  const runs = [];
  const fw = new RdpSessionFirewall({ netsh: async (a) => { runs.push(a); return { stdout: '' }; }, powershell: async () => ({ stdout: '2\n' }) });
  await fw.open(KEY, '10.8.0.1');
  assert.deepEqual(runs[1], ['advfirewall', 'firewall', 'add', 'rule', `name=GateControl RDP ${KEY}`, 'dir=in', 'action=allow', 'protocol=tcp', 'localport=3389', 'remoteip=10.8.0.1', 'profile=any', 'enable=yes']);
  await assert.rejects(fw.open(KEY, '10.8.0.1 any'));
  await assert.rejects(fw.open('fw_x" & calc', '10.8.0.1'));
  assert.equal(await fw.closeAll(), 2);
  assert.equal(await fw.builtInOpen(), true);
});

test('Windows: edition and Remote Desktop from the registry', async () => {
  assert.equal(WindowsRdpInfo.editionOf('Core'), 'home');
  assert.equal(WindowsRdpInfo.editionOf('CoreSingleLanguage'), 'home');
  assert.equal(WindowsRdpInfo.editionOf('Professional'), 'pro');
  assert.equal(WindowsRdpInfo.editionOf('Enterprise'), 'enterprise');
  assert.equal(WindowsRdpInfo.editionOf('Education'), 'education');
  const reg = async (a) => ({ stdout: a.includes('EditionID') ? '\r\nHKEY…\r\n    EditionID    REG_SZ    Professional\r\n' : '\r\n    fDenyTSConnections    REG_DWORD    0x1\r\n' });
  const d = await new WindowsRdpInfo({ reg, platform: 'win32' }).detect();
  assert.deepEqual([d.edition, d.rdpAvailable, d.rdpEnabled], ['pro', true, false]);
  const added = [];
  await new WindowsRdpInfo({ reg: async (a) => { added.push(a); return { stdout: '' }; }, platform: 'win32' }).enable();
  assert.deepEqual(added[0].slice(-6), ['fDenyTSConnections', '/t', 'REG_DWORD', '/d', '0', '/f']);
});

test('another server or token: the shared screen, the rules and the question of before end, the new one hears nothing of them', async () => {
  const { EventEmitter } = require('node:events');
  const api = fakeApi();
  const fw = fakeFirewall();
  const screen = Object.assign(new EventEmitter(), {
    busy: false, stops: [], starts: 0,
    status: () => null,
    start: async () => { screen.starts++; screen.busy = true; },
    stop: (why) => { screen.busy = false; screen.stops.push(why); screen.emit('session', { state: 'ended', started: null, reason: why }); },
  });
  const host = new RemoteHost({ api, firewall: fw, info: info(), name: 'PC-MARC', screenShare: screen, store: memStore(), setTimer: (fn, ms) => ({ fn, ms }), clearTimer: () => {} });
  api.register = async (b) => { api.calls.push(['register', b]); return { host: { deviceId: 100001, shareMode: 'code', allowOpen: true, state: 'ready', screen: { view: true } } }; };
  api.screenEnd = async (...a) => { api.calls.push(['screenEnd', ...a]); };
  await host.start(true, true);
  await host._signal({ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.5', port: 3389, until: new Date(Date.now() + 60000).toISOString() });
  api.decide = async () => ({ request: { mode: 'view' }, screen: { ref: 'r', wsPath: '/x' } });
  host._ask({ requestId: RQ, from: { name: 'Sabine' }, mode: 'view', kind: 'screen' });
  await host.decide(RQ, 'allow', 'view');
  host._ask({ requestId: `${RQ}2`, from: { name: 'Sabine' }, mode: 'view', kind: 'rdp' });
  assert.deepEqual([screen.busy, fw.rules.size, !!host.status().request], [true, 1, true]);

  api.calls.length = 0;
  api.access = () => 'b'; // the same person
  const s = await host.resetForNewServer();
  assert.deepEqual([screen.busy, screen.stops, fw.rules.size, s.request, s.sessions, s.status, s.enabled], [false, ['switched_off'], 0, null, 0, 'ready', true]);
  assert.deepEqual(api.calls.map((c) => c[0]), ['register', 'firewallList', 'code']);

  // with both switches off nothing is registered
  await host.setScreen(false);
  await host.disable();
  api.calls.length = 0;
  assert.equal((await host.resetForNewServer()).status, 'off');
  assert.deepEqual(api.calls, []);
});

test('another server or token while an answer is on its way: no screen is shown, no rule stays', async () => {
  const { EventEmitter } = require('node:events');
  const api = fakeApi();
  const fw = fakeFirewall();
  const screen = Object.assign(new EventEmitter(), { busy: false, starts: 0, status: () => null, start: async () => { screen.starts++; }, stop: () => {} });
  const host = new RemoteHost({ api, firewall: fw, info: info(), name: 'PC-MARC', screenShare: screen, store: memStore(), setTimer: (fn, ms) => ({ fn, ms }), clearTimer: () => {} });
  await host.start(true, true);
  let go;
  let gate = new Promise((r) => { go = r; });
  api.decide = async () => { await gate; return { request: { mode: 'view' }, screen: { ref: 'r', wsPath: '/x' } }; };
  host._ask({ requestId: RQ, from: { name: 'Sabine' }, mode: 'view', kind: 'screen' });
  const answer = host.decide(RQ, 'allow', 'view');
  await host.resetForNewServer();
  go();
  await answer;
  assert.equal(screen.starts, 0);

  gate = new Promise((r) => { go = r; });
  const open = fw.open;
  fw.open = async (...a) => { await gate; return open(...a); };
  const opening = host._signal({ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.5', port: 3389, until: new Date(Date.now() + 60000).toISOString() });
  await host.resetForNewServer();
  api.calls.length = 0;
  go();
  await opening;
  assert.deepEqual([fw.rules.size, host.status().sessions, api.calls], [0, 0, []]);
});

const settled = () => new Promise((r) => { setImmediate(r); });
function changed({ rdp = true, screen = true, kept = true, person } = {}) {
  const { EventEmitter } = require('node:events');
  const api = fakeApi();
  const store = memStore();
  const share = Object.assign(new EventEmitter(), { busy: false, status: () => null, start: async () => {}, stop: () => {} });
  const pauses = [];
  const make2 = () => {
    const h = new RemoteHost({ api, firewall: fakeFirewall(), info: info(), name: 'PC-MARC', screenShare: share, store, pause: async (ms) => { pauses.push(ms); }, setTimer: (fn, ms) => ({ fn, ms }), clearTimer: () => {} });
    h.off_ = [];
    h.on('switchedOff', (w) => h.off_.push(w));
    return h;
  };
  return { api, store, pauses, make: make2, async run() {
    const host = make2();
    await host.start(rdp, screen);
    await settled();
    if (!kept) store.set(RemoteHost.OWNER_KEY, null);
    api.calls.length = 0;
    api.access = () => 'b';
    api.person = person;
    return { host, s: await host.resetForNewServer() };
  } };
}

test('another access: the switches stay on only for certainly the same person', async () => {
  const I = 'c'.repeat(32);
  const net = () => Object.assign(new Error('x'), { code: 'network' });
  let n = 0;
  for (const [what, o, stays] of [
    ['the same', { person: async () => ({ ...ME }) }, true],
    ['the same, after two tries without an answer', { person: async () => { if (n++ < 2) throw net(); return { ...ME }; } }, true],
    ['another number', { person: async () => ({ ...ME, user: 4 }) }, false],
    ['another name', { person: async () => ({ ...ME, name: 'Anna' }) }, false],
    ['another server', { person: async () => ({ ...ME, server: 'f'.repeat(16) }) }, false],
    ['the installation is new to us, the rest the same', { person: async () => ({ ...ME, installation: I }) }, true],
    ['nobody is told', { person: async () => null }, false],
    ['no such page', { person: async () => { throw Object.assign(new Error('x'), { code: 'not_found' }); } }, false],
    ['never an answer', { person: async () => { throw net(); } }, false],
    ['not kept for whom', { kept: false, person: async () => ({ ...ME }) }, false],
  ]) {
    const c = changed(o);
    const { host, s } = await c.run();
    assert.deepEqual([what, s.enabled, s.screen.enabled, s.status], [what, stays, stays, stays ? 'ready' : 'off']);
    assert.equal(c.api.calls.some((x) => x[0] === 'register'), stays, what);
    assert.deepEqual(host.off_, stays ? [] : [{ rdp: true, screen: true, answered: /^another/.test(what) }], what);
    // the person switches it on again: it is theirs then
    if (!stays) {
      c.api.person = async () => ({ ...ME, user: 9 });
      assert.equal((await host.enable()).status, 'ready');
      await settled();
      assert.deepEqual(c.store.get(RemoteHost.OWNER_KEY), { access: 'b', owner: { ...ME, user: 9 } });
    }
  }
});

test('another access: while it is not known who it is nothing is registered and no request is shown; switched on meanwhile waits', async () => {
  const c = changed();
  const host = c.make();
  await host.start(true, false);
  await settled();
  let go;
  c.api.calls.length = 0;
  c.api.access = () => 'b';
  c.api.person = () => new Promise((r) => { go = r; });
  const reset = host.resetForNewServer();
  await settled();
  assert.equal(host._push({ kind: 'data', topic: RemoteHost.SIGNAL_TOPIC, data: { type: 'remote.request', requestId: RQ } }), 'consumed');
  const on = host.enable();
  await settled();
  assert.deepEqual([c.api.calls, host.status().request, host.status().status], [[], null, 'starting']);
  go({ ...ME, user: 4 });
  await reset;
  const s = await on;
  assert.deepEqual([host.off_, s.enabled, s.status], [[{ rdp: true, screen: false, answered: true }], true, 'ready']);
});

test('a server without the plugin: kept as well for whom it is on', async () => {
  const c = changed();
  c.api.register = async () => { throw Object.assign(new Error('x'), { code: 'not_found' }); };
  const host = c.make();
  assert.equal((await host.start(true, false)).status, 'unavailable');
  await settled();
  c.api.access = () => 'b';
  const s = await host.resetForNewServer();
  assert.deepEqual([s.enabled, s.status, host.off_], [true, 'unavailable', []]);
});

test('the app ended before it was decided: the next start decides', async () => {
  for (const user of [3, 4]) {
    const c = changed();
    const first = c.make();
    await first.start(true, true);
    await settled();
    c.api.access = () => 'b';
    c.api.person = async () => ({ ...ME, user });
    c.api.calls.length = 0;
    const next = c.make();
    const s = await next.start(true, true);
    assert.deepEqual([s.enabled, c.api.calls.some((x) => x[0] === 'register'), next.off_.length], user === 3 ? [true, true, 0] : [false, false, 1]);
  }
  // with the same access nothing is asked, and a start before this was kept goes on
  const c = changed();
  c.api.person = async () => { throw Object.assign(new Error('x'), { code: 'network' }); };
  assert.equal((await c.make().start(true, false)).status, 'ready');
  await settled();
  assert.equal((await c.make().start(true, false)).status, 'ready');
  assert.deepEqual(c.pauses, []);
});

test('api: the access is another one with another token, and the person comes from the profile', async () => {
  const asked = [];
  const http = { a: 'https://gc.test\ngc_a', scope: () => http.a, apiClient: { installation: 'c'.repeat(32) }, _call: async (m, p) => { asked.push([m, p]); return { ok: true, user: { id: 3, name: 'Marc' } }; } };
  const api = new RemoteHostApi({ http });
  const first = api.access();
  assert.match(first, /^[0-9a-f]{32}$/);
  http.a = 'https://gc.test\ngc_b';
  assert.notEqual(api.access(), first);
  http.a = '';
  assert.equal(api.access(), '');
  http.a = 'https://gc.test\ngc_b';
  const { server, ...who } = await api.person();
  assert.match(server, /^[0-9a-f]{16}$/);
  assert.deepEqual([who, asked], [{ installation: 'c'.repeat(32), user: 3, name: 'Marc' }, [['GET', '/api/v1/client/me/profile']]]);
});

test('a rule that cannot be closed: the PC goes on, it is said and tried again until it is gone', async () => {
  for (const how of ['throws', 'null']) {
    const api = fakeApi();
    const fw = fakeFirewall();
    const { close, closeAll } = fw;
    const timers = [];
    const host = new RemoteHost({ api, firewall: fw, info: info(), name: 'PC-MARC', store: memStore(), setTimer: (fn, ms) => { const t = { fn, ms }; timers.push(t); return t; }, clearTimer: (t) => { t.cleared = true; } });
    await host.start(true);
    await settled();
    await host._signal({ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.5', port: 3389, until: new Date(Date.now() + 60000).toISOString() });
    fw.close = async () => { throw new Error('no'); };
    fw.closeAll = async () => { if (how === 'throws') throw new Error('no'); return null; };
    api.access = () => 'b';
    const s = await host.resetForNewServer();
    assert.deepEqual([how, s.enabled, s.status, s.sessions, s.stillOpen, fw.rules.size], [how, true, 'ready', 0, true, 1]);
    const again = () => host._timers.get('close');
    const waited = [];
    for (let i = 0; i < 3; i++) { const t = again(); waited.push(t.ms); t.fn(); await settled(); await settled(); }
    assert.deepEqual([waited, host.status().stillOpen], [[5000, 15000, 30000], true]);
    // not even switching off says it is done
    await host.disable();
    assert.deepEqual([host.status().status, host.status().stillOpen], ['off', true]);
    Object.assign(fw, { close, closeAll });
    api.calls.length = 0;
    again().fn();
    await settled();
    await settled();
    assert.deepEqual([host.status().stillOpen, fw.rules.size, api.calls, host._timers.has('close')], [false, 0, [], false]); // the server of now hears nothing
  }
});

test('a session over whose rule could not be closed: reported as closed only when it is', async () => {
  const api = fakeApi();
  const fw = fakeFirewall();
  const { close } = fw;
  const timers = [];
  const host = new RemoteHost({ api, firewall: fw, info: info(), name: 'PC-MARC', setTimer: (fn, ms) => { const t = { fn, ms }; timers.push(t); return t; }, clearTimer: () => {} });
  await host.start(true);
  await host._signal({ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.5', port: 3389, until: new Date(Date.now() + 60000).toISOString() });
  fw.close = async () => { throw new Error('no'); };
  api.calls.length = 0;
  await host._signal({ type: 'remote.firewall.close', sessionKey: KEY });
  assert.deepEqual([api.calls.map((c) => c[0]), host.status().stillOpen], [['code'], true]);
  fw.close = close;
  timers.find((t) => t.ms === 5000).fn();
  await settled();
  await settled();
  assert.deepEqual([api.calls.at(-1), host.status().stillOpen], [['report', KEY, 'closed', undefined], false]);
});

test('another access while the registration of the one before is on its way: it changes nothing any more', async () => {
  const api = fakeApi();
  const fw = fakeFirewall();
  const host = new RemoteHost({ api, firewall: fw, info: info(), name: 'PC-MARC', store: memStore(), setTimer: (fn, ms) => ({ fn, ms }), clearTimer: () => {} });
  let n = 0;
  let go;
  fw.builtInOpen = () => (++n === 1 ? new Promise((r) => { go = r; }) : Promise.resolve(true));
  const first = host.start(true);
  for (let i = 0; i < 5; i++) await settled();
  api.access = () => 'b';
  api.register = async () => ({ host: { deviceId: 222, shareMode: 'open', allowOpen: false, state: 'ready' } });
  const s = await host.resetForNewServer();
  api.calls.length = 0;
  go(false);
  await first;
  await settled();
  assert.deepEqual([s.deviceId, host.status().deviceId, host.status().shareMode, host.status().builtInOpen, api.calls], [222, 222, 'open', true, []]);
});

test('app exit: the rules go, also one that is just being opened', async () => {
  const fw = fakeFirewall();
  const host = new RemoteHost({ api: fakeApi(), firewall: fw, info: info(), name: 'PC-MARC', pause: () => settled(), setTimer: (fn, ms) => ({ fn, ms }), clearTimer: () => {} });
  await host.start(true);
  await host._signal({ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.5', port: 3389, until: new Date(Date.now() + 60000).toISOString() });
  const { open } = fw;
  let go;
  const gate = new Promise((r) => { go = r; });
  fw.open = async (...a) => { await gate; return open(...a); };
  host._signal({ type: 'remote.firewall.open', sessionKey: `${KEY}2`, allow: '10.8.0.5', port: 3389, until: new Date(Date.now() + 60000).toISOString() });
  await settled();
  assert.deepEqual([host.holdsRules, host.connected], [true, true]);
  const quit = host.stop();
  await settled();
  go();
  await quit;
  assert.equal(fw.rules.size, 0);
});

test('session firewall: a rule that is still there is no closed one', async () => {
  const no = () => Object.assign(new Error('netsh'), { code: 1 });
  const fw = (there) => new RdpSessionFirewall({ netsh: async (a) => { if (a[2] === 'delete' || !there) throw no(); return { stdout: '' }; }, powershell: async () => ({ stdout: 'left\n' }) });
  await fw(false).close(KEY);
  await assert.rejects(fw(true).close(KEY), /still there/);
  assert.equal(await fw(true).closeAll(), null);
});

test('another access: signals while the rules are being closed open nothing and ask nothing', async () => {
  for (const user of [4, 3]) {
    const api = fakeApi();
    const fw = fakeFirewall();
    const host = new RemoteHost({ api, firewall: fw, info: info(), name: 'PC-MARC', store: memStore(), setTimer: (fn, ms) => ({ fn, ms }), clearTimer: () => {} });
    await host.start(true);
    await settled();
    const { closeAll } = fw;
    let go;
    const gate = new Promise((r) => { go = r; });
    fw.closeAll = async () => { await gate; return closeAll(); };
    api.access = () => 'b';
    api.person = async () => ({ ...ME, user });
    const reset = host.resetForNewServer();
    const signals = async () => {
      for (const d of [{ type: 'remote.firewall.open', sessionKey: KEY, allow: '10.8.0.9', port: 3389, until: new Date(Date.now() + 60000).toISOString() }, { type: 'remote.request', requestId: RQ, mode: 'view' }]) {
        assert.equal(host._push({ kind: 'data', topic: RemoteHost.SIGNAL_TOPIC, data: d }), 'consumed');
      }
      await settled();
    };
    await signals();
    const on = user === 3 ? null : host.enable(); // also this waits
    await settled();
    assert.equal(api.calls.filter((c) => c[0] === 'register').length, 1);
    go();
    await signals();
    await reset;
    if (on) await on;
    assert.deepEqual([user, fw.rules.size, host.status().request, host.status().sessions], [user, 0, null, 0]);
    // decided: they count again
    await signals();
    assert.deepEqual([fw.rules.size, !!host.status().request], [1, true]);
  }
});
