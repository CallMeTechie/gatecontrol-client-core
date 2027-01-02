'use strict';

// Another server or device token is set up while a POST is on its way.
//   * What only asks (a question to the AI, a check before a change, the quick entry, a code): the answer is about the account of
//     before and counts for nothing.
//   * What changes something: the server of before has done it. It is neither reported as failed nor sent a second time.
// Mail has its own tests (test/mail.test.js).

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const Module = require('module');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const ApiClient = require('../src/services/api-client');
const MessengerApi = require('../src/services/messenger-api');
const DriveService = require('../src/services/drive');
const DriveApi = require('../src/services/drive-api');
const NotesService = require('../src/services/notes');
const GateDropService = require('../src/services/gatedrop');
const GateDropApi = require('../src/services/gatedrop-api');
const RemoteHostApi = require('../src/services/remote-host-api');
const { SCAN_TARGETS, SCAN_KINDS } = require('../src/utils/drive');
const { createMemoryStore } = require('./fixtures/memory-store');
const { driveServer } = require('./fixtures/drive-server');
const { notesServer, FEATURES, STAGE1, STAGE2 } = require('./fixtures/notes-server');
const { gatedropServer } = require('./fixtures/gatedrop-server');
const DnsProtectService = require('../src/services/dns-protect');
const MailApi = require('../src/services/mail-api');
const { registerMailHandlers } = require('../src/ipc/mail-handlers');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const cleanup = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) { try { await fn(); } catch { /* ignore */ } }
});
function tmpDir() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'other-access-'));
  cleanup.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}
async function until(fn, ms = 5000) {
  for (const end = Date.now() + ms; ;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out');
    await new Promise((r) => { setTimeout(r, 10); });
  }
}
/** The next answer to a POST of `route` arrives when another token is set up. → how many of them went out */
function switchAt(apiClient, route) {
  const seen = { n: 0 };
  apiClient.client.interceptors.response.use((r) => {
    if (r.config.method === 'post' && route.test(r.config.url)) { seen.n++; apiClient.apiKey = 'gc_other'; }
    return r;
  });
  return seen;
}
const changed = (e) => e.code === 'server_changed';

describe('the transport: a POST that asks, and one that changes something', () => {
  const transport = (answer, strict = false) => {
    const a = { apiKey: 'one', serverUrl: 'https://gc.example.com', client: { request: async () => { a.apiKey = 'two'; if (answer instanceof Error) throw answer; return { status: 200, data: answer }; } } };
    return Object.assign(new MessengerApi({ apiClient: a, log }), { strict });
  };
  const refused = () => Object.assign(new Error('x'), { response: { status: 409, data: { ok: false, error: 'busy' }, headers: {} } });

  it('asks: the answer and the refusal count for nothing, and nothing was „done“', async () => {
    for (const answer of [{ ok: true }, refused()]) for (const strict of [false, true]) await assert.rejects(transport(answer, strict)._call('POST', '/x', { reads: true }), (e) => changed(e) && e.done === undefined);
  });

  it('changes: the answer comes through; `strict` says server_changed, and that it is done', async () => {
    assert.deepEqual(await transport({ ok: true, id: 7 })._call('POST', '/x', {}), { ok: true, id: 7 });
    await assert.rejects(transport({ ok: true })._call('POST', '/x', {}).then(() => transport({ ok: true }, true)._call('POST', '/x', {})), (e) => changed(e) && e.done === true);
  });
});

describe('Drive', () => {
  async function setup(opts) {
    const srv = await driveServer(opts);
    cleanup.push(() => srv.close());
    const apiClient = new ApiClient(srv.url, 'gc_token', log);
    const api = new DriveApi({ apiClient, log, getLang: () => 'de', sleep: async () => {} });
    const temp = tmpDir();
    const svc = new DriveService({ apiClient, api, log, store: createMemoryStore(), tempDir: () => temp, timing: { progressMs: 0 } });
    svc.start();
    cleanup.push(() => svc.stop());
    await svc.check();
    return { srv, svc, api, apiClient };
  }
  const media = ['abcdef1234567890'];

  it('what asks: no answer about the files of the account before', async () => {
    const calls = {
      'ask$': (api) => api.ask('Wann läuft mein Vertrag aus?'),
      'uploads/check$': (api) => api.check({ parentId: 1, name: 'a.txt' }),
      'ops/check$': (api) => api.opsCheck({ op: 'trash', ids: [11] }),
      'zip$': (api) => api.zip([11]),
      'insight$': (api) => api.recognize(11),
      'scans/classify$': (api) => api.scanClassify({ mediaIds: media }),
      'scans/convert$': (api) => api.scanConvert({ mediaIds: media, target: SCAN_TARGETS[0], kind: SCAN_KINDS[0] }),
      'office$': (api) => api.office(11),
    };
    for (const [route, call] of Object.entries(calls)) {
      const { api, apiClient } = await setup();
      // whatever the server says: also its refusal is about the account of before
      const real = apiClient.client.request.bind(apiClient.client);
      let n = 0;
      apiClient.client.request = async (c) => { if (c.method !== 'POST') return real(c); assert.match(c.url, new RegExp(route)); n++; apiClient.apiKey = 'gc_other'; return { status: 200, data: { ok: true } }; };
      await assert.rejects(call(api), changed, route);
      assert.equal(n, 1, route);
    }
  });

  it('an upload that was carried out is done: not failed, not sent again for the other account', async () => {
    const { srv, svc, apiClient } = await setup();
    const file = path.join(tmpDir(), 'Neu.txt');
    fs.writeFileSync(file, 'hallo');
    const seen = switchAt(apiClient, /uploads\/commit$/);
    const { queued } = await svc.upload(10, [file]);
    const row = () => svc.transfers().find((t) => t.id === queued[0]);
    await until(() => row() && !['queued', 'running'].includes(row().state));
    assert.equal(row().state, 'done');
    await svc.check();
    await new Promise((r) => { setTimeout(r, 50); });
    assert.equal(seen.n, 1);
    assert.equal(srv.state.requests.filter((r) => r.path.endsWith('uploads/commit')).length, 1);
  });
});

describe('Notizen & Aufgaben', () => {
  async function setup() {
    const srv = await notesServer({ features: [...FEATURES, ...STAGE1, ...STAGE2] });
    cleanup.push(() => srv.close());
    const apiClient = new ApiClient(srv.url, 'gc_token', log);
    const svc = new NotesService({ apiClient, log, store: createMemoryStore(), protect: null, getLang: () => 'de', dialogPath: () => null, timing: { retryMinMs: 10, retryMaxMs: 20 } });
    svc.start();
    cleanup.push(() => svc.stop());
    await svc.check();
    return { srv, svc, apiClient };
  }

  it('what asks: the quick entry and the search for a place', async () => {
    for (const [route, call] of [[/parse$/, (s) => s.api.parse('Milch kaufen morgen')], [/parse$/, (s) => s.api.suggest('Milch kaufen')], [/parse$/, (s) => s.api.parseEvent('Zahnarzt morgen 10 Uhr')], [/places\/search$/, (s) => s.api.searchPlaces({ q: 'Bäcker' })]]) {
      const { svc, apiClient } = await setup();
      apiClient.client.request = async (c) => { assert.match(c.url, route); apiClient.apiKey = 'gc_other'; return { status: 200, data: { ok: true, parsed: {}, results: [] } }; };
      await assert.rejects(call(svc), changed, String(route));
    }
  });

  it('a change of the shopping list: the server of before has done it: it does not wait, and nobody is told it was not sent', async () => {
    const { srv, svc, apiClient } = await setup();
    const id = '6f1c2a90-1111-4c1d-9a00-000000000001';
    const list = srv.addShopList({ id, name: 'Einkauf', items: [{ text: 'Milch' }] });
    await svc.shopping();
    const seen = switchAt(apiClient, /shopping\/ops$/);
    await svc.shoppingOps([{ op: 'item_check', id: list.items[0], checked: true }]).catch((e) => { if (!changed(e)) throw e; });
    assert.equal(seen.n, 1);
    assert.equal(svc.refused().count, 0);
    assert.equal(svc.unsent(), 0);
    // another person is there now: nothing of it goes out, and that is told
    const dropped = [];
    svc.on('dropped', (d) => dropped.push(d.count));
    srv.state.user = { id: 12, name: 'Jenny Muster' };
    await svc.check();
    await svc.shopping().catch(() => {});
    assert.equal(srv.state.requests.filter((r) => r.path.endsWith('/shopping/ops')).length, 1);
    assert.deepEqual([svc.refused().count, svc.unsent(), dropped], [0, 0, []]);
  });

  it('only what was sent goes: not the same done again after it, and not the same of somebody else', async () => {
    const { srv, svc, apiClient } = await setup();
    const list = srv.addShopList({ id: '6f1c2a90-1111-4c1d-9a00-000000000001', name: 'Einkauf', items: [{ text: 'Milch' }] });
    await svc.shopping();
    const tick = (checked) => ({ op: 'item_check', id: list.items[0], checked });
    const other = { scope: 'somebody', owner: { server: 'https://x', installation: null, user: 7, name: 'Anna Muster' }, shop: [tick(true)], events: [] };
    svc._saveLeft([other]);
    for (const late of [false, true]) { // … already put aside when the answer comes
      apiClient.apiKey = 'gc_token';
      svc._ensureScope();
      svc._queue().splice(0, Infinity, tick(true), tick(false), tick(true));
      svc._saveQueue();
      const send = svc.api.shoppingOps;
      svc.api.shoppingOps = async (ops) => { svc.api.shoppingOps = send; apiClient.apiKey = 'gc_other'; if (late) svc._ensureScope(); return { applied: ops.length - 2, rejected: [{ index: 1, code: 'x' }, { index: 2, code: 'x' }], completed: [] }; };
      await svc._shopFlush().catch((e) => { if (!changed(e)) throw e; });
      svc._ensureScope();
      assert.deepEqual(svc._left().map((g) => g.shop.map((o) => o.checked)), [[true], [false, true]], String(late));
      svc._saveLeft([other]);
    }
  });

  it('the key of an access stands in nothing that is kept, also not in what an earlier version has kept', async () => {
    const { svc, apiClient } = await setup();
    const op = { op: 'item_check', id: 'item-00001', checked: true };
    const scope = svc._scopeNow();
    assert.ok(scope.includes('gc_token'));
    svc._queue().push(op);
    svc._saveQueue();
    svc._keepRefused({ shop: [op], code: 'invalid' });
    svc.store.set('notesRefused', svc.store.get('notesRefused').map((g) => ({ ...g, scope, owner: null })));
    svc.stop();
    svc.start();
    assert.equal(svc.refused().count, 1, 'still of this access');
    apiClient.apiKey = 'gc_other';
    svc._ensureScope();
    assert.equal(svc._left().length, 1);
    for (const key of ['notesRefused', 'notesLeftQueues']) assert.ok(svc.store.get(key).length === 1 && !JSON.stringify(svc.store.get(key)).includes('gc_token'), key);
  });

  it('… but what it refused, and what came after, still waits with that account', async () => {
    const { srv, svc, apiClient } = await setup();
    const id = '6f1c2a90-1111-4c1d-9a00-000000000001';
    srv.addShopList({ id, name: 'Einkauf', items: [{ text: 'Milch' }] });
    await svc.shopping();
    switchAt(apiClient, /shopping\/ops$/);
    await svc.shoppingOps([
      { op: 'item_add', id: 'sent-00001', listId: id, text: 'Brot' },
      { op: 'item_add', id: 'sent-00002', listId: '6f1c2a90-1111-4c1d-9a00-0000000000ff', text: 'Salz' },
    ]).catch((e) => { if (!changed(e)) throw e; });
    assert.equal(svc.unsent(), 1);
    assert.ok([...srv.state.shopItems.values()].some((i) => i.text === 'Brot'));
  });
});

describe('GateDrop', () => {
  it('a send that was carried out is a send: no error, and only one', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const apiClient = new ApiClient(srv.url, 'gc_token', log);
    const downloads = tmpDir();
    const svc = new GateDropService({ apiClient, api: new GateDropApi({ apiClient, log, sleep: async () => {} }), log, store: createMemoryStore(), listener: false, downloadsDir: () => downloads, platform: 'win32', getInterfaces: () => ({}) });
    svc.start();
    cleanup.push(async () => { svc.stop(); await svc.idle(); });
    await svc.check();
    const seen = switchAt(apiClient, /\/sends$/);
    const r = await svc.send({ text: 'Hallo', to: { people: [8] } });
    assert.equal(r.ok, true);
    assert.equal(seen.n, 1);
    assert.equal(srv.state.sends.size, 1);
  });
});

describe('Fernzugriff (this PC as the host)', () => {
  const host = () => {
    const sent = [];
    const a = { apiKey: 'one', serverUrl: 'https://gc.example.com' };
    a.client = { request: async (c) => { sent.push(c.url); a.apiKey = 'two'; return { status: 200, data: { ok: true, code: '482-913-071', token: 'T'.repeat(43) } }; } };
    return { api: new RemoteHostApi({ apiClient: a, log }), sent };
  };

  it('a code and the token for the picture are not taken over from the server before', async () => {
    for (const call of [(api) => api.code(), (api) => api.screenToken('r'.repeat(43))]) {
      const { api, sent } = host();
      await assert.rejects(call(api), changed);
      assert.equal(sent.length, 1);
    }
  });

  it('an answer of the person that reached the server counts, once', async () => {
    const { api, sent } = host();
    assert.equal((await api.decide('rq_abcdefghijklmnop', 'deny')).ok, true);
    assert.equal(sent.length, 1);
  });
});

describe('DNS-Schutz', () => {
  it('what a typed address is about: no answer, nor „erlauben“, of the account before', async () => {
    const a = { apiKey: 'one', serverUrl: 'https://gc.example.com' };
    const sent = [];
    a.client = { request: async (c) => { sent.push(c.url); a.apiKey = 'two'; return { status: 200, data: { ok: true, page: { domain: 'shop.example', blocked: true, can: 'allow' } } }; } };
    const s = new DnsProtectService({ api: new MessengerApi({ apiClient: a, log }), log, getLocale: () => 'de' });
    s._pages = (fn) => fn('/base/'); // (which plugin it is: test/dns-protect.test.js)
    await assert.rejects(s.checkPage({ domain: 'shop.example' }), changed);
    assert.equal(sent.length, 1);
  });
});

describe('Mail: what was done is told to the page', () => {
  it('a question of Mail is not one of it: nothing was „done“', async () => {
    const day = Date.parse('2026-11-08T08:00:00Z');
    const calls = {
      'freebusy$': (m) => m.freeBusy({ from: day, to: day + 3600000, attendees: [{ email: 'anna@example.com' }] }),
      'freebusy/suggest$': (m) => m.suggestTimes({ duration: 30, attendees: [{ email: 'anna@example.com' }] }),
      'cards/merge/preview$': (m) => m.mergePreview([1, 2]),
      'drive/suggest$': (m) => m.suggest(1, 2),
      'search$': (m) => m.search({ q: 'rechnung' }, { post: true }),
      'search/understand$': (m) => m.understand('Rechnung vom Amt'),
    };
    for (const [route, call] of Object.entries(calls)) {
      const a = { apiKey: 'one', serverUrl: 'https://gc.example.com' };
      a.client = { request: async (c) => { assert.match(c.url, new RegExp(route)); a.apiKey = 'two'; return { status: 200, data: { ok: true } }; } };
      await assert.rejects(call(new MailApi({ apiClient: a, log })), (e) => changed(e) && e.done === undefined, route);
    }
  });

  it('server_changed with detail.done', async () => {
    const handlers = new Map();
    const err = Object.assign(new MessengerApi.MessengerError('x', { code: 'server_changed' }), { done: true });
    registerMailHandlers((n, fn) => handlers.set(n, fn), { mail: { on() {}, search: async () => { throw err; } }, getMainWindow: () => null, log });
    const r = await handlers.get('mail:search')({}, { q: 'rechnung' });
    assert.deepEqual([r.ok, r.code, r.detail], [false, 'server_changed', { done: true }]);
  });
});
