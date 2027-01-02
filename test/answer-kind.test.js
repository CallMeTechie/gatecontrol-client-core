'use strict';

// A 401 or 403 that is none of GateControl (a blocked address, a firewall, the page of a proxy) is trouble that passes: nothing
// is given up, hidden or deleted because of it. And what the person wrote is never deleted without them.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const Module = require('node:module');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const Kind = require('../src/utils/answer-kind');
const MessengerApi = require('../src/services/messenger-api');
const MailService = require('../src/services/mail');
const NotesService = require('../src/services/notes');
const CamerasService = require('../src/services/cameras');
const ApiClient = require('../src/services/api-client');
const { createMemoryStore } = require('./fixtures/memory-store');
const { notesServer, FEATURES, STAGE1, STAGE2, STAGE3, STAGE4, STAGE5, STAGE6, STAGE7 } = require('./fixtures/notes-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const cleanup = [];
afterEach(async () => { for (const fn of cleanup.splice(0).reverse()) await fn(); });

/** Stands before `url` as a firewall does: with `blocked` every answer is its own. */
async function gate(url) {
  const g = { blocked: null, not: null, asked: 0 };
  const srv = http.createServer((req, res) => {
    g.asked += 1;
    if (g.blocked) { const [status, body, headers = {}] = g.blocked; req.resume(); res.writeHead(status, { 'Content-Type': 'text/plain', ...headers }); res.end(body); return; }
    const parts = [];
    req.on('data', (d) => parts.push(d));
    req.on('end', () => {
      const body = Buffer.concat(parts);
      if (g.not && body.includes(g.not)) { res.writeHead(403, { 'Content-Type': 'text/html' }); res.end('<html>'); return; }
      const on = http.request(`${url}${req.url}`, { method: req.method, headers: req.headers }, (a) => { res.writeHead(a.statusCode, a.headers); a.pipe(res); });
      on.on('error', () => res.destroy());
      on.end(body);
    });
  });
  await new Promise((r) => { srv.listen(0, '127.0.0.1', r); });
  cleanup.push(() => new Promise((r) => { srv.close(r); srv.closeAllConnections(); }));
  g.url = `http://127.0.0.1:${srv.address().port}`;
  return g;
}
const PAGE = [403, 'Forbidden — this address is blocked.\n', { 'X-Gc-Block': '1' }];
const BLOCK = [503, '{"ok":false,"error":"address_blocked","code":"address_blocked"}', { 'Content-Type': 'application/json', 'X-Gc-Block': '1', 'Retry-After': '300' }];
const SIGNED_OUT = [401, '{"ok":false,"error":"Unauthorized"}', { 'Content-Type': 'application/json' }];

describe('whose answer is it?', () => {
  const error = (status, data, headers = {}) => MessengerApi.toMessengerError({ response: { status, data, headers } });

  it('only a fixed list counts as a refusal', () => {
    for (const code of ['unauthorized', 'scope_required', 'no_user', 'NO_USER', 'household_not_allowed', 'not_allowed', 'not_member', 'license_required', 'account_disabled']) {
      assert.equal(Kind.isRefusal(error(403, { ok: false, code })), true, code);
    }
    // servers before the codes, and a feature that is not in the licence
    for (const body of [{ ok: false, error: 'Unauthorized' }, { ok: false, error: 'User account is disabled' }, { ok: false, error: 'Nicht in deinem Plan', feature: 'x' }]) assert.equal(Kind.isRefusal(error(401, body)), true);
    for (const e of [error(403, { ok: false, code: 'something_new' }), error(403, { ok: false, error: 'Something else' }), error(404, { code: 'forbidden' }), error(503, { code: 'account_disabled' }), error(403, 'Forbidden'), null, new Error('x')]) {
      assert.equal(Kind.isRefusal(e), false);
    }
  });

  it('what does not come from GateControl is as if it had not answered', () => {
    for (const [status, body, headers] of [[403, 'Forbidden'], [401, '<html>'], [403, ''], [403, null], [403, {}], [403, { blocked: true }], [403, []], [403, Buffer.from('no')], [403, { ok: false, code: 'address_blocked' }], [403, { ok: false, code: 'forbidden' }, { 'x-gc-block': '1' }]]) {
      const e = error(status, body, headers);
      assert.deepEqual([e.code, e.status, e.blocked, e.transient], ['network', null, true, true], JSON.stringify(body));
    }
    // a plugin's own words stay as they are, also those nobody knows here
    assert.deepEqual([error(403, { code: 'bridge_locked' }).code, error(403, { error: { code: 'limit' } }).status, error(403, Buffer.from('{"code":"no_access"}')).code], ['bridge_locked', 403, 'no_access']);
    assert.equal(error(404, 'Not found').status, 404);
  });

  it('asked again later and later, after a block not within the first minute', () => {
    const t = { retryMinMs: 5000, retryMaxMs: 300000 };
    assert.deepEqual([0, 1, 9].map((n) => Kind.retryMs(t, n)), [5000, 10000, 300000]);
    for (const err of [error(403, 'x'), error(503, { code: 'address_blocked' })]) assert.deepEqual([0, 3, 4, 9].map((n) => Kind.retryMs(t, n, err)), [60000, 60000, 80000, 300000]);
    assert.equal(Kind.retryMs(t, 0, error(503, { code: 'busy' })), 5000);
  });
});

describe('a server behind a firewall for a while', () => {
  async function notes() {
    const srv = await notesServer({ features: [...FEATURES, ...STAGE1, ...STAGE2, ...STAGE3, ...STAGE4, ...STAGE5, ...STAGE6, ...STAGE7] });
    cleanup.push(() => srv.close());
    const g = await gate(srv.url);
    const store = createMemoryStore();
    const svc = new NotesService({ apiClient: new ApiClient(g.url, 'gc_token', log), log, store, protect: null, getLang: () => 'de', dialogPath: () => null, timing: { retryMinMs: 60000, retryMaxMs: 60000 } });
    svc.start();
    cleanup.push(() => svc.stop());
    await svc.check();
    const list = srv.addShopList({ id: '6f1c2a90-1111-4c1d-9a00-000000000001', name: 'Einkauf', items: [{ text: 'Milch' }] });
    await svc.shopping();
    const add = (text, id) => svc.shoppingOps([{ op: 'item_add', id, listId: '6f1c2a90-1111-4c1d-9a00-000000000001', text }]);
    return { srv, g, svc, store, list, add, on: () => [...srv.state.shopItems.values()].map((i) => i.text) };
  }

  it('the page stays, and the shopping goes out afterwards', async () => {
    const { g, svc, add, on } = await notes();
    for (const blocked of [PAGE, BLOCK, [401, '<html>']]) {
      g.blocked = blocked;
      const r = await add(`Brot ${blocked[0]} ${blocked[1].length}`, `waits-${blocked[0]}-${blocked[1].length}`);
      assert.deepEqual([r.offline, r.rejected, (await svc.check()).state], [true, [], 'available']);
    }
    assert.equal(svc.unsent(), 3);
    g.blocked = null;
    await svc.shopping();
    assert.deepEqual([svc.unsent(), svc.refused().count, on().length], [0, 0, 4]);
  });

  it('signed out: the page goes, what was written waits', async () => {
    const { g, svc, add, on } = await notes();
    g.blocked = SIGNED_OUT;
    assert.equal((await add('Brot', 'waits-00001')).offline, true);
    assert.deepEqual([await svc.check().then((s) => [s.state, s.reason]), svc.unsent()], [['unavailable', 'auth'], 1]);
    g.blocked = null;
    await svc.check();
    await svc.shopping();
    assert.ok(on().includes('Brot'));
  });

  it('what the server does not take is kept, over a restart as well, until the person sends it again or throws it away', async () => {
    const { srv, g, svc, store, add, on } = await notes();
    g.blocked = PAGE;
    await add('Brot', 'waits-00001');
    g.blocked = [400, '{"code":"invalid"}', { 'Content-Type': 'application/json' }];
    const told = [];
    svc.on('refused', (r) => told.push(r.count));
    await svc._shopFlush();
    assert.deepEqual([svc.unsent(), told, svc.refused().shop.map((x) => [x.op.text, x.code])], [0, [1], [['Brot', 'invalid']]]);
    // the app starts again
    svc.stop();
    const next = new NotesService({ apiClient: new ApiClient(g.url, 'gc_token', log), log, store, protect: null, getLang: () => 'de', dialogPath: () => null, timing: { retryMinMs: 60000, retryMaxMs: 60000 } });
    cleanup.push(() => next.stop());
    g.blocked = null;
    await next.check();
    assert.equal(next.refused().count, 1);
    // still not: it is kept again, once
    g.blocked = [400, '{"code":"invalid"}', { 'Content-Type': 'application/json' }];
    assert.equal((await next.retryRefused()).count, 1);
    g.blocked = null;
    assert.deepEqual([(await next.retryRefused()).count, on().filter((t) => t === 'Brot').length], [0, 1]);
    // somebody else signs in with the same app: theirs it is not
    next._keepRefused({ shop: [{ op: 'item_add', id: 'waits-00002', listId: '6f1c2a90-1111-4c1d-9a00-000000000001', text: 'Salz' }], code: 'invalid' });
    srv.state.user = { ...srv.state.user, id: 99, name: 'Anna Muster' };
    await next.me({ refresh: true });
    assert.equal(next.refused().count, 0);
    next.discardRefused();
    srv.state.user = { ...srv.state.user, id: 1, name: 'Max Muster' };
    assert.equal(next._refusedAll().length, 1, 'and they cannot throw it away');
  });

  it('what was refused cannot be stored now (the settings file is held): it stays in its queue', async () => {
    const { g, svc, store, add } = await notes();
    g.blocked = PAGE;
    await add('Brot', 'waits-00001');
    store.sure = { set() { throw new Error('EPERM'); } };
    g.blocked = [400, '{"code":"invalid"}', { 'Content-Type': 'application/json' }];
    await svc._shopFlush();
    assert.equal(svc.unsent(), 1);
    delete store.sure;
    await svc._shopFlush();
    assert.deepEqual([svc.unsent(), svc.refused().shop.map((x) => x.op.text)], [0, ['Brot']]);
  });

  it('single lines the server did not take are kept as well; a tick of something that is gone is not', async () => {
    const { g, svc, on } = await notes();
    g.blocked = PAGE;
    await svc.shoppingOps([
      { op: 'item_add', id: 'waits-00001', listId: '6f1c2a90-1111-4c1d-9a00-0000000000ff', text: 'Brot' },
      { op: 'item_add', id: 'waits-00002', listId: '6f1c2a90-1111-4c1d-9a00-000000000001', text: 'Kaffee' },
      { op: 'item_check', id: 'waits-00009', checked: true },
    ]);
    g.blocked = null;
    await svc.shopping();
    assert.deepEqual([svc.unsent(), svc.refused().shop.map((x) => [x.op.text, x.code]), on()], [0, [['Brot', 'not_found']], ['Milch', 'Kaffee']]);
  });

  it('nobody known yet: nothing is shown, sent or thrown away', async () => {
    const { srv, g, svc, store } = await notes();
    svc._keepRefused({ shop: [{ op: 'item_add', id: 'waits-00001', listId: '6f1c2a90-1111-4c1d-9a00-000000000001', text: 'Salz' }], code: 'invalid' });
    svc.stop();
    srv.state.user = { ...srv.state.user, id: 99, name: 'Anna Muster' };
    g.blocked = PAGE;
    const next = new NotesService({ apiClient: new ApiClient(g.url, 'gc_token', log), log, store, protect: null, getLang: () => 'de', dialogPath: () => null, timing: { retryMinMs: 60000, retryMaxMs: 60000 } });
    cleanup.push(() => next.stop());
    assert.equal(next.refused().count, 0);
    await next.retryRefused().catch(() => {});
    next.discardRefused();
    assert.deepEqual([next.unsent(), next._refusedAll().length], [0, 1]);
    g.blocked = null;
    await next.check();
    assert.equal(next.refused().count, 0);
    // back to the person it belongs to: told without being asked
    const told = [];
    next.on('refused', (r) => told.push(r.count));
    srv.state.user = { ...srv.state.user, id: 1, name: 'Max Muster' };
    await next.check();
    assert.deepEqual(told, [1]);
  });

  it('one line is never let through: it is found, and the others go out', async () => {
    const { g, svc, add, on } = await notes();
    g.blocked = PAGE;
    for (const text of ['Brot', 'Salz', 'Käse', 'Kaffee', 'Tee']) await add(text, `waits-${Buffer.from(text).toString('hex').padEnd(10, '0')}`);
    g.blocked = null;
    g.not = Buffer.from('Käse');
    for (let i = 0; i < 2; i++) { await svc.shopping(); assert.deepEqual([svc.unsent(), svc.refused().count], [5, 0]); }
    const before = g.asked;
    await svc.shopping();
    assert.deepEqual([svc.unsent(), svc.refused().shop.map((x) => [x.op.text, x.code])], [0, [['Käse', 'blocked']]]);
    assert.ok(g.asked - before < 12, String(g.asked - before));
    assert.deepEqual(on().sort(), ['Brot', 'Kaffee', 'Milch', 'Salz', 'Tee']);
    // an event as well
    const event = (title) => svc.createEvent({ title, date: '2026-12-04', allDay: false, time: '14:00' });
    g.blocked = PAGE;
    await event('Käse holen');
    await event('Zahnarzt');
    g.blocked = null;
    for (let i = 0; i < 3; i++) await svc._eventFlush();
    assert.deepEqual([svc._eventQueue().length, svc.refused().events.map((x) => x.op.body.title)], [0, ['Käse holen']]);
  });

  it('one of them is thrown away, the others stay', async () => {
    const { svc } = await notes();
    const op = (n, text) => ({ op: 'item_add', id: `waits-0000${n}`, listId: '6f1c2a90-1111-4c1d-9a00-000000000001', text });
    svc._keepRefused({ shop: [op(1, 'Brot'), op(2, 'Salz')], code: 'not_found' });
    svc._keepRefused({ shop: [op(3, 'Tee')], code: 'invalid' });
    const id = (text) => svc.refused().shop.find((x) => x.op.text === text).id;
    assert.equal(svc.discardRefused('0'.repeat(32)).count, 3);
    assert.deepEqual(svc.discardRefused(id('Salz')).shop.map((x) => x.op.text), ['Brot', 'Tee']);
    assert.deepEqual(svc.discardRefused(id('Tee')).shop.map((x) => x.op.text), ['Brot']);
    assert.equal(svc.discardRefused().count, 0);
  });

  it('full for one person is not full for the next', async () => {
    const { srv, svc } = await notes();
    const op = (i) => ({ op: 'item_add', id: `waits-${String(i).padStart(5, '0')}`, listId: '6f1c2a90-1111-4c1d-9a00-000000000001', text: 'Salz' });
    const many = (from) => Array.from({ length: 200 }, (_, i) => op(from + i));
    assert.deepEqual([0, 200, 400].map((n) => svc._keepRefused({ shop: many(n), code: 'invalid' })), [true, true, false]);
    srv.state.user = { ...srv.state.user, id: 99, name: 'Anna Muster' };
    await svc.me({ refresh: true });
    assert.equal(svc._keepRefused({ shop: [op(1)], code: 'invalid' }), true);
  });

  it('a waiting event likewise; one the person has before them in the form is not kept twice', async () => {
    const { g, svc } = await notes();
    const event = { title: 'Zahnarzt', date: '2026-12-04', allDay: false, time: '14:00' };
    g.blocked = PAGE;
    const r = await svc.createEvent(event);
    assert.deepEqual([r.queued, svc._eventQueue().length], [true, 1]);
    g.blocked = [400, '{"code":"invalid"}', { 'Content-Type': 'application/json' }];
    await assert.rejects(svc.createEvent({ ...event, title: 'Friseur' }), { code: 'invalid' });
    assert.deepEqual(svc.refused().events.map((x) => [x.op.body.title, x.code]), [['Zahnarzt', 'invalid']]);
    g.blocked = null;
    assert.deepEqual([(await svc.retryRefused()).count, svc._eventQueue().length], [0, 0]);
  });

  it('Mail keeps its copy, and other pages stay, unless GateControl itself refuses', async () => {
    const g = await gate('http://127.0.0.1:1');
    for (const [blocked, cleared, state] of [[PAGE, 0, 'available'], [BLOCK, 0, 'available'], [SIGNED_OUT, 1, 'unavailable']]) {
      g.blocked = blocked;
      let n = 0;
      const mail = new MailService({ apiClient: new ApiClient(g.url, 'gc_token', log), log, store: createMemoryStore(), dialogPath: () => null });
      mail.cache.clear = async () => { n += 1; };
      const cameras = new CamerasService({ apiClient: new ApiClient(g.url, 'gc_token', log), log });
      for (const s of [mail, cameras]) {
        s._state = { ...s._state, state: 'available' };
        assert.equal((await s.check()).state, state, `${blocked[0]}`);
      }
      assert.equal(n, cleared);
    }
  });
});
