'use strict';

// utils/account-job.js: work of several requests uses the access it began with, in chats, notes, Drive and Mail. Two servers,
// the second one is set up meanwhile.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const ApiClient = require('../src/services/api-client');
const MessengerApi = require('../src/services/messenger-api');
const MessengerOutbox = require('../src/services/messenger-outbox');
const MessengerService = require('../src/services/messenger');
const NotesService = require('../src/services/notes');
const DriveApi = require('../src/services/drive-api');
const PrintService = require('../src/services/print');
const DriveOps = require('../src/services/drive-ops');
const DriveService = require('../src/services/drive');
const MailService = require('../src/services/mail');
const CamerasService = require('../src/services/cameras');
const FamilieService = require('../src/services/familie');
const SchoolService = require('../src/services/school');
const { accountJob, sharedCheck, ownerOf, storedOwner, whose, whyUnsure } = require('../src/utils/account-job');
const { messengerServer, API, FEATURES_14 } = require('./fixtures/messenger-server');
const { driveServer } = require('./fixtures/drive-server');
const { createMemoryStore } = require('./fixtures/memory-store');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const cleanups = [];
afterEach(async () => { while (cleanups.length) await cleanups.pop()(); });
const changed = (e) => e.code === 'server_changed';
const gate = () => { let go; const open = new Promise((r) => { go = r; }); return { open, go }; };
const pause = (ms = 30) => new Promise((r) => { setTimeout(r, ms); });
async function until(fn) {
  const end = Date.now() + 5000;
  while (!fn()) { if (Date.now() > end) throw new Error('timed out'); await pause(5); }
}

async function two(make = messengerServer) {
  const servers = [await make(), await make()];
  for (const s of servers) cleanups.push(() => s.close());
  const apiClient = new ApiClient(servers[0].url, 'gc_token', log);
  return { a: servers[0], b: servers[1], apiClient, change: () => apiClient.configure(servers[1].url, 'gc_token') };
}
const writes = (srv) => srv.state.requests.filter((r) => r.method !== 'GET').map((r) => `${r.method} ${r.path}`);

describe('accountJob', () => {
  it('keeps the access it began with, and sends nothing once another one is set up', async () => {
    const { a, b, apiClient, change } = await two();
    const api = new MessengerApi({ apiClient, log });
    const began = gate();
    let answered = false;
    const job = accountJob(api, async () => {
      await api.me();
      answered = true;
      await began.open;
      await accountJob(api, () => api.me()); // a job in the job belongs to it
    });
    await until(() => answered);
    change();
    await api.me(); // nobody's job: the access of now
    await accountJob({ http: api }, () => api.me(), { anew: true });
    began.go();
    await assert.rejects(job, changed);
    assert.deepEqual([a.state.requests.length, b.state.requests.length], [1, 2]);
    await assert.rejects(accountJob(api, () => api.me(), { scope: 'x' }), changed);
  });

  it('goes on as long as a part of it does; what is left behind afterwards is free', async () => {
    const { a, b, apiClient, change } = await two();
    const api = new MessengerApi({ apiClient, log });
    const g = gate();
    let part;
    let timer;
    await accountJob(api, async () => {
      part = accountJob(api, async () => { await g.open; return api.me(); });
      timer = new Promise((r) => { setTimeout(() => r(api.me()), 60); });
      part.catch(() => {});
    });
    change();
    g.go();
    await assert.rejects(part, changed);
    await timer;
    assert.deepEqual([a.state.requests.length, b.state.requests.length], [0, 1]);
    assert.equal(await accountJob({ me: 1 }, async () => 5), 5, 'another transport');
  });
});

describe('a change of the account', () => {
  async function outbox(opts = {}) {
    const t = await two();
    const conv = [t.a.addConv(), t.b.addConv()];
    assert.equal(conv[0], conv[1], 'the same number on both');
    const store = createMemoryStore();
    const api = new MessengerApi({ apiClient: t.apiClient, log });
    const box = new MessengerOutbox({ api, store, log, backoffMs: [20], ...opts });
    cleanups.push(() => box.stop());
    const dropped = [];
    box.on('dropped', (e) => dropped.push(e));
    return { ...t, conv: conv[0], store, api, box, dropped };
  }
  const file = { kind: 'file' };
  const files = { main: { data: Buffer.from('%PDF'), mime: 'application/pdf', name: 'x.pdf' } };

  for (const how of ['reset', 'later', 'back']) {
    it(`Chats: the outbox ends with its account (${how})`, async () => {
      const { a, b, apiClient, conv, box, api, change, dropped } = await outbox();
      const g = gate();
      const upload = api.upload.bind(api);
      let up = 0;
      api.upload = async (x) => { const r = await upload(x); up += 1; if (up === 1) await g.open; return r; };
      box.start();
      await box.add({ conversationId: conv, body: file, files });
      await box.add({ conversationId: conv, body: { kind: 'text', text: 'dahinter' } });
      await until(() => up);
      change();
      if (how === 'reset') await box.reset();
      g.go();
      if (how !== 'reset') {
        // nobody has said that the new one stays: it waits, and nothing new comes into it
        await until(() => box.list().every((e) => e.state === 'queued'));
        await pause(80);
        assert.deepEqual([box.size(), dropped], [2, []]);
        await assert.rejects(box.add({ conversationId: conv, body: { kind: 'text', text: 'neu' } }), changed);
      }
      assert.deepEqual(writes(b), []);
      if (how === 'back') {
        apiClient.configure(a.url, 'gc_token');
        box.kick();
        await until(() => box.size() === 0);
        assert.deepEqual([a.state.msgs.get(conv).length, a.state.msgs.get(conv)[1].text, writes(b), dropped], [2, 'dahinter', [], []]);
        return;
      }
      if (how === 'later') await box.reset();
      assert.deepEqual([box.size(), dropped], [0, [{ count: 2 }]]);
      await box.add({ conversationId: conv, body: { kind: 'text', text: 'neu' } });
      await until(() => b.state.msgs.get(conv).length === 1);
      assert.equal(b.state.msgs.get(conv)[0].text, 'neu');
      assert.equal(a.state.msgs.get(conv).length, 0);
    });
  }

  it('Chats: without an access the outbox waits quietly', async () => {
    const { a, conv, box, apiClient, dropped } = await outbox();
    box.start();
    a.fail(`POST ${API}conversations/${conv}/messages`, 503, 'not_running');
    await box.add({ conversationId: conv, body: { kind: 'text', text: 'x' } });
    await until(() => box.list()[0].attempts >= 1 && box.list()[0].state === 'queued');
    apiClient.configure('', '');
    await pause(50);
    const { attempts } = box.list()[0];
    await pause(200);
    assert.deepEqual([box.list()[0].attempts, box.size(), dropped], [attempts, 1, []]);
  });

  it('a story, a new chat with a picture: uploaded and made with one access', async () => {
    const { a, b, apiClient, change } = await two(() => messengerServer({ features: FEATURES_14 }));
    const m = new MessengerService({ apiClient, store: createMemoryStore(), log });
    cleanups.push(() => m.stop());
    await m.check();
    const upload = m.api.upload.bind(m.api);
    for (const call of [
      () => m.createStory({ kind: 'image', file: { data: Buffer.from([1, 2, 3]), mime: 'image/png', name: 'x.png' } }),
      () => m.createConversation({ kind: 'group', userIds: [8, 9], title: 'x', avatar: { data: Buffer.from([1, 2, 3]), mime: 'image/png', name: 'x.png' } }),
    ]) {
      const g = gate();
      let up = false;
      m.api.upload = async (x) => { const r = await upload(x); up = true; await g.open; return r; };
      const made = assert.rejects(call(), changed);
      await until(() => up);
      change();
      g.go();
      await made;
      assert.deepEqual(writes(b), []);
      apiClient.configure(a.url, 'gc_token');
    }
  });

  it('Drucken: a job that waits in the row is for the access it was given with', async () => {
    const { b, apiClient, change } = await two();
    const svc = new PrintService({ apiClient, log });
    const g = gate();
    const began = [];
    svc._runTransfer = async (tr) => { began.push(tr.id); await g.open; tr.phase = 'done'; };
    for (const id of ['t1', 't2']) svc._transfers.push({ id, name: 'x', phase: 'waiting', canceled: false, scope: svc._scope, src: {}, opts: { deviceId: 1 } });
    const [, waits] = svc._transfers;
    const pumped = svc._pump();
    await until(() => began.length === 1);
    change();
    g.go();
    await pumped;
    assert.deepEqual([began, waits.phase, waits.code, writes(b)], [['t1'], 'failed', 'server_changed', []]);
  });

  it('Drive: a job that runs here ends with its account, nobody waits for it', async () => {
    const { apiClient, change } = await two();
    const http = new MessengerApi({ apiClient, log });
    const g = gate();
    const trashed = [];
    const rows = [];
    const api = { http, has: async () => false, node: async (id) => ({ id, name: 'x', parentId: 1 }), trash: async (id) => { http._client(); trashed.push(id); if (trashed.length === 1) await g.open; } };
    const ops = new DriveOps({ api, vault: {}, row: (r) => rows.push(r), set: () => {}, emit: () => {}, siblings: async () => [], log });
    await accountJob(http, () => ops.start({ op: 'trash', ids: [1, 2, 3] }));
    await until(() => trashed.length === 1);
    change();
    g.go();
    await until(() => rows[0].state !== 'running');
    assert.deepEqual([trashed, rows[0].state, rows[0].code], [[1], 'failed', 'server_changed']);
  });

  it('Chats: add() ends with its account', async () => {
    const g = gate();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-job-'));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    const fsp = { ...fs.promises, writeFile: async (...x) => { await g.open; return fs.promises.writeFile(...x); } };
    const { b, conv, box, change, store } = await outbox({ dataDir: dir, fsp });
    box.start();
    const adding = assert.rejects(box.add({ conversationId: conv, body: file, files }), changed);
    await pause();
    change();
    await box.reset();
    g.go();
    await adding;
    await pause(80);
    assert.deepEqual([writes(b), box.size(), store.get('messengerOutbox').items, fs.readdirSync(path.join(dir, 'messenger-outbox'))], [[], 0, [], []]);
  });

  it('Notizen: createEvent() ends with its account', async () => {
    let scope = 'a';
    const store = createMemoryStore();
    const g = gate();
    const api = {
      scope: () => scope, plugin: async () => ({ id: 'x', version: '1.9.0' }), me: async () => ({ user: { id: 7 }, features: ['calendarEvents'] }),
      createEvent: async () => { await g.open; throw new Error('socket hang up'); },
    };
    const svc = new NotesService({ api, store, log });
    cleanups.push(() => svc.stop());
    await svc.check();
    const made = assert.rejects(svc.createEvent({ title: 'Zahnarzt', date: '2026-11-09' }), changed);
    await pause();
    scope = 'b';
    g.go();
    await made;
    assert.deepEqual([svc._eventQueue(), (store.get('notesEventQueue') || { ops: [] }).ops], [[], []]);
  });

  it('Mail: the second step of a call is not done for another account, in the cache or on the server', async () => {
    const { a, b, apiClient, change } = await two();
    const http = new MessengerApi({ apiClient, log });
    const svc = new MailService({ api: { http, scope: () => http.scope() }, log });
    for (const noticed of [false, true]) {
      const g = gate();
      const steps = [];
      const call = assert.rejects(svc._run(async () => {
        steps.push(1);
        await g.open;
        if (noticed) await svc._run(async () => steps.push('again'));
        await http.me();
        steps.push(2);
      }), changed);
      await pause();
      if (noticed) apiClient.configure(a.url, 'gc_token'); else change();
      if (noticed) svc._ensureScope();
      g.go();
      await call;
      assert.deepEqual(steps, [1]);
    }
    assert.deepEqual([a.state.requests.length, b.state.requests.length], [0, 0]);
  });

  it('Drive: an upload ends with its account', async () => {
    const { a, b, apiClient, change } = await two(driveServer);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-job-'));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    const api = new DriveApi({ apiClient, log, getLang: () => 'de', sleep: async () => {} });
    const svc = new DriveService({ apiClient, api, log, store: createMemoryStore(), tempDir: () => dir, timing: { progressMs: 0 } });
    svc.start();
    cleanups.push(() => svc.stop());
    await svc.check();
    const g = gate();
    const upload = api.upload.bind(api);
    let up = false;
    api.upload = async (...x) => { const r = await upload(...x); up = true; await g.open; return r; };
    fs.writeFileSync(path.join(dir, 'Brief.pdf'), 'Inhalt');
    await svc.upload(1, [path.join(dir, 'Brief.pdf')]);
    await until(() => up);
    const before = writes(a).length;
    change();
    g.go();
    await until(() => !svc._pumping);
    assert.deepEqual([writes(a).length, writes(b)], [before, []]);
    assert.ok(!svc.transfers().some((t) => t.state === 'done'));
  });
});

describe('answers after a change of the account', () => {
  it('MessengerApi: reading ends with its account; a change that was made says so', async () => {
    const { a, b, apiClient, change } = await two();
    const api = new MessengerApi({ apiClient, log });
    const { client } = apiClient;
    const request = client.request.bind(client);
    const g = gate();
    let sent = 0;
    client.request = async (...x) => { const r = await request(...x); sent += 1; await g.open; return r; };
    const conv = a.addConv();
    b.addConv();
    const reading = assert.rejects(api.me(), (e) => changed(e) && !e.done && !e.transient);
    const plain = api.send(conv, { kind: 'text', text: 'x', clientId: 'aaaaaaaa-1' });
    const strict = new MessengerApi({ apiClient, log });
    strict.strict = true;
    const kept = assert.rejects(strict.send(conv, { kind: 'text', text: 'y', clientId: 'aaaaaaaa-2' }), (e) => changed(e) && e.done === true);
    await until(() => sent === 3);
    change();
    g.go();
    await reading;
    await kept;
    assert.ok((await plain).message.id, 'what was done is told');
  });

  it('Chats: a list that comes late is not kept, not even on the disk; the new account gets its own', async () => {
    const { a, b, apiClient, change } = await two();
    a.addConv({ kind: 'group', members: [7, 8, 9], title: 'A' });
    b.addConv({ kind: 'group', members: [7, 8, 9], title: 'B' });
    const store = createMemoryStore();
    const m = new MessengerService({ apiClient, store, log });
    cleanups.push(() => m.stop());
    const { client } = apiClient;
    const request = client.request.bind(client);
    const g = gate();
    let waits = false;
    client.request = async (o) => { const r = await request(o); if (/conversations$/.test(o.url)) { waits = true; await g.open; } return r; };
    m.start();
    await until(() => waits);
    change();
    const fresh = m.check();
    g.go();
    await fresh;
    await until(() => m.listConversations().length === 1);
    m._persistNow();
    assert.deepEqual([m.listConversations().map((c) => c.title), store.get(MessengerService.CACHE_KEY).convs.map((c) => c.title), m.status().state], [['B'], ['B'], 'available']);
  });

  it('a check under way is not shared with the new account, and begins anew by itself', async () => {
    const svc = { status: () => 'status' };
    let scope = 'a';
    let gates = [gate(), gate()];
    let n = 0;
    const run = async () => { const mine = scope; await gates[n++].open; if (mine !== scope) throw Object.assign(new Error('x'), { code: 'server_changed' }); return mine; };
    const check = () => sharedCheck(svc, () => scope, run);
    const one = check();
    assert.equal(check(), one);
    scope = 'b';
    const other = check();
    assert.notEqual(other, one);
    gates.forEach((g) => g.go());
    assert.deepEqual([await one, await other, svc._checking, n], ['b', 'b', null, 2]);

    // nobody asks for the new one
    n = 0;
    gates = [gate(), gate()];
    const alone = check();
    scope = 'c';
    gates.forEach((g) => g.go());
    assert.deepEqual([await alone, n, svc._checking], ['c', 2, null]);
    // it ends with 'server_changed' whatever happens: a few rounds, never without a pause
    n = 0;
    const began = Date.now();
    assert.equal(await sharedCheck(svc, () => scope, async () => { n++; throw Object.assign(new Error('x'), { code: 'server_changed' }); }), 'status');
    assert.ok(n <= 5 && Date.now() - began >= 200, `${n} rounds in ${Date.now() - began} ms`);
    await assert.rejects(sharedCheck(svc, () => scope, async () => { throw new Error('other'); }), /other/);

    // … and it is asked again later, while the service runs
    const plan = [];
    const real = global.setTimeout;
    global.setTimeout = (f, ms) => { if (ms < 60000) return real(f, 0); plan.push(f); return { unref() {} }; };
    try { await sharedCheck(svc, () => scope, async () => { throw Object.assign(new Error('x'), { code: 'server_changed' }); }); } finally { global.setTimeout = real; }
    let asked = 0;
    svc.check = async () => { asked++; };
    assert.equal(plan.length, 1);
    plan[0]();
    assert.equal(asked, 0, 'stopped');
    svc._started = true;
    plan[0]();
    assert.equal(asked, 1);
    assert.equal(svc._checking, null);
  });

  it('availability asked for in the middle of a job of the account before is that of the new one', async () => {
    for (const Service of [PrintService, CamerasService, FamilieService, SchoolService, MailService]) {
      const { a, b, apiClient, change } = await two();
      const svc = new Service({ apiClient, log });
      const g = gate();
      const job = accountJob(svc.api, async () => {
        await g.open;
        await svc.check();
        return svc.status();
      });
      await pause();
      change();
      g.go();
      const { reason } = await job;
      assert.notEqual(reason, 'server_changed', Service.name);
      assert.ok(b.state.requests.length >= 1 && b.state.requests.length <= 3, `${Service.name}: ${b.state.requests.length}`);
      assert.equal(a.state.requests.length, 0);
      svc.stop();
    }
  });

  it('Drucken, Kameras, Familie, Schule: a question under way is not shared with the new account', async () => {
    for (const [Service, ask, left] of [
      [PrintService, (s) => s.overview(), (s) => s._overviewRun], [CamerasService, (s) => s.list({ refresh: true }), (s) => s._inflight.size],
      [FamilieService, (s) => s.internet(), (s) => s._inflight.size], [SchoolService, (s) => s.timetable({ from: '2026-11-02', to: '2026-11-06' }), (s) => s._inflight.size],
    ]) {
      const { apiClient, change } = await two();
      const svc = new Service({ apiClient, log });
      const gates = [];
      svc.api._call = async () => { const g = gate(); gates.push(g); await g.open; throw Object.assign(new Error('x'), { code: 'failed' }); };
      const before = ask(svc).catch((e) => e);
      await until(() => gates.length === 1);
      change();
      const after = ask(svc).catch((e) => e);
      await until(() => gates.length === 2);
      gates[0].go();
      await before;
      assert.ok(left(svc), `${Service.name}: the new one is still known`);
      gates[1].go();
      await after;
      assert.ok(!left(svc));
    }
  });
});

describe('whose something is', () => {
  const A = 'a'.repeat(32);
  const B = 'b'.repeat(32);
  it('the number alone says nothing: the name as well, or the installation', () => {
    const was = { server: 'f'.repeat(16), installation: null, user: 2, name: 'Marc' };
    for (const [now, expected, before] of [
      [{}, 'same'], [{ name: 'Anna' }, 'unsure'], [{ user: 3 }, 'person'], [{ server: 'e'.repeat(16) }, 'server'],
      [{ installation: A }, 'same'], [{ installation: A, name: 'Anna' }, 'unsure'],
      [{ installation: A, name: 'Anna' }, 'same', { installation: A }], [{ installation: B }, 'unsure', { installation: A }],
      [{ installation: B, name: 'Anna' }, 'unsure', { installation: A }], [{ installation: B, user: 3, name: 'Anna' }, 'server', { installation: A }], [{ installation: A, user: 3, name: 'Anna' }, 'person', { installation: A }],
      [{ installation: A, user: 3 }, 'unsure', { installation: A }], [{ installation: B, user: 3 }, 'unsure', { installation: A }], [{ name: '' }, 'unsure', { name: '' }],
      // it was known, and the server does not say it (any more)
      [{}, 'unsure', { installation: A }], [{ name: 'Anna' }, 'unsure', { installation: A }], [{ user: 3 }, 'unsure', { installation: A }], [{ user: 3, name: 'Anna' }, 'person', { installation: A }],
    ]) assert.equal(whose({ ...was, ...before }, { ...was, ...now }), expected, JSON.stringify([before, now]));
    assert.deepEqual([[null, was], [was, { ...was, name: 'Anna' }], [was, { ...was, installation: B }], [was, { ...was, user: 3 }], [was, { ...was, name: '' }]].map((x) => whyUnsure(...x)), ['unknown', 'name', 'installation', 'number', 'unknown']);
    assert.deepEqual([whose(null, was), whose(was, null)], ['unsure', 'unsure']);
    assert.deepEqual(storedOwner(JSON.parse(JSON.stringify(was))), was);
    assert.deepEqual([storedOwner(null), storedOwner({ ...was, user: 0 }), storedOwner({ ...was, server: 'x' })], [null, null, null]);
  });

  it('the installation comes from the server of now, and is gone with another one', async () => {
    const http = require('node:http');
    let answer = { ok: true, installation: A };
    let gateOpen = null;
    const srv = http.createServer((req, res) => {
      const send = () => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(answer)); };
      if (gateOpen) gateOpen.then(send); else send();
    });
    await new Promise((r) => { srv.listen(0, '127.0.0.1', r); });
    try {
      const url = `http://127.0.0.1:${srv.address().port}`;
      const c = new ApiClient(url, 'one', log);
      await c.ping();
      assert.equal(c.installation, A);
      assert.deepEqual(ownerOf(new MessengerApi({ apiClient: c, log }), { id: 2, name: 'Marc' }).installation, A);
      for (const bad of [undefined, 7, 'x', 'A'.repeat(32), 'a'.repeat(65)]) { answer = { ok: true, installation: bad }; await c.getPermissions(); assert.equal(c.installation, A); }
      // an answer that comes after another server was set up is not its
      answer = { ok: true, installation: B };
      let open;
      gateOpen = new Promise((r) => { open = r; });
      const late = c.ping();
      await new Promise((r) => { setTimeout(r, 30); });
      c.configure(url, 'two');
      open();
      await late;
      assert.equal(c.installation, null);
      const p = c.probe(url, 'three');
      await p.ping();
      c.adopt(p);
      assert.equal(c.installation, B);
    } finally { srv.close(); }
  });
});
