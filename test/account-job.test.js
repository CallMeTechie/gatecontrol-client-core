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
const NotesService = require('../src/services/notes');
const DriveApi = require('../src/services/drive-api');
const DriveService = require('../src/services/drive');
const MailService = require('../src/services/mail');
const { accountJob } = require('../src/utils/account-job');
const { messengerServer, API } = require('./fixtures/messenger-server');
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
    const job = accountJob(api, async () => {
      await api.me();
      await began.open;
      await accountJob(api, () => api.me()); // a job in the job belongs to it
    });
    await until(() => a.state.requests.length === 1);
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

  for (const reset of [true, false]) {
    it(`Chats: the outbox ends with its account${reset ? '' : ', also without reset()'}`, async () => {
      const { b, conv, box, api, change, dropped } = await outbox();
      const g = gate();
      const upload = api.upload.bind(api);
      let up = false;
      api.upload = async (x) => { const r = await upload(x); up = true; await g.open; return r; };
      box.start();
      await box.add({ conversationId: conv, body: file, files });
      await box.add({ conversationId: conv, body: { kind: 'text', text: 'dahinter' } });
      await until(() => up);
      change();
      if (reset) await box.reset();
      g.go();
      await until(() => box.size() === 0);
      await pause(80);
      assert.deepEqual(writes(b), []);
      assert.deepEqual(dropped, [{ count: 2 }]);
      // the new one sends as ever
      await box.add({ conversationId: conv, body: { kind: 'text', text: 'neu' } });
      await until(() => b.state.msgs.get(conv).length === 1);
      assert.equal(b.state.msgs.get(conv)[0].text, 'neu');
    });
  }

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
