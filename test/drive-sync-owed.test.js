'use strict';

// "Ordner sichern": what is still to come back from Drive stays on a list until it is here, whatever ends the run
// (services/drive-sync.js `owed`); and a file is deleted in Drive only when it is really gone on the PC.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const DriveApi = require('../src/services/drive-api');
const DriveService = require('../src/services/drive');
const DriveSync = require('../src/services/drive-sync');
const ApiClient = require('../src/services/api-client');
const { createMemoryStore } = require('./fixtures/memory-store');
const { driveServer } = require('./fixtures/drive-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const cleanup = [];
after(async () => { for (const fn of cleanup.reverse()) await fn(); });
const tmpDir = (p) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), p)); cleanup.push(() => fs.rmSync(d, { recursive: true, force: true })); return d; };
const write = (root, rel, data) => { const p = path.join(root, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, data); return p; };
const read = (root, rel) => fs.readFileSync(path.join(root, rel), 'utf8');
const exists = (root, rel) => fs.existsSync(path.join(root, rel));
const NAMES = Array.from({ length: 12 }, (_, i) => `g${i}.txt`);

/** A folder with g0 … g11 and „bleibt.txt“, in Drive already. again(): the app starts anew. */
async function setup({ mode = 'sync', dir = '', features = undefined } = {}) {
  const srv = await driveServer(features ? { features } : {});
  cleanup.push(() => srv.close());
  const store = createMemoryStore();
  const stateDir = tmpDir('owed-state-');
  const env = { srv, mode, dir, root: tmpDir('owed-pc-') };
  env.again = async () => {
    if (env.sync) env.sync.stop();
    const apiClient = new ApiClient(srv.url, 'gc_token', log);
    const api = new DriveApi({ apiClient, log, getLang: () => 'de', sleep: async () => {} });
    const svc = new DriveService({ apiClient, api, log, store, timing: { progressMs: 0 } });
    await svc.check();
    env.sync = new DriveSync({
      drive: svc, api, store, dir: stateDir, log, hostname: () => 'Desktop-PC', getDeviceKey: () => 'ab12cd34', getInterfaces: () => ({}), isVpnUp: () => true,
      trashItem: (p) => fs.promises.rm(p, { recursive: true, force: true }), timing: { watch: false, settleMs: 0, emitMs: 0, retryMinMs: 1e6 },
    });
    cleanup.push(() => env.sync.stop());
  };
  await env.again();
  for (const [i, n] of NAMES.entries()) write(env.root, dir + n, `gut ${'x'.repeat(i)}`);
  write(env.root, 'bleibt.txt', 'bleibt');
  env.id = (await env.sync.addFolder({ path: env.root, mode, ...(mode === 'sync' ? { targetId: 10 } : {}) })).folder.id;
  await env.sync.idle();
  const live = (n) => !!n && !n.deleted && (n.parentId === null || !srv.state.nodes.get(n.parentId) || live(srv.state.nodes.get(n.parentId)));
  env.node = (name) => [...srv.state.nodes.values()].find((n) => n.name === name && live(n)) || null;
  env.run = async (o = { full: false, remote: true }) => { env.sync.sync(env.id, o); await env.sync.idle(); return env.view(); };
  env.view = () => { const f = env.sync.status().folders[0]; return [f.state, f.reason]; };
  const file = () => path.join(stateDir, `${env.id}.json`);
  env.owed = () => Object.keys(JSON.parse(fs.readFileSync(file(), 'utf8')).owed);
  env.patch = (fn) => { const s = JSON.parse(fs.readFileSync(file(), 'utf8')); fn(s); fs.writeFileSync(file(), JSON.stringify(s)); };
  env.here = () => NAMES.filter((n) => exists(env.root, dir + n)).length;
  env.inDrive = () => NAMES.filter((n) => env.node(n)).length;
  env.marked = () => NAMES.filter((n) => env.node(n) && env.node(n).deleteAt).length;
  /** Loading ends after `n` files. */
  env.breakAfter = (n, error) => {
    const { api } = env.sync;
    const real = api.downloadTo.bind(api);
    let k = 0;
    api.downloadTo = async (c, to, o) => { if (++k > n) { fs.writeFileSync(to, 'half'); throw Object.assign(new Error('broken off'), error); } return real(c, to, o); };
    return () => { api.downloadTo = real; };
  };
  assert.equal(env.inDrive(), 12);
  return env;
}

async function askedAfterDeleting(env) {
  for (const n of NAMES) fs.rmSync(path.join(env.root, env.dir + n));
  if (env.dir) fs.rmdirSync(path.join(env.root, env.dir));
  assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
}

const ENDS = { 'no space left': { code: 'disk_full' }, 'the connection goes': { code: 'network' } };

describe('"Wiederherstellen" that ends halfway', () => {
  for (const mode of ['sync', 'backup']) for (const dir of ['', 'Ordner/']) for (const [why, error] of Object.entries(ENDS)) for (const n of [10, 0]) {
    it(`${mode}, ${dir || 'top'}, ${why} after ${n} files: nothing is deleted in Drive, the rest comes later`, async () => {
      const env = await setup({ mode, dir, features: ['deleteAfter', 'emptyFiles'] });
      await askedAfterDeleting(env);
      let mend = env.breakAfter(n, error);
      env.sync.confirmDeletes(env.id, 'restore');
      await env.sync.idle();
      assert.equal(env.here(), n);
      assert.equal(env.owed().filter((k) => k.endsWith('.txt')).length, 12 - n);
      for (let i = 0; i < 2; i++) await env.run({ full: true });
      assert.deepEqual([env.inDrive(), env.marked()], [12, 0]);
      mend();
      await env.again(); // the app was ended
      mend = env.breakAfter(0, error);
      await env.run({ full: true });
      assert.deepEqual([env.inDrive(), env.marked()], [12, 0]);
      mend();
      assert.deepEqual(await env.run({ byHand: true }), ['idle', null]);
      assert.deepEqual([env.here(), env.inDrive(), env.owed()], [12, 12, []]);
      // one of them deleted again is deleted
      fs.rmSync(path.join(env.root, `${dir}g3.txt`));
      await env.run({});
      if (mode === 'sync') assert.equal(env.node('g3.txt'), null);
      else assert.ok(env.node('g3.txt').deleteAt);
      assert.equal(env.inDrive(), mode === 'sync' ? 11 : 12);
    });
  }

  it('the list is there before the first file, a list that cannot be written loads nothing', async () => {
    const env = await setup();
    await askedAfterDeleting(env);
    const { api } = env.sync;
    const real = api.downloadTo.bind(api);
    const seen = [];
    api.downloadTo = async (...a) => { seen.push(env.owed().length); return real(...a); };
    const save = env.sync._writeState.bind(env.sync);
    env.sync._writeState = async () => { throw Object.assign(new Error('full'), { code: 'ENOSPC' }); };
    env.sync.confirmDeletes(env.id, 'restore');
    await env.sync.idle();
    assert.deepEqual([seen, env.view()], [[], ['waiting', 'disk_full']]);
    env.sync._writeState = save;
    await env.run({});
    assert.deepEqual([env.here(), env.inDrive()], [12, 12]);
  });

  it('meanwhile in Drive: deleted there is off the list, moved there is fetched to its new place', async () => {
    for (const mode of ['sync', 'backup']) {
      const env = await setup({ mode });
      await askedAfterDeleting(env);
      const mend = env.breakAfter(0, { code: 'network' });
      env.sync.confirmDeletes(env.id, 'restore');
      await env.sync.idle();
      env.srv.mutate.remove(env.node('g1.txt').id);
      env.srv.mutate.place(env.node('g2.txt').id, { name: 'anders.txt' });
      mend();
      assert.deepEqual(await env.run({}), ['idle', null]);
      assert.deepEqual([env.here(), exists(env.root, 'g1.txt'), exists(env.root, 'g2.txt'), read(env.root, 'anders.txt')], [10, false, false, 'gut xx']);
      assert.ok(env.node('anders.txt'));
      assert.deepEqual(env.owed(), []);
    }
  });

  it('renamed in Drive meanwhile to what does not come here: off the list, and never deleted there', async () => {
    const env = await setup();
    await askedAfterDeleting(env);
    const mend = env.breakAfter(0, { code: 'network' });
    env.sync.confirmDeletes(env.id, 'restore');
    await env.sync.idle();
    const { id } = env.node('g1.txt');
    env.srv.mutate.place(id, { name: 'Was?.txt' });
    mend();
    await env.run({});
    assert.deepEqual([env.owed(), env.here()], [[], 11]);
    env.srv.mutate.place(id, { name: 'g1.txt' });
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([env.here(), env.inDrive()], [12, 12]);
  });

  it('not answered yet: asked also when there are fewer meanwhile, and after a restart', async () => {
    const env = await setup();
    await askedAfterDeleting(env);
    for (const n of NAMES.slice(0, 6)) env.srv.mutate.remove(env.node(n).id);
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    await env.again();
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    assert.deepEqual([env.inDrive(), env.sync.status().folders[0].confirm.count, env.sync.status().folders[0].confirm.from], [6, 6, 'pc']);
    // all there again: no question
    for (const n of NAMES.slice(6)) write(env.root, n, 'wieder da');
    assert.deepEqual(await env.run({}), ['idle', null]);
    fs.rmSync(path.join(env.root, 'g7.txt'));
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.equal(env.inDrive(), 5);
  });

  /** Eleven deleted in Drive, one more on the PC. */
  async function bothWays() {
    const env = await setup();
    for (const n of NAMES.slice(0, 11)) env.srv.mutate.remove(env.node(n).id);
    fs.rmSync(path.join(env.root, 'bleibt.txt'));
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    const c = env.sync.status().folders[0].confirm;
    assert.deepEqual([c.count, c.from, c.also], [11, 'drive', 1]);
    return env;
  }

  it('deleted on both sides: the question names both, the answer is for both only when it says so', async () => {
    let env = await bothWays();
    env.sync.confirmDeletes(env.id, 'apply', { both: true });
    await env.sync.idle();
    assert.deepEqual([env.view(), env.here(), env.node('bleibt.txt')], [['idle', null], 1, null]);

    env = await bothWays();
    env.sync.confirmDeletes(env.id, 'apply');
    await env.sync.idle();
    const c = env.sync.status().folders[0].confirm;
    assert.deepEqual([env.view(), env.here(), !!env.node('bleibt.txt'), c.count, c.from, c.also], [['confirm', 'mass_delete'], 1, true, 1, 'pc', undefined]);
    env.sync.confirmDeletes(env.id, 'apply');
    await env.sync.idle();
    assert.deepEqual([env.view(), env.node('bleibt.txt')], [['idle', null], null]);

    env = await bothWays();
    env.sync.confirmDeletes(env.id, 'restore');
    await env.sync.idle();
    assert.deepEqual([env.view(), env.here(), env.inDrive(), exists(env.root, 'bleibt.txt')], [['idle', null], 12, 12, true]);
  });

  it('as many as before, but others: the answer is not for those; one to a question of before does nothing', async () => {
    for (const mode of ['sync', 'backup']) {
      const env = await setup({ mode, features: ['deleteAfter', 'emptyFiles'] });
      for (const n of NAMES.slice(0, 11)) fs.rmSync(path.join(env.root, n));
      await env.run({});
      const first = env.sync.status().folders[0].confirm;
      write(env.root, 'g0.txt', 'wieder da');
      fs.rmSync(path.join(env.root, 'g11.txt'));
      env.sync.confirmDeletes(env.id, 'apply', { sum: first.sum });
      await env.sync.idle();
      const now = env.sync.status().folders[0].confirm;
      assert.deepEqual([env.view(), now.count, env.inDrive(), env.marked()], [['confirm', 'mass_delete'], 11, 12, 0]);
      assert.notEqual(now.sum, first.sum);
      assert.throws(() => env.sync.confirmDeletes(env.id, 'apply', { sum: first.sum }), (e) => e.code === 'changed');
      assert.equal(env.view()[0], 'confirm');
      // fewer than asked about is fine
      write(env.root, 'g5.txt', 'wieder da');
      env.sync.confirmDeletes(env.id, 'apply', { sum: now.sum });
      await env.sync.idle();
      assert.deepEqual([env.view(), env.inDrive() - env.marked()], [['idle', null], 2]);
    }
  });

  it('more deleted after the question: the answer is not for those, it is asked again', async () => {
    const env = await setup();
    for (const n of NAMES.slice(0, 10)) fs.rmSync(path.join(env.root, n));
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    for (const n of NAMES.slice(10)) fs.rmSync(path.join(env.root, n));
    env.sync.confirmDeletes(env.id, 'apply');
    await env.sync.idle();
    assert.deepEqual([env.view(), env.inDrive(), env.sync.status().folders[0].confirm.count], [['confirm', 'mass_delete'], 12, 12]);
    env.sync.confirmDeletes(env.id, 'apply');
    await env.sync.idle();
    assert.deepEqual([env.view(), env.inDrive()], [['idle', null], 0]);
  });

  it('a delete Drive waits for is called off', async () => {
    const env = await setup({ mode: 'backup', features: ['deleteAfter'] });
    fs.rmSync(path.join(env.root, 'g0.txt'));
    await env.run({});
    assert.equal(env.marked(), 1);
    for (const n of NAMES.slice(1)) fs.rmSync(path.join(env.root, n));
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    env.breakAfter(0, { code: 'network' });
    env.sync.confirmDeletes(env.id, 'restore');
    await env.sync.idle();
    assert.equal(env.marked(), 0);
  });

  it('the other way: files deleted in Drive that were to go up again stay on the PC', async () => {
    const env = await setup();
    for (const n of NAMES) env.srv.mutate.remove(env.node(n).id);
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    const { api } = env.sync;
    const real = api.upload.bind(api);
    let k = 0;
    api.upload = async (...a) => { if (++k > 9) throw Object.assign(new Error('gone'), { code: 'network' }); return real(...a); };
    env.sync.confirmDeletes(env.id, 'restore');
    await env.sync.idle();
    await env.again();
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([env.here(), env.inDrive()], [12, 12]);
  });
});

describe('"Rückgängig machen" that ends halfway', () => {
  /** Ten files on the PC are changed, two are gone; Drive has the good ones. */
  async function changed(mode) {
    const env = await setup({ mode });
    for (const n of NAMES.slice(0, 10)) write(env.root, n, `schlecht ${n}`);
    for (const n of NAMES.slice(10)) fs.rmSync(path.join(env.root, n));
    write(env.root, 'neu.txt', 'neu seitdem');
    return env;
  }
  const good = (env) => NAMES.filter((n, i) => exists(env.root, n) && read(env.root, n) === `gut ${'x'.repeat(i)}`).length;
  const bad = (env) => [...env.srv.state.media.values()].filter((m) => String(m.data).startsWith('schlecht')).length;

  for (const mode of ['sync', 'backup']) for (const [why, error] of Object.entries(ENDS)) {
    it(`${mode}, ${why}: the rest comes later, nothing of the PC goes up, a copy of everything stays`, async () => {
      const env = await changed(mode);
      let mend = env.breakAfter(5, error);
      env.sync._onGuard({ locked: false, decided: 'undo' });
      await env.sync.idle();
      assert.equal(good(env), 5);
      await env.run({ full: true });
      mend();
      await env.again();
      mend = env.breakAfter(0, error);
      await env.run({ full: true });
      assert.deepEqual([env.inDrive(), bad(env)], [12, 0]);
      mend();
      assert.deepEqual(await env.run({ byHand: true }), ['idle', null]);
      await env.run({});
      assert.deepEqual([good(env), env.inDrive(), bad(env), env.owed()], [12, 12, 0, []]);
      const copies = fs.readdirSync(env.root).filter((n) => /Konflikt/.test(n));
      assert.deepEqual([copies.length, copies.every((n) => read(env.root, n).startsWith('schlecht'))], [10, true]);
      assert.equal(env.sync.status().folders[0].held, 11);
      assert.equal(env.node('neu.txt'), null);
    });
  }

  it('the app ends before the first run: it is done after the start', async () => {
    const env = await changed('sync');
    env.sync._pump = async () => {};
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await new Promise((r) => setTimeout(r, 50));
    await env.again();
    await env.run({});
    assert.deepEqual([good(env), bad(env)], [12, 0]);
  });

  it('a newer version in Drive meanwhile: the one of then comes back', async () => {
    const env = await changed('backup');
    const mend = env.breakAfter(0, { code: 'network' });
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await env.sync.idle();
    const n = env.node('g4.txt');
    env.srv.state.versions.set(n.id, [{ id: 9001, rev: n.rev, size: n.size, at: new Date().toISOString(), by: 2, mediaId: n.mediaId }]);
    env.srv.mutate.change(n.id, 'spaeter geaendert');
    mend();
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([good(env), read(env.root, 'g4.txt')], [12, 'gut xxxx']);
  });

  it('a file that cannot move aside stays as it is and does not go up', async () => {
    const env = await changed('sync');
    const real = fs.promises.rename;
    fs.promises.rename = async (a, b) => { if (path.basename(a) === 'g2.txt') throw Object.assign(new Error('open'), { code: 'EBUSY' }); return real(a, b); };
    try {
      env.sync._onGuard({ locked: false, decided: 'undo' });
      await env.sync.idle();
      assert.deepEqual([good(env), bad(env), env.view()[0], read(env.root, 'g2.txt')], [11, 0, 'error', 'schlecht g2.txt']);
      assert.deepEqual(env.sync.status().folders[0].failure, { name: 'g2.txt', code: 'file_access' });
    } finally { fs.promises.rename = real; }
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([good(env), bad(env)], [12, 0]);
  });
});

describe('held back after "Rückgängig machen"', () => {
  const bad = (env) => [...env.srv.state.media.values()].filter((m) => String(m.data).startsWith('schlecht')).length;
  /** fn() while the files whose name matches cannot be read. */
  async function unreadable(re, fn) {
    const real = fs.promises.stat;
    fs.promises.stat = async (p, ...a) => { if (re.test(path.basename(String(p)))) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); return real(p, ...a); };
    try { await fn(); } finally { fs.promises.stat = real; }
  }

  it('a copy that cannot be read for a while stays held back, also over a restart', async () => {
    const env = await setup();
    write(env.root, 'g1.txt', 'schlecht');
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await env.sync.idle();
    assert.equal(env.sync.status().folders[0].held, 1);
    await unreadable(/Konflikt/, () => env.run({}));
    await env.again();
    await env.run({});
    assert.deepEqual([env.sync.status().folders[0].held, bad(env)], [1, 0]);
  });

  it('the folder above is renamed or moved: held back there, also when it cannot be read at first', async () => {
    for (const to of ['Neu', 'Andere/Ordner']) for (const blind of [false, true]) {
      const env = await setup({ dir: 'Ordner/' });
      write(env.root, 'Ordner/g1.txt', 'schlecht');
      write(env.root, 'Ordner/neu.txt', 'schlecht neu');
      env.sync._onGuard({ locked: false, decided: 'undo' });
      await env.sync.idle();
      assert.equal(env.sync.status().folders[0].held, 2);
      fs.mkdirSync(path.dirname(path.join(env.root, to)), { recursive: true });
      fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, to));
      if (blind) await unreadable(/Konflikt|^neu|^g2/, () => env.run({}));
      for (let i = 0; i < 2; i++) await env.run({});
      assert.deepEqual([env.sync.status().folders[0].held, bad(env), env.node('neu.txt'), env.inDrive()], [2, 0, null, 12], `${to} ${blind}`);
    }
  });

  for (const mode of ['sync', 'backup']) it(`${mode}, the folder has a name for a while that does not go to Drive`, async () => {
    const env = await setup({ mode, dir: 'Ordner/' });
    write(env.root, 'Ordner/g1.txt', 'schlecht');
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await env.sync.idle();
    const mv = (a, b) => fs.renameSync(path.join(env.root, a), path.join(env.root, b));
    mv('Ordner', ' Ordner');
    await env.run({});
    // and once more, while it has that name
    write(env.root, ' Ordner/g2.txt', 'schlecht zwei');
    write(env.root, ' Ordner/neu.txt', 'schlecht neu');
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await env.sync.idle();
    await env.again();
    mv(' Ordner', 'Gut');
    for (let i = 0; i < 2; i++) await env.run({});
    assert.deepEqual([bad(env), env.node('neu.txt'), env.sync.status().folders[0].held], [0, null, 3]);
    assert.equal(env.inDrive(), 12);
    // changed by the person after that: as any file
    write(env.root, 'Gut/neu.txt', 'von der Person');
    await env.run({});
    assert.ok(env.node('neu.txt'));
  });

  it('the folder gets such a name before the files are back: they wait, and nothing of it is deleted in Drive', async () => {
    const env = await setup({ dir: 'Ordner/' });
    for (const n of NAMES.slice(0, 3)) write(env.root, `Ordner/${n}`, `schlecht ${n}`);
    const mend = env.breakAfter(1, { code: 'network' });
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await env.sync.idle();
    fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, ' Ordner'));
    mend();
    for (let i = 0; i < 2; i++) await env.run({});
    assert.deepEqual([env.inDrive(), bad(env), exists(env.root, 'Ordner')], [12, 0, false]);
    fs.renameSync(path.join(env.root, ' Ordner'), path.join(env.root, 'Ordner'));
    for (let i = 0; i < 2; i++) await env.run({});
    assert.deepEqual([env.view(), env.here(), env.inDrive(), bad(env), env.owed(), read(env.root, 'Ordner/g2.txt')], [['idle', null], 12, 12, 0, [], 'gut xx']);
  });

  it('every file in the folder is to be replaced when it gets such a name: still it, and the status says how many wait', async () => {
    for (const mode of ['sync', 'backup']) {
      const env = await setup({ mode, dir: 'Ordner/' });
      for (const n of NAMES) write(env.root, `Ordner/${n}`, `schlecht ${n}`);
      const mend = env.breakAfter(0, { code: 'network' });
      env.sync._onGuard({ locked: false, decided: 'undo' });
      await env.sync.idle();
      assert.equal(env.sync.status().folders[0].waits, 0);
      fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, ' Ordner'));
      mend();
      for (let i = 0; i < 2; i++) await env.run({});
      assert.deepEqual([env.sync.status().folders[0].waits, exists(env.root, 'Ordner'), env.inDrive(), bad(env)], [12, false, 12, 0]);
      fs.renameSync(path.join(env.root, ' Ordner'), path.join(env.root, 'Ordner'));
      for (let i = 0; i < 2; i++) await env.run({});
      assert.deepEqual([env.view(), env.sync.status().folders[0].waits, env.here(), env.inDrive(), bad(env), read(env.root, 'Ordner/g2.txt')], [['idle', null], 0, 12, 12, 0, 'gut xx']);
    }
  });

  it('the folder above is renamed before the files are back: what is to be replaced does not go up', async () => {
    const env = await setup({ dir: 'Ordner/' });
    for (const n of NAMES.slice(0, 3)) write(env.root, `Ordner/${n}`, `schlecht ${n}`);
    const mend = env.breakAfter(0, { code: 'network' });
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await env.sync.idle();
    fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, 'Neu'));
    mend();
    for (let i = 0; i < 3; i++) await env.run({});
    assert.deepEqual([bad(env), env.inDrive()], [0, 12]);
  });

  it('the app ended before it noted that a folder was renamed: Drive has the good ones under the new name', async () => {
    for (const mode of ['sync', 'backup']) {
      const env = await setup({ mode, dir: 'Ordner/' });
      fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, 'Neu'));
      const save = DriveSync.prototype._writeState;
      env.sync._writeState = async () => {};
      await env.run({});
      assert.ok(env.node('Neu'));
      await env.again();
      assert.equal(env.sync._writeState, save);
      write(env.root, 'Neu/g1.txt', 'schlecht');
      env.sync._onGuard({ locked: false, decided: 'undo' });
      await env.sync.idle();
      await env.run({});
      assert.deepEqual([bad(env), read(env.root, 'Neu/g1.txt'), env.inDrive(), env.sync.status().folders[0].held], [0, 'gut x', 12, 1]);
    }
  });

  it('a state that cannot be written, and then the app ends: it is done all the same', async () => {
    const env = await setup();
    write(env.root, 'g1.txt', 'schlecht');
    env.sync._writeState = async () => { throw Object.assign(new Error('full'), { code: 'ENOSPC' }); };
    env.sync._onGuard({ locked: false, decided: 'undo' });
    await env.sync.idle();
    assert.deepEqual(env.view(), ['waiting', 'disk_full']);
    await env.again();
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([read(env.root, 'g1.txt'), bad(env)], ['gut x', 0]);
    // once: what is changed afterwards goes up
    write(env.root, 'g1.txt', 'spaeter geaendert');
    await env.again();
    await env.run({});
    assert.equal(String(env.srv.state.media.get(env.node('g1.txt').mediaId).data), 'spaeter geaendert');
  });

  it('a file that could not be read when it was noted is held back later', async () => {
    const env = await setup();
    write(env.root, 'neu.txt', 'schlecht neu');
    await unreadable(/^neu/, async () => { env.sync._onGuard({ locked: false, decided: 'undo' }); await env.sync.idle(); });
    await env.again();
    await env.run({});
    assert.deepEqual([env.sync.status().folders[0].held, bad(env), env.node('neu.txt')], [1, 0, null]);
    write(env.root, 'neu.txt', 'von der Person geaendert');
    await env.run({});
    assert.ok(env.node('neu.txt'));
  });

  it('one that is gone in Drive meanwhile, and not to be read now', async () => {
    const env = await setup();
    write(env.root, 'g1.txt', 'schlecht');
    const mend = env.breakAfter(0, { code: 'network' });
    const real = fs.promises.rename;
    fs.promises.rename = async (a, b) => { if (path.basename(a) === 'g1.txt') throw Object.assign(new Error('open'), { code: 'EBUSY' }); return real(a, b); };
    try { env.sync._onGuard({ locked: false, decided: 'undo' }); await env.sync.idle(); } finally { fs.promises.rename = real; }
    mend();
    env.srv.mutate.remove(env.node('g1.txt').id);
    await unreadable(/^g1\.txt/, () => env.run({}));
    await env.run({});
    assert.deepEqual([env.owed(), env.sync.status().folders[0].held, bad(env), read(env.root, 'g1.txt')], [[], 1, 0, 'schlecht']);
  });
});

describe('the stored state', () => {
  it('paths are those inside the folder', async () => {
    const env = await setup();
    const outside = tmpDir('owed-outside-');
    write(outside, 'fremd.txt', 'fremd');
    const rel = path.relative(env.root, outside).split(path.sep).join('/');
    const g1 = env.node('g1.txt');
    env.sync.stop();
    for (const o of [
      { path: 'g1.txt', pc: `${rel}/fremd.txt`, aside: `${rel}/weg.txt` }, { path: 'g1.txt', pc: 'g1.txt', aside: '../weg.txt' }, { path: 'g1.txt', pc: outside, aside: null },
      { path: 'g1.txt', pc: '..\\fremd.txt', aside: null }, { path: 'g1.txt', pc: 'C:/fremd.txt', aside: null }, { path: `${rel}/fremd.txt`, pc: 'g1.txt', aside: null },
    ]) {
      env.patch((s) => { s.owed = { [o.path.toLowerCase()]: { ...o, dir: false, undo: true, nodeId: g1.id, rev: 0, size: 1, mtime: 1, sha256: null } }; s.base['../x.txt'] = { ...s.base['g1.txt'], path: '../x.txt' }; });
      await env.again();
      assert.deepEqual(await env.run({}), ['idle', null], JSON.stringify(o));
      assert.deepEqual([fs.readdirSync(outside), read(outside, 'fremd.txt'), env.inDrive(), env.here()], [['fremd.txt'], 'fremd', 12, 12]);
    }
    assert.throws(() => env.sync._abs({ root: env.root }, '../x'), (e) => e.code === 'invalid');
  });

  it('of an older version: files missing at the first run are asked about once', async () => {
    const env = await setup();
    env.patch((s) => { delete s.place; });
    await env.again();
    fs.rmSync(path.join(env.root, 'g1.txt'));
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    assert.equal(env.inDrive(), 12);
    env.sync.confirmDeletes(env.id, 'apply');
    await env.sync.idle();
    assert.equal(env.inDrive(), 11);
    fs.rmSync(path.join(env.root, 'g2.txt'));
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.equal(env.inDrive(), 10);
  });
});

describe('missing is not deleted', () => {
  it('a file that cannot be read now', async () => {
    const env = await setup();
    const real = fs.promises.stat;
    fs.promises.stat = async (p, ...a) => { if (path.basename(String(p)) === 'g5.txt') throw Object.assign(new Error('no'), { code: 'EACCES' }); return real(p, ...a); };
    try { await env.run({}); } finally { fs.promises.stat = real; }
    assert.equal(env.inDrive(), 12);
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([env.here(), env.inDrive()], [12, 12]);
  });

  it('a folder that is a link now', async () => {
    const env = await setup({ dir: 'Ordner/' });
    const other = path.join(tmpDir('owed-other-'), 'Ordner');
    fs.renameSync(path.join(env.root, 'Ordner'), other);
    fs.symlinkSync(other, path.join(env.root, 'Ordner'), 'junction');
    await env.run({});
    assert.deepEqual([env.view(), env.inDrive()], [['idle', null], 12]);
  });

  it('a file that is too large now, on either side', async () => {
    const env = await setup();
    env.sync.setSettings({ maxFileBytes: 100 });
    await env.sync.idle();
    write(env.root, 'g1.txt', 'y'.repeat(200));
    env.srv.mutate.change(env.node('g2.txt').id, 'z'.repeat(200));
    await env.run({});
    assert.deepEqual([env.inDrive(), env.here(), read(env.root, 'g2.txt')], [12, 12, 'gut xx']);
    env.sync.setSettings({ maxFileBytes: 1000 });
    await env.sync.idle();
    assert.equal(read(env.root, 'g2.txt'), 'z'.repeat(200));
    assert.equal(env.node('g1.txt').size, 200);
  });

  it('another folder in its place: asked, however few', async () => {
    const env = await setup();
    for (const n of NAMES.slice(0, 11)) fs.rmSync(path.join(env.root, n));
    await env.run({});
    env.sync.confirmDeletes(env.id, 'apply');
    await env.sync.idle();
    assert.equal(env.inDrive(), 1);
    fs.renameSync(env.root, `${env.root}-alt`);
    cleanup.push(() => fs.rmSync(`${env.root}-alt`, { recursive: true, force: true }));
    assert.deepEqual(await env.run({}), ['error', 'folder_missing']);
    fs.mkdirSync(env.root);
    assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    assert.deepEqual([env.inDrive(), env.sync.status().folders[0].confirm.count], [1, 3]); // … and the one that was in Drive before
    env.sync.confirmDeletes(env.id, 'restore');
    await env.sync.idle();
    assert.deepEqual([env.here(), read(env.root, 'bleibt.txt')], [1, 'bleibt']);
    // the folder is known from now on: one file goes without a question
    fs.rmSync(path.join(env.root, 'bleibt.txt'));
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.equal(env.node('bleibt.txt'), null);
  });

  it('the folder goes away while files are loaded: no new one is made', async () => {
    const env = await setup();
    for (let i = 0; i < 3; i++) env.srv.mutate.file(10, `mehr${i}.txt`, 'mehr');
    const { _download } = DriveSync.prototype;
    env.sync._download = async function download(...a) { await _download.apply(this, a); if (exists(env.root, 'g0.txt')) fs.renameSync(env.root, `${env.root}-weg`); };
    cleanup.push(() => fs.rmSync(`${env.root}-weg`, { recursive: true, force: true }));
    assert.deepEqual(await env.run({}), ['error', 'folder_missing']);
    assert.equal(fs.existsSync(env.root), false);
    fs.renameSync(`${env.root}-weg`, env.root);
    delete env.sync._download;
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([env.here(), env.inDrive(), exists(env.root, 'mehr2.txt')], [12, 12, true]);
  });

  it('there again when it is about to be deleted in Drive', async () => {
    const env = await setup();
    const p = path.join(env.root, 'g6.txt');
    fs.renameSync(p, `${env.root}-g6`);
    cleanup.push(() => fs.rmSync(`${env.root}-g6`, { force: true }));
    const real = env.sync._suspicious.bind(env.sync);
    env.sync._suspicious = async (...a) => { fs.renameSync(`${env.root}-g6`, p); env.sync._suspicious = real; return real(...a); };
    await env.run({});
    assert.equal(env.inDrive(), 12);
  });

  it('files under new names that did not go up yet: the old ones stay in Drive', async () => {
    const env = await setup({ dir: 'Ordner/' });
    fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, 'Neu'));
    const { api } = env.sync;
    const { upload, place } = api;
    const no = async () => { throw Object.assign(new Error('no'), { code: 'failed', status: 500 }); };
    Object.assign(api, { upload: no, place: no });
    env.sync._runtime(env.id).allowDeletes = true;
    await env.run({});
    assert.equal(env.inDrive(), 12);
    Object.assign(api, { upload, place });
    await env.run({});
    assert.equal(env.inDrive(), 12);
    assert.equal(env.node('Ordner'), null);
  });

  it('a state of an older version has no list', async () => {
    const env = await setup();
    env.patch((s) => { delete s.owed; delete s.undo; delete s.place; });
    await env.again();
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([env.here(), env.inDrive(), env.owed()], [12, 12, []]);
  });
});

describe('little free space', () => {
  it('where the free space seems too little the smallest file is tried', async () => {
    const env = await setup();
    for (const [n, size] of [['a.bin', 900], ['b.bin', 300], ['c.bin', 600]]) env.srv.mutate.file(10, n, 'x'.repeat(size));
    env.sync.statfs = async () => ({ bavail: 0, bsize: 1 });
    const tried = [];
    env.sync.api.downloadTo = async (c) => { tried.push(c.size); throw Object.assign(new Error('full'), { code: 'disk_full' }); };
    assert.deepEqual([await env.run(), tried], [['waiting', 'disk_full'], [300]]);
  });

  it('a drive that does not say how much is free is asked once in a run', async () => {
    const env = await setup();
    for (let i = 0; i < 4; i++) env.srv.mutate.file(10, `n${i}.txt`, 'neu');
    let asked = 0;
    env.sync.timing.statfsMs = 20;
    env.sync.statfs = () => { asked++; return new Promise(() => {}); };
    assert.deepEqual([await env.run(), asked, exists(env.root, 'n3.txt')], [['idle', null], 1, true]);
  });
});

describe('names Windows keeps for devices, on both sides already', () => {
  const OWN = ['aux.txt', 'nul/drin.txt', 'Projekt/con.md', 'Projekt/normal.txt'];
  /** The files besides g1 … g11: on the PC, in Drive (also those marked for deletion), in the recycle bin. */
  async function table(mode, change) {
    const env = await setup({ mode, features: ['deleteAfter', 'emptyFiles'] });
    for (const n of OWN) write(env.root, n, `Inhalt ${n}`);
    await env.run({});
    const gone = [];
    env.sync.trashItem = async (q) => { gone.push(path.relative(env.root, q)); fs.rmSync(q, { recursive: true, force: true }); };
    await change(env);
    for (let i = 0; i < 2; i++) assert.deepEqual(await env.run({}), ['idle', null]);
    const top = env.node('bleibt.txt').parentId;
    const other = (rel) => !/^(g([1-9]|1[01])|bleibt)\.txt$|^Brief\.pdf$|Konflikt/.test(rel);
    const pc = fs.readdirSync(env.root, { recursive: true }).map(String).map((x) => x.split(path.sep).join('/')).filter((x) => other(x) && fs.statSync(path.join(env.root, x)).isFile()).sort();
    const drive = [];
    for (const n of env.srv.state.nodes.values()) {
      let [rel, x, off] = [n.name, n, !!n.deleteAt];
      while (x && !x.deleted && x.parentId !== top) { x = env.srv.state.nodes.get(x.parentId); if (x) { rel = `${x.name}/${rel}`; off = off || !!x.deleteAt; } }
      if (x && !x.deleted && !n.deleted && !n.isDir && other(rel)) drive.push(off ? `(${rel})` : rel);
    }
    return { env, pc, drive: drive.sort(), gone };
  }
  const mv = (a, b) => (env) => fs.renameSync(path.join(env.root, a), path.join(env.root, b));
  const ALL = ['Projekt/con.md', 'Projekt/normal.txt', 'aux.txt', 'g0.txt', 'nul/drin.txt'];
  const but = (out, add = []) => [...ALL.filter((x) => !out.includes(x)), ...add].sort();
  const PC = [
    ['nothing', () => {}, ALL],
    ['changed', (env) => { write(env.root, 'aux.txt', 'neuer Inhalt'); write(env.root, 'nul/drin.txt', 'neu drin'); }, ALL],
    ['deleted', (env) => fs.rmSync(path.join(env.root, 'aux.txt')), but(['aux.txt']), ['(aux.txt)']],
    ['aux.txt renamed to hilfe.txt', mv('aux.txt', 'hilfe.txt'), but(['aux.txt'], ['hilfe.txt'])],
    ['the folder nul renamed to Nummer', mv('nul', 'Nummer'), but(['nul/drin.txt'], ['Nummer/drin.txt'])],
    ['g0.txt renamed to com1.txt', mv('g0.txt', 'com1.txt'), but(['g0.txt'], ['com1.txt'])],
    ['the folder Projekt renamed to prn', mv('Projekt', 'prn'), but(ALL.slice(0, 2), ['prn/con.md', 'prn/normal.txt'])],
    ['the folder Projekt renamed to Projekt2', mv('Projekt', 'Projekt2'), but(ALL.slice(0, 2), ['Projekt2/con.md', 'Projekt2/normal.txt'])],
    ['a file next to one deleted', (env) => fs.rmSync(path.join(env.root, 'Projekt/normal.txt')), but(['Projekt/normal.txt']), ['(Projekt/normal.txt)']],
    ['the folder Projekt deleted', (env) => fs.rmSync(path.join(env.root, 'Projekt'), { recursive: true }), but(ALL.slice(0, 2)), ['(Projekt/con.md)', '(Projekt/normal.txt)']],
    ['"Rückgängig machen"', async (env) => { write(env.root, 'g1.txt', 'schlecht'); env.sync._onGuard({ locked: false, decided: 'undo' }); await env.sync.idle(); }, ALL],
  ];
  for (const mode of ['sync', 'backup']) for (const [name, change, want, marked = []] of PC) {
    it(`${mode}, on the PC: ${name}`, async () => {
      const r = await table(mode, change);
      assert.deepEqual([r.pc, r.drive, r.gone], [want, mode === 'sync' ? want : [...want, ...marked].sort(), []]);
      assert.equal(r.env.sync.status().folders[0].skipped, 0);
      if (name === 'changed') assert.equal(String(r.env.srv.state.media.get(r.env.node('aux.txt').mediaId).data), 'neuer Inhalt');
    });
  }

  const place = (from, to) => (env) => env.srv.mutate.place(env.node(from).id, { name: to });
  const DRIVE = [
    ['aux.txt renamed to hilfe.txt', place('aux.txt', 'hilfe.txt'), but(['aux.txt'], ['hilfe.txt']), but(['aux.txt'], ['hilfe.txt']), 0],
    ['aux.txt deleted', (env) => env.srv.mutate.remove(env.node('aux.txt').id), but(['aux.txt']), but(['aux.txt']), 0, ['aux.txt']],
    ['aux.txt changed', (env) => env.srv.mutate.change(env.node('aux.txt').id, 'aus Drive'), ALL, ALL, 0],
    // the PC keeps what has a name in Drive that does not come here
    ['g0.txt renamed to com1.txt', place('g0.txt', 'com1.txt'), ALL, but(['g0.txt'], ['com1.txt']), 1],
    ['g0.txt renamed to Was?.txt', place('g0.txt', 'Was?.txt'), ALL, but(['g0.txt'], ['Was?.txt']), 1],
    ['the folder Projekt renamed to prn', place('Projekt', 'prn'), ALL, but(ALL.slice(0, 2), ['prn/con.md', 'prn/normal.txt']), 1],
  ];
  for (const [name, change, pc, drive, skipped, gone = []] of DRIVE) {
    it(`in Drive: ${name}`, async () => {
      const r = await table('sync', change);
      assert.deepEqual([r.pc, r.drive, r.gone, r.env.sync.status().folders[0].skipped], [pc, drive, gone, skipped]);
      if (name.endsWith('changed')) assert.equal(read(r.env.root, 'aux.txt'), 'aus Drive');
    });
  }

  it('renamed in Drive and back; another file under the old name meanwhile; deleted there after all', async () => {
    const r = await table('sync', place('g0.txt', 'com1.txt'));
    const { env } = r;
    write(env.root, 'g0.txt', 'am PC geaendert');
    await env.run({});
    env.srv.mutate.place(env.node('com1.txt').id, { name: 'g0.txt' });
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.equal(String(env.srv.state.media.get(env.node('g0.txt').mediaId).data), 'am PC geaendert');
    env.srv.mutate.place(env.node('g0.txt').id, { name: 'com1.txt' });
    await env.run({});
    env.srv.mutate.file(10, 'g0.txt', 'eine andere');
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([read(env.root, 'g0.txt'), r.gone], ['eine andere', []]);
    env.srv.mutate.place(env.node('g0.txt').id, { name: 'com2.txt' });
    await env.run({});
    env.srv.mutate.remove(env.node('com2.txt').id);
    await env.run({});
    assert.deepEqual([exists(env.root, 'g0.txt'), r.gone], [false, ['g0.txt']]);
  });

  it('what is new below such a folder comes, a new device name in it does not', async () => {
    const { env } = await table('sync', () => {});
    const { id } = env.node('nul');
    env.srv.mutate.file(id, 'dazu.txt', 'x');
    env.srv.mutate.file(id, 'lpt1.txt', 'x');
    await env.run({});
    const f = env.sync.status().folders[0];
    assert.deepEqual([fs.readdirSync(path.join(env.root, 'nul')).sort(), f.skipped, f.skippedNames.names], [['dazu.txt', 'drin.txt'], 1, ['lpt1.txt']]);
  });
});

describe('left out for the name', () => {
  it('files from Drive that Windows does not take are counted and named', async () => {
    const env = await setup();
    for (const n of ['a:b.txt', 'nul.txt', 'Punkt.']) env.srv.mutate.file(10, n, 'x');
    const dir = env.srv.mutate.dir(10, 'Was?');
    env.srv.mutate.file(dir.id, 'drin.txt', 'x');
    assert.deepEqual(await env.run({}), ['idle', null]);
    const f = env.sync.status().folders[0];
    assert.deepEqual([f.skipped, f.skippedNames.count, f.skippedNames.names.sort()], [4, 4, ['Punkt.', 'Was?', 'a:b.txt', 'nul.txt']]);
    assert.deepEqual(fs.readdirSync(env.root).filter((n) => !/^(g\d+|bleibt)\.txt$|^Brief/.test(n)), []);
    env.srv.mutate.place(env.node('a:b.txt').id, { name: 'a-b.txt' });
    await env.run({});
    assert.deepEqual([read(env.root, 'a-b.txt'), env.sync.status().folders[0].skipped], ['x', 3]);
  });

  it('only saved: what is in Drive only does not count', async () => {
    const env = await setup({ mode: 'backup' });
    env.srv.mutate.file(env.node('bleibt.txt').parentId, 'a:b.txt', 'x');
    await env.run({});
    assert.deepEqual([env.sync.status().folders[0].skipped, env.sync.status().folders[0].skippedNames], [0, { count: 0, names: [] }]);
  });
});

describe('a name the other side does not take', () => {
  const apart = (env) => env.sync.status().folders[0].apart;
  const text = (env, name) => String(env.srv.state.media.get(env.node(name).mediaId).data);
  const live = (env, name) => { const n = env.node(name); return !!n && !n.deleteAt; };

  for (const mode of ['sync', 'backup']) {
    it(`${mode}, a file on the PC: Drive keeps it under the old one, also when it is changed then, and after a restart`, async () => {
      const env = await setup({ mode, features: ['deleteAfter', 'emptyFiles'] });
      fs.renameSync(path.join(env.root, 'g3.txt'), path.join(env.root, ' g3.txt'));
      assert.deepEqual(await env.run({}), ['idle', null]);
      assert.deepEqual([live(env, 'g3.txt'), apart(env)], [true, { count: 1, items: [{ pc: ' g3.txt', drive: 'g3.txt' }] }]);
      write(env.root, ' g3.txt', 'weiter geschrieben');
      await env.run({});
      await env.again();
      await env.run({});
      assert.deepEqual([live(env, 'g3.txt'), text(env, 'g3.txt'), exists(env.root, 'g3.txt'), apart(env).count], [true, 'gut xxx', false, 1]);
      // another such name
      fs.renameSync(path.join(env.root, ' g3.txt'), path.join(env.root, '  g3.txt'));
      await env.run({});
      assert.deepEqual([live(env, 'g3.txt'), apart(env).items[0].pc], [true, '  g3.txt']);
      // a good one again: as any file
      fs.renameSync(path.join(env.root, '  g3.txt'), path.join(env.root, 'gut.txt'));
      await env.run({});
      assert.deepEqual([text(env, 'gut.txt'), live(env, 'g3.txt'), apart(env).count], ['weiter geschrieben', false, 0]);
    });

    it(`${mode}, a folder on the PC; deleted after that it is deleted`, async () => {
      const env = await setup({ mode, dir: 'Ordner/', features: ['deleteAfter', 'emptyFiles'] });
      fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, ' Ordner'));
      assert.deepEqual(await env.run({}), ['idle', null]);
      assert.deepEqual([env.inDrive(), env.marked(), live(env, 'Ordner'), apart(env)], [12, 0, true, { count: 1, items: [{ pc: ' Ordner', drive: 'Ordner' }] }]);
      write(env.root, ' Ordner/g1.txt', 'geaendert');
      await env.run({});
      assert.deepEqual([live(env, 'Ordner'), exists(env.root, 'Ordner')], [true, false]);
      fs.rmSync(path.join(env.root, ' Ordner'), { recursive: true });
      assert.deepEqual(await env.run({}), ['confirm', 'mass_delete']);
    });
  }

  it('a folder in which something changed before it was renamed is still it; one with other files is not', async () => {
    const env = await setup({ dir: 'Ordner/' });
    write(env.root, 'Ordner/g1.txt', 'geaendert');
    fs.rmSync(path.join(env.root, 'Ordner/g2.txt'));
    fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, ' Ordner'));
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([env.inDrive(), apart(env).count], [12, 1]);

    const two = await setup({ dir: 'Ordner/' });
    fs.rmSync(path.join(two.root, 'Ordner'), { recursive: true });
    for (const n of ['g1.txt', 'x.txt', 'y.txt']) write(two.root, ` Anderer/${n}`, n);
    assert.deepEqual(await two.run({}), ['confirm', 'mass_delete']);
  });

  it('the old name is used again on the PC, or gone in Drive: as any file', async () => {
    const env = await setup();
    for (const n of ['g3.txt', 'g4.txt']) fs.renameSync(path.join(env.root, n), path.join(env.root, ` ${n}`));
    await env.run({});
    write(env.root, 'g3.txt', 'eine neue');
    env.srv.mutate.remove(env.node('g4.txt').id);
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([text(env, 'g3.txt'), apart(env).count, exists(env.root, ' g4.txt')], ['eine neue', 0, true]);
  });

  it('the folder above is renamed, on the PC or in Drive', async () => {
    const env = await setup({ dir: 'Ordner/' });
    fs.renameSync(path.join(env.root, 'Ordner/g3.txt'), path.join(env.root, 'Ordner/ g3.txt'));
    await env.run({});
    fs.renameSync(path.join(env.root, 'Ordner'), path.join(env.root, 'Neu'));
    assert.deepEqual(await env.run({}), ['idle', null]);
    assert.deepEqual([env.inDrive(), env.node('Ordner'), apart(env)], [12, null, { count: 1, items: [{ pc: ' g3.txt', drive: 'g3.txt' }] }]);
    env.srv.mutate.place(env.node('Neu').id, { name: 'Dritter' });
    for (let i = 0; i < 2; i++) await env.run({});
    assert.deepEqual([env.inDrive(), fs.readdirSync(path.join(env.root, 'Dritter')).length, apart(env).count], [12, 12, 1]);
  });

  it('a copy that was there before is not it: deleted is deleted', async () => {
    const env = await setup();
    fs.cpSync(path.join(env.root, 'g3.txt'), path.join(env.root, ' Kopie.txt'), { preserveTimestamps: true });
    await env.run({});
    fs.rmSync(path.join(env.root, 'g3.txt'));
    await env.run({});
    assert.deepEqual([env.node('g3.txt'), apart(env).count], [null, 0]);
  });

  /** a.txt and b.txt with the same size and time. */
  async function twins() {
    const env = await setup();
    const at = new Date('2026-01-01T12:00:00Z');
    for (const [n, d] of [['a.txt', 'AAAA'], ['b.txt', 'BBBB']]) fs.utimesSync(write(env.root, n, d), at, at);
    await env.run({});
    const mv = (x, y) => fs.renameSync(path.join(env.root, x), path.join(env.root, y));
    const rm = (x) => fs.rmSync(path.join(env.root, x));
    return { env, mv, rm, drive: () => ['a.txt', 'b.txt'].filter((n) => env.node(n)).map((n) => text(env, n)).join() };
  }

  for (const [from, other] of [['a.txt', 'b.txt'], ['b.txt', 'a.txt']]) {
    it(`two that look the same, ${from} renamed and ${other} deleted: Drive keeps both, the page names it once`, async () => {
      const { env, mv, rm, drive } = await twins();
      mv(from, ' x.txt');
      rm(other);
      for (let i = 0; i < 2; i++) assert.deepEqual(await env.run({}), ['idle', null]);
      assert.deepEqual([drive(), apart(env).count, apart(env).items[0].pc], ['AAAA,BBBB', 1, ' x.txt']);
      rm(' x.txt');
      await env.run({});
      assert.equal(drive(), '');
    });
  }

  it('two that look the same, both renamed, one of them deleted then: both stay in Drive as long as the other is there', async () => {
    for (const first of [' y.txt', ' z.txt']) {
      const { env, mv, rm, drive } = await twins();
      mv('a.txt', ' z.txt');
      mv('b.txt', ' y.txt');
      await env.run({});
      assert.deepEqual(apart(env).items.map((x) => x.pc).sort(), [' y.txt', ' z.txt']);
      rm(first);
      await env.run({});
      await env.again();
      await env.run({});
      assert.deepEqual([drive(), apart(env).count], ['AAAA,BBBB', 1]);
    }
  });

  it('where it is cannot be looked at for a run: as it was', async () => {
    const env = await setup({ dir: 'Ordner/' });
    fs.renameSync(path.join(env.root, 'Ordner/g3.txt'), path.join(env.root, 'Ordner/ g3.txt'));
    await env.run({});
    write(env.root, 'Ordner/ g3.txt', 'geaendert');
    const { stat, readdir } = fs.promises;
    const no = async () => { throw Object.assign(new Error('no'), { code: 'EACCES' }); };
    fs.promises.readdir = async (p, ...a) => (path.basename(String(p)) === 'Ordner' ? no() : readdir(p, ...a));
    try { await env.run({}); } finally { fs.promises.readdir = readdir; }
    fs.promises.stat = async (p, ...a) => (path.basename(String(p)) === ' g3.txt' ? no() : stat(p, ...a));
    try { await env.run({}); } finally { fs.promises.stat = stat; }
    await env.run({});
    assert.deepEqual([env.inDrive(), text(env, 'g3.txt'), apart(env).count], [12, 'gut xxx', 1]);
  });

  it('in Drive: named too, with the name it has on the PC', async () => {
    const env = await setup({ dir: 'Ordner/' });
    env.srv.mutate.place(env.node('Ordner').id, { name: 'Was?' });
    env.srv.mutate.place(env.node('bleibt.txt').id, { name: 'a:b.txt' });
    await env.run({});
    assert.deepEqual(apart(env).items.sort((a, b) => (a.pc < b.pc ? -1 : 1)), [{ pc: 'Ordner', drive: 'Was?' }, { pc: 'bleibt.txt', drive: 'a:b.txt' }]);
    assert.equal(env.here(), 12);
  });
});

it('why one file did not come: Node’s own codes as everywhere in the app', async () => {
  for (const [error, code] of [[{ code: 'ECONNRESET', syscall: 'read' }, 'network'], [{ code: 'EBUSY' }, 'file_access'], [{ code: 'EPERM', syscall: 'rename' }, 'file_access'], [{ code: 'weird_one' }, 'weird_one']]) {
    const env = await setup();
    env.srv.mutate.file(10, 'neu.txt', 'x');
    env.breakAfter(0, error);
    assert.deepEqual(await env.run({}), ['error', 'some_failed']);
    assert.deepEqual(env.sync.status().folders[0].failure, { name: 'neu.txt', code });
  }
});
