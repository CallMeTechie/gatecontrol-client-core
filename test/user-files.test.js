'use strict';

// UserFiles (services/user-files.js) with a helper in Node that speaks the protocol of gc-files-helper.exe
// (fixtures/user-files-fake.js): numbers instead of paths, names, a helper that does not start, dies or lies.
// The real one: files-helper/tests and user-files.win.test.js.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const UserFiles = require('../src/services/user-files');
const { options } = require('./fixtures/user-files-fake');

const cleanups = [];
afterEach(async () => { while (cleanups.length) await cleanups.pop()(); });
const code = (c) => (e) => { assert.equal(e.code, c); return true; };
function setup(fake, more = {}) {
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-uf-')));
  const dl = path.join(d, 'Downloads');
  const lines = [];
  const u = new UserFiles({ ...options(dl, fake), log: { info() {}, warn: (x) => lines.push(x) }, ...more });
  cleanups.push(() => { u.stop(); fs.rmSync(d, { recursive: true, force: true }); });
  return { d, dl, u, lines };
}

describe('UserFiles', () => {
  it('choose, read, close; links are named, no path comes back', async () => {
    const { d, u } = setup();
    fs.mkdirSync(path.join(d, 'web', 'leer'), { recursive: true });
    const big = Buffer.alloc(2.5 * 1024 * 1024, 'x');
    big[big.length - 1] = 65;
    fs.writeFileSync(path.join(d, 'web', 'a.bin'), big);
    fs.symlinkSync(d, path.join(d, 'web', 'raus'), 'junction');
    fs.symlinkSync(path.join(d, 'web'), path.join(d, 'l'), 'junction');
    const r = await u.choose([path.join(d, 'web')]);
    assert.deepEqual(r.items.map((i) => [i.folders.join('/'), i.name, i.size]), [['web', 'a.bin', big.length], ['web/leer', null, 0]]);
    assert.deepEqual(r.skipped.links, ['web/raus']);
    const h = await r.items[0].open();
    assert.ok((await h.read(0, big.length)).equals(big));
    assert.equal((await h.read(big.length - 1, 1))[0], 65);
    assert.equal(await h.close(), true);
    fs.appendFileSync(path.join(d, 'web', 'a.bin'), 'x');
    await assert.rejects(r.items[0].open(), code('local_changed'));
    await assert.rejects(u.choose([]), code('invalid'));
    // one process for all
    assert.equal((await u.choose([path.join(d, 'web', 'a.bin')])).items[0].name, 'a.bin');
  });

  it('only known fields are kept, long texts cut; too much is refused; the time counts from the last part', async () => {
    const files = (d, n) => Array.from({ length: n }, (_, i) => { const p = path.join(d, `f${i}`); fs.writeFileSync(p, 'x'); return p; });
    const a = setup('extra');
    const [i] = (await a.u.choose(files(a.d, 1))).items;
    assert.equal(i.link.length, 2000);
    assert.ok(!('extra' in i));
    const h = setup('huge');
    await assert.rejects(h.u.choose(files(h.d, 1)), code('too_many'));
    assert.equal(h.u.run.dead, false, 'transfers of others go on');
    const s = setup('slow', { askMs: 400 });
    assert.equal((await s.u.choose(files(s.d, 5))).items.length, 5);
    const e = setup('empty-parts', { askMs: 400 });
    await assert.rejects(e.u.choose(files(e.d, 1)), code('local_helper'));
  });

  it('a slow folder: signs of life before the first part, also for what waits behind it; not without end', async () => {
    const t = setup('alive', { askMs: 400 });
    const f = path.join(t.d, 'f');
    fs.writeFileSync(f, 'x');
    await t.u._start();
    const choice = t.u.choose([f]);
    const out = t.u.begin(); // a download at the same time: its answer comes after the folder
    assert.equal((await choice).items.length, 1);
    await (await out).drop();
    // a helper that says so for ever, or sends one part after the other: with a clock that is 31 minutes on
    for (const fake of ['alive-ever', 'parts-ever']) {
      let on = 0;
      const e = setup(fake, { askMs: 400, clock: () => performance.now() + on });
      fs.writeFileSync(path.join(e.d, 'f'), 'x');
      await e.u._start();
      const all = Promise.allSettled([e.u.choose([path.join(e.d, 'f')]), e.u.begin()]);
      await new Promise((ok) => { setTimeout(ok, 700); });
      assert.equal(e.u.run.dead, false, `${fake}: longer than its time so far`);
      const { now } = Date;
      Date.now = () => now() + 31 * 60 * 1000; // the time of day has no say
      try { await new Promise((ok) => { setTimeout(ok, 500); }); } finally { Date.now = now; }
      assert.equal(e.u.run.dead, false);
      on = 31 * 60 * 1000;
      assert.deepEqual((await all).map((r) => r.reason && r.reason.code), ['local_helper', 'local_helper'], fake);
    }
  });

  it('room for all that is being saved together', async () => {
    const { u } = setup('full'); // 1000 bytes
    const a = await u.begin();
    const b = await u.begin();
    a.claim(700);
    assert.throws(() => b.claim(400), code('local_space'));
    b.claim(300);
    await a.write(Buffer.alloc(600));
    await assert.rejects(b.write(Buffer.alloc(301)), code('local_space'));
    await b.write(Buffer.alloc(300));
    await a.write(Buffer.alloc(100));
    await assert.rejects(a.write(Buffer.alloc(1)), code('local_space'));
    await a.drop();
    const c = await u.begin(); // measured anew
    c.claim(1000);
  });

  it('save: harmless name, a number when it is taken, dropped leaves nothing, shown by its number', async () => {
    const { d, dl, u } = setup();
    for (const [raw, name, changed] of [['a:b.txt', 'a_b.txt', true], ['a_b.txt', 'a_b (2).txt', false], ['../../x', '.._.._x', true], ['y'.repeat(200) + '.pdf', 'y'.repeat(96) + '.pdf', true]]) {
      const o = await u.begin();
      await o.write(Buffer.from('eins'));
      const r = await o.finish(raw);
      assert.deepEqual([r.name, r.changed, r.marked], [name, changed, true]);
      assert.equal(fs.readFileSync(path.join(dl, name), 'utf8'), 'eins');
      assert.equal(await u.show(r.id), true);
      assert.equal(fs.readFileSync(path.join(d, 'shown.txt'), 'utf8'), path.join(dl, name));
    }
    const n = fs.readdirSync(dl).length;
    const o = await u.begin();
    await o.drop();
    await o.drop();
    assert.equal(fs.readdirSync(dl).length, n);
    await assert.rejects(u.show('C:\\Windows\\notepad.exe'), code('invalid'));
  });

  it('it does not start: an error, never a way around', async () => {
    let s = setup('not_safe');
    await assert.rejects(s.u.begin(), (e) => e.code === 'local_unsafe' && e.why === 'not_safe');
    s = setup('no_shell');
    await assert.rejects(s.u.begin(), (e) => e.code === 'local_helper' && e.why === 'no_shell');
    s = setup('other-pid');
    await assert.rejects(s.u.begin(), (e) => e.code === 'local_helper' && e.why === 'protocol');
    s = setup('', { exe: path.join(os.tmpdir(), 'gibt-es-nicht.exe') });
    await assert.rejects(s.u.begin(), code('local_helper'));
    assert.throws(() => new UserFiles({ exe: 'gc-files-helper.exe' }), TypeError);
  });

  it('it dies in the middle: the open ones fail, the next one starts anew, old numbers are worth nothing', async () => {
    const { d, u } = setup('dies');
    fs.writeFileSync(path.join(d, 'a'), 'a');
    const { items } = await u.choose([path.join(d, 'a')]);
    const o = await u.begin();
    await assert.rejects(o.write(Buffer.from('x')), code('local_helper'));
    await o.drop();
    await assert.rejects(items[0].open(), code('local_changed'));
    assert.equal((await u.choose([path.join(d, 'a')])).items.length, 1);
    await assert.rejects(items[0].open(), code('local_changed'));
  });

  it('it lies: names that are paths, answers nobody asked for, too few bytes, no answer', async () => {
    for (const [fake, act] of [['path-name', (u, f) => u.choose([f])], ['wrong-number', (u) => u.begin()], ['short-read', async (u, f) => (await (await u.choose([f])).items[0].open()).read(0, 4)]]) {
      const { d, u, lines } = setup(fake);
      const f = path.join(d, 'geheim.txt');
      fs.writeFileSync(f, 'vier');
      await assert.rejects(act(u, f), (e) => e.code === 'local_helper' && e.why === 'protocol', fake);
      assert.ok(!lines.join().includes('geheim'));
    }
  });

  it('no environment and no arguments but „launch“ for the launcher', async () => {
    const calls = [];
    const u = new UserFiles({ exe: path.resolve('/x/gc-files-helper.exe'), spawn: (...a) => { calls.push(a); throw new Error('x'); } });
    await assert.rejects(u.begin(), code('local_helper'));
    assert.deepEqual(calls[0].slice(1), [['launch'], { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, env: {} }]);
  });
});
