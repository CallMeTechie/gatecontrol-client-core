'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { steadyStore, sure, patiently } = require('../src/utils/steady-store');

// the file is held: renaming onto it fails, as with a virus scanner on Windows (conf takes fs.renameSync when it is loaded)
let held = null;
const rename = fs.renameSync;
const hold = (code) => { held = code; };
const wait = (ms) => new Promise((r) => { setTimeout(r, ms); });

describe('steadyStore: the settings file is held for a moment', () => {
  let Conf;
  let root;
  let n = 0;
  before(async () => {
    fs.renameSync = (...a) => {
      if (held) throw Object.assign(new Error(`${held}: operation not permitted, rename`), { code: held, syscall: 'rename' });
      return rename(...a);
    };
    Conf = (await import('conf')).default;
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'steady-'));
  });
  after(() => { fs.renameSync = rename; fs.rmSync(root, { recursive: true, force: true }); });

  const schema = { app: { type: 'object', properties: { theme: { type: 'string', default: 'dark' }, size: { type: 'number' } }, default: {} } };
  function open({ retryMs = [20], cwd = path.join(root, String(n++)) } = {}) {
    held = null;
    const lines = [];
    const log = { info: (m) => lines.push(m), warn: (m) => lines.push(m) };
    const conf = new Conf({ cwd, schema });
    const again = () => new Conf({ cwd, schema }).store; // what the next start finds
    return { store: steadyStore(conf, { log, retryMs }), again, lines, cwd };
  }

  it('works as before while the file is free', () => {
    const { store, again } = open();
    store.set('app.theme', 'light');
    store.set({ 'app.size': 3, list: [1, 2] });
    store.delete('app.size');
    assert.equal(store.get('app.theme'), 'light');
    assert.equal(store.get('none', 7), 7);
    assert.equal(store.has('list'), true);
    assert.deepEqual({ ...store.store }, { ...again() });
    assert.throws(() => store.set('app.theme', 5), /schema/i);
    assert.throws(() => store.set('x', undefined), TypeError);
    assert.throws(() => store.set(5, 1), TypeError);
  });

  it('EPERM: no error, the value counts at once and reaches the file when it is free', async () => {
    const { store, again, lines } = open();
    store.set('list', [0]);
    hold('EPERM');
    store.set('list', [1]);
    store.set('app.theme', 'light');
    store.delete('app.theme');
    store.set('app.size', 4);
    assert.deepEqual(store.get('list'), [1]);
    assert.equal(store.has('app.theme'), false);
    assert.equal(store.store.app.size, 4);
    store.get('list').push(9); // a copy: nobody changes the settings by it
    assert.deepEqual(store.get('list'), [1]);
    assert.deepEqual(again().list, [0]);
    held = null;
    await wait(80);
    assert.deepEqual(again().list, [1]);
    assert.equal(again().app.size, 4);
    assert.match(lines.join('\n'), /cannot be written just now \(EPERM\), list follows[\s\S]*can be written again/);
    store.set('list', [2]);
    assert.deepEqual(again().list, [2]);
  });

  it('what the schema adds and what somebody else wrote counts while something waits, and stays', () => {
    const { store, again, cwd } = open({ retryMs: [60000] });
    store.set('app', { size: 3 });
    new Conf({ cwd, schema }).set('other', 1);
    hold('ENOSPC');
    store.set('a', 1);
    assert.deepEqual([store.get('app.theme'), store.get('other')], ['dark', 1]);
    held = null;
    store.sure.set('b', 2);
    assert.deepEqual([again().other, again().a, again().b], [1, 1, 2]);
  });

  it('sure with several keys: all of them or none', () => {
    const { store, again } = open({ retryMs: [60000] });
    assert.throws(() => store.sure.set({ a: 1, 'app.theme': 5 }), /schema/i);
    assert.equal(again().a, undefined);
    store.sure.set({ a: 1, 'app.theme': 'light' });
    assert.deepEqual([again().a, again().app.theme, store.get('a')], [1, 'light', 1]);
  });

  it('a full disk too; it is tried until it works', async () => {
    const { store, again } = open({ retryMs: [5] });
    hold('ENOSPC');
    store.set('a', 1);
    await wait(60);
    assert.equal(again().a, undefined);
    held = null;
    await wait(60);
    assert.equal(again().a, 1);
  });

  it('sure: throws and keeps nothing of it; what waited before is in the file with it', () => {
    const { store, again } = open({ retryMs: [60000] });
    store.set({ queue: ['x'], refused: [] });
    hold('ENOSPC');
    assert.throws(() => store.sure.set('key', 'k1'), { code: 'ENOSPC' });
    assert.equal(store.get('key'), undefined);
    store.set('queue', ['x', 'y']);
    assert.throws(() => store.sure.set('refused', ['z']), { code: 'ENOSPC' });
    assert.throws(() => store.sure.delete('queue'), { code: 'ENOSPC' });
    assert.deepEqual(store.get('refused'), []);
    held = null;
    store.sure.set('refused', ['z']);
    assert.deepEqual([again().queue, again().refused, again().key], [['x', 'y'], ['z'], undefined]);
  });

  it('what waits goes into the file in one write, never the later change without the earlier one', () => {
    const { store, again } = open({ retryMs: [60000] });
    store.set({ queue: [], refused: ['x'] });
    hold('ENOSPC');
    store.set('queue', ['x']);
    store.set('refused', []);
    held = null;
    let writes = 0;
    store.events.addEventListener('change', () => { writes++; });
    store.sure.set('last', 1); // two writes: all that waited, then this one
    assert.equal(writes, 2);
    assert.deepEqual([again().queue, again().refused, again().last], [['x'], [], 1]);
  });

  it('a value the schema does not allow, found only when it is written: the others count', () => {
    const { store, again, lines } = open({ retryMs: [60000] });
    hold('ENOSPC');
    store.set('a', 1);
    store.set('app.theme', 5);
    store.set('b', 2);
    held = null;
    store.sure.set('c', 3);
    assert.deepEqual([again().a, again().b, again().c, store.get('app.theme')], [1, 2, 3, 'dark']);
    assert.match(lines.join('\n'), /app\.theme not saved/);
  });

  it('the app ends while something waits: it is written then', () => {
    const cwd = path.join(root, String(n++));
    const script = `
      const fs = require('fs'); const rename = fs.renameSync; let held = false;
      fs.renameSync = (...a) => { if (held) throw Object.assign(new Error('no'), { code: 'ENOSPC' }); return rename(...a); };
      const { steadyStore } = require(${JSON.stringify(path.join(__dirname, '../src/utils/steady-store'))});
      import('conf').then(({ default: Conf }) => {
        const store = steadyStore(new Conf({ cwd: ${JSON.stringify(cwd)} }), { log: { info() {}, warn() {} } });
        held = true; store.set('a', 1); held = false;
        process.exit(0);
      });`;
    const r = spawnSync(process.execPath, ['-e', script], { cwd: path.join(__dirname, '..'), encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(new Conf({ cwd }).get('a'), 1);
  });

  it('patiently: not without end, and not for a file that is broken', () => {
    const log = { warn() {} };
    let n = 0;
    const fail = (code) => () => { n++; throw Object.assign(new Error('x'), { code }); };
    assert.throws(() => patiently(fail('EBUSY'), { log, ms: 250 }), { code: 'EBUSY' });
    assert.ok(n > 1);
    n = 0;
    assert.throws(() => patiently(fail(undefined), { log }), /x/);
    assert.equal(n, 1);
  });

  it('sure(store): the store itself when it has no such part', () => {
    const plain = { set() {} };
    assert.equal(sure(plain), plain);
    assert.equal(sure(null), null);
    const { store } = open();
    assert.equal(sure(store), store.sure);
  });
});
