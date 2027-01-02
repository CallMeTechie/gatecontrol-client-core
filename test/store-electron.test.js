'use strict';

// createStores with the electron-store the apps ship, not with a stand-in: only Electron itself is a stub (its data folder).

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { registerHooks } = require('node:module');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-store-'));
globalThis.__gcStoreDir = dir;
registerHooks({
  resolve: (name, context, next) => (name === 'electron' ? { url: 'gc-electron:stub', format: 'module', shortCircuit: true } : next(name, context)),
  load: (url, context, next) => (url === 'gc-electron:stub' ? {
    format: 'module', shortCircuit: true,
    source: "export default { app: { getPath: () => globalThis.__gcStoreDir, getVersion: () => '1.0.0' }, ipcMain: { on() {} }, shell: {} };",
  } : next(url, context)),
});

// another program holds the file (conf takes both functions from here; before it is loaded)
const real = { rename: fs.renameSync, read: fs.readFileSync };
const held = { write: null, read: 0 };
const error = (code) => Object.assign(new Error(`${code}: held`), { code, syscall: 'open' });
fs.renameSync = (...a) => { if (held.write) throw error(held.write); return real.rename(...a); };
fs.readFileSync = (file, ...a) => {
  if (held.read > 0 && String(file).startsWith(dir)) { held.read--; throw error('EBUSY'); }
  return real.read(file, ...a);
};

describe('createStores with the real electron-store', () => {
  let createStores;
  const lines = [];
  const log = { info: (m) => lines.push(m), warn: (m) => lines.push(m) };
  const open = () => createStores({ userDataPath: dir, log }).store;
  before(() => { ({ createStores } = require('../src/utils/store')); });
  beforeEach(() => { held.write = null; held.read = 0; lines.length = 0; });
  after(() => { Object.assign(fs, { renameSync: real.rename, readFileSync: real.read }); fs.rmSync(dir, { recursive: true, force: true }); });

  it('is the electron-store itself, a subclass of conf', () => {
    const store = open();
    assert.equal(store.constructor.name, 'ElectronStore');
    assert.equal(path.dirname(store.path), dir);
    assert.ok(!Object.hasOwn(Object.getPrototypeOf(store), 'store'), 'the accessor is further up');
  });

  it('opens, stores, is there at the next start', () => {
    const store = open();
    assert.equal(store.get('tunnel.killSwitch'), false);
    store.set('app.theme', 'light');
    store.sure.set('tunnel.killSwitch', true);
    const next = open();
    assert.deepEqual([next.get('app.theme'), next.get('tunnel.killSwitch'), next.store.app.theme], ['light', true, 'light']);
  });

  it('held for writing: the app goes on, it is written later', () => {
    const store = open();
    held.write = 'ENOSPC';
    store.set('app.theme', 'dark');
    assert.equal(store.get('app.theme'), 'dark');
    assert.equal(store.store.app.theme, 'dark');
    assert.throws(() => store.sure.set('tunnel.killSwitch', false), { code: 'ENOSPC' });
    assert.equal(open().get('app.theme'), 'light');
    held.write = null;
    store.sure.set('tunnel.killSwitch', false);
    const next = open();
    assert.deepEqual([next.get('app.theme'), next.get('tunnel.killSwitch')], ['dark', false]);
  });

  it('held for reading: while the app runs the last state counts, at the start it waits', () => {
    const store = open();
    held.read = 1;
    assert.equal(store.get('app.theme'), 'dark');
    assert.equal(held.read, 0);
    held.read = 3;
    assert.equal(open().get('app.theme'), 'dark');
    assert.equal(held.read, 0);
    assert.match(lines.join('\n'), /cannot be opened just now \(EBUSY\)/);
  });
});
