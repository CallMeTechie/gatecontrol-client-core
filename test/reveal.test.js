'use strict';

// "Im Ordner anzeigen" (utils/reveal.js): on Windows explorer.exe /select,<file> — the elevated app's
// shell.showItemInFolder() can do nothing —, showItemInFolder only as the fallback; runAs (utils/session-user.js):
// does the app run as another Windows user than the one signed in?

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const { revealItem, explorerShell } = require('../src/utils/reveal');
const { runAs } = require('../src/utils/session-user');

function fakeSpawn({ fail = false } = {}) {
  const calls = [];
  const spawn = (cmd, args, opts) => {
    const child = new EventEmitter();
    child.unref = () => { child.unrefed = true; };
    calls.push({ cmd, args, opts, child });
    if (fail) setImmediate(() => child.emit('error', Object.assign(new Error('nope'), { code: 'ENOENT' })));
    return child;
  };
  spawn.calls = calls;
  return spawn;
}

describe('revealItem / explorerShell', () => {
  it('Windows: explorer.exe /select, with the path (spaces kept for Node to quote), detached', () => {
    const shown = [];
    const spawn = fakeSpawn();
    const ok = revealItem({ showItemInFolder: (p) => shown.push(p) }, 'C:\\Users\\Max Muster\\Downloads\\GateControl\\IMG 1.jpg', { platform: 'win32', select: null, spawn });
    assert.equal(ok, true);
    assert.equal(spawn.calls.length, 1);
    assert.equal(spawn.calls[0].cmd, 'explorer.exe');
    assert.deepEqual(spawn.calls[0].args, ['/select,"C:\\Users\\Max Muster\\Downloads\\GateControl\\IMG 1.jpg"']);
    assert.equal(spawn.calls[0].opts.windowsVerbatimArguments, true);
    assert.equal(spawn.calls[0].opts.detached, true);
    assert.equal(spawn.calls[0].child.unrefed, true);
    assert.deepEqual(shown, []);
  });

  it('explorer.exe cannot be started: showItemInFolder; other systems and relative paths: showItemInFolder', async () => {
    const shown = [];
    const shell = { showItemInFolder: (p) => shown.push(p) };
    const spawn = fakeSpawn({ fail: true });
    revealItem(shell, 'C:\\logs\\main.log', { platform: 'win32', select: null, spawn, log: { warn() {} } });
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(shown, ['C:\\logs\\main.log']);
    const spawn2 = fakeSpawn();
    revealItem(shell, '/home/x/main.log', { platform: 'linux', select: null, spawn: spawn2 });
    revealItem(shell, 'main.log', { platform: 'win32', select: null, spawn: spawn2 });
    assert.equal(spawn2.calls.length, 0);
    assert.deepEqual(shown.slice(1), ['/home/x/main.log', 'main.log']);
    assert.equal(revealItem(shell, '', { platform: 'win32', select: null, spawn: spawn2 }), false);
  });

  it('explorerShell: showItemInFolder goes through revealItem, the rest is Electron\'s own', async () => {
    const shown = [];
    const opened = [];
    const electronShell = { showItemInFolder: (p) => shown.push(p), openPath: async function (p) { opened.push([this === electronShell, p]); return ''; }, beepCount: 3 };
    const spawn = fakeSpawn();
    const s = explorerShell(electronShell, { platform: 'win32', select: null, spawn });
    s.showItemInFolder('C:\\a\\b.txt');
    assert.deepEqual(spawn.calls[0].args, ['/select,"C:\\a\\b.txt"']);
    assert.deepEqual(shown, []);
    assert.equal(await s.openPath('C:\\a'), '');
    assert.deepEqual(opened, [[true, 'C:\\a']]);
    assert.equal(s.beepCount, 3);
    assert.equal(explorerShell(null), null);
  });
});

describe('revealItem: SHOpenFolderAndSelectItems first', () => {
  const { makeSelect } = require('../src/utils/reveal');

  it('selects through the shell; only when that does nothing comes explorer.exe', () => {
    const shown = [];
    const shell = { showItemInFolder: (p) => shown.push(p) };
    const file = 'C:\\Users\\Max\\Downloads\\GateControl\\a,b.txt';

    // the shell selected it: no explorer.exe, nothing shown
    const picked = [];
    const spawn = fakeSpawn();
    const ok = revealItem(shell, file, { platform: 'win32', elevated: false, select: (p) => { picked.push(p); return true; }, spawn });
    assert.equal(ok, true);
    assert.deepEqual(picked, [file]);
    assert.equal(spawn.calls.length, 0);
    assert.deepEqual(shown, []);

    // the shell did nothing (hr < 0): explorer.exe /select
    revealItem(shell, file, { platform: 'win32', elevated: false, select: () => false, spawn });
    assert.deepEqual(spawn.calls.at(-1).args, [`/select,"${file}"`]);

    // the shell threw: logged, then explorer.exe
    const warned = [];
    revealItem(shell, file, { platform: 'win32', elevated: false, select: () => { throw new Error('COM'); }, spawn, log: { warn: (m) => warned.push(m) } });
    assert.match(warned[0], /SHOpenFolderAndSelectItems/);
    assert.equal(spawn.calls.length, 2);
  });

  it('elevated process: the shell call is skipped, straight to explorer.exe (no shell extensions in the elevated app)', () => {
    const picked = [];
    const spawn = fakeSpawn();
    const file = 'C:\\x\\a.txt';
    revealItem({ showItemInFolder() {} }, file, { platform: 'win32', elevated: true, select: () => { picked.push('!'); return true; }, spawn });
    assert.deepEqual(picked, []);
    assert.deepEqual(spawn.calls[0].args, [`/select,"${file}"`]);
    revealItem({ showItemInFolder() {} }, file, { platform: 'win32', elevated: null, select: () => { picked.push('!'); return true; }, spawn });
    assert.deepEqual(picked, []);
    assert.equal(spawn.calls.length, 2);
  });

  it('makeSelect: pidl built from the path, freed, HRESULT decides; a bad DLL → null', () => {
    const calls = [];
    const lib = (name) => ({ func: (sig) => (...a) => { calls.push([name, sig.match(/\b(\w+)\(/)[1], ...a]); if (/ILCreateFromPathW/.test(sig)) return a[0] ? { pidl: a[0] } : null; if (/SHOpenFolderAndSelectItems/.test(sig)) return lib.hr; return 0; } });
    lib.hr = 0;
    const koffi = { load: (dll) => { if (dll === 'kaputt') throw new Error('no dll'); return lib(dll); } };
    const select = makeSelect(koffi);
    assert.equal(select('C:\\x\\a.txt'), true);
    assert.deepEqual(calls.map((c) => c[1]), ['CoInitializeEx', 'ILCreateFromPathW', 'SHOpenFolderAndSelectItems', 'ILFree']);
    assert.deepEqual(calls.find((c) => c[1] === 'SHOpenFolderAndSelectItems').slice(2), [{ pidl: 'C:\\x\\a.txt' }, 0, null, 0]);
    lib.hr = -2147024894; // 0x80070002, file not found
    assert.equal(makeSelect(koffi)('C:\\x\\a.txt'), false);
    assert.equal(makeSelect({ load: () => { throw new Error('x'); } }), null);
  });
});

describe('runAs', () => {
  it('another Windows user than the one signed in (case does not matter); unknown session user → no claim', () => {
    const info = () => ({ username: 'Admin', homedir: 'C:\\Users\\Admin' });
    assert.deepEqual(runAs({ platform: 'win32', userInfo: info, getSessionUser: () => 'max' }), { processUser: 'Admin', sessionUser: 'max', differs: true, profile: 'C:\\Users\\Admin' });
    assert.equal(runAs({ platform: 'win32', userInfo: info, getSessionUser: () => 'admin' }).differs, false);
    assert.deepEqual(runAs({ platform: 'win32', userInfo: info, getSessionUser: () => null }), { processUser: 'Admin', sessionUser: null, differs: false, profile: 'C:\\Users\\Admin' });
    assert.equal(runAs({ platform: 'linux', userInfo: info }).sessionUser, null);
    assert.equal(runAs({ platform: 'win32', userInfo: info, getSessionUser: () => { throw new Error('x'); } }).differs, false);
  });
});
