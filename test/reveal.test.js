'use strict';

// Opening and showing files and links (utils/reveal.js, utils/desktop-open.js): on Windows the desktop of the person does it;
// runAs (utils/session-user.js): does the app run as another Windows user than the one signed in?

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { revealItem, explorerShell } = require('../src/utils/reveal');
const { openOnDesktop } = require('../src/utils/desktop-open');
const { runAs } = require('../src/utils/session-user');
const { systemExe } = require('../src/utils/windows-paths');

const there = { statSync: (f) => { if (f.includes('missing')) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); return { isDirectory: () => f.endsWith('Ordner') }; } };

describe('explorerShell: files, folders and links through the desktop of the person', () => {
  const make = (more = {}) => {
    const calls = [];
    const electron = { calls: [], openPath: async (p) => { electron.calls.push(p); return ''; }, openExternal: async (p) => { electron.calls.push(p); }, showItemInFolder: (p) => { electron.calls.push(p); }, beep() { return this === electron; } };
    const shell = explorerShell(electron, { platform: 'win32', io: there, open: async (...a) => { calls.push(a); }, ...more });
    return { calls, electron, shell };
  };

  it('a file, a folder, one without an ending; what is not there or no path is not handed on', async () => {
    const { calls, electron, shell } = make();
    for (const p of ['C:\\Users\\Max Muster\\a, b & %TEMP%.pdf', 'C:\\x\\Ordner', 'C:\\x\\README', '\\\\nas\\share\\a.txt']) assert.equal(await shell.openPath(p), '');
    assert.deepEqual(calls.map((c) => c[0]), ['C:\\Users\\Max Muster\\a, b & %TEMP%.pdf', 'C:\\x\\Ordner', 'C:\\x\\README.', '\\\\nas\\share\\a.txt']);
    for (const p of ['C:\\missing.txt', 'a.txt', '', null, 'shell:startup', 'https://example.com', 'C:\\a".txt', '\\\\?\\C:\\a.txt', '\\\\.\\pipe\\x']) assert.notEqual(await shell.openPath(p), '', String(p));
    assert.equal(calls.length, 4);
    assert.deepEqual(electron.calls, [], 'never Electron itself');
  });

  it('links: http(s), tel, three pages of the settings; nothing else', async () => {
    const { calls, electron, shell } = make();
    const good = ['https://example.com/a?b=c&d=%20', 'http://192.0.2.1:8080/', 'tel:+4915100000000', 'ms-settings:signinoptions'];
    for (const u of good) await shell.openExternal(u);
    assert.deepEqual(calls.map((c) => c[0]), good);
    for (const u of ['file:///C:/Windows/System32/calc.exe', 'C:\\Windows\\System32\\calc.exe', 'ms-settings:windowsupdate', 'ms-msdt:/id', 'javascript:1', 'mailto:a@example.com', 'tel:1" /x', 'vlc://x', '', null]) {
      await assert.rejects(shell.openExternal(u), (e) => e.code === 'refused', String(u));
    }
    assert.equal(calls.length, good.length);
    assert.deepEqual(electron.calls, []);
  });

  it('shown in its folder: explorer.exe of Windows, the path in quotation marks', async () => {
    const { calls, electron, shell } = make();
    shell.showItemInFolder('C:\\Users\\Max Muster\\Downloads\\a,b.txt');
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(calls, [[systemExe('explorer.exe'), { args: '/select,"C:\\Users\\Max Muster\\Downloads\\a,b.txt"' }]]);
    await assert.rejects(revealItem('main.log', { open: async () => {} }));
    await assert.rejects(revealItem('C:\\a" /x', { open: async () => {} }));
    assert.deepEqual(electron.calls, []);
  });

  it('the desktop does not do it: said, and no other way is taken', async () => {
    const errors = [];
    const { electron, shell } = make({ open: async () => { throw Object.assign(new Error('no desktop'), { code: 'no_desktop' }); }, onError: (e) => errors.push(e.code) });
    assert.equal(await shell.openPath('C:\\a.txt'), 'no desktop');
    await assert.rejects(shell.openExternal('https://example.com'), (e) => e.code === 'no_desktop');
    shell.showItemInFolder('C:\\a.txt');
    await new Promise((r) => setImmediate(r));
    assert.deepEqual([errors, electron.calls], [['no_desktop'], []]);
  });

  it('the rest is Electron\'s own; other systems: all of it', () => {
    const { electron, shell } = make();
    assert.equal(shell.beep(), true);
    assert.equal(explorerShell(electron, { platform: 'linux' }), electron);
    assert.equal(explorerShell(null), null);
  });

  it('openOnDesktop does not wait for ever, and has one kind of error', async () => {
    const start = Date.now();
    await assert.rejects(openOnDesktop('C:\\a', { limitMs: 30, run: () => new Promise(() => {}) }), (e) => e.code === 'timeout');
    assert.ok(Date.now() - start < 1000);
    await assert.rejects(openOnDesktop('C:\\a', { run: () => { throw new Error('koffi'); } }), (e) => e.code === 'failed');
    for (const bad of ['', null, 'a\0b']) await assert.rejects(openOnDesktop(bad, { run: async () => {} }), (e) => e.code === 'failed');
    const got = [];
    await openOnDesktop('x', { args: 'y', run: async (...a) => { got.push(a); } });
    assert.deepEqual(got, [['x', 'y']]);
  });

  it('nobody in the core uses Electron\'s shell itself', () => {
    const src = path.join(__dirname, '..', 'src');
    const found = fs.readdirSync(src, { recursive: true }).map(String).filter((f) => f.endsWith('.js')).filter((f) => {
      const code = fs.readFileSync(path.join(src, f), 'utf8').replace(/^\s*(?:\*|\/\/|\/\*).*$/gm, '');
      return /require\(['"]electron['"]\)\.shell|\bshell\b[^;=]*\}\s*=\s*require\(['"]electron['"]\)/.test(code);
    }).map((f) => f.split(path.sep).join('/'));
    assert.deepEqual(found, ['system/updater.js'], 'the installer of an update needs the rights of the app');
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
