'use strict';

// Opening and showing files and links (utils/reveal.js, utils/desktop-open.js): on Windows the desktop of the person does it;
// runAs (utils/session-user.js): does the app run as another Windows user than the one signed in?

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { revealItem, explorerShell, linkFor } = require('../src/utils/reveal');
const { openOnDesktop, runOnDesktop, startChild } = require('../src/utils/desktop-open');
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
    for (const p of ['C:\\missing.txt', 'a.txt', '', null, 'shell:startup', 'https://example.com', 'C:\\a".txt', '\\\\?\\C:\\a.txt', '\\\\.\\pipe\\x', '\\a\\b.txt', 'C:b.txt', 'C:\\a\\b.txt:s.txt']) assert.notEqual(await shell.openPath(p), '', String(p));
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

  it('a link is handed on as the parser writes it', () => {
    const forms = {
      ' https://x.example ': 'https://x.example/', 'HTTPS://X.example': 'https://x.example/', 'https:\\\\x.example\\a': 'https://x.example/a',
      'https://x.example/a b': 'https://x.example/a%20b', 'https://x.example/a"b': 'https://x.example/a%22b', 'https://x.example/?q="b c': 'https://x.example/?q=%22b%20c',
      'https://x.example/#"b c': 'https://x.example/#%22b%20c', 'https://a"b c:d"@x.example/': 'https://a%22b%20c:d%22@x.example/', 'https://x.example/\na\tb': 'https://x.example/ab',
      'https://x.example/ä?ö': 'https://x.example/%C3%A4?%C3%B6', "https://x.example/it's": "https://x.example/it's",
    };
    for (const [raw, href] of Object.entries(forms)) assert.equal(linkFor(raw), href, JSON.stringify(raw));
    assert.equal(linkFor('https://x.example/?a=b\\c#d\\e'), 'https://x.example/?a=b%5Cc#d%5Ce');
    for (const raw of ['https://x"y.example/', 'https://x y.example/', 'https://', 'tel:+49 89', 'tel:110 ', 'ms-settings:signinoptions ']) {
      const out = linkFor(raw);
      assert.ok(out === null || out === raw.trim(), raw);
    }
    for (const c of ['"', ' ', '\\', '\n', '\u0000', '\u007f', '\t']) {
      for (const raw of [`https://x.example/a${c}b`, `https://x.example/?a${c}b`, `https://x.example/#a${c}b`, `https://a${c}b@x.example/`, `https://x${c}y.example/`]) {
        const out = linkFor(raw);
        assert.ok(out === null || !/["\\\s\u0000-\u0020\u007f]/.test(out), JSON.stringify([raw, out])); // eslint-disable-line no-control-regex
      }
    }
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
    assert.deepEqual([errors, electron.calls], [['no_desktop', 'no_desktop', 'no_desktop'], []]);
    const done = [];
    const fine = make({ open: async () => {}, onOpened: (f) => done.push(f) });
    await fine.shell.openPath('C:\\a.txt');
    await make({ open: async () => { throw new Error('x'); }, onOpened: (f) => done.push(f) }).shell.openPath('C:\\a.txt');
    assert.deepEqual(done, ['C:\\a.txt'], 'only what was opened');
    assert.equal(await make({ open: async () => {}, onOpened: () => { throw new Error('x'); } }).shell.openPath('C:\\a.txt'), '');
    const one = make({ open: async () => { throw Object.assign(new Error('x'), { code: 'failed' }); }, onError: (e) => errors.push(e.code) });
    errors.length = 0;
    await one.shell.openPath('C:\\a.txt');
    await one.shell.openPath('C:\\missing.txt');
    await assert.rejects(one.shell.openExternal('file:///C:/x'));
    assert.deepEqual(errors, [], 'the caller says it');
  });

  it('the rest is Electron\'s own; other systems: all of it', () => {
    const { electron, shell } = make();
    assert.equal(shell.beep(), true);
    assert.equal(explorerShell(electron, { platform: 'linux' }), electron);
    assert.equal(explorerShell(null), null);
  });

  it('openOnDesktop: an own process for each order, ended after its answer, its end or the limit', async () => {
    const made = [];
    const child = (does) => () => {
      const c = new EventEmitter();
      c.killed = 0;
      c.kill = () => { c.killed += 1; };
      c.send = (m) => { c.got = m; setImmediate(() => does(c)); };
      made.push(c);
      return c;
    };
    await openOnDesktop('x', { args: 'y', start: child((c) => c.emit('message', { ok: true })) });
    assert.deepEqual(made[0].got, { target: 'x', args: 'y' });
    const fails = { no_desktop: (c) => c.emit('message', { code: 'no_desktop', detail: 'd' }), failed: (c) => c.emit('exit', 1), timeout: () => {} };
    for (const [code, does] of Object.entries(fails)) await assert.rejects(openOnDesktop('x', { limitMs: 30, start: child(does) }), (e) => e.code === code);
    await assert.rejects(openOnDesktop('x', { start: () => { throw Object.assign(new Error('spawn'), { code: 'ENOENT' }); } }), (e) => e.code === 'failed');
    // handed over, and Windows still asks the person: no error, and the process ends all the same
    const start = Date.now();
    await openOnDesktop('x', { limitMs: 60, start: child((c) => c.emit('message', { given: true })) });
    assert.ok(Date.now() - start >= 50);
    await openOnDesktop('x', { start: child((c) => { c.emit('message', { given: true }); c.emit('message', { ok: true }); }) });
    await assert.rejects(openOnDesktop('x', { start: child((c) => { c.emit('message', { given: true }); c.emit('message', { code: 'failed' }); }) }), (e) => e.code === 'failed');
    assert.ok(made.every((c) => c.killed === 1));
    for (const bad of ['', null, 'a\0b']) await assert.rejects(openOnDesktop(bad), (e) => e.code === 'failed');

    const hanging = [1, 2, 3, 4].map(() => openOnDesktop('x', { limitMs: 50, start: child(() => {}) }).catch((e) => e.code));
    await assert.rejects(openOnDesktop('x', { start: child(() => {}) }), (e) => e.code === 'busy');
    assert.deepEqual(await Promise.all(hanging), ['timeout', 'timeout', 'timeout', 'timeout']);
    await openOnDesktop('x', { start: child((c) => c.emit('message', { ok: true })) });
  });

  it('a program with arguments: each stays one, what could be more is refused', async () => {
    const lines = [];
    const start = () => { const c = new EventEmitter(); c.kill = () => {}; c.send = (m) => { lines.push(m); setImmediate(() => c.emit('message', { ok: true })); }; return c; };
    await runOnDesktop('C:\\Program Files\\VideoLAN\\VLC\\vlc.exe', ['http://127.0.0.1:1/a', ":meta-title=it's --intf x \\\\"], { start });
    assert.deepEqual(lines, [{ target: 'C:\\Program Files\\VideoLAN\\VLC\\vlc.exe', args: '"http://127.0.0.1:1/a" ":meta-title=it\'s --intf x \\\\\\\\"' }]);
    for (const bad of [['a" --x'], ['a\n'], [null]]) await assert.rejects(runOnDesktop('C:\\a.exe', bad, { start }), (e) => e.code === 'failed');
    await assert.rejects(runOnDesktop('vlc.exe', [], { start }), (e) => e.code === 'failed');
    assert.equal(lines.length, 1);
  });

  it('a process that hangs is really ended, and keeps nobody from ending', async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-desk-')), 'hangs.js');
    fs.writeFileSync(file, "process.on('message', () => { for (;;); });");
    let pid;
    const start = () => { const c = startChild(file); pid = c.pid; return c; };
    await assert.rejects(openOnDesktop('x', { limitMs: 1500, start }), (e) => e.code === 'timeout');
    for (let i = 0; i < 100; i++) { try { process.kill(pid, 0); } catch { pid = null; break; } await new Promise((r) => { setTimeout(r, 50); }); }
    assert.equal(pid, null);
    fs.rmSync(path.dirname(file), { recursive: true });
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
