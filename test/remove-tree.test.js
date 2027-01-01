'use strict';

// utils/remove-tree.js: a folder goes, links in it go themselves, what they lead to stays. On Windows (CI job, elevated) with
// real junctions and the handles of Windows.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { removeTree, removeBelow } = require('../src/utils/remove-tree');
const { OpenedCopies, vaultPlace, removeOld } = require('../src/utils/opened-copies');

const link = (to, at) => fs.symlinkSync(to, at, 'junction');

describe('removeTree', () => {
  let root;
  let temp;
  let outside;
  const P = (...names) => path.join(temp, ...names);
  const file = (...names) => { fs.mkdirSync(path.dirname(P(...names)), { recursive: true }); fs.writeFileSync(P(...names), 'x'); };
  const outsideStays = () => {
    assert.deepEqual(fs.readdirSync(outside).sort(), ['important.txt', 'sub', 'vault']);
    assert.ok(fs.existsSync(path.join(outside, 'sub', 'deep.txt')) && fs.existsSync(path.join(outside, 'vault', 'a', 'mine.txt')));
  };
  beforeEach(() => {
    root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-tree-')));
    temp = path.join(root, 'Temp');
    outside = path.join(root, 'outside');
    fs.mkdirSync(temp);
    for (const f of ['important.txt', 'sub/deep.txt', 'vault/a/mine.txt']) { fs.mkdirSync(path.dirname(path.join(outside, f)), { recursive: true }); fs.writeFileSync(path.join(outside, f), 'x'); }
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  it('files, folders, read-only ones, one that is not there; what lies beside stays', () => {
    assert.equal(removeTree(temp, ['app', 'vault']), true);
    assert.equal(removeTree(path.join(temp, 'no'), ['app', 'vault']), true);
    file('app', 'vault', 'a', 'x.txt'); file('app', 'vault', 'b', 'c', 'ä ö.txt'); file('app', 'other.txt');
    fs.chmodSync(P('app', 'vault', 'a', 'x.txt'), 0o444);
    assert.equal(removeTree(temp, ['app', 'vault']), true);
    assert.deepEqual(fs.readdirSync(P('app')), ['other.txt']);
    for (const bad of [[], [''], ['..'], ['app', '../x'], ['.']]) assert.equal(removeTree(temp, bad), false);
    assert.ok(fs.existsSync(P('app', 'other.txt')));
  });

  it('something in the folder of the app, or the folder itself; nothing outside of it', () => {
    file('app', '12-3', 'x.txt'); file('app', 'other.txt');
    assert.equal(removeBelow(P('app'), P('app', '12-3')), true);
    assert.deepEqual(fs.readdirSync(P('app')), ['other.txt']);
    assert.equal(removeBelow(P('app'), P('mine')), false);
    assert.equal(removeBelow(P('app'), path.join(outside, 'sub')), false);
    outsideStays();
    assert.equal(removeBelow(P('app')), true);
    assert.equal(fs.existsSync(P('app')), false);
    link(outside, P('app'));
    assert.equal(removeBelow(P('app'), P('app', 'sub')), true, 'the folder of the app is a link: that goes');
    assert.equal(fs.existsSync(P('app')), false);
    outsideStays();
  });

  it('nobody else in the core removes whole folders', () => {
    const src = path.join(__dirname, '..', 'src');
    const found = fs.readdirSync(src, { recursive: true }).map((f) => String(f).replaceAll('\\', '/')).filter((f) => f.endsWith('.js') && /\brm(?:Sync)?\([^;]*recursive: true/.test(fs.readFileSync(path.join(src, f), 'utf8')));
    assert.deepEqual(found, ['utils/autostart-task.js'], 'its own folder in ProgramData, just made');
  });

  it('a link on any level goes itself', () => {
    const cases = {
      'the folder of the app': () => link(outside, P('app')),
      'the folder of the copies': () => { fs.mkdirSync(P('app')); link(outside, P('app', 'vault')); },
      'a copy': () => { fs.mkdirSync(P('app', 'vault'), { recursive: true }); link(outside, P('app', 'vault', 'a')); link(path.join(outside, 'sub'), P('app', 'vault', 'b')); },
      'in a copy': () => { file('app', 'vault', 'a', 'x.txt'); link(outside, P('app', 'vault', 'a', 'l')); },
      'to nowhere': () => { fs.mkdirSync(P('app', 'vault'), { recursive: true }); link(path.join(root, 'gone'), P('app', 'vault', 'a')); },
    };
    for (const [name, make] of Object.entries(cases)) {
      make();
      assert.equal(removeTree(temp, ['app', 'vault']), true, name);
      assert.equal(fs.existsSync(P('app', 'vault')), false, name);
      outsideStays();
      fs.rmSync(P('app'), { recursive: true, force: true });
    }
  });

  it('exchanged for a link after it was looked at: what the link leads to stays', { skip: process.platform === 'win32' ? false : 'the handles of Windows' }, (t) => {
    file('app', 'vault', 'a', 'mine.txt');
    const list = fs.readdirSync;
    t.mock.method(fs, 'readdirSync', (dir, ...more) => {
      const names = list(dir, ...more);
      if (dir === P('app', 'vault', 'a')) { fs.renameSync(P('app', 'vault'), P('app', 'away')); link(path.join(outside, 'vault'), P('app', 'vault')); }
      return names;
    });
    assert.equal(removeTree(temp, ['app', 'vault']), false);
    outsideStays();
  });

  it('open in a program: it stays, nobody waits', { skip: process.platform === 'win32' ? false : 'Windows' }, () => {
    file('app', 'vault', 'a', 'x.txt');
    const koffi = require('koffi');
    const k = koffi.load('kernel32.dll');
    const open = k.func('intptr_t __stdcall CreateFileW(const char16_t *name, uint32_t access, uint32_t share, void *sa, uint32_t how, uint32_t flags, void *template)');
    const close = k.func('bool __stdcall CloseHandle(intptr_t h)');
    const h = open(P('app', 'vault', 'a', 'x.txt'), 0x80000000, 1, null, 3, 0, null); // as Word does: others may read
    const copies = new OpenedCopies({ place: () => [temp, 'app', 'vault'] });
    const start = Date.now();
    copies.removeAll();
    assert.ok(Date.now() - start < 1000);
    assert.equal(copies.size, 1);
    copies.stop();
    assert.ok(fs.existsSync(P('app', 'vault', 'a', 'x.txt')));
    close(h);
    copies.removeAll();
    assert.equal(fs.existsSync(P('app', 'vault')), false);
  });

  it('the place: the temp folder, or the folder of its own; then the old one in the temp folder is cleared', () => {
    const tempDir = () => P('app');
    assert.deepEqual(vaultPlace({ tempDir }, 'vault')(), [temp, 'app', 'vault']);
    const own = path.join(root, 'own');
    const made = [];
    const vaultDir = ({ make }) => { made.push(make); return make || fs.existsSync(own) ? own : null; };
    assert.equal(vaultPlace({ vaultDir, tempDir }, 'vault')({ make: false }), null);
    assert.deepEqual(vaultPlace({ vaultDir, tempDir }, 'vault')(), [own, 'vault']);
    assert.deepEqual(made, [false, true]);
    file('app', 'vault', 'a', 'x.txt'); file('app', '12-3', 'ordinary.txt');
    removeOld({ tempDir }, ['vault']);
    assert.ok(fs.existsSync(P('app', 'vault')), 'it is the place itself');
    removeOld({ vaultDir, tempDir }, ['vault', 'vault-dl']);
    assert.deepEqual(fs.readdirSync(P('app')), ['12-3']);
    // opened files have another place now as well: the temp folder is searched all the same
    file('app', 'vault', 'a', 'x.txt'); file('now', 'vault', 'a', 'x.txt');
    removeOld({ vaultDir, tempDir: () => P('now'), oldTempDirs: () => [P('app')] }, ['vault']);
    assert.deepEqual([fs.readdirSync(P('app')), fs.readdirSync(P('now'))], [['12-3'], []]);
    const copies = new OpenedCopies({ place: vaultPlace({ vaultDir: () => { throw new Error('no folder'); }, tempDir }, 'vault') });
    copies.removeAll();
    copies.stop();
    assert.throws(() => copies.folder(), /no folder/);
  });
});
