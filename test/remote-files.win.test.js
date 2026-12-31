'use strict';

// Files of SSH sessions on real Windows (CI job): the mark „from the internet“ travels with the final name, names of
// the device can really be created, junctions are not followed, nothing is written over, the levels of the processes
// can be read (utils/integrity.js). Skipped elsewhere.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const local = require('../src/utils/remote-files');
const { dropWorks, loadApi } = require('../src/utils/integrity');

const cleanups = [];
afterEach(() => { while (cleanups.length) cleanups.pop()(); });
function tempDir() {
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-files-')));
  cleanups.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

describe('remote files on Windows', { skip: process.platform !== 'win32' }, () => {
  it('names, mark, no writing over', async () => {
    const d = tempDir();
    const s = new local.Saver({ dir: () => d });
    for (const [raw, want] of [['setup.exe', 'setup.exe'], ['setup.exe', 'setup (2).exe'], ['CON', '_CON'], ['nul.txt', '_nul.txt'], ['a:b.txt', 'a_b.txt'], ['ende.', 'ende_'], ['x.lnk', 'x.lnk.download']]) {
      const o = await s.begin();
      await o.write(Buffer.from(raw));
      const r = await o.finish(raw);
      assert.deepEqual([r.name, r.marked], [want, true]);
      assert.equal(fs.readFileSync(r.path, 'utf8'), raw);
      assert.equal(fs.readFileSync(`${r.path}:Zone.Identifier`, 'utf8'), local.ZONE);
    }
    assert.equal(fs.readFileSync(path.join(d, 'setup.exe'), 'utf8'), 'setup.exe');
    assert.equal(fs.readdirSync(d).length, 7);
  });

  it('a junction is named, not followed, also when it takes the place of a chosen folder', async () => {
    const d = tempDir();
    const other = tempDir();
    fs.writeFileSync(path.join(other, 'a.txt'), 'geheim');
    fs.mkdirSync(path.join(d, 'o', 'innen'), { recursive: true });
    fs.writeFileSync(path.join(d, 'o', 'innen', 'a.txt'), 'geheim');
    fs.symlinkSync(other, path.join(d, 'o', 'raus'), 'junction');
    const r = await local.collect([path.join(d, 'o')]);
    assert.deepEqual([r.items.map((i) => i.name), r.skipped.links], [['a.txt'], ['o/raus']]);
    await (await local.openChosen(r.items[0])).close();
    fs.renameSync(path.join(d, 'o', 'innen'), path.join(d, 'o', 'weg'));
    fs.symlinkSync(other, path.join(d, 'o', 'innen'), 'junction');
    await assert.rejects(local.openChosen(r.items[0]), (e) => e.code === 'local_changed');
  });

  it('„Downloads“ that leads into Windows is refused', async () => {
    const d = tempDir();
    fs.symlinkSync(path.join(process.env.SystemRoot, 'Temp'), path.join(d, 'Downloads'), 'junction');
    await assert.rejects(new local.Saver({ dir: () => path.join(d, 'Downloads') }).begin(), (e) => e.code === 'local_denied');
  });

  it('the level of this process can be read', () => {
    const level = loadApi().levelOf(process.pid);
    assert.ok([0x2000, 0x2100, 0x3000, 0x4000].includes(level), String(level));
    assert.equal(typeof dropWorks(), 'boolean');
  });
});
