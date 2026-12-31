'use strict';

// UserFiles with the real gc-files-helper.exe (GC_FILES_HELPER, CI job files-helper): what the service and the program say
// to each other fits. The runner's Explorer has all rights (no User Account Control there); that the helper has no more
// than the person is tested in files-helper/tests/launch_windows.rs.

const { it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const UserFiles = require('../src/services/user-files');

const exe = process.env.GC_FILES_HELPER;

it('choose, read, save, show with the real helper', { skip: exe ? false : 'GC_FILES_HELPER is not set' }, async () => {
  const lines = [];
  const u = new UserFiles({ exe, log: { info: (x) => lines.push(x), warn: (x) => lines.push(x) } });
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-ufw-')));
  const name = `gc-test-${crypto.randomBytes(6).toString('hex')}.bin`;
  const dl = path.join(os.homedir(), 'Downloads');
  try {
    const data = crypto.randomBytes(3 * 1024 * 1024 + 7);
    fs.mkdirSync(path.join(d, 'o', 'leer'), { recursive: true });
    fs.writeFileSync(path.join(d, 'o', 'ä b.bin'), data);
    fs.symlinkSync(os.tmpdir(), path.join(d, 'o', 'raus'), 'junction');
    const { items, skipped } = await u.choose([path.join(d, 'o')]);
    assert.deepEqual([items.map((i) => i.name), skipped.links], [[null, 'ä b.bin'], ['o/raus']], lines.join());
    const h = await items[1].open();
    assert.ok((await h.read(0, data.length)).equals(data));
    assert.equal(await h.close(), true);
    const o = await u.begin();
    for (let at = 0; at < data.length; at += 65536) await o.write(data.subarray(at, at + 65536));
    const r = await o.finish(name);
    assert.deepEqual([r.name, r.marked], [name, true]);
    assert.ok(fs.readFileSync(path.join(dl, name)).equals(data));
    const again = await u.begin();
    const r2 = await again.finish(name);
    assert.equal(r2.name, name.replace('.bin', ' (2).bin'));
    await (await u.begin()).drop();
    assert.equal(fs.readdirSync(dl).filter((x) => x.endsWith('.gcpart')).length, 0);
  } finally {
    u.stop();
    fs.rmSync(d, { recursive: true, force: true });
    for (const x of [name, name.replace('.bin', ' (2).bin')]) fs.rmSync(path.join(dl, x), { force: true });
  }
});
