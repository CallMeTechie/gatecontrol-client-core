'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { OpenedCopies } = require('../src/utils/opened-copies');

test('the copies go after a while, by vault or all at once; what a program holds later, and nobody waits for it', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-copies-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const copies = new OpenedCopies({ dir: () => path.join(root, 'vault'), keepMs: 60000, retryMs: 30000 });
  copies.removeAll(); // no folder yet
  const make = (of) => { const d = copies.folder(); fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, 'x.txt'), 'x'); if (of) copies.keep(d, of); return d; };
  const there = () => fs.readdirSync(path.join(root, 'vault')).length;

  make('a');
  t.mock.timers.tick(59000);
  assert.equal(there(), 1);
  t.mock.timers.tick(1000);
  assert.deepEqual([there(), copies.size], [0, 0]);

  make('a'); const b = make('b');
  copies.remove('a');
  assert.deepEqual(fs.readdirSync(path.join(root, 'vault')), [path.basename(b)]);

  make(null); // opened by nobody any more, e.g. of an earlier run
  const unlink = fs.unlinkSync;
  let held = true;
  t.mock.method(fs, 'unlinkSync', (f) => { if (held && f.startsWith(b)) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); return unlink(f); });
  copies.removeAll();
  assert.deepEqual([there(), copies.size], [1, 1]);
  t.mock.timers.tick(30000);
  assert.equal(there(), 1);
  held = false;
  copies.remove('b'); // still known as b's
  assert.deepEqual([there(), copies.size], [0, 0]);

  const c = make('c');
  held = true;
  fs.unlinkSync.mock.mockImplementation(() => { throw Object.assign(new Error('busy'), { code: 'EBUSY' }); });
  copies.stop();
  assert.deepEqual([fs.existsSync(c), copies.size], [true, 0], 'nothing is tried again');
  t.mock.reset();
});
