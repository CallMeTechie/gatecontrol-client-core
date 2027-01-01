'use strict';

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs').promises;
const os = require('node:os');
const path = require('node:path');
const { writeConfig, readConfig, removeConfig } = require('../src/utils/tunnel-config');

describe('tunnel-config', () => {
  let dir, file;
  beforeEach(async () => { dir = await fs.mkdtemp(path.join(os.tmpdir(), 'gc-conf-')); file = path.join(dir, 'wireguard', 'gc.conf'); });
  afterEach(() => fs.rm(dir, { recursive: true, force: true }));

  it('writes, reads, removes; only for its owner, nothing is left beside it', async () => {
    assert.equal(await readConfig(file), null);
    await writeConfig(file, 'one');
    await writeConfig(file, 'two');
    assert.equal(await readConfig(file), 'two');
    assert.deepEqual(await fs.readdir(path.dirname(file)), ['gc.conf']);
    if (process.platform !== 'win32') assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
    await removeConfig(file);
    await removeConfig(file);
    assert.equal(await readConfig(file), null);
  });

  it('whoever reads meanwhile finds a whole one', async () => {
    const texts = ['a', 'b'].map((c) => c.repeat(200000));
    await writeConfig(file, texts[0]);
    let done = false;
    const writes = (async () => { for (let i = 0; i < 60; i++) await writeConfig(file, texts[i % 2]); })().finally(() => { done = true; });
    const seen = new Set();
    let reads = 0;
    while (!done) {
      const t = await fs.readFile(file, 'utf8').catch((err) => err.code);
      seen.add(texts.includes(t) ? 'whole' : `${t.length} characters: ${t.slice(0, 12)}`);
      reads++;
      await new Promise((r) => { setTimeout(r, 1); });
    }
    await writes;
    assert.deepEqual([...seen], ['whole']);
    assert.ok(reads > 5, `${reads}`);
  });

  it('at the same time: one after the other, the last one stays', async () => {
    await Promise.all([1, 2, 3].map((n) => writeConfig(file, `c${n}`)));
    assert.equal(await readConfig(file), 'c3');
  });

  it('it does not work: the one before stays', async () => {
    await writeConfig(file, 'one');
    await fs.mkdir(`${file}.new`);
    await fs.writeFile(path.join(`${file}.new`, 'x'), '');
    await assert.rejects(writeConfig(file, 'two'));
    assert.equal(await readConfig(file), 'one');
  });

  it('the file is held for a moment (Windows): tries again', async (t) => {
    await writeConfig(file, 'one');
    const real = fs.rename;
    let refused = 2;
    t.mock.method(fs, 'rename', (...a) => (refused-- > 0 ? Promise.reject(Object.assign(new Error('held'), { code: 'EPERM' })) : real(...a)));
    await writeConfig(file, 'two');
    assert.equal(await readConfig(file), 'two');
    refused = Infinity; // and does not let go of it
    await writeConfig(file, 'three');
    assert.equal(await readConfig(file), 'three');
    assert.deepEqual(await fs.readdir(path.dirname(file)), ['gc.conf']);
  });
});
