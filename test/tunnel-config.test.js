'use strict';

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs').promises;
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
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
    await fs.writeFile(`${file}.new`, 'cut off');
    await removeConfig(file);
    await removeConfig(file);
    assert.deepEqual(await fs.readdir(path.dirname(file)), []);
    assert.equal(await readConfig(file), null);
  });

  it('read while it is written: always a whole one, without a pause in between', async () => {
    const texts = ['a', 'b'].map((c) => c.repeat(200000));
    await writeConfig(file, texts[0]);
    let done = false;
    const writes = (async () => { for (let i = 0; i < 60; i++) await writeConfig(file, texts[i % 2]); })().finally(() => { done = true; });
    const seen = new Set();
    let reads = 0;
    while (!done) {
      const t = await readConfig(file);
      seen.add(texts.includes(t) ? 'whole' : `${t === null ? 'none' : t.length}`);
      reads++;
    }
    await writes;
    assert.deepEqual([...seen], ['whole']);
    assert.ok(reads > 5, `${reads}`);
  });

  it('another program that reads it again and again never finds a part', async () => {
    const texts = ['a', 'b'].map((c) => c.repeat(200000));
    await writeConfig(file, texts[0]);
    // refused for a moment is possible on Windows, an empty or half one is not
    const reader = spawn(process.execPath, ['-e', `
      const fs = require('fs'); const seen = {};
      const end = () => { console.log(JSON.stringify(seen)); process.exit(); };
      process.stdin.once('data', end);
      console.log('reads');
      setInterval(() => {
        let t; try { t = fs.readFileSync(process.argv[1], 'utf8'); } catch (e) { t = null; }
        const what = t === null ? 'refused' : t.length === 200000 && new Set(t).size === 1 ? 'whole' : 'part of ' + t.length;
        seen[what] = (seen[what] || 0) + 1;
      }, 3);`, file], { stdio: ['pipe', 'pipe', 'inherit'] });
    let out = '';
    reader.stdout.on('data', (d) => { out += d; });
    try {
      while (!out.includes('reads')) await new Promise((r) => { setTimeout(r, 10); });
      for (let i = 0; i < 60; i++) await writeConfig(file, texts[i % 2]);
      reader.stdin.write('end');
      await once(reader, 'close');
    } finally { reader.kill(); }
    const seen = JSON.parse(out.trim().split('\n').at(-1));
    assert.ok(seen.whole > 0, JSON.stringify(seen));
    assert.deepEqual(Object.keys(seen).filter((k) => k.startsWith('part')), [], JSON.stringify(seen));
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
