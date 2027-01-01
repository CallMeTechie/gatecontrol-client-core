'use strict';

// The area tunnel of src/system, and the app's side of it (services/tunnel-control.js): the same calls as ever, fixed codes,
// no keys in an answer. Windows is replaced by test/fixtures/tunnel-scenario.js; the real one: wireguard-tunnel.win.test.js.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const fake = require('./fixtures/tunnel-scenario');
fake.install();

const { createSystem } = require('../src/system');
const TunnelControl = require('../src/services/tunnel-control');
const { waitForHandshake } = require('../src/utils/tunnel-logic');

const CONFIG = fake.config('203.0.113.10:51820', '10.8.0.0/24');
const make = (source) => createSystem({ edition: 'pro', resourcesPath: '/x/resources', source }).tunnel;

describe('tunnel through src/system', () => {
  beforeEach(() => { fake.log.length = 0; });
  afterEach(() => fake.fails.clear());

  it('the same calls as ever, in the same order', { skip: process.platform === 'win32' && 'the programs have their full paths there' }, async () => {
    const calls = await fake.scenario((now) => new TunnelControl(make({ config: async () => now.config, split: () => now.split })));
    assert.deepEqual(calls, require('./fixtures/tunnel-calls.json'));
  });

  it('answers: fixed codes, the reason as text; an order carries nothing', async () => {
    let text = CONFIG;
    const t = make({ config: () => text });
    assert.deepEqual(await t.state(), { ok: true, up: false });
    assert.deepEqual(await t.connect(), { ok: true });
    assert.deepEqual(await t.state(), { ok: true, up: true });
    assert.deepEqual(await t.disconnect(), { ok: true });
    assert.deepEqual(await t.stats(), { ok: true, stats: null });
    fake.fails.add('WireGuardCreateAdapter');
    assert.equal((await t.connect()).code, 'adapter');
    for (const [bad, code] of [[null, 'off'], ['x', 'bad_config'], ['[Interface]\nAddress = 10.8.0.5/24\n', 'bad_config']]) {
      text = bad;
      const a = await t.connect();
      assert.deepEqual([a.ok, a.code, typeof a.detail], [false, code, 'string'], String(bad));
    }
    assert.equal((await make({}).connect()).code, 'off');
    for (const source of [{ config: () => { throw new Error('C:\\Users\\a'); } }, { config: () => CONFIG, split: () => { throw new Error('C:\\Users\\a'); } }]) {
      const a = await make(source).connect();
      assert.equal(a.code, 'source');
      assert.doesNotMatch(JSON.stringify(a), /Users/);
    }
    assert.deepEqual(await t.connect({ config: CONFIG }), { ok: false, code: 'invalid' });
    fake.fails.add('load');
    assert.equal((await make({ config: () => CONFIG }).connect()).code, 'dll');
  });

  it('a configuration that only turns out bad on the way: an error, and nothing is left up', async () => {
    const key = /PrivateKey = .*/;
    for (const text of [CONFIG.replace('10.8.0.5/24', '10.8.0.999/24'), CONFIG.replace(key, 'PrivateKey = AAAA'), CONFIG.replace('10.8.0.5/24', 'x/24')]) {
      fake.log.length = 0;
      const t = make({ config: () => text });
      const a = await t.connect();
      assert.deepEqual([a.ok, a.code], [false, 'bad_config'], text);
      assert.deepEqual(await t.state(), { ok: true, up: false });
      assert.equal((await t.stats()).stats, null);
      const count = (name) => fake.log.filter((l) => l.startsWith(name)).length;
      assert.equal(count('WireGuardCreateAdapter'), count('WireGuardCloseAdapter'), 'the adapter is closed');
    }
  });

  it('the app: what it shows about the tunnel, without any key; errors as before', async () => {
    const area = make({ config: () => CONFIG });
    const app = new TunnelControl(area);
    assert.equal(await app.getStats(), null);
    await app.connect();
    const s = await app.getStats();
    assert.deepEqual(Object.keys(s).sort(), ['connected', 'endpoint', 'handshake', 'handshakeTimestamp', 'rxBytes', 'txBytes']);
    assert.deepEqual([s.connected, s.endpoint, s.txBytes, s.rxBytes], [true, '203.0.113.10:51820', 1000, 2000]);
    for (const byte of [5, 7, 8, 9]) assert.ok(!JSON.stringify(await area.stats()).includes(Buffer.alloc(32, byte).toString('base64')));
    assert.equal(await waitForHandshake(() => app.getStats(), { timeoutMs: 0 }), true);
    assert.equal(await app.isConnected(), true);
    await app.disconnect();
    fake.fails.add('WireGuardCreateAdapter');
    await assert.rejects(app.connect(), (e) => e.code === 'adapter' && e.message === 'WireGuard-Adapter konnte nicht erstellt werden (Admin-Rechte?)');
  });

  it('the app keeps its copy of the configuration itself', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-conf-'));
    try {
      const app = new TunnelControl(make({}));
      const file = path.join(dir, 'wireguard', 'gatecontrol0.conf');
      assert.equal(await app.readConfig(file), null);
      await app.writeConfig(file, CONFIG);
      assert.equal(await app.readConfig(file), CONFIG);
      if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      assert.deepEqual(fake.log, [], 'nothing of the tunnel is touched');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
