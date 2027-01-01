'use strict';

// The area tunnel of src/system, and the app's side of it (services/tunnel-control.js): the same calls as ever, fixed codes,
// no keys in an answer. Windows is replaced by test/fixtures/tunnel-scenario.js; the real one: wireguard-tunnel.win.test.js.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const dns = require('node:dns');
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
    assert.deepEqual(await t.state(), { ok: true, up: false, onlyOldAddress: false });
    assert.deepEqual(await t.connect(), { ok: true });
    assert.deepEqual(await t.state(), { ok: true, up: true, onlyOldAddress: false });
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
      assert.deepEqual(await t.state(), { ok: true, up: false, onlyOldAddress: false });
      assert.equal((await t.stats()).stats, null);
      const count = (name) => fake.log.filter((l) => l.startsWith(name)).length;
      assert.equal(count('WireGuardCreateAdapter'), count('WireGuardCloseAdapter'), 'the adapter is closed');
    }
  });

  describe('one after the other', () => {
    const lookup = dns.promises.lookup;
    afterEach(() => { dns.promises.lookup = lookup; });
    const NAMED = fake.config('vpn.example.com:51820', '0.0.0.0/0');
    const open = (failed = 0) => fake.log.filter((l) => l.startsWith('WireGuardCreateAdapter')).length - failed - fake.log.filter((l) => l.startsWith('WireGuardCloseAdapter')).length;
    /** The routes that are there now: added and not removed. */
    const routes = () => {
      const there = new Set();
      for (const l of fake.log) {
        const r = / (add|delete) route (\S+) (\S+)/.exec(l);
        if (r) there[r[1]](`${r[2]} ${r[3]}`);
      }
      return [...there].filter((r) => r.includes('interface=')); // those of the adapter go with it
    };
    /** The n-th question for a name does not get an answer until release(). */
    function hold(n) {
      const h = { asked: null, release: null };
      const answer = new Promise((r) => { h.release = r; });
      h.asked = new Promise((r) => { let k = 0; dns.promises.lookup = async (...a) => { if (++k === n) { r(); await answer; } return lookup(...a); }; });
      return h;
    }

    it('disconnect ends a connect that waits for a name, at once and at every place', async () => {
      for (const n of [1]) { // the route takes the address the adapter has: the name is asked for once
        fake.log.length = 0;
        const h = hold(n);
        const t = make({ config: () => NAMED });
        const connecting = t.connect();
        await h.asked;
        const began = Date.now();
        assert.deepEqual(await t.disconnect(), { ok: true });
        assert.ok(Date.now() - began < 1000, 'the name is not waited for');
        const a = await connecting;
        assert.deepEqual([a.ok, a.code], [false, 'aborted']);
        assert.deepEqual(await t.state(), { ok: true, up: false, onlyOldAddress: false });
        const done = () => fake.log.filter((l) => !l.startsWith('lookup')).length;
        const after = done();
        h.release();
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(done(), after, 'nothing happens afterwards');
        assert.deepEqual([open(), routes()], [0, []]);
      }
    });

    it('disconnect also ends the ones that wait; a connect after it counts', async () => {
      const t = make({ config: () => NAMED });
      const h = hold(1);
      const first = t.connect();
      await h.asked;
      const second = t.connect();
      const off = t.disconnect();
      const third = t.connect();
      assert.deepEqual([(await first).code, (await second).code, (await off).ok, (await third).ok], ['aborted', 'aborted', true, true]);
      assert.deepEqual([open(), (await t.state()).up], [1, true]);
      h.release();
    });

    it('a connect that fails late does not touch the next one', async () => {
      let config = NAMED.replace('10.8.0.5/24', '10.8.0.999/24');
      const t = make({ config: () => config });
      const h = hold(1);
      const bad = t.connect();
      await h.asked;
      config = NAMED;
      const good = t.connect();
      h.release();
      assert.equal((await bad).code, 'bad_config');
      assert.equal((await good).ok, true);
      assert.deepEqual([open(), (await t.state()).up], [1, true]);
    });

    it('disconnect: a netsh that does not answer is not asked again for every route of the adapter', async () => {
      const t = createSystem({ edition: 'pro', resourcesPath: '/x/resources', source: { config: () => fake.config('203.0.113.10:51820', '0.0.0.0/0'), split: () => '10.20.0.0/16\n10.21.0.0/16\n10.22.0.0/16\n10.23.0.0/16' } }).tunnel;
      assert.equal((await t.connect()).ok, true);
      const before = fake.log.length;
      fake.fails.add('no answer');
      assert.deepEqual(await t.disconnect(), { ok: true });
      const asked = fake.log.slice(before).filter((l) => l.startsWith('netsh'));
      assert.equal(asked.filter((l) => /delete (route 10\.2|address)/.test(l)).length, 1, asked.join('\n'));
      assert.equal(open(), 0);
    });

    it('a connect ended by disconnect leaves no warnings in the log', async () => {
      const warned = [];
      const t = createSystem({ edition: 'pro', resourcesPath: '/x/resources', source: { config: () => NAMED }, log: { info() {}, debug() {}, warn: (m) => warned.push(m), error: (m) => warned.push(m) } }).tunnel;
      for (const n of [1]) {
        const h = hold(n);
        const connecting = t.connect();
        await h.asked;
        await t.disconnect();
        assert.equal((await connecting).code, 'aborted');
        h.release();
      }
      assert.deepEqual(warned.filter((w) => /abgebrochen/.test(w)), []);
    });

    it('the route to the server of the tunnel before goes, whatever fails, and stays for the same server', async () => {
      const A = fake.config('192.0.2.50:51820', '0.0.0.0/0');
      const B = fake.config('192.0.2.60:51820', '0.0.0.0/0');
      for (const f of ['WireGuardCreateAdapter', 'WireGuardSetConfiguration', 'WireGuardSetAdapterState', null]) {
        fake.log.length = 0;
        let config = A;
        const t = make({ config: () => config });
        await t.connect();
        assert.deepEqual(routes(), ['192.0.2.50/32 interface=12']);
        await t.connect();
        assert.deepEqual(routes(), ['192.0.2.50/32 interface=12'], 'the same server');
        config = B;
        if (f) fake.fails.add(f);
        assert.equal((await t.connect()).ok, !f);
        fake.fails.clear();
        assert.deepEqual(routes(), f ? [] : ['192.0.2.60/32 interface=12'], f || 'another server');
        await t.disconnect();
        assert.deepEqual([open(f === 'WireGuardCreateAdapter' ? 1 : 0), routes()], [0, []]);
      }
    });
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
