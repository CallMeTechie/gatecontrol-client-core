'use strict';

// The area killSwitch of src/system, and the app's side of it (services/killswitch-control.js): the same netsh calls as ever,
// fixed codes, and „enabled“ as the app knows it. Windows is replaced by test/fixtures/fake-firewall.js.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const { createSystem } = require('../src/system');
const KillSwitchControl = require('../src/services/killswitch-control');
const { recoverKillSwitch } = require('../src/lifecycle/killswitch-startup');
const { FakeFirewall } = require('./fixtures/fake-firewall');
const { scenario, parts } = require('./fixtures/killswitch-scenario');

const OPEN = 'blockinbound,allowoutbound';
const POLICY = { domain: OPEN, private: OPEN, public: OPEN };
const CONFIG = '[Interface]\nPrivateKey = aaaa\nAddress = 10.8.0.5/32\n\n[Peer]\nPublicKey = bbbb\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n';

describe('killSwitch through src/system', () => {
  let dir;
  let fw;
  beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-ks-sys-')); fw = new FakeFirewall(POLICY); });
  afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });

  const make = ({ edition = 'pro', netsh = fw.netsh, config = async () => CONFIG, more = {} } = {}) => createSystem({
    edition, source: { config }, parts: { killSwitch: { ...parts, netsh, stateFile: path.join(dir, `${edition}.json`), ...more } },
  }).killSwitch;

  it('the same netsh calls as ever, in the same order', async () => {
    const calls = await scenario((edition, netsh, config) => {
      const app = new KillSwitchControl(make({ edition, netsh, config: async () => config }));
      return { enable: () => app.enable(), disable: () => app.disable(), recover: (keep) => app.recoverStaleState({ keepActive: keep }) };
    });
    assert.deepEqual(calls, require('./fixtures/killswitch-calls.json'));
  });

  it('answers: enabled always, fixed codes, the reason as text', async () => {
    const ks = make();
    assert.deepEqual(await ks.state(), { ok: true, enabled: false, active: false });
    assert.deepEqual(await ks.enable(), { ok: true, enabled: true });
    assert.deepEqual(await ks.state(), { ok: true, enabled: true, active: true });
    fw.failOn = (args) => (args[1] === 'set' ? new Error('set failed') : null);
    const no = await ks.disable();
    assert.deepEqual([no.ok, no.code, no.enabled], [false, 'firewall', true], 'still on, and it says so');
    assert.match(no.detail, /set failed/);
    fw.failOn = null;
    assert.deepEqual(await ks.disable(), { ok: true, enabled: false });

    const code = async (o) => { const a = await make(o).enable(); assert.equal(a.enabled, false); return a.code; };
    assert.equal(await code({ config: async () => null }), 'off');
    assert.equal(await code({ config: async () => 'x' }), 'bad_config');
    assert.equal(await code({ config: async () => CONFIG.replace(':51820', ':99999') }), 'bad_config');
    assert.equal(await code({ more: { dnsLookup: async () => { throw new Error('ENOTFOUND'); } } }), 'endpoint');
    assert.equal(await code({ more: { dnsLookup: async () => [{ address: '0.0.0.0', family: 4 }] } }), 'bad_config');
    assert.equal(fw.policy.public, OPEN, 'nothing was changed');
    assert.deepEqual(await ks.enable({ config: 'C:\\x.conf' }), { ok: false, code: 'invalid' });
    assert.deepEqual(await ks.recover(), { ok: false, code: 'invalid' });
  });

  const failing = (what) => { fw.failOn = (args) => (what(args) ? new Error('failed') : null); };
  const blocks = () => Object.values(fw.policy).every((p) => p.endsWith(',blockoutbound'));

  it('off, but one rule stays: not on any more, and on again really blocks', async () => {
    const app = new KillSwitchControl(make());
    await app.enable();
    failing((a) => a[2] === 'delete' && a[4].endsWith('_Allow_API'));
    await assert.rejects(app.disable(), (e) => e.code === 'firewall');
    assert.deepEqual(fw.policy, POLICY, 'it is open');
    assert.equal(app.enabled, false);
    fw.failOn = null;
    await app.enable();
    assert.equal(app.enabled, true);
    assert.ok(blocks());
    assert.equal(fw.rules.filter((r) => r.name.endsWith('_Allow_API')).length, 1);
    await app.disable();
    assert.deepEqual([fw.policy, fw.rules], [POLICY, []]);
  });

  it('somebody else changed policy or rules: on sets them again; nothing changed: nothing is set', async () => {
    const app = new KillSwitchControl(make());
    await app.enable();
    const count = fw.rules.length;
    fw.calls.length = 0;
    await app.enable();
    assert.ok(fw.calls.length && fw.calls.every((c) => c.includes('show')), 'only looked');
    for (const change of [() => { fw.policy.public = OPEN; }, () => { fw.policy = { ...POLICY }; }, () => { fw.rules.pop(); }]) {
      change();
      await app.enable();
      assert.ok(blocks());
      assert.equal(fw.rules.length, count);
    }
    await app.disable();
    assert.deepEqual([fw.policy, fw.rules], [POLICY, []], 'the policy of before, not the block');
  });

  it('on fails and cannot be taken back: on, as it blocks, so the app cleans up when it ends', async () => {
    const app = new KillSwitchControl(make());
    let sets = 0;
    failing((a) => a[1] === 'set' && ++sets > 2); // two profiles are blocked, the third and the way back fail
    await assert.rejects(app.enable(), (e) => e.code === 'firewall' && /Rollback/.test(e.message));
    assert.match(fw.policy.domain, /,blockoutbound$/);
    assert.equal(app.enabled, true);
    fw.failOn = null;
    await app.disable();
    assert.deepEqual([app.enabled, fw.policy, fw.rules], [false, POLICY, []]);
  });

  it('on fails before it blocks: off', async () => {
    const app = new KillSwitchControl(make());
    failing((a) => a[2] === 'add' && a[4].endsWith('_Allow_DHCP'));
    await assert.rejects(app.enable());
    assert.deepEqual([app.enabled, fw.policy, fw.rules], [false, POLICY, []]);
  });

  it('on is asked with a configuration that is no good, and the block is gone: not on', async () => {
    let config = CONFIG;
    const app = new KillSwitchControl(make({ config: async () => config }));
    await app.enable();
    fw.policy = { ...POLICY };
    config = 'x';
    await assert.rejects(app.enable(), (e) => e.code === 'bad_config');
    assert.equal(app.enabled, false);
  });

  it('a source that throws: a code of its own, without its text', async () => {
    const lines = [];
    const ks = createSystem({
      edition: 'pro', log: { info() {}, debug() {}, warn: (l) => lines.push(l), error: (l) => lines.push(l) },
      source: { config: async () => { throw Object.assign(new Error("EACCES: open 'C:\\Users\\a\\x.conf'"), { code: 'EACCES' }); } },
      parts: { killSwitch: { ...parts, netsh: fw.netsh, stateFile: null } },
    }).killSwitch;
    const a = await ks.enable();
    assert.deepEqual([a.ok, a.code, a.enabled], [false, 'source', false]);
    assert.doesNotMatch(JSON.stringify([a, lines]), /Users/);
    assert.match(lines.join(), /EACCES/);
  });

  it('the app: enabled without asking, errors as before, cleaning up at the start', async () => {
    const app = new KillSwitchControl(make());
    assert.equal(app.enabled, false);
    await app.enable();
    assert.equal(app.enabled, true);
    assert.equal(await app.isActive(), true);
    fw.failOn = (args) => (args[1] === 'set' ? new Error('set failed') : null);
    await assert.rejects(app.disable(), (e) => e.code === 'firewall' && /nicht vollständig deaktiviert.*set failed/.test(e.message));
    assert.equal(app.enabled, true);
    fw.failOn = null;

    const log = { info() {}, warn() {}, error() {} };
    const after = (up) => {
      const next = new KillSwitchControl(make());
      return recoverKillSwitch({ killSwitch: next, store: { get: () => true }, wgService: { isConnected: async () => up }, log }).then((r) => [r, next.enabled]);
    };
    assert.deepEqual(await after(true), ['kept', true]);
    assert.deepEqual(await after(false), ['cleaned', false]);
    assert.deepEqual(await after(false), ['none', false]);
    assert.equal(fw.policy.public, OPEN);
  });
});
