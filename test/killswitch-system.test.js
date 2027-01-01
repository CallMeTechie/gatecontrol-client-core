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
