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

  it('the GateControl server stands elsewhere: the app is let through to it; nobody waits for its name unless it is another one', async (t) => {
    t.mock.timers.enable({ apis: ['Date'] });
    let url = 'https://vpn.example.com';
    let asked = 0;
    let asks = async () => [{ address: '198.51.100.7', family: 4 }];
    const exe = path.join(dir, 'The App.exe');
    fs.writeFileSync(exe, '');
    const create = (more = {}) => createSystem({
      edition: 'pro', exePath: exe, source: { config: async () => CONFIG, server: async () => ({ url, key: 'k' }) },
      parts: { killSwitch: { ...parts, netsh: fw.netsh, stateFile: path.join(dir, 'pro.json'), ...more,
        dnsLookup: (host) => { if (host === 'vpn.example.com') return Promise.resolve([{ address: '203.0.113.10', family: 4 }]); asked += 1; return asks(host); } } },
    }).killSwitch;
    let ks = create();
    const found = () => fw.rules.find((r) => r.name === 'GateControl_Pro_KS_Allow_API_Server');
    const there = () => !!found();
    const on = async () => { const start = process.hrtime.bigint(); assert.deepEqual(await ks.enable(), { ok: true, enabled: true }); return Number(process.hrtime.bigint() - start) / 1e6; };
    await on(); await on();
    assert.deepEqual([there(), asked], [false, 0], 'the same server');

    url = 'https://new.example.com:8443/';
    await on();
    assert.deepEqual(found().args.filter((x) => /^(remoteip|remoteport|protocol|dir|program)=/.test(x)).sort(),
      ['dir=out', `program=${fs.realpathSync.native(exe)}`, 'protocol=tcp', 'remoteip=198.51.100.7', 'remoteport=8443'], 'another one: at once');
    asks = async () => { throw new Error('blocked'); };
    t.mock.timers.tick(61000);
    await on();
    assert.deepEqual([there(), asked], [true, 2], 'what is known stays');

    for (const bad of ['', 'x', 'https://127.0.0.1', 'https://unknown.example.com']) { url = bad; await on(); assert.equal(there(), false, bad); }
    url = 'https://198.51.100.9';
    await on();
    assert.equal(there(), true);
    await ks.disable();
    assert.equal(there(), false);

    // the two are never the same, the name server does not answer: as quick as without it
    asks = () => new Promise(() => {});
    url = 'https://api.example.com';
    ks = create();
    asked = 0;
    for (let n = 0; n < 4; n++) assert.ok(await on() < 1000);
    assert.deepEqual([there(), asked], [false, 1]);
    await ks.disable();

    asks = async () => [{ address: '198.51.100.8', family: 4 }];
    ks = create();
    await on(); await on();
    assert.equal(there(), true, 'known by the second time');
    await ks.disable();
    ks = create({ exePath: path.join(dir, 'gone.exe') });
    await on(); await on();
    assert.equal(there(), false, 'not for every program');
  });

  it('a server this PC is being set up at: only the app, only that port, only while it is tried', async () => {
    const exe = path.join(dir, 'The App.exe');
    fs.writeFileSync(exe, '');
    let found = async () => [{ address: '198.51.100.7', family: 4 }, { address: '198.51.100.8', family: 4 }];
    const create = () => new KillSwitchControl(createSystem({
      edition: 'pro', exePath: exe, source: { config: async () => CONFIG },
      parts: { killSwitch: { ...parts, netsh: fw.netsh, stateFile: path.join(dir, 'pro.json'), dnsLookup: (host) => (host === 'vpn.example.com' ? Promise.resolve([{ address: '203.0.113.10', family: 4 }]) : found(host)) } },
    }).killSwitch);
    const app = create();
    const rule = () => fw.rules.filter((r) => r.name === 'GateControl_Pro_KS_Allow_API_Try');
    assert.equal(await app.letTry('https://new.example.com'), false, 'nothing is blocked');
    assert.equal(rule().length, 0);
    await app.enable();
    const before = fw.ksRules().length;
    assert.equal(await app.letTry('https://new.example.com:8443'), true);
    assert.deepEqual(rule()[0].args.filter((x) => /^(remoteip|remoteport|protocol|dir|program)=/.test(x)).sort(),
      ['dir=out', `program=${fs.realpathSync.native(exe)}`, 'protocol=tcp', 'remoteip=198.51.100.7,198.51.100.8', 'remoteport=8443']);
    await app.letTry('https://198.51.100.9');
    assert.deepEqual(rule().map((r) => r.args.find((x) => /^remoteip=/.test(x))), ['remoteip=198.51.100.9'], 'one at a time');
    await app.endTry();
    await app.endTry();
    assert.equal(fw.ksRules().length, before);

    // no address, nothing netsh could read as more
    found = async () => { throw new Error('blocked'); };
    await assert.rejects(app.letTry('https://new.example.com'), (e) => e.code === 'endpoint');
    for (const host of ['a b', 'x" name=y', '1.2.3.4,0.0.0.0/0', '']) assert.equal((await make().letTry({ host, port: 443 })).code, 'invalid', host);
    assert.equal(rule().length, 0);

    // it goes with the next connect, with switching off, and when the app starts after it ended in the middle
    await app.letTry('https://198.51.100.9');
    await app.enable();
    assert.equal(rule().length, 1, 'a connect meanwhile does not take it');
    await app.endTry();
    assert.equal(rule().length, 0);
    for (const end of [async () => { await app.endTry({ taken: true }); assert.equal(rule().length, 1); await app.enable(); }, () => app.disable(), async () => { await create().recoverStaleState({ keepActive: true }); }, async () => { await create().recoverStaleState(); }]) {
      if (!app.enabled || fw.ksRules().length === 0) { await app.disable().catch(() => {}); await app.enable(); }
      await app.letTry('https://198.51.100.9');
      assert.equal(rule().length, 1);
      await end();
      assert.equal(rule().length, 0);
    }

    // ended between making the rule and noting it
    for (const keepActive of [true, false]) {
      await create().disable().catch(() => {});
      const before = create();
      await before.enable();
      const noted = fs.readFileSync(path.join(dir, 'pro.json'));
      await before.letTry('https://198.51.100.9');
      fs.writeFileSync(path.join(dir, 'pro.json'), noted);
      assert.equal(rule().length, 1);
      assert.equal(await create().recoverStaleState({ keepActive }), keepActive ? 'kept' : 'cleaned');
      assert.equal(rule().length, 0);
    }
  });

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

  const wanted = () => fw.rules.map((r) => r.name).sort();

  it('on was broken off and could not be taken back: on again makes it complete', async () => {
    const app = new KillSwitchControl(make());
    await app.enable();
    const all = wanted();
    await app.disable();
    for (let n = 1; n <= 30; n++) {
      let k = 0;
      failing((a) => !a.includes('show') && ++k > n);
      await app.enable().catch(() => {});
      fw.failOn = null;
      await app.enable();
      assert.deepEqual(wanted(), all, `broken off after ${n} changes`);
      assert.ok(blocks());
      await app.disable();
      assert.deepEqual([fw.policy, fw.rules], [POLICY, []]);
    }
  });

  it('it blocks and on again fails: the block stays, the server can be reached, and it says so', async () => {
    const app = new KillSwitchControl(make());
    await app.enable();
    const lost = () => { fw.rules = fw.rules.filter((r) => !/DHCP/.test(r.name)); };
    lost();
    const seen = [];
    failing((a) => { seen.push(blocks() && fw.rules.some((r) => r.name.endsWith('_Allow_WG_Endpoint'))); return a[2] === 'add'; });
    await assert.rejects(app.enable(), (e) => e.code === 'firewall');
    assert.equal(app.enabled, true);
    assert.ok(blocks() && seen.every(Boolean), 'never open');
    fw.failOn = null;
    fw.calls.length = 0;
    await app.enable();
    assert.deepEqual(fw.calls.filter((c) => !c.includes('show')).map((c) => c[2]), ['add', 'add'], 'only what is missing');
  });

  it('another server, a rule turned off, a network that is gone: put right, the server last', async () => {
    let config = CONFIG.replace('vpn.example.com', '203.0.113.10');
    let nets = parts.networkInterfaces();
    const app = new KillSwitchControl(make({ config: async () => config, more: { networkInterfaces: () => nets } }));
    await app.enable();
    fw.calls.length = 0;
    config = config.replace('203.0.113.10:51820', '203.0.113.99:443');
    nets = {};
    fw.rules.find((r) => r.name.endsWith('_Allow_Loopback')).off = true;
    await app.enable();
    const server = fw.rules.find((r) => r.name.endsWith('_Allow_WG_Endpoint')).args;
    assert.ok(server.includes('remoteip=203.0.113.99') && server.includes('remoteport=443'));
    assert.ok(!fw.rules.some((r) => r.off || /PhysNet/.test(r.name)));
    const added = fw.calls.filter((c) => c[2] === 'add').map((c) => c[4].replace(/.*_Allow_/, ''));
    assert.deepEqual(added, ['Loopback', 'WG_Endpoint', 'WG_Endpoint_In', 'API']);
    assert.ok(!fw.calls.some((c) => c[1] === 'set'), 'the block is not touched');
  });

  it('the policy the person had changed meanwhile is the one that comes back', async () => {
    const app = new KillSwitchControl(make());
    await app.enable();
    fw.policy = { ...fw.policy, private: 'allowinbound,allowoutbound' };
    await app.enable();
    assert.ok(blocks());
    await app.disable();
    assert.deepEqual(fw.policy, { ...POLICY, private: 'allowinbound,allowoutbound' });
    // off failed at a rule only; then the person blocks a profile: it is hers, not ours
    await app.enable();
    failing((a) => a[2] === 'delete');
    await assert.rejects(app.disable());
    fw.failOn = null;
    fw.policy = { ...POLICY, public: 'blockinbound,blockoutbound' };
    await app.enable();
    await app.disable();
    assert.deepEqual([fw.policy, fw.rules], [{ ...POLICY, public: 'blockinbound,blockoutbound' }, []]);
  });

  it('the next start cannot clean up: on and off later still bring back what the person had', async () => {
    const own = { ...POLICY, domain: 'allowinbound,allowoutbound', public: 'blockinbound,blockoutbound' };
    for (const broken of [(a) => a[1] === 'set', () => true]) {
      fw = new FakeFirewall(own);
      await new KillSwitchControl(make()).enable();
      const next = new KillSwitchControl(make());
      failing(broken);
      await assert.rejects(next.recoverStaleState({}));
      assert.equal(next.enabled, true);
      fw.failOn = null;
      await next.enable();
      assert.ok(blocks());
      await next.disable();
      assert.deepEqual([next.enabled, fw.policy, fw.rules], [false, own, []]);
    }
  });

  it('netsh does not answer: counted as blocked, and not waited for at every rule', async () => {
    const silent = (what, works = false) => async (args) => {
      if (!what(args)) return fw.netsh(args);
      if (works) await fw.netsh(args); else fw.calls.push(args);
      throw Object.assign(new Error('no answer'), { killed: true });
    };
    // the block arrives, the answer does not; the way back fails as well
    let sets = 0;
    const late = new KillSwitchControl(make({ netsh: (args) => (args[1] === 'set' && ++sets > 1 ? silent(() => true)(args) : silent((a) => a[1] === 'set', true)(args)) }));
    await assert.rejects(late.enable());
    assert.match(fw.policy.domain, /,blockoutbound$/);
    assert.equal(late.enabled, true);

    fw = new FakeFirewall(POLICY);
    fs.rmSync(path.join(dir, 'pro.json'), { force: true });
    let stuck = false;
    const app = new KillSwitchControl(make({ netsh: (args) => silent((a) => stuck && a[2] === 'delete')(args) }));
    await app.enable();
    stuck = true;
    fw.calls.length = 0;
    await assert.rejects(app.disable());
    assert.equal(fw.calls.filter((c) => c[2] === 'delete').length, 1);
    stuck = false;
    await app.enable();
    await app.disable();
    assert.deepEqual([fw.policy, fw.rules], [POLICY, []]);
  });

  it('the addresses of the server in another order: nothing to do', async () => {
    let ips = ['203.0.113.11', '203.0.113.10'];
    const app = new KillSwitchControl(make({ more: { dnsLookup: async () => ips.map((address) => ({ address, family: 4 })) } }));
    await app.enable();
    ips = [...ips].reverse();
    fw.calls.length = 0;
    await app.enable();
    assert.ok(fw.calls.every((c) => c.includes('show')));
  });

  it('taken over at the start only when everything still holds', async () => {
    for (const change of [() => { fw.rules.pop(); }, () => { fw.policy.public = OPEN; }, () => { fw.rules[0].off = true; }]) {
      await new KillSwitchControl(make()).enable();
      change();
      const next = new KillSwitchControl(make());
      assert.equal(await next.recoverStaleState({ keepActive: true }), 'cleaned');
      assert.deepEqual([next.enabled, fw.policy, fw.rules], [false, POLICY, []]);
    }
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
