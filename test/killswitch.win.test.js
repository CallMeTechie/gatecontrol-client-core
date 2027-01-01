'use strict';

// The kill switch on a real Windows firewall, with the real netsh (CI job "Kill-Switch (Windows-Firewall)", elevated runner).
// It blocks this machine for some seconds, so it runs only with GC_KS_REAL=1.
//
// Whatever happens, the block is lifted: after every test, and by a process of its own (fixtures/killswitch-lift.js) that
// was started before and needs neither this process nor the code under test. The first test shows that it does.

const { describe, it, before, beforeEach, afterEach, after } = require('node:test');
const assert = require('node:assert/strict');
const dns = require('node:dns').promises;
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFile, execFileSync, fork, spawn } = require('node:child_process');
const { promisify } = require('node:util');

const { lift } = require('./fixtures/killswitch-lift');

const skip = process.platform !== 'win32' ? 'Windows only' : process.env.GC_KS_REAL !== '1' ? 'set GC_KS_REAL=1 (elevated: blocks this machine for some seconds)' : false;
const PROFILES = ['domain', 'private', 'public'];
const WATCH_SECONDS = 120;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const netsh = (...args) => execFileSync('netsh', ['advfirewall', ...args], { encoding: 'utf8' });
const powershell = (script) => execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }).trim();

/** The default policy of every profile: { domain: 'blockinbound,allowoutbound', … } */
const policy = () => Object.fromEntries(PROFILES.map((p) => [p, /\b(\w+Inbound\w*|NotConfigured),(\w+Outbound|NotConfigured)\b/i.exec(netsh('show', `${p}profile`, 'firewallpolicy'))[0].toLowerCase()]));
/**
 * Every rule: Map of its unique name → { text, app }. `text`: what it allows or blocks, for whom; the name shown only for our own
 * rules, Windows translates that of app packages now and then. `app`: it belongs to an app package, Windows adds and renews
 * these by itself.
 */
const RULES = String.raw`
$port = @{}; Get-NetFirewallPortFilter -All | ForEach-Object { $port[$_.InstanceID] = "$($_.Protocol);$($_.LocalPort -join ',');$($_.RemotePort -join ',')" }
$addr = @{}; Get-NetFirewallAddressFilter -All | ForEach-Object { $addr[$_.InstanceID] = "$($_.LocalAddress -join ',');$($_.RemoteAddress -join ',')" }
$prog = @{}; Get-NetFirewallApplicationFilter -All | ForEach-Object { $prog[$_.InstanceID] = @("$($_.Program)", "$($_.Package)") }
Get-NetFirewallRule -All | ForEach-Object {
  $id = $_.InstanceID; $p = $prog[$id]
  $app = [bool]($_.Owner -or $p[1] -or "$($_.Group)".StartsWith('@{'))
  $name = if ("$($_.DisplayName)" -like 'GateControl*') { "$($_.DisplayName)" } else { '' }
  @("$($_.Name)", "$app", $name, "$($_.Enabled)", "$($_.Direction)", "$($_.Action)", "$($_.Profile)", $port[$id], $addr[$id], $p[0]) -join '|'
}`;
const rules = () => new Map(powershell(RULES).split(/\r?\n/).filter(Boolean).map((line) => {
  const [name, app, ...text] = line.split('|');
  return [name, { app: app === 'True', text: text.join('|') }];
}));
/** What is different: a rule added, gone or changed → lines; those of app packages apart. */
function difference(before, now) {
  const all = [];
  for (const [name, r] of now) if (!before.has(name)) all.push({ app: r.app, line: `added ${name} ${r.text}` });
  for (const [name, r] of before) {
    const n = now.get(name);
    if (!n) all.push({ app: r.app, line: `gone ${name} ${r.text}` });
    else if (n.text !== r.text) all.push({ app: r.app && n.app, line: `changed ${name} ${r.text} → ${n.text}` });
  }
  return { windows: all.filter((d) => d.app).map((d) => d.line), others: all.filter((d) => !d.app).map((d) => d.line) };
}

/** A connection out of this machine: 'open', or why not. */
const reach = (host) => new Promise((resolve) => {
  const s = net.connect({ host, port: 443 });
  s.setTimeout(4000, () => { s.destroy(); resolve('timeout'); });
  s.once('connect', () => { s.destroy(); resolve('open'); }).once('error', (e) => resolve(e.code));
});

describe('kill switch on the real Windows firewall', { skip }, () => {
  let dir;
  let server; // stands for the GateControl server: the only one that may be reached
  let other;
  let config;
  let wasOn; // the profiles whose firewall was on before
  let was;
  let watch;

  const startWatch = (seconds) => {
    watch = spawn(process.execPath, [path.join(__dirname, 'fixtures', 'killswitch-lift.js'), String(seconds), JSON.stringify(was.policy)], { detached: true, stdio: 'ignore', windowsHide: true });
  };
  const create = (more = {}) => {
    const { createSystem } = require('../src/system');
    const KillSwitchControl = require('../src/services/killswitch-control');
    return new KillSwitchControl(createSystem({ edition: 'pro', source: { config: () => config }, parts: { killSwitch: { stateFile: path.join(dir, 'killswitch-state.json'), ...more } } }).killSwitch);
  };
  const assertBlocked = async (what) => {
    assert.notEqual(await reach(other), 'open', `${what}: nothing gets out`);
    assert.equal(await reach(server), 'open', `${what}: the server can be reached`);
    for (const value of Object.values(policy())) assert.match(value, /,blockoutbound$/);
  };
  const assertAsBefore = async () => {
    assert.deepEqual(policy(), was.policy, 'the default policy as before');
    const { windows, others } = difference(was.rules, rules());
    if (windows.length) console.log(`app packages, by Windows itself:\n  ${windows.join('\n  ')}`);
    assert.deepEqual(others, [], 'no rule was added, changed or removed');
    assert.equal(await reach(other), 'open');
    assert.equal(fs.existsSync(path.join(dir, 'killswitch-state.json')), false);
  };

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-ks-real-'));
    server = (await dns.lookup('registry.npmjs.org', { family: 4 })).address;
    other = (await dns.lookup('github.com', { family: 4 })).address;
    assert.notEqual(server, other);
    config = `[Interface]\nPrivateKey = ${Buffer.alloc(32, 1).toString('base64')}\nAddress = 10.8.0.5/32\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = ${Buffer.alloc(32, 2).toString('base64')}\nEndpoint = ${server}:51820\nAllowedIPs = 0.0.0.0/0\n`;
    wasOn = powershell('Get-NetFirewallProfile | Where-Object Enabled | ForEach-Object Name').split(/\s+/).filter(Boolean);
    console.log(`firewall on for: ${wasOn.join(', ') || 'no profile'}`);
    netsh('set', 'allprofiles', 'state', 'on');
    was = { policy: policy(), rules: rules() };
    console.log(`default policy: ${JSON.stringify(was.policy)}, ${was.rules.size} rules, ${[...was.rules.values()].filter((r) => r.app).length} of app packages`);
    assert.ok(Object.values(was.policy).every((p) => !p.endsWith(',blockoutbound')), 'nothing blocks yet');
    assert.deepEqual([await reach(server), await reach(other)], ['open', 'open'], 'this machine has a network');
  });

  beforeEach(() => startWatch(WATCH_SECONDS));
  afterEach(() => {
    watch.kill();
    lift(was.policy);
    fs.rmSync(path.join(dir, 'killswitch-state.json'), { force: true });
  });

  after(() => {
    if (!was) return;
    for (const p of ['Domain', 'Private', 'Public']) if (!wasOn.includes(p)) netsh('set', `${p.toLowerCase()}profile`, 'state', 'off');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('the way out works by itself', async () => {
    const ks = create();
    await ks.enable();
    await assertBlocked('on');
    watch.kill();
    startWatch(1);
    for (let i = 0; i < 60 && watch.exitCode === null; i++) await sleep(500);
    assert.equal(watch.exitCode, 0, 'it ended');
    assert.deepEqual(policy(), was.policy);
    assert.equal(await reach(other), 'open');
  });

  it('on: nothing but the server; off: policy and rules as before', async () => {
    const ks = create();
    await ks.enable();
    assert.equal(ks.enabled, true);
    await assertBlocked('on');
    await ks.disable();
    assert.equal(ks.enabled, false);
    await assertAsBefore();
  });

  it('off, but one rule cannot be deleted: open and not on; on again blocks', async () => {
    let refuse = true;
    const real = (args) => promisify(execFile)('netsh', args, { windowsHide: true, maxBuffer: 64 * 1024 * 1024 });
    const ks = create({ netsh: async (args) => { if (refuse && args[2] === 'delete' && args[4].endsWith('_Allow_API')) throw new Error('refused'); return real(args); } });
    await ks.enable();
    await assert.rejects(ks.disable(), (e) => e.code === 'firewall');
    assert.equal(ks.enabled, false);
    assert.equal(await reach(other), 'open');
    refuse = false;
    await ks.enable();
    await assertBlocked('on again');
    await ks.disable();
    await assertAsBefore();
  });

  it('somebody else opens the firewall, turns a rule off or deletes one: on again blocks completely', async () => {
    const ks = create();
    await ks.enable();
    const mine = () => [...rules().values()].map((r) => r.text).filter((r) => r.startsWith('GateControl_Pro_KS_')).sort();
    const all = mine();
    assert.ok(all.length >= 17 && all.every((r) => r.includes('|True|')), all.join('\n'));
    for (const p of PROFILES) netsh('set', `${p}profile`, 'firewallpolicy', was.policy[p]);
    assert.equal(await reach(other), 'open');
    await ks.enable();
    await assertBlocked('policy set back');

    netsh('firewall', 'set', 'rule', 'name=GateControl_Pro_KS_Allow_API', 'new', 'enable=no');
    netsh('firewall', 'delete', 'rule', 'name=GateControl_Pro_KS_Allow_DHCP');
    assert.notDeepEqual(mine(), all);
    await ks.enable();
    assert.deepEqual(mine(), all);
    await assertBlocked('rules put right');
    await ks.disable();
    await assertAsBefore();
  });

  it('two addresses the server may have; it has answered at one: the other is blocked again', async () => {
    const KillSwitch = require('../src/system/killswitch');
    const ks = new KillSwitch({ info() {}, warn() {}, debug() {}, error() {} }, { edition: 'pro', stateFile: path.join(dir, 'killswitch-state.json'), addresses: { all: async () => [server, other] } });
    await ks.enable(async () => config.replace(`${server}:51820`, 'vpn.example.com:51820'));
    assert.deepEqual([await reach(server), await reach(other)], ['open', 'open']);
    await ks.narrow(server);
    await assertBlocked('narrowed');
    await ks.disable();
    await assertAsBefore();
  });

  it('the GateControl server stands elsewhere: only the app gets there, also from a folder with a space', async () => {
    const exe = path.join(dir, 'The App.exe');
    fs.copyFileSync(process.execPath, exe);
    const app = async (host) => (await promisify(execFile)(exe, ['-e', `const s = require('net').connect({ host: '${host}', port: 443 }); s.setTimeout(4000, () => { console.log('timeout'); process.exit(); }); s.once('connect', () => { console.log('open'); process.exit(); }).once('error', (e) => { console.log(e.code); process.exit(); });`])).stdout.trim();
    const { createSystem } = require('../src/system');
    const ks = createSystem({ edition: 'pro', exePath: exe, source: { config: () => config, server: async () => ({ url: `https://${other}`, key: '' }) }, parts: { killSwitch: { stateFile: path.join(dir, 'killswitch-state.json') } } }).killSwitch;
    assert.deepEqual(await ks.enable(), { ok: true, enabled: true });
    assert.equal(await app(other), 'open', 'the app');
    await assertBlocked('every other program');
    assert.deepEqual(await ks.disable(), { ok: true, enabled: false });
    await assertAsBefore();
  });

  it('a new server is being tried: only the app gets there, nobody after that; a start after the app has ended clears it', async () => {
    const exe = path.join(dir, 'Another App.exe');
    fs.copyFileSync(process.execPath, exe);
    const app = async (host) => (await promisify(execFile)(exe, ['-e', `const s = require('net').connect({ host: '${host}', port: 443 }); s.setTimeout(4000, () => { console.log('timeout'); process.exit(); }); s.once('connect', () => { console.log('open'); process.exit(); }).once('error', (e) => { console.log(e.code); process.exit(); });`])).stdout.trim();
    const { createSystem } = require('../src/system');
    const KillSwitchControl = require('../src/services/killswitch-control');
    const start = () => new KillSwitchControl(createSystem({ edition: 'pro', exePath: exe, source: { config: () => config }, parts: { killSwitch: { stateFile: path.join(dir, 'killswitch-state.json') } } }).killSwitch);
    const tried = () => [...rules().values()].filter((r) => r.text.startsWith('GateControl_Pro_KS_Allow_API_Try')).length;
    let ks = start();
    await ks.enable();
    assert.notEqual(await app(other), 'open', 'not yet');
    assert.equal(await ks.letTry(`https://${other}`), true);
    assert.deepEqual([await app(other), tried()], ['open', 1], 'the app');
    await assertBlocked('every other program');
    await ks.endTry();
    assert.notEqual(await app(other), 'open', 'over');
    assert.equal(tried(), 0);
    await assertBlocked('over');

    // the app ended in the middle of it: the next start, with and without the tunnel still up
    for (const keepActive of [true, false]) {
      if (!ks.enabled) await ks.enable();
      await ks.letTry(`https://${other}`);
      assert.equal(await app(other), 'open');
      ks = start();
      assert.equal(await ks.recoverStaleState({ keepActive }), keepActive ? 'kept' : 'cleaned');
      assert.equal(tried(), 0);
      if (keepActive) { assert.notEqual(await app(other), 'open'); await assertBlocked('kept'); }
    }
    await assertAsBefore();
  });

  it('the app ends without a word: still blocked, the next start cleans up', async () => {
    const app = fork(path.join(__dirname, 'fixtures', 'killswitch-app.js'), [path.join(dir, 'killswitch-state.json'), config]);
    const ended = new Promise((r) => { app.once('exit', r); });
    const answer = await Promise.race([new Promise((r) => { app.once('message', r); }), ended.then(() => null)]);
    assert.deepEqual(answer, { ok: true, enabled: true });
    app.kill('SIGKILL');
    await ended;
    await assertBlocked('after the crash');

    const next = create();
    assert.equal(await next.isActive(), true, 'the next start sees it');
    assert.equal(await next.recoverStaleState({ keepActive: false }), 'cleaned');
    await assertAsBefore();
    assert.equal(await next.isActive(), false);
  });
});
