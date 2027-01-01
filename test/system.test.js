'use strict';

// src/system: the interface (area.js) and, area by area, the very commands Windows gets.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { createSystem, createLanRoute } = require('../src/system');
const { area, TEXT_MAX } = require('../src/system/area');
const GateDropService = require('../src/services/gatedrop');
const { covers } = require('../src/utils/dns-rules');
const { systemExe, PS_MODULES } = require('../src/utils/windows-paths');

describe('area: plain data in, plain data out', () => {
  const lines = [];
  const asked = [];
  const a = area({
    log: { warn: (l) => lines.push(l) },
    name: 'x',
    orders: {
      set: { takes: { on: 'flag', name: 'text', n: 'number' }, codes: ['busy'], run: (ask) => { asked.push(ask); return { ok: true, at: new Date(0), f: () => {}, u: undefined }; } },
      busy: { codes: ['busy'], run: () => ({ ok: false, code: 'busy' }) },
      odd: { run: () => ({ ok: false, code: 'C:\\x' }) },
      breaks: { run: () => { throw new Error('no'); } },
      silent: { run: () => {} },
    },
  });

  it('exactly the fields it takes, else nothing is done', async () => {
    const good = { on: true, name: 'a', n: 1 };
    assert.deepEqual(await a.set(good), { ok: true, at: '1970-01-01T00:00:00.000Z' });
    for (const bad of [undefined, null, 'x', [], {}, { ...good, more: 1 }, { on: true, name: 'a' }, { ...good, on: 1 }, { ...good, n: 1.5 }, { ...good, name: () => {} }, { ...good, name: 'a'.repeat(TEXT_MAX + 1) }]) {
      assert.deepEqual(await a.set(bad), { ok: false, code: 'invalid' }, JSON.stringify(bad));
    }
    assert.equal(asked.length, 1);
  });

  it('fixed codes, never a rejection', async () => {
    assert.deepEqual(await a.busy(), { ok: false, code: 'busy' });
    for (const o of ['odd', 'breaks', 'silent']) assert.deepEqual(await a[o](), { ok: false, code: 'failed' }, o);
    assert.deepEqual(lines[0], 'x.breaks failed: no');
    assert.throws(() => area({ name: 'x', orders: { y: { takes: { f: 'function' }, run() {} } } }), TypeError);
  });
});

describe('createSystem', () => {
  it('only for an edition it knows; Medien gets the route without one', () => {
    for (const o of [undefined, {}, { edition: null }, { edition: 'x' }]) assert.throws(() => createSystem(o), /Edition/);
    for (const edition of ['pro', 'community']) assert.ok(Object.isFrozen(createSystem({ edition })));
    assert.deepEqual(Object.keys(createLanRoute()).sort(), ['clear', 'ensure', 'state']);
  });
});

describe('lanRoute', () => {
  const ask = { nas: '192.168.1.20', lanAddress: '192.168.1.37' };

  function setup({ nextHop = '0.0.0.0', add = null } = {}) {
    const calls = [];
    let there = false;
    const lan = { error: 0, ifIndex: 12, nextHop, metric: 25, source: '192.168.1.37' };
    const api = { bestRoute: (dest, source) => (source || there ? lan : { error: 0, ifIndex: 40, nextHop: '0.0.0.0', metric: 5, source: '10.8.0.2' }) };
    const run = async (file, args) => { calls.push([file, args]); if (args[2] === 'add') { if (add) throw add; there = true; } return { stdout: '' }; };
    return { calls, route: createSystem({ edition: 'pro', parts: { lanRoute: { api, run } } }).lanRoute };
  }

  it('the same netsh calls as ever, in the same order', async () => {
    for (const [hop, given] of [['0.0.0.0', '0.0.0.0'], ['192.168.1.1', '192.168.1.1'], ['203.0.113.1', '0.0.0.0']]) {
      const { calls, route } = setup({ nextHop: hop });
      const r = await route.ensure(ask);
      assert.deepEqual([r.ok, r.added], [true, true]);
      assert.deepEqual(await route.clear(), { ok: true });
      await route.clear();
      assert.deepEqual(calls, [
        [systemExe('netsh'), ['interface', 'ipv4', 'add', 'route', '192.168.1.20/32', 'interface=12', `nexthop=${given}`, 'metric=1', 'store=active']],
        [systemExe('netsh'), ['interface', 'ipv4', 'delete', 'route', '192.168.1.20/32', 'interface=12', `nexthop=${given}`, 'store=active']],
      ]);
    }
  });

  it('state changes nothing; fixed codes', async () => {
    const { calls, route } = setup();
    const s = await route.state(ask);
    assert.deepEqual([s.ok, s.tunnel, s.bindingHolds, s.free.ifIndex, s.bound.ifIndex], [true, true, true, 40, 12]);
    for (const bad of [{ nas: '8.8.8.8', lanAddress: ask.lanAddress }, { nas: 'nas', lanAddress: ask.lanAddress }, { nas: ask.nas }]) {
      assert.deepEqual(await route.state(bad), { ok: false, code: 'invalid' });
      assert.deepEqual(await route.ensure(bad), { ok: false, code: 'invalid' });
    }
    assert.deepEqual(calls, []);
    const none = createSystem({ edition: 'pro', parts: { lanRoute: { api: null } } }).lanRoute;
    assert.deepEqual(await none.state(ask), { ok: false, code: 'unsupported' });
    assert.deepEqual(await none.ensure(ask), { ok: false, code: 'unsupported' });
    assert.equal((await setup({ add: Object.assign(new Error('x'), { code: 1, stdout: 'Access denied' }) }).route.ensure(ask)).code, 'failed');
  });
});

describe('gatedrop', () => {
  const EXE = 'C:\\Program Files\\GateControl Pro Client\\GateControl Pro Client.exe';
  const sha = (text) => crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
  const block = { id: '{b1}', name: 'GateControl Pro Client', enabled: 'True', action: 'Block', direction: 'Inbound', profile: 'Public', store: 'Local', protocol: 'TCP', localPort: 'Any' };
  const state = (rules) => JSON.stringify({ ok: true, rules, named: [], profiles: [{ name: 'Public', enabled: 'True', allowInboundRules: 'True', defaultInbound: 'NotConfigured' }], nets: [{ alias: 'WLAN', category: 'Public' }] });
  const allow = { ...block, id: '{a1}', name: 'GateControl Pro GateDrop', action: 'Allow', profile: 'Any', localPort: '47731' };

  function setup(answers, edition = 'pro') {
    const calls = [];
    const execFile = (file, args, opts, done) => {
      const script = Buffer.from(args.at(-1), 'base64').toString('utf16le');
      const env = Object.fromEntries(Object.entries(opts.env).filter(([k]) => k.startsWith('GC_GD_')));
      calls.push([file, args.slice(0, -1), sha(script), env, { timeout: opts.timeout, windowsHide: opts.windowsHide, maxBuffer: opts.maxBuffer }]);
      const a = answers.shift();
      done(a instanceof Error ? a : null, a instanceof Error ? '' : a, '');
    };
    return { calls, gatedrop: createSystem({ edition, exePath: EXE, parts: { gatedrop: { platform: 'win32', execFile } } }).gatedrop };
  }

  // The two scripts are held by their hash: whoever changes one on purpose puts the new hash here.
  const INSPECT = 'c607654c967d14bb';
  const REPAIR = 'e93770d92913b372';
  const flags = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand'];
  const opts = { timeout: 30000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 };

  it('the same PowerShell calls as ever, in the same order', async () => {
    for (const [edition, rule] of [['pro', 'GateControl Pro GateDrop'], ['community', 'GateControl Community GateDrop']]) {
      const { calls, gatedrop } = setup([state([block]), '["removed","added"]', state([allow])], edition);
      assert.deepEqual(await gatedrop.ensure(), { ok: true, checked: true, issues: [], repaired: ['removed', 'added'] });
      const own = { GC_GD_EXE: EXE, GC_GD_RULE: rule };
      assert.deepEqual(calls, [
        [systemExe('powershell'), flags, INSPECT, own, opts],
        [systemExe('powershell'), flags, REPAIR, { ...own, GC_GD_PORT: '47731', GC_GD_REMOVE: '{b1}', GC_GD_ADD: '1' }, opts],
        [systemExe('powershell'), flags, INSPECT, own, opts],
      ]);
    }
  });

  it('nothing to repair: only looked at; no answer: unknown; elsewhere nothing', async () => {
    const fine = setup([state([allow])]);
    assert.deepEqual(await fine.gatedrop.ensure(), { ok: true, checked: true, issues: [], repaired: [] });
    assert.equal(fine.calls.length, 1);
    const none = await setup([Object.assign(new Error('x'), { code: 'ENOENT' })]).gatedrop.ensure();
    assert.deepEqual(none.issues, [{ code: 'firewall_unknown', detail: 'ENOENT' }]);
    assert.deepEqual(await createSystem({ edition: 'pro', parts: { gatedrop: { platform: 'linux' } } }).gatedrop.ensure(), { ok: true, checked: false, issues: [], repaired: [] });
    assert.deepEqual(await fine.gatedrop.ensure({ exe: 'C:\\x.exe' }), { ok: false, code: 'invalid' });
  });
});

describe('gatedrop: what GateDropService makes of the answer', () => {
  const check = async (ensure) => {
    const host = { firewall: { ensure }, _directChanged() {}, reportPresence: async () => {} };
    return GateDropService.prototype.checkFirewall.call(host);
  };

  it('the answer as it is; a refusal or an error is „unknown“', async () => {
    assert.deepEqual((await check(async () => ({ ok: true, checked: true, issues: [], repaired: [] }))).checked, true);
    assert.deepEqual(await check(async () => ({ ok: false, code: 'failed' })), { checked: false, issues: [{ code: 'firewall_unknown', detail: 'failed' }] });
    assert.deepEqual(await check(async () => { throw new Error('x'); }), { checked: false, issues: [{ code: 'firewall_unknown', detail: 'x' }] });
  });
});

describe('names', () => {
  const wgConfig = '[Interface]\nAddress = 10.44.0.7/32\nDNS = 10.44.0.1\n';
  const on = (domains) => ({ internalDns: { domain: domains[0], server: '10.44.0.1', domains }, wgConfig });

  function setup(first) {
    const calls = [];
    const at = { now: first };
    const execFile = (file, args, opts, done) => { calls.push([file, args, opts.timeout, opts.windowsHide]); done(null, '', ''); };
    const system = createSystem({ edition: 'pro', source: { names: async () => { if (at.now instanceof Error) throw at.now; return at.now; } }, parts: { names: { execFile } } });
    return { at, calls, names: system.names };
  }
  const call = (script) => [systemExe('powershell'), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_MODULES + script], 8000, true];
  const others = (keep) => call(`$keep = @(${keep}); Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'GateControl*' -and $keep -notcontains $_.Comment } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }`);
  const set = (ns) => [
    call(`Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '${ns}' -and $_.Comment -like 'GateControl*' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }`),
    call(`Add-DnsClientNrptRule -Namespace '${ns}' -NameServers '10.44.0.1' -Comment 'GateControl:${ns}'`),
  ];

  it('the same PowerShell calls as ever, in the same order', async () => {
    const { at, calls, names } = setup(on(['vpn.home', 'gc.internal']));
    assert.deepEqual(await names.update({ force: true }), { ok: true, zones: ['.vpn.home', '.gc.internal'] });
    assert.deepEqual(calls.splice(0), [others("'GateControl:.vpn.home','GateControl:.gc.internal'"), ...set('.vpn.home'), ...set('.gc.internal')]);
    await names.update({ force: false });
    assert.deepEqual(calls, [], 'nothing changed');
    at.now = on(['neu.home', 'gc.internal']);
    assert.deepEqual(await names.update({ force: false }), { ok: true, zones: ['.gc.internal', '.neu.home'] });
    assert.deepEqual(calls.splice(0), [others("'GateControl:.neu.home','GateControl:.gc.internal'"), ...set('.neu.home')]);
    assert.deepEqual(await names.clear(), { ok: true });
    assert.deepEqual(calls, [call("Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'GateControl*' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }")]);
  });

  it('nothing from the source: nothing done; an order carries no names', async () => {
    const { at, calls, names } = setup(null);
    assert.deepEqual(await names.update({ force: true }), { ok: false, code: 'off' });
    at.now = new Error('C:\\Users\\a\\x.conf');
    const no = await names.update({ force: true });
    assert.equal(no.code, 'source');
    assert.doesNotMatch(JSON.stringify(no), /Users/);
    assert.deepEqual(await names.update({ force: true, nameServer: '192.0.2.1' }), { ok: false, code: 'invalid' });
    assert.deepEqual(await createSystem({ edition: 'pro' }).names.update({ force: true }), { ok: false, code: 'off' });
    assert.deepEqual(calls, []);
  });
});

describe('dns-rules', () => {
  it('covers: a name below a zone with a rule', () => {
    assert.equal(covers('Laptop.vpn.home', ['.vpn.home']), true);
    for (const n of ['vpn.home', 'laptop.other.home', 'x.evilvpn.home', "a'.vpn.home", null]) assert.equal(covers(n, ['.vpn.home']), false, String(n));
  });
});
