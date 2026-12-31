'use strict';

// src/system: the interface (area.js) and, area by area, the very commands Windows gets.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { createSystem } = require('../src/system');
const { area, TEXT_MAX } = require('../src/system/area');
const { systemExe } = require('../src/utils/windows-paths');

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

describe('lanRoute', () => {
  const ask = { nas: '192.168.1.20', lanAddress: '192.168.1.37' };

  function setup({ nextHop = '0.0.0.0', add = null } = {}) {
    const calls = [];
    let there = false;
    const lan = { error: 0, ifIndex: 12, nextHop, metric: 25, source: '192.168.1.37' };
    const api = { bestRoute: (dest, source) => (source || there ? lan : { error: 0, ifIndex: 40, nextHop: '0.0.0.0', metric: 5, source: '10.8.0.2' }) };
    const run = async (file, args) => { calls.push([file, args]); if (args[2] === 'add') { if (add) throw add; there = true; } return { stdout: '' }; };
    return { calls, route: createSystem({ parts: { lanRoute: { api, run } } }).lanRoute };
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
    const none = createSystem({ parts: { lanRoute: { api: null } } }).lanRoute;
    assert.deepEqual(await none.state(ask), { ok: false, code: 'unsupported' });
    assert.deepEqual(await none.ensure(ask), { ok: false, code: 'unsupported' });
    assert.equal((await setup({ add: Object.assign(new Error('x'), { code: 1, stdout: 'Access denied' }) }).route.ensure(ask)).code, 'failed');
  });
});
