'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createConnectionFlow } = require('../src/lifecycle/connection-flow');

const turn = (ms = 5) => new Promise((r) => setTimeout(r, ms));

/** A flow with a tunnel and a kill switch that write down what they do; `hold(name)` stops at a step until released. */
function setup({ wanted = true, verify, maxRetries = 3, blocks = true } = {}) {
  const seen = []; const held = new Map(); const fails = [];
  const at = async (name) => { seen.push(name); const h = held.get(name); if (h) { h.reached(); await h.gate; } };
  const hold = (name) => {
    const h = {}; h.arrived = new Promise((r) => { h.reached = r; }); h.gate = new Promise((r) => { h.release = r; });
    held.set(name, h);
    return { arrived: h.arrived, release: () => { held.delete(name); h.release(); } };
  };
  const world = { tunnel: false, blocks: false, wanted };
  let queue = Promise.resolve();
  const serial = (fn) => { const p = queue.then(fn); queue = p.catch(() => {}); return p; };
  const killSwitch = {
    wanted: () => world.wanted, enabled: () => world.blocks,
    enable: () => serial(async () => { await at('block'); world.blocks = blocks; }),
    disable: () => serial(async () => { await at('unblock'); world.blocks = false; }),
  };
  const tunnel = {
    connect: async () => { await at('tunnel'); if (fails.length) throw fails.shift(); world.tunnel = true; },
    disconnect: async () => { await at('tunnel down'); world.tunnel = false; },
  };
  const flow = createConnectionFlow({
    log: { info() {}, warn() {}, debug() {}, error() {} }, tunnel, killSwitch, reconnectDelay: () => 1, maxRetries,
    verify: verify && (async () => { await at('verify'); return verify(); }),
  });
  const says = [];
  const handlers = {
    prepare: async (run) => { await run.step(() => at('prepare')); },
    connected: () => { says.push('connected'); },
    failed: (err, { aborted }) => { says.push(aborted ? 'aborted' : `failed ${(err && (err.code || err.message)) || ''}`); },
  };
  const disconnectSteps = async () => { await tunnel.disconnect(); await killSwitch.disable(); says.push('disconnected'); };
  const disconnect = () => flow.disconnect(disconnectSteps);
  return { disconnectSteps, flow, seen, says, hold, world, fails, handlers, disconnect, connect: () => flow.connect(handlers), lost: async () => { if (!flow.busy) { const f = fails.splice(0); await flow.connect(handlers); fails.push(...f); says.length = 0; seen.length = 0; } return flow.reconnect(handlers); } };
}

describe('connection flow', () => {
  it('connects: prepare, kill switch, tunnel, then connected', async () => {
    const s = setup({ verify: () => true });
    assert.equal(await s.connect(), true);
    assert.deepEqual(s.seen, ['prepare', 'block', 'tunnel', 'verify']);
    assert.deepEqual([s.says, s.flow.busy], [['connected'], false]);
  });

  it('a disconnect in the middle of any step: nothing is up, blocks or is said afterwards', async () => {
    for (const step of ['prepare', 'block', 'tunnel', 'verify']) {
      const s = setup({ verify: () => true });
      const h = s.hold(step);
      const connecting = s.connect();
      await h.arrived;
      const off = s.disconnect();
      assert.equal(await connecting, false, step);
      h.release();
      await off; await turn();
      assert.deepEqual(s.says, ['disconnected'], step);
      assert.equal(s.world.blocks, false, step);
      assert.equal(s.flow.busy, false);
    }
  });

  it('a disconnect before the tunnel step: the tunnel is never started', async () => {
    for (const step of ['prepare', 'block']) {
      const s = setup();
      const h = s.hold(step);
      s.connect();
      await h.arrived;
      const off = s.disconnect();
      h.release();
      await off; await turn();
      assert.equal(s.seen.includes('tunnel'), false, step);
    }
  });

  it('a disconnect while the connection is being restored ends it, in the pause and in an attempt', async () => {
    const s = setup();
    await s.connect();
    const h = s.hold('tunnel');
    const restoring = s.flow.reconnect(s.handlers);
    s.says.length = 0; s.seen.length = 0;
    assert.equal(s.flow.reconnecting, true);
    await h.arrived;
    const off = s.disconnect();
    assert.equal(await restoring, false);
    h.release();
    await off; await turn(20);
    assert.deepEqual([s.says, s.seen.filter((x) => x === 'tunnel').length, s.flow.reconnecting], [['disconnected'], 1, false]);

    const p = setup();
    await p.connect();
    const again = p.flow.reconnect(p.handlers);
    p.seen.length = 0;
    await p.disconnect();
    assert.equal(await again, false);
    assert.equal(p.seen.includes('tunnel'), false);
  });

  it('a connect during a disconnect waits for it, and blocks afterwards', async () => {
    const s = setup();
    await s.connect();
    const h = s.hold('unblock');
    const off = s.disconnect();
    await h.arrived;
    const on = s.connect();
    await turn();
    assert.equal(s.seen.filter((x) => x === 'prepare').length, 1, 'not yet');
    h.release();
    await off;
    assert.equal(await on, true);
    assert.deepEqual([s.says, s.world.tunnel, s.world.blocks], [['connected', 'disconnected', 'connected'], true, true]);
  });

  it('connected with the kill switch wanted means: it blocks', async () => {
    const s = setup({ blocks: false });
    assert.equal(await s.connect(), false);
    assert.deepEqual([s.says, s.world.tunnel], [['failed kill_switch'], false]);

    const t = setup({ wanted: false }); // turned on while connecting
    const h = t.hold('tunnel');
    const on = t.connect();
    await h.arrived;
    t.world.wanted = true;
    h.release();
    assert.equal(await on, true);
    assert.equal(t.world.blocks, true);
  });

  it('no answer from the other end: the tunnel goes, the connect has failed', async () => {
    const s = setup({ verify: () => false });
    assert.equal(await s.connect(), false);
    assert.deepEqual([s.says, s.world.tunnel], [['failed no_handshake'], false]);
  });

  it('restoring: tries again after errors, never after „aborted“; gives up after maxRetries', async () => {
    const s = setup();
    s.fails.push(new Error('a'), new Error('b'));
    assert.equal(await s.lost(), true);
    assert.deepEqual([s.says, s.seen.filter((x) => x === 'tunnel').length, s.seen.filter((x) => x === 'block').length], [['connected'], 3, 0]);

    const t = setup();
    t.fails.push(Object.assign(new Error('x'), { code: 'aborted' }));
    assert.equal(await t.lost(), false);
    assert.deepEqual([t.says, t.seen.filter((x) => x === 'tunnel').length], [['aborted'], 1]);

    const u = setup();
    u.fails.push(new Error('a'), new Error('b'), new Error('c'));
    assert.equal(await u.lost(), false);
    assert.deepEqual([u.says, u.flow.busy], [['failed c'], false]);
  });

  it('one at a time: a second connect joins; while restoring nothing is done', async () => {
    const s = setup();
    assert.deepEqual(await Promise.all([s.connect(), s.connect()]), [true, true]);
    assert.equal(s.says.length, 1);
    const restoring = s.flow.reconnect(s.handlers);
    assert.equal(await s.connect(), false);
    assert.equal(await restoring, true);
  });

  it('a loss that is noticed only after the disconnect restores nothing', async () => {
    const s = setup();
    await s.connect();
    await s.disconnect();
    let started = false;
    assert.equal(await s.flow.reconnect({ ...s.handlers, started: () => { started = true; } }), false);
    assert.deepEqual([started, s.world.tunnel, s.flow.busy], [false, false, false]);
  });

  it('restart: disconnects and connects; a disconnect meanwhile wins', async () => {
    const s = setup();
    await s.connect();
    const steps = async () => { await s.disconnectSteps(); };
    assert.equal(await s.flow.restart(steps, s.handlers), true);
    assert.deepEqual([s.says, s.world.tunnel], [['connected', 'disconnected', 'connected'], true]);
    const h = s.hold('tunnel down');
    const again = s.flow.restart(steps, s.handlers);
    await h.arrived;
    const off = s.disconnect();
    h.release();
    assert.equal(await again, false);
    await off; await turn();
    assert.deepEqual([s.world.tunnel, s.world.blocks], [false, false]);
  });

  it('a disconnect that fails: its caller learns it, the next connect works', async () => {
    const s = setup();
    await assert.rejects(s.flow.disconnect(async () => { throw new Error('no'); }), /no/);
    assert.equal(s.flow.stops, 1);
    assert.equal(await s.connect(), true);
  });
});
