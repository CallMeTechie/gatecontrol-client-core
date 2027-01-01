'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createConnectionFlow, inOrder } = require('../src/lifecycle/connection-flow');

const turn = (ms = 5) => new Promise((r) => setTimeout(r, ms));

/** A flow with a tunnel and a kill switch that write down what they do; `hold(name)` stops at a step until released. */
function setup({ wanted = true, verify, addresses, maxRetries = 3, blocks = true, reconnectDelay = () => 1, log = { info() {}, warn() {}, debug() {}, error() {} } } = {}) {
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
  let refused = null; // what the firewall says instead of blocking
  const killSwitch = {
    wanted: () => world.wanted, enabled: () => world.blocks,
    enable: () => serial(async () => { await at('block'); if (refused) throw refused; world.blocks = blocks; }),
    disable: () => serial(async () => { await at('unblock'); world.blocks = false; }),
  };
  const tunnel = {
    connect: async () => { await at('tunnel'); if (fails.length) throw fails.shift(); world.tunnel = true; },
    disconnect: async () => { await at('tunnel down'); world.tunnel = false; },
  };
  const flow = createConnectionFlow({
    log, tunnel, killSwitch, reconnectDelay, maxRetries, addresses,
    verify: verify && (async (o) => { await at('verify'); return verify(o); }),
  });
  const says = [];
  const handlers = {
    prepare: async (run) => { await run.step(() => at('prepare')); },
    connected: () => { says.push('connected'); },
    failed: (err, { aborted }) => { says.push(aborted ? 'aborted' : `failed ${(err && (err.code || err.message)) || ''}`); },
  };
  const disconnectSteps = async () => { await tunnel.disconnect(); await killSwitch.disable(); says.push('disconnected'); };
  const disconnect = () => flow.disconnect(disconnectSteps);
  return { refuse: (err) => { refused = err; }, disconnectSteps, flow, seen, says, hold, world, fails, handlers, disconnect, connect: () => flow.connect(handlers), lost: async () => { if (!flow.busy) { const f = fails.splice(0); await flow.connect(handlers); fails.push(...f); says.length = 0; seen.length = 0; } return flow.reconnect(handlers); } };
}

describe('connection flow', () => {
  it('connects: prepare, kill switch, tunnel, then connected', async () => {
    const s = setup({ verify: () => true });
    assert.equal(await s.connect(), true);
    assert.deepEqual(s.seen, ['prepare', 'block', 'tunnel', 'verify']);
    assert.deepEqual([s.says, s.flow.busy], [['connected'], false]);
  });

  it('knows that the person disconnected, until the next connect', async () => {
    const s = setup();
    await s.connect();
    await s.disconnect(); // the app itself, e.g. the device was blocked
    assert.equal(s.flow.offByPerson, false);
    await s.connect();
    const off = s.flow.disconnect(s.disconnectSteps, { byPerson: true });
    assert.equal(s.flow.offByPerson, true); // at once, not only when it is done
    await off;
    await s.disconnect(); // an update takes down what is down already
    assert.equal(s.flow.offByPerson, true);
    await s.connect();
    assert.equal(s.flow.offByPerson, false);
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

    // it cannot be turned on: the same, whatever the firewall says
    for (const at of ['before the tunnel', 'after it']) {
      const e = setup({ wanted: at === 'before the tunnel' });
      e.flow.disconnect(async () => {});
      const refused = Object.assign(new Error('netsh: Zugriff verweigert'), { reason: 'firewall' });
      const problems = [];
      const connect = () => e.flow.connect({ ...e.handlers, failed: (err) => problems.push([err.code, err.reason, err.message, err.cause === refused]) });
      e.refuse(refused);
      const h = e.hold('tunnel');
      const on = connect();
      if (at === 'after it') { await h.arrived; e.world.wanted = true; }
      h.release();
      assert.equal(await on, false);
      assert.deepEqual([problems, e.world.tunnel], [[['kill_switch', 'firewall', 'netsh: Zugriff verweigert', true]], false], at);
    }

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
    assert.deepEqual([s.says, s.seen.filter((x) => x === 'tunnel').length, s.seen.filter((x) => x === 'block').length], [['connected'], 3, 3]);

    const t = setup();
    t.fails.push(Object.assign(new Error('x'), { code: 'aborted' }));
    assert.equal(await t.lost(), false);
    assert.deepEqual([t.says, t.seen.filter((x) => x === 'tunnel').length], [['aborted'], 1]);

    const u = setup();
    u.fails.push(new Error('a'), new Error('b'), new Error('c'));
    assert.equal(await u.lost(), false);
    assert.deepEqual([u.says, u.flow.busy], [['failed c'], false]);
  });

  it('one at a time: a second connect joins', async () => {
    const s = setup();
    assert.deepEqual(await Promise.all([s.connect(), s.connect()]), [true, true]);
    assert.equal(s.says.length, 1);
  });

  it('a connect while the connection is being restored: the next attempt begins at once', async () => {
    const s = setup({ reconnectDelay: () => 60000 });
    await s.connect();
    const restoring = s.flow.reconnect(s.handlers);
    await turn();
    assert.equal(s.seen.filter((x) => x === 'tunnel').length, 1, 'it waits');
    assert.equal(await s.connect(), true);
    assert.equal(await restoring, true);
    assert.deepEqual([s.says, s.seen.filter((x) => x === 'prepare').length], [['connected', 'connected'], 1]);
  });

  it('… also while an attempt runs: the pause after it is left out, only that one', async () => {
    const waits = [];
    const s = setup({ reconnectDelay: (i) => { waits.push(i); return i === 1 ? 60000 : 1; } });
    await s.connect();
    const h = s.hold('tunnel');
    s.fails.push(new Error('a'), new Error('b'));
    const restoring = s.flow.reconnect(s.handlers);
    await h.arrived;
    const asked = s.connect();
    h.release();
    assert.deepEqual(await Promise.all([restoring, asked]), [true, true]);
    assert.deepEqual(waits, [0, 1, 2]);
  });

  it('restoring: the kill switch is looked at again each time (the server may have moved); it cannot be: on all the same', async () => {
    const s = setup();
    s.fails.push(new Error('a'), new Error('b'));
    assert.equal(await s.lost(), true);
    assert.deepEqual(s.seen.filter((x) => x === 'block' || x === 'tunnel'), ['block', 'tunnel', 'block', 'tunnel', 'block', 'tunnel']);
    const t = setup();
    await t.connect();
    t.refuse(new Error('no name'));
    t.fails.push(new Error('a'));
    assert.equal(await t.flow.reconnect(t.handlers), true);
    assert.deepEqual([t.world.blocks, t.flow.up], [true, true]);
  });

  it('restoring: connected only when the server has answered; until then the tunnel stands, and is built anew less and less often', async () => {
    let asked = 0;
    let answers = true;
    const s = setup({ verify: () => { asked += 1; return answers; } });
    await s.connect();
    s.says.length = 0; s.seen.length = 0; asked = 0; answers = false;
    const restoring = s.flow.reconnect(s.handlers);
    while (asked < 6) await turn(1);
    assert.deepEqual([s.says, s.flow.up, s.flow.reconnecting], [[], false, true]);
    assert.ok(s.seen.filter((x) => x === 'tunnel').length <= 3, '1 + 2 + 3 questions');
    answers = true;
    assert.equal(await restoring, true);
    assert.deepEqual([s.says, s.flow.up, s.world.blocks], [['connected'], true, true]);

    answers = false;
    const again = s.flow.reconnect(s.handlers);
    await turn(20); // more often than maxRetries: it does not give up
    await s.disconnect();
    assert.equal(await again, false);
    assert.deepEqual([s.says.slice(1), s.flow.up, s.world.blocks], [['disconnected'], false, false]);
  });

  it('restoring without an answer: the app is told after every tunnel, with no tunnel; it may end the run', async () => {
    let answers = true;
    const asked = [];
    const s = setup({ verify: (o) => { asked.push(o.calm); return answers; } });
    await s.connect();
    answers = false; asked.length = 0; s.says.length = 0;
    let told = 0;
    const restoring = s.flow.reconnect({ ...s.handlers, silent: async () => {
      told += 1;
      assert.equal(s.world.tunnel, false);
      assert.equal(s.world.blocks, true);
      if (told === 1) throw new Error('the server cannot be reached');
      if (told === 3) await s.disconnect(); // the device is blocked
    } });
    assert.equal(await restoring, false);
    assert.deepEqual([told, s.says, s.world.tunnel, s.flow.busy], [3, ['disconnected'], false, false]);
    assert.deepEqual(asked, [false, true, true, true, true, true], 'calm from the second question on');
  });

  it('a question that fails is no answer: connecting fails as without one, restoring goes on', async () => {
    let broken = true;
    const s = setup({ verify: () => { if (broken) throw new Error('getStats'); return true; } });
    assert.equal(await s.connect(), false);
    assert.deepEqual(s.says, ['failed no_handshake']);
    broken = false;
    await s.connect();
    broken = true; s.says.length = 0;
    const restoring = s.flow.reconnect(s.handlers);
    await turn(20);
    assert.deepEqual([s.says, s.flow.reconnecting], [[], true]);
    broken = false;
    assert.equal(await restoring, true);
    assert.deepEqual(s.says, ['connected']);
  });

  for (const how of ['wake()', 'a new address']) {
    it(`${how}: the tunnel is built anew at once, one that is young gets its time`, async (t) => {
      t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });
      const turns = async () => { for (let i = 0; i < 40; i++) await Promise.resolve(); };
      const go = async (ms) => { for (let n = 0; n < ms; n += 100) { t.mock.timers.tick(100); await turns(); } };
      let net = ['a 1'];
      let up = true;
      const s = setup({ addresses: () => net, reconnectDelay: () => 2000, verify: () => up || new Promise((r) => { setTimeout(r, 30000, false); }) });
      const first = s.connect(); await turns(); await first;
      up = false;
      const restoring = s.flow.reconnect(s.handlers);
      const tunnels = () => s.seen.filter((x) => x === 'tunnel').length;
      const back = () => { if (how === 'wake()') s.flow.wake(); else net = [...net, `a ${net.length + 1}`]; };
      await go(400000);
      const before = tunnels();
      await go(20000);
      net = []; await go(4000); net = ['a 1'];
      back();
      await go(5000);
      assert.equal(tunnels(), before + 1);
      back(); await go(2500); // the new tunnel is young
      assert.equal(tunnels(), before + 1);
      await go(6000);
      assert.equal(tunnels(), before + 2);
      const off = s.disconnect(); await turns(); await off;
      assert.equal(await restoring, false);
      back(); await go(60000);
      assert.equal(tunnels(), before + 2);
    });
  }

  it('a connect that is still busy when the connection is lost: the log names the reason', async () => {
    const said = [];
    const s = setup({ log: { info: (m) => said.push(m), warn() {}, debug() {}, error() {} } });
    const on = s.flow.connect({ ...s.handlers, connected: (run) => run.pause(60000) });
    while (!s.flow.up) await turn(1);
    assert.equal(await s.flow.reconnect(s.handlers), true);
    await on;
    assert.equal(said.some((m) => /disconnected meanwhile/.test(m)), false, said.join());
  });

  it('a disconnect at the very end of a connect counts: nothing is said, a loss later restores nothing', async () => {
    // in each of the microtasks around the end of the last step
    for (let n = 0; n < 12; n++) {
      const s = setup();
      const h = s.hold('tunnel');
      const on = s.connect();
      await h.arrived;
      h.release();
      for (let i = 0; i < n; i++) await null;
      const before = s.says.length;
      const off = s.disconnect();
      await Promise.all([on, off]);
      assert.deepEqual(s.says.slice(before), ['disconnected'], `after ${n}`);
      assert.equal(s.flow.up, false, `after ${n}`);
      assert.equal(await s.flow.reconnect(s.handlers), false, `after ${n}`);
      assert.equal(s.world.tunnel, false, `after ${n}`);
    }
  });

  it('the kill switch turned off while connecting stays off', async () => {
    const s = setup();
    const h = s.hold('prepare');
    const on = s.connect();
    await h.arrived;
    h.release();
    for (let i = 0; i < 20 && !s.seen.includes('block'); i++) { s.world.wanted = false; await null; }
    assert.equal(await on, true);
    assert.deepEqual([s.seen.includes('block'), s.world.blocks], [false, false]);
  });

  it('a connect that fails before the tunnel is touched leaves the one that is there; a loss is still restored', async () => {
    const s = setup();
    await s.connect();
    assert.equal(await s.flow.connect({ ...s.handlers, prepare: async () => { throw new Error('config'); } }), false);
    assert.deepEqual([s.flow.up, s.world.tunnel, s.says], [true, true, ['connected', 'failed config']]);
    assert.equal(await s.flow.reconnect(s.handlers), true);
    s.fails.push(new Error('adapter'));
    assert.equal(await s.connect(), false);
    assert.deepEqual([s.flow.up, s.world.tunnel], [false, false]);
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

  it('busy also while a restart still disconnects: a disabled device counts then', async () => {
    const s = setup();
    await s.connect();
    const h = s.hold('tunnel down');
    const again = s.flow.restart(s.disconnectSteps, s.handlers);
    await h.arrived;
    assert.deepEqual([s.flow.busy, s.flow.up], [true, false]);
    const off = s.disconnect();
    h.release();
    assert.equal(await again, false);
    await off;
    assert.deepEqual([s.flow.busy, s.world.tunnel], [false, false]);
    await assert.rejects(s.flow.restart(async () => { throw new Error('no'); }, s.handlers), /no/);
    assert.equal(s.flow.busy, false);
  });

  it('a disconnect that fails: its caller learns it, the next connect works', async () => {
    const s = setup();
    await assert.rejects(s.flow.disconnect(async () => { throw new Error('no'); }), /no/);
    assert.equal(s.flow.stops, 1);
    assert.equal(await s.connect(), true);
  });

  it('the steps of a disconnect: one that fails or hangs does not stop the next ones, and a connect works afterwards', async () => {
    const s = setup();
    await s.connect();
    const did = []; let failed = null;
    await s.flow.disconnect(async () => {
      failed = await inOrder([
        ['monitor', () => { throw new Error('x'); }],
        ['names', () => new Promise(() => {}), 10],
        ['tunnel', async () => { did.push('tunnel'); s.world.tunnel = false; }],
        ['kill switch', () => { did.push('kill switch'); }],
      ], { log: { error() {} } });
    });
    assert.deepEqual([failed, did], [['monitor', 'names'], ['tunnel', 'kill switch']]);
    assert.equal(await s.connect(), true);
  });
});
