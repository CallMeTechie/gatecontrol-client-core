'use strict';

// The app while the service for the VPN runs it: its orders go through the pipe, its answers look as ever. The service is played
// here; the real one: vpn-service.win.test.js.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { createAsk } = require('../src/system/vpn-pipe');
const { createSystem } = require('../src/system');
const TunnelControl = require('../src/services/tunnel-control');
const KillSwitchControl = require('../src/services/killswitch-control');
const { createConnectionFlow } = require('../src/lifecycle/connection-flow');

const quiet = { info() {}, warn() {}, error() {}, debug() {} };

describe('one question through the pipe', () => {
  /** `answers`: what comes back, in pieces; null: the other end is gone */
  function make({ answers = [], open = [{ h: 5 }], service = { pid: 7, account: 'LocalSystem' }, pid = 7 } = {}) {
    const did = { sent: [], closed: 0 };
    let t = 0;
    const api = {
      open: () => (open.length > 1 ? open.shift() : open[0]),
      close() { did.closed++; },
      service: () => service,
      serverPid: () => pid,
      available: () => (answers.length === 0 ? 0 : answers[0] === null ? -1 : answers[0].length),
      read: () => answers.shift(),
      write: (h, b) => { did.sent.push(String(b)); return true; },
    };
    return { did, ask: createAsk({ api, sleep: async (ms) => { t += ms; }, now: () => t }) };
  }
  const B = (s) => Buffer.from(s, 'utf8');

  it('greets, asks, reads what comes in pieces', async () => {
    const { ask, did } = make({ answers: [B('{"ok":true,"ver'), B('sion":1}\n{"ok":tr'), B('ue,"vpn":{"state":"off"}}\n')] });
    assert.deepEqual(await ask({ order: 'status' }), { ok: true, vpn: { state: 'off' } });
    assert.deepEqual(did, { sent: ['{"hello":1}\n', '{"order":"status"}\n'], closed: 1 });
  });

  it('whoever is not the service hears nothing', async () => {
    for (const o of [{ service: null }, { pid: 8 }, { pid: 0 }, { service: { pid: 7, account: '.\\somebody' } }, { service: { pid: 0, account: 'LocalSystem' }, pid: 0 }]) {
      const { ask, did } = make(o);
      await assert.rejects(ask({ order: 'status' }), { code: 'stranger' });
      assert.deepEqual(did, { sent: [], closed: 1 });
    }
  });

  it('not there, taken, silent, over, no answer', async () => {
    await assert.rejects(make({ open: [{ error: 2 }] }).ask({}), { code: 'gone' });
    await assert.rejects(make({ open: [{ error: 231 }] }).ask({}), { code: 'busy' });
    assert.equal((await make({ open: [{ error: 231 }, { h: 5 }], answers: [B('{"ok":true}\n{"ok":true}\n')] }).ask({})).ok, true);
    await assert.rejects(make().ask({}), { code: 'timeout' });
    await assert.rejects(make({ answers: [null] }).ask({}), { code: 'closed' });
    await assert.rejects(make({ answers: [B('x\n')] }).ask({}), { code: 'closed' });
    assert.deepEqual(await make({ answers: [B('{"ok":false,"code":"version"}\n')] }).ask({}), { ok: false, code: 'version' });
  });
});

/** A service of which only the state is played */
function play(vpn, { refuse = {}, rules = {}, block = () => true, hold = null } = {}) {
  const asked = [];
  let go;
  let isHeld;
  const gate = new Promise((r) => { go = r; });
  const held = new Promise((r) => { isHeld = r; });
  let n = 0;
  const ask = async (o) => {
    asked.push(o.order === 'killswitch' ? `killswitch ${o.on}` : o.order);
    if (hold === o.order) { isHeld(); await gate; }
    if (refuse[o.order] === 'throw') throw Object.assign(new Error('gone'), { code: 'gone' });
    if (refuse[o.order]) return { ok: false, code: refuse[o.order] };
    if (o.order === 'connect') vpn.state = 'connected';
    if (o.order === 'disconnect') { vpn.state = 'off'; if (!rules.kill_switch) delete vpn.blocked; }
    if (o.order === 'killswitch') vpn.kill_switch = o.on;
    n += 1;
    if (vpn.kill_switch && vpn.state === 'connected' && block(vpn, n)) vpn.blocked = true;
    return o.order === 'status' ? { ok: true, vpn: { ...vpn }, rules } : { ok: true };
  };
  const system = createSystem({ edition: 'pro', log: quiet, parts: { ask, lead: { value: () => 'service', take: async () => 'service', leave() {} } } });
  return { asked, vpn, refuse, system, held, go, tunnel: new TunnelControl(system.tunnel), killSwitch: new KillSwitchControl(system.killSwitch) };
}

describe('the app while the service runs the VPN', () => {
  it('connects and disconnects', async () => {
    const p = play({ state: 'off', received: 5, sent: 6 });
    assert.deepEqual([await p.tunnel.isConnected(), await p.tunnel.getStats(), await p.tunnel.keepsItself()], [false, null, true]);
    await p.tunnel.connect();
    assert.deepEqual(p.asked, ['status', 'look', 'connect'], 'the state is not asked for three times');
    const s = await p.tunnel.getStats();
    assert.deepEqual([s.connected, !!s.handshake, s.rxBytes, s.txBytes], [true, true, 5, 6]);
    await p.tunnel.disconnect();
    assert.equal(await p.tunnel.isConnected(), false, 'nothing from before the order');
  });

  it('no answer from the server yet is no error: the app waits for it as ever', async () => {
    const p = play({ state: 'connecting', waits: 'name' }, { refuse: { connect: 'name', look: 'unreachable' } });
    await p.tunnel.connect();
    assert.deepEqual([await p.tunnel.isConnected(), await p.tunnel.onlyOldAddress(), (await p.tunnel.getStats()).handshake], [true, true, null]);
  });

  it('what is refused has a code the app knows', async () => {
    for (const [said, code] of [['not_set_up', 'off'], ['driver', 'dll'], ['windows', 'adapter'], ['ended', 'aborted'], ['app', 'unknown'], ['policy', 'policy'], ['admin_needed', 'admin_needed'], ['something new', 'gone'], ['throw', 'gone']]) {
      const p = play({ state: 'off' }, { refuse: { connect: said, disconnect: said } });
      await assert.rejects(p.tunnel.connect(), { code }, said);
      await assert.rejects(p.tunnel.disconnect(), { code }, said);
    }
    const p = play({ state: 'off' }, { refuse: { status: 'throw' } });
    assert.deepEqual([await p.tunnel.isConnected(), await p.tunnel.getStats()], [false, null]);
    await assert.rejects(p.killSwitch.isActive(), { code: 'gone' });
  });

  it('the kill switch: the end of a connection takes away no wish, the switch does', async () => {
    const p = play({ state: 'off' });
    await p.killSwitch.enable();
    assert.deepEqual([p.killSwitch.enabled, p.killSwitch.why, await p.killSwitch.isActive()], [false, 'with_tunnel', false], 'wanted, and not yet');
    await p.tunnel.connect();
    await p.killSwitch.enable();
    assert.deepEqual([p.killSwitch.enabled, p.killSwitch.why, await p.killSwitch.isActive()], [true, null, true]);
    await p.tunnel.disconnect();
    await p.killSwitch.disable();
    assert.deepEqual([p.killSwitch.enabled, p.vpn.kill_switch], [false, true]);
    await p.killSwitch.want(false);
    assert.deepEqual([p.killSwitch.enabled, p.vpn.kill_switch], [false, false]);
    assert.equal(await p.killSwitch.recoverStaleState({ keepActive: true }), 'none');
  });

  it('wanted is not blocking: it is said, and a connect does not count as protected', async () => {
    const connect = (p) => {
      const said = [];
      const flow = createConnectionFlow({ log: quiet, reconnectDelay: () => 1, tunnel: p.tunnel, verify: async () => p.answers !== false, killSwitch: { wanted: () => true, enabled: () => p.killSwitch.enabled, enable: () => p.killSwitch.enable() } });
      return flow.connect({ connected: async () => { said.push(p.killSwitch.enabled); }, failed: (err) => said.push(`${err.code} ${err.cause?.code}`) }).then(() => said);
    };
    // Windows takes no rule of it
    const broken = play({ state: 'off' }, { block: () => false });
    assert.deepEqual([await connect(broken), broken.vpn.state], [['kill_switch firewall'], 'off']);
    // after the emergency exit: open until the server has answered once, then it blocks by itself
    const once = play({ state: 'off', suspended: true }, { block: (vpn, n) => { if (n > 6) delete vpn.suspended; return !vpn.suspended; } });
    assert.deepEqual(await connect(once), [true]);
    const never = play({ state: 'off', suspended: true }, { block: () => false });
    assert.deepEqual([await connect(never), never.vpn.state], [['kill_switch suspended'], 'off']);
    const calm = play({ state: 'connecting', suspended: true }, { block: () => false });
    await calm.killSwitch.enable();
    assert.deepEqual([calm.killSwitch.enabled, calm.killSwitch.why], [false, 'suspended']);
  });

  it('a disconnect ends a connect that still looks, and one that is on its way', async () => {
    for (const at of ['look', 'connect']) {
      const p = play({ state: 'off' }, { hold: at });
      const connecting = p.tunnel.connect();
      await p.held;
      await p.tunnel.disconnect();
      p.go();
      await assert.rejects(connecting, { code: 'aborted' });
      assert.equal(p.vpn.state, 'off', at);
    }
  });

  it('it does not answer for a moment: the app takes nothing down', async () => {
    const p = play({ state: 'connecting', kill_switch: true, blocked: true }, { refuse: { status: 'throw' } });
    assert.equal(await p.tunnel.keepsItself(), true);
    assert.equal(await p.tunnel.isConnected(), false);
  });

  it('prescribed, it stays', async () => {
    const p = play({ state: 'off', blocked: true }, { rules: { kill_switch: true }, refuse: { killswitch: 'policy' } });
    await p.killSwitch.disable();
    assert.equal(p.killSwitch.enabled, true);
    await assert.rejects(p.killSwitch.want(false), { code: 'policy' });
    assert.equal(p.killSwitch.enabled, true);
  });

  it('a lost connection comes back without the app taking anything away', async () => {
    const p = play({ state: 'off' });
    const told = [];
    const flow = createConnectionFlow({
      log: quiet, reconnectDelay: () => 1, killSwitch: { wanted: () => true, enabled: () => p.killSwitch.enabled, enable: () => p.killSwitch.enable() },
      tunnel: { connect: () => p.tunnel.connect(), disconnect: () => p.tunnel.disconnect(), keepsItself: () => p.tunnel.keepsItself() },
      verify: async () => { await new Promise((r) => { setTimeout(r, 5); }); return p.vpn.state === 'connected'; },
    });
    const handlers = { connected: async () => { told.push('up'); }, failed: (err) => told.push(err.code) };
    assert.equal(await flow.connect(handlers), true);
    p.vpn.state = 'connecting';
    p.asked.length = 0;
    const back = flow.reconnect(handlers);
    setTimeout(() => { p.vpn.state = 'connected'; }, 60);
    assert.equal(await back, true);
    assert.deepEqual([told, p.asked.filter((a) => a !== 'status')], [['up', 'up'], []]);
  });

  it('without the service nothing of this is asked', async () => {
    const asked = [];
    const system = createSystem({ edition: 'pro', log: quiet, parts: { ask: async (o) => asked.push(o), lead: { value: () => 'app', take: async () => 'app', leave() {} }, tunnel: { service: { isConnected: async () => false } } } });
    assert.deepEqual(await system.tunnel.state(), { ok: true, up: false, onlyOldAddress: false });
    assert.equal((await system.killSwitch.want({ on: true })).enabled, false);
    assert.deepEqual(asked, []);
  });
});
