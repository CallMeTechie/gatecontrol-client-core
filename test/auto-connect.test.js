'use strict';

// Connecting without the person (at the start, „immer verbunden“): quiet while there is no network yet, one sentence after a
// while, and it goes on until it is connected or somebody disconnects.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createAutoConnect, QUIET, PAUSE_MS, LATER_MS } = require('../src/lifecycle/auto-connect');
const { createConnectionFlow } = require('../src/lifecycle/connection-flow');

const log = { info() {}, warn() {} };

/** A restart answers after its first attempt; until it has ended for good. */
const over = async (s) => { do await new Promise((r) => { setImmediate(r); }); while (s.auto.active); };

/** `works(n)`: does attempt n connect? `during(n)`: what happens meanwhile. */
function setup({ works = () => false, during = () => {}, pause = () => {}, wanted = () => true } = {}) {
  const flow = { up: false, busy: false, stops: 0 };
  const s = { flow, said: [], slept: [], attempts: 0, active: [], restarts: 0 };
  flow.connect = async (handlers) => {
    assert.equal(handlers.auto, true);
    s.attempts += 1;
    flow.busy = true;
    await during(s.attempts, s);
    flow.busy = false;
    if (works(s.attempts)) { flow.up = true; return true; }
    handlers.failed();
    return false;
  };
  flow.restart = async (steps, handlers) => {
    flow.stops += 1;
    flow.up = false;
    s.restarts += 1;
    await steps();
    return flow.connect(handlers);
  };
  s.auto = createAutoConnect({
    flow, log, wanted,
    handlers: { failed: () => s.said.push(s.auto.quiet ? 'quiet' : 'said') },
    sleep: async (ms) => { s.slept.push(ms); s.active.push(s.auto.active); await pause(s.slept.length, s); },
  });
  return s;
}

describe('connecting without the person', () => {
  it('quiet, said once at the fifth time, then rarely and quiet again until it works', async () => {
    const s = setup({ works: (n) => n === 9 });
    await s.auto.run();
    assert.deepEqual(s.said, ['quiet', 'quiet', 'quiet', 'quiet', 'said', 'quiet', 'quiet', 'quiet']);
    assert.deepEqual(s.slept, [...Array(QUIET - 1).fill(PAUSE_MS), ...Array(4).fill(LATER_MS)]);
    assert.ok(s.active.every(Boolean), 'the window says that it connects, also in between');
    assert.deepEqual([s.auto.active, s.auto.quiet], [false, false]);
  });

  it('somebody disconnects, in an attempt or in between: no more', async () => {
    const a = setup({ during: (n, s) => { if (n === 2) s.flow.stops += 1; } });
    await a.auto.run();
    assert.deepEqual([a.attempts, a.slept.length], [2, 1]);
    let inPause;
    const b = setup({ pause: (n, s) => { s.flow.stops += 1; inPause = s.auto.active; } });
    await b.auto.run();
    assert.deepEqual([b.attempts, inPause], [1, false]);
  });

  it('connected by hand in between: no more', async () => {
    const s = setup({ pause: (n, x) => { x.flow.up = true; } });
    await s.auto.run();
    assert.equal(s.attempts, 1);
  });

  it('by hand while it is trying: what comes of it is said', async () => {
    const s = setup({ during: (n, x) => { if (n === 2) x.auto.byHand(); }, works: (n) => n === 4 });
    await s.auto.run();
    assert.deepEqual(s.said, ['quiet', 'said', 'quiet']);
  });

  it('once at a time; after a disconnect a new one counts, also while the old one still waits', async () => {
    let wake;
    const s = setup({ works: (n) => n === 2, pause: () => new Promise((r) => { wake = r; }) });
    const old = s.auto.run();
    while (!wake) await new Promise((r) => { setImmediate(r); });
    await s.auto.run();
    assert.equal(s.attempts, 1);
    s.flow.stops += 1;
    await s.auto.run();
    assert.deepEqual([s.attempts, s.flow.up], [2, true]);
    wake();
    await old;
    assert.equal(s.attempts, 2);
  });

  it('a restart that fails goes on quietly, also without the setting: the VPN was on', async () => {
    const s = setup({ works: (n) => n === 3, wanted: () => false });
    s.flow.up = true;
    assert.equal(await s.auto.restart(async () => {}), false);
    assert.equal(s.auto.active, true);
    await over(s);
    assert.deepEqual([s.restarts, s.attempts, s.said, s.flow.up], [1, 3, ['quiet', 'quiet'], true]);
  });

  it('a restart while it is trying takes over; only the setting wanted it, and that still decides', async () => {
    let wanted = true;
    let wake;
    const s = setup({ works: (n) => n === 9, wanted: () => wanted, pause: (n) => (n === 1 ? new Promise((r) => { wake = r; }) : n === 3 ? (wanted = false) : null) });
    const old = s.auto.run();
    while (!wake) await new Promise((r) => { setImmediate(r); });
    await s.auto.restart(async () => {});
    await over(s);
    assert.deepEqual([s.restarts, s.attempts], [1, 3]);
    wake();
    await old;
    assert.equal(s.attempts, 3);
  });

  it('somebody disconnects during the restart: no more', async () => {
    const s = setup({ during: (n, x) => { x.flow.stops += 1; } });
    s.flow.up = true;
    await s.auto.restart(async () => {});
    assert.deepEqual([s.attempts, s.auto.active], [1, false]);
  });

  it('„connect automatically“ is turned off: for nobody any more, unless the person has just asked or the VPN was on', async () => {
    let wanted = true;
    const seen = [];
    const ask = (n, s) => { wanted = false; if (n === 1) { seen.push(s.auto.wantsNoMore()); s.auto.byHand(); seen.push(s.auto.wantsNoMore()); } };
    const s = setup({ during: ask, wanted: () => wanted });
    await s.auto.run();
    assert.deepEqual([seen, s.attempts], [[true, false], 1]);
    const kept = setup({ during: (n, x) => seen.push(x.auto.wantsNoMore()), works: (n) => n === 2, wanted: () => false });
    kept.flow.up = true;
    await kept.auto.restart(async () => {});
    await over(kept);
    assert.deepEqual([seen.slice(2), kept.attempts], [[false, false], 2]);
    assert.equal(kept.auto.wantsNoMore(), false);
  });

  it('a connect of the person that is under way is waited for, and what comes of it is said', async () => {
    const s = setup({ works: (n) => n === 2 });
    s.flow.busy = true;
    await s.auto.run();
    assert.deepEqual(s.said, ['said']);
  });

  it('without the setting: one attempt, with keep until it works', async () => {
    for (const [keep, attempts] of [[false, 1], [true, 3]]) {
      const s = setup({ works: (n) => n === 3, wanted: () => false });
      await s.auto.run({ keep });
      assert.equal(s.attempts, attempts);
    }
  });

  it('what has to be said at once is said once', async () => {
    const told = [];
    const s = setup({ works: (n) => n === 4, during: (n, x) => told.push(x.auto.tell()) });
    assert.equal(s.auto.tell(), false);
    await s.auto.run();
    assert.deepEqual(told, [true, false, false, false]);
  });

  it('with the real flow: blocked before the first attempt, more patience, off at once when somebody disconnects', async () => {
    const seen = [];
    const world = { blocks: false, answers: false };
    const flow = createConnectionFlow({
      log: { ...log, error() {} },
      tunnel: { connect: async () => { seen.push(`tunnel ${world.blocks}`); }, disconnect: async () => {} },
      killSwitch: { wanted: () => true, enabled: () => world.blocks, enable: async () => { world.blocks = true; } },
      verify: async ({ auto }) => { seen.push(auto); return world.answers; },
      reconnectDelay: () => 1,
    });
    const auto = createAutoConnect({ flow, log, wanted: () => true, handlers: { connected() {}, failed() {} }, sleep: () => new Promise((r) => { setTimeout(r, 5); }) });
    const run = auto.run();
    while (seen.length < 4) await new Promise((r) => { setTimeout(r, 2); });
    assert.deepEqual(seen.slice(0, 2), ['tunnel true', true]);
    await flow.disconnect(async () => { world.blocks = false; }, { byPerson: true });
    await run;
    assert.deepEqual([auto.active, world.blocks, flow.up], [false, false, false]);

    world.answers = true;
    assert.equal(await flow.connect({ connected() {}, failed() {} }), true);
    assert.equal(seen.at(-1), false);
    world.answers = false;
    const again = auto.restart(async () => { world.blocks = false; });
    setTimeout(() => { world.answers = true; }, 30);
    assert.equal(await again, false);
    while (auto.active) await new Promise((r) => { setTimeout(r, 2); });
    assert.deepEqual([flow.up, world.blocks], [true, true]);
  });
});
