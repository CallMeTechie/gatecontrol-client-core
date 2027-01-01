'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { remember, look, forget, take, connectsAtStart, MAX_AGE_MS } = require('../src/utils/after-update');

function memory() {
  const m = new Map();
  return { m, get: (k) => m.get(k), set: (k, v) => m.set(k, v), delete: (k) => m.delete(k) };
}
const UPDATED = ['app.exe', '--updated'];

describe('after an update', () => {
  it('the start by the installer finds what was, once', () => {
    const s = memory();
    const was = { connected: true, blocking: true, offByPerson: false, hidden: true };
    remember(s, was, { now: 1000 });
    assert.deepEqual(take(s, UPDATED, { now: 20000 }), was);
    assert.equal(s.m.size, 0);
    assert.equal(take(s, UPDATED, { now: 20000 }), null);
  });

  it('any other start is an ordinary one, and the note is gone', () => {
    const s = memory();
    remember(s, { connected: true, hidden: false });
    assert.equal(take(s, ['app.exe']), null);
    assert.equal(take(s, UPDATED), null);
  });

  it('an old note, one from the future and a broken one do not count', () => {
    for (const [at, now] of [[0, MAX_AGE_MS + 1], [5000, 1000], ['x', 1000], [undefined, 1000]]) {
      const s = memory();
      s.set('afterUpdate', { connected: true, hidden: true, at });
      assert.equal(take(s, UPDATED, { now }), null);
      assert.equal(s.m.size, 0);
    }
    for (const note of [null, 'x', 7]) {
      const s = memory();
      s.set('afterUpdate', note);
      assert.equal(take(s, UPDATED), null);
      assert.equal(s.m.size, 0);
    }
  });

  it('kept until the window is there: the start after one that broke off is still the one after the update', () => {
    const s = memory();
    const was = { connected: true, blocking: false, offByPerson: false, hidden: true };
    remember(s, was, { now: 1000 });
    assert.deepEqual(look(s, UPDATED, { now: 2000 }), was);
    assert.deepEqual(look(s, ['app.exe'], { now: 3000 }), was); // by hand or by Windows, after a crash
    forget(s);
    assert.equal(look(s, UPDATED, { now: 4000 }), null);
    remember(s, was, { now: 1000 });
    assert.equal(look(s, ['app.exe'], { now: 2000 }), null); // the installer has not started it: an update that was broken off
    assert.equal(s.m.size, 0);
    remember(s, was, { now: 1000 });
    look(s, UPDATED, { now: 2000 });
    assert.equal(look(s, ['app.exe'], { now: 2000 + MAX_AGE_MS }), null);
  });

  it('only a clear yes is a yes', () => {
    const s = memory();
    remember(s, { connected: 1, blocking: 'x', hidden: undefined }, { now: 1 });
    assert.deepEqual(take(s, UPDATED, { now: 2 }), { connected: false, blocking: false, offByPerson: false, hidden: false });
  });

  it('a store that cannot be written does not keep the app from starting', () => {
    const s = memory();
    remember(s, { connected: true });
    s.delete = () => { throw new Error('ENOSPC'); };
    assert.equal(take(s, UPDATED).connected, true);
  });

  it('connects as it was; the policy comes first', () => {
    const on = { autoConnect: true, forced: false };
    const off = { autoConnect: false, forced: false };
    const was = (o) => ({ connected: false, blocking: false, offByPerson: false, hidden: true, ...o });
    for (const [state, withOn, withOff] of [
      [null, true, false],
      [was({ connected: true }), true, true],
      [was({ blocking: true }), true, true], // the connection was lost, the kill switch blocked
      [was({}), true, false],
      [was({ offByPerson: true }), false, false],
      [was({ offByPerson: true, connected: true, blocking: true }), false, false], // the disconnect was still under way
    ]) {
      assert.equal(connectsAtStart(state, on), withOn, JSON.stringify(state));
      assert.equal(connectsAtStart(state, off), withOff, JSON.stringify(state));
      assert.equal(connectsAtStart(state, { autoConnect: true, forced: true }), true);
    }
  });
});
