'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { remember, take, connectsAtStart, MAX_AGE_MS } = require('../src/utils/after-update');

function memory() {
  const m = new Map();
  return { m, get: (k) => m.get(k), set: (k, v) => m.set(k, v), delete: (k) => m.delete(k) };
}
const UPDATED = ['app.exe', '--updated'];

describe('after an update', () => {
  it('the start by the installer finds what was, once', () => {
    const s = memory();
    remember(s, { connected: true, hidden: true }, { now: 1000 });
    assert.deepEqual(take(s, UPDATED, { now: 20000 }), { connected: true, hidden: true });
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

  it('only a clear yes is a yes', () => {
    const s = memory();
    remember(s, { connected: 1, hidden: undefined }, { now: 1 });
    assert.deepEqual(take(s, UPDATED, { now: 2 }), { connected: false, hidden: false });
  });

  it('connects when it was connected; the policy comes first', () => {
    const on = { autoConnect: true, forced: false };
    const off = { autoConnect: false, forced: false };
    assert.equal(connectsAtStart(null, on), true);
    assert.equal(connectsAtStart(null, off), false);
    assert.equal(connectsAtStart({ connected: true }, off), true);
    assert.equal(connectsAtStart({ connected: false }, on), false);
    assert.equal(connectsAtStart({ connected: false }, { autoConnect: true, forced: true }), true);
  });
});
