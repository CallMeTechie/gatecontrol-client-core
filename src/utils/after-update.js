'use strict';

/**
 * After an update the app comes back the way it was: in the background or with its window, with or without the VPN.
 *
 *   before (the installer runs, the app is about to end):  remember(store, { connected, hidden })
 *   after (main process, once, before the window):          const was = take(store, process.argv)   → { connected, hidden } | null
 *
 * null: an ordinary start, the settings decide as always. The note counts only for the start by the installer (--updated),
 * only once and only for a while: an update that was broken off must not decide about a start on another day.
 */

const KEY = 'afterUpdate';
const MAX_AGE_MS = 30 * 60 * 1000;

function remember(store, { connected, hidden }, { now = Date.now() } = {}) {
  store.set(KEY, { connected: connected === true, hidden: hidden === true, at: now });
}

function take(store, argv, { now = Date.now() } = {}) {
  const note = store.get(KEY);
  if (note === undefined) return null;
  store.delete(KEY);
  if (!Array.isArray(argv) || !argv.includes('--updated')) return null;
  const age = now - Number(note?.at);
  if (!(age >= 0 && age <= MAX_AGE_MS)) return null;
  return { connected: note.connected === true, hidden: note.hidden === true };
}

/**
 * Does the app connect by itself at this start?
 * @param {{connected: boolean}|null} was - take()
 * @param {{autoConnect: boolean, forced: boolean}} o - the setting; forced: the policy decides, not the person
 */
function connectsAtStart(was, { autoConnect, forced }) {
  if (forced || !was) return autoConnect === true;
  return was.connected;
}

module.exports = { remember, take, connectsAtStart, MAX_AGE_MS };
