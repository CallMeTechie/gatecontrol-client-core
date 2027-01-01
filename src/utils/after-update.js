'use strict';

/**
 * After an update the app comes back the way it was: in the background or with its window, with or without the VPN.
 *
 *   before (the installer runs, the app is about to end):  remember(store, { connected, blocking, offByPerson, hidden })
 *   after (main process, once, before the window):          const was = take(store, process.argv)   → the same | null
 *
 * Connecting again: not when the person had disconnected; when it was connected, or the kill switch blocked without a
 * connection (connecting turns the block on first, so the PC is not left open); else the setting. The policy comes before all.
 *
 * null: an ordinary start, the settings decide as always. The note counts only for the start by the installer (--updated),
 * only once and only for a while: an update that was broken off must not decide about a start on another day.
 */

const KEY = 'afterUpdate';
const MAX_AGE_MS = 30 * 60 * 1000;

const only = ({ connected, blocking, offByPerson, hidden }) => ({ connected: connected === true, blocking: blocking === true, offByPerson: offByPerson === true, hidden: hidden === true });

function remember(store, was, { now = Date.now() } = {}) {
  store.set(KEY, { ...only(was), at: now });
}

function take(store, argv, { now = Date.now() } = {}) {
  const note = store.get(KEY);
  if (note === undefined) return null;
  try { store.delete(KEY); } catch { /* disk full: the app starts all the same, the note runs out by itself */ }
  if (!Array.isArray(argv) || !argv.includes('--updated')) return null;
  const age = now - Number(note?.at);
  if (!(age >= 0 && age <= MAX_AGE_MS)) return null;
  return only(note);
}

/**
 * Does the app connect by itself at this start?
 * @param {{connected: boolean, blocking: boolean, offByPerson: boolean}|null} was - take()
 * @param {{autoConnect: boolean, forced: boolean}} o - the setting; forced: the policy decides, not the person
 */
function connectsAtStart(was, { autoConnect, forced }) {
  if (forced || !was) return autoConnect === true;
  if (was.offByPerson) return false;
  return was.connected || was.blocking || autoConnect === true;
}

module.exports = { remember, take, connectsAtStart, MAX_AGE_MS };
